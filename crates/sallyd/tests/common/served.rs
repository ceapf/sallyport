//! A session whose harness is served a model (`Registry::start_with_model`), with the test as
//! that harness on the session's `llm.sock`, and the legs whose answer is the engine's own.
//! `tests/session_model.rs` runs those with the stand-in engine, whose answer is what we think
//! the bundled engine does; `tests/engine_rows.rs` asks the bundled engine itself, with a model.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sallyd::approvals::hub::Hub;
use sallyd::daemon::bundled::Bundled;
use sallyd::sandbox::{AuditSink, HarnessRequest, ImageRef, RoleRunning, UNLOAD_EVENT};
use sallyd::session::{LLM_SOCK, ModelStart, Registry, SessionInfo, StartError};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use super::container::*;

/// Containerfile lines that make the file `at` a shell script of the one line `line`.
pub fn script(at: &str, line: &str) -> String {
    assert!(!line.contains('\''), "{line}");
    format!("RUN printf '%s\\n' '#!/bin/sh' '{line}' > {at}\n")
}

/// The test image, whose harness is a shell that does what its task says.
pub fn obeying() -> ImageRef {
    image_with(&script(HARNESS_PATH, "exec sh -c \"$SALLY_TASK\""))
}

/// The longest a test waits for something that follows an event it saw.
pub const BOUND: Duration = Duration::from_secs(60);
/// The engine's context in these tests, in tokens.
pub const CONTEXT: u32 = 512;
/// The token limit of a short chat.
pub const SHORT: u32 = 16;
/// A token limit with room for a model's thoughts and the text after them.
pub const ROOM_TO_THINK: u32 = 1024;
/// A context that a chat with that limit fits in.
pub const WIDE: u32 = 2048;
/// The most processes and threads an instance may have (its `--pids-limit`).
pub const MAX_TASKS: u64 = 64;
/// How long the harness that leaves takes its stream, in seconds.
pub const STAYS: u32 = 5;
/// In a tool's schema, it makes the stand-in's `spin` mode work for ever.
const COSTLY: &str = "spin-on-this";

/// A registry on the fixture's audit and operational log.
pub fn registry(x: &Lx) -> Arc<Registry> {
    registry_with(x, test_image())
}

/// [`registry`] with `harness` as the image of a session's harness.
pub fn registry_with(x: &Lx, harness: ImageRef) -> Arc<Registry> {
    let images = Bundled {
        workspace: Some(test_image()),
        harness: Some(harness),
        ..Default::default()
    };
    x.registry_with(
        x.events.clone() as Arc<dyn AuditSink>,
        images,
        x.oplog.clone(),
        Arc::new(Hub::default()),
    )
}

/// Starts a session with the model `m`. Its workspace has 1 GiB, not the default 8: with that,
/// a real model of a few GiB would be over the fixture host's memory share.
pub async fn start(x: &Lx, reg: &Arc<Registry>, m: ModelStart) -> Result<SessionInfo, StartError> {
    let v = x.f.validated("runtime:\n  memory: 1GiB\n");
    reg.start_with_model(Arc::new(v), m).await
}

/// A chat, streamed or whole, whose one message says `text`.
pub fn chat(text: &str, stream: bool) -> Value {
    json!({"messages": [{"role": "user", "content": text}], "stream": stream})
}

/// A connection to session `s`'s `llm.sock` through an open fd of its directory (the fixture's
/// paths are longer than `SUN_LEN`).
async fn llm(x: &Lx, s: &SessionInfo) -> UnixStream {
    let dir = std::fs::File::open(x.session_paths(&s.id).harness_sockets()).unwrap();
    let short = Path::new("/proc/self/fd")
        .join(std::os::fd::AsRawFd::as_raw_fd(&dir).to_string())
        .join(LLM_SOCK);
    UnixStream::connect(&short).await.unwrap()
}

/// Sends `body` as a chat on session `s`'s `llm.sock` and reads the whole answer.
pub async fn ask(x: &Lx, s: &SessionInfo, body: &Value) -> String {
    let mut c = llm(x, s).await;
    let body = body.to_string();
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    c.write_all(format!("{head}{body}").as_bytes())
        .await
        .unwrap();
    let mut got = Vec::new();
    // A cut answer may end in a reset.
    let _ = c.read_to_end(&mut got).await;
    String::from_utf8(got).unwrap()
}

/// `got` is an answer with `status`.
#[track_caller]
pub fn assert_status(got: &str, status: &str) {
    let line = format!("HTTP/1.1 {status} ");
    assert!(got.starts_with(&line), "{status}: {got}");
}

/// The whole reply `got`.
#[track_caller]
pub fn whole(got: &str) -> Value {
    assert_status(got, "200");
    let (_, body) = got.split_once("\r\n\r\n").unwrap();
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {got}"))
}

/// The deltas of the streamed reply `got`, as far as it came.
fn deltas(got: &str) -> impl Iterator<Item = Value> {
    let events = got.lines().filter_map(|l| l.strip_prefix("data: "));
    let events = events.filter_map(|e| serde_json::from_str::<Value>(e).ok());
    events.map(|e| e["choices"][0]["delta"].clone())
}

/// What shows that a chat was answered.
#[derive(Clone, Copy, Debug)]
pub enum Proof {
    /// Text, as the stand-in's `valid` mode has in every answer.
    Text,
    /// Tokens. A model that thinks can spend a whole small limit on that, and the broker leaves
    /// it out of the reply (#466): the text is then empty, and the engine worked all the same.
    Tokens,
}

impl Proof {
    /// Whether the whole reply `reply`, to a chat with the token limit `limit`, shows it.
    pub fn holds(self, reply: &Value, limit: u32) -> bool {
        let choice = &reply["choices"][0];
        match self {
            Self::Text => choice["message"]["content"]
                .as_str()
                .is_some_and(|t| !t.is_empty()),
            Self::Tokens => {
                let finish = choice["finish_reason"].as_str();
                let made = reply["usage"]["completion_tokens"].as_u64();
                matches!(finish, Some("stop" | "length"))
                    && made.is_some_and(|n| (1..=u64::from(limit)).contains(&n))
            }
        }
    }

    /// Whether the streamed reply `got` shows it, whole or cut: with [`Self::Tokens`], that it
    /// had begun, which the engine says in an event with the role.
    pub fn holds_streamed(self, got: &str) -> bool {
        deltas(got).any(|d| match self {
            Self::Text => d["content"].as_str().is_some_and(|t| !t.is_empty()),
            Self::Tokens => d["role"] == "assistant",
        })
    }
}

/// The control of the stand-in's legs: a short whole chat is answered on the same path, with some
/// text. The bundled engine's count its tokens ([`assert_answers_with`]).
pub async fn assert_answers(x: &Lx, s: &SessionInfo) {
    assert_answers_with(x, s, Proof::Text, SHORT).await;
}

/// A whole chat with the token limit `limit` is answered, as `proof` shows.
pub async fn assert_answers_with(x: &Lx, s: &SessionInfo, proof: Proof, limit: u32) {
    let mut hi = chat("Say hello.", false);
    hi["max_tokens"] = json!(limit);
    let reply = whole(&ask(x, s, &hi).await);
    assert!(proof.holds(&reply, limit), "{proof:?}: {reply}");
}

/// Polls `done` every 50 ms until it holds; fails the test naming `what` after [`BOUND`].
pub async fn until(x: &Lx, what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + BOUND;
    while !done() {
        x.assert_no_crash();
        assert!(Instant::now() < end, "{what}: {:#?}", x.events.all());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until no session of `reg` is left.
pub async fn until_ended(x: &Lx, reg: &Registry) {
    until(x, "the session's end", || reg.list().is_empty()).await;
}

/// Everything of a model's and a session's end, in order: the events with their reason, and a
/// container's with its role.
fn story(x: &Lx) -> Vec<String> {
    let kept = [
        "infer.load",
        "llm.response",
        UNLOAD_EVENT,
        "session.start",
        "session.stop",
        "sandbox.stop",
        "session.closed",
    ];
    let all = x.events.all();
    let kept = all.iter().filter(|(e, _)| kept.contains(&e.as_str()));
    kept.map(|(e, a)| {
        let more = match e.as_str() {
            "sandbox.stop" => a["role"].as_str(),
            "session.closed" => None,
            _ => a["reason"].as_str(),
        };
        more.map_or_else(|| e.clone(), |m| format!("{e} {m}"))
    })
    .collect()
}

/// The entries of a session that ended for `reason` with the engine's end `unload`, after the
/// chats in `chats`; each once, and nothing after `session.closed`. An engine that ended by
/// itself has its end written by its observer, which waits for no chat: that entry and the last
/// chat's may stand in either order.
#[track_caller]
pub fn assert_story(x: &Lx, chats: &[&str], unload: &[&str], reason: &str) {
    let mut got = story(x);
    let by_itself = ["exited", "oom", "killed"].map(|r| format!("{UNLOAD_EVENT} {r}"));
    if let Some(i) = got.iter().position(|e| by_itself.contains(e))
        && got
            .get(i + 1)
            .is_some_and(|e| e.starts_with("llm.response"))
    {
        got.swap(i, i + 1);
    }
    let head = ["session.start", "infer.load"].map(str::to_owned);
    let tail = [
        format!("session.stop {reason}"),
        "sandbox.stop inference".into(),
        "sandbox.stop workspace".into(),
        "session.closed".into(),
    ];
    let ends = unload.iter().map(|u| {
        let chats = chats.iter().map(|c| (*c).to_owned());
        let end = [format!("{UNLOAD_EVENT} {u}")];
        let whole = head.iter().cloned().chain(chats).chain(end);
        whole.chain(tail.clone()).collect::<Vec<_>>()
    });
    assert!(ends.clone().any(|w| w == got), "{got:#?}");
    assert_eq!(x.events.all().last().unwrap().0, "session.closed");
}

/// A harness container of session `s` on `image`, whose relay listens for `llm.sock` on port 8080.
pub async fn harness(x: &Lx, s: &SessionInfo, image: ImageRef) -> RoleRunning {
    let paths = x.session_paths(&s.id);
    let sockets = paths.harness_sockets();
    let request = HarnessRequest {
        default_image: Some(image),
        ..x.harness_at(&x.f.load(""), paths)
    };
    let h = x.launcher.launch_harness(request).await.unwrap();
    output_taken(&sockets).await;
    let ready = format!(
        "i=0; until {}; do i=$((i+1)); [ $i -lt 100 ] || exit 1; sleep 0.1; done",
        listening(8080)
    );
    let (code, out) = within(h.name(), &ready).await;
    assert_eq!(code, 0, "the relay never listened: {out}");
    h
}

/// `sh -c <script>` in `container`, off the runtime, which serves the session meanwhile.
pub async fn within(container: &str, script: &str) -> (i32, String) {
    let (c, s) = (container.to_owned(), script.to_owned());
    tokio::task::spawn_blocking(move || exec_in(&c, &["sh", "-c", &s]))
        .await
        .unwrap()
}

/// RT-FS-10, from inside the harness: `/run/sallyport` lists exactly `want` (sorted), each a
/// socket the harness's user owns with mode 0600 (exactly `agent.sock` for a
/// registry session without a model, plus `llm.sock` only when the session has one). The ENOENT
/// half of the row is `roles.rs` `rt_fs_10_broker_state_is_enoent_from_every_role`.
pub async fn sockets_are_exactly(container: &str, want: &[&str]) {
    let (code, out) = within(container, "ls -A /run/sallyport").await;
    assert_eq!(code, 0, "{out}");
    let mut names: Vec<&str> = out.lines().collect();
    names.sort_unstable();
    assert_eq!(names, want);
    let (_, modes) = within(container, "stat -c '%F %a %u' /run/sallyport/*.sock").await;
    let mode = format!("socket 600 {}", ids().uid);
    assert_eq!(
        modes.lines().collect::<Vec<_>>(),
        vec![mode.as_str(); want.len()],
        "{modes}"
    );
}

/// The harness's `wget` of `body` as a chat, through the relay.
pub fn wget_chat(body: &Value) -> String {
    format!(
        "wget -q -O - --header 'Content-Type: application/json' --post-data '{body}' \
         http://127.0.0.1:8080/v1/chat/completions"
    )
}

/// Leg: a whole chat and a streamed one are answered to their end, with some text.
pub async fn answers_whole_and_streamed(x: &Lx, s: &SessionInfo) {
    answers_both_ways(x, s, Proof::Text, SHORT).await;
}

/// The same with the token limit `limit`, as `proof` shows.
pub async fn answers_both_ways(x: &Lx, s: &SessionInfo, proof: Proof, limit: u32) {
    assert_answers_with(x, s, proof, limit).await;
    let mut streamed = chat("Say hello.", true);
    streamed["max_tokens"] = json!(limit);
    let got = ask(x, s, &streamed).await;
    assert_status(&got, "200");
    assert!(proof.holds_streamed(&got), "{proof:?}: {got}");
    assert!(got.contains("data: [DONE]\n\n"), "{got}");
}

/// Leg: the engine reads the limit in the member that the broker writes. Control: without a
/// limit so small, it stops by itself or later.
pub async fn stops_at_the_token_limit(x: &Lx, s: &SessionInfo) {
    let mut one = chat("Count from one to one hundred.", false);
    one["max_tokens"] = json!(1);
    let choice = &whole(&ask(x, s, &one).await)["choices"][0];
    assert_eq!(choice["finish_reason"], "length", "{choice}");
}

/// A chat whose prompt is longer than [`CONTEXT`].
pub fn past_the_context(stream: bool) -> Value {
    chat(&"word ".repeat(4 * CONTEXT as usize), stream)
}

/// A chat for an answer in a schema whose type no engine knows.
pub fn unknown_schema(stream: bool) -> Value {
    let mut c = chat("Say hello.", stream);
    let schema = json!({"name": "s", "schema": {"type": "no-such-type"}});
    c["response_format"] = json!({"type": "json_schema", "json_schema": schema});
    c
}

/// Leg: the engine refuses `body`, whole and streamed, with `status`: the harness gets the
/// broker's fixed 502 and the entry the engine's status.
pub async fn refuses(x: &Lx, s: &SessionInfo, body: fn(bool) -> Value, status: u16) {
    for stream in [false, true] {
        let got = ask(x, s, &body(stream)).await;
        assert_status(&got, "502");
        assert!(got.contains(r#""code":"backend-error""#), "{got}");
        let entry = x.events.args("llm.response").unwrap();
        assert_eq!(entry["engine_status"], status, "{entry}");
    }
}

/// When a harness leaves its stream.
#[derive(Clone, Copy, Debug)]
pub enum Leaves {
    /// After [`STAYS`] seconds, whatever it had by then.
    OnTime,
    /// Once it has the stream's first event. An engine on the graphics card can be done with a long
    /// reply before any fixed time is over, so the same reply is shown to last long enough before
    /// ([`outlasts`]).
    Begun,
}

/// Leg: a harness on `image` that leaves in the middle of a long reply, as `leaves` says and
/// through the relay in its own container, frees the engine: the next chat is answered inside
/// `next`, which the rest of the reply must outlast. Controls: the harness had a part of the stream
/// before it left, as `proof` shows; and with [`Leaves::Begun`] the engine is asked for the same
/// words before, and is not done with them `next` after the first event ([`outlasts`]). When its
/// client began and when it had left, on the kernel's clock ([`uptime`]).
pub async fn is_freed_by_a_harness_that_leaves(
    x: &Lx,
    s: &SessionInfo,
    image: ImageRef,
    leaves: Leaves,
    next: Duration,
    proof: Proof,
) -> (f64, f64) {
    let h = harness(x, s, image).await;
    let mut long = chat("Count from one to one thousand, in words.", true);
    let timed = matches!(leaves, Leaves::Begun);
    if timed {
        // The most probable words, as good as the same each time, so that the control speaks for the
        // reply that is left.
        long["temperature"] = json!(0);
    }
    let chat = wget_chat(&long);
    if timed {
        outlasts(h.name(), &chat, next, proof).await;
    }
    // Killed in the middle of the stream.
    let client = match leaves {
        Leaves::OnTime => format!("timeout {STAYS} {chat}"),
        Leaves::Begun => {
            let begun = begun(&chat, "/tmp/stream");
            format!("{begun}; kill $!; wait; cat /tmp/stream")
        }
    };
    let script = format!(
        "echo \"began $(cat /proc/uptime)\"; {client}; echo; echo \"left $(cat /proc/uptime)\""
    );
    let (_, got) = within(h.name(), &script).await;
    assert!(proof.holds_streamed(&got), "{proof:?}: {got}");
    assert!(!got.contains("[DONE]"), "{got}");
    let at = |mark: &str| {
        let line = got.lines().find_map(|l| l.strip_prefix(mark));
        uptime(line.unwrap_or_else(|| panic!("no {mark:?} in {got}")))
    };
    let stamps = (at("began "), at("left "));
    let began = Instant::now();
    assert_answers_with(x, s, proof, SHORT).await;
    assert!(began.elapsed() < next, "{:?}", began.elapsed());
    let entries = x.events.all();
    let mut replies = entries.iter().filter(|(e, _)| e == "llm.response");
    // The control's client left too.
    let clients = if timed { 2 } else { 1 };
    for _ in 0..clients {
        let left = replies.next().unwrap();
        assert_eq!(left.1["peer_gone"], true, "{left:?}");
    }
    x.launcher.stop_role(h).await.unwrap();
    stamps
}

/// The shell's words that start `chat`, its reply going to `file`, and wait for the reply's first
/// event. By a file: the harness's filter refuses to make a fifo. 30 s at most, then the proof fails.
fn begun(chat: &str, file: &str) -> String {
    format!(
        "{chat} >{file} & n=0; \
         until grep -q '^data: .*}}$' {file} || [ $((n += 1)) -gt 300 ]; do sleep 0.1; done"
    )
}

/// Control: the streamed reply to the harness's command `chat` is not over `next` and a second after
/// its first event, and its client still reads it then: neither the engine nor anything between
/// them has ended it. The second is for what the test itself needs from the event to the next chat.
/// Then the client leaves.
async fn outlasts(harness: &str, chat: &str, next: Duration, proof: Proof) {
    let (begun, wait) = (begun(chat, "/tmp/control"), next.as_secs() + 1);
    // Without a first event nothing is timed, and nothing is shown.
    let script = format!(
        "{begun}; grep -q '^data: .*}}$' /tmp/control || exit 1; \
         sleep {wait}; kill $! && echo 'still read'; wait; cat /tmp/control"
    );
    let (_, got) = within(harness, &script).await;
    assert!(proof.holds_streamed(&got), "control: {proof:?}: {got}");
    assert!(
        got.starts_with("still read\n") && !got.contains("[DONE]"),
        "control: the reply was over, or its client had ended, within {next:?} and a second of its \
         first event: {got}"
    );
}

/// The seconds since the host's start in the text of a `/proc/uptime`, which every container
/// reads from the one kernel, in steps of 10 ms.
pub fn uptime(text: &str) -> f64 {
    let first = text.split_whitespace().next();
    first.and_then(|n| n.parse().ok()).expect("an uptime")
}

/// Leg: a chat whose tool schema costs the engine a lot of work ends inside `total`, answered or
/// not; its answer.
pub async fn ends_a_costly_chat(x: &Lx, s: &SessionInfo, total: Duration) -> String {
    let words = json!({"type": "array", "minItems": 1, "maxItems": 2000,
                       "items": {"type": "string", "minLength": 1, "maxLength": 2000}});
    let mut costly = chat("Call the tool.", false);
    costly["tools"] = json!([{"type": "function", "function": {
        "name": "f",
        "parameters": {"type": "object", "description": COSTLY,
                       "properties": {"a": words}, "required": ["a"]},
    }}]);
    let began = Instant::now();
    let got = ask(x, s, &costly).await;
    let took = began.elapsed();
    assert!(took < total + Duration::from_secs(7), "{took:?}: {got}");
    got
}

/// Leg: an engine that is killed between two chats ends its session `model-lost`.
pub async fn is_lost_between_chats(x: &Lx, reg: &Registry, s: &SessionInfo) {
    assert_answers(x, s).await;
    is_lost_after_a_chat(x, reg, s).await;
}

/// The same once its one chat was answered.
pub async fn is_lost_after_a_chat(x: &Lx, reg: &Registry, s: &SessionInfo) {
    let killed = podman(&["kill", &format!("sp-infer-{}", s.id)]);
    assert!(killed.status.success(), "{killed:?}");
    until_ended(x, reg).await;
    let ends = ["exited", "killed"];
    assert_story(x, &["llm.response"], &ends, "model-lost");
}

/// Leg: at its peak, a chat included, the engine has fewer processes and threads than its limit
/// ([`MAX_TASKS`]), so that limit cuts no honest chat. The count is the kernel's own, of the
/// instance's cgroup.
pub async fn stays_below_its_process_limit(x: &Lx, s: &SessionInfo, proof: Proof) {
    answers_both_ways(x, s, proof, SHORT).await;
    let cg = instance_cgroup(x, s).await;
    assert_eq!(cg.number("pids.max"), MAX_TASKS);
    let peak = cg.number("pids.peak");
    assert!((1..MAX_TASKS).contains(&peak), "{peak}");
}

/// The cgroup of a session's instance, as the host sees it.
pub struct Cgroup(PathBuf);

/// The cgroup of the instance of session `s`.
pub async fn instance_cgroup(x: &Lx, s: &SessionInfo) -> Cgroup {
    let inspect = ["inspect", "--format", "{{.State.CgroupPath}}"].map(str::to_owned);
    let instance = [format!("sp-infer-{}", s.id)];
    let path = x.hermetic(&[&inspect[..], &instance].concat()).await;
    let dir = Path::new("/sys/fs/cgroup").join(path.trim().trim_start_matches('/'));
    Cgroup(dir.join("container"))
}

impl Cgroup {
    fn read(&self, file: &str) -> String {
        let text = std::fs::read_to_string(self.0.join(file));
        text.unwrap_or_else(|e| panic!("{file}: {e}"))
    }

    /// The number a file holds.
    pub fn number(&self, file: &str) -> u64 {
        self.read(file).trim().parse().unwrap()
    }

    /// The value of the line `key` of a file of counters.
    #[allow(dead_code)] // Only the stand-in's legs read counters.
    pub fn counter(&self, file: &str, key: &str) -> u64 {
        let text = self.read(file);
        let value = text
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '));
        value
            .unwrap_or_else(|| panic!("{key} in {text}"))
            .parse()
            .unwrap()
    }

    /// How many CPUs its processes used together over the next `span`.
    #[allow(dead_code)] // Only the stand-in's legs measure it.
    pub async fn cpus_over(&self, span: Duration) -> f64 {
        let used = || Duration::from_micros(self.counter("cpu.stat", "usage_usec"));
        // The clock is read outside both readings, so a pause between them never adds to the share.
        let began = Instant::now();
        let from = used();
        tokio::time::sleep(span).await;
        let spent = used() - from;
        spent.as_secs_f64() / began.elapsed().as_secs_f64()
    }
}
