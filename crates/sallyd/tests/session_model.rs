//! A session whose harness is served a model (`Registry::start_with_model`), end to end in
//! containers: the instance runs the stand-in engine (`crates/sally-shim/examples`), and the
//! test is the harness, on the session's `llm.sock`. What a loading, a failing and a lost engine
//! do to the start, the chat and the session, and the entries of each (RT-INF-04, and
//! RT-INF-08's container legs).
//!
//! What the engine answers is the stand-in's: the bundled engine is not run here. No control
//! method starts such a session yet. The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sally_core::manifest::{ByteSize, Cpus};
use sallyd::llm::engine::Limits;
use sallyd::sandbox::{AuditSink, HarnessRequest, UNLOAD_EVENT};
use sallyd::session::{
    LLM_SOCK, ModelStart, Registry, SessionInfo, StartError, StopOutcome, StopReason,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

mod common;
use common::container::*;

/// The longest a test waits for something that follows an event it saw.
const BOUND: Duration = Duration::from_secs(60);

/// Above what the stand-in's `grow` mode takes (256 MiB).
const ROOMY: u64 = 1024 * 1024 * 1024;
/// Below it.
const TIGHT: u64 = 64 * 1024 * 1024;

fn registry(x: &Lx) -> Arc<Registry> {
    x.registry_logged(
        x.events.clone() as Arc<dyn AuditSink>,
        Some(test_image()),
        x.oplog.clone(),
    )
}

/// A model start on the stand-in engine in `mode`.
fn model(x: &Lx, mode: &str) -> ModelStart {
    ModelStart {
        model: x.model(),
        image: engine_image(mode),
        context: 512,
        cpus: Cpus::from_millis(1000),
        memory: Some(ByteSize::from_bytes(ROOMY)),
        limits: Limits::default(),
    }
}

async fn start(x: &Lx, reg: &Arc<Registry>, m: ModelStart) -> Result<SessionInfo, StartError> {
    reg.start_with_model(Arc::new(x.f.validated("")), m).await
}

/// A chat, streamed or whole, whose one message says `text`.
fn chat(text: &str, stream: bool) -> Value {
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
async fn ask(x: &Lx, s: &SessionInfo, body: &Value) -> String {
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

#[track_caller]
fn assert_status(got: &str, status: &str) {
    let line = format!("HTTP/1.1 {status} ");
    assert!(got.starts_with(&line), "{status}: {got}");
}

/// The control of every leg: a whole chat is answered on the same path.
async fn assert_answers(x: &Lx, s: &SessionInfo) {
    let got = ask(x, s, &chat("hi", false)).await;
    assert_status(&got, "200");
    assert!(got.contains(r#""content":"hello""#), "{got}");
}

/// Polls `done` every 50 ms until it holds; fails the test naming `what` after [`BOUND`].
async fn until(x: &Lx, what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + BOUND;
    while !done() {
        x.assert_no_crash();
        assert!(Instant::now() < end, "{what}: {:#?}", x.events.all());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn until_ended(x: &Lx, reg: &Registry) {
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
fn assert_story(x: &Lx, chats: &[&str], unload: &[&str], reason: &str) {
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

/// The containers of session `s` are gone, and another session is served a model: the slot is
/// free and the registry is alive.
async fn assert_the_next_is_served(x: &Lx, reg: &Arc<Registry>, s: &SessionInfo) {
    assert!(!exists(&format!("sp-infer-{}", s.id)));
    assert!(!exists(&s.container));
    let next = start(x, reg, model(x, "valid")).await.unwrap();
    assert_answers(x, &next).await;
    let stopped = reg.stop(&next.id, StopReason::Request).await;
    assert_eq!(stopped, Some(StopOutcome::Stopped));
    x.assert_no_crash();
}

/// RT-INF-04, an engine that exits in the middle of a stream: the harness gets a cut stream, the
/// engine's end is written once with its own reason, before `session.stop` `model-lost`, both
/// containers go, and the next session is served a model. Control: in-test, first, a whole chat
/// answered by the same engine, whose session runs on.
#[test]
fn rt_inf_04_an_engine_that_exits_mid_stream_ends_its_session_model_lost() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "exit")).await.unwrap();
        assert_answers(&x, &s).await;
        assert_eq!(reg.list().len(), 1);
        let got = ask(&x, &s, &chat("hi", true)).await;
        assert_status(&got, "200");
        assert!(got.contains("hello") && !got.contains("[DONE]"), "{got}");
        until_ended(&x, &reg).await;
        let chats = ["llm.response", "llm.response model-lost"];
        assert_story(&x, &chats, &["exited", "killed"], "model-lost");
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// RT-INF-04, an engine killed at its memory limit in the middle of a stream: as one that
/// exits, with the reason `oom`, or `killed` when no reading before its cgroup went counted the
/// kill (PROBE_NOTES, "An inference instance's end"). Control: in-test, first, the same engine
/// takes the same memory under a limit above it, and its stream is whole.
#[test]
fn rt_inf_04_an_engine_killed_at_its_memory_limit_ends_its_session_model_lost() {
    rt().block_on(async {
        let control = Lx::new();
        let reg = registry(&control);
        let s = start(&control, &reg, model(&control, "grow"))
            .await
            .unwrap();
        let got = ask(&control, &s, &chat("hi", true)).await;
        assert!(got.contains("[DONE]"), "{got}");
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        assert_story(&control, &["llm.response"], &["stopped"], "request");

        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "grow");
        m.memory = Some(ByteSize::from_bytes(TIGHT));
        let s = start(&x, &reg, m).await.unwrap();
        let got = ask(&x, &s, &chat("hi", true)).await;
        assert_status(&got, "200");
        assert!(got.contains("hello") && !got.contains("[DONE]"), "{got}");
        until_ended(&x, &reg).await;
        let chats = ["llm.response model-lost"];
        assert_story(&x, &chats, &["oom", "killed"], "model-lost");
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// RT-INF-04, an engine that ends while no chat is with it: its session does not run on without
/// a model. Control: in-test, first, a chat it answers.
#[test]
fn rt_inf_04_an_engine_that_ends_between_chats_ends_its_session_model_lost() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "valid")).await.unwrap();
        assert_answers(&x, &s).await;
        let killed = podman(&["kill", &format!("sp-infer-{}", s.id)]);
        assert!(killed.status.success(), "{killed:?}");
        until_ended(&x, &reg).await;
        let ends = ["exited", "killed"];
        assert_story(&x, &["llm.response"], &ends, "model-lost");
    });
}

/// RT-INF-08, a loading engine in a container: it answers 503 for a while and then 200. The
/// start waits for it, and the first chat is answered. `session.start` names the model by its
/// digest, and so does the listing.
#[test]
fn rt_inf_08_a_start_waits_for_a_loading_engine() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let m = model(&x, "loading");
        let digest = m.model.entry().digest().as_hex().to_owned();
        let named = json!({"kind": "library", "driven": false, "sha256": digest});
        let began = Instant::now();
        let s = start(&x, &reg, m).await.unwrap();
        // Four 503s with a pause of 250 ms after each.
        assert!(began.elapsed() >= Duration::from_secs(1));
        assert_eq!(x.events.args("session.start").unwrap()["model"], named);
        assert_eq!(json!(reg.list()[0].model), named);
        assert_answers(&x, &s).await;
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        assert_story(&x, &["llm.response"], &["stopped"], "request");
    });
}

/// RT-INF-08, an engine that is never ready: the start fails inside its limit, the engine's end
/// says `deadline`, and the session ends `start-failed`, before the caller is answered. Control:
/// `rt_inf_08_a_start_waits_for_a_loading_engine`, on the same path.
#[test]
fn rt_inf_08_an_engine_that_is_never_ready_fails_the_start() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "never");
        m.limits.ready = Duration::from_secs(2);
        let e = start(&x, &reg, m).await.unwrap_err();
        assert!(matches!(e, StartError::Engine(_)), "{e}");
        assert!(reg.list().is_empty(), "ended before the answer");
        assert_story(&x, &[], &["deadline"], "start-failed");
        let next = start(&x, &reg, model(&x, "valid")).await.unwrap();
        assert_answers(&x, &next).await;
        reg.stop(&next.id, StopReason::Request).await;
    });
}

/// A stop reaches a start whose engine is still waited for: the session ends for the stop's own
/// reason, long before the wait's limit, and the start is told. So does a shutdown, which does
/// not wait for the start.
#[test]
fn a_session_is_stopped_while_its_engine_is_waited_for() {
    rt().block_on(async {
        for reason in [StopReason::Request, StopReason::Shutdown] {
            let x = Lx::new();
            let reg = registry(&x);
            let begun = tokio::spawn({
                let (reg, m) = (Arc::clone(&reg), model(&x, "never"));
                let validated = Arc::new(x.f.validated(""));
                async move { reg.start_with_model(validated, m).await }
            });
            // The engine runs, and is asked.
            until(&x, "the instance", || {
                let all = x.events.all();
                let launch = all.iter().filter(|(e, _)| e == "sandbox.launch");
                launch.count() == 2 && !reg.list().is_empty()
            })
            .await;
            let id = reg.list()[0].id.clone();
            let asked = ["test", "-e", "/tmp/asked"];
            let instance = format!("sp-infer-{id}");
            until(&x, "the engine", || exec_in(&instance, &asked).0 == 0).await;
            if reason == StopReason::Shutdown {
                assert_eq!(reg.shutdown().await, Vec::<String>::new());
            } else {
                let stopped = reg.stop(&id, reason).await;
                assert_eq!(stopped, Some(StopOutcome::Stopped));
            }
            let e = begun.await.unwrap().unwrap_err();
            assert!(matches!(e, StartError::Stopped), "{e}");
            assert_story(&x, &[], &["stopped"], reason.as_str());
        }
    });
}

/// RT-INF-08, an engine that closes its connection in the middle of a stream and runs on: the
/// harness gets a cut stream, the engine's own end is waited for and does not come, and the
/// session ends `model-lost` with the engine's end `malformed`. Control: in-test, first, a whole
/// chat answered by the same engine, whose session runs on.
#[test]
fn rt_inf_08_an_engine_that_cuts_its_stream_and_runs_on_is_lost() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "early")).await.unwrap();
        assert_answers(&x, &s).await;
        assert_eq!(reg.list().len(), 1);
        let got = ask(&x, &s, &chat("hi", true)).await;
        assert_status(&got, "200");
        assert!(got.contains("hello") && !got.contains("[DONE]"), "{got}");
        until_ended(&x, &reg).await;
        let chats = ["llm.response", "llm.response model-lost"];
        assert_story(&x, &chats, &["malformed"], "model-lost");
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// RT-INF-08, an engine that works for ever on what a tool's schema holds: the chat's total limit
/// passes, the session ends `model-lost` with the engine's end `deadline`, and the next session
/// is served a model. Control: in-test, first, a chat without that text is answered.
#[test]
fn rt_inf_08_an_engine_that_spins_is_lost_at_the_total_limit() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "spin");
        m.limits.total = Duration::from_secs(3);
        let s = start(&x, &reg, m).await.unwrap();
        assert_answers(&x, &s).await;
        let mut spin = chat("hi", false);
        spin["tools"] = json!([{"type": "function", "function": {
            "name": "f",
            "parameters": {"type": "object", "description": "spin-on-this"},
        }}]);
        let began = Instant::now();
        let got = ask(&x, &s, &spin).await;
        assert_status(&got, "502");
        assert!(began.elapsed() < Duration::from_secs(10));
        until_ended(&x, &reg).await;
        let chats = ["llm.response", "llm.response model-lost"];
        assert_story(&x, &chats, &["deadline"], "model-lost");
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// RT-INF-08, an engine that refuses a chat with a status of its own (stand-in: a prompt past
/// the context is a 400, a schema it does not know a 500): the harness gets the broker's fixed
/// 502 and none of the engine's bytes, and the session runs on. Control: the engine answers its
/// readiness route with 200, so the start succeeds.
#[test]
fn rt_inf_08_a_chat_the_engine_refuses_leaves_the_session_running() {
    rt().block_on(async {
        for status in [400, 500] {
            let x = Lx::new();
            let reg = registry(&x);
            let s = start(&x, &reg, model(&x, &status.to_string()))
                .await
                .unwrap();
            for stream in [false, true] {
                let got = ask(&x, &s, &chat("hi", stream)).await;
                assert_status(&got, "502");
                assert!(!got.contains("stand-in"), "{got}");
                let entry = x.events.args("llm.response").unwrap();
                assert_eq!(entry["engine_status"], status, "{entry}");
            }
            let stopped = reg.stop(&s.id, StopReason::Request).await;
            assert_eq!(stopped, Some(StopOutcome::Stopped));
            let refused = ["llm.response engine-error"; 2];
            assert_story(&x, &refused, &["stopped"], "request");
        }
    });
}

/// RT-INF-08, a harness that leaves in the middle of a reply, through the real relay in its own
/// container: the relay can only pass the close on as a half-close, and the chat ends all the
/// same. The stand-in serves one connection at a time and says nothing more, so no failed write
/// tells of the close; it answers the next chat at once: it saw its connection end. Control:
/// in-test, the bytes of the stream that the harness got before it left.
#[test]
fn rt_inf_08_a_harness_that_leaves_through_the_relay_frees_the_engine() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "silent");
        // Far past the harness's leaving: were that not seen, the engine would be lost here.
        m.limits.gap = Duration::from_secs(20);
        let s = start(&x, &reg, m).await.unwrap();
        let request = HarnessRequest {
            paths: x.session_paths(&s.id),
            manifest: Arc::new(x.f.load("")),
            default_image: Some(test_image()),
        };
        let h = x.launcher.launch_harness(request).await.unwrap();
        let name = h.name().to_owned();
        let body = chat("hi", true).to_string();
        // `wget` is killed after 5 s, in the middle of the stream.
        let script = format!(
            "until {}; do sleep 0.1; done; timeout 5 wget -q -O - --header \
             'Content-Type: application/json' --post-data '{body}' \
             http://127.0.0.1:8080/v1/chat/completions; echo; echo left",
            listening(8080)
        );
        let (_, got) = tokio::task::spawn_blocking(move || exec_in(&name, &["sh", "-c", &script]))
            .await
            .unwrap();
        assert!(got.contains("hello") && got.contains("left"), "{got}");
        let began = Instant::now();
        assert_answers(&x, &s).await;
        // The close and that chat, long before the gap would have ended the first.
        assert!(began.elapsed() < Duration::from_secs(10));
        let first = x.events.all();
        let first = first.iter().find(|(e, _)| e == "llm.response").unwrap();
        assert_eq!(first.1["peer_gone"], true, "{first:?}");
        x.launcher.stop_role(h).await.unwrap();
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}
