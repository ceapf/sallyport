//! Sessions started with a harness (`ModelStart::harness`), end to end in containers: when its
//! sockets and its container come, how a start that fails or has to end leaves nothing of it, and
//! what it is answered on the session's own `llm.sock`.
//!
//! The engine is the stand-in (`crates/sally-shim/examples`), the harness the test image, whose
//! command idles; two bodies run on the built harness image too, in the image job. A harness from
//! a `sessions.create` is in `tests/control/library_chat.rs`, and the harness's end in
//! `tests/harness_end.rs`. The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sally_core::manifest::Cpus;
use sally_core::model::fit::EngineSize;
use sallyd::llm::engine::Limits;
use sallyd::llm::scripted::Script;
use sallyd::llm::server::{BURST, RATE};
use sallyd::sandbox::{EngineKind, HARNESS_EXIT_EVENT, ImageRef};
use sallyd::session::taking::OUT_SOCK;
use sallyd::session::{
    AGENT_SOCK, ChatSource, ClientLeft, HarnessStart, LLM_SOCK, ModelStart, Registry, SessionInfo,
    StartError, StopOutcome, StopReason,
};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

mod common;
use common::built::client_image;
use common::container::*;
use common::served::*;

/// The shortest `runtime.timeout` a manifest can set.
const TIMEOUT: Duration = Duration::from_secs(60);
/// How long the engine's launch is held in a test whose session runs out of time later on. The rest
/// of [`TIMEOUT`] is for the launches that follow, on a busy machine too; and what is left of it
/// then, with the session's stop, is within [`BOUND`].
const LATE: Duration = Duration::from_secs(30);
/// How long a start that must not be answered yet gets to be.
const EARLY: Duration = Duration::from_secs(1);
/// The same for a launch that outlasts the stop's own wait for it: that wait, 30 s (`INSTANCE_WAIT`
/// in `session/instance.rs`), and 5 s more.
const OUTLASTS: Duration = Duration::from_secs(35);

/// The model of a session on the stand-in engine in `mode`, with a harness.
fn model(x: &Lx, mode: &str) -> ModelStart {
    ModelStart {
        model: x.model(),
        image: as_engine(engine_image(mode)),
        kind: EngineKind::Processor,
        size: EngineSize {
            context: CONTEXT,
            memory: 1 << 30,
        },
        cpus: Cpus::from_millis(1000),
        limits: Limits::default(),
        harness: Some(HarnessStart::of(common::task()).0),
        recording: None,
    }
}

/// Stops session `id` at a request.
async fn stop(reg: &Arc<Registry>, id: &str) {
    let stopped = reg.stop(id, StopReason::Request).await;
    assert_eq!(stopped, Some(StopOutcome::Stopped));
}

/// The container of session `id`'s harness.
fn harness_of(id: &str) -> String {
    format!("sp-h-{id}")
}

/// The names in the socket folder of session `id`'s harness, sorted.
fn sockets(x: &Lx, id: &str) -> Vec<String> {
    let dir = std::fs::read_dir(x.session_paths(id).harness_sockets()).unwrap();
    let mut names: Vec<String> = dir
        .map(|d| d.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort_unstable();
    names
}

/// Every entry, a container's with its role.
fn story(x: &Lx) -> Vec<String> {
    let all = x.events.all().into_iter();
    all.map(|(e, a)| match a["role"].as_str() {
        Some(role) if e.starts_with("sandbox.") => format!("{e} {role}"),
        _ => e,
    })
    .collect()
}

fn count(x: &Lx, what: &str) -> usize {
    story(x).iter().filter(|e| *e == what).count()
}

type Begun = JoinHandle<Result<SessionInfo, StartError>>;

/// A start with the engine in `mode` and a harness, in a task of its own, and its client's signal.
fn begin(x: &Lx, reg: &Arc<Registry>, mode: &str, manifest: &str) -> (ClientLeft, Begun) {
    let left = ClientLeft::default();
    let source = ChatSource::Model(Box::new(model(x, mode)));
    let validated = Arc::new(x.f.validated(manifest));
    let (reg, told) = (Arc::clone(reg), left.clone());
    let begun = tokio::spawn(async move { reg.start_watched(validated, source, told).await });
    (left, begun)
}

/// A manifest whose session has the shortest time.
const SHORT: &str = "runtime:\n  memory: 1GiB\n  timeout: 1m\n";

/// What ends a start from outside, but for its time.
#[derive(Debug, Clone, Copy)]
enum End {
    /// Its client leaves.
    Left,
    /// A stop by id.
    Request,
    /// `sallyd` stops.
    Shutdown,
}

const ENDS: [End; 3] = [End::Left, End::Request, End::Shutdown];

impl End {
    fn reason(self) -> StopReason {
        match self {
            Self::Left => StopReason::Disconnect,
            Self::Request => StopReason::Request,
            Self::Shutdown => StopReason::Shutdown,
        }
    }

    /// Ends session `id`, whose start is still under way.
    async fn comes(self, reg: Arc<Registry>, id: String, left: ClientLeft) {
        match self {
            Self::Left => left.tell(),
            Self::Request => stop(&reg, &id).await,
            Self::Shutdown => assert_eq!(reg.shutdown().await, Vec::<String>::new()),
        }
    }
}

/// How far a start that has to end came with its harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Came {
    /// No launch of it began, and none was refused.
    Unlaunched,
    /// Its launch was refused after its entry, and it never ran.
    Refused,
    /// Its launch was refused because the session was stopping, before its entry or after it, and
    /// it never ran ([`came_late`]).
    Late,
    /// It ran, was taken by no supervisor, and was stopped.
    Started,
}

/// The start `begun` was answered as one that `reason` ended, nothing of its session is left, and
/// its log ends with one `session.stop` and one `session.closed` of that reason. Its harness came
/// as far as `came`.
async fn assert_ended(x: &Lx, reg: &Arc<Registry>, begun: Begun, reason: StopReason, came: Came) {
    let answer = tokio::time::timeout(BOUND, begun).await;
    let e = answer.expect("answered").unwrap().unwrap_err();
    match &e {
        StartError::Left { stop, .. } => {
            assert_eq!(reason, StopReason::Disconnect);
            assert_eq!(*stop, StopOutcome::Stopped);
        }
        StartError::Stopped { .. } => assert_ne!(reason, StopReason::Disconnect),
        StartError::Launch(_) => {
            assert!(
                matches!(came, Came::Refused | Came::Late),
                "{reason:?}: {e}"
            );
        }
        _ => panic!("{reason:?}: {e:?}"),
    }
    assert_nothing_left(x, reg, reason, came);
}

/// What [`assert_ended`] says of the session and its log, whatever its start was answered.
fn assert_nothing_left(x: &Lx, reg: &Arc<Registry>, reason: StopReason, came: Came) {
    assert!(reg.list().is_empty() && !x.listed(), "{reason:?}");
    let all = story(x);
    for event in ["session.stop", "session.closed"] {
        assert_eq!(count(x, event), 1, "{reason:?}: {all:#?}");
        let args = x.events.args(event).unwrap();
        assert_eq!(args["reason"], reason.as_str(), "{event}");
    }
    assert_eq!(all.last().unwrap(), "session.closed", "{reason:?}");
    let launches = count(x, "sandbox.launch harness");
    let expected = match came {
        Came::Unlaunched => 0..=0,
        Came::Late => 0..=1,
        Came::Refused | Came::Started => 1..=1,
    };
    assert!(expected.contains(&launches), "{reason:?}: {all:#?}");
    let refusals = all.iter().filter(|e| e.starts_with("sandbox.refuse"));
    let refused = usize::from(matches!(came, Came::Refused | Came::Late));
    assert_eq!(refusals.count(), refused, "{reason:?}: {all:#?}");
    if came == Came::Late {
        let why = x.events.args("sandbox.refuse").unwrap();
        assert_eq!(why["reason"], "no-session", "{reason:?}: {why}");
    }
    let ran = usize::from(came == Came::Started);
    assert_eq!(count(x, HARNESS_EXIT_EVENT), ran, "{reason:?}: {all:#?}");
    if let Some(exit) = x.events.args(HARNESS_EXIT_EVENT) {
        assert_eq!(exit["reason"], "stopped", "{reason:?}");
    }
    x.assert_no_crash();
}

/// Control: the start that a test ends, left alone, launches the session's harness.
async fn assert_left_alone_it_launches(x: &Lx, reg: &Arc<Registry>) {
    let s = begin(x, reg, "valid", "").1.await.unwrap().unwrap();
    assert!(exists(&harness_of(&s.id)), "control: no harness");
    assert_eq!(count(x, "sandbox.launch harness"), 1, "control");
    stop(reg, &s.id).await;
}

/// The one session `reg` lists, once its instance's `n`-th launch entry is written.
async fn with_its_instance(x: &Lx, reg: &Arc<Registry>, n: usize) -> String {
    until(x, "the instance", || {
        count(x, "sandbox.launch inference") == n && !reg.list().is_empty()
    })
    .await;
    reg.list()[0].id.clone()
}

/// Whether the end of the start `begun` came after its last look before the harness's launch, so
/// that a launch began and was refused, with no harness running. [`seen_at_once`] cannot rule that
/// out: when the supervisor is woken for something else in the turn in which the sockets are
/// bound, it reads their message before the end is told. Such a try is held to all of
/// [`assert_ended`], as [`Came::Late`], and the test then tries again, at most [`TRIES`] times:
/// without the look nearly every try goes this way, and the last one fails.
async fn came_late(x: &Lx, begun: &Begun, tries: usize) -> bool {
    until(x, "the start's answer", || begun.is_finished()).await;
    let late = count(x, "sandbox.refuse harness") == 1;
    if late {
        eprintln!("try {}: the end came after the last look", tries + 1);
    }
    late && tries < TRIES
}

/// How often a test tries again after an end that [`came_late`].
const TRIES: usize = 4;

/// Resolves in the turn after the one in which `path` came to be: whoever made it has then only
/// got as far as its next wait. For the current-thread runtime of these tests, from a task of its
/// own.
async fn seen_at_once(path: PathBuf) {
    std::future::poll_fn(|cx| {
        if path.exists() {
            return std::task::Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    })
    .await;
}

/// A podman whose `create` of a harness (not of its probe) waits after the real one while
/// `<at>/park` exists (`<at>/parked` says that it began to), and then fails while `<at>/fail`
/// does. The `start` after such a `create`, so the harness's, waits likewise after the real one
/// while `<at>/late` exists. Every `start` is a line of `<at>/starts`. Otherwise the real one.
fn harness_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nv=; skip=\nfor a; do\n\
             if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
             done\n\
             [ \"$v\" = start ] && echo start >> '{at}/starts'\n\
             case \"$v $*\" in create*\" sp-h-\"*)\n\
             '{real}' \"$@\" || exit $?\n\
             [ -e '{at}/park' ] && : > '{at}/parked'\n\
             while [ -e '{at}/park' ]; do sleep 0.1; done\n\
             [ -e '{at}/fail' ] && exit 125\n\
             : > '{at}/created'\n\
             exit 0 ;;\n\
             esac\n\
             if [ \"$v\" = start ] && [ -e '{at}/created' ] && [ -e '{at}/late' ]; then\n\
             '{real}' \"$@\" || exit $?\n\
             : > '{at}/parked'\n\
             while [ -e '{at}/late' ]; do sleep 0.1; done\n\
             exit 0\n\
             fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// A folder for a [`harness_podman`]'s files, removed with the guard.
fn podman_files(tag: &str) -> (PathBuf, RemoveOnDrop) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("session-harness-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    (dir.clone(), RemoveOnDrop(dir))
}

/// RT-FS-10 and RT-AUD-03, a session started with a harness: the start is answered with the
/// harness running, which finds its three sockets and has a chat answered through its relay.
/// `session.start` says that it has one. Its stop takes the three containers in their order. The
/// host has no door to its model. Control: in-test, the same start without a harness has neither
/// container nor mark, and has the door.
#[test]
fn rt_fs_10_a_session_started_with_a_harness_serves_it_three_sockets() {
    const WHOLE: &[&str] = &[
        "sandbox.launch workspace",
        "session.start",
        "infer.load",
        "sandbox.launch inference",
        "sandbox.launch harness",
        "llm.request",
        "llm.response",
        "harness.exit",
        "infer.unload",
        "session.stop",
        "sandbox.stop harness",
        "sandbox.stop inference",
        "sandbox.stop workspace",
        "session.closed",
    ];
    rt().block_on(async {
        let control = Lx::new();
        let reg = registry(&control);
        let mut m = model(&control, "valid");
        m.harness = None;
        let s = start(&control, &reg, m).await.unwrap();
        assert!(!exists(&harness_of(&s.id)), "control");
        assert!(!reg.has_harness(&s.id) && reg.chat(&s.id).is_some());
        let begun = control.events.args("session.start").unwrap();
        assert!(begun.get("harness").is_none(), "control: {begun}");
        stop(&reg, &s.id).await;

        let x = Lx::new();
        let reg = registry(&x);
        let (s, h) = asking(&x, &reg).await;
        let begun = x.events.args("session.start").unwrap();
        assert_eq!(begun["harness"], json!(true), "{begun}");
        assert!(reg.has_harness(&s.id) && reg.chat(&s.id).is_none());
        sockets_are_exactly(&h, &[AGENT_SOCK, LLM_SOCK, OUT_SOCK]).await;
        let (code, out) = within(&h, &wget_chat(&chat("hi", false))).await;
        assert!(code == 0 && out.contains(r#""content":"hello""#), "{out}");
        until(&x, "the chat's end", || count(&x, "llm.response") == 1).await;
        stop(&reg, &s.id).await;
        assert_eq!(story(&x), WHOLE);
        assert_eq!(x.events.args("harness.exit").unwrap()["reason"], "stopped");
        assert!(!x.listed());
        x.assert_no_crash();
    });
}

/// RT-FS-10, a session whose engine is still waited for: its harness's folder is empty, so nobody
/// is served a call or a chat before both can be. Control: in-test, first, once its engine is
/// ready the folder has both sockets, and the harness's `out.sock`.
#[test]
fn rt_fs_10_no_socket_is_there_while_the_engine_is_waited_for() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "valid")).await.unwrap();
        let three = [AGENT_SOCK, LLM_SOCK, OUT_SOCK];
        assert_eq!(sockets(&x, &s.id), three, "control");
        stop(&reg, &s.id).await;

        for harness in [true, false] {
            let n = count(&x, "sandbox.launch inference") + 1;
            let mut m = model(&x, "never");
            m.harness = m.harness.filter(|_| harness);
            let v = Arc::new(x.f.validated(""));
            let begun = tokio::spawn({
                let reg = Arc::clone(&reg);
                async move { reg.start_with_model(v, m).await }
            });
            let id = with_its_instance(&x, &reg, n).await;
            let instance = format!("sp-infer-{id}");
            let asked = ["test", "-e", "/tmp/asked"];
            until(&x, "the engine", || exec_in(&instance, &asked).0 == 0).await;
            assert_eq!(sockets(&x, &id), Vec::<String>::new(), "{harness}");
            stop(&reg, &id).await;
            assert!(begun.await.unwrap().is_err());
        }
    });
}

/// RT-AUD-03, a start whose `agent.sock`, `llm.sock`, `out.sock` and harness fail in turn: the log
/// of each is one whole sequence with `session.closed` last, the reason is `start-failed`, and
/// nothing of the session is left. No harness is launched where a socket failed. A harness fails
/// at its `create`, or is gone when its launch first looks at it: refused `not-running`, with no
/// `harness.exit`. Controls: in-test, first, the same start, nothing failing, launches its harness;
/// the one that is gone was there after its `start`.
#[test]
fn rt_aud_03_a_start_that_fails_at_a_socket_or_its_harness_is_one_sequence() {
    const HEAD: [&str; 4] = [
        "sandbox.launch workspace",
        "session.start",
        "infer.load",
        "sandbox.launch inference",
    ];
    const TAIL: [&str; 5] = [
        "infer.unload",
        "session.stop",
        "sandbox.stop inference",
        "sandbox.stop workspace",
        "session.closed",
    ];
    rt().block_on(async {
        for step in ["none", AGENT_SOCK, LLM_SOCK, OUT_SOCK, "harness", "gone"] {
            let (dir, _cleanup) = podman_files(&format!("fails-{step}"));
            let x = Lx::with_podman(|real| harness_podman(&dir, real));
            let reg = registry(&x);
            if step == "none" {
                assert_left_alone_it_launches(&x, &reg).await;
                continue;
            }
            match step {
                "harness" => std::fs::write(dir.join("fail"), b"").unwrap(),
                "gone" => std::fs::write(dir.join("late"), b"").unwrap(),
                _ => {}
            }
            let held = x.events.held(&["infer.load"]);
            let (_left, begun) = begin(&x, &reg, "valid", "");
            x.events.until_parked("infer.load", 1).await;
            let id = reg.list()[0].id.clone();
            if !["harness", "gone"].contains(&step) {
                let folder = x.session_paths(&id).harness_sockets();
                std::fs::write(folder.join(step), b"").unwrap();
            }
            drop(held);
            if step == "gone" {
                let harness = harness_of(&id);
                until(&x, "the held start", || dir.join("parked").exists()).await;
                assert!(exists(&harness), "control: it was started");
                assert!(podman(&["kill", &harness]).status.success());
                until(&x, "the harness's end", || !exists(&harness)).await;
                std::fs::remove_file(dir.join("late")).unwrap();
            }
            let e = begun.await.unwrap().unwrap_err();
            let of_the_harness: &[&str] = match (step, &e) {
                (AGENT_SOCK, StartError::Socket { .. })
                | (LLM_SOCK, StartError::ModelSocket { .. })
                | (OUT_SOCK, StartError::Output { .. }) => &[],
                ("harness", StartError::Launch(_)) => {
                    let refused = x.events.args("sandbox.refuse").unwrap();
                    assert_eq!(refused["reason"], "podman", "{refused}");
                    assert_eq!(refused["cleanup"], "removed", "{refused}");
                    &["sandbox.launch harness", "sandbox.refuse harness"]
                }
                ("gone", StartError::Launch(_)) => {
                    let refused = x.events.args("sandbox.refuse").unwrap();
                    assert_eq!(refused["reason"], "not-running", "{refused}");
                    &["sandbox.launch harness", "sandbox.refuse harness"]
                }
                _ => panic!("{step}: {e:?}"),
            };
            assert!(reg.list().is_empty() && !x.listed(), "{step}");
            let whole = [&HEAD[..], of_the_harness, &TAIL[..]].concat();
            assert_eq!(story(&x), whole, "{step}");
            for event in ["session.stop", "session.closed"] {
                let args = x.events.args(event).unwrap();
                assert_eq!(args["reason"], "start-failed", "{step}: {event}");
            }
            x.assert_no_crash();
        }
    });
}

/// RT-AG-08b, a start ended while its engine is waited for, by its client that leaves, by a stop
/// and by `sallyd`'s stop: no harness is launched, and none is refused. Control: in-test, first,
/// the same start, left alone, launches it.
#[test]
fn rt_ag_08b_a_start_ended_while_its_engine_is_waited_for_launches_no_harness() {
    rt().block_on(async {
        let control = Lx::new();
        assert_left_alone_it_launches(&control, &registry(&control)).await;
        for end in ENDS {
            let x = Lx::new();
            let reg = registry(&x);
            let (left, begun) = begin(&x, &reg, "never", "");
            let id = with_its_instance(&x, &reg, 1).await;
            let instance = format!("sp-infer-{id}");
            let asked = ["test", "-e", "/tmp/asked"];
            until(&x, "the engine", || exec_in(&instance, &asked).0 == 0).await;
            end.comes(Arc::clone(&reg), id, left).await;
            assert_ended(&x, &reg, begun, end.reason(), Came::Unlaunched).await;
        }
    });
}

/// RT-AG-08b, a start ended once its sockets are bound and before its harness's launch, by its
/// client that leaves, by a stop and by `sallyd`'s stop: no harness is launched, and none is
/// refused, so the start did not ask for one. Control: in-test, first, the same start, left alone,
/// launches it.
#[test]
fn rt_ag_08b_a_start_ended_after_its_sockets_are_bound_launches_no_harness() {
    rt().block_on(async {
        let control = Lx::new();
        assert_left_alone_it_launches(&control, &registry(&control)).await;
        let mut ends = ENDS.map(|end| (end, 0)).to_vec();
        while let Some((end, tries)) = ends.pop() {
            let x = Lx::new();
            let reg = registry(&x);
            let held = x.events.held(&["infer.load"]);
            let (left, begun) = begin(&x, &reg, "valid", "");
            x.events.until_parked("infer.load", 1).await;
            let id = reg.list()[0].id.clone();
            let bound = x.session_paths(&id).harness_sockets().join(LLM_SOCK);
            let ending = tokio::spawn({
                let reg = Arc::clone(&reg);
                async move {
                    seen_at_once(bound).await;
                    end.comes(reg, id, left).await;
                }
            });
            drop(held);
            let late = came_late(&x, &begun, tries).await;
            let came = if late { Came::Late } else { Came::Unlaunched };
            assert_ended(&x, &reg, begun, end.reason(), came).await;
            ending.await.unwrap();
            if late {
                ends.push((end, tries + 1));
            }
        }
    });
}

/// RT-AG-08b, a start ended while its harness's `podman create` is held, by its client that leaves,
/// by a stop and by `sallyd`'s stop: it is not answered before that launch ended, the harness is
/// not started, its refusal is written before `session.closed`, and no container is left. Control:
/// in-test, first, the same start, left alone, launches it.
#[test]
fn rt_ag_08b_a_start_ended_during_its_harnesss_launch_leaves_none() {
    rt().block_on(async {
        let control = Lx::new();
        assert_left_alone_it_launches(&control, &registry(&control)).await;
        for end in ENDS {
            let (dir, _cleanup) = podman_files(&format!("held-{end:?}"));
            let x = Lx::with_podman(|real| harness_podman(&dir, real));
            let reg = registry(&x);
            std::fs::write(dir.join("park"), b"").unwrap();
            let (left, mut begun) = begin(&x, &reg, "valid", "");
            until(&x, "the held create", || dir.join("parked").exists()).await;
            let id = reg.list()[0].id.clone();
            let ending = tokio::spawn(end.comes(Arc::clone(&reg), id, left));
            until(&x, "session.stop", || count(&x, "session.stop") == 1).await;
            let early = tokio::time::timeout(EARLY, &mut begun).await;
            assert!(early.is_err(), "{end:?}: answered during the launch");
            std::fs::remove_file(dir.join("park")).unwrap();
            assert_ended(&x, &reg, begun, end.reason(), Came::Refused).await;
            ending.await.unwrap();
            // The workspace's and the instance's.
            let starts = std::fs::read_to_string(dir.join("starts")).unwrap();
            assert_eq!(starts.lines().count(), 2, "{end:?}");
        }
    });
}

/// RT-AG-08b, a start whose client leaves while its harness's `podman create` is held, for longer
/// than the session's stop waits for that launch: it is still not answered before the launch ended,
/// and says then what the stop had not confirmed gone. The session ends by itself after that: the
/// harness is never started, no container is left, and `session.closed` comes last. Control:
/// in-test, first, the same start, left alone, launches it. By hand, with the start dropped at the
/// client's leaving instead of waited for, it is answered while the create is held.
#[test]
fn rt_ag_08b_a_start_whose_harness_create_outlasts_the_stops_wait_leaves_none() {
    rt().block_on(async {
        let control = Lx::new();
        assert_left_alone_it_launches(&control, &registry(&control)).await;
        let (dir, _cleanup) = podman_files("outlasts");
        let x = Lx::with_podman(|real| harness_podman(&dir, real));
        let reg = registry(&x);
        std::fs::write(dir.join("park"), b"").unwrap();
        let (left, mut begun) = begin(&x, &reg, "valid", "");
        until(&x, "the held create", || dir.join("parked").exists()).await;
        left.tell();
        until(&x, "session.stop", || count(&x, "session.stop") == 1).await;
        let early = tokio::time::timeout(OUTLASTS, &mut begun).await;
        assert!(early.is_err(), "answered during the launch");
        let harness = harness_of(&reg.list()[0].id);
        std::fs::remove_file(dir.join("park")).unwrap();
        let answer = tokio::time::timeout(BOUND, begun).await;
        let e = answer.expect("answered").unwrap().unwrap_err();
        let StartError::Left { stop, .. } = &e else {
            panic!("{e:?}");
        };
        let StopOutcome::Failed(why) = stop else {
            panic!("the stop did not give up its wait: {stop:?}");
        };
        assert!(why.contains(&harness), "{why}");
        until(&x, "the session's end", || reg.list().is_empty()).await;
        assert_nothing_left(&x, &reg, StopReason::Disconnect, Came::Refused);
        // The workspace's and the instance's.
        let starts = std::fs::read_to_string(dir.join("starts")).unwrap();
        assert_eq!(starts.lines().count(), 2);
    });
}

/// RT-AG-08b, a start ended while its harness's `podman start` is held after the harness began to
/// run, by its client that leaves, by a stop and by `sallyd`'s stop: it is not answered before that
/// launch ended, its supervisor takes the harness no more, and the harness is stopped, with its one
/// `harness.exit` before `session.closed`. Control: in-test, first, the same start, left alone,
/// keeps its harness. By hand, with the refused attach taken for a success, no leg fails: the start
/// finds its output's task ended and stops the harness all the same.
#[test]
fn rt_ag_08b_a_start_ended_once_its_harness_runs_stops_it() {
    rt().block_on(async {
        let control = Lx::new();
        assert_left_alone_it_launches(&control, &registry(&control)).await;
        for end in ENDS {
            let (dir, _cleanup) = podman_files(&format!("late-{end:?}"));
            let x = Lx::with_podman(|real| harness_podman(&dir, real));
            let reg = registry(&x);
            std::fs::write(dir.join("late"), b"").unwrap();
            let (left, mut begun) = begin(&x, &reg, "valid", "");
            until(&x, "the held start", || dir.join("parked").exists()).await;
            let id = reg.list()[0].id.clone();
            assert!(exists(&harness_of(&id)), "{end:?}");
            let ending = tokio::spawn(end.comes(Arc::clone(&reg), id, left));
            until(&x, "session.stop", || count(&x, "session.stop") == 1).await;
            let early = tokio::time::timeout(EARLY, &mut begun).await;
            assert!(early.is_err(), "{end:?}: answered during the launch");
            std::fs::remove_file(dir.join("late")).unwrap();
            assert_ended(&x, &reg, begun, end.reason(), Came::Started).await;
            ending.await.unwrap();
        }
    });
}

/// RT-AG-09, a start whose session runs out of time while its engine is waited for: it ends
/// `timeout`, and no harness is launched. Control:
/// `rt_ag_09_a_harness_runs_until_its_session_is_out_of_time`.
#[test]
fn rt_ag_09_a_start_out_of_time_while_its_engine_is_waited_for_launches_no_harness() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let began = Instant::now();
        let (_left, mut begun) = begin(&x, &reg, "never", SHORT);
        let early = tokio::time::timeout(TIMEOUT, &mut begun).await;
        assert!(early.is_err(), "ended after {:?}", began.elapsed());
        assert_ended(&x, &reg, begun, StopReason::Timeout, Came::Unlaunched).await;
        assert_eq!(count(&x, "session.timeout"), 1);
    });
}

/// RT-AG-09, a start whose session runs out of time once its sockets are bound and before its
/// harness's launch: it ends `timeout`, and no harness is launched. Control:
/// `rt_ag_09_a_harness_runs_until_its_session_is_out_of_time`.
#[test]
fn rt_ag_09_a_start_out_of_time_after_its_sockets_are_bound_launches_no_harness() {
    rt().block_on(async {
        for tries in 0..=TRIES {
            let x = Lx::new();
            let reg = registry(&x);
            let held = x.events.held(&["infer.load"]);
            let (_left, begun) = begin(&x, &reg, "valid", SHORT);
            x.events.until_parked("infer.load", 1).await;
            // The session's time counts from a moment before this one.
            let over = Instant::now() + TIMEOUT;
            let id = reg.list()[0].id.clone();
            let bound = x.session_paths(&id).harness_sockets().join(LLM_SOCK);
            let ending = tokio::spawn(async move {
                seen_at_once(bound).await;
                assert!(Instant::now() < over, "its sockets came too late");
                // Nothing else of this runtime runs meanwhile: the start is where it was, and the
                // supervisor has not been told that the time is over.
                std::thread::sleep(over.saturating_duration_since(Instant::now()));
            });
            tokio::time::sleep(LATE).await;
            drop(held);
            let late = came_late(&x, &begun, tries).await;
            let came = if late { Came::Late } else { Came::Unlaunched };
            assert_ended(&x, &reg, begun, StopReason::Timeout, came).await;
            ending.await.unwrap();
            assert_eq!(count(&x, "session.timeout"), 1);
            if !late {
                break;
            }
        }
    });
}

/// RT-AG-09, a start whose session runs out of time while its harness's `podman create` is held:
/// it ends `timeout`, the harness is not started, and no container is left. Control:
/// `rt_ag_09_a_harness_runs_until_its_session_is_out_of_time`.
#[test]
fn rt_ag_09_a_start_out_of_time_during_its_harnesss_launch_leaves_none() {
    rt().block_on(async {
        let (dir, _cleanup) = podman_files("held-timeout");
        let x = Lx::with_podman(|real| harness_podman(&dir, real));
        let reg = registry(&x);
        std::fs::write(dir.join("park"), b"").unwrap();
        let held = x.events.held(&["infer.load"]);
        let (_left, begun) = begin(&x, &reg, "valid", SHORT);
        x.events.until_parked("infer.load", 1).await;
        tokio::time::sleep(LATE).await;
        drop(held);
        until(&x, "the held create", || dir.join("parked").exists()).await;
        assert_eq!(count(&x, "session.timeout"), 0, "control: in time");
        until(&x, "session.stop", || count(&x, "session.stop") == 1).await;
        std::fs::remove_file(dir.join("park")).unwrap();
        assert_ended(&x, &reg, begun, StopReason::Timeout, Came::Refused).await;
        assert_eq!(count(&x, "session.timeout"), 1);
        let starts = std::fs::read_to_string(dir.join("starts")).unwrap();
        assert_eq!(starts.lines().count(), 2);
    });
}

/// RT-AG-09, a harness whose session runs out of time: it runs until then, and the session's end
/// takes it, `stopped`, with the other two containers.
#[test]
fn rt_ag_09_a_harness_runs_until_its_session_is_out_of_time() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let began = Instant::now();
        let s = begin(&x, &reg, "valid", SHORT).1.await.unwrap().unwrap();
        while began.elapsed() < TIMEOUT - Duration::from_secs(5) {
            assert!(exists(&harness_of(&s.id)), "after {:?}", began.elapsed());
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(count(&x, "session.stop"), 0, "control: in time");
        until_ended(&x, &reg).await;
        assert!(began.elapsed() >= TIMEOUT);
        assert!(!x.listed());
        assert_eq!(x.events.args("session.stop").unwrap()["reason"], "timeout");
        let exit = x.events.args(HARNESS_EXIT_EVENT).unwrap();
        assert_eq!(exit["reason"], "stopped");
        // Also where the start took so long that the loop above never looked.
        let all = story(&x);
        let at = |event: &str| all.iter().position(|e| e == event).unwrap();
        assert!(at("session.timeout") < at(HARNESS_EXIT_EVENT), "{all:#?}");
        x.assert_no_crash();
    });
}

/// The status of what `wget` in the harness `h`, with `more`, is answered on `route`.
async fn status(h: &str, route: &str, more: &str) -> String {
    let get = format!("wget -S -q -O /dev/null {more} 'http://127.0.0.1:8080{route}' 2>&1");
    let (_, out) = within(h, &get).await;
    let line = out.lines().find_map(|l| l.split_once("HTTP/1.1 "));
    let (_, line) = line.unwrap_or_else(|| panic!("{route}: {out}"));
    line.chars().take_while(char::is_ascii_digit).collect()
}

/// A session with a harness whose relay listens: the session, and the harness's container.
async fn asking(x: &Lx, reg: &Arc<Registry>) -> (SessionInfo, String) {
    let s = start(x, reg, model(x, "valid")).await.unwrap();
    let h = harness_of(&s.id);
    let ready = format!(
        "i=0; until {}; do i=$((i+1)); [ $i -lt 100 ] || exit 1; sleep 0.1; done",
        listening(8080)
    );
    assert_eq!(within(&h, &ready).await.0, 0);
    (s, h)
}

/// The arguments of the entries `event`, oldest first.
fn args_of(x: &Lx, event: &str) -> Vec<Value> {
    let all = x.events.all().into_iter();
    all.filter(|(e, _)| e == event).map(|(_, a)| a).collect()
}

/// RT-INF-03 on the `llm.sock` that a session binds, asked by its own harness: a chat with an
/// unknown field, and one whose token limit is past the context, are each refused with a 400 and
/// one `llm.deny`, and no `llm.request` of theirs is written. Control: in-test, first, a chat of
/// the same harness is answered.
#[test]
fn rt_inf_03_a_sessions_own_harness_has_its_requests_checked() {
    has_its_requests_checked(test_image());
}

/// The image job: the same with the harness on the built image, the clients added and the harness's
/// command replaced by one that idles.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harness_of_a_session_has_its_requests_checked() {
    has_its_requests_checked(client_image("harness"));
}

/// RT-INF-03's assertions on a session whose harness is on `image`.
fn has_its_requests_checked(image: ImageRef) {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry_with(&x, image);
        let (s, h) = asking(&x, &reg).await;
        let route = "/v1/chat/completions";
        let post = |body: &Value| {
            format!("--header 'Content-Type: application/json' --post-data '{body}'")
        };
        let good = chat("hi", false);
        assert_eq!(status(&h, route, &post(&good)).await, "200", "control");
        assert_eq!(count(&x, "llm.request"), 1, "control");
        for (member, value) in [("grammar", json!("x")), ("max_tokens", json!(CONTEXT + 1))] {
            let mut bad = good.clone();
            bad[member] = value;
            let before = args_of(&x, "llm.deny").len();
            assert_eq!(status(&h, route, &post(&bad)).await, "400", "{member}");
            let denied = args_of(&x, "llm.deny");
            assert_eq!(denied.len(), before + 1, "{member}: {denied:?}");
        }
        assert_eq!(count(&x, "llm.request"), 1);
        stop(&reg, &s.id).await;
    });
}

/// RT-INF-05 on the `llm.sock` that a session binds, asked by its own harness: the engine's other
/// routes are each a 404 and one `llm.deny`. Control: in-test, first, the one other route that is
/// served answers it.
#[test]
fn rt_inf_05_a_sessions_own_harness_reaches_no_other_route() {
    reaches_no_other_route(test_image());
}

/// The image job: the same with the harness on the built image, the clients added and the harness's
/// command replaced by one that idles.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harness_of_a_session_reaches_no_other_route() {
    reaches_no_other_route(client_image("harness"));
}

/// RT-INF-05's assertions on a session whose harness is on `image`.
fn reaches_no_other_route(image: ImageRef) {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry_with(&x, image);
        let (s, h) = asking(&x, &reg).await;
        assert_eq!(status(&h, "/v1/models", "").await, "200", "control");
        let served = args_of(&x, "llm.request");
        assert_eq!(served.len(), 1, "control: {served:?}");
        let routes = ["/props", "/slots", "/health", "/metrics"];
        for route in routes {
            assert_eq!(status(&h, route, "").await, "404", "{route}");
        }
        assert_eq!(args_of(&x, "llm.deny").len(), routes.len());
        assert_eq!(args_of(&x, "llm.request"), served);
        stop(&reg, &s.id).await;
    });
}

/// RT-AUD-02 on the `llm.sock` that a session binds, flooded by its own harness: the requests past
/// the burst are read at the session's rate, and every one has its entry. Control: in-test, first,
/// as many requests as the burst holds take less time than the rate alone makes the flood take.
#[test]
fn rt_aud_02_a_sessions_own_harness_is_read_at_the_session_rate() {
    /// Requests at once: each is a process of the harness's and takes threads of its relay's.
    const AT_ONCE: u32 = 8;
    /// The requests of each, one after the other.
    const EACH: u32 = 8;
    // The bound below is computed from these.
    assert_eq!((RATE, BURST), (5, 10));
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (s, h) = asking(&x, &reg).await;
        let asks = |at_once: u32, each: u32| {
            let (x, h) = (&x, h.clone());
            async move {
                let script = format!(
                    "for i in $(seq {at_once}); do (for j in $(seq {each}); do wget -q -O /dev/null \
                     http://127.0.0.1:8080/props; done) & done 2>/dev/null; wait; echo ended"
                );
                let before = args_of(x, "llm.deny").len();
                let began = Instant::now();
                let (code, out) = within(&h, &script).await;
                let took = began.elapsed();
                assert!(code == 0 && out.contains("ended"), "{out}");
                (args_of(x, "llm.deny").len() - before, took)
            }
        };
        let sent = AT_ONCE * EACH;
        let floor = f64::from(sent - BURST - 1) / f64::from(RATE);
        let floor = Duration::from_secs_f64(floor);
        let (denied, took) = asks(1, BURST).await;
        assert_eq!(denied, usize::try_from(BURST).unwrap(), "control");
        assert!(took < floor, "control: {BURST} requests in {took:?}");
        // The burst is whole again.
        tokio::time::sleep(Duration::from_secs(u64::from(BURST / RATE))).await;

        let (denied, took) = asks(AT_ONCE, EACH).await;
        assert_eq!(denied, usize::try_from(sent).unwrap());
        assert!(took >= floor, "{sent} requests in {took:?}");
        stop(&reg, &s.id).await;
        x.assert_no_crash();
    });
}

/// RT-DRV-01's `llm.sock` clause: a session declared driven binds no `llm.sock`, nor `agent.sock`.
/// What keeps `llm.sock` away is the type: a session has one source of its chats
/// (`ChatSource`), and only one with a model of the library comes to that bind. So this guards
/// against a later change of it; `agent.sock` is kept away by the registry's driven branch.
/// Control: in-test, first, on the same registry, a session with a model of the library, and no
/// harness, has both in the folder its harness would get.
#[test]
fn rt_drv_01_a_driven_session_binds_no_llm_sock() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "valid");
        m.harness = None;
        let s = start(&x, &reg, m).await.unwrap();
        assert_eq!(sockets(&x, &s.id), [AGENT_SOCK, LLM_SOCK], "control");
        stop(&reg, &s.id).await;

        let script = Script::parse("{\"fail\":true}\n").unwrap();
        let v = Arc::new(x.f.validated(""));
        let s = reg.start_with(v, Some(script)).await.unwrap();
        assert!(s.model.driven);
        assert_eq!(sockets(&x, &s.id), Vec::<String>::new());
        assert!(!exists(&harness_of(&s.id)) && !reg.has_harness(&s.id));
        stop(&reg, &s.id).await;
    });
}
