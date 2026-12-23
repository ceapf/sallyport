//! A live session's inference instance, owned by the session's supervisor: how it is handed over
//! (`Registry::attach_instance`), what becomes of a handle that is refused or whose caller goes
//! away, and where the engine's end and the instance's removal come in the session's stop.
//!
//! No control method hands a session an instance yet: these tests launch it and attach it. The
//! fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use sallyd::sandbox::{
    AuditSink, CLEANUP_TRIES, CleanupSchedule, ImageRef, LaunchError, RoleRunning, UNLOAD_EVENT,
};
use sallyd::session::{
    AGENT_SOCK, AttachRefusal, Registry, SessionInfo, SessionState, StopOutcome, StopReason,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

mod common;
use common::container::*;
use common::{mount, mounts};

/// The longest a test waits for something that follows an event it saw.
const BOUND: Duration = Duration::from_secs(60);

/// The least `runtime.timeout` a manifest allows.
const TIMEOUT: Duration = Duration::from_secs(60);

/// Short pauses between a failed stop's rounds.
const SHORT: CleanupSchedule = CleanupSchedule::with_pauses([Duration::from_millis(100); 9]);

/// Pauses between a failed stop's rounds long enough that only requests drive them.
const LONG: CleanupSchedule =
    CleanupSchedule::with_pauses([Duration::from_secs(600); CLEANUP_TRIES - 1]);

fn registry(x: &Lx) -> Arc<Registry> {
    x.registry_logged(
        x.events.clone() as Arc<dyn AuditSink>,
        Some(test_image()),
        x.oplog.clone(),
    )
}

/// A scratch folder of this test, removed when the guard drops.
fn scratch(name: &str) -> (PathBuf, RemoveOnDrop) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("session-instance-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    (dir.clone(), RemoveOnDrop(dir))
}

/// A podman whose `rm` of the container whose id or name is the text of `<at>/keep` fails
/// (exit 125) while that file exists. Otherwise the real one.
fn keeping_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nv=; skip=; l=\nfor a; do\nl=$a\n\
             if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
             done\n\
             if [ \"$v\" = rm ] && [ \"$l\" = \"$(cat '{at}/keep' 2>/dev/null)\" ]; then \
             exit 125; fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// An instance of session `s` on `image`, launched and not yet attached.
async fn launch_on(x: &Lx, s: &SessionInfo, image: ImageRef) -> Result<RoleRunning, LaunchError> {
    let mut req = x.inference(x.model(), "unused");
    req.paths = x.session_paths(&s.id);
    req.image = image;
    x.launcher.launch_inference(req).await
}

async fn launch(x: &Lx, s: &SessionInfo) -> RoleRunning {
    launch_on(x, s, test_image()).await.unwrap()
}

/// A session with its instance attached, and the instance's container name.
async fn with_instance(x: &Lx, reg: &Arc<Registry>, extra: &str) -> (SessionInfo, String) {
    let s = reg.start(Arc::new(x.f.validated(extra))).await.unwrap();
    let i = launch(x, &s).await;
    let name = i.name().to_owned();
    reg.attach_instance(i).await.unwrap();
    (s, name)
}

/// The end of a session and its containers in `all`, each entry as its event, with a container
/// entry's role.
fn ends(all: &[(String, Value)]) -> Vec<String> {
    let kept = [
        UNLOAD_EVENT,
        "session.stop",
        "sandbox.stop",
        "session.closed",
    ];
    all.iter()
        .filter(|(e, _)| kept.contains(&e.as_str()))
        .map(|(e, a)| match (e.as_str(), a["role"].as_str()) {
            ("sandbox.stop", Some(role)) => format!("{e} {role}"),
            _ => e.clone(),
        })
        .collect()
}

/// The order of a session's end: the engine's end, the seal, the instance, the workspace, the
/// session's last entry.
const ORDER: [&str; 5] = [
    UNLOAD_EVENT,
    "session.stop",
    "sandbox.stop inference",
    "sandbox.stop workspace",
    "session.closed",
];

/// [`ORDER`] with each entry once, `session.stop` for `reason`, the engine `stopped`, and
/// `session.closed` the last entry of all.
#[track_caller]
fn assert_ended_in_order(x: &Lx, reason: &str) {
    let all = x.events.all();
    assert_eq!(ends(&all), ORDER, "{all:#?}");
    assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
    assert_eq!(x.events.args("session.stop").unwrap()["reason"], reason);
    assert_eq!(x.events.args(UNLOAD_EVENT).unwrap()["reason"], "stopped");
}

fn count(x: &Lx, event: &str) -> usize {
    x.events.list().iter().filter(|e| *e == event).count()
}

/// Whether the oplog has the line of an `event` entry that could not be written.
fn not_written(x: &Lx, event: &str) -> bool {
    let named = format!("\"{event}\"");
    x.oplog_text()
        .lines()
        .any(|l| l.contains("audit entry not written") && l.contains(&named))
}

/// Polls `done` every 50 ms until it holds; fails the test naming `what` after `bound`.
async fn until(x: &Lx, what: &str, bound: Duration, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + bound;
    while !done() {
        x.assert_no_crash();
        assert!(
            Instant::now() < end,
            "{what}: not within {bound:?}: {:#?}",
            x.events.all()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A connection to session `s`'s `agent.sock` through an open fd of its directory (the fixture's
/// paths are longer than `SUN_LEN`), and that fd.
async fn agent(x: &Lx, s: &SessionInfo) -> (tokio::net::UnixStream, std::fs::File) {
    let sockets = x.session_paths(&s.id).harness_sockets();
    let dir = std::fs::File::open(sockets).unwrap();
    let short = Path::new("/proc/self/fd")
        .join(std::os::fd::AsRawFd::as_raw_fd(&dir).to_string())
        .join(AGENT_SOCK);
    (tokio::net::UnixStream::connect(&short).await.unwrap(), dir)
}

/// The line that calls `fs_write` of `name` under `/workspace/p`.
fn write_call(id: u32, name: &str) -> String {
    let call = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        },
        "name": "fs_write",
        "arguments": {"path": format!("/workspace/p/{name}"), "content_b64": "eA=="},
    }});
    format!("{call}\n")
}

/// A session granted `fs_write` on `~/code/<name>`, made here: its manifest text and the host
/// folder.
fn writing(x: &Lx, name: &str) -> (String, PathBuf) {
    let at = x.f.root.join("home/code").join(name);
    std::fs::create_dir_all(&at).unwrap();
    let mounted = mounts(&[mount(&format!("~/code/{name}"), "/workspace/p", "rw")]);
    (format!("{mounted}tools:\n  builtin: [fs_write]\n"), at)
}

/// RT-AUD-03, a stop at a request: the engine's end is written before `session.stop`, the
/// instance is stopped before the workspace, each entry once and `session.closed` last; both
/// containers are gone, and the model slot is free (another session's instance launches).
#[test]
fn rt_aud_03_a_requested_stop_ends_the_engine_then_the_session_then_its_containers() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (s, name) = with_instance(&x, &reg, "").await;
        assert!(exists(&name), "control: the instance runs");
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        assert_ended_in_order(&x, "request");
        assert!(!exists(&name) && !exists(&s.container));
        let (next, _) = with_instance(&x, &reg, "").await;
        let stopped = reg.stop(&next.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}

/// RT-AUD-03, a workspace that exits: the same order as a requested stop.
#[test]
fn rt_aud_03_a_workspace_that_exits_ends_its_engine_in_the_same_order() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (s, name) = with_instance(&x, &reg, "").await;
        let (code, out) = {
            let killed = podman(&["kill", &s.container]);
            (killed.status.code(), killed.stderr)
        };
        assert_eq!(code, Some(0), "{}", String::from_utf8_lossy(&out));
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        assert_ended_in_order(&x, "relay-lost");
        assert!(!exists(&name) && !exists(&s.container));
    });
}

/// RT-AG-09: an attach late in the session leaves `runtime.timeout` where it was: the session
/// ends a timeout after its start, not a timeout after the attach. RT-AUD-03: its entries come
/// in the same order as a requested stop's.
#[test]
fn rt_ag_09_an_attach_leaves_the_sessions_timeout_where_it_was() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let v = Arc::new(x.f.validated("runtime:\n  timeout: 1m\n"));
        let s = reg.start(v).await.unwrap();
        let began = Instant::now();
        let i = launch(&x, &s).await;
        let name = i.name().to_owned();
        // The attach comes past the half of the timeout: a clock it started again would end the
        // session 30 s late, twice the room the assertion below leaves.
        let half = began + TIMEOUT / 2;
        tokio::time::sleep_until(half.into()).await;
        reg.attach_instance(i).await.unwrap();
        until(&x, "session.timeout", TIMEOUT * 2, || {
            count(&x, "session.timeout") > 0
        })
        .await;
        let took = began.elapsed();
        assert!(took < TIMEOUT + TIMEOUT / 4, "ended after {took:?}");
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        assert_ended_in_order(&x, "timeout");
        assert!(!exists(&name) && !exists(&s.container));
    });
}

/// RT-AUD-03: the engine still serves the calls of the drain. A `tool.result` written during it
/// comes before `infer.unload`, which comes before `session.stop`.
#[test]
fn rt_aud_03_a_tool_result_of_the_drain_comes_before_the_engines_end() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (manifest, at) = writing(&x, "drained");
        let (s, _) = with_instance(&x, &reg, &manifest).await;
        let (mut conn, _dir) = agent(&x, &s).await;
        let held = x.events.held(&["tool.result"]);
        conn.write_all(write_call(1, "late").as_bytes())
            .await
            .unwrap();
        x.events.until_parked("tool.result", 1).await;
        let stopping = {
            let (reg, id) = (Arc::clone(&reg), s.id.clone());
            tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
        };
        // Inside the drain (at most 5 s), and long enough for an engine ended too early to show.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(count(&x, UNLOAD_EVENT), 0, "{:#?}", x.events.all());
        drop(held);
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        let all = x.events.all();
        let at_of = |event: &str| all.iter().position(|(e, _)| e == event).unwrap();
        assert!(at.join("late").exists(), "control: the call ran");
        assert_eq!(all[at_of("session.stop")].1["in_flight"], 0, "{all:#?}");
        assert!(at_of("tool.result") < at_of(UNLOAD_EVENT), "{all:#?}");
        assert_ended_in_order(&x, "request");
    });
}

/// RT-AUD-03: an `infer.unload` refused before the seal does not hold `session.stop` back; the
/// instance's stop writes it afterwards, once, and `session.closed` is still the last entry.
#[test]
fn rt_aud_03_an_engines_end_refused_before_the_seal_is_written_before_session_closed() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (s, name) = with_instance(&x, &reg, "").await;
        x.events.fail(&[UNLOAD_EVENT]);
        let held = x.events.held(&["session.stop"]);
        let stopping = {
            let (reg, id) = (Arc::clone(&reg), s.id.clone());
            tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
        };
        // Held at the seal's own entry: the instance's stop has not begun.
        x.events.until_parked("session.stop", 1).await;
        assert!(
            not_written(&x, UNLOAD_EVENT),
            "control: it was refused before the seal"
        );
        x.events.fail(&[]);
        drop(held);
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        let all = x.events.all();
        let ends = ends(&all);
        assert_eq!(ends.first().unwrap(), "session.stop", "{all:#?}");
        assert_eq!(ends.last().unwrap(), "session.closed", "{all:#?}");
        assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
        assert_eq!(count(&x, UNLOAD_EVENT), 1, "{all:#?}");
        assert_eq!(ends.len(), ORDER.len(), "each entry once: {all:#?}");
        assert!(!exists(&name) && !exists(&s.container));
    });
}

/// RT-AUD-03: an `infer.unload` that every attempt of the instance's stop is refused is given
/// up once the container is gone: the stop is answered, the oplog names the entry, and nothing
/// of the instance is written after `session.closed`, also once entries can be written again.
#[test]
fn rt_aud_03_an_engines_end_that_cannot_be_written_never_follows_session_closed() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (s, name) = with_instance(&x, &reg, "").await;
        x.events.fail(&[UNLOAD_EVENT]);
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        assert!(!exists(&name) && !exists(&s.container));
        x.events.fail(&[]);
        // Past the first tries of a stop the launcher would make for a handle still owned.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let all = x.events.all();
        assert_eq!(ends(&all), ORDER[1..], "{all:#?}");
        assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
        assert!(not_written(&x, UNLOAD_EVENT), "the oplog names it");
        let log = x.oplog_text();
        assert!(
            !log.contains("a container's handle was dropped without a stop"),
            "the launcher was left a handle to stop: {log}"
        );
    });
}

/// RT-AUD-03: the instance's `sandbox.stop` that every attempt is refused is given up too, and
/// the oplog names it: its error is otherwise only a detail of a failed attempt's line, which a
/// long stop does not always write.
#[test]
fn rt_aud_03_an_instances_stop_entry_given_up_is_named_in_the_oplog() {
    let (dir, _cleanup) = scratch("unnamed");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| keeping_podman(&dir, real), SHORT);
        let reg = registry(&x);
        let (s, name) = with_instance(&x, &reg, "").await;
        x.events.fail(&["sandbox.stop"]);
        // The workspace's is refused as well: its stop fails until the entry can be written.
        let _ = reg.stop(&s.id, StopReason::Request).await;
        assert!(!exists(&name), "a refused entry does not hold the removal");
        assert!(not_written(&x, "sandbox.stop"), "the oplog names it");
        x.events.fail(&[]);
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        let all = x.events.all();
        let kept = [ORDER[0], ORDER[1], ORDER[3], ORDER[4]];
        assert_eq!(ends(&all), kept, "{all:#?}");
    });
}

/// RT-AG-08b, RT-AUD-03: an instance that cannot be removed does not hold back the workspace,
/// which is gone after the first round. The failure is one `sandbox.stop_failed` (role
/// `inference`, the container, the attempts) however many rounds follow, the session stays
/// listed with no `session.closed`, and the model slot stays held. Once the container can be
/// removed the supervisor removes it by itself: `session.closed` is last.
#[test]
fn rt_ag_08b_an_instance_that_cannot_be_removed_does_not_hold_the_workspaces_stop() {
    let (dir, _cleanup) = scratch("kept");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| keeping_podman(&dir, real), SHORT);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let other = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &s).await;
        let name = i.name().to_owned();
        std::fs::write(dir.join("keep"), i.container()).unwrap();
        reg.attach_instance(i).await.unwrap();
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert!(
            matches!(stopped, Some(StopOutcome::Failed(_))),
            "{stopped:?}"
        );
        assert!(!exists(&s.container), "the workspace is gone all the same");
        assert!(exists(&name), "control: the instance is left");
        let failed = x.events.args("sandbox.stop_failed").unwrap();
        assert_eq!(failed["role"], "inference", "{failed}");
        assert_eq!(failed["container"], name, "{failed}");
        assert_eq!(failed["attempts"], 3, "{failed}");
        let busy = launch_on(&x, &other, test_image()).await.unwrap_err();
        assert!(busy.to_string().contains(&name), "{busy}");
        let rounds = || {
            x.oplog_text()
                .lines()
                .filter(|l| l.contains("\"session instance not confirmed gone\""))
                .count()
        };
        until(&x, "a second round", BOUND * 2, || rounds() > 1).await;
        assert_eq!(count(&x, "sandbox.stop_failed"), 1, "{:#?}", x.events.all());
        assert_eq!(count(&x, "session.closed"), 0, "{:#?}", x.events.all());
        assert!(reg.list().iter().any(|l| l.id == s.id), "still listed");
        std::fs::remove_file(dir.join("keep")).unwrap();
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        assert!(!exists(&name));
        let all = x.events.all();
        assert_eq!(ends(&all), ORDER, "{all:#?}");
        assert_eq!(count(&x, "sandbox.stop_failed"), 1, "{all:#?}");
        let stopped = reg.stop(&other.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}

/// RT-AG-08b: a session that has an instance refuses a second one, whose handle comes back with
/// its container running, and keeps the first. The slot admits a second launch only when the
/// first one's container is gone and its handle is not ended: here, its stop's entry was refused.
#[test]
fn rt_ag_08b_a_session_that_has_an_instance_refuses_a_second() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let first = launch(&x, &s).await;
        x.events.fail(&["sandbox.stop"]);
        let first = x.launcher.stop_role(first).await.unwrap_err().running;
        x.events.fail(&[]);
        reg.attach_instance(first).await.unwrap();
        let second = launch(&x, &s).await;
        let name = second.name().to_owned();
        let e = reg.attach_instance(second).await.unwrap_err();
        assert_eq!(e.reason, AttachRefusal::Attached);
        assert!(exists(&name), "the refused one runs on");
        assert_eq!(count(&x, "sandbox.stop"), 0, "the first was dropped");
        drop(e.instance.expect("the handle comes back"));
        until(&x, "the drop's stop", BOUND, || !exists(&name)).await;
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        // The refused one's, the first one's, the workspace's.
        assert_eq!(count(&x, "sandbox.stop"), 3, "{:#?}", x.events.all());
    });
}

/// RT-AG-08b: a session that is gone, one that is closing, and a harness's handle: each attach
/// is refused with its reason and gives the handle back with its container running; dropping it
/// removes the container. An attach to the closing session is no stop request: it starts no round
/// of the stop.
#[test]
fn rt_ag_08b_a_refused_attach_gives_back_a_handle_whose_drop_stops_the_container() {
    let (dir, _cleanup) = scratch("refused");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| keeping_podman(&dir, real), LONG);
        let reg = registry(&x);
        let refused = async |i: RoleRunning, why: AttachRefusal| {
            let name = i.name().to_owned();
            let e = reg.attach_instance(i).await.unwrap_err();
            assert_eq!(e.reason, why);
            let back = e.instance.expect("the handle comes back");
            assert_eq!(back.name(), name);
            assert!(exists(&name), "{why}: still running");
            drop(back);
            until(&x, "the drop's stop", BOUND, || !exists(&name)).await;
        };

        // Gone: the instance outlives its session's workspace, held by this test.
        let gone = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &gone).await;
        let stopped = reg.stop(&gone.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        refused(i, AttachRefusal::NoSession).await;

        // Closing: its workspace cannot be removed, and only a request starts the next round.
        let closing = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &closing).await;
        std::fs::write(dir.join("keep"), &closing.container).unwrap();
        let stopped = reg.stop(&closing.id, StopReason::Request).await;
        assert!(
            matches!(stopped, Some(StopOutcome::Failed(_))),
            "{stopped:?}"
        );
        let state = reg.list().into_iter().find(|l| l.id == closing.id);
        assert_eq!(state.unwrap().state, SessionState::StopFailed);
        std::fs::remove_file(dir.join("keep")).unwrap();
        refused(i, AttachRefusal::Closing).await;
        // Long enough for a round the attach had started to remove the workspace.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            exists(&closing.container),
            "the attach started a round of the stop"
        );
        let stopped = reg.stop(&closing.id, StopReason::Request).await;
        assert_eq!(
            stopped,
            Some(StopOutcome::Stopped),
            "control: a request does"
        );

        // A harness's handle, of a live session.
        let live = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let mut req = x.harness(&x.f.load(""), "unused");
        req.paths = x.session_paths(&live.id);
        let h = x.launcher.launch_harness(req).await.unwrap();
        refused(h, AttachRefusal::NotInference).await;
        let stopped = reg.stop(&live.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}

/// RT-AG-08b: a caller that goes away once its attach is on its way leaves no container without
/// an owner. A live session owns the instance and stops it, its engine's end before
/// `session.stop`; a closing session refuses it, and the handle nobody receives is stopped.
#[test]
fn rt_ag_08b_a_caller_gone_mid_attach_leaves_no_container_without_an_owner() {
    let (dir, _cleanup) = scratch("gone");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| keeping_podman(&dir, real), LONG);
        let reg = registry(&x);
        // Polled once, then dropped: the message is sent, its answer not awaited (the runtime has
        // one thread, so the supervisor cannot answer within the poll).
        let sent = async |i: RoleRunning| {
            let mut attach = std::pin::pin!(reg.attach_instance(i));
            let polled = std::future::poll_fn(|cx| Poll::Ready(attach.as_mut().poll(cx))).await;
            assert!(polled.is_pending(), "the caller was answered: {polled:?}");
        };

        let live = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &live).await;
        let name = i.name().to_owned();
        sent(i).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(exists(&name), "the session owns it: it runs on");
        let stopped = reg.stop(&live.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        assert_ended_in_order(&x, "request");
        assert!(!exists(&name));

        let closing = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &closing).await;
        let name = i.name().to_owned();
        std::fs::write(dir.join("keep"), &closing.container).unwrap();
        let stopped = reg.stop(&closing.id, StopReason::Request).await;
        assert!(
            matches!(stopped, Some(StopOutcome::Failed(_))),
            "{stopped:?}"
        );
        assert!(
            exists(&name),
            "control: the closing session's instance runs"
        );
        sent(i).await;
        until(&x, "the refused handle's stop", BOUND, || !exists(&name)).await;
        std::fs::remove_file(dir.join("keep")).unwrap();
        let stopped = reg.stop(&closing.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}

/// An engine that ends by itself leaves its session running, without an engine: a tool call still
/// runs, and the session keeps the model slot, so another session's instance is refused
/// `model-busy`, naming the container. The stop writes no second end: the one `infer.unload`
/// carries the engine's own reason and comes before `session.stop`, and the slot is free.
#[test]
fn an_engine_that_ends_by_itself_leaves_its_session_the_slot_until_the_stop() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (manifest, at) = writing(&x, "engineless");
        let s = reg.start(Arc::new(x.f.validated(&manifest))).await.unwrap();
        let other = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &s).await;
        let name = i.name().to_owned();
        reg.attach_instance(i).await.unwrap();
        // The engine's end, at a moment the test chooses: nothing in Sallyport asked for it.
        let killed = podman(&["kill", &name]);
        assert!(killed.status.success(), "{killed:?}");
        until(&x, UNLOAD_EVENT, BOUND, || count(&x, UNLOAD_EVENT) > 0).await;
        // Long enough for the stop of a handle dropped at the engine's end to free the slot.
        tokio::time::sleep(Duration::from_secs(5)).await;

        let (mut conn, _dir) = agent(&x, &s).await;
        conn.write_all(write_call(1, "after").as_bytes())
            .await
            .unwrap();
        let mut reply = String::new();
        BufReader::new(&mut conn)
            .read_line(&mut reply)
            .await
            .unwrap();
        assert!(at.join("after").exists(), "the session runs on: {reply}");
        let busy = launch_on(&x, &other, test_image()).await.unwrap_err();
        assert!(busy.to_string().contains(&name), "{busy}");
        let refusal = x.events.args("sandbox.refuse").unwrap();
        assert_eq!(refusal["reason"], "model-busy", "{refusal}");

        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        let all = x.events.all();
        assert_eq!(ends(&all), ORDER, "{all:#?}");
        let reason = x.events.args(UNLOAD_EVENT).unwrap()["reason"].clone();
        assert!(
            [json!("exited"), json!("killed")].contains(&reason),
            "{reason}"
        );
        let next = launch(&x, &other).await;
        reg.attach_instance(next).await.unwrap();
        let stopped = reg.stop(&other.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}
