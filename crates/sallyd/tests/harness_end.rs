//! The end of a session's harness: its one `harness.exit`, with the reason `sallyd` saw, and what
//! it does to the session (`harness-exit`). What `sallyd` ended is `stopped`; an end of its own is
//! `oom` after a counted memory kill, else `unknown`.
//!
//! These tests launch the harness and hand it over themselves, into sessions most of which have no
//! model; `tests/session_harness.rs` has the harness of a session's own start. The fixture is
//! `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sallyd::sandbox::{AuditSink, HARNESS_EXIT_EVENT, RoleRunning, UNLOAD_EVENT};
use sallyd::session::{Registry, SessionInfo, SessionState, StopOutcome, StopReason};
use serde_json::{Value, json};

mod common;
use common::container::*;
use common::{mount, mounts};

/// The longest a test waits for something that follows an event it saw.
const BOUND: Duration = Duration::from_secs(60);

fn registry(x: &Lx) -> Arc<Registry> {
    x.registry_logged(
        x.events.clone() as Arc<dyn AuditSink>,
        Some(test_image()),
        x.oplog.clone(),
    )
}

/// A harness of session `s`, launched and not handed over.
async fn launch(x: &Lx, s: &SessionInfo) -> RoleRunning {
    let req = x.harness_at(&x.f.load(""), x.session_paths(&s.id));
    x.launcher.launch_harness(req).await.unwrap()
}

/// A session with the manifest text `extra` and its harness, handed over; the harness's container.
async fn with_harness(x: &Lx, reg: &Arc<Registry>, extra: &str) -> (SessionInfo, String) {
    let s = reg.start(Arc::new(x.f.validated(extra))).await.unwrap();
    let h = launch(x, &s).await;
    let name = h.name().to_owned();
    reg.attach_harness(h).await.unwrap();
    (s, name)
}

/// The host's pid of a harness's entry, and its init's folder in `/proc`, there until the init ended.
async fn entry_of(x: &Lx, harness: &str) -> (rustix::process::Pid, PathBuf) {
    let entry = relay_host_pid(x, harness).await;
    let stat = std::fs::read_to_string(format!("/proc/{entry}/stat")).unwrap();
    let (_, rest) = stat.rsplit_once(") ").unwrap();
    let init = PathBuf::from(format!("/proc/{}", rest.split(' ').nth(1).unwrap()));
    assert!(init.exists(), "control: the init runs");
    let entry = rustix::process::Pid::from_raw(i32::try_from(entry).unwrap()).unwrap();
    (entry, init)
}

/// Ends a harness as it ends by itself: its `entry` goes, and its init with it.
fn end_entry(entry: rustix::process::Pid) {
    rustix::process::kill_process(entry, rustix::process::Signal::KILL).unwrap();
}

/// [`end_entry`] of the container `harness`.
async fn ends_by_itself(x: &Lx, harness: &str) {
    end_entry(entry_of(x, harness).await.0);
}

/// The entries of `event` after the first `from`, their args.
fn entries(x: &Lx, from: usize, event: &str) -> Vec<Value> {
    let all = x.events.all().into_iter().skip(from);
    all.filter(|(e, _)| e == event).map(|(_, a)| a).collect()
}

/// Polls `done` every 50 ms until it holds; fails the test naming `what` after [`BOUND`].
async fn until(x: &Lx, what: &str, done: impl FnMut() -> bool) {
    until_within(x, what, BOUND, done).await;
}

/// [`until`] with a bound of its own: a look that ends after it does not count.
async fn until_within(x: &Lx, what: &str, bound: Duration, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + bound;
    loop {
        let found = done();
        x.assert_no_crash();
        assert!(
            Instant::now() < end,
            "{what}: not within {bound:?}: {:#?}",
            x.events.all()
        );
        if found {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits for the session's last entry; every entry after the first `from`.
async fn closed(x: &Lx, from: usize) -> Vec<(String, Value)> {
    until(x, "session.closed", || {
        !entries(x, from, "session.closed").is_empty()
    })
    .await;
    // Long enough for an entry written too late to show.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let all: Vec<_> = x.events.all().into_iter().skip(from).collect();
    assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
    all
}

/// RT-AUD-03: a harness that ends by itself ends its session `harness-exit`. Its end is written
/// once, `unknown`, before the engine's end and `session.stop`; the three containers go in their
/// order, and `session.closed` is last. Control: until then the session runs and nothing says that
/// the harness ended.
#[test]
fn rt_aud_03_a_harness_that_ends_by_itself_ends_its_session() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let mut req = x.inference(x.model(), "unused");
        req.paths = x.session_paths(&s.id);
        let i = x.launcher.launch_inference(req).await.unwrap();
        let instance = i.name().to_owned();
        reg.attach_instance(i).await.unwrap();
        let h = launch(&x, &s).await;
        let harness = h.name().to_owned();
        reg.attach_harness(h).await.unwrap();
        let from = x.events.all().len();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(ends(&x.events.all()[from..]), Vec::<String>::new());
        assert!(exists(&harness) && exists(&s.container), "control: it runs");
        ends_by_itself(&x, &harness).await;
        let all = closed(&x, from).await;
        assert_eq!(
            ends(&all),
            [
                HARNESS_EXIT_EVENT,
                UNLOAD_EVENT,
                "session.stop",
                "sandbox.stop harness",
                "sandbox.stop inference",
                "sandbox.stop workspace",
                "session.closed",
            ],
            "{all:#?}"
        );
        let exit = x.events.args(HARNESS_EXIT_EVENT).unwrap();
        assert_eq!(exit, json!({"role": "harness", "reason": "unknown"}));
        let stop = x.events.args("session.stop").unwrap();
        assert_eq!(stop["reason"], "harness-exit", "{stop}");
        assert_eq!(x.events.args(UNLOAD_EVENT).unwrap()["reason"], "stopped");
        for name in [&harness, &instance, &s.container] {
            assert!(!exists(name), "{name} is left");
        }
    });
}

/// RT-AUD-03: a harness that still runs when its session's stop begins was ended by `sallyd`, also
/// when it then exits by itself, as one whose sockets close may: its end is `stopped`. The drain is
/// held open here by a call until the harness has ended, so only the stop's first step saw it run.
/// What ends it is looked up before the stop: nothing slow is done within the drain's 5 s.
#[test]
fn rt_aud_03_a_harness_that_exits_during_its_sessions_stop_is_stopped() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        x.f.tree("code/myproject", &[], &[]);
        let manifest = format!(
            "{}tools:\n  builtin: [fs_write]\n",
            mounts(&[mount("~/code/myproject", "/workspace/p", "rw")])
        );
        let (s, harness) = with_harness(&x, &reg, &manifest).await;
        let (entry, init) = entry_of(&x, &harness).await;
        let from = x.events.all().len();
        // A call whose result waits in the log keeps the drain open.
        let held = x.events.held(&["tool.result"]);
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
            "name": "fs_write",
            "arguments": {"path": "/workspace/p/late", "content_b64": "eA=="},
        }});
        let script = format!("printf '%s\\n' '{call}' | {SHIM} --stdio /run/sallyport/agent.sock");
        let exec = {
            let name = harness.clone();
            std::thread::spawn(move || exec_in(&name, &["sh", "-c", &script]))
        };
        x.events.until_parked("tool.result", 1).await;
        assert!(exists(&harness), "control: it runs until the stop");
        let stopping = {
            let (reg, id) = (Arc::clone(&reg), s.id.clone());
            tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
        };
        until(&x, "the stop's first step", || {
            reg.list().iter().any(|l| l.state == SessionState::Closing)
        })
        .await;
        end_entry(entry);
        // Inside the drain, which waits at most 5 s for the call.
        until(&x, "the harness's own exit", || !init.exists()).await;
        assert_eq!(entries(&x, from, HARNESS_EXIT_EVENT), Vec::<Value>::new());
        assert_eq!(entries(&x, from, "session.stop"), Vec::<Value>::new());
        drop(held);
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        let all = closed(&x, from).await;
        let exits = entries(&x, from, HARNESS_EXIT_EVENT);
        assert_eq!(exits, [json!({"role": "harness", "reason": "stopped"})]);
        assert_eq!(ends(&all)[0], HARNESS_EXIT_EVENT, "{all:#?}");
        let stop = x.events.args("session.stop").unwrap();
        assert_eq!(stop["reason"], "request", "{stop}");
        let _ = exec.join();
    });
}

/// RT-AG-09, RT-AUD-03: a harness that loses a process to its memory limit has an entry of that
/// (`session.resource_limit`, role `harness`) and runs on, its session too. If it then ends by
/// itself, its end is `oom`; if its session is stopped instead, `stopped`. That stop comes at once
/// after the kill, whose entry is written all the same, by whichever reading comes first: the
/// observer's next one, its one at the harness's end, or the stop's last one.
#[test]
fn rt_ag_09_a_harness_that_lost_a_process_to_its_memory_limit_ends_oom_or_stopped() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        for (by_itself, exit, stop) in
            [(true, "oom", "harness-exit"), (false, "stopped", "request")]
        {
            let from = x.events.all().len();
            let (s, harness) = with_harness(&x, &reg, "").await;
            let bomb = "awk 'BEGIN { s = \"x\"; while (1) s = s s }'";
            let (code, out) = exec_in_container(&x, &harness, bomb).await;
            assert_ne!(code, 0, "control: it was killed: {out}");
            if by_itself {
                until(&x, "the memory kill's entry", || {
                    !entries(&x, from, "session.resource_limit").is_empty()
                })
                .await;
                // Past one more reading.
                tokio::time::sleep(Duration::from_secs(2)).await;
                assert!(exists(&harness) && exists(&s.container), "it runs on");
                assert_eq!(entries(&x, from, "session.stop"), Vec::<Value>::new());
                ends_by_itself(&x, &harness).await;
            } else {
                let stopped = reg.stop(&s.id, StopReason::Request).await;
                assert_eq!(stopped, Some(StopOutcome::Stopped));
            }
            let all = closed(&x, from).await;
            let limits = entries(&x, from, "session.resource_limit");
            assert_eq!(limits.len(), 1, "{all:#?}");
            assert_eq!(limits[0]["role"], "harness", "{all:#?}");
            assert_eq!(limits[0]["reason"], "oom-kill", "{all:#?}");
            let exits = entries(&x, from, HARNESS_EXIT_EVENT);
            assert_eq!(exits.len(), 1, "{all:#?}");
            assert_eq!(exits[0]["reason"], exit, "{all:#?}");
            assert_eq!(entries(&x, from, "session.stop")[0]["reason"], stop);
        }
    });
}

/// RT-AUD-03: a harness its session's supervisor was never handed counts as ended by that session's
/// stop all the same: it still ran when the stop began. It exits after that, and the launcher's stop
/// of the handle writes its end, `stopped`: after `session.stop`, and before `session.closed`.
#[test]
fn rt_aud_03_a_harness_never_handed_over_is_stopped_before_session_closed() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let h = launch(&x, &s).await;
        let harness = h.name().to_owned();
        let from = x.events.all().len();
        let stopping = {
            let (reg, id) = (Arc::clone(&reg), s.id.clone());
            tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
        };
        until(&x, "session.stop", || {
            !entries(&x, from, "session.stop").is_empty()
        })
        .await;
        ends_by_itself(&x, &harness).await;
        until(&x, "its end", || !exists(&harness)).await;
        assert_eq!(entries(&x, from, HARNESS_EXIT_EVENT), Vec::<Value>::new());
        drop(h);
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        let all = closed(&x, from).await;
        let exits = entries(&x, from, HARNESS_EXIT_EVENT);
        assert_eq!(exits, [json!({"role": "harness", "reason": "stopped"})]);
        assert_eq!(ends(&all)[0], "session.stop", "{all:#?}");
    });
}

/// RT-AUD-03: a `harness.exit` refused before the seal does not hold `session.stop` back; the
/// harness's stop writes it afterwards, once, and `session.closed` is still the last entry. (That the
/// reason is the first try's is a unit test, `sandbox/unload_tests.rs`.)
#[test]
fn rt_aud_03_a_harness_exit_refused_before_the_seal_is_written_before_session_closed() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (_, harness) = with_harness(&x, &reg, "").await;
        let from = x.events.all().len();
        x.events.fail(&[HARNESS_EXIT_EVENT]);
        let held = x.events.held(&["session.stop"]);
        ends_by_itself(&x, &harness).await;
        // Held at the seal's own entry: the harness's stop has not begun.
        x.events.until_parked("session.stop", 1).await;
        let log = x.oplog_text();
        assert!(log.contains("\"harness.exit\""), "control: refused: {log}");
        x.events.fail(&[]);
        drop(held);
        let all = closed(&x, from).await;
        let exits = entries(&x, from, HARNESS_EXIT_EVENT);
        assert_eq!(exits, [json!({"role": "harness", "reason": "unknown"})]);
        assert_eq!(
            ends(&all),
            [
                "session.stop",
                HARNESS_EXIT_EVENT,
                "sandbox.stop harness",
                "sandbox.stop workspace",
                "session.closed",
            ],
            "{all:#?}"
        );
    });
}

/// RT-AUD-03: a `session.stop` that the log refused at the seal holds no container back. It is
/// tried once more when they are gone, with the same arguments, and stands before `session.closed`,
/// which is still the last entry. Control, in-test: the operations log names the refused entry, the
/// log takes entries again only once the containers' own are being written, and the second try is
/// seen waiting with both containers gone and the stop not answered.
#[test]
fn rt_aud_03_a_session_stop_refused_at_the_seal_is_written_before_session_closed() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (s, harness) = with_harness(&x, &reg, "").await;
        let from = x.events.all().len();
        x.events.fail(&["session.stop"]);
        let held = x.events.held(&["sandbox.stop"]);
        let stopping = {
            let (reg, id) = (Arc::clone(&reg), s.id.clone());
            tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
        };
        x.events.until_parked("sandbox.stop", 1).await;
        let log = x.oplog_text();
        assert!(log.contains("\"session.stop\""), "control: refused: {log}");
        x.events.fail(&[]);
        // In place of the hold on `sandbox.stop`; `held` lifts it too.
        x.events.hold(&["session.stop"]);
        x.events.until_parked("session.stop", 1).await;
        assert!(!exists(&harness) && !exists(&s.container), "both are gone");
        assert!(!stopping.is_finished(), "answered before the last entry");
        drop(held);
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        let all = closed(&x, from).await;
        let stops = entries(&x, from, "session.stop");
        assert_eq!(stops, [json!({"reason": "request", "in_flight": 0})]);
        assert_eq!(
            ends(&all),
            [
                HARNESS_EXIT_EVENT,
                "sandbox.stop harness",
                "sandbox.stop workspace",
                "session.stop",
                "session.closed",
            ],
            "{all:#?}"
        );
    });
}

/// RT-AUD-03: a log that hangs at `harness.exit`, the first entry that the stop of a session with
/// a harness asks for, keeps neither container: the stop waits one second for its entries and goes
/// on, and both are gone within 30 s. It is answered only once the log has everything, in the
/// order of a stop that nothing holds up. Control, in-test: both containers are there when the
/// entry is seen waiting, and it is held until both are gone.
#[test]
fn rt_aud_03_a_stop_ends_its_containers_while_the_log_holds_up_the_harness_exit() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (s, harness) = with_harness(&x, &reg, "").await;
        let from = x.events.all().len();
        let held = x.events.held(&[HARNESS_EXIT_EVENT]);
        let stopping = {
            let (reg, id) = (Arc::clone(&reg), s.id.clone());
            tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
        };
        x.events.until_parked(HARNESS_EXIT_EVENT, 1).await;
        assert!(
            exists(&harness) && exists(&s.container),
            "control: both run"
        );
        until_within(&x, "both containers' end", Duration::from_secs(30), || {
            !exists(&harness) && !exists(&s.container)
        })
        .await;
        assert_eq!(ends(&x.events.all()[from..]), Vec::<String>::new());
        assert!(!stopping.is_finished(), "answered before the last entry");
        drop(held);
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        let all = closed(&x, from).await;
        assert_eq!(
            ends(&all),
            [
                HARNESS_EXIT_EVENT,
                "session.stop",
                "sandbox.stop harness",
                "sandbox.stop workspace",
                "session.closed",
            ],
            "{all:#?}"
        );
        let exits = entries(&x, from, HARNESS_EXIT_EVENT);
        assert_eq!(exits.len(), 1, "{all:#?}");
        assert_eq!(exits[0]["reason"], "stopped", "{all:#?}");
    });
}
