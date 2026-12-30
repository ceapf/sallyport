//! A live session's inference instance, owned by the session's supervisor: how it is handed over
//! (`Registry::attach_instance`), what becomes of a handle that is refused or whose caller goes
//! away, and where the engine's end and the instance's removal come in the session's stop.
//!
//! These tests launch the instance and attach it themselves, without a model's start. The
//! fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use sallyd::sandbox::{
    AuditSink, CLEANUP_TRIES, CleanupSchedule, HARNESS_EXIT_EVENT, ImageRef, LaunchError,
    RoleRunning, Sweep, UNLOAD_EVENT,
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

/// A scratch folder of this test, removed when the guard drops. Each name is used once: `cargo
/// test` runs the tests of this file in one process, so two with one name would share a folder.
fn scratch(name: &str) -> (PathBuf, RemoveOnDrop) {
    static USED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    let first = USED.lock().unwrap().insert(name.to_owned());
    assert!(first, "two tests use the scratch folder {name}");
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("session-instance-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    (dir.clone(), RemoveOnDrop(dir))
}

/// A podman whose `rm` of a container whose id or name is a line of `<at>/keep` fails
/// (exit 125) while that file exists. Otherwise the real one.
fn keeping_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nv=; skip=; l=\nfor a; do\nl=$a\n\
             if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
             done\n\
             if [ \"$v\" = rm ] && grep -qxF -- \"$l\" '{at}/keep' 2>/dev/null; then \
             exit 125; fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// [`keeping_podman`], whose `rm` of the container whose id or name is the text of `<at>/hang`
/// also waits while that file exists (`<at>/hung` says that one began to), then runs the real
/// one.
fn hanging_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nv=; skip=; l=\nfor a; do\nl=$a\n\
             if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
             done\n\
             if [ \"$v\" = rm ]; then\n\
             if [ \"$l\" = \"$(cat '{at}/keep' 2>/dev/null)\" ]; then exit 125; fi\n\
             if [ \"$l\" = \"$(cat '{at}/hang' 2>/dev/null)\" ]; then : > '{at}/hung'; fi\n\
             while [ \"$l\" = \"$(cat '{at}/hang' 2>/dev/null)\" ]; do sleep 0.1; done\n\
             fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// A podman whose `create` of an inference instance or a harness (its probe's not) waits after the
/// real one while `<at>/park` exists (`<at>/parked` says that it began to), and then fails while
/// `<at>/failcreate` does; and whose `rm` of a container whose name begins with the text of
/// `<at>/rmfail` fails while that file exists. Otherwise the real one; `<at>/started` says that
/// it was asked for a `start`.
fn launching_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nv=; skip=; l=\nfor a; do\nl=$a\n\
             if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
             done\n\
             [ \"$v\" = start ] && : > '{at}/started'\n\
             case \"$v $*\" in create*\" sp-infer-\"*|create*\" sp-h-\"*)\n\
             '{real}' \"$@\" || exit $?\n\
             [ -e '{at}/park' ] && : > '{at}/parked'\n\
             while [ -e '{at}/park' ]; do sleep 0.1; done\n\
             [ -e '{at}/failcreate' ] && exit 125\n\
             exit 0 ;;\n\
             esac\n\
             if [ \"$v\" = rm ] && [ -s '{at}/rmfail' ]; then\n\
             case \"$l\" in \"$(cat '{at}/rmfail')\"*) exit 125 ;; esac\n\
             fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// Session `s` as it is listed.
#[track_caller]
fn row(reg: &Registry, s: &SessionInfo) -> SessionInfo {
    let mut rows = reg.list().into_iter();
    rows.find(|l| l.id == s.id).expect("the session is listed")
}

/// Both containers a launch of `s`'s instance makes, then its workspace: what a stop waits for
/// that was handed no instance and finds one's work.
fn all_three(s: &SessionInfo) -> [String; 3] {
    [
        format!("sp-probe-infer-{}", s.id),
        format!("sp-infer-{}", s.id),
        s.container.clone(),
    ]
}

/// A stop request for session `s` from a task of its own.
fn asking(reg: &Arc<Registry>, s: &SessionInfo) -> tokio::task::JoinHandle<Option<StopOutcome>> {
    let (reg, id) = (Arc::clone(reg), s.id.clone());
    tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
}

/// An instance of session `s` on `image`, launched and not yet attached.
async fn launch_on(x: &Lx, s: &SessionInfo, image: ImageRef) -> Result<RoleRunning, LaunchError> {
    let mut req = x.inference(x.model(), "unused");
    req.paths = x.session_paths(&s.id);
    req.image = as_engine(image);
    x.launcher.launch_inference(req).await
}

async fn launch(x: &Lx, s: &SessionInfo) -> RoleRunning {
    launch_on(x, s, test_image()).await.unwrap()
}

/// A harness of session `s`, launched and not yet attached.
async fn launch_harness(x: &Lx, s: &SessionInfo) -> Result<RoleRunning, LaunchError> {
    let req = x.harness_at(&x.f.load(""), x.session_paths(&s.id));
    x.launcher.launch_harness(req).await
}

/// The probe and the container of `s`'s harness.
fn harness_names(s: &SessionInfo) -> [String; 2] {
    [format!("sp-probe-h-{}", s.id), format!("sp-h-{}", s.id)]
}

/// A session with its instance attached, and the instance's container name.
async fn with_instance(x: &Lx, reg: &Arc<Registry>, extra: &str) -> (SessionInfo, String) {
    let s = reg.start(Arc::new(x.f.validated(extra))).await.unwrap();
    let i = launch(x, &s).await;
    let name = i.name().to_owned();
    reg.attach_instance(i).await.unwrap();
    (s, name)
}

/// [`ends`] without a harness's own end, which `harness_end.rs` tests.
fn ends_but_the_harnesss(all: &[(String, Value)]) -> Vec<String> {
    let mut found = ends(all);
    found.retain(|e| e != HARNESS_EXIT_EVENT);
    found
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
    assert_eq!(ends_but_the_harnesss(&all), ORDER, "{all:#?}");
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

/// RT-AUD-03: the workspace's `sandbox.stop` is not attempted before the try at the instance's
/// `sandbox.stop` has ended, although neither removal waits for the other. With that append held,
/// the try ends with the time that a stop has for its entries: the workspace's is asked for then,
/// not before, and no second `sandbox.stop` is written beside the first.
#[test]
fn rt_aud_03_the_workspaces_stop_waits_for_the_try_at_the_instances_entry() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (s, _) = with_instance(&x, &reg, "").await;
        let held = x.events.held(&["sandbox.stop"]);
        let stopping = asking(&reg, &s);
        x.events.until_parked("sandbox.stop", 1).await;
        // The workspace's entry is asked for behind it only once the stop has used up its time
        // for entries, which the oplog says before the stop goes on (by hand: without the try
        // both are asked for at once, and there is no such line).
        until(&x, "the workspace's entry", BOUND, || {
            x.launcher.entries_waiting(&s.id) > 1
        })
        .await;
        let log = x.oplog_text();
        let went_on = log.contains("\"a stop did not wait for its audit entries\"");
        assert!(went_on, "the workspace's stop had begun: {log}");
        // Two are parked together only when one of them went past the session's one writer.
        let second = tokio::time::timeout(
            Duration::from_secs(3),
            x.events.until_parked("sandbox.stop", 2),
        );
        assert!(second.await.is_err(), "both were written at once");
        drop(held);
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        assert_ended_in_order(&x, "request");
    });
}

/// A session with an instance is stopped while the log hangs at `event`: both containers go all
/// the same, and the stop is answered only once the log has everything, in the order of a stop
/// that nothing holds up. Control, in-test: the containers are there when the entry is seen
/// waiting, and it is held until both are gone.
fn stopped_while_the_log_holds(event: &'static str) {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (s, name) = with_instance(&x, &reg, "").await;
        let held = x.events.held(&[event]);
        let stopping = asking(&reg, &s);
        x.events.until_parked(event, 1).await;
        assert!(exists(&name) && exists(&s.container), "control: both run");
        until(&x, "both containers' end", Duration::from_secs(30), || {
            !exists(&name) && !exists(&s.container)
        })
        .await;
        assert_eq!(count(&x, event), 0, "control: still held");
        assert_eq!(count(&x, "session.closed"), 0, "it waits for them");
        assert!(!stopping.is_finished(), "answered before the last entry");
        drop(held);
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        assert_ended_in_order(&x, "request");
    });
}

/// RT-AUD-03: a log that hangs at the first `sandbox.stop` of a session's stop keeps neither of
/// its containers ([`stopped_while_the_log_holds`]).
#[test]
fn rt_aud_03_a_stop_ends_its_containers_while_the_log_holds_up_their_entries() {
    stopped_while_the_log_holds("sandbox.stop");
}

/// The same at the engine's end, the first entry of a stop that asks for one.
#[test]
fn a_stop_ends_its_containers_while_the_log_holds_up_the_engines_end() {
    stopped_while_the_log_holds(UNLOAD_EVENT);
}

/// RT-AG-15: a call whose effect is over and whose `tool.result` a hanging log holds up does not
/// keep the workspace once the drain has passed. The stop's answer names it all the same, and
/// the entry, asked for before the stop, comes before `session.stop`. Control, in-test: the call
/// ran, and its entry is held until the container is gone.
#[test]
fn rt_ag_15_a_call_that_only_waits_for_its_entry_does_not_keep_the_workspace() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (manifest, at) = writing(&x, "log-hangs");
        let s = reg.start(Arc::new(x.f.validated(&manifest))).await.unwrap();
        let (mut conn, _dir) = agent(&x, &s).await;
        let held = x.events.held(&["tool.result"]);
        conn.write_all(write_call(1, "written").as_bytes())
            .await
            .unwrap();
        x.events.until_parked("tool.result", 1).await;
        assert!(at.join("written").exists(), "control: the call ran");
        let stopping = asking(&reg, &s);
        until(&x, "the workspace's end", Duration::from_secs(30), || {
            !exists(&s.container)
        })
        .await;
        assert_eq!(count(&x, "tool.result"), 0, "control: still held");
        assert_eq!(count(&x, "session.closed"), 0, "it waits for the log");
        drop(held);
        let outcome = stopping.await.unwrap();
        assert!(
            matches!(outcome, Some(StopOutcome::Failed(ref w)) if w.contains("1 operations")),
            "{outcome:?}"
        );
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        let all = x.events.all();
        let at_of = |event: &str| all.iter().position(|(e, _)| e == event).unwrap();
        assert_eq!(all[at_of("session.stop")].1["in_flight"], 1, "{all:#?}");
        let ended = [
            "tool.result",
            "session.stop",
            "sandbox.stop",
            "session.closed",
        ];
        assert_eq!(x.events.list()[at_of("tool.result")..], ended);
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
        let ends = ends_but_the_harnesss(&all);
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
        assert_eq!(ends_but_the_harnesss(&all), ORDER[1..], "{all:#?}");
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
        assert_eq!(ends_but_the_harnesss(&all), kept, "{all:#?}");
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
        assert_eq!(ends_but_the_harnesss(&all), ORDER, "{all:#?}");
        assert_eq!(count(&x, "sandbox.stop_failed"), 1, "{all:#?}");
        let stopped = reg.stop(&other.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}

/// After a stop of `s` that failed on its instance while the log refused `sandbox.stop_failed`:
/// none is written and the oplog names the refused one. With the log working again a later
/// round writes it, once, for `container`, counting the earlier rounds' attempts too.
async fn written_at_a_later_round(x: &Lx, container: &str) {
    assert_eq!(count(x, "sandbox.stop_failed"), 0, "{:#?}", x.events.all());
    assert!(not_written(x, "sandbox.stop_failed"), "the oplog names it");
    x.events.fail(&[]);
    until(x, "the refused entry", BOUND, || {
        count(x, "sandbox.stop_failed") > 0
    })
    .await;
    let failed = x.events.args("sandbox.stop_failed").unwrap();
    assert_eq!(failed["role"], "inference", "{failed}");
    assert_eq!(failed["container"], container, "{failed}");
    let attempts = failed["attempts"].as_u64().unwrap();
    assert!(attempts > 3 && attempts.is_multiple_of(3), "{failed}");
}

/// RT-AUD-03: a `sandbox.stop_failed` of an instance that the audit log refuses is written at
/// a later failed round of its session's stop, once however many rounds follow. Control:
/// `rt_ag_08b_an_instance_that_cannot_be_removed_does_not_hold_the_workspaces_stop` (the entry
/// at the first round, with a log that takes it).
#[test]
fn rt_aud_03_an_instances_refused_stop_failed_is_written_at_a_later_round() {
    let (dir, _cleanup) = scratch("refused-entry");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| keeping_podman(&dir, real), SHORT);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &s).await;
        let name = i.name().to_owned();
        std::fs::write(dir.join("keep"), i.container()).unwrap();
        reg.attach_instance(i).await.unwrap();
        x.events.fail(&["sandbox.stop_failed"]);
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert!(
            matches!(stopped, Some(StopOutcome::Failed(_))),
            "{stopped:?}"
        );
        assert!(exists(&name), "control: the instance is left");
        written_at_a_later_round(&x, &name).await;
        let again = reg.stop(&s.id, StopReason::Request).await;
        assert!(matches!(again, Some(StopOutcome::Failed(_))), "{again:?}");
        std::fs::remove_file(dir.join("keep")).unwrap();
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        let all = x.events.all();
        assert_eq!(ends_but_the_harnesss(&all), ORDER, "{all:#?}");
        assert_eq!(count(&x, "sandbox.stop_failed"), 1, "{all:#?}");
    });
}

/// RT-AG-08b: an instance whose removal hangs does not hold back the workspace, which is gone
/// while that `podman rm` still waits. The stop is not answered before that round has ended.
/// The entries come in the order of any stop, `session.closed` last.
#[test]
fn rt_ag_08b_an_instance_whose_removal_hangs_does_not_hold_the_workspaces_stop() {
    let (dir, _cleanup) = scratch("hung");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| hanging_podman(&dir, real), LONG);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &s).await;
        let name = i.name().to_owned();
        std::fs::write(dir.join("hang"), i.container()).unwrap();
        reg.attach_instance(i).await.unwrap();
        let stopping = asking(&reg, &s);
        // Well inside the 120 s after which podman's own time limit would end that `rm`.
        until(&x, "the workspace's removal", BOUND, || {
            !exists(&s.container)
        })
        .await;
        assert!(dir.join("hung").exists(), "control: the removal hangs");
        assert!(exists(&name), "control: the instance is there");
        // Long enough for an answer on the workspace's end alone to show.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!stopping.is_finished(), "answered on one container alone");
        assert_eq!(count(&x, "session.closed"), 0, "{:#?}", x.events.all());
        std::fs::remove_file(dir.join("hang")).unwrap();
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        assert_ended_in_order(&x, "request");
        assert!(!exists(&name));
    });
}

/// While the instance's removal hangs, a workspace whose first round failed gets its own next
/// round: after its pause with no request (`asked` false), or at once at one, its pause being ten
/// minutes.
fn a_failed_workspace_goes_beside_a_hung_instance(name: &str, asked: bool) {
    let (dir, _cleanup) = scratch(name);
    rt().block_on(async {
        let pauses = if asked { LONG } else { SHORT };
        let x = Lx::with_podman_and_cleanup(|real| hanging_podman(&dir, real), pauses);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &s).await;
        let name = i.name().to_owned();
        std::fs::write(dir.join("hang"), i.container()).unwrap();
        std::fs::write(dir.join("keep"), &s.container).unwrap();
        reg.attach_instance(i).await.unwrap();
        let first = asking(&reg, &s);
        until(&x, "the workspace's failed round", BOUND * 2, || {
            x.oplog_text()
                .contains("\"session container not confirmed gone\"")
        })
        .await;
        assert!(exists(&s.container), "control: its round failed");
        let failed = x.events.args("sandbox.stop_failed").unwrap();
        assert_eq!(failed["role"], "workspace", "{failed}");
        std::fs::remove_file(dir.join("keep")).unwrap();
        let second = if asked {
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert!(exists(&s.container), "control: nothing asked yet");
            Some(asking(&reg, &s))
        } else {
            None
        };
        until(&x, "the workspace's next round", BOUND, || {
            !exists(&s.container)
        })
        .await;
        assert!(dir.join("hung").exists() && exists(&name), "control: hung");
        assert!(!first.is_finished(), "answered on one container alone");
        std::fs::remove_file(dir.join("hang")).unwrap();
        // Which answer the first request gets is a race here: both containers have had their
        // round once the instance's ends, and the workspace's later one may not have ended yet
        // although its container is gone (`rounds_tests.rs` holds the rule on a paused clock).
        assert!(first.await.unwrap().is_some());
        if let Some(second) = second {
            assert_eq!(second.await.unwrap(), Some(StopOutcome::Stopped));
        }
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        assert_ended_in_order(&x, "request");
        assert_eq!(count(&x, "sandbox.stop_failed"), 1, "{:#?}", x.events.all());
    });
}

#[test]
fn a_workspace_left_beside_a_hung_instance_goes_after_its_own_pause() {
    a_failed_workspace_goes_beside_a_hung_instance("hung-pause", false);
}

#[test]
fn a_workspace_left_beside_a_hung_instance_goes_at_a_request() {
    a_failed_workspace_goes_beside_a_hung_instance("hung-request", true);
}

/// An instance's failed round does not answer the stop while the workspace's still runs: a
/// shutdown takes that answer for the end of the attempts, and `sallyd` exits.
#[test]
fn a_stop_is_not_answered_while_the_workspaces_removal_hangs() {
    let (dir, _cleanup) = scratch("hung-workspace");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| hanging_podman(&dir, real), LONG);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &s).await;
        let name = i.name().to_owned();
        std::fs::write(dir.join("keep"), i.container()).unwrap();
        std::fs::write(dir.join("hang"), &s.container).unwrap();
        reg.attach_instance(i).await.unwrap();
        let stopping = asking(&reg, &s);
        until(&x, "the instance's failed round", BOUND * 2, || {
            x.oplog_text()
                .contains("\"session instance not confirmed gone\"")
        })
        .await;
        until(&x, "the workspace's removal", BOUND, || {
            dir.join("hung").exists()
        })
        .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!stopping.is_finished(), "answered on one container alone");
        assert!(exists(&s.container), "control: its removal hangs");
        std::fs::remove_file(dir.join("hang")).unwrap();
        let answer = stopping.await.unwrap();
        assert!(matches!(answer, Some(StopOutcome::Failed(_))), "{answer:?}");
        assert!(!exists(&s.container) && exists(&name));
        std::fs::remove_file(dir.join("keep")).unwrap();
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        assert_ended_in_order(&x, "request");
    });
}

/// RT-AG-08b: a session that has an instance refuses a second one, whose handle comes back with
/// its container running, and keeps the first: until the test drops the refused handle, the
/// operational log says of no handle that it was dropped, then of that one alone, and one
/// `sandbox.stop` follows. The slot admits a second launch only when the first one's container is
/// gone and its handle is not ended: here, its stop's entry was refused. Control: in-test, the
/// same attach is accepted while the session has no instance.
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
        let taken = reg.attach_instance(first).await;
        taken.expect("control: a session without an instance takes one");
        let second = launch(&x, &s).await;
        let name = second.name().to_owned();
        let e = reg.attach_instance(second).await.unwrap_err();
        assert_eq!(e.reason, AttachRefusal::Attached);
        assert!(exists(&name), "the refused one runs on");
        assert_eq!(count(&x, "sandbox.stop"), 0, "the first was dropped");
        let dropped = || {
            let log = x.oplog_text();
            let line = "a container's handle was dropped without a stop";
            log.lines().filter(|l| l.contains(line)).count()
        };
        assert_eq!(dropped(), 0, "a handle was dropped by the refusal");
        drop(e.instance.expect("the handle comes back"));
        assert_eq!(dropped(), 1, "control: the log shows a drop");
        until(&x, "the drop's stop", BOUND, || !exists(&name)).await;
        until(&x, "the drop's entry", BOUND, || {
            count(&x, "sandbox.stop") >= 1
        })
        .await;
        assert_eq!(count(&x, "sandbox.stop"), 1, "the refused one's alone");
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        // The refused one's, the first one's, the workspace's.
        assert_eq!(count(&x, "sandbox.stop"), 3, "{:#?}", x.events.all());
    });
}

/// RT-AG-08b: a session the registry does not know, one that is closing (its instance and its
/// harness, both launched before its stop), and a harness's handle in an instance's place:
/// each attach is refused with its reason and gives the handle back with its container running;
/// dropping it removes the container. An attach to the closing session is no stop request: it
/// starts no round of the stop.
#[test]
fn rt_ag_08b_a_refused_attach_gives_back_a_handle_whose_drop_stops_the_container() {
    let (dir, _cleanup) = scratch("refused");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| keeping_podman(&dir, real), LONG);
        let reg = registry(&x);
        let attached = async |i: RoleRunning, as_harness: bool| {
            if as_harness {
                reg.attach_harness(i).await
            } else {
                reg.attach_instance(i).await
            }
        };
        let refused = async |i: RoleRunning, as_harness: bool, why: AttachRefusal| {
            let name = i.name().to_owned();
            let e = attached(i, as_harness).await.unwrap_err();
            assert_eq!(e.reason, why);
            let back = e.instance.expect("the handle comes back");
            assert_eq!(back.name(), name);
            assert!(exists(&name), "{why}: still running");
            drop(back);
            until(&x, "the drop's stop", BOUND, || !exists(&name)).await;
        };

        // Gone: a workspace the registry does not know. (A session of its own would stay closing
        // while this test holds its instance.)
        let ws = x.launch(&x.f.load(""), "gone").await.unwrap();
        let i = x.launcher.launch_inference(x.inference(x.model(), "gone"));
        refused(i.await.unwrap(), false, AttachRefusal::NoSession).await;
        // The drop's stop still writes its entry and gives its claim back once the container is
        // gone; until then the session's end is refused, and its token stays good.
        let gone = x.launcher.stop(ws).await.unwrap();
        let end = Instant::now() + BOUND;
        while let Err(e) = x.launcher.confirm(&gone).await {
            assert!(Instant::now() < end, "{e}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Closing: its workspace cannot be removed, and only a request starts the next round.
        let closing = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &closing).await;
        let req = x.harness_at(&x.f.load(""), x.session_paths(&closing.id));
        let h = x.launcher.launch_harness(req).await.unwrap();
        std::fs::write(dir.join("keep"), &closing.container).unwrap();
        let first = asking(&reg, &closing);
        until(&x, "the workspace's failed round", BOUND, || {
            x.oplog_text()
                .contains("\"session container not confirmed gone\"")
        })
        .await;
        assert_eq!(row(&reg, &closing).state, SessionState::Closing);
        std::fs::remove_file(dir.join("keep")).unwrap();
        // Its harness, launched before the stop too, is no more taken than its instance.
        refused(h, true, AttachRefusal::Closing).await;
        refused(i, false, AttachRefusal::Closing).await;
        let first = first.await.unwrap();
        assert!(matches!(first, Some(StopOutcome::Failed(_))), "{first:?}");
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
        let req = x.harness_at(&x.f.load(""), x.session_paths(&live.id));
        let h = x.launcher.launch_harness(req).await.unwrap();
        refused(h, false, AttachRefusal::NotInference).await;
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
        // Its answer is not this test's: the instance's side may end its round at any time.
        drop(asking(&reg, &closing));
        until(&x, "the workspace's failed attempt", BOUND, || {
            x.oplog_text().contains("\"workspace stop failed\"")
        })
        .await;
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

/// Asserts that `s`, whose stop was asked and whose instance is not its supervisor's, stays
/// closing for the instance alone: its workspace goes, the row names both of the instance's
/// containers, and `session.closed` is not written, also a while later.
async fn assert_waits_for_the_instance(x: &Lx, reg: &Registry, s: &SessionInfo) {
    until(x, "the workspace's removal", BOUND, || {
        row(reg, s).waiting_for == all_three(s)[..2]
    })
    .await;
    assert!(!exists(&s.container), "the workspace is gone");
    // Long enough for a stop that waited for nothing more to write its last entry.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(count(x, "session.closed"), 0, "{:#?}", x.events.all());
    assert_eq!(row(reg, s).state, SessionState::Closing);
    assert_eq!(row(reg, s).waiting_for, all_three(s)[..2]);
}

/// Asserts what a stop request asked at `asked` was answered: `Stopped`, once `session.closed` is
/// written, or `Failed` once a round has waited out the 30 s it gives the instance's work, which
/// a loaded host can pass. An earlier `Failed` would let a shutdown exit with that work running.
/// Then waits until the session is closed.
async fn until_closed(
    x: &Lx,
    asked: Instant,
    stopping: tokio::task::JoinHandle<Option<StopOutcome>>,
) {
    match stopping.await.unwrap() {
        Some(StopOutcome::Stopped) => assert_eq!(count(x, "session.closed"), 1),
        Some(StopOutcome::Failed(why)) => {
            let after = asked.elapsed();
            assert!(after >= Duration::from_secs(30), "{after:?}: {why}");
        }
        None => panic!("the session was not listed"),
    }
    until(x, "session.closed", BOUND, || {
        count(x, "session.closed") > 0
    })
    .await;
}

/// Asserts that the last entry of all is the one `session.closed`, and that no container of
/// `s`'s instance is left.
#[track_caller]
fn assert_closed_last(x: &Lx, s: &SessionInfo) {
    let all = x.events.all();
    assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
    assert_eq!(count(x, "session.closed"), 1, "{all:#?}");
    for name in all_three(s) {
        assert!(!exists(&name), "{name} is left");
    }
}

/// RT-AG-08b: a session stopped while its instance is still launching (its container made, its
/// launch not returned) loses its workspace at once and stays closing until the launch has
/// ended and nothing of it is left. `session.closed` comes after the instance's last entry.
#[test]
fn rt_ag_08b_a_stop_waits_for_an_instance_still_launching() {
    let (dir, _cleanup) = scratch("launching");
    rt().block_on(async {
        let x = Arc::new(Lx::with_podman(|real| launching_podman(&dir, real)));
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        std::fs::write(dir.join("park"), b"").unwrap();
        let launching = {
            let (x, s) = (Arc::clone(&x), s.clone());
            tokio::spawn(async move { launch_on(&x, &s, test_image()).await })
        };
        until(&x, "the parked launch", BOUND, || {
            dir.join("parked").exists()
        })
        .await;
        let (asked, stopping) = (Instant::now(), asking(&reg, &s));
        assert_waits_for_the_instance(&x, &reg, &s).await;
        assert!(exists(&all_three(&s)[1]), "control: its container is there");
        std::fs::remove_file(dir.join("park")).unwrap();
        // Whether the launch still succeeds is its own business: its handle is dropped here.
        drop(launching.await.unwrap());
        until_closed(&x, asked, stopping).await;
        assert_closed_last(&x, &s);
    });
}

/// RT-AUD-03: a failed launch's cleanup that is still retried when its session stops is waited
/// for until its last entry, although the launch was refused long before: the stop leaves the
/// containers to it, and `sandbox.cleaned` comes once, before `session.closed`.
#[test]
fn rt_aud_03_a_failed_launchs_retried_cleanup_ends_before_session_closed() {
    /// The cleanup's pause between two tries.
    const PAUSE: Duration = Duration::from_secs(4);
    let (dir, _cleanup) = scratch("retried");
    rt().block_on(async {
        let pauses = CleanupSchedule::with_pauses([PAUSE; CLEANUP_TRIES - 1]);
        let x = Lx::with_podman_and_cleanup(|real| launching_podman(&dir, real), pauses);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        std::fs::write(dir.join("failcreate"), b"").unwrap();
        std::fs::write(dir.join("rmfail"), "sp-infer-").unwrap();
        assert!(launch_on(&x, &s, test_image()).await.is_err());
        assert_eq!(count(&x, "sandbox.refuse"), 1, "{:#?}", x.events.all());
        let (asked, stopping) = (Instant::now(), asking(&reg, &s));
        assert_waits_for_the_instance(&x, &reg, &s).await;
        assert!(exists(&all_three(&s)[1]), "control: its container is there");
        for event in ["sandbox.cleaned", "sandbox.cleanup_abandoned"] {
            assert_eq!(count(&x, event), 0, "control: {:#?}", x.events.all());
        }
        std::fs::remove_file(dir.join("rmfail")).unwrap();
        until_closed(&x, asked, stopping).await;
        // Long enough for a try of the cleanup that the stop had not waited for.
        tokio::time::sleep(PAUSE + Duration::from_secs(2)).await;
        assert_closed_last(&x, &s);
        assert_eq!(count(&x, "sandbox.cleaned"), 1, "{:#?}", x.events.all());
        assert_eq!(count(&x, "sandbox.stop_failed"), 0, "the stop took over");
    });
}

/// RT-AUD-03: a launch refused as its session stops is still waited for until its
/// `sandbox.refuse` is written, although it holds no container and no model slot by then.
#[test]
fn rt_aud_03_a_failed_launchs_refusal_comes_before_session_closed() {
    rt().block_on(async {
        let x = Arc::new(Lx::new());
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let held = x.events.held(&["sandbox.refuse"]);
        let absent = format!("localhost/sallyport-absent@sha256:{}", "0".repeat(64));
        let launching = {
            let (x, s) = (Arc::clone(&x), s.clone());
            let image = ImageRef::parse(&absent).unwrap();
            tokio::spawn(async move { launch_on(&x, &s, image).await })
        };
        x.events.until_parked("sandbox.refuse", 1).await;
        let (asked, stopping) = (Instant::now(), asking(&reg, &s));
        assert_waits_for_the_instance(&x, &reg, &s).await;
        drop(held);
        assert!(launching.await.unwrap().is_err(), "control: it was refused");
        until_closed(&x, asked, stopping).await;
        assert_eq!(count(&x, "sandbox.refuse"), 1, "{:#?}", x.events.all());
        assert_closed_last(&x, &s);
    });
}

/// RT-AUD-03: the stop of an instance whose handle was dropped is waited for until its last
/// entry, although its container is gone and the slot is free: an `infer.unload` refused at first
/// is written before `session.closed`.
#[test]
fn rt_aud_03_a_dropped_instances_last_entry_comes_before_session_closed() {
    rt().block_on(async {
        // The launcher gives the entry up after three of these, 45 s: later than the looks below.
        let pauses = CleanupSchedule::with_pauses([Duration::from_secs(15); CLEANUP_TRIES - 1]);
        let x = Lx::with_podman_and_cleanup(Path::to_owned, pauses);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let i = launch(&x, &s).await;
        let name = i.name().to_owned();
        x.events.fail(&[UNLOAD_EVENT]);
        drop(i);
        until(&x, "the drop's removal", BOUND, || !exists(&name)).await;
        let (asked, stopping) = (Instant::now(), asking(&reg, &s));
        assert_waits_for_the_instance(&x, &reg, &s).await;
        assert_eq!(count(&x, UNLOAD_EVENT), 0, "control: refused so far");
        x.events.fail(&[]);
        until_closed(&x, asked, stopping).await;
        assert_eq!(count(&x, UNLOAD_EVENT), 1, "{:#?}", x.events.all());
        assert_closed_last(&x, &s);
    });
}

/// RT-AUD-03: a start that fails with an instance of its session there all the same stops its
/// workspace at once and is listed closing until the instance has ended, whose last entry comes
/// before `session.closed`. No caller can launch one for a session it was not told of: here the
/// id is read from the log while `session.start` is held back.
#[test]
fn rt_aud_03_a_failed_starts_instance_ends_before_session_closed() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let held = x.events.held(&["session.start"]);
        let starting = {
            let (reg, v) = (Arc::clone(&reg), Arc::new(x.f.validated("")));
            tokio::spawn(async move { reg.start(v).await })
        };
        x.events.until_parked("session.start", 1).await;
        let logged = x.events.debug();
        let launch = logged.iter().find(|e| e.contains("\"sandbox.launch\""));
        let (_, id) = launch.unwrap().split_once("session: Some(\"").unwrap();
        let mut req = x.inference(x.model(), "unused");
        req.paths = x.session_paths(id.split_once('"').unwrap().0);
        let i = x.launcher.launch_inference(req).await.unwrap();
        x.events.fail(&["session.start"]);
        drop(held);
        assert!(starting.await.unwrap().is_err(), "control: it failed");
        let s = reg.list().pop().expect("the session is listed");
        assert_waits_for_the_instance(&x, &reg, &s).await;
        assert!(exists(i.name()), "control: the instance runs");
        drop(i);
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        assert_closed_last(&x, &s);
        assert_eq!(count(&x, UNLOAD_EVENT), 1, "{:#?}", x.events.all());
        let closed = x.events.args("session.closed").unwrap();
        assert_eq!(closed["reason"], "start-failed");
    });
}

/// RT-AG-08b: what an abandoned launch cleanup left of an instance is removed by its session's
/// stop, by name. While that fails too the stop is answered `Failed`, with one
/// `sandbox.stop_failed`; once it works both containers are gone, the model slot is free, the
/// model can be removed, and nothing is unconfirmed.
///
/// `left`: the prefix of the container the cleanup could not remove.
fn a_stop_removes_what_an_abandoned_cleanup_left(left: &str) {
    use sally_core::library::{Entry, LibraryError};
    let (dir, _cleanup) = scratch(&format!("abandoned-{left}"));
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| launching_podman(&dir, real), SHORT);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let other = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let (lib, entry, model) = common::model::library(&x.f.root, "abandoned");
        std::fs::write(dir.join("failcreate"), b"").unwrap();
        std::fs::write(dir.join("rmfail"), left).unwrap();
        let mut req = x.inference(model, "unused");
        req.paths = x.session_paths(&s.id);
        assert!(x.launcher.launch_inference(req).await.is_err());
        until(&x, "the abandoned cleanup", BOUND * 2, || {
            count(&x, "sandbox.cleanup_abandoned") > 0
        })
        .await;
        std::fs::remove_file(dir.join("failcreate")).unwrap();
        let [probe, name, _] = all_three(&s);
        assert!(exists(&format!("{left}{}", s.id)), "control: it is left");

        let answer = reg.stop(&s.id, StopReason::Request).await;
        let Some(StopOutcome::Failed(why)) = answer else {
            panic!("{answer:?}")
        };
        assert!(why.contains(&probe) && why.contains(&name), "{why}");
        assert!(!exists(&s.container), "the workspace is gone all the same");
        let failed = x.events.args("sandbox.stop_failed").unwrap();
        assert_eq!(failed["role"], "inference", "{failed}");
        assert_eq!(failed["container"], format!("{left}{}", s.id), "{failed}");
        let busy = launch_on(&x, &other, test_image()).await.unwrap_err();
        assert!(
            busy.to_string().contains(&name),
            "control: the slot: {busy}"
        );
        let used = lib.remove(entry.digest(), |_: &Entry| true).unwrap_err();
        assert!(matches!(used, LibraryError::InUse(_)), "control: {used:?}");
        let left = x.launcher.unconfirmed_containers();
        assert_eq!(left, [s.id.as_str()], "control: it is unconfirmed");

        std::fs::remove_file(dir.join("rmfail")).unwrap();
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        assert_closed_last(&x, &s);
        assert_eq!(count(&x, "sandbox.stop_failed"), 1, "{:#?}", x.events.all());
        assert_eq!(count(&x, "sandbox.cleaned"), 1, "{:#?}", x.events.all());
        assert_eq!(x.launcher.unconfirmed_containers(), Vec::<String>::new());
        lib.remove(entry.digest(), |_: &Entry| true).unwrap();
        let next = launch(&x, &other).await;
        reg.attach_instance(next).await.unwrap();
        let stopped = reg.stop(&other.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}

#[test]
fn rt_ag_08b_a_stop_removes_the_instance_an_abandoned_cleanup_left() {
    a_stop_removes_what_an_abandoned_cleanup_left("sp-infer-");
}

#[test]
fn rt_ag_08b_a_stop_removes_the_probe_an_abandoned_cleanup_left() {
    a_stop_removes_what_an_abandoned_cleanup_left("sp-probe-infer-");
}

/// RT-AUD-03: a `sandbox.stop_failed` that the audit log refuses while a session's stop cannot
/// remove what an abandoned launch cleanup left of its instance is written at a later failed
/// round, once. Control: `rt_ag_08b_a_stop_removes_the_instance_an_abandoned_cleanup_left` (the
/// entry at the first round, with a log that takes it).
#[test]
fn rt_aud_03_an_abandoned_instances_refused_stop_failed_is_written_at_a_later_round() {
    let (dir, _cleanup) = scratch("abandoned-refused");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| launching_podman(&dir, real), SHORT);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        std::fs::write(dir.join("failcreate"), b"").unwrap();
        std::fs::write(dir.join("rmfail"), "sp-infer-").unwrap();
        assert!(launch_on(&x, &s, test_image()).await.is_err());
        until(&x, "the abandoned cleanup", BOUND * 2, || {
            count(&x, "sandbox.cleanup_abandoned") > 0
        })
        .await;
        let [_, name, _] = all_three(&s);
        assert!(exists(&name), "control: it is left");
        x.events.fail(&["sandbox.stop_failed"]);
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert!(
            matches!(stopped, Some(StopOutcome::Failed(_))),
            "{stopped:?}"
        );
        written_at_a_later_round(&x, &name).await;
        let again = reg.stop(&s.id, StopReason::Request).await;
        assert!(matches!(again, Some(StopOutcome::Failed(_))), "{again:?}");
        std::fs::remove_file(dir.join("rmfail")).unwrap();
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        assert_closed_last(&x, &s);
        assert_eq!(count(&x, "sandbox.stop_failed"), 1, "{:#?}", x.events.all());
    });
}

/// RT-AG-08b: a session that is stopping gets no instance: a launch for it is refused
/// `no-session` and makes nothing, although its workspace is still there.
#[test]
fn rt_ag_08b_a_stopping_session_launches_no_instance() {
    let (dir, _cleanup) = scratch("door");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| keeping_podman(&dir, real), LONG);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        std::fs::write(dir.join("keep"), &s.container).unwrap();
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert!(
            matches!(stopped, Some(StopOutcome::Failed(_))),
            "{stopped:?}"
        );
        assert!(exists(&s.container), "control: its workspace is there");
        assert_eq!(row(&reg, &s).waiting_for, [s.container.as_str()]);
        let e = launch_on(&x, &s, test_image()).await.unwrap_err();
        let refusal = x.events.args("sandbox.refuse").unwrap();
        assert_eq!(refusal["reason"], "no-session", "{e}: {refusal}");
        assert_eq!(count(&x, "infer.load"), 0, "{:#?}", x.events.all());
        // Control: the same launch for a session that is not stopping.
        let live = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        drop(launch(&x, &live).await);
        let stopped = reg.stop(&live.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        std::fs::remove_file(dir.join("keep")).unwrap();
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}

/// A session is listed closing from its stop's first step, so during its drain already, with the
/// containers it waits for: its own instance's one container, then its workspace.
#[test]
fn a_session_in_its_drain_is_listed_closing() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (manifest, _) = writing(&x, "draining");
        let (s, name) = with_instance(&x, &reg, &manifest).await;
        assert_eq!(row(&reg, &s), s, "control: running, waiting for nothing");
        let (mut conn, _dir) = agent(&x, &s).await;
        let held = x.events.held(&["tool.result"]);
        conn.write_all(write_call(1, "late").as_bytes())
            .await
            .unwrap();
        x.events.until_parked("tool.result", 1).await;
        let stopping = asking(&reg, &s);
        // The drain lasts at most 5 s, and the call it waits for is held.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(count(&x, "session.stop"), 0, "control: still in its drain");
        assert_eq!(row(&reg, &s).state, SessionState::Closing);
        assert_eq!(row(&reg, &s).waiting_for, [name, s.container.clone()]);
        drop(held);
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        assert!(reg.list().is_empty());
    });
}

/// The order of the end of a session with a harness: its stop entry before the instance's.
const ORDER_OF_THREE: [&str; 6] = [
    UNLOAD_EVENT,
    "session.stop",
    "sandbox.stop harness",
    "sandbox.stop inference",
    "sandbox.stop workspace",
    "session.closed",
];

/// RT-AG-08b, RT-AUD-03: a session owns the harness it is handed beside its instance, and its
/// stop begins with the harness: its `sandbox.stop` comes first, then the instance's, then the
/// workspace's, and `session.closed` once all three are gone. A second harness is not launched,
/// and an instance is not taken for one.
#[test]
fn rt_ag_08b_a_session_stops_its_harness_then_its_instance_then_its_workspace() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (s, instance) = with_instance(&x, &reg, "").await;
        let [_, harness] = harness_names(&s);
        let h = launch_harness(&x, &s).await.unwrap();
        assert_eq!(h.name(), harness);
        reg.attach_harness(h).await.unwrap();
        let second = launch_harness(&x, &s).await.unwrap_err();
        assert!(second.to_string().contains(&harness), "{second}");
        tokio::time::sleep(Duration::from_secs(1)).await;
        for name in [&harness, &instance, &s.container] {
            assert!(exists(name), "control: {name} runs on");
        }
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        let all = x.events.all();
        assert_eq!(ends_but_the_harnesss(&all), ORDER_OF_THREE, "{all:#?}");
        assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
        for name in [&harness, &instance, &s.container] {
            assert!(!exists(name), "{name} is left");
        }
        let live = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let e = reg
            .attach_harness(launch(&x, &live).await)
            .await
            .unwrap_err();
        assert_eq!(e.reason, AttachRefusal::NotHarness);
        drop(e.instance.expect("the handle comes back"));
        let stopped = reg.stop(&live.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}

/// RT-AG-08b: a harness whose removal hangs holds back neither the instance nor the workspace,
/// which are gone while that `podman rm` still waits. The session's id stays live for it, so no
/// sweep takes the container; the stop is not answered, and `session.closed` is last.
#[test]
fn rt_ag_08b_a_harness_whose_removal_hangs_holds_back_neither_of_the_others() {
    let (dir, _cleanup) = scratch("hung-harness");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| hanging_podman(&dir, real), LONG);
        let reg = registry(&x);
        let (s, instance) = with_instance(&x, &reg, "").await;
        let h = launch_harness(&x, &s).await.unwrap();
        let name = h.name().to_owned();
        std::fs::write(dir.join("hang"), h.container()).unwrap();
        reg.attach_harness(h).await.unwrap();
        let stopping = asking(&reg, &s);
        // Well inside the 120 s after which podman's own time limit would end that `rm`.
        until(&x, "the other two removals", BOUND, || {
            !exists(&s.container) && !exists(&instance)
        })
        .await;
        assert!(dir.join("hung").exists(), "control: the removal hangs");
        until(&x, "the others' names", BOUND, || {
            row(&reg, &s).waiting_for == [name.as_str()]
        })
        .await;
        let swept = x.launcher.remove_orphans(&x.scope, Sweep::Periodic).await;
        assert!(swept.unwrap().is_empty(), "its session's stop owns it");
        assert!(exists(&name), "control: the harness is there");
        // Long enough for an answer on the others' ends alone to show.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!stopping.is_finished(), "answered without the harness");
        assert_eq!(count(&x, "session.closed"), 0, "{:#?}", x.events.all());
        std::fs::remove_file(dir.join("hang")).unwrap();
        assert_eq!(stopping.await.unwrap(), Some(StopOutcome::Stopped));
        let all = x.events.all();
        assert_eq!(ends_but_the_harnesss(&all), ORDER_OF_THREE, "{all:#?}");
        assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
        assert!(!exists(&name));
    });
}

/// RT-AUD-03: a harness whose stop fails for two rounds beside an instance whose stop does not
/// succeed: each has its own `sandbox.stop_failed`, once; the session stays listed closing for
/// what is left, with no `session.closed`, until the last container is confirmed gone, and no
/// entry follows that one.
#[test]
fn rt_aud_03_a_session_is_closed_only_once_its_harness_and_its_instance_are_gone() {
    let (dir, _cleanup) = scratch("two-kept");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| keeping_podman(&dir, real), SHORT);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let (i, h) = (launch(&x, &s).await, launch_harness(&x, &s).await.unwrap());
        let (instance, harness) = (i.name().to_owned(), h.name().to_owned());
        let kept = i.container().to_owned();
        std::fs::write(dir.join("keep"), format!("{kept}\n{}\n", h.container())).unwrap();
        reg.attach_instance(i).await.unwrap();
        reg.attach_harness(h).await.unwrap();
        let answer = reg.stop(&s.id, StopReason::Request).await;
        let Some(StopOutcome::Failed(why)) = answer else {
            panic!("{answer:?}")
        };
        assert!(why.contains(&format!("{harness}, {instance}")), "{why}");
        assert!(!exists(&s.container), "the workspace is gone all the same");
        let rounds = || {
            let log = x.oplog_text();
            let of = |l: &&str| l.contains("\"session harness not confirmed gone\"");
            log.lines().filter(of).count()
        };
        until(&x, "the harness's second round", BOUND * 2, || rounds() > 1).await;
        let both = [harness.as_str(), instance.as_str()];
        assert_eq!(row(&reg, &s).waiting_for, both);
        // The harness's next round succeeds, the instance's go on failing. In one step: no `rm`
        // finds the file empty.
        std::fs::write(dir.join("next"), &kept).unwrap();
        std::fs::rename(dir.join("next"), dir.join("keep")).unwrap();
        until(&x, "the harness's removal", BOUND, || {
            row(&reg, &s).waiting_for == [instance.as_str()]
        })
        .await;
        assert!(!exists(&harness) && exists(&instance));
        // Long enough for a stop that waited for nothing more to write its last entry.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(count(&x, "session.closed"), 0, "{:#?}", x.events.all());
        assert_eq!(row(&reg, &s).state, SessionState::Closing);
        std::fs::remove_file(dir.join("keep")).unwrap();
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        let all = x.events.all();
        assert_eq!(ends_but_the_harnesss(&all), ORDER_OF_THREE, "{all:#?}");
        assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
        let failed = all.iter().filter(|(e, _)| e == "sandbox.stop_failed");
        let mut roles: Vec<_> = failed.map(|(_, a)| a["role"].clone()).collect();
        roles.sort_by_key(ToString::to_string);
        assert_eq!(roles, [json!("harness"), json!("inference")], "{all:#?}");
        assert!(!exists(&instance));
    });
}

/// RT-AG-08b: a session stopped while its harness is still launching (its container made, not
/// started) starts nothing any more: the launch is refused `no-session` before its
/// `podman start`. The stop waits for it, and `session.closed` comes after its last entry.
#[test]
fn rt_ag_08b_a_harness_still_launching_when_its_session_stops_never_starts() {
    let (dir, _cleanup) = scratch("launching-harness");
    rt().block_on(async {
        let x = Arc::new(Lx::with_podman(|real| launching_podman(&dir, real)));
        let reg = registry(&x);
        let started = dir.join("started");
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        // Control: a harness of a session that is not stopping is started.
        std::fs::remove_file(&started).unwrap();
        let h = launch_harness(&x, &s).await.unwrap();
        assert!(started.exists(), "control: a launch asks for a start");
        x.launcher.stop_role(h).await.unwrap();
        std::fs::remove_file(&started).unwrap();

        std::fs::write(dir.join("park"), b"").unwrap();
        let launching = {
            let (x, s) = (Arc::clone(&x), s.clone());
            tokio::spawn(async move { launch_harness(&x, &s).await })
        };
        until(&x, "the parked launch", BOUND, || {
            dir.join("parked").exists()
        })
        .await;
        let (asked, stopping) = (Instant::now(), asking(&reg, &s));
        let names = harness_names(&s);
        until(&x, "the workspace's removal", BOUND, || {
            row(&reg, &s).waiting_for == names
        })
        .await;
        assert!(exists(&names[1]), "control: its container is there");
        // Long enough for a stop that waited for nothing more to write its last entry.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(count(&x, "session.closed"), 0, "{:#?}", x.events.all());
        std::fs::remove_file(dir.join("park")).unwrap();
        let e = launching.await.unwrap().unwrap_err();
        assert!(!started.exists(), "it was started: {e}");
        let refusal = x.events.args("sandbox.refuse").unwrap();
        assert_eq!(refusal["reason"], "no-session", "{e}: {refusal}");
        assert_eq!(refusal["role"], "harness", "{refusal}");
        until_closed(&x, asked, stopping).await;
        let all = x.events.all();
        assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
        for name in names {
            assert!(!exists(&name), "{name} is left");
        }
    });
}

/// RT-AG-08b: a session that is stopping gets no harness: a launch for it is refused
/// `no-session` and makes nothing, although its workspace is still there.
#[test]
fn rt_ag_08b_a_stopping_session_launches_no_harness() {
    let (dir, _cleanup) = scratch("harness-door");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| keeping_podman(&dir, real), LONG);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        // Control: the same launch before the stop.
        let h = launch_harness(&x, &s).await.unwrap();
        x.launcher.stop_role(h).await.unwrap();
        let launches = count(&x, "sandbox.launch");
        std::fs::write(dir.join("keep"), &s.container).unwrap();
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert!(
            matches!(stopped, Some(StopOutcome::Failed(_))),
            "{stopped:?}"
        );
        assert!(exists(&s.container), "control: its workspace is there");
        let e = launch_harness(&x, &s).await.unwrap_err();
        let refusal = x.events.args("sandbox.refuse").unwrap();
        assert_eq!(refusal["reason"], "no-session", "{e}: {refusal}");
        assert_eq!(count(&x, "sandbox.launch"), launches, "nothing was made");
        std::fs::remove_file(dir.join("keep")).unwrap();
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
    });
}

/// RT-AG-08b: what an abandoned launch cleanup left of a harness is removed by its session's
/// stop, by name. While that fails too the stop is answered `Failed`, with one
/// `sandbox.stop_failed`, and no sweep takes the container; once it works nothing is left and
/// nothing is unconfirmed.
///
/// `left`: the prefix of the container the cleanup could not remove.
fn a_stop_removes_what_an_abandoned_harness_cleanup_left(left: &str) {
    let (dir, _cleanup) = scratch(&format!("abandoned-{left}"));
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| launching_podman(&dir, real), SHORT);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        std::fs::write(dir.join("failcreate"), b"").unwrap();
        std::fs::write(dir.join("rmfail"), left).unwrap();
        assert!(launch_harness(&x, &s).await.is_err());
        until(&x, "the abandoned cleanup", BOUND * 2, || {
            count(&x, "sandbox.cleanup_abandoned") > 0
        })
        .await;
        let name = format!("{left}{}", s.id);
        assert!(exists(&name), "control: it is left");

        let answer = reg.stop(&s.id, StopReason::Request).await;
        let Some(StopOutcome::Failed(why)) = answer else {
            panic!("{answer:?}")
        };
        assert!(why.contains(&harness_names(&s).join(", ")), "{why}");
        assert!(!exists(&s.container), "the workspace is gone all the same");
        let failed = x.events.args("sandbox.stop_failed").unwrap();
        assert_eq!(failed["role"], "harness", "{failed}");
        assert_eq!(failed["container"], name, "{failed}");
        let swept = x.launcher.remove_orphans(&x.scope, Sweep::Periodic).await;
        assert!(swept.unwrap().is_empty(), "its session's stop owns it");
        let unconfirmed = x.launcher.unconfirmed_containers();
        assert_eq!(unconfirmed, [s.id.as_str()], "control: it is unconfirmed");

        std::fs::remove_file(dir.join("rmfail")).unwrap();
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        let all = x.events.all();
        assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
        assert_eq!(count(&x, "sandbox.stop_failed"), 1, "{all:#?}");
        assert_eq!(count(&x, "sandbox.cleaned"), 1, "{all:#?}");
        assert_eq!(x.launcher.unconfirmed_containers(), Vec::<String>::new());
        for name in harness_names(&s) {
            assert!(!exists(&name), "{name} is left");
        }
    });
}

#[test]
fn rt_ag_08b_a_stop_removes_the_harness_an_abandoned_cleanup_left() {
    a_stop_removes_what_an_abandoned_harness_cleanup_left("sp-h-");
}

#[test]
fn rt_ag_08b_a_stop_removes_the_harness_probe_an_abandoned_cleanup_left() {
    a_stop_removes_what_an_abandoned_harness_cleanup_left("sp-probe-h-");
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
        assert_eq!(ends_but_the_harnesss(&all), ORDER, "{all:#?}");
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
