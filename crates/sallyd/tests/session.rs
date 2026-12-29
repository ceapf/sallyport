//! Task 12 with real containers: the session registry's start order, its stop
//! reasons, and one `session.stop` per `session.start`, never two.
//!
//! The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sally_core::audit::{AuditError, NewEntry};
use sally_core::manifest::AuditLevel;
use sallyd::approvals::Decision;
use sallyd::approvals::hub::{Hub, Note};
use sallyd::sandbox::{AuditSink, LaunchError};
use sallyd::session::{
    AGENT_SOCK, ChatSource, ClientLeft, Registry, SessionState, StartError, StopOutcome, StopReason,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

mod common;
use common::container::*;
use common::egress::tls_upstream;
use common::served::uptime;
use common::*;

type Hook = Box<dyn Fn(&Path) -> Result<(), AuditError> + Send + Sync>;

/// The registry's audit sink: forwards to the fixture's events, keeps every entry's `Debug`
/// form (which shows its session id), runs `hook` (with the sessions' socket root) when
/// `session.start` is appended, before it is recorded, and panics on an append of `panic_on`
/// (the append's task then fails).
struct Hooked {
    events: Arc<Events>,
    sockets: PathBuf,
    hook: Mutex<Option<Hook>>,
    debug: Mutex<Vec<String>>,
    panic_on: Mutex<Option<&'static str>>,
}

impl AuditSink for Hooked {
    fn append(&self, e: NewEntry, level: AuditLevel) -> Result<(), AuditError> {
        if self
            .panic_on
            .lock()
            .unwrap()
            .is_some_and(|p| p == e.event())
        {
            panic!("the test's audit sink panics on {}", e.event());
        }
        if e.event() == "session.start"
            && let Some(h) = self.hook.lock().unwrap().as_ref()
        {
            h(&self.sockets)?;
        }
        self.debug.lock().unwrap().push(format!("{e:?}"));
        self.events.append(e, level)
    }
}

struct Rx {
    x: Lx,
    reg: Arc<Registry>,
    sink: Arc<Hooked>,
    /// The registry's operational log.
    log: Lines,
}

impl Rx {
    /// Waits until the operational log holds `needle`; panics after 10 s.
    async fn until_logged(&self, needle: &str) {
        until(needle, Duration::from_secs(10), || {
            String::from_utf8_lossy(&self.log.0.lock().unwrap()).contains(needle)
        })
        .await;
    }
}

fn registry() -> Rx {
    registry_with(Some(test_image()))
}

fn registry_with(default_image: Option<sallyd::sandbox::ImageRef>) -> Rx {
    registry_hub(default_image, Arc::new(Hub::default()))
}

/// A registry whose prompts go to `hub` (a watcher on it answers them).
fn registry_hub(default_image: Option<sallyd::sandbox::ImageRef>, hub: Arc<Hub>) -> Rx {
    registry_over(Lx::new(), default_image, hub)
}

/// A registry over the launcher of `x`.
fn registry_over(x: Lx, default_image: Option<sallyd::sandbox::ImageRef>, hub: Arc<Hub>) -> Rx {
    let sink = Arc::new(Hooked {
        events: x.events.clone(),
        sockets: x.xdg.join("sallyport/sessions"),
        hook: Mutex::new(None),
        debug: Mutex::new(Vec::new()),
        panic_on: Mutex::new(None),
    });
    let log = Lines::default();
    let reg = x.registry_hub(
        sink.clone(),
        default_image,
        sallyd::oplog::Oplog::new(log.clone()),
        hub,
    );
    Rx { x, reg, sink, log }
}

/// The `agent.sock` files under `root` (`sessions/<id>/harness/agent.sock`).
fn agent_socks(root: &Path) -> Vec<PathBuf> {
    let Ok(dirs) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    dirs.filter_map(|d| {
        let p = d.ok()?.path().join("harness").join(AGENT_SOCK);
        p.exists().then_some(p)
    })
    .collect()
}

/// The events of session-level entries, in order.
fn session_events(x: &Lx) -> Vec<String> {
    x.events
        .list()
        .into_iter()
        .filter(|e| e.starts_with("session.") || e.starts_with("sandbox."))
        .collect()
}

/// The reasons of the `entry` entries, in order.
fn reasons(x: &Lx, entry: &str) -> Vec<String> {
    x.events
        .all()
        .into_iter()
        .filter(|(e, _)| e == entry)
        .map(|(_, a)| a["reason"].as_str().unwrap().to_owned())
        .collect()
}

fn stops(x: &Lx) -> Vec<String> {
    reasons(x, "session.stop")
}

/// The reasons of the `session.closed` entries (#94), in order.
fn closes(x: &Lx) -> Vec<String> {
    reasons(x, "session.closed")
}

async fn until(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + limit;
    while std::time::Instant::now() < end {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The start order: `sandbox.launch` and `session.start` are written before `agent.sock` exists;
/// the socket is 0600; a requested stop writes one `session.stop` before `sandbox.stop` and removes
/// the container.
#[test]
fn a_session_starts_in_order_and_stops_once_on_request() {
    rt().block_on(async {
        let r = registry();
        let seen = Arc::new(Mutex::new(None));
        let s = Arc::clone(&seen);
        *r.sink.hook.lock().unwrap() = Some(Box::new(move |root| {
            *s.lock().unwrap() = Some(agent_socks(root).len());
            Ok(())
        }));
        let v = Arc::new(r.x.f.validated(""));
        let info = r.reg.start(v).await.unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            Some(0),
            "agent.sock before session.start"
        );
        assert!(
            info.id.starts_with(&format!("{}-", r.x.scope)),
            "{}",
            info.id
        );
        let socks = agent_socks(&r.sink.sockets);
        assert_eq!(socks.len(), 1);
        let mode = std::fs::metadata(&socks[0]).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(exists(&info.container));
        assert_eq!(r.reg.list(), std::slice::from_ref(&info));
        assert!(r.reg.desk(&info.id).is_some());
        let a = r.x.events.args("session.start").unwrap();
        assert_eq!(a["model"]["kind"], "none");

        let out = r.reg.stop(&info.id, StopReason::Request).await;
        assert_eq!(out, Some(StopOutcome::Stopped));
        assert!(!exists(&info.container));
        assert!(r.reg.list().is_empty());
        assert!(r.reg.desk(&info.id).is_none());
        assert_eq!(r.reg.stop(&info.id, StopReason::Request).await, None);
        assert_eq!(
            session_events(&r.x),
            [
                "sandbox.launch",
                "session.start",
                "session.stop",
                "sandbox.stop",
                "session.closed"
            ]
        );
        assert_eq!(stops(&r.x), ["request"]);
        assert_eq!(closes(&r.x), ["request"]);
    });
}

/// A manifest with one acknowledged risk and its warning: shell commands run unapproved.
const RISKY_SHELL: &str = "tools:\n  builtin: [shell]\n  shell: allow\n  \
                           destructive_requires_approval: false\n  acknowledge_unapproved: [shell]\n";

/// Three acknowledgements in effect: egress to any host, shell commands unapproved, and fetch
/// writes unapproved while a folder is mounted.
const THREE_RISKS: &str = "filesystem:\n  mounts:\n    - {host: \"~/code/myproject\", \
                           guest: /workspace/p, mode: ro}\nnetwork:\n  mode: proxy\n  allow:\n    \
                           - host: \"*\"\n  acknowledge_unrestricted_egress: true\ntools:\n  \
                           builtin: [shell, fetch]\n  shell: allow\n  \
                           destructive_requires_approval: false\n  fetch_writes: allow\n  \
                           acknowledge_unapproved: [shell, fetch]\n";

/// RT-MAN-03, the launch half: a launch records each acknowledged risk in effect, one entry per
/// acknowledgement in the validator's order, and the validator's warnings (code and field only)
/// in the session's log before anything is launched, hence before `session.start`. Control: the
/// one-risk manifest whose shell commands need approval acknowledges nothing and records neither.
#[test]
fn rt_man_03_a_launch_records_each_acknowledged_risk_and_the_warnings_before_session_start() {
    rt().block_on(async {
        let r = registry();
        let v = r.x.f.validated(THREE_RISKS);
        let order = v.manifest.acknowledged_risks().to_vec();
        let codes: Vec<Value> = v
            .warnings
            .iter()
            .map(|w| json!({"code": w.code.to_string(), "path": w.path}))
            .collect();
        let info = r.reg.start(Arc::new(v)).await.unwrap();
        let all = r.x.events.list();
        let at = |name: &str| {
            all.iter()
                .position(|e| e == name)
                .unwrap_or_else(|| panic!("{name} not in {all:?}"))
        };
        // One entry per acknowledgement, in the validator's order, all before the warnings.
        let risks: Vec<Value> =
            r.x.events
                .all()
                .into_iter()
                .filter(|(event, _)| event == "manifest.acknowledged_risk")
                .map(|(_, args)| args)
                .collect();
        assert_eq!(
            order,
            [
                "network.acknowledge_unrestricted_egress",
                "tools.acknowledge_unapproved: shell",
                "tools.acknowledge_unapproved: fetch"
            ]
        );
        let want: Vec<Value> = order.iter().map(|risk| json!({ "risk": risk })).collect();
        assert_eq!(risks, want, "{all:?}");
        let last_risk = all
            .iter()
            .rposition(|e| e == "manifest.acknowledged_risk")
            .unwrap();
        assert!(last_risk < at("manifest.warn"), "{all:?}");
        assert!(at("manifest.warn") < at("sandbox.launch"), "{all:?}");
        assert!(at("sandbox.launch") < at("session.start"), "{all:?}");
        let warn = r.x.events.args("manifest.warn").unwrap();
        assert!(codes.len() > 1, "{codes:?}");
        assert_eq!(warn, json!({"count": codes.len(), "warnings": codes}));
        assert_eq!(
            r.reg.stop(&info.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );

        let r = registry();
        let quiet = RISKY_SHELL
            .replace("shell: allow", "shell: approve")
            .replace("  acknowledge_unapproved: [shell]\n", "");
        let info = r
            .reg
            .start(Arc::new(r.x.f.validated(&quiet)))
            .await
            .unwrap();
        let all = r.x.events.list();
        assert!(all.iter().all(|e| !e.starts_with("manifest.")), "{all:?}");
        assert_eq!(
            r.reg.stop(&info.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
    });
}

/// A failed append of either record of what the validation accepted, or an append whose task
/// failed, refuses the start before anything is launched (SI-4): no `sandbox.launch`, no
/// container, nothing listed. The failure names the entry and the session the start minted.
#[test]
fn an_unrecorded_acknowledged_risk_or_warning_launches_nothing() {
    rt().block_on(async {
        for (event, panics) in [
            ("manifest.acknowledged_risk", false),
            ("manifest.warn", false),
            ("manifest.warn", true),
        ] {
            let r = registry();
            if panics {
                *r.sink.panic_on.lock().unwrap() = Some(event);
            } else {
                r.x.events.fail(&[event]);
            }
            let v = Arc::new(r.x.f.validated(RISKY_SHELL));
            let e = r.reg.start(v).await.unwrap_err();
            let (id, failed, prefix) = match &e {
                StartError::Audit { id, event, .. } if !panics => (id, event, "audit"),
                StartError::Join { id, event, .. } if panics => (id, event, "audit task"),
                _ => panic!("{event} {panics}: {e}"),
            };
            assert_eq!(failed, event);
            assert!(
                e.to_string().starts_with(&format!("{prefix}: {event}: ")),
                "{e}"
            );
            // The id is the session's own: the entry written before the failure carries it.
            if event == "manifest.warn" {
                let debug = r.sink.debug.lock().unwrap().clone();
                assert!(
                    debug
                        .iter()
                        .any(|d| d.contains("manifest.acknowledged_risk")
                            && d.contains(&format!("{id:?}"))),
                    "{id}: {debug:?}"
                );
            } else {
                assert!(id.starts_with(&format!("{}-", r.x.scope)), "{id}");
            }
            let all = r.x.events.list();
            assert!(
                all.iter().all(|e| !e.starts_with("sandbox.")),
                "{event}: {all:?}"
            );
            assert!(r.reg.list().is_empty(), "{event}");
            assert!(agent_socks(&r.sink.sockets).is_empty(), "{event}");
            assert!(!r.x.listed(), "{event}: a container of this test is left");
        }
    });
}

/// A failed `session.start` append binds nothing and stops the workspace. Its entry may have
/// reached the log before the error, so a best-effort `session.stop` (`start-failed`) follows
/// (security review L6): never a `session.start` without its stop.
#[test]
fn an_unaudited_session_start_binds_nothing_and_stops_the_workspace() {
    rt().block_on(async {
        let r = registry();
        *r.sink.hook.lock().unwrap() =
            Some(Box::new(|_| Err(AuditError::InvalidEntry("fake failure"))));
        let v = Arc::new(r.x.f.validated(""));
        let e = r.reg.start(v).await.unwrap_err();
        assert!(
            matches!(&e, StartError::Audit { event, .. } if event == "session.start"),
            "{e}"
        );
        assert!(agent_socks(&r.sink.sockets).is_empty());
        assert!(r.reg.list().is_empty());
        assert_eq!(
            session_events(&r.x),
            [
                "sandbox.launch",
                "session.stop",
                "sandbox.stop",
                "session.closed"
            ]
        );
        assert_eq!(stops(&r.x), ["start-failed"]);
        assert_eq!(closes(&r.x), ["start-failed"]);
        // The fixture's own match: scope `…-1` never matches `…-18`, a test running beside
        // this one.
        assert!(!r.x.listed(), "a container of this test is left");
    });
}

/// Rust review HIGH: the workspace of a failed start that cannot be confirmed gone is not left to
/// an untracked retry loop. It stays listed as closing (with no desk: its session never
/// started); a stop request retries it, and shutdown counts it while it still fails and clears
/// it once it stops. Its `session.closed` (`start-failed`) is written only then (#94).
/// Here the stop fails after removal (the `sandbox.stop` append), so it waits for no container;
/// `tests/closed.rs` covers one that really stays.
#[test]
fn a_failed_starts_workspace_not_confirmed_gone_stays_listed_and_is_retried() {
    rt().block_on(async {
        let r = registry();
        r.x.events
            .fail(&["session.start", "session.stop", "sandbox.stop"]);
        let v = Arc::new(r.x.f.validated(""));
        let e = r.reg.start(v).await.unwrap_err();
        assert!(matches!(e, StartError::Audit { .. }), "{e}");
        let listed = r.reg.list();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].state, SessionState::Closing);
        // The container went; only its entry was refused.
        assert_eq!(listed[0].waiting_for, Vec::<String>::new());
        let id = listed[0].id.clone();
        assert!(r.reg.desk(&id).is_none() && r.reg.reporter(&id).is_none());
        assert!(matches!(
            r.reg.stop(&id, StopReason::Request).await,
            Some(StopOutcome::Failed(_))
        ));
        assert_eq!(r.reg.shutdown().await, std::slice::from_ref(&id));
        // Still closing: no `session.closed` yet, at the request or at shutdown (#94).
        assert!(
            !session_events(&r.x)
                .iter()
                .any(|e| e.starts_with("session."))
        );
        r.x.events.fail(&[]);
        assert!(r.reg.shutdown().await.is_empty());
        assert!(r.reg.list().is_empty());
        // Once its stop succeeded: `session.closed` once, last, its only session entry.
        let session: Vec<String> = session_events(&r.x)
            .into_iter()
            .filter(|e| e.starts_with("session."))
            .collect();
        assert_eq!(session, ["session.closed"]);
        assert_eq!(r.x.events.list().last().unwrap(), "session.closed");
        assert_eq!(closes(&r.x), ["start-failed"]);
    });
}

/// RT-AUD-03, a launch the launcher refused writes no session entry: with no bundled image, a
/// manifest without `runtime.image` fails at the launcher: no `session.start`, no socket,
/// nothing listed.
///
/// Control: in-test, first. The same manifest on a registry with a default image: the same
/// probes, the session-level entries, the agent sockets and the listing, see it started.
#[test]
fn rt_aud_03_no_default_image_starts_nothing() {
    rt().block_on(async {
        let c = registry();
        let info = c
            .reg
            .start(Arc::new(c.x.f.validated("")))
            .await
            .expect("control: the session starts");
        assert!(
            session_events(&c.x).iter().any(|e| e == "session.start"),
            "control: the probe misses session.start: {:?}",
            session_events(&c.x)
        );
        assert_eq!(
            agent_socks(&c.sink.sockets).len(),
            1,
            "control: the probe misses the agent socket"
        );
        assert_eq!(
            c.reg.list().len(),
            1,
            "control: the probe misses the session"
        );
        assert_eq!(
            c.reg.stop(&info.id, StopReason::Request).await,
            Some(StopOutcome::Stopped),
            "control: the stop"
        );

        let r = registry_with(None);
        let v = Arc::new(r.x.f.validated(""));
        let e = r.reg.start(v).await.unwrap_err();
        assert!(
            matches!(e, StartError::Launch(LaunchError::NoDefaultImage)),
            "{e}"
        );
        assert_eq!(session_events(&r.x), ["sandbox.refuse"]);
        assert!(agent_socks(&r.sink.sockets).is_empty());
        assert!(r.reg.list().is_empty());
    });
}

/// A bind failure after `session.start` ends the session `start-failed`, exactly once.
#[test]
fn a_bind_failure_ends_the_session_start_failed() {
    rt().block_on(async {
        let r = registry();
        // Occupies the socket's name, so the bind fails with EADDRINUSE.
        *r.sink.hook.lock().unwrap() = Some(Box::new(|root| {
            for d in std::fs::read_dir(root).unwrap() {
                std::fs::write(d.unwrap().path().join("harness").join(AGENT_SOCK), b"").unwrap();
            }
            Ok(())
        }));
        let v = Arc::new(r.x.f.validated(""));
        let e = r.reg.start(v).await.unwrap_err();
        assert!(
            matches!(&e, StartError::Socket { id, .. } if id.starts_with(&r.x.scope)),
            "{e}"
        );
        assert!(r.reg.list().is_empty());
        assert_eq!(
            session_events(&r.x),
            [
                "sandbox.launch",
                "session.start",
                "session.stop",
                "sandbox.stop",
                "session.closed"
            ]
        );
        assert_eq!(stops(&r.x), ["start-failed"]);
        assert_eq!(closes(&r.x), ["start-failed"]);
    });
}

/// A container that ends on its own ends its session `relay-lost` (its entry is the relay), and
/// the dead session gives back its claims: the same writable mount launches again.
#[test]
fn a_container_that_exits_ends_its_session_and_frees_its_mounts() {
    rt().block_on(async {
        let r = registry();
        let v = Arc::new(r.x.f.validated(&mounts(&[mount(
            "~/code/myproject",
            "/workspace/p",
            "rw",
        )])));
        let info = r.reg.start(Arc::clone(&v)).await.unwrap();
        r.x.hermetic(&["kill".to_owned(), info.container.clone()])
            .await;
        until("the session to end", Duration::from_secs(20), || {
            r.reg.list().is_empty()
        })
        .await;
        assert_eq!(stops(&r.x), ["relay-lost"]);
        let again = r.reg.start(v).await.unwrap();
        assert_eq!(
            r.reg.stop(&again.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
        assert_eq!(stops(&r.x), ["relay-lost", "request"]);
    });
}

/// RT-NET-10 (kill leg): the relay is the workspace's entry, so killing it inside a proxy-mode
/// session ends the container, and the session ends `relay-lost` within the bound. Control: the
/// relay was there to kill (one live `sally-shim` before the kill).
#[test]
fn rt_net_10_a_killed_relay_ends_the_session_relay_lost() {
    net_10_killed(net_image());
}

/// The image job: RT-NET-10's kill leg on the built workspace image with the clients added.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_image_ends_its_session_when_the_relay_is_killed() {
    net_10_killed(common::built::client_image("workspace"));
}

/// RT-NET-10's kill leg in a session whose workspace is launched on `image`.
fn net_10_killed(image: sallyd::sandbox::ImageRef) {
    rt().block_on(async {
        let r = registry_with(Some(image));
        r.x.egress
            .resolver
            .set("mock.test", vec![vec![tls_upstream()]]);
        let body = "network:\n  mode: proxy\n  allow:\n    - host: mock.test\n";
        let info = r.reg.start(Arc::new(r.x.f.validated(body))).await.unwrap();
        // By /proc/<pid>/comm: busybox `pgrep -x` compares the full argv[0] (PROBE_NOTES). One
        // exec finds the relay, and a detached one kills it: the relay is the container's
        // entry, so its death ends the container, and with it an exec still running inside. It
        // is killable from inside because `--init` makes catatonit, not the relay, PID 1.
        let found =
            r.x.hermetic(&[
                "exec".to_owned(),
                info.container.clone(),
                "sh".to_owned(),
                "-c".to_owned(),
                "for p in /proc/[0-9]*; do grep -qs '^State:.*Z' $p/status && continue; \
                 [ \"$(cat $p/comm 2>/dev/null)\" = sally-shim ] && echo ${p#/proc/}; done; \
                 exit 0"
                    .to_owned(),
            ])
            .await;
        let pids: Vec<&str> = found.split_whitespace().collect();
        assert_eq!(pids.len(), 1, "control: exactly one live relay: {found}");
        // Its status is not asserted: the container may be gone before podman has recorded the
        // exec. The wait below, and the stop's reason, give the verdict.
        let _ =
            r.x.podman
                .command()
                .args(["exec", "-d", &info.container, "kill", "-9", pids[0]])
                .output()
                .await;
        until("the session to end", RELAY_LOST_BOUND, || {
            r.reg.list().is_empty()
        })
        .await;
        assert_eq!(stops(&r.x), ["relay-lost"]);
    });
}

/// How long a session may outlive its killed relay: the exit watch polls every 250 ms, and the
/// container's removal under `--rm` took under 1.5 s when probed (PROBE_NOTES).
const RELAY_LOST_BOUND: Duration = Duration::from_secs(10);

/// How long a listener survives accept failures in a row: 100 of them, 50 ms apart (the relay's
/// `ACCEPT_RETRIES` and `ACCEPT_BACKOFF`).
const ACCEPT_BOUND: Duration = Duration::from_secs(5);

/// The real relay, under the workspace's own command, stays up and serving; with its descriptors
/// starved from the host and connections waiting, its accept fails past the bound, the relay
/// exits with the reserved status (70, read by a `podman wait` started before: a test
/// observation, the product reads no status), the container ends, and the session ends
/// `relay-lost`. Control: the relay was listening, and still was after the starving began.
#[test]
fn accept_errors_past_the_bound_end_the_workspace_relay_lost() {
    rt().block_on(async {
        let r = registry_with(Some(net_image()));
        let body = "network:\n  mode: proxy\n  allow:\n    - host: mock.test\n";
        let info = r.reg.start(Arc::new(r.x.f.validated(body))).await.unwrap();
        let wait = {
            let mut cmd = r.x.podman.command();
            cmd.args(["wait", &info.container]);
            tokio::spawn(async move { cmd.output().await.unwrap() })
        };
        until_listening(&r.x, &info.container, 3128).await;
        let relay = relay_host_pid(&r.x, &info.container).await;
        starve_descriptors(relay);
        // Control: starving alone ends nothing; only the waiting connections make accept fail.
        until_listening(&r.x, &info.container, 3128).await;
        hold_connections(&r.x, &info.container, 3128, 2).await;
        until(
            "the session to end",
            ACCEPT_BOUND + RELAY_LOST_BOUND,
            || r.reg.list().is_empty(),
        )
        .await;
        assert_eq!(stops(&r.x), ["relay-lost"]);
        let waited = wait.await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&waited.stdout).trim(),
            "70",
            "{waited:?}"
        );
    });
}

/// A panicking session task ends that session with `session.crash` then `session.stop
/// crash`; another session stays live.
#[test]
fn a_panicking_session_task_ends_only_its_session() {
    rt().block_on(async {
        let r = registry();
        let v = Arc::new(r.x.f.validated(""));
        let a = r.reg.start(Arc::clone(&v)).await.unwrap();
        let b = r.reg.start(v).await.unwrap();
        r.reg
            .reporter(&a.id)
            .unwrap()
            .spawn("agent.sock", async { panic!("boom") });
        until("session A to end", Duration::from_secs(20), || {
            r.reg.list().len() == 1
        })
        .await;
        assert_eq!(r.reg.list(), std::slice::from_ref(&b));
        assert!(exists(&b.container));
        assert!(!exists(&a.container));
        let crash = r.x.events.args("session.crash").unwrap();
        assert_eq!(crash["task"], "agent.sock");
        assert_eq!(crash["reason"], "panic");
        assert_eq!(crash["payload"], "boom");
        let all = session_events(&r.x);
        let at = all.iter().position(|e| e == "session.crash").unwrap();
        assert_eq!(all.get(at + 1).map(String::as_str), Some("session.stop"));
        assert_eq!(stops(&r.x), ["crash"]);
        assert_eq!(
            r.reg.stop(&b.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
    });
}

/// RT-AG-09, the live `runtime.timeout` stop (1m, the least the manifest allows):
/// `session.timeout` before `session.stop timeout`, and the container is gone. The time counts
/// from the workspace's `podman init`, not from the start's answer. Control: the same session
/// with a 10m timeout, started alongside, is still running at that moment.
#[test]
fn rt_ag_09_a_session_past_its_timeout_is_stopped() {
    rt().block_on(async {
        let r = registry();
        let long = Arc::new(r.x.f.validated("runtime:\n  timeout: 10m\n"));
        let control = r.reg.start(long).await.unwrap();
        // A slow start is inside the session's time: 20 s of its minute pass before it is answered.
        *r.sink.hook.lock().unwrap() = Some(Box::new(|_| {
            std::thread::sleep(Duration::from_secs(20));
            Ok(())
        }));
        let v = Arc::new(r.x.f.validated("runtime:\n  timeout: 1m\n"));
        let info = r.reg.start(v).await.unwrap();
        let answered = std::time::Instant::now();
        until("session.timeout", Duration::from_secs(90), || {
            r.x.events.args("session.timeout").is_some()
        })
        .await;
        let after = answered.elapsed();
        // About 40 s; a clock that began at the answer would give 60 s.
        assert!(after < Duration::from_secs(50), "after {after:?}");
        until("the timeout", Duration::from_secs(90), || {
            r.reg.list().iter().all(|s| s.id != info.id)
        })
        .await;
        assert!(!exists(&info.container));
        assert!(
            r.reg.list().iter().any(|s| s.id == control.id) && exists(&control.container),
            "control: the 10m session still runs"
        );
        let all = session_events(&r.x);
        let at = all.iter().position(|e| e == "session.timeout").unwrap();
        assert_eq!(all.get(at + 1).map(String::as_str), Some("session.stop"));
        assert_eq!(stops(&r.x), ["timeout"]);
        assert_eq!(
            r.x.events.args("session.timeout").unwrap()["timeout_secs"],
            60
        );
        assert_eq!(
            r.reg.stop(&control.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
    });
}

/// A podman that writes the host's uptime to `<at>/init` just before the `init` of a container
/// that is not a probe, and whose `start` waits 20 s first and writes the uptime to
/// `<at>/started` when it is done. Otherwise the real one.
fn slow_starting_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nif [ $# -eq 4 ] && [ \"$1\" = --default-mounts-file ]; then\n\
             case \"$3 $4\" in\n\
             'init sp-probe-'*) ;;\n\
             'init '*) cat /proc/uptime >'{at}/init' ;;\n\
             'start '*) sleep 20; '{real}' \"$@\"; s=$?\n\
             cat /proc/uptime >'{at}/started'; exit $s ;;\n\
             esac\nfi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// RT-AG-09, the clock of `runtime.timeout`: it begins at the workspace's `podman init`, so a
/// `podman start` that takes 20 s is inside the session's minute. Both times are the kernel's
/// uptime, which no step of the wall clock moves. Control: in-test, first, the `init` was seen and
/// the start came back 20 s or more after it.
#[test]
fn rt_ag_09_the_timeout_counts_from_the_workspaces_init() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("session-slow-start-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    let at = |p: &Path| uptime(&std::fs::read_to_string(p).unwrap());
    rt().block_on(async {
        let x = Lx::with_podman(|real| slow_starting_podman(&dir, real));
        let r = registry_over(x, Some(test_image()), Arc::new(Hub::default()));
        let v = Arc::new(r.x.f.validated("runtime:\n  timeout: 1m\n"));
        let info = r.reg.start(v).await.unwrap();
        let init = at(&dir.join("init"));
        let started = at(&dir.join("started"));
        assert!(started - init >= 20.0, "control: {init}, {started}");

        until("session.timeout", Duration::from_secs(90), || {
            r.x.events.args("session.timeout").is_some()
        })
        .await;
        let after = at(Path::new("/proc/uptime")) - init;
        // A clock that began when the launch was over would give about 80 s.
        assert!((59.0..70.0).contains(&after), "{after} s after the init");
        until("the stop", Duration::from_secs(90), || {
            r.reg.list().is_empty()
        })
        .await;
        assert_eq!(stops(&r.x), ["timeout"]);
        assert!(!exists(&info.container));
    });
}

/// RT-AG-09, one clock: `runtime.timeout` counts from the workspace's `podman init`, so a start
/// that takes longer ends `timeout` when it gets to its supervisor, with no socket bound, nothing
/// served and its container gone.
#[test]
fn rt_ag_09_a_start_longer_than_the_sessions_time_ends_timeout() {
    rt().block_on(async {
        let r = registry();
        // The least the manifest allows, and a little more: `init` came before `session.start`.
        *r.sink.hook.lock().unwrap() = Some(Box::new(|_| {
            std::thread::sleep(Duration::from_secs(61));
            Ok(())
        }));
        let v = Arc::new(r.x.f.validated("runtime:\n  timeout: 1m\n"));
        let e = r.reg.start(v).await.unwrap_err();
        assert!(matches!(e, StartError::Stopped { .. }), "{e}");
        assert!(r.reg.list().is_empty() && !r.x.listed());
        assert_eq!(
            session_events(&r.x),
            [
                "sandbox.launch",
                "session.start",
                "session.timeout",
                "session.stop",
                "sandbox.stop",
                "session.closed"
            ],
            // On a loaded machine the watchdog may end the session first: say what it saw.
            "session.resource_limit: {:?}",
            r.x.events.args("session.resource_limit")
        );
        assert_eq!(stops(&r.x), ["timeout"]);
        assert_eq!(closes(&r.x), ["timeout"]);
    });
}

/// A client that left before its start began, or while the start recorded what the validation
/// accepted, gets nothing launched: no sandbox entry, no container, nothing listed. The second
/// had a session, which the refusal names. Control: the same manifest whose client stays starts.
#[test]
fn a_client_that_left_before_the_launch_gets_nothing_launched() {
    rt().block_on(async {
        let r = registry();
        let left = ClientLeft::default();
        left.tell();
        let v = Arc::new(r.x.f.validated(RISKY_SHELL));
        let e = r.reg.start_watched(v, ChatSource::None, left).await;
        let e = e.unwrap_err();
        assert!(matches!(e, StartError::Unwanted { id: None }), "{e}");
        assert_eq!(r.x.events.list(), Vec::<String>::new());

        let left = ClientLeft::default();
        let held = r.x.events.held(&["manifest.warn"]);
        let begun = tokio::spawn({
            let (reg, told) = (Arc::clone(&r.reg), left.clone());
            let v = Arc::new(r.x.f.validated(RISKY_SHELL));
            async move { reg.start_watched(v, ChatSource::None, told).await }
        });
        r.x.events.until_parked("manifest.warn", 1).await;
        left.tell();
        drop(held);
        let e = begun.await.unwrap().unwrap_err();
        let StartError::Unwanted { id: Some(id) } = &e else {
            panic!("{e}");
        };
        let named = format!("{id:?}");
        let debug = r.sink.debug.lock().unwrap().clone();
        assert!(debug.iter().all(|d| d.contains(&named)), "{id}: {debug:?}");
        assert_eq!(
            r.x.events.list(),
            ["manifest.acknowledged_risk", "manifest.warn"]
        );
        assert!(r.reg.list().is_empty() && !r.x.listed());

        let v = Arc::new(r.x.f.validated(RISKY_SHELL));
        let stays = ClientLeft::default();
        let info = r
            .reg
            .start_watched(v, ChatSource::None, stays)
            .await
            .unwrap();
        assert_eq!(
            r.reg.stop(&info.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
    });
}

/// `sallyd` stops while a start records what the validation accepted: nothing is launched, the
/// shutdown waits for that, and the operational log says why the session's log goes no further.
#[test]
fn a_shutdown_before_the_launch_launches_nothing() {
    rt().block_on(async {
        let r = registry();
        let held = r.x.events.held(&["manifest.warn"]);
        let begun = tokio::spawn({
            let reg = Arc::clone(&r.reg);
            let v = Arc::new(r.x.f.validated(RISKY_SHELL));
            async move { reg.start(v).await }
        });
        r.x.events.until_parked("manifest.warn", 1).await;
        let reg = Arc::clone(&r.reg);
        let mut stopping = tokio::spawn(async move { reg.shutdown().await });
        let early = tokio::time::timeout(Duration::from_millis(300), &mut stopping).await;
        assert!(early.is_err(), "the shutdown did not wait");
        drop(held);
        assert_eq!(stopping.await.unwrap(), Vec::<String>::new());
        let e = begun.await.unwrap().unwrap_err();
        let StartError::Stopped { id } = &e else {
            panic!("{e}");
        };
        assert_eq!(
            r.x.events.list(),
            ["manifest.acknowledged_risk", "manifest.warn"]
        );
        assert!(!r.x.listed());
        r.until_logged("session not launched").await;
        let log = String::from_utf8_lossy(&r.log.0.lock().unwrap()).into_owned();
        let line = log.lines().find(|l| l.contains("session not launched"));
        let line = line.unwrap();
        assert!(line.contains(id) && line.contains("shutdown"), "{line}");
    });
}

/// A client that leaves while `session.start` is written: nothing is served, and the session
/// ends at once, `disconnect`, before the start is answered.
#[test]
fn a_client_that_leaves_at_the_session_start_ends_its_session() {
    rt().block_on(async {
        let r = registry();
        let left = ClientLeft::default();
        let told = left.clone();
        *r.sink.hook.lock().unwrap() = Some(Box::new(move |_| {
            told.tell();
            Ok(())
        }));
        let v = Arc::new(r.x.f.validated(""));
        let e = r.reg.start_watched(v, ChatSource::None, left).await;
        let e = e.unwrap_err();
        assert!(
            matches!(&e, StartError::Left { stop, .. } if *stop == StopOutcome::Stopped),
            "{e}"
        );
        assert!(r.reg.list().is_empty() && !r.x.listed());
        assert_eq!(
            session_events(&r.x),
            [
                "sandbox.launch",
                "session.start",
                "session.stop",
                "sandbox.stop",
                "session.closed"
            ]
        );
        assert_eq!(stops(&r.x), ["disconnect"]);
        assert_eq!(closes(&r.x), ["disconnect"]);
    });
}

/// Shutdown stops every live session `shutdown` and refuses new ones.
#[test]
fn shutdown_stops_every_session_and_refuses_new_ones() {
    rt().block_on(async {
        let r = registry();
        let v = Arc::new(r.x.f.validated(""));
        let a = r.reg.start(Arc::clone(&v)).await.unwrap();
        let b = r.reg.start(Arc::clone(&v)).await.unwrap();
        assert!(r.reg.shutdown().await.is_empty());
        assert!(r.reg.list().is_empty());
        assert!(!exists(&a.container) && !exists(&b.container));
        assert_eq!(stops(&r.x), ["shutdown", "shutdown"]);
        let e = r.reg.start(v).await.unwrap_err();
        assert!(matches!(e, StartError::ShuttingDown), "{e}");
    });
}

/// Sends each of `lines` on `sock` and reads one reply line for each. Connects through an open
/// fd of the socket's directory: the fixture's paths are longer than `SUN_LEN`.
async fn exchange(sock: &Path, lines: &[Value]) -> Vec<Value> {
    let dir = std::fs::File::open(sock.parent().unwrap()).unwrap();
    let short = Path::new("/proc/self/fd")
        .join(std::os::fd::AsRawFd::as_raw_fd(&dir).to_string())
        .join(sock.file_name().unwrap());
    let s = tokio::net::UnixStream::connect(&short).await.unwrap();
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    let mut replies = Vec::new();
    for l in lines {
        w.write_all(format!("{l}\n").as_bytes()).await.unwrap();
        let mut reply = String::new();
        tokio::time::timeout(Duration::from_secs(10), r.read_line(&mut reply))
            .await
            .unwrap()
            .unwrap();
        replies.push(serde_json::from_str(&reply).unwrap());
    }
    replies
}

/// RT-AG-08's look at host directory `dir` from inside a container.
fn ag08_probe(dir: &Path) -> String {
    format!("ls -A -- '{}' 2>&1", dir.display())
}

/// RT-AG-08 (foreign-id clause) through the registry, B live (#61): a request on A's
/// `agent.sock` naming B's session id in the arguments, in `_meta`, in `params` or as an extra
/// member reaches only A's tool handler, and every entry it causes carries A's id, never B's.
/// A and B grant `fs_list` over different directories at the same guest path, so the listing
/// shows whose tools served the call.
#[test]
fn rt_ag_08_a_foreign_session_id_reaches_only_its_own_session() {
    rt().block_on(async {
        let r = registry();
        let session = |dir: &str, file: &str| {
            let at = r.x.f.root.join(format!("home/code/{dir}"));
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(at.join(file), b"x").unwrap();
            Arc::new(r.x.f.validated(&format!(
                "{}tools:\n  builtin: [fs_list]\n",
                mounts(&[mount(&format!("~/code/{dir}"), "/workspace/p", "ro")])
            )))
        };
        let va = session("rt-a", "only-a.txt");
        let a = r.reg.start(va.clone()).await.unwrap();
        let b = r.reg.start(session("rt-b", "only-b.txt")).await.unwrap();
        // B's paths are absent in A: B's harness socket directory and B's granted directory,
        // by their host paths. Control (#122), asserted first: the same `ls`, in
        // a container from A's product argv with one of B's directories bound at its host path,
        // lists it.
        let b_sockets = r.x.session_paths(&b.id).harness_sockets();
        let b_dir = r.x.f.root.join("home/code/rt-b");
        for (n, (dir, holds)) in [(&b_sockets, AGENT_SOCK), (&b_dir, "only-b.txt")]
            .into_iter()
            .enumerate()
        {
            let guest = dir.display().to_string();
            let leave_out = LeaveOut::Bind {
                host: dir,
                guest: &guest,
            };
            let id =
                r.x.control_workspace(
                    &Arc::new(va.manifest.clone()),
                    &format!("ag08c{n}"),
                    leave_out,
                )
                .await;
            let (_, out) = exec_in(&id, &["sh", "-c", &ag08_probe(dir)]);
            assert!(out.contains(holds), "control: {guest}: {out}");
            let (code, out) = exec_in(&a.container, &["sh", "-c", &ag08_probe(dir)]);
            assert_ne!(code, 0, "{guest}: {out}");
            assert!(out.contains("No such file or directory"), "{guest}: {out}");
        }
        let sock = r.x.session_paths(&a.id).harness_sockets().join(AGENT_SOCK);
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        });
        let mut foreign = meta.clone();
        foreign["session"] = json!(b.id);
        foreign["io.modelcontextprotocol/sessionId"] = json!(b.id);
        let mark = r.sink.debug.lock().unwrap().len();
        let replies = exchange(
            &sock,
            &[
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"_meta": foreign, "name": "fs_list",
                                  "arguments": {"path": "/workspace/p"}}}),
                json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                       "params": {"_meta": meta, "name": "fs_list",
                                  "arguments": {"path": "/workspace/p", "session": b.id}}}),
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"_meta": meta, "name": "fs_list", "session": b.id}}),
                json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "session": b.id,
                       "params": {"_meta": meta, "name": "fs_list"}}),
            ],
        )
        .await;
        // B's id in `_meta`: served by A's tools over A's mount. In the arguments: a denied call
        // (the tool's arguments are strict). In `params` or the request: malformed.
        assert_eq!(replies[0]["result"]["isError"], json!(false), "{replies:?}");
        let listing = replies[0]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(listing.contains("only-a.txt"), "{listing}");
        assert!(!listing.contains("only-b.txt"), "{listing}");
        assert_eq!(replies[1]["result"]["isError"], json!(true), "{replies:?}");
        assert!(replies[2].get("error").is_some(), "{replies:?}");
        assert!(replies[3].get("error").is_some(), "{replies:?}");
        let caused: Vec<String> = r.sink.debug.lock().unwrap()[mark..].to_vec();
        assert!(caused.len() >= 4, "{caused:#?}");
        let own = format!("session: Some({:?})", a.id);
        assert!(caused.iter().all(|d| d.contains(&own)), "{caused:#?}");
        let theirs = format!("session: Some({:?})", b.id);
        assert!(!caused.iter().any(|d| d.contains(&theirs)), "{caused:#?}");
        for s in [&a, &b] {
            assert_eq!(
                r.reg.stop(&s.id, StopReason::Request).await,
                Some(StopOutcome::Stopped)
            );
        }
    });
}

/// #103 (from #75 part 2): production hands each session's tools its own proxy's
/// connector. (a) A proxy-mode session granting `fetch` lists it; (b) a GET through `agent.sock`
/// reaches the fixture's TLS upstream, and the proxy's one `egress.allow` carries the fetch's
/// `origin` and this session's id; a body over the session's `max_request_bytes` (1 KiB, below
/// its 2 KiB `max_response_bytes`) is refused `request-too-large` at prepare, so the caps are
/// not swapped. (c) Fetch granted with `network.mode: none` (no proxy, so no connector):
/// unlisted, a call is `tool_unavailable` with `tool.deny`. (d) Not granted in proxy mode:
/// unlisted. Fails without the `fetch:` expression in `Registry::agent` (a, b) or with
/// `Running::fetch_connector` answering `None` (a, b); (c) fails if it ever answers `Some`
/// without a proxy.
#[test]
fn a_session_fetches_through_its_own_proxy_and_only_with_one() {
    rt().block_on(async {
        let r = registry();
        r.x.egress
            .resolver
            .set("mock.test", vec![vec![tls_upstream()]]);
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                          "params": {"_meta": meta()}});
        let get = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                         "params": {"_meta": meta(), "name": "fetch",
                                    "arguments": {"url": "https://mock.test/"}}});
        let names = |reply: &Value| -> Vec<String> {
            reply["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_owned())
                .collect()
        };
        let start = |body: &str| r.reg.start(Arc::new(r.x.f.validated(body)));
        let sock = |id: &str| r.x.session_paths(id).harness_sockets().join(AGENT_SOCK);

        // (a), (b)
        let net = "network:\n  mode: proxy\n  allow:\n    - host: mock.test\n";
        let a = start(&format!(
            "{net}  max_request_bytes: 1KiB\n  max_response_bytes: 2KiB\n\
             tools:\n  builtin: [fetch]\n"
        ))
        .await
        .unwrap();
        // 1536 bytes: over the request cap, under the response cap.
        let post = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                          "params": {"_meta": meta(), "name": "fetch",
                                     "arguments": {"url": "https://mock.test/", "method": "POST",
                                                   "body_b64": "QUFB".repeat(512)}}});
        let mark = r.sink.debug.lock().unwrap().len();
        let replies = exchange(&sock(&a.id), &[list.clone(), get.clone(), post]).await;
        assert_eq!(names(&replies[0]), ["fetch"], "{replies:?}");
        assert_eq!(
            replies[2]["result"]["content"][0]["text"],
            json!("denied: request-too-large"),
            "{replies:?}"
        );
        assert_eq!(replies[1]["result"]["isError"], json!(false), "{replies:?}");
        let text = replies[1]["result"]["content"][0]["text"].as_str().unwrap();
        let out: Value = serde_json::from_str(text).unwrap();
        assert_eq!(out["status"], json!(200), "{out}");
        assert_eq!(out["body"], json!("ok"), "{out}");
        // The proxy writes through the launcher's sink (`r.x.events`), the tools through the
        // registry's (`r.sink`). One `egress.allow` in all, the fetch's, and it is A's.
        let allows: Vec<Value> =
            r.x.events
                .all()
                .into_iter()
                .filter(|(e, _)| e == "egress.allow")
                .map(|(_, a)| a)
                .collect();
        assert_eq!(allows.len(), 1, "{allows:#?}");
        assert_eq!(allows[0]["origin"]["tool"], json!("fetch"), "{allows:#?}");
        assert!(allows[0]["origin"]["call"].is_u64(), "{allows:#?}");
        let own = format!("session: Some({:?})", a.id);
        let debug = r.x.events.debug();
        let allow = debug.iter().find(|d| d.contains("\"egress.allow\""));
        assert!(allow.is_some_and(|d| d.contains(&own)), "{debug:#?}");
        let caused: Vec<String> = r.sink.debug.lock().unwrap()[mark..].to_vec();
        // Three requests, the GET's run and result, the POST's deny (rust re-review L1).
        assert!(caused.len() >= 6, "{caused:#?}");
        assert!(caused.iter().all(|d| d.contains(&own)), "{caused:#?}");

        // (c)
        let c = start("tools:\n  builtin: [fetch]\n").await.unwrap();
        let replies = exchange(&sock(&c.id), &[list.clone(), get.clone()]).await;
        assert!(names(&replies[0]).is_empty(), "{replies:?}");
        assert_eq!(replies[1]["result"]["isError"], json!(true), "{replies:?}");
        let text = replies[1]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("tool_unavailable"), "{text}");
        assert!(
            r.x.events
                .all()
                .iter()
                .any(|(e, a)| e == "tool.deny" && a.to_string().contains("tool_unavailable")),
            "{:#?}",
            r.x.events.all()
        );

        // (d)
        let d = start(&format!("{net}tools:\n  builtin: [fs_list]\n"))
            .await
            .unwrap();
        let replies = exchange(&sock(&d.id), &[list]).await;
        assert_eq!(names(&replies[0]), ["fs_list"], "{replies:?}");

        for s in [&a, &c, &d] {
            assert_eq!(
                r.reg.stop(&s.id, StopReason::Request).await,
                Some(StopOutcome::Stopped)
            );
        }
    });
}

/// RT-AG-15 (the maintainer's rule: once stop returns, nothing from the session
/// has any further effect): a command running when the stop comes is killed by it, and its
/// `tool.result` (`killed: session-stop`) is written before the session's `session.stop
/// {in_flight: 0}`; after that entry no tool, approval or rpc entry of the session follows, and
/// no process of the call is left. A prompt pending at the stop is the next test.
#[test]
fn rt_ag_15_nothing_of_a_session_follows_its_stop() {
    rt().block_on(async {
        let r = registry();
        let at = r.x.f.root.join("home/code/rt15");
        std::fs::create_dir_all(&at).unwrap();
        let v = Arc::new(r.x.f.validated(&format!(
            "{}tools:\n  builtin: [fs_list, fs_write, shell]\n  shell: allow\n",
            mounts(&[mount("~/code/rt15", "/workspace/p", "rw")])
        )));
        let s = r.reg.start(v).await.unwrap();
        let sock = r.x.session_paths(&s.id).harness_sockets().join(AGENT_SOCK);
        let dir = std::fs::File::open(sock.parent().unwrap()).unwrap();
        let short = Path::new("/proc/self/fd")
            .join(std::os::fd::AsRawFd::as_raw_fd(&dir).to_string())
            .join(AGENT_SOCK);
        let mut conn = tokio::net::UnixStream::connect(&short).await.unwrap();
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        });
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"_meta": meta, "name": "shell",
                       "arguments": {"cmd": ["sleep", "307"], "cwd": "/workspace/p"}}});
        conn.write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        until("the command runs", Duration::from_secs(30), || {
            let (_, ps) = exec_in(&s.container, &["ps", "-o", "args"]);
            ps.lines().any(|l| l.trim() == "sleep 307")
        })
        .await;
        // The host's view of the call's processes: the probe of "no process of the call is left".
        let left = || {
            std::fs::read_dir("/proc")
                .unwrap()
                .flatten()
                .filter_map(|e| std::fs::read(e.path().join("cmdline")).ok())
                .filter(|c| c.as_slice() == b"sleep\x00307\x00")
                .count()
        };
        // Control (#122): the same scan finds the command while it runs.
        assert!(
            left() >= 1,
            "control: the host scan misses the running command"
        );
        assert_eq!(
            r.reg.stop(&s.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
        let all = r.x.events.all();
        let stop = all
            .iter()
            .position(|(e, _)| e == "session.stop")
            .expect("session.stop");
        assert_eq!(all[stop].1["in_flight"], 0, "{all:#?}");
        let result = all
            .iter()
            .position(|(e, a)| e == "tool.result" && a["tool"] == "shell")
            .expect("the command's tool.result");
        assert!(result < stop, "{all:#?}");
        assert_eq!(all[result].1["killed"], "session-stop");
        // Only the teardown's `sandbox.*` follow, then `session.closed` once, last (#94).
        let after: Vec<&String> = all[stop + 1..].iter().map(|(e, _)| e).collect();
        let (closed, teardown) = after.split_last().expect("entries after session.stop");
        assert_eq!(*closed, "session.closed", "{after:?}");
        assert!(
            teardown.iter().all(|e| e.starts_with("sandbox.")),
            "entries after session.stop: {after:?}"
        );
        assert!(!exists(&s.container));
        assert_eq!(left(), 0, "a process of the call is left");
        drop(conn);
    });
}

/// RT-AG-15 with a prompt pending at the stop (#65): with a watcher
/// attached, a shell call waits for its answer; the stop withdraws the prompt (`approval.withdraw`
/// `session-stop`) and denies the call before `session.stop`, the watcher is told the prompt
/// closed, a reply, if one comes, is a refusal, and nothing of the session follows. The defence is
/// the desk's stop step (without it the listener's shutdown still withdraws the prompt before
/// `session.stop`, but with reason `closed`, and only the check of the reason fails). Control:
/// in-test, first, the same call in a session of its own, approved and not stopped: it is answered
/// without an error, and the same looks find its `tool.run` and its file.
#[test]
fn rt_ag_15_a_prompt_pending_at_the_stop_is_withdrawn_before_it() {
    let ran = |r: &Rx, at: &Path| {
        let runs = r.x.events.all();
        let runs = runs.iter().filter(|(e, _)| e == "tool.run").count();
        (runs, at.join("ran").exists())
    };
    // One session whose call waits at its prompt, which `answered` approves.
    let one = async |answered: bool| {
        let hub = Arc::new(Hub::default());
        let r = registry_hub(Some(test_image()), Arc::clone(&hub));
        let mut watch = hub.watch();
        // The command has an effect the host can see: a file in an `rw` mount.
        let at = r.x.f.root.join("home/code/ag15p");
        std::fs::create_dir_all(&at).unwrap();
        let v = Arc::new(r.x.f.validated(&format!(
            "{}tools:\n  builtin: [shell]\n  shell: approve\n",
            mounts(&[mount("~/code/ag15p", "/workspace/p", "rw")])
        )));
        let s = r.reg.start(v).await.unwrap();
        let sock = r.x.session_paths(&s.id).harness_sockets().join(AGENT_SOCK);
        let (conn, _dir) = connect(&sock).await;
        let (rd, mut wr) = conn.into_split();
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"_meta": meta(), "name": "shell",
                       "arguments": {"cmd": ["touch", "/workspace/p/ran"],
                                     "cwd": "/workspace/p"}}});
        wr.write_all(format!("{call}\n").as_bytes()).await.unwrap();
        let note = tokio::time::timeout(Duration::from_secs(30), watch.rx.recv())
            .await
            .expect("no prompt")
            .expect("the hub dropped the watcher");
        let Note::Requested(prompt) = note else {
            panic!("{note:?}")
        };
        assert_eq!(prompt.session, s.id);
        assert_eq!(ran(&r, &at), (0, false), "it ran before anybody answered");
        if answered {
            agent_rows::answer(&r, &s.id, &prompt, Decision::Approve).await;
            let mut reply = String::new();
            let mut rd = BufReader::new(rd);
            let read = rd.read_line(&mut reply);
            let read = tokio::time::timeout(Duration::from_secs(30), read).await;
            read.expect("control: no reply").unwrap();
            assert_eq!(ran(&r, &at), (1, true), "control: {reply}");
            let told: Value = serde_json::from_str(&reply).unwrap();
            assert_eq!(told["result"]["isError"], json!(false), "control: {told}");
            r.reg.stop(&s.id, StopReason::Request).await;
            return;
        }
        assert_eq!(
            r.reg.stop(&s.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
        let closed = tokio::time::timeout(Duration::from_secs(5), watch.rx.recv())
            .await
            .expect("no close");
        assert_eq!(closed, Some(Note::Closed(prompt.id.clone())));
        let mut reply = String::new();
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            BufReader::new(rd).read_line(&mut reply),
        )
        .await;
        if !reply.is_empty() {
            let v: Value = serde_json::from_str(&reply).unwrap();
            assert!(
                v.get("error").is_some() || v["result"]["isError"] == json!(true),
                "the call ran: {v}"
            );
        }
        let all = r.x.events.all();
        let stop = all
            .iter()
            .position(|(e, _)| e == "session.stop")
            .expect("session.stop");
        let withdraw = all
            .iter()
            .position(|(e, a)| e == "approval.withdraw" && a["id"] == json!(prompt.id))
            .expect("approval.withdraw");
        assert!(withdraw < stop, "{all:#?}");
        assert_eq!(all[withdraw].1["reason"], "session-stop");
        assert!(
            !all.iter().any(|(e, _)| e == "approval.decide"),
            "nobody answered: {all:#?}"
        );
        // Whatever the reply did or did not say, the call never ran: no `tool.run`, no file.
        assert_eq!(ran(&r, &at), (0, false), "the waiting call ran: {all:#?}");
        let (_, after) = after_stop(&r.x);
        assert!(after.is_empty(), "entries after session.stop: {after:?}");
    };
    rt().block_on(async {
        one(true).await;
        one(false).await;
    });
}

/// Entries the harness's own actions cause (sealed at `session.stop`).
fn agent_originated(event: &str) -> bool {
    ["tool.", "approval.", "rpc."]
        .iter()
        .any(|p| event.starts_with(p))
}

/// The agent-originated entries after `session.stop`, which must be none.
fn after_stop(x: &Lx) -> (usize, Vec<String>) {
    let all = x.events.list();
    let stop = all
        .iter()
        .position(|e| e == "session.stop")
        .expect("session.stop");
    let after = all[stop + 1..]
        .iter()
        .filter(|e| agent_originated(e))
        .cloned()
        .collect();
    (stop, after)
}

/// A connection to `sock` through a short `/proc/self/fd` path, and the directory fd that keeps
/// the path valid.
async fn connect(sock: &Path) -> (tokio::net::UnixStream, std::fs::File) {
    let dir = std::fs::File::open(sock.parent().unwrap()).unwrap();
    let short = Path::new("/proc/self/fd")
        .join(std::os::fd::AsRawFd::as_raw_fd(&dir).to_string())
        .join(AGENT_SOCK);
    (tokio::net::UnixStream::connect(&short).await.unwrap(), dir)
}

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

/// #91: a connection task's `rpc.request` whose append is still running when the
/// listener aborts the task at its grace lands before `session.stop`, never after it. The defence:
/// the seal (`session.stop` written through the session's handle after its writes in flight).
#[test]
fn rt_ag_15_an_rpc_entry_being_written_at_the_stop_lands_before_session_stop() {
    rt().block_on(async {
        let r = registry();
        let v = Arc::new(r.x.f.validated("tools:\n  builtin: [fs_list]\n"));
        let s = r.reg.start(v).await.unwrap();
        let sock = r.x.session_paths(&s.id).harness_sockets().join(AGENT_SOCK);
        let (mut conn, _dir) = connect(&sock).await;
        r.x.events.hold(&["rpc.request"]);
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                          "params": {"_meta": meta()}});
        conn.write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        r.x.events.until_parked("rpc.request", 1).await;
        let reg = Arc::clone(&r.reg);
        let id = s.id.clone();
        let stop = tokio::spawn(async move { reg.stop(&id, StopReason::Request).await });
        // Past the listener's grace (2 s), which aborts the connection task.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            !r.x.events.list().contains(&"session.stop".to_owned()),
            "session.stop was written while an entry of the session was still being written"
        );
        r.x.events.hold(&[]);
        assert_eq!(stop.await.unwrap(), Some(StopOutcome::Stopped));
        let (stop_at, after) = after_stop(&r.x);
        let all = r.x.events.list();
        let request = all
            .iter()
            .position(|e| e == "rpc.request")
            .expect("rpc.request");
        assert!(request < stop_at, "{all:?}");
        assert!(after.is_empty(), "after session.stop: {after:?}");
        drop(conn);
    });
}

/// From a security re-review: the session's operations close before anything else
/// in its stop (step 1). Two-phase hold: the `shell` call's `rpc.request` is held first, so
/// the call is past its last write before the tools when the stop comes; then the supervisor is
/// held in its `session.crash` append (step 2), with the listener still up, while that
/// `rpc.request` lands. The call reaches the tools during step 2 and is denied
/// `session-stopping`: no `tool.run`, no effect, and its `tool.deny` precedes `session.stop`.
/// The defence: `ops.close()` before the first await in `session/supervise.rs` (without it the call
/// enters, and `tool.run` is written). Each held write holds the seal's order, so the call's
/// later entries are checked after the release.
#[test]
fn rt_ag_15_a_call_during_the_stop_is_denied_before_anything_runs() {
    rt().block_on(async {
        let r = registry();
        let at = r.x.f.root.join("home/code/rt15c");
        std::fs::create_dir_all(&at).unwrap();
        let v = Arc::new(r.x.f.validated(&format!(
            "{}tools:\n  builtin: [shell]\n  shell: allow\n",
            mounts(&[mount("~/code/rt15c", "/workspace/p", "rw")])
        )));
        let s = r.reg.start(v).await.unwrap();
        let sock = r.x.session_paths(&s.id).harness_sockets().join(AGENT_SOCK);
        let (mut conn, _dir) = connect(&sock).await;
        // The host's view of the mount: the probe of "the command had an effect".
        let made = |name: &str| at.join(name).exists();
        // Control (#122): before anything is held, a granted call of the same tool on the same
        // connection writes a sibling path, and the host sees it.
        let control = json!({"jsonrpc": "2.0", "id": 0, "method": "tools/call",
            "params": {"_meta": meta(), "name": "shell",
                       "arguments": {"cmd": ["touch", "/workspace/p/made-control"],
                                     "cwd": "/workspace/p"}}});
        conn.write_all(format!("{control}\n").as_bytes())
            .await
            .unwrap();
        let mut reply = String::new();
        BufReader::new(&mut conn)
            .read_line(&mut reply)
            .await
            .unwrap();
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_ne!(reply["result"]["isError"], json!(true), "control: {reply}");
        assert!(
            made("made-control"),
            "control: the granted call's file is not on the host"
        );
        // Phase 1: the call's `rpc.request` waits in the sink, holding the seal's order.
        r.x.events.hold(&["rpc.request", "session.crash"]);
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"_meta": meta(), "name": "shell",
                       "arguments": {"cmd": ["touch", "/workspace/p/made"],
                                     "cwd": "/workspace/p"}}});
        conn.write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        r.x.events.until_parked("rpc.request", 1).await;
        // The stop: the supervisor closes the operations; its `session.crash` waits for the order.
        let crash = r.reg.reporter(&s.id).expect("the session's reporter");
        crash.spawn("tool", async { panic!("a session task panicked") });
        // The supervisor closes the operations (step 1, before any await), then logs the panic
        // and appends `session.crash`, which waits for the order the parked `rpc.request` holds
        // (so it cannot park yet): the oplog line shows step 1 is done.
        r.until_logged("session task panicked").await;
        // Phase 2: `rpc.request` lands; `session.crash` takes the order and waits in the sink,
        // so the supervisor is held in step 2 while the call goes on to the tools.
        r.x.events.hold(&["session.crash"]);
        // The control's `rpc.request` is the first; the held call's is the second.
        until(
            "the call's rpc.request lands",
            Duration::from_secs(10),
            || {
                r.x.events
                    .list()
                    .iter()
                    .filter(|e| *e == "rpc.request")
                    .count()
                    == 2
            },
        )
        .await;
        r.x.events.until_parked("session.crash", 1).await;
        // The call goes on to the tools meanwhile; its entries wait for the order, so there is
        // nothing to observe until the release: give it the time.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!r.x.events.list().contains(&"session.stop".to_owned()));
        r.x.events.hold(&[]);
        until("the session ends", Duration::from_secs(60), || {
            !exists(&s.container)
        })
        .await;
        let all = r.x.events.all();
        let (stop_at, after) = after_stop(&r.x);
        assert!(after.is_empty(), "after session.stop: {after:?}");
        assert_eq!(all[stop_at].1["reason"], "crash", "{all:#?}");
        let denied = all
            .iter()
            .position(|(e, a)| e == "tool.deny" && a["code"] == "session-stopping")
            .unwrap_or_else(|| panic!("no tool.deny session-stopping: {all:#?}"));
        assert!(denied < stop_at, "{all:#?}");
        // The one `tool.run` is the control's, before its own `tool.result`: the call never ran.
        let runs: Vec<usize> = (0..all.len()).filter(|&i| all[i].0 == "tool.run").collect();
        let control_result = all
            .iter()
            .position(|(e, _)| e == "tool.result")
            .expect("the control's tool.result");
        assert!(
            runs.len() == 1 && runs[0] < control_result,
            "the call ran: {all:#?}"
        );
        assert!(!made("made"), "the command had an effect");
        drop(conn);
    });
}

/// The seal with `in_flight > 0`, and a crash during the drain. A write whose `tool.run` append
/// is still running past the drain keeps the operation in flight: `session.stop {in_flight: 1}`
/// follows that `tool.run`, the stop answers failed, the write aborts without touching the file,
/// and its `tool.result` is refused by the seal (an oplog line names it). A session task that
/// panics during this request stop is audited `session.crash` before `session.stop`, whose reason
/// stays `request`. Nothing agent-originated follows `session.stop`; the supervisor then removes
/// the container by itself.
#[test]
fn rt_ag_15_an_operation_past_the_drain_and_a_panic_during_the_stop_end_before_session_stop() {
    rt().block_on(async {
        let x = Lx::new();
        let sink = Arc::new(Hooked {
            events: x.events.clone(),
            sockets: x.xdg.join("sallyport/sessions"),
            hook: Mutex::new(None),
            debug: Mutex::new(Vec::new()),
            panic_on: Mutex::new(None),
        });
        let lines = Lines::default();
        let log = sallyd::oplog::Oplog::new(lines.clone());
        let reg = x.registry_logged(sink, Some(test_image()), log.clone());
        let at = x.f.root.join("home/code/rt15b");
        std::fs::create_dir_all(&at).unwrap();
        let v = Arc::new(x.f.validated(&format!(
            "{}tools:\n  builtin: [fs_write]\n",
            mounts(&[mount("~/code/rt15b", "/workspace/p", "rw")])
        )));
        let s = reg.start(v).await.unwrap();
        let sock = x.session_paths(&s.id).harness_sockets().join(AGENT_SOCK);
        let (mut conn, _dir) = connect(&sock).await;
        // The host's view of the mount: the probe of "the aborted write touched the file".
        let written = |name: &str| at.join(name).exists();
        // Control (#122): before anything is held, a granted `fs_write` on the same connection
        // writes a sibling path, and the host sees it.
        let control = json!({"jsonrpc": "2.0", "id": 0, "method": "tools/call",
            "params": {"_meta": meta(), "name": "fs_write",
                       "arguments": {"path": "/workspace/p/early.txt", "content_b64": "bGF0ZQ=="}}});
        conn.write_all(format!("{control}\n").as_bytes())
            .await
            .unwrap();
        let mut reply = String::new();
        BufReader::new(&mut conn)
            .read_line(&mut reply)
            .await
            .unwrap();
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_ne!(reply["result"]["isError"], json!(true), "control: {reply}");
        assert!(written("early.txt"), "control: the granted write is not on the host");
        x.events.hold(&["tool.run"]);
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"_meta": meta(), "name": "fs_write",
                       "arguments": {"path": "/workspace/p/late.txt", "content_b64": "bGF0ZQ=="}}});
        conn.write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        // The control's `rpc.request` is the first; the held write's is the second.
        until("the write's section runs", Duration::from_secs(10), || {
            x.events
                .list()
                .iter()
                .filter(|e| *e == "rpc.request")
                .count()
                == 2
        })
        .await;
        x.events.until_parked("tool.run", 1).await;
        let stopping = {
            let reg = Arc::clone(&reg);
            let id = s.id.clone();
            tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        let crash = reg.reporter(&s.id).expect("the session's reporter");
        crash.spawn("tool", async {
            panic!("a tool task panicked during the stop")
        });
        // Past the drain (5 s): the operation is still in flight, its entry still being written.
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(!x.events.list().contains(&"session.stop".to_owned()));
        // In flight: no `session.closed` until the later stop succeeds (#94).
        assert!(!x.events.list().contains(&"session.closed".to_owned()));
        x.events.hold(&[]);
        let outcome = stopping.await.unwrap();
        assert!(
            matches!(outcome, Some(StopOutcome::Failed(ref w)) if w.contains("1 operations")),
            "{outcome:?}"
        );
        until("the container is gone", Duration::from_secs(60), || {
            !exists(&s.container)
        })
        .await;
        // Then exactly one `session.closed`, with the stop's reason, last.
        until("session.closed", Duration::from_secs(60), || {
            x.events.list().contains(&"session.closed".to_owned())
        })
        .await;
        let all = x.events.all();
        assert_eq!(closes(&x), ["request"]);
        assert_eq!(all.last().unwrap().0, "session.closed", "{all:#?}");
        let (stop_at, after) = after_stop(&x);
        assert!(after.is_empty(), "after session.stop: {after:?}");
        assert_eq!(all[stop_at].1["in_flight"], 1, "{all:#?}");
        assert_eq!(all[stop_at].1["reason"], "request", "{all:#?}");
        // The control's entries come first: the write's are those after its `tool.result`.
        let control_result = all
            .iter()
            .position(|(e, _)| e == "tool.result")
            .expect("the control's tool.result");
        let runs = all.iter().filter(|(e, _)| e == "tool.run").count();
        assert_eq!(runs, 2, "the control's tool.run and the write's: {all:#?}");
        let run = control_result
            + 1
            + all[control_result + 1..]
                .iter()
                .position(|(e, _)| e == "tool.run")
                .expect("the write's tool.run");
        let crashed = all
            .iter()
            .position(|(e, _)| e == "session.crash")
            .expect("session.crash");
        assert!(run < stop_at && crashed < stop_at, "{all:#?}");
        assert_eq!(all[crashed].1["task"], "tool");
        assert!(!written("late.txt"), "the aborted write touched the file");
        // Its `tool.result` races the seal for the order once the hold ends: either it landed
        // before `session.stop` (as aborted) or the seal refused it with an oplog line (the
        // refusal itself is pinned in `rpc::record`'s unit tests).
        assert!(log.flush(Duration::from_secs(5)));
        let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        let refused = text
            .lines()
            .any(|l| l.contains("entry refused after session.stop") && l.contains("tool.result"));
        let write_result = all[control_result + 1..]
            .iter()
            .position(|(e, _)| e == "tool.result")
            .map(|i| control_result + 1 + i);
        match write_result {
            Some(i) => {
                assert!(i < stop_at, "{all:#?}");
                assert_eq!(all[i].1["outcome"], "aborted", "{all:#?}");
            }
            None => assert!(refused, "{text}"),
        }
        drop(conn);
    });
}

#[path = "session/driven.rs"]
mod driven;

#[path = "session/agent_rows.rs"]
mod agent_rows;
