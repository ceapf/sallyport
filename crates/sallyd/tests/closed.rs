//! #94 with real containers: `session.closed`, a session's last entry,
//! written once its teardown has finished (the container confirmed gone, the session released),
//! exactly once per `Running` the registry received, and never for a launch the launcher refused.
//!
//! The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sally_core::audit::{Actor, NewEntry};
use sallyd::sandbox::{AuditSink, CLEANUP_TRIES, CleanupSchedule, LaunchError, WorkspaceRequest};
use sallyd::session::{Registry, SessionInfo, SessionState, StopOutcome, StopReason};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod common;
use common::container::*;
use common::egress::{canary, public};
use common::intercept::connect_as;
use common::steps::{armed, step_podman};
use common::{mount, mounts};

/// A proxy-mode session allowed `mock2.test`, which is spliced (no grant): its tunnel stays open
/// until the session stops.
const SPLICED: &str = "network:\n  mode: proxy\n  allow:\n    - host: mock2.test\n";

/// `GITHUB_TOKEN` injected on `mock.test`, so the session's forms are in the logs' redactors.
const GRANT: &str = "network:\n  mode: proxy\n  allow:\n    - host: mock.test\n\
                     secrets:\n  - name: GITHUB_TOKEN\n    inject: {host: mock.test, \
                     header: Authorization, format: \"Bearer {value}\"}\n";

/// The longest a test waits for something that follows a stop.
const BOUND: Duration = Duration::from_secs(60);

fn registry(x: &Lx) -> Arc<Registry> {
    x.registry(x.events.clone() as Arc<dyn AuditSink>, Some(test_image()))
}

/// [`registry`] writing to the fixture's readable oplog ([`Lx::oplog_text`]).
fn logged_registry(x: &Lx) -> Arc<Registry> {
    x.registry_logged(
        x.events.clone() as Arc<dyn AuditSink>,
        Some(test_image()),
        x.oplog.clone(),
    )
}

/// The positions of `event` in `all`.
fn at(all: &[(String, Value)], event: &str) -> Vec<usize> {
    all.iter()
        .enumerate()
        .filter(|(_, (e, _))| e == event)
        .map(|(i, _)| i)
        .collect()
}

/// The `Debug` form of `session.closed` for session `id`: its exact shape, args aside (actor
/// `sallyd`, a session, no decision).
fn closed_shape(id: &str) -> String {
    format!(
        "{:?}",
        NewEntry::new(Actor::Sallyd, "session.closed").session(id)
    )
}

/// The events written after the first `session.closed` in `all` (none when there is none): the
/// probe of RT-AUD-03's order clause.
fn after_closed(all: &[(String, Value)]) -> Vec<&str> {
    all.iter()
        .skip_while(|(e, _)| e != "session.closed")
        .skip(1)
        .map(|(e, _)| e.as_str())
        .collect()
}

/// Opens a spliced tunnel to `mock2.test` through session `id`'s `net.sock` and checks it echoes
/// (a spliced tunnel opens with a client hello naming its host, RT-NET-13): it stays open until
/// the session stops. `who` leads each failure message (`control` for a control's tunnel).
async fn open_tunnel(x: &Lx, id: &str, who: &str) -> tokio::net::UnixStream {
    let sock = x.session_paths(id).workspace_sockets().join("net.sock");
    let mut tunnel = connect_as(&sock, "mock2.test", who).await;
    let hello = common::egress::client_hello("mock2.test");
    tunnel
        .write_all(&hello)
        .await
        .unwrap_or_else(|e| panic!("{who}: the hello is not sent: {e}"));
    let mut back = vec![0_u8; hello.len()];
    tunnel
        .read_exact(&mut back)
        .await
        .unwrap_or_else(|e| panic!("{who}: the hello is not echoed: {e}"));
    assert_eq!(back, hello, "{who}: the tunnel is open");
    tunnel
}

/// Asserts that `session.closed` is the last entry, written once, with `{reason}` and the exact
/// shape of [`closed_shape`].
fn assert_closed_last(x: &Lx, id: &str, reason: &str) {
    assert_closed_last_from(x, 0, id, reason);
}

/// [`assert_closed_last`] over the entries from position `from` on (a test whose control ran an
/// earlier session first).
fn assert_closed_last_from(x: &Lx, from: usize, id: &str, reason: &str) {
    let all = x.events.all().split_off(from);
    let closed = at(&all, "session.closed");
    assert_eq!(
        closed,
        [all.len() - 1],
        "session.closed once, last: {all:#?}"
    );
    assert_eq!(all[closed[0]].1, json!({"reason": reason}), "{all:#?}");
    assert_closed_shape(x, id);
}

/// Asserts that the last entry written has the exact shape of [`closed_shape`].
fn assert_closed_shape(x: &Lx, id: &str) {
    assert_eq!(
        x.events.debug().last().unwrap(),
        &closed_shape(id),
        "the entry's shape"
    );
}

/// RT-AUD-03's order clause over the entries `all` of one session stopped by request with a
/// tunnel open: `session.stop`, the teardown's `sandbox.stop` and the tunnel's `egress.close`
/// (`session-stopped`) once each, `session.stop` before `sandbox.stop`, and `session.closed
/// {reason: request}` once, after both, as the last entry, with nothing ([`after_closed`]) after it.
fn assert_stopped_in_order(all: &[(String, Value)]) {
    let faults = order_faults(all);
    assert!(faults.is_empty(), "{faults:?}: {all:#?}");
}

/// The order clauses of [`order_faults`], by the names it gives a log that breaks them.
const STOP_AFTER_SANDBOX: &str = "session.stop after sandbox.stop";
const CLOSED_BEFORE_SANDBOX: &str = "session.closed in front of sandbox.stop";
const CLOSED_BEFORE_EGRESS: &str = "session.closed in front of egress.close";
const ENTRY_AFTER_CLOSED: &str = "an entry after session.closed";

/// Every clause of [`assert_stopped_in_order`] that `all` breaks, by name (none when it holds):
/// one function over the recorded entries, so its control can show each clause failing.
fn order_faults(all: &[(String, Value)]) -> Vec<String> {
    let once = |event: &str| match at(all, event).as_slice() {
        [i] => Some(*i),
        _ => None,
    };
    let stop = once("session.stop");
    let sandbox = once("sandbox.stop");
    let egress = once("egress.close");
    let closed = once("session.closed");
    let mut faults: Vec<String> = [
        ("session.stop", stop),
        ("sandbox.stop", sandbox),
        ("egress.close", egress),
        ("session.closed", closed),
    ]
    .into_iter()
    .filter(|(_, i)| i.is_none())
    .map(|(event, _)| format!("{event} not once"))
    .collect();
    let mut fault = |broken: bool, what: &str| {
        if broken {
            faults.push(what.to_owned());
        }
    };
    fault(
        egress.is_some_and(|i| all[i].1["end"] != "session-stopped"),
        "egress.close not session-stopped",
    );
    fault(
        closed.is_some_and(|i| all[i].1 != json!({"reason": "request"})),
        "session.closed not {reason: request}",
    );
    fault(
        matches!((stop, sandbox), (Some(s), Some(b)) if s > b),
        STOP_AFTER_SANDBOX,
    );
    fault(
        matches!((sandbox, closed), (Some(b), Some(c)) if b > c),
        CLOSED_BEFORE_SANDBOX,
    );
    fault(
        matches!((egress, closed), (Some(e), Some(c)) if e > c),
        CLOSED_BEFORE_EGRESS,
    );
    fault(
        closed.is_some_and(|c| c + 1 != all.len()) || !after_closed(all).is_empty(),
        ENTRY_AFTER_CLOSED,
    );
    faults
}

/// The order check's control, in-test (before it runs on the real log): [`order_faults`] over
/// copies of the same entries, each put out of order, names the clause each breaks:
/// `session.closed` moved in front of `sandbox.stop`, moved in front of `egress.close`, one entry
/// added after it, and `session.stop` moved after `sandbox.stop`.
fn the_order_check_fails_on_each_wrong_order(all: &[(String, Value)]) {
    let moved = |event: &str, to: &str, after: bool| {
        let mut copy = all.to_vec();
        let Some(&from) = at(&copy, event).first() else {
            panic!("the log has no {event}: {all:#?}");
        };
        let entry = copy.remove(from);
        let Some(&at_to) = at(&copy, to).first() else {
            panic!("the log has no {to}: {all:#?}");
        };
        copy.insert(at_to + usize::from(after), entry);
        copy
    };
    let mut entry_after = all.to_vec();
    entry_after.push(("egress.response".to_owned(), json!({})));
    for (what, copy) in [
        (
            CLOSED_BEFORE_SANDBOX,
            moved("session.closed", "sandbox.stop", false),
        ),
        (
            CLOSED_BEFORE_EGRESS,
            moved("session.closed", "egress.close", false),
        ),
        (ENTRY_AFTER_CLOSED, entry_after),
        (
            STOP_AFTER_SANDBOX,
            moved("session.stop", "sandbox.stop", true),
        ),
    ] {
        assert_ne!(
            copy, all,
            "control: {what} changed nothing (does the log break it already?)"
        );
        let faults = order_faults(&copy);
        assert!(
            faults.iter().any(|f| f == what),
            "control: the check misses {what}: {faults:?}"
        );
    }
}

/// RT-AUD-03 (#94): nothing of a session follows its `session.closed`. A session
/// stopped with a tunnel still open writes `session.stop`, the teardown's `sandbox.stop` and the
/// tunnel's `egress.close` (`session-stopped`) first; `session.closed {reason}` comes last,
/// exactly once, and nothing is written after it ([`assert_stopped_in_order`]).
///
/// Control: in-test, first. The same tunnel in an earlier session, its `egress.close` append held
/// past both waits of the egress stop (`STOP_GRACE`, `ENTRY_GRACE`), so the defence's wait for it
/// ends unmet (the residual below): the same probes, [`after_closed`] and the later count, find
/// that `egress.close` after the session's `session.closed`, and one oplog line counts it. Then
/// the order check itself fails on copies of the test's own entries put out of order
/// ([`the_order_check_fails_on_each_wrong_order`]).
/// Residual (#156): entries of the proxy still outstanding at teardown may land after it: an
/// append that still waited or ran when the egress stop's second wait ran out, a dropped body's
/// `egress.response` included (#72).
#[test]
fn rt_aud_03_nothing_of_a_session_follows_session_closed() {
    rt().block_on(async {
        let x = Lx::new();
        // Not the TLS upstream: the fake dialer echoes, so the spliced tunnel stays open. One
        // answer for the control's tunnel, one for the test's.
        x.egress
            .resolver
            .set("mock2.test", vec![vec![public(1)], vec![public(1)]]);
        let reg = registry(&x);

        let c = reg
            .start(Arc::new(x.f.validated(SPLICED)))
            .await
            .expect("control: the session starts");
        let tunnel = open_tunnel(&x, &c.id, "control").await;
        let unhold = x.events.held(&["egress.close"]);
        let stopping = {
            let (reg, id) = (Arc::clone(&reg), c.id.clone());
            tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
        };
        x.events.until_parked_as("egress.close", 1, "control").await;
        let outcome = tokio::time::timeout(BOUND, stopping)
            .await
            .expect("control: the stop never ended")
            .expect("control: the stop's task failed");
        assert_eq!(outcome, Some(StopOutcome::Stopped), "control: the stop");
        drop(tunnel);
        let closed_at = x.events.all().len();
        drop(unhold);
        let end = std::time::Instant::now() + BOUND;
        while x.events.all().len() == closed_at {
            assert!(
                std::time::Instant::now() < end,
                "control: the held egress.close never landed"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            after_closed(&x.events.all()),
            ["egress.close"],
            "control: the probe misses an entry after session.closed: {:#?}",
            x.events.all()
        );
        let left = |id: &str| {
            let msg = "egress entries still wait for the audit log";
            oplog_lines(&x, msg, "session", id)
        };
        let told = left(&c.id);
        assert!(
            told.len() == 1 && told[0].contains(" entries=\"1\""),
            "control: the entry left behind is not told: {told:?}"
        );
        let from = x.events.all().len();

        let s = reg.start(Arc::new(x.f.validated(SPLICED))).await.unwrap();
        let tunnel = open_tunnel(&x, &s.id, "the test").await;
        assert_eq!(
            reg.stop(&s.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
        drop(tunnel);
        let all = x.events.all().split_off(from);
        the_order_check_fails_on_each_wrong_order(&all);
        assert_stopped_in_order(&all);
        assert_closed_shape(&x, &s.id);
        // Nothing lands later either: the egress grace has passed with the stop.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let later = x.events.all().split_off(from);
        assert_eq!(later.len(), all.len(), "an entry followed session.closed");
        assert_stopped_in_order(&later);
        assert_eq!(left(&s.id), Vec::<String>::new(), "no entry was left");
    });
}

/// RT-AUD-03, failed start: a workspace whose session never started (`session.start`
/// and its best-effort `session.stop` both refused by the sink) ends `sandbox.launch`,
/// `sandbox.stop`, `session.closed {reason: start-failed}`; a launch the launcher refused
/// (`rt_aud_03_no_default_image_starts_nothing` in `tests/session.rs`) writes none.
#[test]
fn rt_aud_03_a_failed_start_ends_with_session_closed() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        x.events.fail(&["session.start", "session.stop"]);
        reg.start(Arc::new(x.f.validated(""))).await.unwrap_err();
        assert!(reg.list().is_empty(), "{:?}", reg.list());
        assert_eq!(
            x.events.list(),
            ["sandbox.launch", "sandbox.stop", "session.closed"]
        );
        let id = x
            .events
            .debug()
            .first()
            .and_then(|d| d.split("session: Some(\"").nth(1))
            .and_then(|d| d.split('"').next())
            .expect("the session id")
            .to_owned();
        assert_closed_last(&x, &id, "start-failed");
    });
}

/// A session stays listed until its `session.closed` is written,
/// so a shutdown and a stop asked while that append runs both wait for it, and both are then
/// answered `Stopped`, with `session.closed` written once.
///
/// Control: in-test, first. An earlier session stopped the same way, its held `session.closed`
/// released before the same wait: the same probes, the stop's `is_finished` after that wait and
/// the listing, see the stop answered and the session unlisted.
#[test]
fn rt_aud_03_a_session_stays_listed_until_its_session_closed_is_written() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let c = reg
            .start(Arc::new(x.f.validated("")))
            .await
            .expect("control: the session starts");
        let unhold = x.events.held(&["session.closed"]);
        let stopping = {
            let (reg, id) = (Arc::clone(&reg), c.id.clone());
            tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
        };
        x.events
            .until_parked_as("session.closed", 1, "control")
            .await;
        assert_eq!(reg.list().len(), 1, "control: the probe sees it listed");
        drop(unhold);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            stopping.is_finished(),
            "control: the probe misses a stop answered after session.closed"
        );
        assert!(
            reg.list().is_empty(),
            "control: the probe misses an unlisted session: {:?}",
            reg.list()
        );
        assert_eq!(
            stopping.await.expect("control: the stop's task failed"),
            Some(StopOutcome::Stopped),
            "control: the stop"
        );
        let from = x.events.all().len();

        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let _unhold = x.events.held(&["session.closed"]);
        let ask = |reg: &Arc<Registry>| {
            let (reg, id) = (Arc::clone(reg), s.id.clone());
            tokio::spawn(async move { reg.stop(&id, StopReason::Request).await })
        };
        let stopping = ask(&reg);
        x.events.until_parked("session.closed", 1).await;
        assert_eq!(reg.list().len(), 1, "unlisted before its last entry");
        let shutdown = {
            let reg = Arc::clone(&reg);
            tokio::spawn(async move { reg.shutdown().await })
        };
        let asked = ask(&reg);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !shutdown.is_finished(),
            "shutdown returned before session.closed"
        );
        assert!(
            !asked.is_finished(),
            "a stop was answered before session.closed"
        );
        assert!(
            !stopping.is_finished(),
            "the stop was answered before session.closed"
        );
        x.events.hold(&[]);
        for done in [stopping, asked] {
            let outcome = tokio::time::timeout(BOUND, done).await.unwrap().unwrap();
            assert_eq!(outcome, Some(StopOutcome::Stopped));
        }
        let unconfirmed = tokio::time::timeout(BOUND, shutdown)
            .await
            .unwrap()
            .unwrap();
        assert!(unconfirmed.is_empty(), "{unconfirmed:?}");
        assert!(reg.list().is_empty());
        assert_closed_last_from(&x, from, &s.id, "request");
    });
}

/// A launch the launcher refused after its egress loaded the session's forms (here
/// `sandbox.launch` cannot be written, the same `refused` path as any failure after `prepare`)
/// writes no `session.closed`: `sandbox.refuse` stays its last entry, and the forms are released.
#[test]
fn a_launch_refused_after_its_egress_started_writes_no_session_closed() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        x.events.fail(&["sandbox.launch"]);
        reg.start(Arc::new(x.f.validated(GRANT))).await.unwrap_err();
        // The grant's [data-can-leave] warning is recorded before anything is launched.
        assert_eq!(x.events.list(), ["manifest.warn", "sandbox.refuse"]);
        assert!(x.redactors.sessions().is_empty(), "the forms stayed");
        assert!(reg.list().is_empty(), "{:?}", reg.list());
    });
}

/// A refused `session.closed` append still answers `Stopped` and releases the session's
/// forms; one oplog line names only the session and the event, and carries no secret.
#[test]
fn a_refused_session_closed_still_answers_stopped_and_releases_the_forms() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(GRANT))).await.unwrap();
        assert_eq!(x.redactors.sessions(), std::slice::from_ref(&s.id));
        x.events.fail(&["session.closed"]);
        assert_eq!(
            reg.stop(&s.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
        assert!(x.redactors.sessions().is_empty(), "the forms stayed");
        assert!(!x.events.list().contains(&"session.closed".to_owned()));
        assert!(x.oplog.flush(BOUND));
        let text = x.oplog_lines.text();
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("session.closed"))
            .collect();
        assert_eq!(lines.len(), 1, "{text}");
        assert!(lines[0].contains("audit entry not written"), "{text}");
        assert!(lines[0].contains(&s.id), "{text}");
        let gh = canary("GITHUB_TOKEN");
        assert!(!text.contains(&gh), "a secret in the oplog");
        assert!(!lines[0].contains("REDACTED"), "{text}");
    });
}

/// A podman that fails every `rm` while `<at>/fail-rm` exists, so a container cannot be
/// confirmed gone, and only a workspace's (`sp-ws-…`, the last argument) while
/// `<at>/fail-rm-ws` exists, so a launch's own probe container is still removed; every
/// `unshare rm` while `<at>/fail-unshare` exists, so a stop fails at the scratch removal after
/// the container is gone; and every `container` command (the probe `container exists` among
/// them) while `<at>/probe-unknown` exists, so the probe answers neither present nor absent.
/// Otherwise the real one.
fn rm_failing_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nv=; skip=; l=; r=\nfor a; do\n\
             l=$a; [ \"$a\" = rm ] && r=1\n\
             if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
             done\n\
             if [ \"$v\" = rm ] && [ -e '{at}/fail-rm' ]; then exit 125; fi\n\
             if [ \"$v\" = rm ] && [ -e '{at}/fail-rm-ws' ]; then\n\
             case \"$l\" in sp-ws-*) exit 125 ;; esac; fi\n\
             if [ \"$v\" = unshare ] && [ -n \"$r\" ] && [ -e '{at}/fail-unshare' ]; then exit 125; fi\n\
             if [ \"$v\" = container ] && [ -e '{at}/probe-unknown' ]; then exit 125; fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// A container not confirmed gone writes no `session.closed`, neither at its failed stop
/// nor at a shutdown that still cannot confirm it (#96); once a later stop confirms it gone,
/// exactly one, with the stop's first reason.
#[test]
fn an_unconfirmed_container_gets_session_closed_only_once_it_is_gone() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-rm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman(|real| rm_failing_podman(&dir, real));
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        std::fs::write(dir.join("fail-rm"), b"").unwrap();
        assert!(matches!(
            reg.stop(&s.id, StopReason::Request).await,
            Some(StopOutcome::Failed(_))
        ));
        assert!(
            exists(&s.container),
            "control: the container is still there"
        );
        assert!(!x.events.list().contains(&"session.closed".to_owned()));
        assert_eq!(reg.shutdown().await, std::slice::from_ref(&s.id));
        assert!(!x.events.list().contains(&"session.closed".to_owned()));
        std::fs::remove_file(dir.join("fail-rm")).unwrap();
        assert!(reg.shutdown().await.is_empty());
        assert!(!exists(&s.container));
        assert_closed_last(&x, &s.id, "request");
    });
}

/// Short pauses between a failed stop's rounds (and a failed launch's cleanup tries), passed in
/// as `sallyd` passes its own schedule.
const SHORT: CleanupSchedule = CleanupSchedule::with_pauses([Duration::from_millis(100); 9]);

/// How long the session runs before its timeout begins the stop (the least the manifest allows),
/// and then at most how long until that stop's first round has failed.
const TIMEOUT_AND_ROUND: Duration = Duration::from_secs(150);

/// One failed stop attempt takes about eight seconds here: the container removal's own tries
/// pause three times two seconds, and the attempt makes about eight podman calls besides. So at
/// most how long, after the first round, until a stop's seventh round of three attempts has
/// failed: about 170 seconds unloaded; the rest is room for podman under a loaded test run (a
/// met condition ends the wait at once).
const SEVEN_ROUNDS: Duration = Duration::from_secs(480);

/// At most how long until the twentieth failed attempt of a stop of one attempt a round at
/// [`SHORT`] pauses: about 170 seconds unloaded, with room as for [`SEVEN_ROUNDS`].
const ATTEMPT_20: Duration = Duration::from_secs(480);

/// The entries named `event`.
fn count(x: &Lx, event: &str) -> usize {
    x.events.list().iter().filter(|e| *e == event).count()
}

/// The oplog lines whose message is `msg` and whose field `key` is `value`.
fn oplog_lines(x: &Lx, msg: &str, key: &str, value: &str) -> Vec<String> {
    let (msg, field) = (format!("\"{msg}\""), format!(" {key}=\"{value}\""));
    x.oplog_text()
        .lines()
        .filter(|l| l.contains(&msg) && l.contains(&field))
        .map(str::to_owned)
        .collect()
}

/// The `attempt` counts of `lines`, in order.
fn attempts_of(lines: &[String]) -> Vec<u32> {
    lines
        .iter()
        .filter_map(|l| {
            l.split(" attempt=\"")
                .nth(1)?
                .split('"')
                .next()?
                .parse()
                .ok()
        })
        .collect()
}

/// The `attempt` counts of session `id`'s logged failed stop attempts, in order.
fn logged_attempts(x: &Lx, id: &str) -> Vec<u32> {
    attempts_of(&oplog_lines(x, "workspace stop failed", "session", id))
}

/// The failed attempts a stop that never succeeds logs by its twentieth.
const LOGGED_BY_20: [u32; 11] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 20];

/// RT-AUD-03: a stop begun by the session's timeout, with no
/// requester, whose container cannot be confirmed gone writes one `sandbox.stop_failed`
/// (denied, naming the role, the container and the attempts) and exactly one `sandbox.stop`,
/// however many rounds it takes; the session's folder stays refused; and the supervisor
/// retries by itself, so once the container can be removed `session.closed` follows, last,
/// with no stop request. Its failed attempts are counted over all its rounds and logged up to
/// the tenth, then only at each doubling (the twentieth here), and a round's own line only with
/// a logged attempt. Control: the folder launches once the stop is confirmed.
#[test]
fn rt_aud_03_a_stop_that_cannot_be_confirmed_is_audited_and_retried_until_it_is() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-stop-failed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), SHORT);
        let reg = logged_registry(&x);
        let folder = mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]);
        let timed = format!("{folder}runtime:\n  timeout: 1m\n");
        let s = reg.start(Arc::new(x.f.validated(&timed))).await.unwrap();
        std::fs::write(dir.join("fail-rm"), b"").unwrap();
        until(&x, "sandbox.stop_failed", TIMEOUT_AND_ROUND, || {
            count(&x, "sandbox.stop_failed") > 0
        })
        .await;
        let failed = x.events.args("sandbox.stop_failed").unwrap();
        assert_eq!(failed["role"], "workspace", "{failed}");
        assert_eq!(failed["container"], format!("sp-ws-{}", s.id), "{failed}");
        assert_eq!(failed["attempts"], 3, "{failed}");
        let shape = x
            .events
            .debug()
            .into_iter()
            .find(|d| d.contains("\"sandbox.stop_failed\""))
            .unwrap();
        assert!(shape.contains("decision: Some(\"deny\")"), "{shape}");
        // Rounds of three attempts: 1-3, 4-6, 7-9 and 10-12 each hold a logged attempt, so each
        // writes its round line; 13-15 and 16-18 hold none and write none; 19-21 holds the
        // twentieth. So the fifth round line follows the twenty-first attempt, with attempts
        // 1-10 and 20 logged (a line for every round would come after the fifteenth, with only
        // 1-10 logged).
        let rounds = || oplog_lines(&x, "session container not confirmed gone", "session", &s.id);
        settle(&x, SEVEN_ROUNDS, || rounds().len() >= 5).await;
        assert_eq!(rounds().len(), 5, "{:?}", rounds());
        assert_eq!(logged_attempts(&x, &s.id), LOGGED_BY_20);
        assert_eq!(count(&x, "sandbox.stop_failed"), 1, "{:?}", x.events.list());
        assert_eq!(count(&x, "sandbox.stop"), 1, "{:?}", x.events.list());
        assert_eq!(count(&x, "session.closed"), 0, "{:?}", x.events.list());
        assert!(exists(&s.container), "the container is still there");
        let v = x.f.load(&folder);
        let refused = x.launch(&v, "while-unconfirmed").await;
        assert!(
            matches!(refused, Err(LaunchError::Overlap(_))),
            "the folder is refused while the stop is unconfirmed: {:?}",
            refused.map(|r| r.name().to_owned())
        );
        std::fs::remove_file(dir.join("fail-rm")).unwrap();
        until(&x, "session.closed with no stop request", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        assert!(!exists(&s.container));
        assert_closed_last(&x, &s.id, "timeout");
        let r = x
            .launch(&v, "after-confirmed")
            .await
            .expect("control: the folder launches once the stop is confirmed");
        x.stop(r).await;
    });
}

/// Fills `/workspace/o` of `container` past a stage of 4 MiB. New files one after the other, so
/// that what other programs free meanwhile does not hide the growth that wakes the measurement.
/// Podman refuses a command in a container that is frozen for a measurement, which starts
/// nothing: asked again.
async fn outgrow(x: &Lx, container: &str) {
    let grow = "i=0; while [ $i -lt 40 ]; do \
                dd if=/dev/zero of=/workspace/o/f$i bs=1M count=8; i=$((i+1)); sleep 0.2; done";
    until(x, "a command that fills the stage", BOUND, || {
        podman(&["exec", "-d", container, "sh", "-c", grow])
            .status
            .success()
    })
    .await;
}

/// RT-AUD-03: a session's supervisor and its watchdog write through one writer. The watchdog's
/// `session.resource_limit` is held when the session is asked to stop: `session.stop` waits
/// behind it, and is written after it. Control, in-test: two entries wait in that one writer.
#[test]
fn rt_aud_03_session_stop_follows_an_entry_the_watchdog_asked_for_before_it() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = logged_registry(&x);
        let staged = mounts(&[mount("~/code/other", "/workspace/o", "staged")]);
        let small = format!("{staged}runtime:\n  stage_size: 4MiB\n");
        let s = reg.start(Arc::new(x.f.validated(&small))).await.unwrap();
        let held = x.events.held(&["session.resource_limit"]);
        outgrow(&x, &s.container).await;
        x.events.until_parked("session.resource_limit", 1).await;
        let stopping = tokio::spawn({
            let (reg, id) = (Arc::clone(&reg), s.id.clone());
            async move { reg.stop(&id, StopReason::Request).await }
        });
        until(&x, "session.stop", BOUND, || {
            x.launcher.entries_waiting(&s.id) == 2 || count(&x, "session.stop") > 0
        })
        .await;
        assert_eq!(count(&x, "session.stop"), 0, "{:?}", x.events.list());
        drop(held);
        stopping.await.unwrap();
        let all = x.events.all();
        let (limit, stop) = (at(&all, "session.resource_limit"), at(&all, "session.stop"));
        assert_eq!((limit.len(), stop.len()), (1, 1), "{all:?}");
        assert!(limit < stop, "{all:?}");
        assert_closed_last(&x, &s.id, "request");
    });
}

/// The seal of a stop waits for no entry the stop went on without: with its `session.crash` held
/// by a log that hangs, the workspace's `sandbox.stop` has been asked for, behind `session.stop`,
/// within 4 s, which is less than the seal's own bound of 5 s. Control, in-test: nothing of the
/// stop is written by then, and all of it is, in order, once the log answers.
#[test]
fn a_stop_reaches_its_containers_while_its_first_entry_waits() {
    const REACHED: Duration = Duration::from_secs(4);
    rt().block_on(async {
        let x = Lx::new();
        let reg = logged_registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let held = x.events.held(&["session.crash"]);
        let reporter = reg.reporter(&s.id).expect("a live session's reporter");
        reporter.spawn("agent.sock", async { panic!("boom") });
        x.events.until_parked("session.crash", 1).await;
        until(&x, "the workspace's sandbox.stop", REACHED, || {
            x.launcher.entries_waiting(&s.id) == 3
        })
        .await;
        for event in ["session.crash", "session.stop", "sandbox.stop"] {
            assert_eq!(count(&x, event), 0, "control: {:?}", x.events.list());
        }
        drop(held);
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        let all = x.events.list();
        let ended = ["session.crash", "session.stop", "sandbox.stop"];
        let from = all.len() - ended.len() - 1;
        assert_eq!(all[from..all.len() - 1], ended, "{all:?}");
        assert_closed_last(&x, &s.id, "crash");
    });
}

/// RT-AUD-03: an entry that the session's watchdog asked for is written before `session.closed`
/// although the watchdog is gone by then. A stop cannot remove the container, which goes on and
/// writes past `runtime.stage_size`; the watchdog's `session.resource_limit` is held, and then
/// the container can be removed. Nothing the stop itself writes comes after that entry, so only
/// the wait of `session.closed` for the session's writer keeps the order. Control, in-test: the
/// container is gone and the entry still held when the log is looked at.
#[test]
fn rt_aud_03_an_entry_of_a_dropped_watchdog_comes_before_session_closed() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-late-entry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), SHORT);
        let reg = logged_registry(&x);
        let staged = mounts(&[mount("~/code/other", "/workspace/o", "staged")]);
        let small = format!("{staged}runtime:\n  stage_size: 4MiB\n");
        let s = reg.start(Arc::new(x.f.validated(&small))).await.unwrap();
        std::fs::write(dir.join("fail-rm"), b"").unwrap();
        let stopping = tokio::spawn({
            let (reg, id) = (Arc::clone(&reg), s.id.clone());
            async move { reg.stop(&id, StopReason::Request).await }
        });
        // The last entry of the stop until the container is gone.
        until(&x, "sandbox.stop_failed", BOUND, || {
            count(&x, "sandbox.stop_failed") > 0
        })
        .await;

        let held = x.events.held(&["session.resource_limit"]);
        outgrow(&x, &s.container).await;
        x.events.until_parked("session.resource_limit", 1).await;
        assert!(exists(&s.container), "the stop has not removed it yet");
        std::fs::remove_file(dir.join("fail-rm")).unwrap();
        until(&x, "the container's removal", BOUND, || {
            !exists(&s.container)
        })
        .await;
        // The stop has got to its end: it waits in the session's writer, behind that entry.
        until(&x, "the end of the stop", BOUND, || {
            x.launcher.entries_waiting(&s.id) == 2 || count(&x, "session.closed") > 0
        })
        .await;
        assert_eq!(count(&x, "session.closed"), 0, "{:?}", x.events.list());
        assert_eq!(count(&x, "session.resource_limit"), 0, "control: held");
        drop(held);
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        assert_eq!(count(&x, "session.resource_limit"), 1);
        assert_closed_last(&x, &s.id, "request");
        stopping.await.unwrap();
    });
}

/// A stop that could not remove its container tries again although its `sandbox.stop_failed`
/// waits for a log that hangs; the entry is written once, before `session.closed`. Control,
/// in-test: the container is there when the entry is seen waiting, and until it can be removed.
#[test]
fn a_failed_stop_is_tried_again_while_its_entry_waits() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-held-failure-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), SHORT);
        let reg = logged_registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        std::fs::write(dir.join("fail-rm"), b"").unwrap();
        let held = x.events.held(&["sandbox.stop_failed"]);
        let stopping = tokio::spawn({
            let (reg, id) = (Arc::clone(&reg), s.id.clone());
            async move { reg.stop(&id, StopReason::Request).await }
        });
        x.events.until_parked("sandbox.stop_failed", 1).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(exists(&s.container), "control: it cannot be removed");
        std::fs::remove_file(dir.join("fail-rm")).unwrap();
        until(
            &x,
            "the container's removal",
            Duration::from_secs(30),
            || !exists(&s.container),
        )
        .await;
        assert_eq!(count(&x, "sandbox.stop_failed"), 0, "control: still held");
        drop(held);
        stopping.await.unwrap();
        until(&x, "session.closed", BOUND, || {
            count(&x, "session.closed") > 0
        })
        .await;
        assert_eq!(count(&x, "sandbox.stop_failed"), 1);
        assert_closed_last(&x, &s.id, "request");
    });
}

/// A launch whose caller went away is stopped by the launcher, which keeps the session's secrets
/// in the logs' redactors until the entry its watchdog asked for has been tried: that entry is
/// held while the container goes. The log refuses it then, and with the watchdog gone the oplog
/// names it. Control, in-test: the container is gone and the entry still held when the
/// redactors are looked at.
#[test]
fn an_orphaned_launch_keeps_its_secrets_until_its_watchdogs_entry_is_tried() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-orphan-entry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let steps = dir.join("steps");
    std::fs::create_dir_all(&steps).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let wrapped = |real: &Path| rm_failing_podman(&dir, &step_podman(&steps, real));
        let x = Lx::with_podman_and_cleanup(wrapped, SHORT);
        let staged = mounts(&[mount("~/code/other", "/workspace/o", "staged")]);
        let small = format!("{GRANT}{staged}runtime:\n  stage_size: 4MiB\n");
        let paths = x.paths("orphan-entry");
        let id = paths.id().as_str().to_owned();
        let container = format!("sp-ws-{id}");
        let req = WorkspaceRequest {
            paths,
            manifest: Arc::new(x.f.load(&small)),
            default_image: Some(test_image()),
            crash: sallyd::daemon::crash::CrashReporter::channel().0,
        };
        // Only the session's own container cannot be removed; the launch removes its probe.
        std::fs::write(dir.join("fail-rm-ws"), b"").unwrap();
        // The caller goes when the container is made, with the rest of the launch still to come.
        let made = armed(&steps, "create");
        let launcher = Arc::clone(&x.launcher);
        let launch = tokio::spawn(async move { launcher.launch_workspace(req).await });
        until(&x, "the container", BOUND, made).await;
        launch.abort();
        assert!(launch.await.unwrap_err().is_cancelled());
        until(&x, "sandbox.stop_failed", BOUND, || {
            count(&x, "sandbox.stop_failed") > 0
        })
        .await;

        let held = x.events.held(&["session.resource_limit"]);
        outgrow(&x, &container).await;
        x.events.until_parked("session.resource_limit", 1).await;
        x.events.fail(&["session.resource_limit"]);
        std::fs::remove_file(dir.join("fail-rm-ws")).unwrap();
        until(&x, "the end of the stop", BOUND, || {
            let waits = x.launcher.entries_waiting(&id) == 2;
            !exists(&container) && (waits || x.redactors.sessions().is_empty())
        })
        .await;
        assert_eq!(x.redactors.sessions(), std::slice::from_ref(&id));
        let refused = || oplog_lines(&x, "audit entry not written", "session", &id);
        assert!(refused().is_empty(), "control: held");
        drop(held);
        until(&x, "the release", BOUND, || {
            x.redactors.sessions().is_empty()
        })
        .await;
        let refused = refused();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].to_string().contains("session.resource_limit"));
    });
}

/// A workspace handle dropped without a stop whose container cannot be confirmed gone: the
/// launcher's own stop retries one attempt a round with no cap, writes one `sandbox.stop_failed`,
/// and logs its failed attempts up to the tenth, then only at each doubling (the twentieth
/// here). Once podman can remove the container, the stop is confirmed and it is gone.
#[test]
fn a_dropped_handles_failed_stop_attempts_are_logged_to_the_tenth_then_at_each_doubling() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-dropped-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), SHORT);
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let r = x.launch(&v, "dropped-unconfirmed").await.unwrap();
        let name = r.name().to_owned();
        std::fs::write(dir.join("fail-rm"), b"").unwrap();
        drop(r);
        let logged = || {
            attempts_of(&oplog_lines(
                &x,
                "container stop failed",
                "container",
                &name,
            ))
        };
        settle(&x, ATTEMPT_20, || logged().contains(&20)).await;
        assert_eq!(logged(), LOGGED_BY_20);
        assert!(exists(&name), "the container is still there");
        assert_eq!(count(&x, "sandbox.stop_failed"), 1, "{:?}", x.events.list());
        std::fs::remove_file(dir.join("fail-rm")).unwrap();
        until(&x, "the dropped handle's stop confirmed", BOUND, || {
            x.launcher.unconfirmed_containers().is_empty()
        })
        .await;
        assert!(!exists(&name), "the container is gone");
    });
}

/// RT-AUD-03: a stop round that fails writes `sandbox.stop_failed` only when the container may
/// still be there. The probe answers present (control: the entry, naming the container), absent
/// (the stop failed at the scratch removal after the container went: no entry), or neither (the
/// entry). A probe that answers neither way writes the entry even when an earlier round of the
/// same stop found the container gone: an unknown answer is never taken for gone. The entry
/// counts the stop's tries so far: a stop whose first entry comes in its second round counts
/// both rounds' tries. Each session's stop then succeeds at a request once podman works again.
#[test]
fn rt_aud_03_a_failed_stop_is_audited_only_while_the_container_may_be_there() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-stop-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), LONG);
        let reg = registry(&x);

        let present = failed_stop(&x, &reg, &dir, &["fail-rm"]).await;
        assert!(exists(&present.container), "the container is still there");
        assert_eq!(
            count(&x, "sandbox.stop_failed"),
            1,
            "control: a stop failed with the container there is audited: {:?}",
            x.events.list()
        );
        let entry = x.events.args("sandbox.stop_failed").unwrap();
        assert_eq!(entry["container"], present.container, "{entry}");
        assert_eq!(entry["attempts"], 3, "the first round's tries: {entry}");
        let again = stop_with(&reg, &dir, &present.id, &["fail-rm"]).await;
        assert!(matches!(again, Some(StopOutcome::Failed(_))), "{again:?}");
        assert_eq!(
            count(&x, "sandbox.stop_failed"),
            1,
            "a later failed round of the same stop writes no second entry: {:?}",
            x.events.list()
        );

        let gone = failed_stop(&x, &reg, &dir, &["fail-unshare"]).await;
        assert!(
            !exists(&gone.container),
            "the container went before the failure"
        );
        assert_eq!(
            count(&x, "sandbox.stop_failed"),
            1,
            "a stop failed after the container went writes no entry: {:?}",
            x.events.list()
        );
        // The same stop's next round fails with the probe answering neither way: its entry is
        // the stop's first, and counts every try so far, the first round's three included.
        let later = stop_with(&reg, &dir, &gone.id, &["fail-unshare", "probe-unknown"]).await;
        assert!(matches!(later, Some(StopOutcome::Failed(_))), "{later:?}");
        assert_eq!(
            count(&x, "sandbox.stop_failed"),
            2,
            "a later round whose probe answers neither way is audited: {:?}",
            x.events.list()
        );
        let entry = x.events.args("sandbox.stop_failed").unwrap();
        assert_eq!(entry["container"], gone.container, "{entry}");
        assert_eq!(entry["attempts"], 6, "two rounds of three tries: {entry}");

        let unknown = failed_stop(&x, &reg, &dir, &["fail-rm", "probe-unknown"]).await;
        assert!(exists(&unknown.container), "the container is still there");
        assert_eq!(
            count(&x, "sandbox.stop_failed"),
            3,
            "a stop whose probe answers neither way is audited: {:?}",
            x.events.list()
        );
        let entry = x.events.args("sandbox.stop_failed").unwrap();
        assert_eq!(entry["container"], unknown.container, "{entry}");
        assert_eq!(entry["attempts"], 3, "the first round's tries: {entry}");
        assert!(
            entry["detail"]
                .as_str()
                .unwrap()
                .contains("container exists"),
            "container commands failed during the stop: {entry}"
        );

        for s in [&present, &gone, &unknown] {
            let outcome = reg.stop(&s.id, StopReason::Request).await;
            assert!(
                matches!(outcome, Some(StopOutcome::Stopped)),
                "{} stops once podman works: {outcome:?}",
                s.id
            );
            assert!(!exists(&s.container));
        }
    });
}

/// RT-AUD-03: a `sandbox.stop_failed` the audit log refuses is tried again at the stop's next
/// failed round, as `sandbox.stop` is, until it is written: then one entry, counting every try so
/// far, and none at a later round. The refusal leaves its oplog line, naming the event and the
/// session. Control: `rt_aud_03_a_failed_stop_is_audited_only_while_the_container_may_be_there`,
/// its present leg (the entry at the first round with a log that takes it).
#[test]
fn rt_aud_03_a_refused_stop_failed_entry_is_written_at_a_later_round() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-stop-failed-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), LONG);
        let reg = logged_registry(&x);
        x.events.fail(&["sandbox.stop_failed"]);
        let s = failed_stop(&x, &reg, &dir, &["fail-rm"]).await;
        assert!(exists(&s.container), "the container is still there");
        assert_eq!(count(&x, "sandbox.stop_failed"), 0, "{:?}", x.events.list());
        assert_unwritten_logged(&x, &s.id);
        x.events.fail(&[]);
        let again = stop_with(&reg, &dir, &s.id, &["fail-rm"]).await;
        assert!(matches!(again, Some(StopOutcome::Failed(_))), "{again:?}");
        assert_eq!(
            count(&x, "sandbox.stop_failed"),
            1,
            "the refused entry is written at the next failed round: {:?}",
            x.events.list()
        );
        let entry = x.events.args("sandbox.stop_failed").unwrap();
        assert_eq!(entry["container"], s.container, "{entry}");
        assert_eq!(entry["attempts"], 6, "two rounds of three tries: {entry}");
        let third = stop_with(&reg, &dir, &s.id, &["fail-rm"]).await;
        assert!(matches!(third, Some(StopOutcome::Failed(_))), "{third:?}");
        assert_eq!(
            count(&x, "sandbox.stop_failed"),
            1,
            "once written, a later failed round writes none: {:?}",
            x.events.list()
        );
        let outcome = reg.stop(&s.id, StopReason::Request).await;
        assert!(matches!(outcome, Some(StopOutcome::Stopped)), "{outcome:?}");
        assert!(!exists(&s.container));
    });
}

/// RT-AUD-03, a dropped workspace handle: the launcher's own stop of a workspace nobody holds
/// tries a refused `sandbox.stop_failed` again at its next failed attempt, until it is written
/// once. Control: `a_dropped_handles_failed_stop_attempts_are_logged_to_the_tenth_then_at_each_doubling`
/// (the one entry with a log that takes it).
#[test]
fn rt_aud_03_a_dropped_workspaces_refused_stop_failed_is_written_at_a_later_attempt() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-dropped-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), SHORT);
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let r = x.launch(&v, "dropped-refused").await.unwrap();
        let name = r.name().to_owned();
        let id = name.trim_start_matches("sp-ws-").to_owned();
        x.events.fail(&["sandbox.stop_failed"]);
        std::fs::write(dir.join("fail-rm"), b"").unwrap();
        drop(r);
        refused_then_written_once(&x, &id, &name).await;
        std::fs::remove_file(dir.join("fail-rm")).unwrap();
        until(&x, "the dropped handle's stop confirmed", BOUND, || {
            x.launcher.unconfirmed_containers().is_empty()
        })
        .await;
        assert!(!exists(&name), "the container is gone");
    });
}

/// RT-AUD-03, a dropped harness handle: as for a workspace, the launcher's own stop of a harness
/// nobody holds (a loop of its own) tries a refused `sandbox.stop_failed` again until it is
/// written once. Control: in-test, the entry once the log takes it.
#[test]
fn rt_aud_03_a_dropped_harness_refused_stop_failed_is_written_at_a_later_attempt() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-harness-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), SHORT);
        let v = x.f.load("");
        let ws = x.launch(&v, "harness-refused").await.unwrap();
        let h = x
            .launcher
            .launch_harness(x.harness(&v, "harness-refused"))
            .await
            .unwrap();
        let name = h.name().to_owned();
        let id = ws.name().trim_start_matches("sp-ws-").to_owned();
        x.events.fail(&["sandbox.stop_failed"]);
        std::fs::write(dir.join("fail-rm"), b"").unwrap();
        drop(h);
        refused_then_written_once(&x, &id, &name).await;
        std::fs::remove_file(dir.join("fail-rm")).unwrap();
        until(&x, "the dropped harness is gone", BOUND, || !exists(&name)).await;
        until(&x, "the dropped handle's stop confirmed", BOUND, || {
            x.launcher.unconfirmed_containers().is_empty()
        })
        .await;
        x.stop(ws).await;
    });
}

/// After a dropped handle of container `name` (session `id`) whose stop fails while the log
/// refuses `sandbox.stop_failed`: the refusal's oplog line, then, with the log taking it again,
/// exactly one entry naming the container, and still one after two more logged failed attempts.
async fn refused_then_written_once(x: &Lx, id: &str, name: &str) {
    let failed = || attempts_of(&oplog_lines(x, "container stop failed", "container", name));
    // The attempt's own line comes before the append: wait for the refusal's.
    until(x, "the refused entry's oplog line", BOUND, || {
        unwritten_lines(x, id).next().is_some()
    })
    .await;
    assert!(!failed().is_empty(), "the stop failed first");
    assert_eq!(count(x, "sandbox.stop_failed"), 0, "{:?}", x.events.list());
    x.events.fail(&[]);
    until(
        x,
        "the refused entry written at a later attempt",
        BOUND,
        || count(x, "sandbox.stop_failed") > 0,
    )
    .await;
    let entry = x.events.args("sandbox.stop_failed").unwrap();
    assert_eq!(entry["container"], name, "{entry}");
    // An attempt logs its line before it could write: the one after the next is past both.
    for _ in 0..2 {
        let logged = failed().len();
        until(x, "another failed attempt", BOUND, || {
            failed().len() > logged
        })
        .await;
    }
    assert!(exists(name), "the container is still there");
    assert_eq!(count(x, "sandbox.stop_failed"), 1, "{:?}", x.events.list());
}

/// The oplog lines of a refused `sandbox.stop_failed` naming session `id`.
fn unwritten_lines(x: &Lx, id: &str) -> impl Iterator<Item = String> {
    oplog_lines(x, "audit entry not written", "session", id)
        .into_iter()
        .filter(|l| l.contains(" event=\"sandbox.stop_failed\""))
}

/// The oplog holds a refused `sandbox.stop_failed`'s line naming session `id`.
fn assert_unwritten_logged(x: &Lx, id: &str) {
    let all = oplog_lines(x, "audit entry not written", "session", id);
    assert!(unwritten_lines(x, id).next().is_some(), "{all:?}");
}

/// RT-AUD-03, failed start: a workspace whose session never started and whose stop then fails
/// writes `sandbox.stop_failed` while the container is there (once: a later failed round writes
/// none), and none when the container went before the failure; that one's first entry, written
/// in a later round whose probe answers neither way, counts the discard's tries too. Each is
/// listed closing, with its container while that may be there, and stops at a request once podman
/// works.
///
/// Control: in-test, first. The present leg: the same count sees the one entry written while
/// the container is there, before the gone leg asserts that none is written.
#[test]
fn rt_aud_03_a_failed_starts_failed_stop_is_audited_once_while_the_container_is_there() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-discard-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), LONG);
        let reg = logged_registry(&x);
        x.events.fail(&["session.start", "session.stop"]);
        // (flags, entries so far, whether the container is still there after the failure): the
        // first leg writes the one entry, the second none.
        for (flags, entries, there) in [
            (&["fail-rm-ws"][..], 1, true),
            (&["fail-unshare"][..], 1, false),
        ] {
            // The present leg is the control: each of its messages starts `control:`.
            let ctl = if there { "control: " } else { "" };
            {
                let _flags = Flags::set(&dir, flags);
                reg.start(Arc::new(x.f.validated(""))).await.unwrap_err();
            }
            let listed = reg.list();
            assert_eq!(listed.len(), 1, "{ctl}{flags:?}: {listed:?}");
            let s = &listed[0];
            assert_eq!(s.state, SessionState::Closing, "{ctl}{flags:?}");
            let waits = if there { vec![&s.container] } else { vec![] };
            assert!(s.waiting_for.iter().eq(waits), "{ctl}{flags:?}: {s:?}");
            assert_eq!(exists(&s.container), there, "{ctl}{flags:?}");
            assert_eq!(
                count(&x, "sandbox.stop_failed"),
                entries,
                "{ctl}{flags:?}: {:?}",
                x.events.list()
            );
            let again = stop_with(&reg, &dir, &s.id, flags).await;
            assert!(
                matches!(again, Some(StopOutcome::Failed(_))),
                "{ctl}{flags:?}: {again:?}"
            );
            assert_eq!(
                count(&x, "sandbox.stop_failed"),
                entries,
                "{ctl}{flags:?}: a later failed round writes none: {:?}",
                x.events.list()
            );
            // The discard's round made attempts 1-3; the supervisor's count goes on from there.
            assert_eq!(
                logged_attempts(&x, &s.id),
                [1, 2, 3, 4, 5, 6],
                "{ctl}{flags:?}"
            );
            if !there {
                // A third round whose probe answers neither way writes the stop's first entry,
                // counting the discard's round and the supervisor's two: nine tries.
                let late = ["fail-unshare", "probe-unknown"];
                let third = stop_with(&reg, &dir, &s.id, &late).await;
                assert!(matches!(third, Some(StopOutcome::Failed(_))), "{third:?}");
                assert_eq!(count(&x, "sandbox.stop_failed"), entries + 1);
                let entry = x.events.args("sandbox.stop_failed").unwrap();
                assert_eq!(entry["container"], s.container, "{entry}");
                assert_eq!(entry["attempts"], 9, "three rounds of three tries: {entry}");
            }
            let outcome = reg.stop(&s.id, StopReason::Request).await;
            assert!(
                matches!(outcome, Some(StopOutcome::Stopped)),
                "{ctl}{flags:?}: {outcome:?}"
            );
            assert!(!exists(&s.container), "{ctl}{flags:?}: still there");
        }
    });
}

/// RT-AUD-03, failed start: a `sandbox.stop_failed` the audit log refuses while a start that
/// failed is undone is written at the stop's next failed round, once, counting the first round's
/// tries. Meanwhile the session is listed closing with its container. Control:
/// `rt_aud_03_a_failed_starts_failed_stop_is_audited_once_while_the_container_is_there`, its
/// present leg (the entry at the first round, with a log that takes it).
#[test]
fn rt_aud_03_a_failed_starts_refused_stop_failed_is_written_at_a_later_round() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-discard-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), LONG);
        let reg = logged_registry(&x);
        let flags = &["fail-rm-ws"][..];
        x.events
            .fail(&["session.start", "session.stop", "sandbox.stop_failed"]);
        {
            let _flags = Flags::set(&dir, flags);
            reg.start(Arc::new(x.f.validated(""))).await.unwrap_err();
        }
        let listed = reg.list();
        assert_eq!(listed.len(), 1, "{listed:?}");
        let s = &listed[0];
        assert_eq!(s.state, SessionState::Closing);
        assert!(s.waiting_for.iter().eq([&s.container]), "{s:?}");
        assert!(exists(&s.container), "the container is still there");
        assert_eq!(count(&x, "sandbox.stop_failed"), 0, "{:?}", x.events.list());
        assert_unwritten_logged(&x, &s.id);
        x.events.fail(&[]);
        for round in ["the next", "a later"] {
            let again = stop_with(&reg, &dir, &s.id, flags).await;
            assert!(matches!(again, Some(StopOutcome::Failed(_))), "{again:?}");
            let entries = count(&x, "sandbox.stop_failed");
            assert_eq!(entries, 1, "after {round} round: {:?}", x.events.list());
        }
        let entry = x.events.args("sandbox.stop_failed").unwrap();
        assert_eq!(entry["container"], s.container, "{entry}");
        assert_eq!(entry["attempts"], 6, "two rounds of three tries: {entry}");
        let outcome = reg.stop(&s.id, StopReason::Request).await;
        assert!(matches!(outcome, Some(StopOutcome::Stopped)), "{outcome:?}");
        assert!(!exists(&s.container));
    });
}

/// A stop whose first round leaves the container there and whose next one removes it, then fails
/// at the scratch removal: from then on the session is listed closing with nothing to wait for
/// and the answer does not name the container, although `sandbox.stop_failed` was written in the
/// earlier round; there is no second entry. A round between them whose probe answers neither way
/// keeps the name: an unknown answer is never taken for gone.
///
/// Control: in-test, first: after the first round the same listing and the same answer name the
/// container.
#[test]
fn a_container_gone_in_a_later_round_is_no_longer_waited_for() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("closed-later-gone-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| rm_failing_podman(&dir, real), LONG);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        for (leg, flags, there) in [
            ("control: there", &["fail-rm-ws"][..], true),
            ("unknown", &["fail-rm-ws", "probe-unknown"][..], true),
            ("gone", &["fail-unshare"][..], false),
        ] {
            let outcome = stop_with(&reg, &dir, &s.id, flags).await;
            let Some(StopOutcome::Failed(why)) = outcome else {
                panic!("{leg}: {outcome:?}");
            };
            assert_eq!(exists(&s.container), there, "{leg}");
            assert_eq!(why.contains(&s.container), there, "{leg}: {why}");
            let listed = reg.list();
            assert_eq!(listed.len(), 1, "{leg}: {listed:?}");
            assert_eq!(listed[0].state, SessionState::Closing, "{leg}");
            let waits = if there { vec![&s.container] } else { vec![] };
            assert!(listed[0].waiting_for.iter().eq(waits), "{leg}: {listed:?}");
            assert_eq!(
                count(&x, "sandbox.stop_failed"),
                1,
                "{leg}: one entry for the whole stop: {:?}",
                x.events.list()
            );
        }
        let outcome = reg.stop(&s.id, StopReason::Request).await;
        assert!(matches!(outcome, Some(StopOutcome::Stopped)), "{outcome:?}");
    });
}

/// A folder that lets nothing in it be removed while this lives.
struct Unwritable(PathBuf);

impl Unwritable {
    fn set(&self, mode: u32) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(mode))
    }

    /// Makes `dir` with one file in it, then takes its write permission.
    fn make(dir: PathBuf) -> Self {
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("file"), b"").unwrap();
        let made = Self(dir);
        made.set(0o500).unwrap();
        made
    }
}

impl Drop for Unwritable {
    fn drop(&mut self) {
        let _ = self.set(0o700);
    }
}

/// A session whose containers are gone but whose socket directory cannot be removed is not
/// closed: its stop is answered failed, it is listed closing with nothing to wait for, and there
/// is no `session.closed`. Once the directory can be removed the next request closes it, with one
/// `session.closed`. The containers' own entry `sandbox.stop` is written once, and
/// `sandbox.stop_failed` never.
///
/// Control: in-test: the same session, directory and probes, once the folder is writable again.
#[test]
fn a_socket_directory_that_cannot_be_removed_keeps_the_session_closing() {
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(Path::to_path_buf, LONG);
        let reg = registry(&x);
        let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
        let sockets = x.xdg.join("sallyport/sessions").join(&s.id);
        assert!(sockets.is_dir(), "control: the session has its directory");
        {
            let _stuck = Unwritable::make(sockets.join("stuck"));
            let outcome = reg.stop(&s.id, StopReason::Request).await;
            let Some(StopOutcome::Failed(why)) = outcome else {
                panic!("the directory is still there: {outcome:?}");
            };
            assert!(why.contains("its containers are gone"), "{why}");
            assert!(!exists(&s.container), "the container is gone");
            assert!(sockets.is_dir(), "the directory is still there");
            let listed = reg.list();
            assert_eq!(listed.len(), 1, "{listed:?}");
            assert_eq!(listed[0].state, SessionState::Closing, "{listed:?}");
            assert!(listed[0].waiting_for.is_empty(), "{listed:?}");
            assert_eq!(count(&x, "session.closed"), 0, "{:?}", x.events.list());
        }
        let outcome = reg.stop(&s.id, StopReason::Request).await;
        assert!(matches!(outcome, Some(StopOutcome::Stopped)), "{outcome:?}");
        assert!(!sockets.exists(), "control: the directory is gone");
        assert!(reg.list().is_empty(), "control: the session is not listed");
        for (event, n) in [
            ("session.closed", 1),
            ("sandbox.stop", 1),
            ("sandbox.stop_failed", 0),
        ] {
            assert_eq!(count(&x, event), n, "{event}: {:?}", x.events.list());
        }
    });
}

/// Pauses between a failed stop's rounds long enough that only requests drive them.
const LONG: CleanupSchedule =
    CleanupSchedule::with_pauses([Duration::from_secs(600); CLEANUP_TRIES - 1]);

/// Flag files of [`rm_failing_podman`] in a folder, present while this lives.
struct Flags<'a>(&'a Path, &'a [&'a str]);

impl<'a> Flags<'a> {
    fn set(dir: &'a Path, flags: &'a [&'a str]) -> Self {
        let set = Self(dir, flags);
        for f in flags {
            std::fs::write(dir.join(f), b"").unwrap();
        }
        set
    }
}

impl Drop for Flags<'_> {
    fn drop(&mut self) {
        for f in self.1 {
            let _ = std::fs::remove_file(self.0.join(f));
        }
    }
}

/// A stop of session `id` at a request, with `flags` set in `dir` while it runs.
async fn stop_with(
    reg: &Arc<Registry>,
    dir: &Path,
    id: &str,
    flags: &[&str],
) -> Option<StopOutcome> {
    let _flags = Flags::set(dir, flags);
    reg.stop(id, StopReason::Request).await
}

/// Starts a session, then stops it at a request with `flags` set (see [`rm_failing_podman`]);
/// the stop must fail.
async fn failed_stop(x: &Lx, reg: &Arc<Registry>, dir: &Path, flags: &[&str]) -> SessionInfo {
    let s = reg.start(Arc::new(x.f.validated(""))).await.unwrap();
    let outcome = stop_with(reg, dir, &s.id, flags).await;
    assert!(
        matches!(outcome, Some(StopOutcome::Failed(_))),
        "{flags:?}: {outcome:?}"
    );
    s
}

/// Polls `done` every 100 ms for at most `bound`, without failing: the caller's assertion then
/// shows what there is.
async fn settle(x: &Lx, bound: Duration, mut done: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + bound;
    while !done() && std::time::Instant::now() < end {
        x.assert_no_crash();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Polls `done` every 100 ms until it holds; fails the test naming `what` after `bound`.
async fn until(x: &Lx, what: &str, bound: Duration, mut done: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + bound;
    while !done() {
        x.assert_no_crash();
        assert!(
            std::time::Instant::now() < end,
            "{what}: not within {bound:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
