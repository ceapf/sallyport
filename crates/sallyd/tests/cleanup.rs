//! Cleanup that fails the first time, with real containers (rootless Podman): a failed launch
//! whose cleanup could not remove its container is retried, backed off and capped, holding the
//! session's claim and forms until `sandbox.cleaned`, and its claim past the cap
//! (`sandbox.cleanup_abandoned`); an orphan sweep never thaws a paused orphan, audits a
//! removal that failed and goes on to the next. Each failure is injected by a podman wrapper.
//!
//! The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sallyd::sandbox::{
    CLEANUP_TRIES, CleanupSchedule, HarnessClaimError, InstanceClaimError, LaunchError, Sweep,
};

mod common;
use common::container::*;
use common::egress::canary;
use common::steps::{End, STEP_PANIC, armed, step_podman};
use common::*;

/// The longest a test waits for a retry it caused.
const BOUND: Duration = Duration::from_secs(60);

/// A failed launch's cleanup schedule for the tests that wait through its tries: the
/// production one's ten tries, with 100 ms pauses. A try whose `rm` keeps failing still takes
/// the removal's own attempts, about 6 s.
const SHORT: CleanupSchedule = CleanupSchedule::with_pauses([Duration::from_millis(100); 9]);

/// [`SHORT`] for the first five pauses, then 30 s: a test that waits for six tries and then
/// lets the removal work has a whole pause to read the deny leg before the seventh try, and
/// three more tries after it before the cap.
const SIX_THEN_SLOW: CleanupSchedule = CleanupSchedule::with_pauses([
    Duration::from_millis(100),
    Duration::from_millis(100),
    Duration::from_millis(100),
    Duration::from_millis(100),
    Duration::from_millis(100),
    Duration::from_secs(30),
    Duration::from_secs(30),
    Duration::from_secs(30),
    Duration::from_secs(30),
]);

/// `GITHUB_TOKEN` injected on `mock.test`, so a launch registers the session's forms.
const FORMS: &str = "network:\n  mode: proxy\n  allow:\n    - host: mock.test\n\
                     secrets:\n  - name: GITHUB_TOKEN\n    inject: {host: mock.test, \
                     header: Authorization, format: \"Bearer {value}\"}\n";

/// A fresh directory for a test's podman wrapper, removed when the guard drops.
fn wrapper_dir(tag: &str) -> (PathBuf, RemoveOnDrop) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cleanup-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    (dir.clone(), RemoveOnDrop(dir))
}

/// A podman whose `start` fails while `<at>/start-fails` exists (the launch fails with its
/// container created, never run), and whose `rm` of a workspace container (`sp-ws-…`, never its
/// probe) fails while `<at>/rm-fails` exists, adding a line to `<at>/rm-refused` each time.
/// `start` comes third (`--default-mounts-file <file> start <id>`, `Podman::spec_args`); `rm`
/// comes first, with the container last (`rm --force … <name>`).
fn ws_rm_failing_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\n\
             for a in \"$@\"; do last=\"$a\"; done\n\
             if [ \"$3\" = start ] && [ -e '{at}/start-fails' ]; then\n\
             echo 'start refused by the test' >&2; exit 125\n\
             fi\n\
             if [ \"$1\" = rm ] && [ -e '{at}/rm-fails' ]; then\n\
             case \"$last\" in sp-ws-*) echo x >> '{at}/rm-refused';\n\
             echo 'rm refused by the test' >&2; exit 125;; esac\n\
             fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// How many `rm` calls the wrapper refused.
fn refused(at: &Path) -> usize {
    std::fs::read_to_string(at.join("rm-refused"))
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

/// The longest a test waits for six, or all ten, tries of a cleanup whose `rm` keeps failing
/// (each try is the removal's four attempts two seconds apart and about ten podman calls, then
/// the pause: about 7 s idle, ten tries about 70 s; this leaves room for parallel test runs).
const LONG_BOUND: Duration = Duration::from_secs(300);

/// Waits within [`BOUND`] until `done`, naming `what` if it never is.
async fn until(x: &Lx, what: &str, done: impl FnMut() -> bool) {
    until_within(x, what, BOUND, done).await;
}

/// Waits within `bound` until `done`, naming `what` if it never is. A panic in a task `x`'s
/// launcher spawned (the retried cleanup) fails the wait at once, with its text.
async fn until_within(x: &Lx, what: &str, bound: Duration, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + bound;
    while !done() {
        x.assert_no_crash();
        assert!(Instant::now() < end, "{what}: not within {bound:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A launch fails after `podman create` (its `start` is refused) and its cleanup cannot remove
/// the container. Deny leg: while `rm` keeps failing, the
/// container stays, the session stays live (the periodic sweep leaves it), its folder stays
/// claimed and its forms stay registered, and no `sandbox.cleaned` is written. Allow leg: once
/// `rm` works, the retry removes the container and the directories, and `sandbox.cleaned`
/// follows the launch's `sandbox.refuse`; while that entry waits, the claim and the forms are
/// still held (entry, then unclaim, then forget); after it both are released and the same folder
/// launches. Controls, each run by hand: without the retry task no retry comes (the deny leg's
/// wait fails); moving the unclaim before the entry lets the held-window launch through;
/// dropping the task's forget leaves the forms registered.
#[test]
fn a_failed_launch_cleanup_is_retried_until_the_container_is_gone() {
    let (dir, _gone) = wrapper_dir("retry");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| ws_rm_failing_podman(&dir, real), SIX_THEN_SLOW);
        std::fs::write(dir.join("start-fails"), b"").unwrap();
        std::fs::write(dir.join("rm-fails"), b"").unwrap();
        let body = format!(
            "{}{FORMS}",
            mounts(&[mount("~/code/myproject", "/workspace/p", "rw")])
        );
        let v = x.f.load(&body);
        let req = x.request(&v, "kept");
        let paths = req.paths.clone();
        let id = paths.id().as_str().to_owned();
        let name = format!("sp-ws-{id}");
        let gh = canary("GITHUB_TOKEN");

        let e = x.launcher.launch_workspace(req).await.unwrap_err();
        assert!(e.to_string().contains("start refused by the test"), "{e}");
        std::fs::remove_file(dir.join("start-fails")).unwrap();
        let refuse = x.events.args("sandbox.refuse").unwrap();
        let cleanup = refuse["cleanup"].as_str().unwrap_or_default();
        assert!(cleanup.starts_with("incomplete, kept: "), "{refuse}");

        // Deny leg, past the last try a cleanup that took the container for gone could make:
        // three bounded tries after the first try that saw it "gone", which is try 4 when both
        // checks misjudge and try 5 when only the retry task's does. Each try refuses `first`
        // removals, so a refusal beyond `first * 5` is a sixth try, and the claim is still held.
        let first = refused(&dir);
        assert!(first > 0, "the first cleanup never tried rm");
        let past_the_bound = first * 5;
        until_within(&x, "a sixth try", LONG_BOUND, || {
            refused(&dir) > past_the_bound
        })
        .await;
        assert!(exists(&name), "the container went while rm failed");
        assert!(
            x.launcher
                .remove_orphans(&x.scope, Sweep::Periodic)
                .await
                .unwrap()
                .is_empty(),
            "the session stays live while its container may exist"
        );
        assert!(exists(&name));
        let e = x.launch(&v, "while-kept").await.unwrap_err();
        assert!(matches!(e, LaunchError::Overlap(_)), "{e}");
        assert!(!x.events.list().iter().any(|e| e == "sandbox.cleaned"));
        assert_eq!(
            x.launcher.unconfirmed_containers(),
            std::slice::from_ref(&id)
        );
        assert_eq!(x.redactors.sessions(), std::slice::from_ref(&id));
        assert_eq!(x.redacted.redact(&gh), "[REDACTED:GITHUB_TOKEN]");

        // Allow leg: rm works again; `sandbox.cleaned` is held so the window can be read.
        let unhold = x.events.held(&["sandbox.cleaned"]);
        std::fs::remove_file(dir.join("rm-fails")).unwrap();
        until(&x, "the container removed", || !exists(&name)).await;
        x.events.until_parked("sandbox.cleaned", 1).await;
        let e = x.launch(&v, "while-held").await.unwrap_err();
        assert!(
            matches!(e, LaunchError::Overlap(_)),
            "the claim was freed before sandbox.cleaned: {e}"
        );
        assert_eq!(x.redactors.sessions(), std::slice::from_ref(&id));
        assert_eq!(x.redacted.redact(&gh), "[REDACTED:GITHUB_TOKEN]");
        drop(unhold);
        until(&x, "the forms released", || {
            x.redactors.sessions().is_empty()
        })
        .await;
        assert_eq!(x.redacted.redact(&gh), gh);

        let all = x.events.all();
        let at = |event: &str| all.iter().position(|(e, _)| e == event);
        let (refuse_at, cleaned_at) = (at("sandbox.refuse").unwrap(), at("sandbox.cleaned"));
        assert!(cleaned_at.is_some_and(|c| c > refuse_at), "{all:?}");
        let cleaned = x.events.args("sandbox.cleaned").unwrap();
        assert_eq!(cleaned["role"], "workspace", "{cleaned}");
        assert_eq!(cleaned["container"], name.as_str(), "{cleaned}");
        assert!(cleaned["probe"].is_null(), "{cleaned}");
        assert_eq!(cleaned["directories"], "removed", "{cleaned}");
        // At least the six tries the deny leg waited for (its wait may end inside the sixth,
        // which then removes it), and within the cap.
        let attempts = cleaned["attempts"].as_u64().unwrap_or_default();
        assert!((6..=CLEANUP_TRIES as u64).contains(&attempts), "{cleaned}");
        assert!(x.launcher.unconfirmed_containers().is_empty());
        assert_eq!(
            all.iter().filter(|(e, _)| e == "sandbox.cleaned").count(),
            1
        );
        assert!(!paths.data_root().exists() && !paths.socket_root().exists());

        let r = x.launch(&v, "after-cleaned").await.unwrap();
        x.stop(r).await;
    });
}

/// RT-AG-08b, a failed launch's leftover: a launch that fails after `podman create` and whose
/// container cannot be removed keeps its folder claimed for as long as that container may
/// run, while its cleanup backs off and stops at its cap.
///
/// Control (its messages start `control:`): a removal that fails at the launch's own cleanup
/// try and then works is followed by `sandbox.cleaned`, and the same folder then launches.
///
/// Product: the removal keeps failing. The same folder is refused `overlap` during the retries
/// and after `sandbox.cleanup_abandoned` (denied, naming the container, ten tries, the
/// directories kept, the last error); no `sandbox.cleaned` follows; the session is still live
/// (the periodic sweep leaves its container) and among the unconfirmed containers; no try comes
/// after the cap. Hand check: an unclaim added at the cap fails the "after" leg.
#[test]
fn rt_ag_08b_a_failed_launch_keeps_its_claim_through_the_capped_cleanup() {
    let (dir, _gone) = wrapper_dir("rt08b");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| ws_rm_failing_podman(&dir, real), SHORT);
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let mark = |m: &str| std::fs::write(dir.join(m), b"").unwrap();
        let unmark = |m: &str| std::fs::remove_file(dir.join(m)).unwrap();
        let cleaned = || {
            x.events
                .list()
                .iter()
                .filter(|e| *e == "sandbox.cleaned")
                .count()
        };

        mark("start-fails");
        mark("rm-fails");
        let e = x.launch(&v, "control").await.unwrap_err();
        assert!(e.to_string().contains("start refused"), "control: {e}");
        assert!(
            refused(&dir) > 0,
            "control: the first cleanup never tried rm"
        );
        unmark("rm-fails");
        until(&x, "control: sandbox.cleaned", || cleaned() == 1).await;
        unmark("start-fails");
        let r = x.launch(&v, "control-after").await;
        let r = r.unwrap_or_else(|e| panic!("control: the folder is still refused: {e}"));
        x.stop(r).await;

        mark("start-fails");
        mark("rm-fails");
        let req = x.request(&v, "capped");
        let id = req.paths.id().as_str().to_owned();
        let name = format!("sp-ws-{id}");
        let e = x.launcher.launch_workspace(req).await.unwrap_err();
        assert!(e.to_string().contains("start refused"), "{e}");
        unmark("start-fails");
        let e = x.launch(&v, "during").await.unwrap_err();
        assert!(
            matches!(e, LaunchError::Overlap(_)),
            "during the retries: {e}"
        );
        until_within(&x, "sandbox.cleanup_abandoned", LONG_BOUND, || {
            x.events
                .list()
                .iter()
                .any(|e| e == "sandbox.cleanup_abandoned")
        })
        .await;
        let abandoned = x.events.args("sandbox.cleanup_abandoned").unwrap();
        assert_eq!(abandoned["container"], name.as_str(), "{abandoned}");
        assert!(abandoned["probe"].is_null(), "{abandoned}");
        assert_eq!(abandoned["attempts"], CLEANUP_TRIES, "{abandoned}");
        assert_eq!(abandoned["directories"], "kept", "{abandoned}");
        let detail = abandoned["detail"].as_str().unwrap_or_default();
        assert!(detail.contains("rm refused by the test"), "{abandoned}");
        let debug = x.events.debug();
        let entry = debug
            .iter()
            .find(|d| d.contains("\"sandbox.cleanup_abandoned\""))
            .unwrap();
        assert!(entry.contains("decision: Some(\"deny\")"), "{entry}");
        assert!(entry.contains(&format!("\"{id}\"")), "{entry}");

        let e = x.launch(&v, "after").await.unwrap_err();
        assert!(matches!(e, LaunchError::Overlap(_)), "after the cap: {e}");
        assert!(exists(&name), "the container went while rm failed");
        let swept = x
            .launcher
            .remove_orphans(&x.scope, Sweep::Periodic)
            .await
            .unwrap();
        assert!(swept.is_empty(), "the session is no longer live: {swept:?}");
        assert!(exists(&name));
        assert_eq!(
            x.launcher.unconfirmed_containers(),
            std::slice::from_ref(&id)
        );
        assert_eq!(cleaned(), 1, "a sandbox.cleaned for the abandoned launch");
        let at_cap = refused(&dir);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(refused(&dir), at_cap, "a try after the cap");
        unmark("rm-fails");
    });
}

/// A podman whose `start` fails while `<at>/start-fails` exists, and whose `unshare rm` (how the
/// launcher removes a session's directories) fails while `<at>/unshare-fails` exists, adding a
/// line to `<at>/unshare-refused` each time and naming that count in its message.
fn dirs_failing_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\n\
             if [ \"$3\" = start ] && [ -e '{at}/start-fails' ]; then\n\
             echo 'start refused by the test' >&2; exit 125\n\
             fi\n\
             if [ \"$1\" = unshare ] && [ \"$2\" = rm ] && [ -e '{at}/unshare-fails' ]; then\n\
             echo x >> '{at}/unshare-refused'\n\
             echo \"unshare rm refused by the test: try $(wc -l < '{at}/unshare-refused')\" >&2\n\
             exit 125\n\
             fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// A launch fails after `podman create` and its cleanup removes the container but not the
/// directories. They get three more tries, then the cleanup ends: `sandbox.cleaned` with
/// `directories: kept` and four attempts, one oplog line carrying the last try's error (not the
/// first's), and the claim freed (the same folder launches). A second launch whose
/// `sandbox.cleaned` cannot be written still frees its claim, with an oplog line naming the
/// event. Controls: an unbounded directory phase never writes the entry; keeping the first
/// error fails the oplog check; a task that skips the unclaim after a failed append leaves the
/// folder refused.
#[test]
fn a_failed_launch_gives_up_its_directories_after_three_more_tries() {
    let (dir, _gone) = wrapper_dir("kept");
    rt().block_on(async {
        let x = Lx::with_podman(|real| dirs_failing_podman(&dir, real));
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        for marker in ["start-fails", "unshare-fails"] {
            std::fs::write(dir.join(marker), b"").unwrap();
        }
        let req = x.request(&v, "dirs");
        let name = format!("sp-ws-{}", req.paths.id().as_str());
        let e = x.launcher.launch_workspace(req).await.unwrap_err();
        assert!(e.to_string().contains("start refused by the test"), "{e}");
        until(&x, "sandbox.cleaned", || {
            x.events.list().iter().any(|e| e == "sandbox.cleaned")
        })
        .await;
        let cleaned = x.events.args("sandbox.cleaned").unwrap();
        assert_eq!(cleaned["directories"], "kept", "{cleaned}");
        assert_eq!(cleaned["attempts"], 4, "{cleaned}");
        assert_eq!(cleaned["container"], name.as_str(), "{cleaned}");
        assert!(!exists(&name));
        // The oplog is written by its own thread: wait for the line, then read it exactly.
        until(&x, "the kept line", || {
            x.oplog_lines
                .text()
                .lines()
                .any(|l| l.contains("directories not removed"))
        })
        .await;
        let log = x.oplog_lines.text();
        let lines = |what: &str| -> Vec<String> {
            log.lines()
                .filter(|l| l.contains(what))
                .map(str::to_owned)
                .collect()
        };
        let kept = lines("directories not removed");
        assert_eq!(kept.len(), 1, "{log}");
        assert!(kept.iter().all(|l| l.contains("try 4")), "{log}");
        // When the retries started, with the first try's error.
        let started = lines("cleanup is retried");
        assert_eq!(started.len(), 1, "{log}");
        assert!(started.iter().all(|l| l.contains("try 1")), "{log}");
        let e = x.launch(&v, "while-unshare-fails").await.unwrap_err();
        assert!(
            e.to_string().contains("start refused"),
            "the claim was not freed: {e}"
        );

        // The same with the entry's append refused: the claim is freed all the same.
        x.events.fail(&["sandbox.cleaned"]);
        until(&x, "the second sandbox.cleaned attempt", || {
            x.oplog_lines
                .text()
                .lines()
                .any(|l| l.contains("audit entry not written") && l.contains("sandbox.cleaned"))
        })
        .await;
        x.events.fail(&[]);
        for marker in ["start-fails", "unshare-fails"] {
            std::fs::remove_file(dir.join(marker)).unwrap();
        }
        // The unclaim follows that oplog line at once; a launch in between is refused overlap.
        let end = Instant::now() + BOUND;
        let mut n = 0_u32;
        let r = loop {
            n += 1;
            match x.launch(&v, &format!("after-kept-{n}")).await {
                Ok(r) => break r,
                Err(LaunchError::Overlap(_)) if Instant::now() < end => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("the claim was not freed after a refused append: {e}"),
            }
        };
        x.stop(r).await;
    });
}

/// A podman whose `rm` fails while the container it names (its last argument) is paused, as
/// the real one asks: `inspect` through the real podman prints `paused`. Each refusal adds a
/// line to `<at>/rm-refused`; the message is the test's own. Every call's verb (its first
/// argument) is added to `<at>/calls`. Anything else passes through, including an `inspect`
/// that fails or prints another state. It models a removal that fails on a frozen container:
/// on a loaded host a process can outlive podman's wait ("given PID did not die within
/// timeout"). On an idle host (podman 4.9.3, rootless, cgroup v2) a plain
/// `rm --force --time 0` was measured to remove a paused container, so the failure is injected.
fn paused_rm_failing_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\n\
             echo \"$1\" >> '{at}/calls'\n\
             for a in \"$@\"; do last=\"$a\"; done\n\
             if [ \"$1\" = rm ] && [ \"$('{real}' inspect --format '{{{{.State.Status}}}}' \
             \"$last\" 2>/dev/null)\" = paused ]; then\n\
             echo x >> '{at}/rm-refused'\n\
             echo 'rm refused by the test: container is paused' >&2; exit 125\n\
             fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// RT-AG-08b: a sweep never thaws an orphan the disk watchdog left paused (a `sallyd` killed in
/// the middle of a stage walk): when its removal fails, it stays paused, so inert, until a later
/// sweep removes it. The container is really paused; the failure of `rm` on it is injected by the
/// wrapper. The sweep fails naming it, `sandbox.orphan_remove_failed` follows its
/// `sandbox.orphan_removed`, and the wrapper saw no `unpause`. Control, run by hand: routing
/// the sweep through the stop's removal (which thaws and retries) removes the orphan, so the
/// sweep succeeds and the test fails at its first assertion.
#[test]
fn rt_ag_08b_a_paused_orphan_whose_removal_fails_stays_paused() {
    let (dir, _gone) = wrapper_dir("paused");
    rt().block_on(async {
        let x = Lx::new();
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let r = x.launch(&v, "paused").await.unwrap();
        let (name, id) = (r.name().to_owned(), r.container().to_owned());
        x.drop_as_killed(r); // the "killed" sallyd's handle; the container keeps running
        x.hermetic(&["pause".into(), id.clone()]).await;
        let status = x
            .hermetic(&[
                "inspect".into(),
                "--format".into(),
                "{{.State.Status}}".into(),
                id,
            ])
            .await;
        assert_eq!(status, "paused");
        let next = x.next_sallyd_with_podman(|real| paused_rm_failing_podman(&dir, real));
        // Still paused right before the sweep: the dropped handle's watchdog, cancelled
        // asynchronously, could thaw it if a stage walk were in flight.
        let status = x
            .hermetic(&[
                "inspect".into(),
                "--format".into(),
                "{{.State.Status}}".into(),
                name.clone(),
            ])
            .await;
        assert_eq!(status, "paused", "thawed before the sweep");
        let e = next
            .launcher
            .remove_orphans(&x.scope, Sweep::Startup)
            .await
            .unwrap_err();
        match &e {
            LaunchError::Command { verb: "rm", msg } => assert_eq!(
                msg,
                &format!("1 of 1 orphaned containers not removed; first: {name}")
            ),
            other => panic!("{other}"),
        }
        assert_eq!(refused(&dir), 1, "one plain rm, no retry inside the sweep");
        let calls = std::fs::read_to_string(dir.join("calls")).unwrap_or_default();
        assert!(!calls.lines().any(|c| c == "unpause"), "{calls}");
        let status = x
            .hermetic(&[
                "inspect".into(),
                "--format".into(),
                "{{.State.Status}}".into(),
                name.clone(),
            ])
            .await;
        assert_eq!(status, "paused", "the sweep thawed it");
        assert_eq!(
            next.events.list(),
            ["sandbox.orphan_removed", "sandbox.orphan_remove_failed"]
        );
        let failed = next.events.args("sandbox.orphan_remove_failed").unwrap();
        assert_eq!(failed["container"], name.as_str(), "{failed}");
        assert_eq!(failed["sweep"], "startup", "{failed}");
    });
}

/// A podman whose `rm` of the container whose full ID is in `<at>/rm-fails` fails while that
/// file exists. `rm` is the first argument the launcher passes and the container its last.
fn id_rm_failing_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\n\
             for a in \"$@\"; do last=\"$a\"; done\n\
             if [ \"$1\" = rm ] && [ -e '{at}/rm-fails' ] && \
             [ \"$last\" = \"$(cat '{at}/rm-fails')\" ]; then\n\
             echo 'rm refused by the test' >&2; exit 125\n\
             fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// `podman create` of a session-named container of `installation`, out of band; its full ID.
fn orphan(name: &str, installation: &str) -> String {
    let image = test_image();
    let label = format!("sallyport.installation={installation}");
    let made = podman(&[
        "create",
        "--pull=never",
        "--network=none",
        "--name",
        name,
        "--label",
        &label,
        image.as_str(),
    ]);
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    String::from_utf8_lossy(&made.stdout).trim().to_owned()
}

/// RT-AG-08b: one orphan's removal, by its full container ID (the wrapper refuses that ID alone,
/// so a removal by name fails this test), fails. The sweep audits it after its
/// `sandbox.orphan_removed` as `sandbox.orphan_remove_failed` (with the error), writes one
/// oplog error line, removes the other orphans anyway, and then returns one error naming the
/// counts and the first name. The next sweep, with `rm` working, removes the one left.
/// Controls: the other orphans' removal (the sweep went on: one was created and named before the
/// stuck one and one after, so whether podman lists them by creation time or by name, either
/// way round, one comes after it); the second sweep (the failure was the wrapper's, not the
/// container's).
#[test]
fn rt_ag_08b_a_failed_orphan_removal_is_audited_and_the_sweep_goes_on() {
    let (dir, _gone) = wrapper_dir("orphans");
    rt().block_on(async {
        let x = Lx::with_podman(|real| id_rm_failing_podman(&dir, real));
        let (before_it, stuck, after_it) = (
            format!("sp-ws-{}-a", x.scope),
            format!("sp-ws-{}-b-stuck", x.scope),
            format!("sp-ws-{}-c", x.scope),
        );
        orphan(&before_it, x.installation.as_str());
        let stuck_id = orphan(&stuck, x.installation.as_str());
        orphan(&after_it, x.installation.as_str());
        std::fs::write(dir.join("rm-fails"), &stuck_id).unwrap();

        let e = x
            .launcher
            .remove_orphans(&x.scope, Sweep::Periodic)
            .await
            .unwrap_err();
        match &e {
            LaunchError::Command { verb: "rm", msg } => assert_eq!(
                msg,
                &format!("1 of 3 orphaned containers not removed; first: {stuck}")
            ),
            other => panic!("{other}"),
        }
        assert!(exists(&stuck), "the failing removal removed it");
        for other in [&before_it, &after_it] {
            assert!(
                !exists(other),
                "the sweep stopped at the failure: {other} left"
            );
        }
        let all = x.events.all();
        let named = |event: &str, container: &str| {
            all.iter()
                .filter(|(e, a)| e == event && a["container"] == container)
                .count()
        };
        for name in [&before_it, &stuck, &after_it] {
            assert_eq!(named("sandbox.orphan_removed", name), 1, "{all:?}");
        }
        assert_eq!(named("sandbox.orphan_remove_failed", &stuck), 1, "{all:?}");
        assert_eq!(all.len(), 4, "{all:?}");
        let failed_at = all
            .iter()
            .position(|(e, _)| e == "sandbox.orphan_remove_failed")
            .unwrap();
        let before = all
            .iter()
            .position(|(e, a)| e == "sandbox.orphan_removed" && a["container"] == stuck.as_str())
            .unwrap();
        assert!(before < failed_at, "{all:?}");
        let failed = x.events.args("sandbox.orphan_remove_failed").unwrap();
        assert_eq!(failed["id"], stuck_id.as_str(), "{failed}");
        assert_eq!(failed["sweep"], "periodic", "{failed}");
        let detail = failed["detail"].as_str().unwrap_or_default();
        assert!(detail.contains("rm refused by the test"), "{failed}");
        let log = x.oplog_lines.text();
        let lines: Vec<_> = log
            .lines()
            .filter(|l| l.contains("orphan") && l.contains(&stuck))
            .collect();
        assert_eq!(lines.len(), 1, "{log}");

        std::fs::remove_file(dir.join("rm-fails")).unwrap();
        let removed = x
            .launcher
            .remove_orphans(&x.scope, Sweep::Periodic)
            .await
            .unwrap();
        assert_eq!(removed, std::slice::from_ref(&stuck));
        assert!(!exists(&stuck));
    });
}

/// RT-AG-08b: an orphan is removed only after its `sandbox.orphan_removed` is written. While
/// that entry waits in the log the orphan still exists; let go, it is removed. An entry the log
/// refuses ends the sweep with the audit error, and neither of two orphans is removed. Control:
/// in-test, with the log taking entries again the next sweep removes both.
#[test]
fn rt_ag_08b_an_orphan_goes_only_after_its_entry() {
    rt().block_on(async {
        let x = Lx::new();
        let waiting = format!("sp-ws-{}-waiting", x.scope);
        orphan(&waiting, x.installation.as_str());
        let hold = x.events.held(&["sandbox.orphan_removed"]);
        let (launcher, scope) = (Arc::clone(&x.launcher), x.scope.clone());
        let sweep =
            tokio::spawn(async move { launcher.remove_orphans(&scope, Sweep::Periodic).await });
        x.events.until_parked("sandbox.orphan_removed", 1).await;
        assert!(exists(&waiting), "it was removed before its entry");
        drop(hold);
        let removed = sweep.await.unwrap().unwrap();
        assert_eq!(removed, std::slice::from_ref(&waiting));
        assert!(!exists(&waiting), "it was not removed after its entry");

        let two = ["a", "b"].map(|n| format!("sp-ws-{}-{n}", x.scope));
        for name in &two {
            orphan(name, x.installation.as_str());
        }
        x.events.fail(&["sandbox.orphan_removed"]);
        let refused = x.launcher.remove_orphans(&x.scope, Sweep::Periodic).await;
        assert!(matches!(refused, Err(LaunchError::Audit(_))), "{refused:?}");
        for name in &two {
            assert!(exists(name), "{name} was removed without its entry");
        }
        x.events.fail(&[]);
        let mut removed = x
            .launcher
            .remove_orphans(&x.scope, Sweep::Periodic)
            .await
            .unwrap();
        removed.sort();
        assert_eq!(removed, two, "control: the log takes entries again");
        for name in &two {
            assert!(!exists(name), "control: {name} is still there");
        }
    });
}

/// What the launcher's check that a started container runs asks `inspect` for.
const RUNNING_FORMAT: &str = "{{.State.Running}} {{.State.Pid}}";

/// A podman whose check that a started container runs (`inspect` for [`RUNNING_FORMAT`]) fails
/// while `<at>/inspect-fails` exists, after writing what the real one answered to `<at>/state`
/// (the launch fails with its container started), and whose `rm` of a workspace container
/// (`sp-ws-…`, never its probe) fails while `<at>/rm-fails` exists, adding a line to
/// `<at>/rm-refused` each time.
fn running_check_failing_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\n\
             for a in \"$@\"; do last=\"$a\"; done\n\
             if [ \"$1\" = inspect ] && [ \"$3\" = '{RUNNING_FORMAT}' ] \
             && [ -e '{at}/inspect-fails' ]; then\n\
             '{real}' \"$@\" > '{at}/state' 2>&1\n\
             echo 'inspect refused by the test' >&2; exit 125\n\
             fi\n\
             if [ \"$1\" = rm ] && [ -e '{at}/rm-fails' ]; then\n\
             case \"$last\" in sp-ws-*) echo x >> '{at}/rm-refused';\n\
             echo 'rm refused by the test' >&2; exit 125;; esac\n\
             fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// The failed-launch cleanup removes a container that is still running: the launch fails at
/// the check right after `start` (its `inspect` refused), and the cleanup removes the
/// container, writes `sandbox.refuse` with cleanup "removed" and frees the claim. Control: the
/// real `inspect` at that moment answered that the container runs. A launch task lost at that
/// step, rather than failing it, is RT-AG-08b's before-its-handle leg
/// (`rt_ag_08b_a_launch_task_lost_before_its_handle_holds_nothing`).
#[test]
fn a_failed_launch_removes_its_container_while_it_runs() {
    let (dir, _gone) = wrapper_dir("running");
    rt().block_on(async {
        let x = Lx::with_podman(|real| running_check_failing_podman(&dir, real));
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let req = x.request(&v, "running");
        let name = format!("sp-ws-{}", req.paths.id().as_str());
        std::fs::write(dir.join("inspect-fails"), b"").unwrap();
        let e = x.launcher.launch_workspace(req).await.unwrap_err();
        assert!(matches!(e, LaunchError::NotRunning(_)), "{e}");
        let state = std::fs::read_to_string(dir.join("state")).unwrap();
        assert!(
            state.starts_with("true "),
            "control: not running: {state:?}"
        );
        let refuse = x.events.args("sandbox.refuse").unwrap();
        assert_eq!(refuse["cleanup"], "removed", "{refuse}");
        assert!(!exists(&name), "the running container was kept");
        assert!(x.launcher.unconfirmed_containers().is_empty());
        std::fs::remove_file(dir.join("inspect-fails")).unwrap();
        let r = x.launch(&v, "after").await;
        let r = r.unwrap_or_else(|e| panic!("the claim is still held: {e}"));
        x.stop(r).await;
        x.assert_no_crash();
    });
}

/// A failed launch's cleanup schedule with five-second pauses: a test reads its deny leg
/// between two tries, and the cap (about two minutes of tries whose `rm` keeps failing) stays
/// far.
const SLOW: CleanupSchedule = CleanupSchedule::with_pauses([Duration::from_secs(5); 9]);

/// Whether something listens on the Unix socket `sock`, connected through an open descriptor
/// of its directory (the path is longer than `sun_path` allows). Only a refused connect answers
/// `false`: a missing directory or socket file, or any other error, fails the test, so the
/// answer is never "no listener" for a socket that is not there.
async fn listens(sock: &Path) -> bool {
    use std::os::fd::AsRawFd;
    let parent = sock.parent().unwrap();
    let dir =
        std::fs::File::open(parent).unwrap_or_else(|e| panic!("open {}: {e}", parent.display()));
    let file = sock.file_name().unwrap().to_str().unwrap();
    let short = format!("/proc/self/fd/{}/{file}", dir.as_raw_fd());
    match tokio::net::UnixStream::connect(&short).await {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => false,
        Err(e) => panic!("connect {}: {e}", sock.display()),
    }
}

/// Whether the container `name` runs, as the real `podman inspect` says.
fn runs(name: &str) -> bool {
    let out = podman(&["inspect", "--format", "{{.State.Running}}", name]);
    assert!(out.status.success(), "podman inspect {name}: {out:?}");
    String::from_utf8_lossy(&out.stdout).trim() == "true"
}

/// RT-AG-08b, a failed launch whose container started: the launch fails at the check right
/// after `podman start` (its `inspect` refused) and its cleanup cannot remove the container.
/// Deny leg, while the cleanup's retries hold the claim: the container runs, the session's
/// `net.sock` has no listener (the failed preparation stopped its egress), and the same folder
/// is refused `overlap`. Allow leg: once `rm` works, the retry removes the container,
/// `sandbox.cleaned` follows, and the same folder launches.
///
/// Controls (their messages start `control:`): in a launch that works, `net.sock` has a
/// listener, so the probe can see one; the real `inspect` at the failed check answered that
/// the container runs. Hand checks: the failed preparation's egress handle kept alive
/// (`std::mem::forget` in place of its shutdown; a plain drop also ends the listener) fails the
/// listener leg; the claim freed at the launch's own failed try fails the overlap leg.
#[test]
fn rt_ag_08b_a_started_container_that_cannot_be_removed_keeps_its_claim_and_no_listener() {
    let (dir, _gone) = wrapper_dir("started");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| running_check_failing_podman(&dir, real), SLOW);
        let mark = |m: &str| std::fs::write(dir.join(m), b"").unwrap();
        let unmark = |m: &str| std::fs::remove_file(dir.join(m)).unwrap();
        let body = format!(
            "{}{FORMS}",
            mounts(&[mount("~/code/myproject", "/workspace/p", "rw")])
        );
        let v = x.f.load(&body);

        let req = x.request(&v, "control");
        let sock = req.paths.workspace_sockets().join("net.sock");
        let r = x.launcher.launch_workspace(req).await.unwrap();
        assert!(
            listens(&sock).await,
            "control: no listener in a launch that works"
        );
        x.stop(r).await;

        mark("inspect-fails");
        mark("rm-fails");
        let req = x.request(&v, "kept");
        let id = req.paths.id().as_str().to_owned();
        let name = format!("sp-ws-{id}");
        let sock = req.paths.workspace_sockets().join("net.sock");
        let e = x.launcher.launch_workspace(req).await.unwrap_err();
        assert!(matches!(e, LaunchError::NotRunning(_)), "{e}");
        let state = std::fs::read_to_string(dir.join("state")).unwrap();
        assert!(
            state.starts_with("true "),
            "control: not running: {state:?}"
        );
        let refuse = x.events.args("sandbox.refuse").unwrap();
        let cleanup = refuse["cleanup"].as_str().unwrap_or_default();
        assert!(cleanup.starts_with("incomplete, kept: "), "{refuse}");
        assert!(refused(&dir) > 0, "the first cleanup never tried rm");
        // From here only `rm` fails: a launch the overlap check wrongly let through fails for
        // that one cause.
        unmark("inspect-fails");

        // Deny leg: the cleanup's retries hold the claim.
        assert!(runs(&name), "the container no longer runs");
        assert!(
            !listens(&sock).await,
            "a listener on the failed launch's net.sock"
        );
        let e = x.launch(&v, "while-kept").await.unwrap_err();
        assert!(matches!(e, LaunchError::Overlap(_)), "{e}");
        assert!(!x.events.list().iter().any(|e| e == "sandbox.cleaned"));
        assert_eq!(
            x.launcher.unconfirmed_containers(),
            std::slice::from_ref(&id)
        );

        // Allow leg: rm works again, and the next try removes the container.
        unmark("rm-fails");
        until(&x, "the container removed", || !exists(&name)).await;
        until(&x, "sandbox.cleaned", || {
            x.events.list().iter().any(|e| e == "sandbox.cleaned")
        })
        .await;
        let cleaned = x.events.args("sandbox.cleaned").unwrap();
        assert_eq!(cleaned["container"], name.as_str(), "{cleaned}");
        assert!(x.launcher.unconfirmed_containers().is_empty());
        let r = x.launch(&v, "after").await;
        let r = r.unwrap_or_else(|e| panic!("the folder is still refused: {e}"));
        x.stop(r).await;
        x.assert_no_crash();
    });
}

/// RT-AG-08b, issue 113's remainder: a launch task that unwinds after its claim and before its
/// handle exists (here the egress start panics on the task, after the session's directories
/// and forms, before the mount-link probe and `podman create`) leaves nothing held. Controls
/// first, through the same probes: while the launch is parked in the egress `prepare`, the
/// same folder is refused `overlap` and the session's directories exist; just before the
/// panic, the forms are registered. Then the caller gets `Lost`; the launcher's guard logs the
/// panic and hands what the launch made to the failed-launch cleanup, which writes
/// `sandbox.refuse` (`launch-lost`, the panic message as its detail, cleanup "removed"; the
/// launcher's own oplog lines never show that message: this fixture has no panic hook, and
/// `sallyd`'s hook logs every panic's message, masked and capped, which
/// `tests/panic_hook.rs` checks), removes the directories,
/// frees the claim and releases the forms; nothing is left among the unconfirmed containers,
/// and no task the launcher spawned panicked. The order at the end: while `sandbox.refuse`
/// waits in the log the claim is free already and the forms are still registered. A session on
/// another folder, launched first, still answers at the end. Hand check: with the guard's
/// hand-off removed the refusal never comes.
#[test]
fn rt_ag_08b_a_launch_task_that_unwinds_before_create_holds_nothing() {
    rt().block_on(async {
        let x = Lx::new();
        let other =
            x.f.load(&mounts(&[mount("~/code/other", "/workspace/o", "rw")]));
        let beside = x.launch(&other, "beside").await.unwrap();
        let body = format!(
            "{}{FORMS}",
            mounts(&[mount("~/code/myproject", "/workspace/p", "rw")])
        );
        let v = x.f.load(&body);
        let req = x.request(&v, "unwound");
        let paths = req.paths.clone();
        let id = paths.id().as_str().to_owned();
        let at_panic = Arc::new(std::sync::Mutex::new(None));
        let (seen, redactors) = (Arc::clone(&at_panic), Arc::clone(&x.redactors));
        x.starter.panic_next_start(move || {
            *seen.lock().unwrap() = Some(redactors.sessions());
        });
        let mut parked = x.starter.park_next_prepare();
        let launcher = Arc::clone(&x.launcher);
        let launch = tokio::spawn(async move { launcher.launch_workspace(req).await });

        parked.reached().await;
        let e = x.launch(&v, "while-held").await.unwrap_err();
        assert!(
            matches!(e, LaunchError::Overlap(_)),
            "control: the folder is not held: {e}"
        );
        for d in paths.created_dirs() {
            assert!(d.exists(), "control: {} not made", d.display());
        }
        let hold = x.events.held(&["sandbox.refuse"]);
        drop(parked);
        let e = launch.await.unwrap().unwrap_err();
        assert!(
            matches!(&e, LaunchError::Lost(s) if s.as_str() == id),
            "{e}"
        );
        x.events.until_parked("sandbox.refuse", 1).await;
        assert_eq!(
            x.redactors.sessions(),
            std::slice::from_ref(&id),
            "the forms went before the last entry"
        );
        assert!(
            !x.sessions.is_live(&id),
            "the claim is held while the last entry waits"
        );
        drop(hold);
        let registered = at_panic.lock().unwrap().clone();
        assert_eq!(
            registered.as_deref(),
            Some(std::slice::from_ref(&id)),
            "control: the forms at the panic"
        );

        let refusals = || {
            x.events
                .list()
                .iter()
                .filter(|e| *e == "sandbox.refuse")
                .count()
        };
        until(&x, "the unwound launch's sandbox.refuse", || {
            refusals() == 2
        })
        .await;
        let refuse = x.events.args("sandbox.refuse").unwrap();
        assert_eq!(refuse["role"], "workspace", "{refuse}");
        assert_eq!(refuse["reason"], "launch-lost", "{refuse}");
        assert_eq!(refuse["detail"], common::egress::START_PANIC, "{refuse}");
        assert_eq!(refuse["cleanup"], "removed", "{refuse}");
        let debug = x.events.debug();
        let last = debug
            .iter()
            .rfind(|d| d.contains("\"sandbox.refuse\""))
            .unwrap();
        assert!(last.contains(&format!("\"{id}\"")), "{last}");
        assert!(last.contains("decision: Some(\"deny\")"), "{last}");
        until(&x, "the forms released", || {
            x.redactors.sessions().is_empty()
        })
        .await;
        for d in paths.created_dirs() {
            assert!(!d.exists(), "{} kept", d.display());
        }
        assert!(x.launcher.unconfirmed_containers().is_empty());
        let log = x.oplog_lines.text();
        let line: Vec<_> = log
            .lines()
            .filter(|l| l.contains("a launch task panicked before its handle was built"))
            .collect();
        assert_eq!(line.len(), 1, "{log}");
        assert!(line[0].contains(&id), "{log}");
        assert!(
            !log.contains(common::egress::START_PANIC),
            "the panic's text reached the launcher's own oplog lines: {log}"
        );
        assert_eq!(refusals(), 2, "a second refusal for the unwound launch");
        x.assert_no_crash();

        let r = x.launch(&v, "after").await;
        let r = r.unwrap_or_else(|e| panic!("the unwound launch still holds its claim: {e}"));
        x.stop(r).await;
        let (code, out) = exec(&beside, "echo still").await;
        assert_eq!((code, out.trim()), (0, "still"), "the session beside it");
        x.stop(beside).await;
    });
}

/// RT-AG-08b, a lost launch whose `sandbox.refuse` the log refuses: once the cleanup has
/// released the forms, the oplog holds an `audit entry not written` line naming
/// `sandbox.refuse` and the session, as every other teardown entry that cannot be written does.
/// Control: `rt_ag_08b_a_launch_task_that_unwinds_before_create_holds_nothing` (the same lost
/// launch with a log that takes the entry); in-test, the parked launch holds the folder first.
#[test]
fn rt_ag_08b_a_lost_launchs_refusal_the_log_refuses_is_logged_as_not_written() {
    rt().block_on(async {
        let x = Lx::new();
        let body = format!(
            "{}{FORMS}",
            mounts(&[mount("~/code/myproject", "/workspace/p", "rw")])
        );
        let v = x.f.load(&body);
        let req = x.request(&v, "unwound-unwritten");
        let id = req.paths.id().as_str().to_owned();
        x.starter.panic_next_start(|| {});
        let mut parked = x.starter.park_next_prepare();
        let launcher = Arc::clone(&x.launcher);
        let launch = tokio::spawn(async move { launcher.launch_workspace(req).await });

        parked.reached().await;
        let e = x.launch(&v, "while-held").await.unwrap_err();
        assert!(
            matches!(e, LaunchError::Overlap(_)),
            "control: the folder is not held: {e}"
        );
        x.events.fail(&["sandbox.refuse"]);
        drop(parked);
        let e = launch.await.unwrap().unwrap_err();
        assert!(
            matches!(&e, LaunchError::Lost(s) if s.as_str() == id),
            "{e}"
        );
        until(&x, "the forms released", || {
            x.redactors.sessions().is_empty()
        })
        .await;
        let log = x.oplog_text();
        let lines: Vec<_> = log
            .lines()
            .filter(|l| l.contains("\"audit entry not written\""))
            .filter(|l| l.contains(" event=\"sandbox.refuse\""))
            .filter(|l| l.contains(&format!(" session=\"{id}\"")))
            .collect();
        assert_eq!(lines.len(), 1, "{log}");
        x.events.fail(&[]);
        x.assert_no_crash();
        let r = x.launch(&v, "after").await;
        let r = r.unwrap_or_else(|e| panic!("the unwound launch still holds its claim: {e}"));
        x.stop(r).await;
    });
}

/// How long a control waits, after its task ended with the body leaked, before it reads that
/// nothing was handed to the cleanup (a guard's drop hands off at once, on the task).
const SETTLE: Duration = Duration::from_secs(1);

/// The text of the guard's oplog line for a launch task that panicked.
const GUARD_LINE: &str = "a launch task panicked before its handle was built";

/// A fixture whose podman is [`step_podman`], in a wrapper directory of its own.
fn stepped(tag: &str) -> (Lx, PathBuf, RemoveOnDrop) {
    let (dir, gone) = wrapper_dir(tag);
    let x = Lx::with_podman(|real| step_podman(&dir, real));
    (x, dir, gone)
}

/// A workspace manifest over `folder` whose launch registers the session's forms.
fn with_forms(x: &Lx, folder: &str) -> sally_core::manifest::ValidatedManifest {
    x.f.load(&format!(
        "{}{FORMS}",
        mounts(&[mount(folder, "/workspace/p", "rw")])
    ))
}

/// Every `sandbox.refuse` but the `overlap` and `model-busy` ones the probes cause: a lost
/// launch's.
fn lost_refusals(x: &Lx) -> Vec<serde_json::Value> {
    x.events
        .all()
        .into_iter()
        .filter(|(e, a)| {
            e == "sandbox.refuse" && a["reason"] != "overlap" && a["reason"] != "model-busy"
        })
        .map(|(_, a)| a)
        .collect()
}

/// Whether `role`'s container of `id`, or its mount-link probe, is listed.
fn any_left(role: &str, id: &str) -> bool {
    listed_name(&format!("sp-{role}-{id}")) || listed_name(&format!("sp-probe-{role}-{id}"))
}

/// The guard's oplog lines for a panicked launch task.
fn guard_lines(x: &Lx) -> Vec<String> {
    x.oplog_lines
        .text()
        .lines()
        .filter(|l| l.contains(GUARD_LINE))
        .map(str::to_owned)
        .collect()
}

/// Control: a workspace launch parked after `step` whose task ends with its body leaked, so its
/// launch guard never drops. Through the same probes the lost-launch legs read, everything it
/// made is still held: its container (from `create` on), its directories, its claim (the same
/// folder is refused `overlap`), and nothing reached the cleanup (no refusal, no guard line,
/// nothing unconfirmed). Its container is then removed by hand; its claim and forms end with
/// the fixture. Its `launch_workspace` never resolves (the sender is in the leaked body), so it
/// is spawned and abandoned.
async fn leaked_at(step: &str) {
    let (x, dir, _gone) = stepped(&format!("leak-{step}"));
    let v = with_forms(&x, "~/code/myproject");
    let req = x.request(&v, "leaked");
    let paths = req.paths.clone();
    let id = paths.id().as_str().to_owned();
    let mut at = x.steps.arm_next(End::Leak, armed(&dir, step));
    let launcher = Arc::clone(&x.launcher);
    let abandoned = tokio::spawn(async move { launcher.launch_workspace(req).await });
    at.reached().await;
    at.go();
    at.leaked().await;
    tokio::time::sleep(SETTLE).await;
    assert!(listed_name(&format!("sp-ws-{id}")), "control: no container");
    for d in paths.created_dirs() {
        assert!(d.exists(), "control: {} removed", d.display());
    }
    let e = x.launch(&v, "while-leaked").await.unwrap_err();
    assert!(
        matches!(e, LaunchError::Overlap(_)),
        "control: the folder was freed: {e}"
    );
    assert!(x.sessions.is_live(&id), "control: the claim was freed");
    assert!(lost_refusals(&x).is_empty(), "control: refused");
    assert!(guard_lines(&x).is_empty(), "control: the guard acted");
    assert!(x.launcher.unconfirmed_containers().is_empty());
    abandoned.abort();
    let out = podman(&["rm", "--force", &format!("sp-ws-{id}")]);
    assert!(out.status.success(), "{out:?}");
    x.assert_no_crash();
}

/// The lost-launch leg of a workspace launch parked after `step`: a session launched earlier is
/// running; while the launch is parked its container is listed, its directories exist and the
/// same folder is refused `overlap`. Then the task panics with [`STEP_PANIC`]. Its caller gets
/// `Lost`; the guard logs one line and hands the launch to the failed-launch cleanup, whose
/// `sandbox.refuse` says the task was lost (`launch-lost`, with the panic message as its
/// detail, cleanup "removed"); no container or probe of it is left, its directories are gone,
/// its claim and forms are freed, nothing is unconfirmed and no launcher task panicked. The
/// earlier session still answers, and the same folder launches again.
async fn lost_at(step: &str) {
    let (x, dir, _gone) = stepped(&format!("lost-{step}"));
    let other =
        x.f.load(&mounts(&[mount("~/code/other", "/workspace/o", "rw")]));
    let earlier = x.launch(&other, "earlier").await.unwrap();
    let v = with_forms(&x, "~/code/myproject");
    let req = x.request(&v, "lost");
    let paths = req.paths.clone();
    let id = paths.id().as_str().to_owned();
    let mut at = x.steps.arm_next(End::Panic, armed(&dir, step));
    let launcher = Arc::clone(&x.launcher);
    let launch = tokio::spawn(async move { launcher.launch_workspace(req).await });

    at.reached().await;
    assert!(listed_name(&format!("sp-ws-{id}")), "parked: no container");
    for d in paths.created_dirs() {
        assert!(d.exists(), "parked: {} not made", d.display());
    }
    let e = x.launch(&v, "while-held").await.unwrap_err();
    assert!(
        matches!(e, LaunchError::Overlap(_)),
        "parked: not held: {e}"
    );
    at.go();
    let e = launch.await.unwrap().unwrap_err();
    assert!(
        matches!(&e, LaunchError::Lost(s) if s.as_str() == id),
        "{e}"
    );

    until(&x, "the lost launch's sandbox.refuse", || {
        !lost_refusals(&x).is_empty()
    })
    .await;
    let refusals = lost_refusals(&x);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let refuse = &refusals[0];
    assert_eq!(refuse["role"], "workspace", "{refuse}");
    assert_eq!(refuse["reason"], "launch-lost", "{refuse}");
    assert_eq!(refuse["detail"], STEP_PANIC, "{refuse}");
    assert_eq!(refuse["cleanup"], "removed", "{refuse}");
    // The launcher's own lines only: this fixture has no panic hook (see the first lost leg).
    assert!(
        !x.oplog_lines.text().contains(STEP_PANIC),
        "the message in the launcher's own oplog lines"
    );
    until(&x, "the forms released", || {
        x.redactors.sessions().is_empty()
    })
    .await;
    assert!(!any_left("ws", &id), "a container of the lost launch");
    for d in paths.created_dirs() {
        assert!(!d.exists(), "{} kept", d.display());
    }
    assert!(!x.sessions.is_live(&id), "the claim is held");
    assert!(x.launcher.unconfirmed_containers().is_empty());
    let lines = guard_lines(&x);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains(&id), "{lines:?}");
    x.assert_no_crash();

    let (code, out) = exec(&earlier, "echo still").await;
    assert_eq!((code, out.trim()), (0, "still"), "the earlier session");
    let again = x.launch(&v, "after").await;
    let again = again.unwrap_or_else(|e| panic!("the folder is still held: {e}"));
    x.stop(again).await;
    x.stop(earlier).await;
    x.assert_no_crash();
}

/// RT-AG-08b, issue 113: a workspace launch task lost right after its container's `create`
/// holds nothing ([`lost_at`]). Control first, in its own fixture ([`leaked_at`]): the same
/// step with the task's future leaked, so its guard never drops, holds everything.
#[test]
fn rt_ag_08b_a_launch_task_lost_after_create_holds_nothing() {
    rt().block_on(async {
        leaked_at("create").await;
        lost_at("create").await;
    });
}

/// RT-AG-08b, issue 113: a workspace launch task lost right after `podman start` holds nothing
/// ([`lost_at`]). Control first, in its own fixture ([`leaked_at`]): the same step with the
/// task's future leaked, so its guard never drops, holds everything.
#[test]
fn rt_ag_08b_a_launch_task_lost_after_start_holds_nothing() {
    rt().block_on(async {
        leaked_at("start").await;
        lost_at("start").await;
    });
}

/// RT-AG-08b, issue 113: a workspace launch task lost after the check that its started
/// container runs, the last step before its handle is built, holds nothing ([`lost_at`]).
/// From there to the handed-back result there is no await; a result sent and never received
/// is stopped by its handle's drop (the result-sent-never-received legs). Control first, in its
/// own fixture ([`leaked_at`]): the same step with the task's future leaked, so its guard never
/// drops, holds everything.
#[test]
fn rt_ag_08b_a_launch_task_lost_before_its_handle_holds_nothing() {
    rt().block_on(async {
        leaked_at("running").await;
        lost_at("running").await;
    });
}

/// RT-AG-08b, issue 113: a harness launch task lost right after `podman start` holds nothing.
/// Control first, in its own fixture: the same step with the task's future leaked keeps the
/// harness container and its claim (a second harness of the session is refused `overlap`), and
/// nothing reaches the cleanup; the workspace stops, but the session is not confirmed ended
/// while the leaked launch counts. Then, with the session's workspace running: while parked the
/// harness container is listed and a second harness is refused; the task panics; the caller
/// gets `Lost`; the cleanup's `sandbox.refuse` says `launch-lost` with the panic message
/// (cleanup "removed"); no harness container or probe is left, nothing is unconfirmed, one
/// guard line, no launcher task panicked; the workspace still answers and the session's harness
/// launches again.
#[test]
fn rt_ag_08b_a_harness_launch_task_lost_after_start_holds_nothing() {
    rt().block_on(async {
        harness_at(End::Leak).await;
        harness_at(End::Panic).await;
    });
}

/// One leg of [`rt_ag_08b_a_harness_launch_task_lost_after_start_holds_nothing`]: the harness
/// launch parked after `start`, ended as `end` says.
async fn harness_at(end: End) {
    let (x, dir, _gone) = stepped(&format!("harness-{end:?}"));
    let v =
        x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
    let ws = x.launch(&v, "h").await.unwrap();
    let id = ws.paths().id().as_str().to_owned();
    let name = format!("sp-h-{id}");
    let mut at = x.steps.arm_next(end, armed(&dir, "start"));
    let launcher = Arc::clone(&x.launcher);
    let req = x.harness(&v, "h");
    let launch = tokio::spawn(async move { launcher.launch_harness(req).await });
    at.reached().await;
    assert!(listed_name(&name), "parked: no harness container");
    let second = x.launcher.launch_harness(x.harness(&v, "h")).await;
    assert!(
        matches!(
            &second,
            Err(LaunchError::Harness(HarnessClaimError::Claimed(_)))
        ),
        "parked: a second harness: {second:?}"
    );
    at.go();
    if end == End::Leak {
        at.leaked().await;
        tokio::time::sleep(SETTLE).await;
        assert!(listed_name(&name), "control: no harness container");
        let again = x.launcher.launch_harness(x.harness(&v, "h")).await;
        assert!(
            matches!(
                &again,
                Err(LaunchError::Harness(HarnessClaimError::Claimed(_)))
            ),
            "control: the harness claim was freed: {again:?}"
        );
        assert!(lost_refusals(&x).is_empty(), "control: refused");
        assert!(guard_lines(&x).is_empty(), "control: the guard acted");
        launch.abort();
        let out = podman(&["rm", "--force", &name]);
        assert!(out.status.success(), "{out:?}");
        // The launcher's stop alone: the leaked launch still counts as the session's harness.
        let gone = x.launcher.stop(ws).await.unwrap();
        let end = x.launcher.confirm(&gone).await;
        assert!(
            matches!(
                &end,
                Err(LaunchError::Internal(m)) if m.contains("its harness container (Working)")
            ),
            "control: the leaked launch ended: {end:?}"
        );
        x.assert_no_crash();
        return;
    }
    let e = launch.await.unwrap().unwrap_err();
    assert!(
        matches!(&e, LaunchError::Lost(s) if s.as_str() == id),
        "{e}"
    );
    until(&x, "the lost harness's sandbox.refuse", || {
        !lost_refusals(&x).is_empty()
    })
    .await;
    let refusals = lost_refusals(&x);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let refuse = &refusals[0];
    assert_eq!(refuse["role"], "harness", "{refuse}");
    assert_eq!(refuse["reason"], "launch-lost", "{refuse}");
    assert_eq!(refuse["detail"], STEP_PANIC, "{refuse}");
    assert_eq!(refuse["cleanup"], "removed", "{refuse}");
    // The launcher's own lines only: this fixture has no panic hook (see the first lost leg).
    assert!(
        !x.oplog_lines.text().contains(STEP_PANIC),
        "the message in the launcher's own oplog lines"
    );
    assert!(!any_left("h", &id), "a container of the lost harness");
    assert!(x.launcher.unconfirmed_containers().is_empty());
    let lines = guard_lines(&x);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains(&id), "{lines:?}");
    x.assert_no_crash();

    let (code, out) = exec(&ws, "echo still").await;
    assert_eq!((code, out.trim()), (0, "still"), "the workspace");
    let h = x.launcher.launch_harness(x.harness(&v, "h")).await;
    let h = h.unwrap_or_else(|e| panic!("the harness claim is still held: {e}"));
    x.launcher.stop_role(h).await.unwrap();
    x.stop(ws).await;
    x.assert_no_crash();
}

/// RT-AG-08b: a harness launch task lost while its launch is admitted, before anything is made,
/// holds no claim. Control first: a harness launch that runs through holds the claim (a second
/// one of the session is refused), and is stopped. Then the next launch task ends at its second
/// poll, in the wait for the check of the session's folders: the caller gets `Lost`, no harness
/// container or probe is listed, nothing is unconfirmed, no guard acted and the launcher writes
/// no refusal, for nothing was claimed or made; the session's harness then launches, and the
/// workspace answers. The runtime has two threads for blocking work, since the observer of a
/// harness that runs keeps one; no harness runs at the launch that is lost, and both are held until
/// the task's first poll is over, so that poll always ends in that wait.
#[test]
fn rt_ag_08b_a_harness_launch_task_lost_in_its_admission_holds_nothing() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let (x, _dir, _gone) = stepped("harness-admission");
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let ws = x.launch(&v, "h").await.unwrap();
        let id = ws.paths().id().as_str().to_owned();

        let h = x.launcher.launch_harness(x.harness(&v, "h")).await.unwrap();
        let second = x.launcher.launch_harness(x.harness(&v, "h")).await;
        assert!(
            matches!(
                &second,
                Err(LaunchError::Harness(HarnessClaimError::Claimed(_)))
            ),
            "control: a second harness: {second:?}"
        );
        x.launcher.stop_role(h).await.unwrap();

        let polls = Arc::new(AtomicUsize::new(0));
        let polled = Arc::clone(&polls);
        let second_poll = move || polled.fetch_add(1, Ordering::Relaxed) > 0;
        let mut at = x.steps.arm_next(End::Panic, second_poll);
        // Queued before the launch's own work, so also the thread that the first harness's observer
        // is about to let go is theirs first.
        let held = [(); 2].map(|()| {
            let (free, held) = std::sync::mpsc::channel::<()>();
            let wait = move || held.recv_timeout(Duration::from_secs(60));
            (free, tokio::task::spawn_blocking(wait))
        });
        let launcher = Arc::clone(&x.launcher);
        let req = x.harness(&v, "h");
        let launch = tokio::spawn(async move { launcher.launch_harness(req).await });
        // One thread runs this test and the task: once the count is seen, that poll is over.
        until(&x, "the launch task's first poll", || {
            polls.load(Ordering::Relaxed) == 1
        })
        .await;
        for (free, holder) in held {
            free.send(()).unwrap();
            holder.await.unwrap().unwrap();
        }
        at.reached().await;
        at.go();
        let e = launch.await.unwrap().unwrap_err();
        assert!(
            matches!(&e, LaunchError::Lost(s) if s.as_str() == id),
            "{e}"
        );
        assert!(!any_left("h", &id), "a container of the lost harness");
        assert!(x.launcher.unconfirmed_containers().is_empty());

        let h = x.launcher.launch_harness(x.harness(&v, "h")).await;
        let h = h.unwrap_or_else(|e| panic!("the harness claim is still held: {e}"));
        assert!(lost_refusals(&x).is_empty(), "{:?}", lost_refusals(&x));
        assert!(guard_lines(&x).is_empty(), "{:?}", guard_lines(&x));
        let (code, out) = exec(&ws, "echo still").await;
        assert_eq!((code, out.trim()), (0, "still"), "the workspace");
        x.launcher.stop_role(h).await.unwrap();
        x.stop(ws).await;
        x.assert_no_crash();
    });
}

/// RT-AG-08b: an inference launch task lost right after its container's `create` holds nothing
/// ([`instance_at`]): no container or probe, and the model slot is free. Control first, in its
/// own fixture: the same step with the task's future leaked, so its guard never drops, keeps
/// the container and the slot.
#[test]
fn rt_ag_08b_an_instance_launch_task_lost_after_create_holds_nothing() {
    rt().block_on(async {
        instance_at("create", End::Leak).await;
        instance_at("create", End::Panic).await;
    });
}

/// RT-AG-08b: as the test above, for an inference launch task lost right after `podman start`,
/// with the engine running.
#[test]
fn rt_ag_08b_an_instance_launch_task_lost_after_start_holds_nothing() {
    rt().block_on(async {
        instance_at("start", End::Leak).await;
        instance_at("start", End::Panic).await;
    });
}

/// RT-AG-08b: as the test above, for an inference launch task lost after the check that its
/// started container runs, the last podman command before its handle is built.
#[test]
fn rt_ag_08b_an_instance_launch_task_lost_before_its_handle_holds_nothing() {
    rt().block_on(async {
        instance_at("running", End::Leak).await;
        instance_at("running", End::Panic).await;
    });
}

/// One leg of an inference launch parked after `step`, beside its session's running workspace,
/// ended as `end` says. While parked its container is listed and another live session's
/// instance is refused `model-busy`. Leaked ([`End::Leak`], the control), both still hold and
/// nothing reached the cleanup; its container is then removed by hand. Panicked, its caller gets
/// `Lost`; the cleanup's `sandbox.refuse` says `launch-lost` with the panic message (cleanup
/// "removed"); no container or probe is left, nothing is unconfirmed, one guard line, no
/// launcher task panicked; the workspace still answers, and the other session's instance
/// launches, so the slot is free.
async fn instance_at(step: &str, end: End) {
    let (x, dir, _gone) = stepped(&format!("infer-{step}-{end:?}"));
    let ws = x.launch(&x.f.load(""), "m").await.unwrap();
    let id = ws.paths().id().as_str().to_owned();
    let name = x.instance_name("m");
    x.live_session("next");
    let mut at = x.steps.arm_next(end, armed(&dir, step));
    let launcher = Arc::clone(&x.launcher);
    let req = x.inference(x.model(), "m");
    let launch = tokio::spawn(async move { launcher.launch_inference(req).await });
    at.reached().await;
    assert!(listed_name(&name), "parked: no instance container");
    assert_slot_held_by(&x, &id, "parked").await;
    at.go();
    if end == End::Leak {
        at.leaked().await;
        tokio::time::sleep(SETTLE).await;
        assert!(listed_name(&name), "control: no instance container");
        assert_slot_held_by(&x, &id, "control").await;
        assert!(lost_refusals(&x).is_empty(), "control: refused");
        assert!(guard_lines(&x).is_empty(), "control: the guard acted");
        launch.abort();
        let out = podman(&["rm", "--force", &name]);
        assert!(out.status.success(), "{out:?}");
        // The launcher's stop alone: the leaked launch still counts as the session's instance.
        let gone = x.launcher.stop(ws).await.unwrap();
        let end = x.launcher.confirm(&gone).await;
        assert!(end.is_err(), "control: the leaked launch ended: {end:?}");
        x.assert_no_crash();
        return;
    }
    let e = launch.await.unwrap().unwrap_err();
    assert!(
        matches!(&e, LaunchError::Lost(s) if s.as_str() == id),
        "{e}"
    );
    until(&x, "the lost instance's sandbox.refuse", || {
        !lost_refusals(&x).is_empty()
    })
    .await;
    let refusals = lost_refusals(&x);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let refuse = &refusals[0];
    assert_eq!(refuse["role"], "inference", "{refuse}");
    assert_eq!(refuse["reason"], "launch-lost", "{refuse}");
    assert_eq!(refuse["detail"], STEP_PANIC, "{refuse}");
    assert_eq!(refuse["cleanup"], "removed", "{refuse}");
    assert!(
        !x.oplog_lines.text().contains(STEP_PANIC),
        "the message in the oplog"
    );
    assert!(!any_left("infer", &id), "a container of the lost instance");
    assert!(x.launcher.unconfirmed_containers().is_empty());
    let lines = guard_lines(&x);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains(&id), "{lines:?}");
    x.assert_no_crash();

    let (code, out) = exec(&ws, "echo still").await;
    assert_eq!((code, out.trim()), (0, "still"), "the workspace");
    let next = x.launcher.launch_inference(x.inference(x.model(), "next"));
    let next = next.await;
    let next = next.unwrap_or_else(|e| panic!("the model slot is still held: {e}"));
    x.launcher.stop_role(next).await.unwrap();
    x.stop(ws).await;
    x.assert_no_crash();
}

/// The live session `next` is refused an instance because `holder`'s holds the model slot.
async fn assert_slot_held_by(x: &Lx, holder: &str, when: &str) {
    let e = x
        .launcher
        .launch_inference(x.inference(x.model(), "next"))
        .await
        .unwrap_err();
    assert!(
        matches!(&e, LaunchError::Instance(InstanceClaimError::Busy(h)) if h == holder),
        "{when}: the slot is not held: {e}"
    );
}

/// A launch task lost after its failed launch's `sandbox.refuse` was written and before its
/// guard was disarmed (a window left open on purpose, and stated): the launch fails at `start`
/// (refused by the wrapper), its cleanup removes everything and its refusal is written; the task
/// then panics there. The guard hands the launch to the cleanup again, which writes a second
/// refusal, `launch-lost` with the panic message: the only entry saying the task was lost. Run
/// again, the cleanup frees nothing twice: exactly two refusals for the launch (the failure's
/// reason first), one guard line, the claim and forms freed, no launcher task panicked, and
/// the same folder launches again.
#[test]
fn a_launch_lost_after_its_refusal_was_written_is_refused_twice() {
    let (dir, _gone) = wrapper_dir("twice");
    rt().block_on(async {
        let x = Lx::with_podman(|real| ws_rm_failing_podman(&dir, real));
        let v = with_forms(&x, "~/code/myproject");
        let req = x.request(&v, "twice");
        let id = req.paths.id().as_str().to_owned();
        let events = Arc::clone(&x.events);
        let seen = id.clone();
        let written = move || {
            events
                .debug()
                .iter()
                .any(|d| d.contains("\"sandbox.refuse\"") && d.contains(&format!("\"{seen}\"")))
        };
        let mut at = x.steps.arm_next(End::Panic, written);
        std::fs::write(dir.join("start-fails"), b"").unwrap();
        // The append waits until the task waits for it. One thread runs this test and the task:
        // once the append is seen waiting, the poll that started it is over, so the task is polled
        // again, and its trigger checked, after the entry is written. Unheld, the append and the
        // release of the forms could both end within that one poll, and the task with them.
        let unhold = x.events.held(&["sandbox.refuse"]);
        let launcher = Arc::clone(&x.launcher);
        let launch = tokio::spawn(async move { launcher.launch_workspace(req).await });
        x.events.until_parked("sandbox.refuse", 1).await;
        drop(unhold);
        at.reached().await;
        at.go();
        let e = launch.await.unwrap().unwrap_err();
        assert!(
            matches!(&e, LaunchError::Lost(s) if s.as_str() == id),
            "{e}"
        );
        until(&x, "the second sandbox.refuse", || {
            lost_refusals(&x).len() == 2
        })
        .await;
        until(&x, "the forms released", || {
            x.redactors.sessions().is_empty()
        })
        .await;
        let refusals = lost_refusals(&x);
        assert_eq!(refusals[0]["reason"], "podman", "{refusals:?}");
        assert_eq!(refusals[0]["cleanup"], "removed", "{refusals:?}");
        assert_eq!(refusals[1]["reason"], "launch-lost", "{refusals:?}");
        assert_eq!(refusals[1]["detail"], STEP_PANIC, "{refusals:?}");
        assert_eq!(refusals[1]["cleanup"], "removed", "{refusals:?}");
        assert_eq!(guard_lines(&x).len(), 1, "{}", x.oplog_lines.text());
        assert!(!x.sessions.is_live(&id), "the claim is held");
        assert!(!any_left("ws", &id), "a container of the launch");
        assert!(x.launcher.unconfirmed_containers().is_empty());
        x.assert_no_crash();
        assert_eq!(lost_refusals(&x).len(), 2, "a third refusal");

        std::fs::remove_file(dir.join("start-fails")).unwrap();
        let r = x.launch(&v, "after").await;
        let r = r.unwrap_or_else(|e| panic!("the folder is still held: {e}"));
        x.stop(r).await;
        x.assert_no_crash();
    });
}
