//! The harness and inference launches through the one launch path (#123):
//! the refusals before anything is made, the harness's claim on its session,
//! the image check of every role, and what `stop_role` removes and keeps; RT-FS-26's
//! socket-directory, model-blob and workspace host re-check legs. The per-role
//! RT-SUP-04 tests (private `HOME`, empty mounts file, verifier) are in `tests/oci.rs`.
//!
//! The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sallyd::daemon::bundled::Bundled;
use sallyd::sandbox::{EngineKind, HarnessClaimError, ImageRef, InstanceClaimError, LaunchError};

mod common;
use common::container::*;
use common::{mount, mounts};

/// A digest-pinned image that is not in local storage.
fn absent_image() -> ImageRef {
    ImageRef::parse(&format!(
        "localhost/sallyport-absent@sha256:{}",
        "0".repeat(64)
    ))
    .unwrap()
}

/// A podman wrapper that appends each call's argv to `<at>/argv` and its verb to `<at>/verbs`,
/// then runs the real podman.
/// Armed (`<at>/when` holds `create` or `init`, `<at>/sock` a path), it swaps that path once:
/// a directory for a new empty one, a file for a copy of itself (same bytes, another inode).
/// The swap happens after a successful `create`, or before `init` runs (after the host
/// re-check), of the real container: the mount-link probe's calls (`sp-probe-` in the argv),
/// which run first, never swap. Armed with `rm`, it fails every `rm` until disarmed instead;
/// while `<at>/rmfail` exists it fails every `rm` of the real container too, armed or not.
/// While `<at>/existsfail` exists, every other `container exists` fails, the first one too.
/// While `<at>/unsharefail` exists, a session's `git` folder cannot be removed (`unshare rm`).
/// While `<at>/unsharehold` exists, the removal of its `profiles` folder, the last of the two,
/// waits, at most about 60 s, and `<at>/unshareheld` says that it does.
/// The verb is the first word after the global `--flag value` pairs.
fn logging_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >>'{at}/argv'\n\
             v=; skip=\nfor a; do\n\
             if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
             done\n\
             printf '%s\\n' \"$v\" >>'{at}/verbs'\n\
             when=$(cat '{at}/when' 2>/dev/null); sock=$(cat '{at}/sock' 2>/dev/null)\n\
             rmfail=; [ -e '{at}/rmfail' ] && rmfail=1\n\
             case \"$*\" in *sp-probe-*) when=; rmfail= ;; esac\n\
             swap() {{ rm -f '{at}/when'; mv \"$sock\" \"$sock.old\" && \
             if [ -d \"$sock.old\" ]; then mkdir -m 700 \"$sock\"; \
             else cp -p \"$sock.old\" \"$sock\"; fi; }}\n\
             if [ \"$v\" = init ] && [ \"$when\" = init ]; then swap; fi\n\
             if [ \"$v\" = rm ] && {{ [ \"$when\" = rm ] || [ -n \"$rmfail\" ]; }}; then \
             exit 125; fi\n\
             if [ \"$v\" = container ] && [ -e '{at}/existsfail' ]; then\n\
             if [ -e '{at}/asked' ]; then rm -f '{at}/asked'; \
             else : >'{at}/asked'; exit 125; fi; fi\n\
             if [ -e '{at}/unsharefail' ]; then case \"$*\" in *'unshare rm '*/git) \
             exit 125 ;; esac; fi\n\
             if [ -e '{at}/unsharehold' ]; then case \"$*\" in *'unshare rm '*/profiles) \
             : >'{at}/unshareheld'; n=0; \
             while [ -e '{at}/unsharehold' ] && [ $n -lt 600 ]; do sleep 0.1; n=$((n+1)); done \
             ;; esac; fi\n\
             '{real}' \"$@\"\nrc=$?\n\
             if [ $rc -eq 0 ] && [ \"$v\" = create ] && [ \"$when\" = create ]; then swap; fi\n\
             exit $rc\n"
        )
    })
}

/// Arms [`logging_podman`] in `dir` to swap `sock` at `when`.
fn arm(dir: &Path, when: &str, sock: &Path) {
    std::fs::write(dir.join("sock"), sock.display().to_string()).unwrap();
    std::fs::write(dir.join("when"), when).unwrap();
}

fn scratch(tag: &str) -> (PathBuf, RemoveOnDrop) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("roles-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    (dir.clone(), RemoveOnDrop(dir))
}

fn logged(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("argv")).unwrap_or_default()
}

/// The verbs [`logging_podman`] has seen, one per podman call, in order.
fn verbs(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("verbs"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Runs `launch` and returns the verbs of the podman calls it made: a control shows its launch
/// went through the wrapper by a `start` among them, a refusal that nothing started by none.
async fn calls<T>(dir: &Path, launch: impl std::future::Future<Output = T>) -> (T, Vec<String>) {
    let from = verbs(dir).len();
    let out = launch.await;
    (out, verbs(dir).split_off(from))
}

/// Whether `seen` holds a podman `start`.
fn started(seen: &[String]) -> bool {
    seen.iter().any(|v| v == "start")
}

/// The last entry: its event and args, and whether it named a session.
fn last(x: &Lx) -> (String, serde_json::Value, String) {
    let (event, args) = x.events.all().last().cloned().unwrap();
    (event, args, x.events.debug().last().cloned().unwrap())
}

/// A harness needs an image first, then a live session: it is refused `no-session` with no
/// directories, and with a session's directories there that never went live. Refused, it creates
/// nothing and runs no podman command.
#[test]
fn a_harness_outside_a_live_session_or_without_an_image_is_refused_first() {
    let (dir, _cleanup) = scratch("h-none");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        // The fixture's own start-time storage read ran; nothing after it may.
        let built = logged(&dir);
        let v = x.f.load("");
        let mut no_image = x.harness(&v, "h-none");
        no_image.default_image = None;
        let e = x.launcher.launch_harness(no_image).await.unwrap_err();
        assert!(matches!(e, LaunchError::NoHarnessImage), "{e:?}");
        let (event, args, _) = last(&x);
        assert_eq!(event, "sandbox.refuse");
        assert_eq!(args["role"], "harness");
        assert_eq!(args["reason"], "no-default-image");
        let entries = x.events.all().len();
        let e = x
            .launcher
            .launch_harness(x.harness(&v, "h-none"))
            .await
            .unwrap_err();
        assert!(matches!(e, LaunchError::NoSession(_)), "{e:?}");
        let paths = x.paths("h-none");
        // The `nth` refusal since `entries` has an entry of its own.
        let no_session = |nth: usize| {
            assert_eq!(x.events.all().len(), entries + nth, "one entry each");
            let (event, args, debug) = last(&x);
            assert_eq!(event, "sandbox.refuse");
            assert_eq!(args["reason"], "no-session");
            assert_eq!(args["cleanup"], "nothing to clean up");
            let sid = paths.id().as_str();
            assert!(debug.contains(&format!("Some(\"{sid}\")")), "{debug}");
            assert_eq!(logged(&dir), built, "no podman command ran");
        };
        no_session(1);
        assert!(!paths.socket_root().exists());
        // Its directories alone do not make a session live.
        let _dirs = sallyd::sandbox::SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
        let e = x
            .launcher
            .launch_harness(x.harness(&v, "h-none"))
            .await
            .unwrap_err();
        assert!(
            matches!(e, LaunchError::Harness(HarnessClaimError::NotLive(_))),
            "{e:?}"
        );
        no_session(2);
    });
}

/// A stop whose entry failed hands the handle back, the
/// container already gone and the claim freed; a retry after the session's next harness
/// launched writes the entry and never touches that harness (removal is by id, once).
#[test]
fn a_retried_harness_stop_never_touches_the_next_harness() {
    rt().block_on(async {
        let x = Lx::new();
        let v = x.f.load("");
        let ws = x.launch(&v, "h-retry").await.unwrap();
        let first = x
            .launcher
            .launch_harness(x.harness(&v, "h-retry"))
            .await
            .unwrap();
        x.events.fail(&["sandbox.stop"]);
        let e = x.launcher.stop_role(first).await.unwrap_err();
        x.events.fail(&[]);
        assert!(!exists(e.running.name()), "removed before the entry failed");
        let second = x
            .launcher
            .launch_harness(x.harness(&v, "h-retry"))
            .await
            .unwrap();
        x.launcher.stop_role(e.running).await.unwrap();
        assert_eq!(last(&x).0, "sandbox.stop");
        let id = podman(&["inspect", "--format", "{{.Id}}", second.name()]);
        assert_eq!(
            String::from_utf8_lossy(&id.stdout).trim(),
            second.container()
        );
        // The second's claim is still held: a third launch is refused.
        let third = x.launcher.launch_harness(x.harness(&v, "h-retry")).await;
        assert!(matches!(third, Err(LaunchError::Harness(_))), "{third:?}");
        x.launcher.stop_role(second).await.unwrap();
        x.stop(ws).await;
    });
}

/// How long a listener survives accept failures in a row (the relay's `ACCEPT_RETRIES` times
/// `ACCEPT_BACKOFF`), and a margin for the container's end.
const ACCEPT_BOUND: std::time::Duration = std::time::Duration::from_secs(5);
const END_MARGIN: std::time::Duration = std::time::Duration::from_secs(10);

/// The real relay, under the harness's own command (`run`, the model's port), stays up; with
/// its descriptors starved from the host and connections waiting on that port, its accept fails
/// past the bound and it exits with the reserved status (70, read by a `podman wait` started
/// before: a test observation), ending the harness command first and the container with it.
/// Control: the relay listened, and still did once starved.
#[test]
fn accept_errors_past_the_bound_end_the_harness_relay() {
    rt().block_on(async {
        let x = Lx::new();
        let v = x.f.load("");
        let ws = x.launch(&v, "h-accept").await.unwrap();
        let h = x
            .launcher
            .launch_harness(x.harness(&v, "h-accept"))
            .await
            .unwrap();
        let container = h.container().to_owned();
        let wait = {
            let mut cmd = x.podman.command();
            cmd.args(["wait", &container]);
            tokio::spawn(async move { cmd.output().await.unwrap() })
        };
        until_listening(&x, &container, 8080).await;
        let relay = relay_host_pid(&x, &container).await;
        starve_descriptors(relay);
        until_listening(&x, &container, 8080).await;
        hold_connections(&x, &container, 8080, 2).await;
        let deadline = std::time::Instant::now() + ACCEPT_BOUND + END_MARGIN;
        while exists(&container) {
            assert!(
                std::time::Instant::now() < deadline,
                "the harness relay lives on"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let waited = wait.await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&waited.stdout).trim(),
            "70",
            "{waited:?}"
        );
        let _ = x.launcher.stop_role(h).await;
        x.stop(ws).await;
    });
}

/// RT-FS-26, the harness socket-directory leg: the session's harness socket directory swapped
/// after `create` is caught by the host re-check (`mount-changed`), swapped after that re-check
/// but before `init` by the in-container check (`sandbox.mount_mismatch`). Each refusal frees
/// the harness claim, and so does a directory check that fails: the harness launches
/// afterwards. Each refused case started nothing. Control, first: through the same podman
/// wrapper with nothing armed, the harness launches, started through the wrapper. Inference
/// has no socket directory on the host to swap (its `/run/sallyport` is a tmpfs inside the
/// container): its legs are the argv checker's, in
/// `rt_fs_26_an_inference_rw_bind_and_the_socket_tmpfs_elsewhere_are_refused` (`tests/argv.rs`).
#[test]
fn rt_fs_26_a_swapped_socket_directory_is_refused_for_the_harness() {
    let (dir, _cleanup) = scratch("swap");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        let v = x.f.load("");
        let ws = x.launch(&v, "swap").await.unwrap();
        let sock = ws.paths().harness_sockets();
        let (h, seen) = calls(&dir, x.launcher.launch_harness(x.harness(&v, "swap"))).await;
        let h = h.expect("control: the harness launch with nothing swapped succeeds");
        assert!(started(&seen), "control: through the wrapper: {seen:?}");
        x.launcher.stop_role(h).await.unwrap();
        let cases = [
            ("create", "sandbox.refuse", "mount-changed"),
            ("init", "sandbox.mount_mismatch", "mount-mismatch"),
        ];
        for (when, event, reason) in cases {
            arm(&dir, when, &sock);
            let (e, seen) = calls(&dir, x.launcher.launch_harness(x.harness(&v, "swap"))).await;
            let (got, args, _) = last(&x);
            assert_eq!(
                (got.as_str(), &args["reason"]),
                (event, &reason.into()),
                "{e:?}"
            );
            assert_eq!(args["role"], "harness");
            assert!(!std::fs::exists(dir.join("when")).unwrap(), "not swapped");
            assert!(!started(&seen), "{seen:?}");
            assert!(!exists(&format!("sp-h-{}", ws.paths().id().as_str())));
        }
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o750)).unwrap();
        let e = x.launcher.launch_harness(x.harness(&v, "swap")).await;
        assert!(matches!(e, Err(LaunchError::NoSession(_))), "{e:?}");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o700)).unwrap();
        let h = x
            .launcher
            .launch_harness(x.harness(&v, "swap"))
            .await
            .unwrap();
        x.launcher.stop_role(h).await.unwrap();
        x.stop(ws).await;
    });
}

/// A refused launch whose entry the audit log refuses names that entry in the oplog: a mount
/// that is not the granted one is `sandbox.mount_mismatch` there too, not `sandbox.refuse`.
#[test]
fn an_unwritten_mismatch_is_named_in_the_oplog() {
    let (dir, _cleanup) = scratch("unwritten");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        let v = x.f.load("");
        let ws = x.launch(&v, "unwritten").await.unwrap();
        arm(&dir, "init", &ws.paths().harness_sockets());
        x.events.fail(&["sandbox.mount_mismatch"]);
        let e = x.launcher.launch_harness(x.harness(&v, "unwritten")).await;
        assert!(matches!(e, Err(LaunchError::Unaudited { .. })), "{e:?}");
        let log = x.oplog_text();
        let lines: Vec<_> = log
            .lines()
            .filter(|l| l.contains("audit entry not written"))
            .collect();
        assert_eq!(lines.len(), 1, "{log}");
        assert!(lines[0].contains("\"sandbox.mount_mismatch\""), "{log}");
        x.events.fail(&[]);
        x.stop(ws).await;
    });
}

/// RT-FS-26, the workspace's host re-check leg: a granted directory, `rw` and `staged`, replaced
/// by a new directory after `create` is caught by the host re-check (`mount-changed`) before
/// `init`. For the `staged` root it is the only launch-time check: an overlay lower layer
/// cannot be compared inside the container. Each refused case started nothing, and the
/// session's container and directories are gone. (The swap during `init` is
/// `rt_fs_26_a_mount_swapped_during_init_is_a_mismatch` in `tests/launch.rs`.) Controls, first
/// for each mode: through the same podman wrapper with nothing armed, the same mount launches,
/// started through the wrapper.
#[test]
fn rt_fs_26_a_workspace_mount_swapped_after_create_is_refused_by_the_host_recheck() {
    let (dir, _cleanup) = scratch("ws-swap");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        for (host, mode) in [("code/myproject", "rw"), ("code/other", "staged")] {
            let granted = x.f.root.join("home").join(host);
            let v = x.f.load(&mounts(&[mount(
                &format!("~/{host}"),
                "/workspace/p",
                mode,
            )]));
            let (ok, seen) = calls(&dir, x.launch(&v, &format!("ws-{mode}-ctl"))).await;
            let ok = ok.expect("control: the same launch with nothing swapped succeeds");
            assert!(started(&seen), "control: through the wrapper: {seen:?}");
            x.stop(ok).await;
            let tag = format!("ws-{mode}");
            arm(&dir, "create", &granted);
            let (e, seen) = calls(&dir, x.launch(&v, &tag)).await;
            let (got, args, _) = last(&x);
            assert_eq!(
                (got.as_str(), &args["reason"]),
                ("sandbox.refuse", &"mount-changed".into()),
                "{mode}: {:?}",
                e.err()
            );
            assert!(!std::fs::exists(dir.join("when")).unwrap(), "not swapped");
            assert!(!started(&seen), "{mode}: {seen:?}");
            let paths = x.paths(&tag);
            assert!(!exists(&format!("sp-ws-{}", paths.id().as_str())));
            assert!(!paths.data_root().exists() && !paths.socket_root().exists());
        }
    });
}

/// What an inference launch in the live session `tag` is refused for, with an image that is not
/// in local storage: `model-busy` while the model slot is held, else `digest-mismatch`, found
/// only once it holds the slot (which its own failure then frees).
async fn slot_probe(x: &Lx, tag: &str) -> LaunchError {
    let mut req = x.inference(x.model(), tag);
    req.image = as_engine(absent_image());
    x.launcher.launch_inference(req).await.unwrap_err()
}

/// Whether an inference launch was refused because the model slot is held (not `no-session`,
/// the claim's other refusal).
fn is_busy(e: &LaunchError) -> bool {
    matches!(e, LaunchError::Instance(InstanceClaimError::Busy(_)))
}

/// A stop whose entry was written but whose removal failed hands the handle back
/// with the container and the claim kept; the retry removes it without a second
/// `sandbox.stop`.
#[test]
fn a_retried_stop_after_a_failed_removal_writes_one_entry() {
    let (dir, _cleanup) = scratch("rmfail");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        let v = x.f.load("");
        let ws = x.launch(&v, "rmfail").await.unwrap();
        let h = x
            .launcher
            .launch_harness(x.harness(&v, "rmfail"))
            .await
            .unwrap();
        let stops = || {
            x.events
                .all()
                .iter()
                .filter(|(e, a)| e == "sandbox.stop" && a["role"] == "harness")
                .count()
        };
        std::fs::write(dir.join("when"), "rm").unwrap();
        let e = x.launcher.stop_role(h).await.unwrap_err();
        std::fs::remove_file(dir.join("when")).unwrap();
        assert!(exists(e.running.name()), "the container is kept");
        assert_eq!(stops(), 1);
        let again = x.launcher.launch_harness(x.harness(&v, "rmfail")).await;
        assert!(matches!(again, Err(LaunchError::Harness(_))), "{again:?}");
        x.launcher.stop_role(e.running).await.unwrap();
        assert_eq!(stops(), 1);
        assert!(!exists(&format!("sp-h-{}", ws.paths().id().as_str())));
        x.stop(ws).await;
    });
}

/// RT-FS-26, the model-blob leg (SI-6): the model blob replaced by a copy of itself (same
/// bytes, another inode) after `create` is caught by the host re-check (`mount-changed`), and
/// after that re-check but before `init` by the in-container check (`sandbox.mount_mismatch`).
/// Either way nothing started, the instance's container is gone and the model slot is free.
/// Control, first: through the same podman wrapper with nothing armed, inference given a
/// freshly pinned blob launches, started through the wrapper, and while it runs the slot is held.
#[test]
fn rt_fs_26_a_swapped_model_blob_is_refused_for_inference() {
    let (dir, _cleanup) = scratch("blob");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        x.live_session("blob-ctl");
        let ctl = x.inference(x.model(), "blob-ctl");
        let (i, seen) = calls(&dir, x.launcher.launch_inference(ctl)).await;
        let i = i.expect("control: the inference launch with nothing swapped succeeds");
        assert!(started(&seen), "control: through the wrapper: {seen:?}");
        let busy = slot_probe(&x, "blob-ctl").await;
        assert!(is_busy(&busy), "control: the slot is held: {busy:?}");
        x.launcher.stop_role(i).await.unwrap();
        let cases = [
            ("create", "sandbox.refuse", "mount-changed"),
            ("init", "sandbox.mount_mismatch", "mount-mismatch"),
        ];
        for (n, (when, event, reason)) in cases.into_iter().enumerate() {
            let tag = format!("blob-i{n}");
            x.live_session(&tag);
            // Handed off anew each time: the previous case left the copy in place.
            let model = x.model();
            arm(&dir, when, model.bind().path());
            let req = x.inference(model, &tag);
            let (e, seen) = calls(&dir, x.launcher.launch_inference(req)).await;
            let (got, args, _) = last(&x);
            assert_eq!(
                (got.as_str(), &args["reason"]),
                (event, &reason.into()),
                "{e:?}"
            );
            assert_eq!(args["role"], "inference");
            assert!(!std::fs::exists(dir.join("when")).unwrap(), "not swapped");
            assert!(!started(&seen), "{seen:?}");
            x.assert_instance_gone(&tag);
        }
        // The second refusal freed the slot too: the first one's is shown by the second leg.
        let free = slot_probe(&x, "blob-i1").await;
        assert!(
            matches!(free, LaunchError::ImageMissing(_)),
            "the slot is free again: {free:?}"
        );
    });
}

/// RT-FS-27: once the host gives its core dumps to a socket, for which the kernel looks at no core
/// limit, no role launches: a new session's workspace, and the harness and the instance of a session
/// that runs already, are each refused `core-pattern` before the first podman command. That session
/// goes on. Controls, in-test, through the same podman wrapper: under a pattern that names a program
/// the first workspace launches, and once the pattern names a file all three launch, so no refusal
/// kept a claim. The launcher reads a file of the test's, since only root sets the host's.
#[test]
fn rt_fs_27_no_role_launches_once_the_host_gives_its_dumps_to_a_socket() {
    let (dir, _cleanup) = scratch("core");
    let pattern = dir.join("core_pattern");
    let host_says = |text: &str| std::fs::write(&pattern, format!("{text}\n")).unwrap();
    let created = |seen: &[String]| seen.iter().any(|v| v == "create");
    rt().block_on(async {
        host_says("|/usr/lib/crash %p");
        let wrap = |real: &Path| logging_podman(&dir, real);
        let x = Lx::with_podman_and_core_pattern(wrap, pattern.clone());
        let v = x.f.load("");
        let (first, seen) = calls(&dir, x.launch(&v, "core-a")).await;
        let first = first.expect("control: a program's pattern launches");
        assert!(created(&seen), "control: through the wrapper: {seen:?}");

        host_says("@/run/dumps.sock");
        let refused = |e: LaunchError, seen: Vec<String>, role: &str| {
            assert!(matches!(e, LaunchError::CorePattern(_)), "{role}: {e:?}");
            let (event, args, _) = last(&x);
            assert_eq!(event, "sandbox.refuse", "{role}");
            assert_eq!(args["reason"], "core-pattern", "{role}: {args}");
            assert_eq!(args["role"], role, "{args}");
            assert!(seen.is_empty(), "{role}: podman was called: {seen:?}");
        };
        let (e, seen) = calls(&dir, x.launch(&v, "core-b")).await;
        refused(e.unwrap_err(), seen, "workspace");
        let harness = x.launcher.launch_harness(x.harness(&v, "core-a"));
        let (e, seen) = calls(&dir, harness).await;
        refused(e.unwrap_err(), seen, "harness");
        let instance = x
            .launcher
            .launch_inference(x.inference(x.model(), "core-a"));
        let (e, seen) = calls(&dir, instance).await;
        refused(e.unwrap_err(), seen, "inference");
        let (code, out) = exec(&first, "echo still here").await;
        assert_eq!((code, out.trim()), (0, "still here"));

        host_says("core");
        let second = x.launch(&v, "core-b").await.expect("a workspace again");
        let harness = x.launcher.launch_harness(x.harness(&v, "core-a")).await;
        let harness = harness.expect("a harness again");
        let instance = x
            .launcher
            .launch_inference(x.inference(x.model(), "core-a"));
        let instance = instance.await.expect("an instance again");
        x.launcher.stop_role(harness).await.unwrap();
        x.launcher.stop_role(instance).await.unwrap();
        x.stop(first).await;
        x.stop(second).await;
    });
}

/// A second harness for the same session is refused `overlap` before it can
/// create or remove anything: the first keeps running, with the same id, and no `rm` named it.
#[test]
fn a_second_harness_is_refused_and_the_first_keeps_running() {
    let (dir, _cleanup) = scratch("h-twice");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        let v = x.f.load("");
        let ws = x.launch(&v, "h-twice").await.unwrap();
        let first = x
            .launcher
            .launch_harness(x.harness(&v, "h-twice"))
            .await
            .unwrap();
        let before = logged(&dir).lines().count();
        let e = x
            .launcher
            .launch_harness(x.harness(&v, "h-twice"))
            .await
            .unwrap_err();
        assert!(matches!(e, LaunchError::Harness(_)), "{e:?}");
        let (_, args, _) = last(&x);
        assert_eq!(args["reason"], "overlap");
        assert!(
            args["detail"].as_str().unwrap().contains(first.name()),
            "{args}"
        );
        let after = logged(&dir);
        let calls: Vec<&str> = after.lines().skip(before).collect();
        assert!(calls.is_empty(), "the refusal ran podman: {calls:?}");
        let id = podman(&["inspect", "--format", "{{.Id}}", first.name()]);
        assert_eq!(
            String::from_utf8_lossy(&id.stdout).trim(),
            first.container()
        );
        x.launcher.stop_role(first).await.unwrap();
        x.stop(ws).await;
    });
}

/// `stop_role` removes the harness container only: both session roots and the
/// harness socket directory stay, the session stays live and its harness can launch again.
#[test]
fn stopping_the_harness_keeps_the_session_and_frees_its_claim() {
    rt().block_on(async {
        let x = Lx::new();
        let v = x.f.load("");
        let ws = x.launch(&v, "h-stop").await.unwrap();
        let h = x
            .launcher
            .launch_harness(x.harness(&v, "h-stop"))
            .await
            .unwrap();
        let name = h.name().to_owned();
        x.launcher.stop_role(h).await.unwrap();
        let (event, args, _) = last(&x);
        assert_eq!(event, "sandbox.stop");
        assert_eq!(args, serde_json::json!({"role": "harness"}));
        assert!(!exists(&name));
        let paths = ws.paths().clone();
        for d in [
            paths.socket_root().to_owned(),
            paths.data_root().to_owned(),
            paths.harness_sockets(),
        ] {
            assert!(d.is_dir(), "{}", d.display());
        }
        let again = x
            .launcher
            .launch_harness(x.harness(&v, "h-stop"))
            .await
            .unwrap();
        x.launcher.stop_role(again).await.unwrap();
        x.stop(ws).await;
        // The workspace's stop released the session: no harness launches into it now.
        let e = x
            .launcher
            .launch_harness(x.harness(&v, "h-stop"))
            .await
            .unwrap_err();
        assert_eq!(last(&x).1["reason"], "no-session", "{e:?}");
    });
}

/// An instance outside a live session is refused `no-session`, on the processor and on the graphics
/// card, for which none is looked for then: with no directories, and with a session's directories
/// there that never went live. Each is audited with the session, and runs no podman command.
#[test]
fn an_instance_is_refused_outside_a_live_session_whatever_it_computes_on() {
    let (dir, _cleanup) = scratch("i-none");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        // The fixture's own start-time storage read ran; nothing after it may.
        let built = logged(&dir);
        let refused = |e: &LaunchError, reason: &str| {
            let (event, args, debug) = last(&x);
            assert_eq!(event, "sandbox.refuse", "{e:?}");
            assert_eq!(args["role"], "inference");
            assert_eq!(args["reason"], reason, "{e:?}");
            assert_eq!(args["cleanup"], "nothing to clean up");
            let sid = x.paths("i-none").id().as_str().to_owned();
            assert!(
                debug.contains(&format!("session: Some({sid:?})")),
                "{debug}"
            );
            assert_eq!(logged(&dir), built, "no podman command ran");
        };
        let kinds = [EngineKind::Processor, EngineKind::Card];
        let instance = |kind| {
            let mut req = x.inference(x.model(), "i-none");
            req.kind = kind;
            x.launcher.launch_inference(req)
        };
        for kind in kinds {
            let e = instance(kind).await.unwrap_err();
            assert!(matches!(e, LaunchError::NoSession(_)), "{kind:?}: {e:?}");
            refused(&e, "no-session");
        }
        // Its directories alone do not make a session live.
        let paths = x.paths("i-none");
        let _dirs = sallyd::sandbox::SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
        for kind in kinds {
            let e = instance(kind).await.unwrap_err();
            assert!(
                matches!(e, LaunchError::Instance(InstanceClaimError::NotLive(_))),
                "{kind:?}: {e:?}"
            );
            refused(&e, "no-session");
        }
    });
}

/// RT-SUP-08: an image whose `images.lock` names another engine commit than the one the model
/// checks were written for, or none: its instance is refused `engine-mismatch` in a live session,
/// audited, before any podman command. Control, first: the same image with this version's commit
/// launches in the same session, its `create` in the same log, and is stopped.
#[test]
fn rt_sup_08_an_instance_of_another_engine_commit_is_refused_with_nothing_made() {
    rt().block_on(async {
        for commit in [Some("0000000000000000000000000000000000000000"), None] {
            let (dir, _cleanup) = scratch("i-engine");
            let x = Lx::with_podman(|real| logging_podman(&dir, real));
            x.live_session("i-engine");
            let right = x.inference(x.model(), "i-engine");
            let (i, seen) = calls(&dir, x.launcher.launch_inference(right)).await;
            let i = i.expect("control: the right commit launches");
            assert!(seen.iter().any(|v| v == "create"), "control: {seen:?}");
            x.launcher.stop_role(i).await.unwrap();
            let before = logged(&dir);
            let mut req = x.inference(x.model(), "i-engine");
            req.image = engine_built_from(test_image(), commit);
            let e = x.launcher.launch_inference(req).await.unwrap_err();
            assert!(matches!(e, LaunchError::EngineMismatch(_)), "{e:?}");
            let (event, args, _) = last(&x);
            assert_eq!(event, "sandbox.refuse");
            assert_eq!(args["role"], "inference");
            assert_eq!(args["reason"], "engine-mismatch");
            assert_eq!(logged(&dir), before, "no podman command ran");
            // The refusal took no model slot: the next one is refused for its image, not for a
            // slot that is held.
            let e = slot_probe(&x, "i-engine").await;
            assert!(matches!(e, LaunchError::ImageMissing(_)), "{e:?}");
        }
    });
}

/// RT-SUP-08: an inference image whose own label names another engine commit than its
/// `images.lock`, or that has none, and one that says it is the graphics card's: its instance is
/// refused `engine-mismatch`, audited, before any container of it is made. Control, first: the same
/// image with the right label launches.
#[test]
fn rt_sup_08_an_image_whose_label_names_another_engine_is_refused_before_create() {
    let (dir, _cleanup) = scratch("i-label");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        x.live_session("i-label");
        let made = |seen: &[String]| seen.iter().any(|v| v == "create");
        let (i, seen) = calls(
            &dir,
            x.launcher
                .launch_inference(x.inference(x.model(), "i-label")),
        )
        .await;
        let i = i.expect("control: the right label launches");
        assert!(made(&seen) && started(&seen), "control: {seen:?}");
        x.launcher.stop_role(i).await.unwrap();
        let other = format!("LABEL sallyport.engine-commit={}\n", "0".repeat(40));
        let commit = |fault: &str| format!("label sallyport.engine-commit is {fault}, and");
        for (image, card, want) in [
            (image_with(&other), false, commit(&"0".repeat(40))),
            (image_without_engine_label(), false, commit("missing")),
            (
                image_with("LABEL sallyport.engine-kind=card\n"),
                true,
                "the label sallyport.engine-kind, which the processor's".to_owned(),
            ),
        ] {
            let mut req = x.inference(x.model(), "i-label");
            req.image = as_engine(image);
            let (e, seen) = calls(&dir, x.launcher.launch_inference(req)).await;
            let e = e.unwrap_err();
            let kind = matches!(e, LaunchError::EngineKind(_));
            assert!(
                kind == card && (card || matches!(e, LaunchError::EngineMismatch(_))),
                "{e:?}"
            );
            assert!(e.to_string().contains(&want), "{e}");
            let (event, args, _) = last(&x);
            assert_eq!(event, "sandbox.refuse");
            assert_eq!(args["role"], "inference");
            assert_eq!(args["reason"], "engine-mismatch");
            assert!(!made(&seen) && !started(&seen), "{seen:?}");
            // The slot is free again: the next one is refused for its image.
            let e = slot_probe(&x, "i-label").await;
            assert!(matches!(e, LaunchError::ImageMissing(_)), "{e:?}");
        }
    });
}

/// An inference instance uses its session's profiles and makes no host directory: its launch
/// and its stop are entries of its session, and its stop removes the container only and frees
/// the model slot, so the session's next instance launches.
#[test]
fn stopping_inference_removes_its_container_only_and_frees_the_slot() {
    rt().block_on(async {
        let x = Lx::new();
        let sid = x.live_session("i-stop").id().as_str().to_owned();
        for _ in 0..2 {
            let i = x
                .launcher
                .launch_inference(x.inference(x.model(), "i-stop"))
                .await
                .unwrap();
            assert_eq!(i.name(), format!("sp-infer-{sid}"));
            assert_eq!(i.id(), sid);
            let session = format!("session: Some({sid:?})");
            let (launch, args, debug) = last(&x);
            assert_eq!(launch, "sandbox.launch");
            assert_eq!(args["role"], "inference");
            assert!(debug.contains(&session), "{debug}");
            x.launcher.stop_role(i).await.unwrap();
            let (event, args, debug) = last(&x);
            assert_eq!(event, "sandbox.stop");
            assert_eq!(args, serde_json::json!({"role": "inference"}));
            assert!(debug.contains(&session), "{debug}");
            x.assert_instance_gone("i-stop");
        }
    });
}

/// RT-AG-08b, the model slot: session A's instance cannot be removed once, and A's workspace
/// stops all the same. A's id stays live, so the periodic sweep leaves the instance alone, and
/// session B's instance is refused `model-busy`, naming the container it waits for, before any
/// podman command. Once A's instance is confirmed gone A is no longer live and B's launches.
/// Control: the same launch for B, refused and then admitted.
#[test]
fn rt_ag_08b_the_model_slot_is_held_until_its_instance_is_confirmed_gone() {
    let (dir, _cleanup) = scratch("slot");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        let v = x.f.load("");
        let ws_a = x.launch(&v, "slot-a").await.unwrap();
        let ws_b = x.launch(&v, "slot-b").await.unwrap();
        let a = x
            .launcher
            .launch_inference(x.inference(x.model(), "slot-a"))
            .await
            .unwrap();
        let (name, id_a) = (a.name().to_owned(), a.id().to_owned());
        std::fs::write(dir.join("when"), "rm").unwrap();
        let left = x.launcher.stop_role(a).await.unwrap_err();
        std::fs::remove_file(dir.join("when")).unwrap();
        let ws_name = ws_a.name().to_owned();
        let gone = x.launcher.stop(ws_a).await.unwrap();
        let early = x.launcher.confirm(&gone).await;
        assert!(early.is_err(), "A has not ended: {early:?}");
        assert!(!exists(&ws_name), "A's workspace is gone all the same");
        assert!(exists(&name), "A's instance is left");
        assert!(x.sessions.is_live(&id_a), "A's id stays live");
        let swept = x
            .launcher
            .remove_orphans(&x.scope, sallyd::sandbox::Sweep::Periodic)
            .await
            .unwrap();
        assert!(swept.is_empty(), "{swept:?}");
        assert!(exists(&name), "no sweep takes A's instance");

        let before = logged(&dir);
        let e = x
            .launcher
            .launch_inference(x.inference(x.model(), "slot-b"))
            .await
            .unwrap_err();
        let (event, args, _) = last(&x);
        assert_eq!(event, "sandbox.refuse");
        assert_eq!(args["reason"], "model-busy", "{e:?}");
        assert!(args["detail"].as_str().unwrap().contains(&name), "{args}");
        assert_eq!(logged(&dir), before, "no podman command ran");

        x.launcher.stop_role(left.running).await.unwrap();
        assert!(!exists(&name));
        assert!(!x.sessions.is_live(&id_a), "A ends with its instance");
        let _done = x.launcher.confirm(&gone).await.expect("control: it ended");
        let b = x
            .launcher
            .launch_inference(x.inference(x.model(), "slot-b"))
            .await
            .expect("control: B's instance launches once the slot is free");
        x.launcher.stop_role(b).await.unwrap();
        x.stop(ws_b).await;
    });
}

/// RT-AG-08b, the sweep beside a released session: A's workspace stopped while its instance
/// could not be removed, so A's id is kept for the instance alone. A harness container and a
/// harness probe of that id, made out of band under this installation's label with no harness
/// claimed, are removed by the next periodic sweep, and the instance stays.
/// Control: in-test, the same sweep before A's workspace stops takes neither.
#[test]
fn rt_ag_08b_a_released_sessions_harness_is_swept_while_its_instance_is_held() {
    let (dir, _cleanup) = scratch("released");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        let ws = x.launch(&x.f.load(""), "released").await.unwrap();
        let i = x
            .launcher
            .launch_inference(x.inference(x.model(), "released"))
            .await
            .unwrap();
        let name = i.name().to_owned();
        let left = ["sp-h-", "sp-probe-h-"].map(|p| format!("{p}{}", i.id()));
        for l in &left {
            create_out_of_band(l, Some(x.installation.as_str()));
        }
        let sweep = || {
            x.launcher
                .remove_orphans(&x.scope, sallyd::sandbox::Sweep::Periodic)
        };
        let swept = sweep().await.unwrap();
        assert!(swept.is_empty(), "control: a live session's: {swept:?}");

        std::fs::write(dir.join("when"), "rm").unwrap();
        let held = x.launcher.stop_role(i).await.unwrap_err();
        std::fs::remove_file(dir.join("when")).unwrap();
        // The launcher's stop alone: the session has not ended while its instance is held.
        let _gone = x.launcher.stop(ws).await.unwrap();
        let mut swept = sweep().await.unwrap();
        swept.sort();
        assert_eq!(swept, left, "the harness's, and not the instance");
        assert!(left.iter().all(|l| !exists(l)));
        assert!(exists(&name), "no sweep takes the instance");
        x.launcher.stop_role(held.running).await.unwrap();
        assert!(!exists(&name));
    });
}

/// The model slot of a dropped instance's stop (RT-AG-08b): the removal works, but podman fails
/// each time the stop asks whether the container is gone, and only the stop's own probe after
/// it is answered (absent). The container is confirmed gone all the same, so the slot is freed
/// after the stop's first try, two minutes before its second, and nothing is left unconfirmed.
/// Control: before the drop the slot is held.
#[test]
fn rt_ag_08b_a_dropped_instance_found_gone_only_by_the_probe_frees_the_model_slot() {
    use std::time::{Duration, Instant};
    let long = sallyd::sandbox::CleanupSchedule::with_pauses([Duration::from_secs(120); 9]);
    let (dir, _cleanup) = scratch("probe-gone");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| logging_podman(&dir, real), long);
        x.live_session("i-gone");
        x.live_session("i-next");
        let i = x
            .launcher
            .launch_inference(x.inference(x.model(), "i-gone"))
            .await
            .unwrap();
        let name = i.name().to_owned();
        let busy = slot_probe(&x, "i-next").await;
        assert!(is_busy(&busy), "control: {busy:?}");
        std::fs::write(dir.join("existsfail"), b"").unwrap();
        drop(i);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match slot_probe(&x, "i-next").await {
                LaunchError::ImageMissing(_) => break,
                e if is_busy(&e) => {
                    assert!(Instant::now() < deadline, "the slot was never freed");
                }
                other => panic!("{other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let log = x.oplog_text();
        let failed: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("container stop failed"))
            .collect();
        assert_eq!(failed.len(), 1, "after the first try: {log}");
        assert!(failed[0].contains("attempt=\"1\""), "{failed:?}");
        std::fs::remove_file(dir.join("existsfail")).unwrap();
        assert!(!exists(&name));
        let left = x.launcher.unconfirmed_containers();
        assert!(left.is_empty(), "{left:?}");
        assert!(
            !x.events.list().iter().any(|e| e == "sandbox.stop_failed"),
            "the container was never seen left"
        );
    });
}

/// The same for a dropped workspace's stop (RT-AG-08b): found gone only by the stop's own
/// probe, it still removes its scratch and releases its session once the stop gives up on the
/// rest, so the folder it held `rw` launches again. Its `sandbox.stop` entry is refused on every
/// try too, and the log says at the end that it is missing. The scratch goes first: while its
/// removal is held the container is gone, the session is live and the folder is still refused.
/// Controls: before the drop the same folder is refused `overlap` and the scratch is there.
#[test]
fn rt_ag_08b_a_dropped_workspace_found_gone_only_by_the_probe_releases_its_folders() {
    use std::time::{Duration, Instant};
    let short = sallyd::sandbox::CleanupSchedule::with_pauses([Duration::from_millis(100); 9]);
    let (dir, _cleanup) = scratch("ws-probe-gone");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| logging_podman(&dir, real), short);
        x.f.tree("code/myproject", &[".git"], &[]);
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let ws = x.launch(&v, "w-gone").await.unwrap();
        let name = ws.name().to_owned();
        let e = x.launch(&v, "w-next").await.unwrap_err();
        assert_held_by(&e, &id_of(&name), "control: before the drop");
        let scratch = ["git", "profiles"].map(|d| ws.paths().data_root().join(d));
        assert!(scratch.iter().all(|d| d.exists()), "control: {scratch:?}");
        for marker in ["existsfail", "unsharehold"] {
            std::fs::write(dir.join(marker), b"").unwrap();
        }
        x.events.fail(&["sandbox.stop"]);
        drop(ws);
        let deadline = Instant::now() + Duration::from_secs(60);
        while !dir.join("unshareheld").exists() {
            assert!(Instant::now() < deadline, "no removal of the scratch");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!exists(&name), "the container is gone by then");
        let there = scratch.each_ref().map(|d| d.exists());
        assert_eq!(there, [false, true], "control: held at the last folder");
        assert!(x.sessions.is_live(&id_of(&name)), "released before that");
        let e = x.launch(&v, "w-held").await.unwrap_err();
        assert_held_by(&e, &id_of(&name), "while the scratch is removed");
        std::fs::remove_file(dir.join("unsharehold")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        while !x.launcher.unconfirmed_containers().is_empty() || x.sessions.is_live(&id_of(&name)) {
            assert!(Instant::now() < deadline, "the session was never released");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        std::fs::remove_file(dir.join("existsfail")).unwrap();
        x.events.fail(&[]);
        assert!(!exists(&name));
        assert_gave_up(&x);
        for d in &scratch {
            assert!(!d.exists(), "left: {d:?}");
        }
        let log = x.oplog_text();
        let unwritten = log
            .lines()
            .filter(|l| l.contains("audit entry not written") && l.contains("sandbox.stop"));
        assert_eq!(unwritten.count(), 1, "{log}");
        let next = x.launch(&v, "w-again").await.unwrap();
        x.stop(next).await;
    });
}

/// That stop's giving up waits for the session's operations as a confirmed stop does (RT-AG-08b):
/// with one still in flight the folder stays refused, for five seconds after the log has said what
/// the stop waits for, though the container is gone and the stop asks no more. Controls: before
/// the drop an operation is admitted; once it has ended the session is released and the folder
/// launches.
#[test]
fn rt_ag_08b_a_dropped_workspace_found_gone_only_by_the_probe_waits_for_its_operations() {
    use std::time::{Duration, Instant};
    let short = sallyd::sandbox::CleanupSchedule::with_pauses([Duration::from_millis(100); 9]);
    let (dir, _cleanup) = scratch("ws-probe-ops");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| logging_podman(&dir, real), short);
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let ws = x.launch(&v, "w-ops").await.unwrap();
        let name = ws.name().to_owned();
        let running = ws.ops().enter().expect("control: an operation is admitted");
        std::fs::write(dir.join("existsfail"), b"").unwrap();
        drop(ws);
        let end = Instant::now() + Duration::from_secs(60);
        while !x.oplog_text().contains("wait for its operations to end") {
            assert!(Instant::now() < end, "the stop never waited");
            let live = x.sessions.is_live(&id_of(&name));
            assert!(live, "released with an operation in flight");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        std::fs::remove_file(dir.join("existsfail")).unwrap();
        assert!(!exists(&name));
        assert_gave_up(&x);
        x.assert_folder_held(&v, &id_of(&name), "w-ops-held").await;
        drop(running);
        let end = Instant::now() + Duration::from_secs(60);
        while x.sessions.is_live(&id_of(&name)) {
            assert!(Instant::now() < end, "the session was never released");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let next = x.launch(&v, "w-ops-again").await.unwrap();
        x.stop(next).await;
    });
}

/// A scratch folder that cannot be removed holds nothing else back: that stop still removes the
/// others and releases the session's folder, and the log names once what is left. Control: both
/// folders are there before the drop.
#[test]
fn a_dropped_workspace_whose_scratch_cannot_be_removed_still_releases_its_folders() {
    use std::time::{Duration, Instant};
    let short = sallyd::sandbox::CleanupSchedule::with_pauses([Duration::from_millis(100); 9]);
    let (dir, _cleanup) = scratch("ws-probe-left");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| logging_podman(&dir, real), short);
        x.f.tree("code/myproject", &[".git"], &[]);
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let ws = x.launch(&v, "w-left").await.unwrap();
        let name = ws.name().to_owned();
        let [git, profiles] = ["git", "profiles"].map(|d| ws.paths().data_root().join(d));
        assert!(git.exists() && profiles.exists(), "control");
        for marker in ["existsfail", "unsharefail"] {
            std::fs::write(dir.join(marker), b"").unwrap();
        }
        drop(ws);
        let deadline = Instant::now() + Duration::from_secs(60);
        while !x.launcher.unconfirmed_containers().is_empty() || x.sessions.is_live(&id_of(&name)) {
            assert!(Instant::now() < deadline, "the session was never released");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for marker in ["existsfail", "unsharefail"] {
            std::fs::remove_file(dir.join(marker)).unwrap();
        }
        assert!(!exists(&name));
        assert_gave_up(&x);
        assert!(git.exists(), "the one that cannot be removed");
        assert!(!profiles.exists(), "left: {profiles:?}");
        let log = x.oplog_text();
        let left = "a stopped session's scratch was not removed";
        assert_eq!(log.matches(left).count(), 1, "{log}");
        let next = x.launch(&v, "w-left-again").await.unwrap();
        x.stop(next).await;
    });
}

/// Asserts that a dropped workspace's stop of `x` gave up after its bounded tries: the fourth
/// one failed too, the first and then three more. A stop that was confirmed has no fourth.
fn assert_gave_up(x: &Lx) {
    let log = x.oplog_text();
    let last = |l: &str| l.contains("container stop failed") && l.contains("attempt=\"4\"");
    assert!(log.lines().any(last), "{log}");
}

/// The session id a workspace container's name carries.
fn id_of(name: &str) -> String {
    name.strip_prefix("sp-ws-").unwrap().to_owned()
}

/// A load is `infer.load` naming what the hand-off checked, written before `sandbox.launch`;
/// while the instance runs, the library refuses to remove its model, and once the instance is
/// stopped the model removes.
#[test]
fn a_load_is_audited_first_and_its_model_stays_in_use_until_the_stop() {
    use sally_core::library::{Entry, Library, LibraryError};
    rt().block_on(async {
        let x = Lx::new();
        let data = x.f.root.join("data-in-use");
        drop(common::model::handed(&data, "in-use"));
        let mut lib = Library::open(&data, 0).unwrap();
        let entry = lib.list().unwrap().pop().unwrap();
        let hand = lib.hand_off(entry.digest(), None).unwrap();
        let templates = hand.templates_digest().as_hex().to_owned();
        let model = sallyd::sandbox::VerifiedModel::handed(hand);
        let sid = x.live_session("i-load").id().as_str().to_owned();
        let from = x.events.all().len();
        let req = x.inference(model, "i-load");
        let limits = (req.context, req.cpus, req.memory.bytes());
        let i = x.launcher.launch_inference(req).await.unwrap();
        let all = x.events.all();
        let (load, launch) = (&all[from], &all[from + 1]);
        assert_eq!(load.0, "infer.load");
        assert_eq!(launch.0, "sandbox.launch");
        let debug = x.events.debug();
        assert!(
            debug[from].contains(&format!("session: Some({sid:?})")),
            "{}",
            debug[from]
        );
        assert_eq!(load.1["role"], "inference");
        assert_eq!(load.1["digest"], entry.digest().as_hex());
        assert_eq!(load.1["templates"], templates.as_str());
        assert_eq!(load.1["size"], entry.size());
        assert_eq!(load.1["format"], "gguf");
        assert_eq!(load.1["image"], test_image().as_str());
        assert_eq!(load.1["engine_commit"], sally_core::model::ENGINE_COMMIT);
        assert_eq!(load.1["context"], limits.0);
        assert_eq!(load.1["cpus"], serde_json::json!(limits.1));
        assert_eq!(load.1["memory"], limits.2);
        let e = lib.remove(entry.digest(), |_: &Entry| true).unwrap_err();
        assert!(matches!(e, LibraryError::InUse(_)), "{e:?}");
        x.launcher.stop_role(i).await.unwrap();
        assert_eq!(lib.remove(entry.digest(), |_: &Entry| true).unwrap(), entry);
    });
}

/// A library of `x`'s with one model, its row, and a hand-off of it from that same library.
fn library_model(
    x: &Lx,
    tag: &str,
) -> (
    sally_core::library::Library,
    sally_core::library::Entry,
    sallyd::sandbox::VerifiedModel,
) {
    common::model::library(&x.f.root, tag)
}

/// `infer.load` comes before anything of the launch: with its append refused, the launch is
/// refused, no podman command ran, nothing of the instance exists, and the model is free again.
#[test]
fn an_unrecorded_load_makes_nothing() {
    use sally_core::library::{Entry, LibraryError};
    let (dir, _cleanup) = scratch("load-unrecorded");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        x.live_session("i-unrec");
        let (lib, entry, model) = library_model(&x, "unrecorded");
        let before = logged(&dir);
        x.events.fail(&["infer.load"]);
        let e = x
            .launcher
            .launch_inference(x.inference(model, "i-unrec"))
            .await
            .unwrap_err();
        x.events.fail(&[]);
        assert!(matches!(e, LaunchError::Audit(_)), "{e:?}");
        assert_eq!(logged(&dir), before, "no podman command ran");
        x.assert_instance_gone("i-unrec");
        assert!(!x.events.all().iter().any(|(e, _)| e == "sandbox.launch"));
        let removed = lib.remove(entry.digest(), |_: &Entry| true);
        assert!(
            !matches!(removed, Err(LibraryError::InUse(_))),
            "{removed:?}"
        );
    });
}

/// A failed launch keeps its model in use until its container is confirmed gone: the blob
/// swapped after `create` refuses the launch, every `rm` fails meanwhile, and remove is
/// refused `model_in_use` while the container is left; once `rm` works again the retried
/// cleanup removes it and the model removes. The model slot goes the same way: held while the
/// container is left (another session is refused `model-busy`), free once the cleanup ended.
#[test]
fn a_failed_launch_keeps_its_model_in_use_until_its_container_is_gone() {
    use sally_core::library::{Entry, LibraryError};
    let (dir, _cleanup) = scratch("lease-failed");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        let (lib, entry, model) = library_model(&x, "failed");
        arm(&dir, "create", model.bind().path());
        std::fs::write(dir.join("rmfail"), b"").unwrap();
        x.live_session("i-failed");
        x.live_session("i-next");
        let e = x
            .launcher
            .launch_inference(x.inference(model, "i-failed"))
            .await
            .unwrap_err();
        let name = x.instance_name("i-failed");
        assert!(exists(&name), "the container is left: {e:?}");
        let busy = slot_probe(&x, "i-next").await;
        assert!(is_busy(&busy), "{busy:?}");
        let refused = lib.remove(entry.digest(), |_: &Entry| true).unwrap_err();
        assert!(matches!(refused, LibraryError::InUse(_)), "{refused:?}");
        std::fs::remove_file(dir.join("rmfail")).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        loop {
            match lib.remove(entry.digest(), |_: &Entry| true) {
                Ok(removed) => {
                    assert_eq!(removed, entry);
                    break;
                }
                Err(LibraryError::InUse(_)) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the cleanup never ended"
                    );
                }
                Err(other) => panic!("{other:?}"),
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert!(!exists(&name), "removable only once the container is gone");
        // The slot is freed just after `sandbox.cleaned`, which follows the lease's end.
        loop {
            match slot_probe(&x, "i-next").await {
                LaunchError::ImageMissing(_) => break,
                e if is_busy(&e) => assert!(
                    std::time::Instant::now() < deadline,
                    "the slot was never freed"
                ),
                other => panic!("{other:?}"),
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    });
}

/// A failed launch whose cleanup reaches its cap with the container left keeps its model in
/// use until its session's stop removes the container (here nothing stops the session): after
/// `sandbox.cleanup_abandoned`, remove is still refused
/// `model_in_use`. The model slot stays held too: another session's instance is refused
/// `model-busy`.
#[test]
fn an_abandoned_cleanup_keeps_its_model_in_use() {
    use sally_core::library::{Entry, LibraryError};
    use std::time::{Duration, Instant};
    let short = sallyd::sandbox::CleanupSchedule::with_pauses([Duration::from_millis(100); 9]);
    let (dir, _cleanup) = scratch("lease-abandoned");
    rt().block_on(async {
        let x = Lx::with_podman_and_cleanup(|real| logging_podman(&dir, real), short);
        let (lib, entry, model) = library_model(&x, "abandoned");
        arm(&dir, "create", model.bind().path());
        std::fs::write(dir.join("rmfail"), b"").unwrap();
        x.live_session("i-abandoned");
        x.live_session("i-next");
        let e = x
            .launcher
            .launch_inference(x.inference(model, "i-abandoned"))
            .await
            .unwrap_err();
        let deadline = Instant::now() + Duration::from_secs(300);
        while !x
            .events
            .list()
            .iter()
            .any(|e| e == "sandbox.cleanup_abandoned")
        {
            assert!(Instant::now() < deadline, "never abandoned: {e:?}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(exists(&x.instance_name("i-abandoned")));
        let busy = slot_probe(&x, "i-next").await;
        assert!(is_busy(&busy), "{busy:?}");
        let refused = lib.remove(entry.digest(), |_: &Entry| true).unwrap_err();
        assert!(matches!(refused, LibraryError::InUse(_)), "{refused:?}");
        std::fs::remove_file(dir.join("rmfail")).unwrap();
    });
}

/// The refusal of a bundled image for its contract label: `e` and the last entry name `role` and
/// say that the label `is` what it is.
fn assert_image_mismatch(x: &Lx, e: &LaunchError, role: &str, is: &str) {
    assert!(matches!(e, LaunchError::ImageMismatch { .. }), "{e:?}");
    let want = format!("label sallyport.contract is {is}, and");
    assert!(e.to_string().contains(&want), "{e}");
    let (event, args, _) = last(x);
    assert_eq!(event, "sandbox.refuse");
    assert_eq!(args["role"], role);
    assert_eq!(args["reason"], "image-mismatch");
}

/// The `create` calls the wrapper of `dir` has seen.
fn creates(dir: &Path) -> usize {
    verbs(dir).iter().filter(|v| *v == "create").count()
}

/// RT-SUP-08: a bundled image of another contract number, higher or lower, and one with no label,
/// is refused `image-mismatch` for every role before anything is created. The first one has another
/// engine commit too: as an inference image it is refused for its contract first. Controls: the
/// same harness and instance launch with the right labels, and the refusals freed their claims.
#[test]
fn rt_sup_08_a_bundled_image_of_another_contract_is_refused_for_every_role() {
    let (dir, _cleanup) = scratch("contract");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        let other = sally_core::image_contract::IMAGE_CONTRACT + 1;
        let both = format!(
            "LABEL sallyport.contract={other}\nLABEL sallyport.engine-commit={}\n",
            "0".repeat(40)
        );
        // An image built before the last raise, and so without the fix that it stands for.
        let older = sally_core::image_contract::IMAGE_CONTRACT - 1;
        let old = image_with(&format!("LABEL sallyport.contract={older}\n"));
        let bad = [
            (image_with(&both), other.to_string()),
            (old, older.to_string()),
            (image_without_labels(), "missing".to_owned()),
        ];
        let v = x.f.load("");
        let live = x.launch(&v, "contract").await.expect("control: launches");
        let before = creates(&dir);
        assert!(before > 0, "control: a launch's create is logged");
        let from = x.events.all().len();
        for (image, is) in &bad {
            let mut ws = x.request(&v, "contract-ws");
            ws.default_image = Some(image.clone());
            let e = x.launcher.launch_workspace(ws).await.unwrap_err();
            assert_image_mismatch(&x, &e, "workspace", is);
            assert!(!x.paths("contract-ws").socket_root().exists());

            let mut h = x.harness(&v, "contract");
            h.default_image = Some(image.clone());
            let e = x.launcher.launch_harness(h).await.unwrap_err();
            assert_image_mismatch(&x, &e, "harness", is);

            let mut i = x.inference(x.model(), "contract");
            i.image = as_engine(image.clone());
            let e = x.launcher.launch_inference(i).await.unwrap_err();
            assert_image_mismatch(&x, &e, "inference", is);
        }
        assert_eq!(creates(&dir), before, "no create for a refused image");
        // One entry for each refusal: no launch was announced and nothing was left to clean.
        let events: Vec<String> = x.events.all().into_iter().map(|(e, _)| e).collect();
        let wrote = events[from..].iter().filter(|e| *e != "infer.load");
        let wrote: Vec<&String> = wrote.collect();
        assert_eq!(wrote, ["sandbox.refuse"; 9], "{events:?}");
        let harness = x.launcher.launch_harness(x.harness(&v, "contract"));
        let harness = harness.await.expect("control: the harness launches");
        let engine = x.inference(x.model(), "contract");
        let engine = x.launcher.launch_inference(engine).await;
        let engine = engine.expect("control: the instance launches");
        x.launcher.stop_role(engine).await.unwrap();
        x.launcher.stop_role(harness).await.unwrap();
        x.stop(live).await;
    });
}

/// RT-SUP-08: a manifest that names an image by a digest of `images.lock`, here the one of its
/// inference entry, gets the same check; one that the lock does not name needs no label, since it
/// brings its own entry, but the label of another number refuses it all the same: that is a
/// bundled image of before the last `make images-install`, still in the store. The launchers
/// differ in their lock only. (That each of the four entries counts is a unit test's.)
#[test]
fn rt_sup_08_a_manifest_that_names_a_bundled_digest_is_checked_like_the_default() {
    let (dir, _cleanup) = scratch("contract-named");
    let named = image_without_labels();
    let manifests = |image: &ImageRef| {
        (
            format!("runtime:\n  image: {}\n", image.as_str()),
            format!("harness:\n  image: {}\n", image.as_str()),
        )
    };
    let (ws, h) = manifests(&named);
    rt().block_on(async {
        {
            let x = Lx::with_podman(|real| logging_podman(&dir, real));
            let r = x.launch(&x.f.load(&ws), "named").await;
            let r = r.expect("control: an image outside the lock needs no label");
            let harness = x.harness(&x.f.load(&h), "named");
            let harness = x.launcher.launch_harness(harness).await;
            let harness = harness.expect("control: nor does a harness image outside the lock");
            x.launcher.stop_role(harness).await.unwrap();

            let older = sally_core::image_contract::IMAGE_CONTRACT - 1;
            let (old_ws, old_h) =
                manifests(&image_with(&format!("LABEL sallyport.contract={older}\n")));
            let before = creates(&dir);
            assert!(before > 0, "control: a launch's create is logged");
            let e = x.launch(&x.f.load(&old_ws), "old-ws").await.unwrap_err();
            assert_image_mismatch(&x, &e, "workspace", &older.to_string());
            let harness = x.harness(&x.f.load(&old_h), "named");
            let e = x.launcher.launch_harness(harness).await.unwrap_err();
            assert_image_mismatch(&x, &e, "harness", &older.to_string());
            assert_eq!(creates(&dir), before, "no create for an old bundled image");
            x.stop(r).await;
        }
        // Another role's entry: the digest is what counts.
        let lock = Bundled {
            inference: Some(named.clone()),
            ..Bundled::default()
        };
        let x = Lx::with_podman_and_lock(|real| logging_podman(&dir, real), lock);
        let before = creates(&dir);
        let e = x.launch(&x.f.load(&ws), "named-ws").await.unwrap_err();
        assert_image_mismatch(&x, &e, "workspace", "missing");
        x.live_session("named-h");
        let harness = x.harness(&x.f.load(&h), "named-h");
        let e = x.launcher.launch_harness(harness).await.unwrap_err();
        assert_image_mismatch(&x, &e, "harness", "missing");
        assert_eq!(creates(&dir), before, "no create for a refused image");
    });
}

/// Every role checks its image before it makes anything: absent, it is refused
/// `digest-mismatch`, no directory of that launch exists and no `create` ran.
#[test]
fn an_absent_image_is_refused_for_every_role_before_anything_is_made() {
    let (dir, _cleanup) = scratch("absent");
    rt().block_on(async {
        let x = Lx::with_podman(|real| logging_podman(&dir, real));
        let creates = || {
            logged(&dir)
                .lines()
                .filter(|l| l.split(' ').any(|w| w == "create"))
                .count()
        };
        let mut ws = x.request(&x.f.load(""), "absent-ws");
        ws.default_image = Some(absent_image());
        let e = x.launcher.launch_workspace(ws).await.unwrap_err();
        assert!(matches!(e, LaunchError::ImageMissing(_)), "{e:?}");
        assert_eq!(last(&x).1["reason"], "digest-mismatch");
        assert!(!x.paths("absent-ws").socket_root().exists());
        assert_eq!(creates(), 0);

        let v = x.f.load("");
        let live = x.launch(&v, "absent-h").await.unwrap();
        let before = creates();
        let mut h = x.harness(&v, "absent-h");
        h.default_image = Some(absent_image());
        let e = x.launcher.launch_harness(h).await.unwrap_err();
        assert!(matches!(e, LaunchError::ImageMissing(_)), "{e:?}");
        assert_eq!(last(&x).1["reason"], "digest-mismatch");
        assert_eq!(last(&x).1["role"], "harness");
        assert_eq!(creates(), before);
        // The refusal freed the claim: the harness launches with its image.
        let ok = x
            .launcher
            .launch_harness(x.harness(&v, "absent-h"))
            .await
            .unwrap();
        x.launcher.stop_role(ok).await.unwrap();
        x.stop(live).await;

        let before = creates();
        x.live_session("absent-i");
        let e = slot_probe(&x, "absent-i").await;
        assert!(matches!(e, LaunchError::ImageMissing(_)), "{e:?}");
        assert_eq!(last(&x).1["reason"], "digest-mismatch");
        assert_eq!(last(&x).1["role"], "inference");
        x.assert_instance_gone("absent-i");
        assert_eq!(creates(), before);
        // The refusal freed the model slot: a second try is not `model-busy`.
        let e = slot_probe(&x, "absent-i").await;
        assert!(matches!(e, LaunchError::ImageMissing(_)), "{e:?}");
    });
}
