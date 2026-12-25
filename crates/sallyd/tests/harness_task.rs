//! A harness's task on its way into its container, in containers: which podman is given it, what
//! the harness reads, where its text is not, and a podman that loses it.
//!
//! The harness is the test image, whose command idles. What a create may name as a task is in
//! `rpc/control_engine_tests.rs`, the longest one through a create in `tests/control`, the argv's
//! rule in `tests/argv.rs`, the config's in `sandbox/oci/tests.rs`. The fixture is
//! `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use sallyd::sandbox::LaunchError;

mod common;
use common::container::*;
use common::served::within;
use common::{TASK_TEXT, sha256_of};

/// A word of [`TASK_TEXT`] that no escaping changes and nothing else in these tests holds.
const WORD: &str = "pears";

/// A podman that writes a line for each call to `<at>/calls`: `task` or `-` for whether the call's
/// environment has the task's variable, the verb, and the container's `--name` or `-`. While
/// `<at>/lose` exists it drops the variable. Then the real one.
fn watching_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nv=; n=-; skip=; has=-\nfor a; do\n\
             case \"$skip\" in name) n=$a; skip=; continue ;; 1) skip=; continue ;; esac\n\
             case \"$a\" in --name) skip=name ;; --*) [ -z \"$v\" ] && skip=1 ;; \
             *) [ -z \"$v\" ] && v=$a ;; esac\n\
             done\n\
             [ -n \"${{SALLY_TASK+x}}\" ] && has=task\n\
             echo \"$has $v $n\" >>'{at}/calls'\n\
             [ -e '{at}/lose' ] && unset SALLY_TASK\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// A folder for a [`watching_podman`]'s files, removed with the guard.
fn podman_files(tag: &str) -> (PathBuf, RemoveOnDrop) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("harness-task-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    (dir.clone(), RemoveOnDrop(dir))
}

/// The calls so far.
fn calls(dir: &Path) -> Vec<String> {
    let all = std::fs::read_to_string(dir.join("calls")).unwrap();
    all.lines().map(str::to_owned).collect()
}

/// The text of the task is in no entry and no oplog line so far.
fn assert_unsaid(x: &Lx) {
    for (event, args) in x.events.all() {
        assert!(!args.to_string().contains(WORD), "{event}: {args}");
    }
    let log = x.oplog_text();
    assert!(!log.contains(WORD), "{log}");
}

/// RT-SUP-01: a harness reads its session's task, byte for byte, and one podman alone has it, the
/// harness's own `create`: not its mount probe's, which comes first and so makes podman's pause
/// process where there is none, nor any other call. The text is in no argument that podman keeps
/// for the container, in no entry and in no oplog line. Control: in-test, the text is in the
/// container's own environment, where the same search finds it.
#[test]
fn rt_sup_01_a_harnesss_task_reaches_its_container_and_one_podman_alone() {
    assert!(TASK_TEXT.contains(WORD));
    let (dir, _cleanup) = podman_files("reaches");
    rt().block_on(async {
        let x = Lx::with_podman(|real| watching_podman(&dir, real));
        let paths = x.live_session("task");
        let sid = paths.id().as_str();
        let h = x.launcher.launch_harness(x.harness(&x.f.load(""), "task"));
        let h = h.await.unwrap();
        let (code, out) = within(h.name(), "printf %s \"$SALLY_TASK\" | sha256sum").await;
        let sha = sha256_of(TASK_TEXT);
        assert_eq!((code, out.split(' ').next()), (0, Some(&*sha)));

        let calls = calls(&dir);
        let given: Vec<&String> = calls.iter().filter(|c| c.starts_with("task ")).collect();
        assert_eq!(given, [&format!("task create sp-h-{sid}")], "{calls:#?}");
        let at = |call: String| calls.iter().position(|c| *c == call).unwrap();
        let probe = at(format!("- create sp-probe-h-{sid}"));
        assert!(probe < at(format!("task create sp-h-{sid}")), "{calls:#?}");

        let shown = |format: &str| {
            let args = ["inspect", "--format", format, h.container()];
            let args = args.map(str::to_owned);
            async { x.hermetic(&{ args }).await }
        };
        assert!(shown("{{.Config.Env}}").await.contains(WORD), "control");
        let kept = shown("{{.Config.CreateCommand}}").await;
        assert!(
            kept.contains("SALLY_TASK") && !kept.contains(WORD),
            "{kept}"
        );
        assert_unsaid(&x);
        x.launcher.stop_role(h).await.unwrap();
        assert_unsaid(&x);
    });
}

/// RT-SUP-04: a podman that loses the task makes a container without it and says nothing. The
/// harness is refused `config-mismatch`, never started, and the refusal names the variable alone.
/// Control: in-test, first, the same podman, losing nothing, starts it.
#[test]
fn rt_sup_04_a_harness_whose_task_podman_lost_is_refused() {
    let (dir, _cleanup) = podman_files("lost");
    rt().block_on(async {
        let x = Lx::with_podman(|real| watching_podman(&dir, real));
        let v = x.f.load("");
        x.live_session("kept");
        let h = x.launcher.launch_harness(x.harness(&v, "kept")).await;
        x.launcher.stop_role(h.expect("control")).await.unwrap();
        let starts = |calls: &[String]| calls.iter().filter(|c| *c == "- start -").count();
        assert_eq!(starts(&calls(&dir)), 1, "control");

        std::fs::write(dir.join("lose"), b"").unwrap();
        let paths = x.live_session("lost");
        let e = x.launcher.launch_harness(x.harness(&v, "lost")).await;
        let e = e.unwrap_err();
        assert!(matches!(&e, LaunchError::ConfigMismatch(_)), "{e:?}");
        let said = x.events.args("sandbox.config_mismatch").unwrap();
        let detail = said["detail"].as_str().unwrap();
        assert!(detail.contains("process.env.SALLY_TASK"), "{said}");
        assert_eq!(starts(&calls(&dir)), 1, "started");
        assert!(!exists(&format!("sp-h-{}", paths.id().as_str())));
        assert!(!format!("{e} {e:?}").contains(WORD), "{e:?}");
        assert_unsaid(&x);
    });
}
