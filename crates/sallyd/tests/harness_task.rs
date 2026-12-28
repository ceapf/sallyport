//! A harness's task in its container: what podman keeps of it, which processes have it, and a
//! podman that loses it.
//!
//! The harness is the test image, whose command idles. What a create may name as a task is in
//! `rpc/control_engine_tests.rs`, the longest one through a create in `tests/control`, the argv's
//! rule in `tests/argv.rs`, which podman call is given it in `tests/oci.rs`, the config's rule in
//! `sandbox/oci/tests.rs`. The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sallyd::sandbox::{LaunchError, Task};

mod common;
use common::container::*;

/// A word of every task here that no escaping changes and nothing else in these tests holds.
const WORD: &str = "pears";

/// A podman that writes each call's `$*` as a line of `<at>/calls`, and drops the task's variable
/// while `<at>/lose` exists. Then the real one.
fn losing_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\necho \"$*\" >>'{at}/calls'\n\
             [ -e '{at}/lose' ] && unset SALLY_TASK\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// How many containers were started so far.
fn starts(dir: &Path) -> usize {
    let calls = std::fs::read_to_string(dir.join("calls")).unwrap();
    calls.lines().filter(|c| c.contains(" start ")).count()
}

/// The text of the task is in no entry and no oplog line so far.
fn assert_unsaid(x: &Lx) {
    for (event, args) in x.events.all() {
        assert!(!args.to_string().contains(WORD), "{event}: {args}");
    }
    let log = x.oplog_text();
    assert!(!log.contains(WORD), "{log}");
}

/// A process of the host whose environment could be read.
struct Seen {
    pid: u32,
    /// Its pid namespace, read beside the environment: a pid can be another process's later.
    space: PathBuf,
    /// Whether its environment holds the text searched for.
    holds: bool,
}

/// Every process whose environment and pid namespace can be read. Other users' cannot, and one
/// whose environment is empty (one that has ended, too) counts as not read.
fn processes(text: &str) -> Vec<Seen> {
    let see = |pid: u32| {
        let env = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
        let space = std::fs::read_link(format!("/proc/{pid}/ns/pid")).ok()?;
        let holds = env.windows(text.len()).any(|w| w == text.as_bytes());
        (!env.is_empty()).then_some(Seen { pid, space, holds })
    };
    let pids = std::fs::read_dir("/proc").unwrap();
    let pids = pids.filter_map(|p| p.unwrap().file_name().to_str()?.parse::<u32>().ok());
    pids.filter_map(see).collect()
}

/// The processes of `seen` that hold the text and are not in the pid namespace `own`.
fn outside(seen: &[Seen], own: &Path) -> Vec<u32> {
    let out = seen.iter().filter(|s| s.holds && s.space != own);
    out.map(|s| s.pid).collect()
}

/// RT-SUP-01: a harness has its session's task once, byte for byte. Podman keeps no argument with
/// it, it is in no entry and no oplog line, and no process outside the container has it in its
/// environment. That last clause is what was seen after this launch, with a pause process there
/// before it: that one podman call alone has the task is held by `rt_sup_04_the_harness_launch_…`
/// in `tests/oci.rs`. Control: in-test, the same search finds the task in the container's own
/// processes and in one outside it that was given it, and it read podman's pause process; the
/// launch's and the stop's entries are there when the entries are searched, and a line of the
/// same oplog that holds the task is found by the same search.
#[test]
fn rt_sup_01_a_harnesss_task_is_kept_by_its_container_alone() {
    rt().block_on(async {
        let x = Lx::new();
        x.live_session("task");
        let text = format!("{WORD} of {}\nA=\"b\" 'c' \u{e9}", x.scope);
        let mut req = x.harness(&x.f.load(""), "task");
        req.task = Task::parse(&text).unwrap();
        let h = x.launcher.launch_harness(req).await.unwrap();

        let shown = |format: &str| {
            let args = ["inspect", "--format", format, h.container()].map(str::to_owned);
            let x = &x;
            async move {
                let list = x.hermetic(&args).await;
                serde_json::from_str::<Vec<String>>(&list).unwrap()
            }
        };
        let env = shown("{{json .Config.Env}}").await;
        let given = env.iter().filter_map(|v| v.strip_prefix("SALLY_TASK="));
        assert_eq!(given.collect::<Vec<_>>(), [&text]);
        let kept = shown("{{json .Config.CreateCommand}}").await;
        assert!(kept.iter().any(|a| a == "SALLY_TASK"), "control: {kept:?}");
        assert!(!kept.iter().any(|a| a.contains(WORD)), "{kept:?}");

        let pause = std::env::var("XDG_RUNTIME_DIR").unwrap() + "/libpod/tmp/pause.pid";
        let pause: u32 = std::fs::read_to_string(pause)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let seen = processes(&text);
        let of = |pid: u32| seen.iter().find(|s| s.pid == pid);
        assert!(of(pause).is_some(), "control: the pause process {pause}");
        let init = of(h.init_pid()).expect("control: the container's init");
        assert!(init.holds, "control: the container's init has the task");
        let named = |pid: u32| {
            let line = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            (pid, String::from_utf8_lossy(&line).into_owned())
        };
        let others = outside(&seen, &init.space).into_iter().map(named);
        let others: Vec<(u32, String)> = others.collect();
        assert!(others.is_empty(), "outside the container: {others:?}");

        let mut other = std::process::Command::new("sleep");
        let mut other = other.arg("60").env("SALLY_TASK", &text).spawn().unwrap();
        // Its environment reads empty until the kernel has set up its program, which can be later
        // than the spawn's return.
        let env = format!("/proc/{}/environ", other.id());
        let limit = Instant::now() + Duration::from_secs(10);
        while std::fs::read(&env).unwrap().is_empty() && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(10));
        }
        let with_other = outside(&processes(&text), &init.space);
        other.kill().unwrap();
        other.wait().unwrap();
        assert_eq!(with_other, [other.id()], "control: one outside with it");

        let told = |event: &str| x.events.args(event).is_some();
        assert!(told("sandbox.launch"), "control: the launch's entry");
        assert_unsaid(&x);
        x.launcher.stop_role(h).await.unwrap();
        assert!(told("sandbox.stop"), "control: the stop's entry");
        assert_unsaid(&x);
        // A launch and stop that go well log nothing, so the log searched above can be empty: the
        // same search finds the task once a line of the same log holds it.
        x.oplog.info("test", "control", &[("task", text.as_str())]);
        let log = x.oplog_text();
        assert!(
            log.contains(WORD),
            "control: the oplog is what is searched: {log}"
        );
    });
}

/// RT-SUP-04: a podman that loses the task makes a container without it and says nothing. The
/// harness is refused `config-mismatch`, never started, and the refusal names the variable alone.
/// Control: in-test, first, the same podman, losing nothing, starts it.
#[test]
fn rt_sup_04_a_harness_whose_task_podman_lost_is_refused() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let dir = dir.join(format!("harness-task-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = RemoveOnDrop(dir.clone());
    rt().block_on(async {
        let x = Lx::with_podman(|real| losing_podman(&dir, real));
        let v = x.f.load("");
        x.live_session("kept");
        let h = x.launcher.launch_harness(x.harness(&v, "kept")).await;
        x.launcher.stop_role(h.expect("control")).await.unwrap();
        assert_eq!(starts(&dir), 1, "control");

        std::fs::write(dir.join("lose"), b"").unwrap();
        let paths = x.live_session("lost");
        let e = x.launcher.launch_harness(x.harness(&v, "lost")).await;
        let e = e.unwrap_err();
        assert!(matches!(&e, LaunchError::ConfigMismatch(_)), "{e:?}");
        let said = x.events.args("sandbox.config_mismatch").unwrap();
        let detail = said["detail"].as_str().unwrap();
        assert!(detail.contains("process.env.SALLY_TASK"), "{said}");
        assert_eq!(starts(&dir), 1, "started");
        assert!(!exists(&format!("sp-h-{}", paths.id().as_str())));
        assert!(!format!("{e} {e:?}").contains(WORD), "{e:?}");
        assert_unsaid(&x);
    });
}
