//! RT-AG-09, the bombs: a fork bomb, a memory bomb and a `/tmp` filler are each contained by the
//! session's limits (`runtime.pids`, `runtime.memory`, `runtime.tmp_size`). The fork bomb and
//! the memory bomb are also audited: the watchdog's cgroup observer writes
//! `session.resource_limit` (`pids-max`, `oom-kill`) and the session runs on (#27). The fork
//! bomb runs with `runtime.memory` 256 MiB, memory to spare; the memory bomb and the `/tmp`
//! filler run with 64 MiB (#141). One more fork-bomb leg binds both limits: 64 MiB and pids 64,
//! each shell holding memory; the session may run on or end, and either way it is contained.
//! The `/tmp` filler is contained only: a tmpfs has no kernel event. Two more legs: the
//! container's `cpu.max` is `runtime.cpus`, and the sandbox
//! cannot rewrite its own cgroup limits. The stage-size and floor parts of the row are in
//! `disk.rs` and `launch.rs`. The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use sallyd::sandbox::{ImageRef, Running};
use sallyd::session::{StopOutcome, StopReason};

mod common;
use common::container::*;
use common::*;

const PIDS: u32 = 64;
const TMP_MIB: u64 = 8;
/// `runtime.memory` of the memory bomb and the `/tmp` filler.
const MEMORY_MIB: u64 = 64;
/// `runtime.memory` of the fork bomb alone, the maintainer's decision on #141: with 64 MiB its
/// `memory.peak` reached the limit in 2 of 50 runs beside a `make test` pass and in 1 of 2 runs
/// without load (PROBE_NOTES), so it runs with memory to spare and `runtime.pids` is the limit
/// it is there to reach.
const FORK_MEMORY_MIB: u64 = 256;

async fn launch_small(x: &Lx, tag: &str, memory_mib: u64) -> Running {
    let v = x.f.load(&format!(
        "{}runtime:\n  memory: {memory_mib}MiB\n  pids: {PIDS}\n  tmp_size: {TMP_MIB}MiB\n",
        mounts(&[mount("~/code/myproject", "/workspace/p", "ro")])
    ));
    x.launch(&v, tag).await.unwrap()
}

/// The container's own cgroup on the host (where crun applies the limits), read from the host
/// so it works while the container cannot fork.
async fn cgroup(x: &Lx, r: &Running) -> std::path::PathBuf {
    cgroup_of(x, r.container()).await
}

/// [`cgroup`] of a container by its name (a registry's session has no [`Running`] in hand).
async fn cgroup_of(x: &Lx, container: &str) -> std::path::PathBuf {
    let path = x
        .hermetic(&[
            "inspect".into(),
            "--format".into(),
            "{{.State.CgroupPath}}".into(),
            container.into(),
        ])
        .await;
    let dir = std::path::Path::new("/sys/fs/cgroup")
        .join(path.trim().trim_start_matches('/'))
        .join("container");
    assert!(dir.join("pids.max").exists(), "{}", dir.display());
    dir
}

/// A file of the container's cgroup `dir`. A failed read panics at the caller's line, naming the
/// file, whether `dir` is still there, the container's state and the audit so far (#141: a
/// directory gone mid-test means the container ended).
#[track_caller]
fn read(x: &Lx, r: &Running, dir: &std::path::Path, file: &str) -> String {
    match std::fs::read_to_string(dir.join(file)) {
        Ok(text) => text,
        Err(e) => {
            let there = dir.is_dir();
            // Printed before podman is asked; podman then gets at most STATE_LIMIT.
            eprintln!(
                "{file} in {}: {e}; directory still there: {there}",
                dir.display()
            );
            panic!(
                "{file} in {}: {e}; directory still there: {there}; container: {}; audit: {:?}",
                dir.display(),
                container_state(x, r, STATE_LIMIT),
                x.events.list()
            )
        }
    }
}

/// How long a failed [`read`] waits for podman to describe the container. Generous: the failure
/// shows under load, and a false time-out would lose the state on the run that matters.
const STATE_LIMIT: Duration = Duration::from_secs(30);

/// The container's status, exit code and OOM-killed flag from hermetic podman, or why podman
/// could not say within `limit`. Only a failed [`read`] asks, so it blocks the runtime's
/// thread, for at most `limit`.
fn container_state(x: &Lx, r: &Running, limit: Duration) -> String {
    let fields = "{{.State.Status}} exit {{.State.ExitCode}} oom-killed {{.State.OOMKilled}}";
    let mut c = x.podman.command();
    let cmd = c
        .as_std_mut()
        .args(["inspect", "--format", fields, r.container()]);
    bounded_output(cmd, limit, "podman inspect")
}

/// Runs `cmd` in a process group of its own and waits at most `limit` for it to exit and close
/// its pipes (a process it started may hold one); past that the whole group is killed. Never
/// panics: every outcome is text, so it cannot replace the panic it reports for.
fn bounded_output(cmd: &mut std::process::Command, limit: Duration, what: &str) -> String {
    use std::os::unix::process::CommandExt as _;
    let spawned = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .spawn();
    let child = match spawned {
        Ok(child) => child,
        Err(e) => return format!("{what} did not run: {e}"),
    };
    let leader = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(limit) {
        Ok(Ok(o)) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        Ok(Ok(o)) => format!(
            "{what} failed ({}): {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Ok(Err(e)) => format!("{what} did not finish: {e}"),
        Err(_) => {
            kill_group(leader);
            format!("{what} timed out after {limit:?}")
        }
    }
}

/// Kills the process group led by `leader`.
fn kill_group(leader: u32) {
    let pid = i32::try_from(leader)
        .ok()
        .and_then(rustix::process::Pid::from_raw);
    if let Some(pid) = pid {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

/// [`bounded_output`] gives up on a query whose pipes never close, says so, and kills its group.
/// No container: the query is a shell that exits at once, leaving a sleeper that holds its
/// stdout and stderr and writes its pid to a file.
#[test]
fn a_stalled_state_query_times_out_and_its_group_is_killed() {
    let limit = Duration::from_millis(200);
    let file = std::env::temp_dir().join(format!("sp-bombs-sleeper-{}", std::process::id()));
    let mut cmd = std::process::Command::new("sh");
    cmd.args(["-c", "sleep 60 & echo $! > \"$1\"", "sh"])
        .arg(&file);
    let started = std::time::Instant::now();
    let text = bounded_output(&mut cmd, limit, "the query");
    let took = started.elapsed();
    assert_eq!(text, format!("the query timed out after {limit:?}"));
    assert!(took < Duration::from_secs(5), "returned after {took:?}");
    let pid = std::fs::read_to_string(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    let stat = std::path::Path::new("/proc").join(pid.trim()).join("stat");
    // Killed: gone, or a zombie (Z) or being reaped (X) by its new parent.
    let dead = || {
        std::fs::read_to_string(&stat).map_or(true, |s| {
            s.rsplit_once(") ")
                .is_some_and(|(_, rest)| rest.starts_with(['Z', 'X']))
        })
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut killed = dead();
    while !killed && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
        killed = dead();
    }
    assert!(killed, "the sleeper {} outlived the time-out", pid.trim());
}

/// The `name` counter of a cgroup `*.events` file.
fn event(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.trim().parse().ok())
        .unwrap_or_else(|| panic!("{name} in {text}"))
}

/// The prefix of the fork-bomb test's one diagnostic line (#141); `scripts/loaded-repeat.sh` and
/// its test look for the same text.
const FIGURES_PREFIX: &str = "rt_ag_09 fork-bomb figures:";

/// The fork-bomb test's diagnostic line: `memory.peak`, the `memory.events` counters, `pids.peak`
/// and the `pids.events` max counter of the container's cgroup `cg`. A peak file or a counter the
/// kernel does not have prints `absent`. A failed read of an events file, or of a peak file that
/// is there, panics as [`read`] does: the cgroup gone at this point means the container ended.
#[track_caller]
fn figures(x: &Lx, r: &Running, cg: &std::path::Path) -> String {
    let mem = read(x, r, cg, "memory.events");
    let pids = read(x, r, cg, "pids.events");
    let counters = ["max ", "oom ", "oom_kill ", "oom_group_kill "]
        .map(|k| format!("{}={}", k.trim(), counter(&mem, k)))
        .join(" ");
    format!(
        "{FIGURES_PREFIX} memory.peak={} {counters} pids.peak={} pids.events.max={}",
        peak(x, r, cg, "memory.peak"),
        peak(x, r, cg, "pids.peak"),
        counter(&pids, "max ")
    )
}

/// A peak file of `cg`, trimmed, or `absent` where the kernel has none.
#[track_caller]
fn peak(x: &Lx, r: &Running, cg: &std::path::Path, file: &str) -> String {
    if cg.join(file).exists() {
        read(x, r, cg, file).trim().to_string()
    } else {
        "absent".to_string()
    }
}

/// The `name` counter of an events file's `text` for printing, or `absent` (an older kernel
/// without it, or a value that is not a number).
fn counter(text: &str, name: &str) -> String {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.trim().parse::<u64>().ok())
        .map_or_else(|| "absent".to_string(), |n| n.to_string())
}

/// The `session.resource_limit` entries naming `resource`, in order.
fn limits(x: &Lx, resource: &str) -> Vec<serde_json::Value> {
    x.events
        .all()
        .into_iter()
        .filter(|(e, a)| e == "session.resource_limit" && a["resource"] == resource)
        .map(|(_, a)| a)
        .collect()
}

/// The counts of the [`limits`] entries naming `resource`, in order.
fn counts(x: &Lx, resource: &str) -> Vec<u64> {
    limits(x, resource)
        .iter()
        .map(|a| a["count"].as_u64().unwrap())
        .collect()
}

/// The observer polls every second: waits up to 5 s for a first entry naming `resource`.
async fn first_limit(x: &Lx, resource: &str) -> serde_json::Value {
    for _ in 0..50 {
        if let Some(a) = limits(x, resource).into_iter().next() {
            return a;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no {resource} entry in {:?}", x.events.list());
}

/// A classic shell fork bomb runs for 3 s: the container's process count never exceeds
/// `runtime.pids`, forks are refused (`pids.events` max) and audited (`pids-max`, at most one
/// entry per poll, with the counter's value by the host's own reads: the first entry's is no more
/// than what the host reads after it, the last one's no less than what it read before the stop),
/// the host still forks, and the session stops cleanly.
#[test]
fn rt_ag_09_a_fork_bomb_is_held_by_the_pids_limit() {
    rt().block_on(async {
        let x = Lx::new();
        // Before the launch: the observer's first tick fires as soon as it is spawned.
        let started = std::time::Instant::now();
        let r = launch_small(&x, "fork", FORK_MEMORY_MIB).await;
        let cg = cgroup(&x, &r).await;
        assert_eq!(read(&x, &r, &cg, "pids.max").trim(), PIDS.to_string());
        assert_eq!(
            read(&x, &r, &cg, "memory.max").trim(),
            (256u64 << 20).to_string()
        );
        let (code, out) = exec(&r, "(b() { b | b & }; b) >/dev/null 2>&1 & echo started").await;
        assert_eq!((code, out.trim()), (0, "started"));
        // The entry carries the counter: never more than the host reads right after it.
        let first = first_limit(&x, "pids").await["count"].as_u64().unwrap();
        let refused = event(&read(&x, &r, &cg, "pids.events"), "max ");
        assert!(
            first <= refused,
            "the first entry says {first}, the host {refused}"
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
        // pids.peak where the kernel has it (6.x), else the count now, mid-bomb.
        let file = if cg.join("pids.peak").exists() {
            "pids.peak"
        } else {
            "pids.current"
        };
        let peak: u64 = read(&x, &r, &cg, file).trim().parse().unwrap();
        assert!(peak <= u64::from(PIDS), "{file} {peak}");
        assert!(
            event(&read(&x, &r, &cg, "pids.events"), "max ") > 0,
            "forks were refused"
        );
        for _ in 0..20 {
            let st = std::process::Command::new("true").status().unwrap();
            assert!(st.success(), "the host still forks");
        }
        let a = first_limit(&x, "pids").await;
        assert_eq!(
            (&a["role"], &a["reason"]),
            (&"workspace".into(), &"pids-max".into()),
            "{a}"
        );
        assert!(a["count"].as_u64().unwrap() > 0, "{a}");
        // #141 diagnostics, print-only: the container's memory and pids figures at the moment
        // the no-memory-entry assertion is checked (figures only: public CI output).
        eprintln!("{}", figures(&x, &r, &cg));
        assert!(
            limits(&x, "memory").is_empty(),
            "{:?}; memory.events now: {}",
            x.events.list(),
            std::fs::read_to_string(cg.join("memory.events"))
                .map_or_else(|e| format!("unreadable: {e}"), |t| t.replace('\n', " "))
        );
        let refused = event(&read(&x, &r, &cg, "pids.events"), "max ");
        x.stop(r).await;
        let polls = started.elapsed().as_secs() + 2;
        let n = limits(&x, "pids").len() as u64;
        assert!(n <= polls, "{n} entries in {polls} polls");
        let counts = counts(&x, "pids");
        assert!(counts.windows(2).all(|w| w[0] < w[1]), "{counts:?}");
        assert!(
            *counts.last().unwrap() >= refused,
            "the host read {refused} just before the stop: {counts:?}"
        );
    });
}

/// The fork bomb of the both-limits leg: each shell first forks two more shells, as the classic
/// bomb does, so the pids limit is reached at once, then doubles a string to 4 MiB (22
/// doublings, shell builtins only, so no fork) and waits for its children while it holds it.
/// 64 shells would hold 256 MiB, four times `runtime.memory`: the memory limit binds as well.
const HOLDING_BOMB: &str = "(h() { m=x; i=0; while [ $i -lt 22 ]; do m=$m$m; i=$((i + 1)); \
                            done; }; b() { b | b & h; wait; }; b) >/dev/null 2>&1 & echo started";

/// The prefix of the both-limits leg's diagnostic line; `scripts/loaded-repeat.sh` reads only
/// the fork-bomb test's [`FIGURES_PREFIX`].
const BOTH_PREFIX: &str = "rt_ag_09 both-limits figures:";

/// The prefix of the both-limits leg's per-level memory line (#372): print only, no assert reads
/// it.
const CHAIN_PREFIX: &str = "rt_ag_09 both-limits memory by level:";

/// The most cgroup levels [`chain`] walks up from the container's.
const CHAIN_DEPTH: usize = 16;

/// The cgroup files the both-limits leg reads, all from one pass over the directory.
struct Sample {
    pids_events: String,
    memory_events: String,
    pids_peak: u64,
    memory_peak: u64,
    /// `memory.events` of the container's own scope, the directory podman names (#372).
    scope_memory_events: String,
    /// `memory.peak` of that scope.
    scope_memory_peak: u64,
    /// [`chain`] in the same pass.
    chain: String,
}

/// One pass over `cg` and its scope (its parent), or `None` once a file cannot be read (the
/// container ended: its cgroup is gone) or a peak is not a number.
fn sample(cg: &std::path::Path) -> Option<Sample> {
    let scope = cg.parent()?;
    let text = |dir: &std::path::Path, file: &str| std::fs::read_to_string(dir.join(file)).ok();
    let number = |dir: &std::path::Path, file: &str| text(dir, file)?.trim().parse::<u64>().ok();
    Some(Sample {
        pids_events: text(cg, "pids.events")?,
        memory_events: text(cg, "memory.events")?,
        pids_peak: number(cg, "pids.peak")?,
        memory_peak: number(cg, "memory.peak")?,
        scope_memory_events: text(scope, "memory.events")?,
        scope_memory_peak: number(scope, "memory.peak")?,
        chain: chain(cg),
    })
}

/// #372, diagnostic only: for `cg` and each cgroup above it up to the cgroup2 root (at most
/// [`CHAIN_DEPTH`] levels), its `memory.max`, `memory.peak`, and the max, oom and oom_kill
/// counters of `memory.events` and `memory.events.local`. A level is named by its depth (0 is
/// `cg`), never by its path: the slices' names carry a user id. A file a level does not have
/// prints `absent`.
fn chain(cg: &std::path::Path) -> String {
    let root = std::path::Path::new("/sys/fs/cgroup");
    let read = |dir: &std::path::Path, file: &str| std::fs::read_to_string(dir.join(file)).ok();
    let mut levels = Vec::new();
    let mut dir = Some(cg);
    while let Some(d) = dir.filter(|d| d.starts_with(root) && levels.len() < CHAIN_DEPTH) {
        let value = |file: &str| {
            read(d, file).map_or_else(|| "absent".to_string(), |t| t.trim().to_string())
        };
        let events = |file: &str| {
            let text = read(d, file).unwrap_or_default();
            ["max ", "oom ", "oom_kill "]
                .map(|k| counter(&text, k))
                .join("/")
        };
        levels.push(format!(
            "d{} max={} peak={} events={} local={}",
            levels.len(),
            value("memory.max"),
            value("memory.peak"),
            events("memory.events"),
            events("memory.events.local")
        ));
        dir = d.parent();
    }
    levels.join("; ")
}

/// A fork bomb whose shells each hold memory runs for 3 s under the validator's smallest
/// `runtime.memory` (64 MiB) and `runtime.pids` 64, so both limits bind: forks are refused
/// (`pids.events` max) and the memory limit is reached (`memory.events` max in the container's
/// cgroup or in its scope, which holds the same 64 MiB limit, asserted: the charge may be refused
/// there first, #372), `pids.peak` stays within 64 and `memory.peak` within 64 MiB in both, all
/// read from the host while the cgroup exists, else as last read before it went. The host still
/// forks. The kernel may then kill inside the container, init included, so either the session
/// is still listed and a stop stops it, or it ended on its own (`session.stop` `relay-lost`);
/// either way its container is gone. The `session.resource_limit` entries are not checked: those
/// of the last second may go unwritten.
#[test]
fn rt_ag_09_a_fork_bomb_under_both_limits_is_contained() {
    both_limits(test_image());
}

/// The image job: RT-AG-09's bomb under both limits on the built workspace image itself, whose
/// own shell runs it beside the shipped relay.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_image_contains_a_fork_bomb_under_both_limits() {
    both_limits(common::built::built_image("workspace"));
}

/// RT-AG-09's both-limits leg in a session whose workspace is launched on `image`.
fn both_limits(image: ImageRef) {
    rt().block_on(async {
        let x = Lx::new();
        let reg = x.registry(x.events.clone(), Some(image));
        let v = x.f.validated(&format!(
            "{}runtime:\n  memory: {MEMORY_MIB}MiB\n  pids: {PIDS}\n  tmp_size: {TMP_MIB}MiB\n",
            mounts(&[mount("~/code/myproject", "/workspace/p", "ro")])
        ));
        let info = reg.start(std::sync::Arc::new(v)).await.unwrap();
        // podman off the runtime, where the session's watchdog runs.
        let found = |name: String| async move {
            tokio::task::spawn_blocking(move || exists(&name))
                .await
                .unwrap()
        };
        assert!(
            found(info.container.clone()).await,
            "control: the gone check finds the container"
        );
        let cg = cgroup_of(&x, &info.container).await;
        let limit = |file: &str| std::fs::read_to_string(cg.join(file)).unwrap();
        assert_eq!(limit("pids.max").trim(), PIDS.to_string());
        assert_eq!(limit("memory.max").trim(), (64u64 << 20).to_string());
        // #372: the container's own scope (the directory podman names, the parent of `cg`)
        // holds the same limit, and the charge may be refused there first, so it counts too;
        // never a level above it (a slice counts others').
        let scope_max = std::fs::read_to_string(cg.parent().unwrap().join("memory.max")).unwrap();
        assert_eq!(
            scope_max.trim(),
            (64u64 << 20).to_string(),
            "the scope's memory.max"
        );
        let before = sample(&cg).expect("pids.peak and memory.peak on the host (kernel 6.1+)");
        for (file, text) in [
            ("pids.events", &before.pids_events),
            ("memory.events", &before.memory_events),
            ("the scope's memory.events", &before.scope_memory_events),
        ] {
            assert_eq!(
                event(text, "max "),
                0,
                "control: {file} before the bomb: {text}"
            );
        }
        // Without the exec gate: the only mount is `ro`, so no stage walk ever pauses this
        // container (a `staged` mount here would need `exec`).
        let c = info.container.clone();
        let (code, out) =
            tokio::task::spawn_blocking(move || exec_in(&c, &["sh", "-c", HOLDING_BOMB]))
                .await
                .unwrap();
        assert_eq!((code, out.trim()), (0, "started"));
        // Every 10 ms for 3 s: if the kernel's kills end the container, the last sample is at
        // most 10 ms older than its cgroup. A failed read with the directory still there is
        // read again on the next pass.
        let chain_before = before.chain.clone();
        let mut last = before;
        let mut gone = false;
        for _ in 0..300 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if let Some(s) = sample(&cg) {
                last = s;
            } else if !cg.is_dir() {
                gone = true;
                break;
            }
        }
        let line = format!(
            "{BOTH_PREFIX} memory.peak={} memory.events.max={} oom={} oom_kill={} \
             oom_group_kill={} pids.peak={} pids.events.max={} cgroup_gone={gone}",
            last.memory_peak,
            counter(&last.memory_events, "max "),
            counter(&last.memory_events, "oom "),
            counter(&last.memory_events, "oom_kill "),
            counter(&last.memory_events, "oom_group_kill "),
            last.pids_peak,
            counter(&last.pids_events, "max ")
        );
        eprintln!("{line}");
        eprintln!(
            "{CHAIN_PREFIX} before: {chain_before} | last: {}",
            last.chain
        );
        assert!(
            event(&last.pids_events, "max ") > 0,
            "forks were refused: {line}"
        );
        let scope_max_events = event(&last.scope_memory_events, "max ");
        assert!(
            event(&last.memory_events, "max ") > 0 || scope_max_events > 0,
            "memory reached its limit (the container's cgroup or its scope): {line}; scope max \
             events={scope_max_events} peak={}",
            last.scope_memory_peak
        );
        assert!(last.pids_peak <= u64::from(PIDS), "{line}");
        assert!(last.memory_peak <= MEMORY_MIB << 20, "{line}");
        assert!(
            last.scope_memory_peak <= MEMORY_MIB << 20,
            "the scope's peak {}: {line}",
            last.scope_memory_peak
        );
        for _ in 0..20 {
            let st = std::process::Command::new("true").status().unwrap();
            assert!(st.success(), "the host still forks");
        }
        let stops = || {
            x.events
                .all()
                .into_iter()
                .filter(|(e, _)| e == "session.stop")
                .map(|(_, a)| a["reason"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        match reg.stop(&info.id, StopReason::Request).await {
            Some(StopOutcome::Stopped) => {
                let reasons = stops();
                assert!(
                    reasons == ["request"] || reasons == ["relay-lost"],
                    "{reasons:?}"
                );
            }
            None => assert_eq!(stops(), ["relay-lost"], "{line}"),
            Some(StopOutcome::Failed(why)) => panic!("the stop failed: {why}; {line}"),
        }
        // Which way the session ended (print-only; read from the run logs, not by the loaded
        // repeat's script).
        eprintln!("{BOTH_PREFIX} session.stop={:?}", stops());
        assert!(reg.list().is_empty());
        assert!(
            !found(info.container.clone()).await,
            "the container is gone"
        );
    });
}

/// A memory bomb (a string that doubles until allocation fails) is OOM-killed inside the
/// container and audited (`oom-kill`, at most one entry per poll, the last with the count the host
/// reads just before the stop); the session keeps running.
#[test]
fn rt_ag_09_a_memory_bomb_is_oom_killed_inside_the_container() {
    rt().block_on(async {
        let x = Lx::new();
        // Before the launch, as in the fork bomb's test.
        let started = std::time::Instant::now();
        let r = launch_small(&x, "oom", MEMORY_MIB).await;
        let cg = cgroup(&x, &r).await;
        assert_eq!(
            read(&x, &r, &cg, "memory.max").trim(),
            (64u64 << 20).to_string()
        );
        // `--memory-swap` equals `--memory`: no swap, so the bomb cannot push the host to swap.
        assert_eq!(read(&x, &r, &cg, "memory.swap.max").trim(), "0");
        let marker = std::env::current_dir().unwrap().join("oom");
        let _ = std::fs::remove_file(&marker);
        let state = x.podman.hooks_dir().parent().unwrap().join("oom");
        let _ = std::fs::remove_file(&state);
        let (_, out) = exec(
            &r,
            "awk 'BEGIN { s = \"x\"; while (1) s = s s }'; echo \"rc=$?\"",
        )
        .await;
        assert!(out.contains("rc=137"), "SIGKILLed: {out}");
        let (code, events) = exec(&r, "cat /sys/fs/cgroup/memory.events").await;
        assert_eq!(code, 0, "{events}");
        assert!(event(&events, "oom_kill ") > 0, "{events}");
        let a = first_limit(&x, "memory").await;
        assert_eq!(a["reason"], "oom-kill", "{a}");
        assert!(a["count"].as_u64().unwrap() >= 1, "{a}");
        let (code, out) = exec(&r, "echo alive").await;
        assert_eq!((code, out.trim()), (0, "alive"), "the session survives");
        let killed = event(&read(&x, &r, &cg, "memory.events"), "oom_kill ");
        x.stop(r).await;
        let polls = started.elapsed().as_secs() + 2;
        let counts = counts(&x, "memory");
        assert!(counts.len() as u64 <= polls, "{counts:?} in {polls} polls");
        assert_eq!(counts.last(), Some(&killed), "{counts:?}");
        // conmon writes an `oom` marker into the working directory podman started it from: the
        // launcher's podman runs from its private state directory, never the caller's.
        assert!(
            !marker.exists(),
            "conmon wrote into sallyd's working directory"
        );
        // The control: the marker is written, into hermetic podman's state directory.
        assert!(state.exists(), "conmon's oom marker in the state directory");
    });
}

/// The CPU limit: `runtime.cpus` 1.5 is the container's `cpu.max` (quota over period), read
/// from the host and from inside. Without `--cpus` the file reads `max`.
#[test]
fn rt_ag_09_the_cpu_limit_is_the_manifests() {
    rt().block_on(async {
        let x = Lx::new();
        let v = x.f.load(&format!(
            "{}runtime:\n  cpus: 1.5\n",
            mounts(&[mount("~/code/myproject", "/workspace/p", "ro")])
        ));
        let r = x.launch(&v, "cpus").await.unwrap();
        let cg = cgroup(&x, &r).await;
        let host = read(&x, &r, &cg, "cpu.max");
        let (code, inside) = exec(&r, "cat /sys/fs/cgroup/cpu.max").await;
        assert_eq!(code, 0, "{inside}");
        for text in [&host, &inside] {
            let mut it = text.split_whitespace().map(|n| n.parse::<u64>());
            let (Some(Ok(quota)), Some(Ok(period)), None) = (it.next(), it.next(), it.next())
            else {
                panic!("cpu.max {text:?}, host {host:?}")
            };
            assert_eq!(quota * 1000, 1500 * period, "cpu.max {text:?}");
        }
        x.stop(r).await;
    });
}

/// The sandbox cannot rewrite its own cgroup limits: from inside, a write to `pids.max` and to
/// `memory.max` fails on the read-only cgroup mount, and the host still reads the manifest's
/// values. Control, first: the same write form to `/tmp` succeeds.
#[test]
fn rt_ag_09_the_sandbox_cannot_rewrite_its_own_limits() {
    rt().block_on(async {
        let x = Lx::new();
        let r = launch_small(&x, "cgwrite", MEMORY_MIB).await;
        let cg = cgroup(&x, &r).await;
        let write =
            |dir: &str, file: &str| format!("{{ echo 1 > {dir}/{file}; }} 2>&1; echo rc=$?");
        for file in ["pids.max", "memory.max"] {
            let (_, out) = exec(&r, &write("/tmp", file)).await;
            assert!(
                out.trim_end().ends_with("rc=0"),
                "control: {file} in /tmp: {out}"
            );
            let (_, out) = exec(&r, &write("/sys/fs/cgroup", file)).await;
            assert!(out.contains("Read-only file system"), "{file}: {out}");
            assert!(!out.trim_end().ends_with("rc=0"), "{file}: {out}");
        }
        assert_eq!(read(&x, &r, &cg, "pids.max").trim(), PIDS.to_string());
        assert_eq!(
            read(&x, &r, &cg, "memory.max").trim(),
            (MEMORY_MIB << 20).to_string()
        );
        x.stop(r).await;
    });
}

/// `yes > /tmp/f` stops at `runtime.tmp_size` with ENOSPC.
#[test]
fn rt_ag_09_a_tmp_filler_stops_at_the_tmpfs_size() {
    rt().block_on(async {
        let x = Lx::new();
        let r = launch_small(&x, "tmpfs", MEMORY_MIB).await;
        let (_, out) = exec(
            &r,
            "yes > /tmp/f; echo \"rc=$?\"; echo \"size=$(stat -c %s /tmp/f)\"; \
             dd if=/dev/zero of=/tmp/g bs=4k count=1 2>&1",
        )
        .await;
        // busybox `yes` exits 1 silently; one more write names the error.
        assert!(out.contains("No space left on device"), "{out}");
        let size: u64 = out
            .lines()
            .find_map(|l| l.strip_prefix("size=")?.trim().parse().ok())
            .unwrap_or_else(|| panic!("{out}"));
        let cap = TMP_MIB << 20;
        assert!(size <= cap && size > cap - (1 << 20), "{size} bytes: {out}");
        assert!(!out.contains("rc=0"), "{out}");
        x.stop(r).await;
    });
}
