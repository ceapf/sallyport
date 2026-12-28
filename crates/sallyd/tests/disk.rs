//! RT-AG-09, the free-space floor and `runtime.stage_size` with real containers (#14,
//! maintainer design after the 6c-1 reviews).
//!
//! The floor is a launcher setting (`DiskFloor`), the same one `sallyd`'s configuration sets, so
//! these tests run on whatever filesystem holds the target directory. The writer tests place the
//! floor 2 GiB below its current free space; after the launch a host file takes that room down to
//! a few hundred MiB, so a full-speed writer crosses the floor quickly. While the writer runs the
//! same file takes back what other processes free (`common::fill`), and stops short of the floor.
//! There is no test-only path in the launcher. The fixture is `common::container`; these tests
//! never skip.
//! A floor writer test whose disk-free lock never came free has not run: under
//! `scripts/test-run.sh` it lists itself and returns, so its first-pass PASS is not a verdict;
//! the wrapper re-runs it once and exits 6 if it still cannot run. Outside the wrapper it fails.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use sallyd::sandbox::{DiskFloor, LaunchError, RoleRunning, Running};
use sallyd::session::SessionInfo;
use serde_json::json;

mod common;
use common::container::*;
use common::fill::{Fill, Held, free_now, take_back};
use common::tools::session;
use common::*;

const MIB: u64 = 1 << 20;

/// One file-tool write's content: what one agent frame (256 KiB) carries, less its encoding.
const CHUNK: usize = 128 * 1024;

/// How far above the floor the brokered test's host file stops before the refusal: eight writes,
/// 1 MiB. The tool's own writes make the rest of the way. It does not go to the floor itself:
/// `fallocate` can use blocks for the file's own block map on top of the length asked for, and
/// another process can take space between the reading and the call, so the host file could cross.
const TOOL_STRETCH: u64 = 8 * CHUNK as u64;

/// These tests write hundreds of MiB at full speed against a floor relative to the free space
/// they saw. They hold the I/O lock exclusively: two at once would eat each other's margin, and
/// their disk saturation must not stall other tests' containers.
fn serial() -> std::fs::File {
    io_lock(true)
}

/// The floor writer tests: the disk-free lock first (a mutation run in either worktree frees and
/// takes gigabytes and so moves their margin), then [`serial`]. `None`:
/// the lock never came free, so test `name` has not run; under the wrapper it is listed for a
/// re-run and the caller returns at once.
fn floor_serial(name: &str) -> Option<(std::fs::File, std::fs::File)> {
    let disk = disk_free_lock(name)?;
    Some((disk, serial()))
}

/// A launcher whose floor sits `margin` bytes below the current free space. Fails (never skips)
/// unless 8 GiB more than the margin is free, so a broken watchdog cannot fill a nearly full disk
/// (re-review L6).
fn floor_below_free(margin: u64) -> Lx {
    floor_and_launcher(margin).1
}

/// [`floor_below_free`], with the floor's bytes.
fn floor_and_launcher(margin: u64) -> (u64, Lx) {
    floor_and(margin, Lx::with_floor)
}

/// A floor `margin` bytes below the current free space, as [`floor_below_free`], and the launcher
/// `make` builds with it.
fn floor_and(margin: u64, make: impl FnOnce(DiskFloor) -> Lx) -> (u64, Lx) {
    let free = free_now();
    assert!(
        free >= margin + 8192 * MIB,
        "the floor tests need {} MiB free, have {} MiB",
        (margin + 8192 * MIB) / MIB,
        free / MIB
    );
    let floor = free - margin;
    let x = make(DiskFloor {
        min_bytes: floor,
        percent: 0,
    });
    (floor, x)
}

/// The room above the floor at a floor writer test's start. Other processes may take it before the
/// launch without the launch being refused, less the `stage_size` of a session with a staged
/// mount (1 GiB in the staged writer's test). A [`Fill`] then takes the room down to what the test
/// needs.
const START_ROOM: u64 = 2048 * MIB;

/// How far below the floor a [`Fill`] holds the free space, once a test wants it crossed.
const HOLD: u64 = 64 * MIB;

/// How far above the floor the host file stops while a container writes at full speed. The writer
/// makes the rest of the way, so the host file never makes the crossing.
const WRITER_STRETCH: u64 = 64 * MIB;

/// One look of a [`Held`] takes back what others freed and nothing else.
#[test]
fn a_held_level_takes_back_only_what_others_freed() {
    // Room for 1000 above a stop of 100: the sum of free space and written bytes starts at 1000.
    let look = |lowest, written, free| take_back(lowest, written, free, written, 100);
    // The writer's own growth takes nothing.
    assert_eq!(look(1000, 0, 1000), (1000, 0));
    assert_eq!(look(1000, 300, 700), (1000, 0));
    // Freed more slowly than the writer writes: the free space falls, and 50 are still taken back.
    assert_eq!(look(1000, 300, 750), (1000, 50));
    // Taken by others, then freed again: the sum's lowest is what counts.
    assert_eq!(look(1000, 300, 600), (900, 0));
    assert_eq!(look(900, 300, 700), (900, 100));
    // It stops at the stop, and below it takes nothing.
    assert_eq!(look(1000, 880, 150), (1000, 30));
    assert_eq!(look(1000, 960, 120), (1000, 20));
    assert_eq!(look(1000, 990, 90), (1000, 0));
    // The writer adds 50 between the two readings of its files, before or after the free space is
    // read: what is taken can be less than what was freed, never more.
    assert_eq!(take_back(1000, 300, 650, 350, 100), (1000, 0));
    assert_eq!(take_back(1000, 300, 700, 350, 100), (1000, 0));
    assert_eq!(take_back(1000, 300, 720, 350, 100), (1000, 20));
}

/// Whether the container is gone within 20 s while `fill` holds the free space below `floor`.
async fn gone_while_held_below(container: &str, fill: &Fill, floor: u64) -> bool {
    let until = Instant::now() + Duration::from_secs(20);
    while exists(container) && Instant::now() < until {
        fill.down_to(floor - HOLD);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    !exists(container)
}

async fn gone_within(container: &str, limit: Duration) -> bool {
    let until = Instant::now() + limit;
    while Instant::now() < until {
        if !exists(container) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

/// `sh -c <script>` in the container, on the blocking pool: the watchdog runs on this test's
/// runtime and must keep running while the exec blocks. It starts as the product's own exec does,
/// with the session's exec gate held until the script runs: a walk, which other programs' writes
/// can begin at any moment, pauses the container, and podman starts nothing in a paused one
/// (#517). From then on the gate is free, and walks go on beside the script.
async fn sh(r: &Running, script: &str) -> (i32, String) {
    static STARTED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = STARTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let begun = format!("/tmp/begun-{n}");
    let script = format!("echo > {begun}; {script}");
    let gate = r.exec_gate();
    let held = gate.lock().await;
    let c = r.container().to_owned();
    let run = tokio::task::spawn_blocking(move || exec_in(&c, &["sh", "-c", &script]));
    let end = Instant::now() + Duration::from_secs(30);
    while !run.is_finished() {
        assert!(Instant::now() < end, "{begun} never came");
        let (c, begun) = (r.container().to_owned(), begun.clone());
        let seen = tokio::task::spawn_blocking(move || exec_in(&c, &["test", "-e", &begun]).0);
        if seen.await.unwrap() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(held);
    run.await.unwrap()
}

/// [`sh`] waits for a walk to end: with the gate held and the container paused, as the watchdog
/// has them for a walk, the script starts once both are let go.
#[test]
fn a_script_begun_during_a_walk_starts_after_it() {
    rt().block_on(async {
        let x = Lx::new();
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let r = x.launch(&v, "paused").await.unwrap();
        let gate = r.exec_gate();
        let held = gate.lock().await;
        assert!(podman(&["pause", r.container()]).status.success());
        let mut run = Box::pin(sh(&r, "echo ran"));
        let early = tokio::time::timeout(Duration::from_millis(500), &mut run).await;
        assert!(early.is_err(), "it did not wait: {early:?}");
        assert!(podman(&["unpause", r.container()]).status.success());
        drop(held);
        assert_eq!(run.await, (0, "ran\n".to_owned()));
        x.stop(r).await;
    });
}

/// Writes zeros at full speed to `path` in the container (`host` on the host), from `room` bytes
/// above the floor, until the session is killed (the exec then returns), and waits until its
/// container is gone. Capped at twice the room, so a broken watchdog fails the test instead of
/// filling the disk. Meanwhile `hog` takes back what other processes free, so neither the cap nor
/// a `stage_size` above the room is reached first; it stops [`WRITER_STRETCH`] above the floor,
/// and at least that much must be the writer's: the host file does not make the crossing. Known
/// limit: near the floor nothing is taken back, so if others free space faster than the writer
/// writes until it reaches its cap, the floor is not crossed and the test is red.
async fn write_until_killed(
    r: &Running,
    (path, host): (&str, PathBuf),
    hog: Fill,
    floor: u64,
    room: u64,
) {
    let (code, out) = sh(r, &format!(": > {path}")).await;
    assert_eq!(code, 0, "{out}");
    let mut held = Held::start(hog, &[host], Some(floor + room), floor + WRITER_STRETCH);
    let count = 2 * room / MIB;
    let script = format!("dd if=/dev/zero of={path} bs=1M count={count} 2>/dev/null; sleep 30");
    let _ = sh(r, &script).await;
    let gone = gone_within(r.container(), Duration::from_secs(20)).await;
    let saw = held.end();
    assert!(gone, "not killed: {saw:?}");
    assert!(saw.written >= WRITER_STRETCH, "crossing: {saw:?}");
}

/// The floor kills an `rw` writer: mounts that had no limit at all before.
#[test]
fn rt_ag_09_a_full_speed_writer_in_an_rw_mount_is_stopped_by_the_floor() {
    let Some(_serial) =
        floor_serial("rt_ag_09_a_full_speed_writer_in_an_rw_mount_is_stopped_by_the_floor")
    else {
        return;
    };
    rt().block_on(async {
        let (floor, x) = floor_and_launcher(START_ROOM);
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let r = x.launch(&v, "rw-fill").await.unwrap();
        let hog = Fill::at(x.f.root.join("hog"));
        hog.down_to(floor + 512 * MIB);
        let fill = x.f.root.join("home/code/myproject/fill");
        write_until_killed(&r, ("/workspace/p/fill", fill), hog, floor, 512 * MIB).await;
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(a["reason"], "disk-floor", "{a}");
        assert_eq!(a["filesystem"], "filesystem.mounts[0]", "{a}");
        assert!(
            a["free"].as_u64().unwrap() < a["floor"].as_u64().unwrap(),
            "{a}"
        );
        x.stop(r).await;
    });
}

/// The broker's own writes obey the floor. In a `brokered` mount that writes unasked
/// (`approve: {writes: []}`) the file tool is the only writer, and it writes on the host outside
/// the container. Control, in the same session and handler, with the host file already in place
/// 128 MiB above the floor: a write succeeds and the host sees it. Then tool writes cross the
/// floor and the one refused is refused `disk-floor`. Before each of them the host file takes back
/// what other processes freed, but it stops [`TOOL_STRETCH`] above the floor, and at least that
/// much was written by accepted tool writes: the host file never makes the crossing. Another
/// process that takes space at that moment can add to it; the test cannot tell. After the refusal
/// the same file holds the free space below the floor: the next write is refused too, its file
/// absent on the host, and the watchdog kills the session with `session.resource_limit`. The label
/// `filesystem.mounts[0]` is the proof that the mount's entry, not the audit log's, killed it.
#[test]
fn rt_ag_09_broker_writes_in_a_brokered_mount_are_stopped_by_the_floor() {
    let Some(_serial) =
        floor_serial("rt_ag_09_broker_writes_in_a_brokered_mount_are_stopped_by_the_floor")
    else {
        return;
    };
    rt().block_on(async {
        let room = 128 * MIB;
        let (floor, x) = floor_and_launcher(START_ROOM);
        let notes = x.f.root.join("home/code/notes");
        std::fs::create_dir_all(&notes).unwrap();
        let v = x.f.load(&format!(
            "{}      approve:\n        writes: []\ntools:\n  builtin: [fs_write]\n",
            mounts(&[mount("~/code/notes", "/workspace/notes", "brokered")])
        ));
        let r = x.launch(&v, "brokered-fill").await.unwrap();
        let s = session(&x, &v, &r, Duration::from_secs(30));
        let write = |name: &str, b64: &str| {
            s.call(
                "fs_write",
                json!({"path": format!("/workspace/notes/{name}"), "content_b64": b64}),
            )
        };
        let hog = Fill::at(x.f.root.join("hog"));
        assert_eq!(
            hog.dev(),
            std::fs::metadata(&notes).unwrap().dev(),
            "hog: on the mount's filesystem"
        );
        hog.down_to(floor + room);
        let out = write("control", "eA==").await;
        assert!(!out.is_error, "control: the write ran: {}", out.text);
        assert_eq!(
            std::fs::read(notes.join("control")).unwrap(),
            b"x",
            "control: the host sees the write"
        );
        let chunk = BASE64.encode(vec![0_u8; CHUNK]);
        let cap = 2 * room / CHUNK as u64;
        let mut refused = None;
        for i in 0..cap {
            // The host file takes back what others freed and stops TOOL_STRETCH above the floor.
            let left = room.saturating_sub(i * CHUNK as u64);
            hog.down_to(floor + left.max(TOOL_STRETCH));
            let out = write(&format!("fill{i}"), &chunk).await;
            if out.is_error {
                refused = Some((i, out.text));
                break;
            }
        }
        let (i, text) = refused.expect("no write refused within twice the room");
        assert_eq!(text, "failed: disk-floor");
        assert!(
            i * CHUNK as u64 >= TOOL_STRETCH,
            "crossing: only {i} tool writes were accepted"
        );
        let result = x.events.args("tool.result").unwrap();
        assert_eq!(
            (result["outcome"].as_str(), result["code"].as_str()),
            (Some("failed"), Some("disk-floor")),
            "{result}"
        );
        // The crossing leaves the filesystem at most one write below the floor, and anything that
        // frees as much (the killed container's own removal does) would lift it back above before
        // the checks below. The host file now holds it down; the crossing was the tool writes'.
        hog.down_to(floor - HOLD);
        assert!(
            free_now() < floor,
            "hold-down: free space is below the floor"
        );
        let out = write("after", "eA==").await;
        assert_eq!(out.text, "failed: disk-floor");
        assert!(!notes.join("after").exists());
        assert!(gone_while_held_below(r.container(), &hog, floor).await);
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(a["reason"], "disk-floor", "{a}");
        assert_eq!(a["filesystem"], "filesystem.mounts[0]", "{a}");
        assert!(
            a["free"].as_u64().unwrap() < a["floor"].as_u64().unwrap(),
            "{a}"
        );
        x.stop(r).await;
    });
}

/// The floor kills a staged writer before its `stage_size` is reached: the host filled most of
/// the margin after the launch (the floor reads the filesystem's own accounting).
#[test]
fn rt_ag_09_a_full_speed_writer_in_a_staged_mount_is_stopped_by_the_floor() {
    let Some(_serial) =
        floor_serial("rt_ag_09_a_full_speed_writer_in_a_staged_mount_is_stopped_by_the_floor")
    else {
        return;
    };
    rt().block_on(async {
        let (floor, x) = floor_and_launcher(START_ROOM);
        let v = x.f.load(&format!(
            "{}runtime:\n  stage_size: 1GiB\n",
            mounts(&[mount("~/code/other", "/workspace/o", "staged")])
        ));
        let r = x.launch(&v, "staged-fill").await.unwrap();
        let hog = Fill::at(x.f.root.join("hog"));
        hog.down_to(floor + 512 * MIB);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            exists(r.container()),
            "the host's own write is not the session's"
        );
        hog.down_to(floor + 512 * MIB);
        let fill = r.paths().stage(0).upper.join("fill");
        write_until_killed(&r, ("/workspace/o/fill", fill), hog, floor, 512 * MIB).await;
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(a["reason"], "disk-floor", "{a}");
        assert_eq!(a["filesystem"], "state", "{a}");
        x.stop(r).await;
    });
}

/// Control of the refused launches: on `x`, whose floor leaves room, the launch of `manifest` is
/// accepted; it is stopped again.
async fn launches_with_room(x: Lx, manifest: &str) {
    let r = x.launch(&x.f.load(manifest), "room").await;
    let r = r.expect("control: a launch with room");
    assert!(exists(r.container()), "control");
    x.stop(r).await;
}

/// A session with a staged mount and this `stage_size`.
fn staged_with(stage_size: &str) -> String {
    let staged = mounts(&[mount("~/code/other", "/workspace/o", "staged")]);
    format!("{staged}runtime:\n  stage_size: {stage_size}\n")
}

/// RT-AG-09: a launch is refused when the floor plus `stage_size` is not free. `stage_size` is
/// the maximum, so no other process's freed space can admit this launch (with 1 GiB, 512 MiB
/// freed elsewhere between the floor's reading and the launch admitted it, as a mutation run in
/// another worktree deleting its tree copy did). Control: in-test, first, the same launch with a
/// `stage_size` that has room is accepted.
#[test]
fn rt_ag_09_a_launch_without_room_for_stage_size_above_the_floor_is_refused() {
    let Some(_serial) =
        floor_serial("rt_ag_09_a_launch_without_room_for_stage_size_above_the_floor_is_refused")
    else {
        return;
    };
    rt().block_on(async {
        launches_with_room(floor_below_free(START_ROOM), &staged_with("1MiB")).await;
        let x = floor_below_free(512 * MIB);
        let v = x.f.load(&staged_with("1TiB"));
        let e = x.launch(&v, "no-room").await.unwrap_err();
        assert!(matches!(e, LaunchError::DiskSpace(_)), "{e}");
        assert_eq!(x.events.list(), ["sandbox.refuse"]);
        assert_eq!(
            x.events.args("sandbox.refuse").unwrap()["reason"],
            "disk-floor"
        );
    });
}

/// RT-AG-09: a launch is refused when the configured floor alone is above the free space.
/// The test above fails if `stage_size` does not reach admission, this
/// one if the configured floor does not; their sum is unit-tested in
/// `launch_needs_the_floor_plus_stage_size_and_kills_below_the_floor`. Both are 1 TiB away from
/// admission, so no other process's freed space admits them; the disk-free lock is for their
/// controls. Control: in-test, first, the same launch above its floor is accepted.
/// Known limit: on a filesystem over 95 % full the default floor would refuse this launch too.
#[test]
fn rt_ag_09_a_launch_below_the_configured_floor_is_refused() {
    let Some(_serial) = floor_serial("rt_ag_09_a_launch_below_the_configured_floor_is_refused")
    else {
        return;
    };
    rt().block_on(async {
        launches_with_room(floor_below_free(START_ROOM), &staged_with("1MiB")).await;
        let x = Lx::with_floor(DiskFloor {
            min_bytes: free_now().saturating_add(1 << 40),
            percent: 0,
        });
        let v = x.f.load(&staged_with("1MiB"));
        let e = x.launch(&v, "below-floor").await.unwrap_err();
        assert!(matches!(e, LaunchError::DiskSpace(_)), "{e}");
        assert_eq!(x.events.list(), ["sandbox.refuse"]);
        assert_eq!(
            x.events.args("sandbox.refuse").unwrap()["reason"],
            "disk-floor"
        );
    });
}

/// A session that writes no host folder: one `ro` mount, so no staged area, no `rw` or
/// `brokered` root and no `.git` overlay. Its only watched filesystem is the audit log's.
fn writes_no_host_folder() -> String {
    mounts(&[mount("~/code/myproject", "/workspace/p", "ro")])
}

/// The audit log's filesystem is held to the floor for every session, whatever its mounts: a
/// session that writes no host folder is killed when that filesystem crosses the floor.
/// The host crosses it, with one file in the directory the launcher was told holds the audit
/// log (this fixture's audit sink is in memory): the floor reads the filesystem's own
/// accounting whoever writes, and no session can grow the log by hundreds of MiB within the
/// rates its sockets admit in a test's time. The file grows with the free space until the kill, so
/// space that other processes free cannot lift it back. Control, first, in-test: the session runs
/// past several floor readings with nothing audited. The label `audit` is the proof that the
/// audit log's entry, not a state or mount entry, killed it.
#[test]
fn rt_ag_09_a_session_that_writes_no_host_folder_is_killed_when_the_audit_filesystem_crosses_the_floor()
 {
    let Some(_serial) = floor_serial(
        "rt_ag_09_a_session_that_writes_no_host_folder_is_killed_when_the_audit_filesystem_crosses_the_floor",
    ) else {
        return;
    };
    rt().block_on(async {
        let (floor, x) = floor_and_launcher(START_ROOM);
        let v = x.f.load(&writes_no_host_folder());
        let r = x.launch(&v, "audit-fill").await.unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(exists(r.container()), "control: the session runs");
        assert!(
            x.events.args("session.resource_limit").is_none(),
            "control: nothing crossed the floor yet"
        );
        let fill = Fill::at(x.audit_dir.join("fill"));
        assert_eq!(
            fill.dev(),
            std::fs::metadata(&x.audit_dir).unwrap().dev(),
            "fill: on the audit directory's filesystem"
        );
        assert!(
            gone_while_held_below(r.container(), &fill, floor).await,
            "not killed in 20 s with the free space held below the floor"
        );
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(a["reason"], "disk-floor", "{a}");
        assert_eq!(a["filesystem"], "audit", "{a}");
        assert!(
            a["free"].as_u64().unwrap() < a["floor"].as_u64().unwrap(),
            "{a}"
        );
        x.stop(r).await;
    });
}

/// The cgroup folder of `r`'s container on the host.
async fn cgroup(x: &Lx, r: &Running) -> PathBuf {
    let path = x
        .hermetic(&[
            "inspect".into(),
            "--format".into(),
            "{{.State.CgroupPath}}".into(),
            r.container().into(),
        ])
        .await;
    let cg = std::path::Path::new("/sys/fs/cgroup").join(path.trim().trim_start_matches('/'));
    assert!(cg.join("cgroup.events").exists(), "{}", cg.display());
    cg
}

/// A log that hangs does not keep a container alive that the floor is to end: with its
/// `session.resource_limit` held, the container goes all the same, and the entry is written once
/// the log answers. Meanwhile the session's note for the next start is there, and it goes with
/// the entry. Controls, in-test: the session runs with nothing audited before the crossing, and
/// the container has processes when the entry is seen waiting, so it was asked for before the
/// kill.
#[test]
fn rt_ag_09_a_kill_does_not_wait_for_a_log_that_hangs() {
    let Some(_serial) = floor_serial("rt_ag_09_a_kill_does_not_wait_for_a_log_that_hangs") else {
        return;
    };
    rt().block_on(async {
        let (floor, x) = floor_and_launcher(START_ROOM);
        let v = x.f.load(&writes_no_host_folder());
        let r = x.launch(&v, "log-hangs").await.unwrap();
        let events = cgroup(&x, &r).await.join("cgroup.events");
        let id = r.paths().id().as_str().to_owned();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(exists(r.container()), "control: the session runs");
        assert_eq!(x.events.list(), ["sandbox.launch"], "control");

        let held = x.events.held(&["session.resource_limit"]);
        let fill = Fill::at(x.audit_dir.join("fill"));
        fill.down_to(floor - HOLD);
        x.events.until_parked("session.resource_limit", 1).await;
        let now = std::fs::read_to_string(&events).unwrap();
        assert!(now.lines().any(|l| l == "populated 1"), "control: {now}");
        assert!(
            gone_while_held_below(r.container(), &fill, floor).await,
            "not killed in 20 s while the log hangs"
        );
        assert_eq!(x.events.list(), ["sandbox.launch"], "control: still held");
        let note = x.f.root.join("notes/unaudited").join(&id);
        // On a loaded machine the note may be later than the kill, which waits for it 100 ms.
        let end = Instant::now() + Duration::from_secs(10);
        while !note.exists() {
            assert!(Instant::now() < end, "no note");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let left = std::fs::read_to_string(&note).unwrap();
        assert!(
            left.contains("session.resource_limit") && left.contains("disk-floor"),
            "{left}"
        );

        drop(held);
        let end = Instant::now() + Duration::from_secs(20);
        while x.launcher.entries_waiting(&id) > 0 {
            assert!(Instant::now() < end, "the entry is not written");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(a["reason"], "disk-floor", "{a}");
        assert!(!note.exists(), "the entry is there");
        x.stop(r).await;
        let all = x.events.list();
        assert_eq!(
            all,
            ["sandbox.launch", "session.resource_limit", "sandbox.stop"]
        );
    });
}

/// A podman whose `kill` waits while `<at>/holdkill` exists (`<at>/killing` says that one began to),
/// and whose `create` of a harness (its probe's not) waits after the real one while `<at>/park`
/// does (`<at>/parked`). A `pause` waits while `<at>/holdpause` exists, for at most 100 s, less than
/// the launcher gives one podman command; while it waits, `<at>/pausing` holds its arguments.
/// Otherwise the real one; `<at>/started` says that it was asked for a `start`.
fn holding_podman(at: &std::path::Path, real: &std::path::Path) -> std::path::PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nv=; skip=\nfor a; do\n\
             if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
             done\n\
             [ \"$v\" = start ] && : > '{at}/started'\n\
             if [ \"$v\" = kill ]; then\n\
             [ -e '{at}/holdkill' ] && : > '{at}/killing'\n\
             while [ -e '{at}/holdkill' ]; do sleep 0.1; done\n\
             fi\n\
             if [ \"$v\" = pause ] && [ -e '{at}/holdpause' ]; then\n\
             end=$(($(date +%s) + 100))\n\
             printf '%s' \"$*\" > '{at}/pausing'\n\
             while [ -e '{at}/holdpause' ] && [ $(date +%s) -lt $end ]; do sleep 0.1; done\n\
             rm -f '{at}/pausing'\n\
             fi\n\
             case \"$v $*\" in create*\" sp-h-\"*)\n\
             '{real}' \"$@\" || exit $?\n\
             [ -e '{at}/park' ] && : > '{at}/parked'\n\
             while [ -e '{at}/park' ]; do sleep 0.1; done\n\
             exit 0 ;;\n\
             esac\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// A scratch folder for [`holding_podman`], removed when the guard drops.
fn holding(name: &str) -> (std::path::PathBuf, RemoveOnDrop) {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("disk-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    (dir.clone(), RemoveOnDrop(dir))
}

/// The harness of session `s`, launched.
async fn launch_harness(x: &Lx, s: &SessionInfo) -> Result<RoleRunning, LaunchError> {
    let req = x.harness_at(&x.f.load(""), x.session_paths(&s.id));
    x.launcher.launch_harness(req).await
}

/// Holds the free space below `floor` with `fill` until `done`, at most 20 s; whether it was.
async fn held_below_until(fill: &Fill, floor: u64, mut done: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + Duration::from_secs(20);
    while !done() && Instant::now() < until {
        fill.down_to(floor - HOLD);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    done()
}

/// The session's entries of its harness's calls.
fn calls(x: &Lx) -> usize {
    let all = x.events.list();
    all.iter().filter(|e| e.starts_with("tool.")).count()
}

/// The reply to one line on session `s`'s `agent.sock`, sent from the host.
async fn call_from_the_host(x: &Lx, s: &SessionInfo, call: &serde_json::Value) -> String {
    // Through its folder's descriptor: the socket's own path is too long for an address.
    let dir = std::fs::File::open(x.session_paths(&s.id).harness_sockets()).unwrap();
    let line = format!("{call}\n");
    let reply = tokio::task::spawn_blocking(move || {
        let short = format!("/proc/self/fd/{}/agent.sock", dir.as_raw_fd());
        let mut conn = UnixStream::connect(short).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        conn.write_all(line.as_bytes()).unwrap();
        let mut reply = String::new();
        BufReader::new(conn).read_line(&mut reply).unwrap();
        reply
    });
    reply.await.unwrap()
}

/// A harness writes entries of its session with every call, refused ones too, so a floor kill ends
/// it as well, and first: with the workspace's `podman kill` held, the harness is gone within 20 s
/// and no call of its is recorded any more. The session's operations are closed by then too: a call
/// that still arrives, here from the host, is denied `session-stopping`. The harness's end is
/// `stopped` and the session's `relay-lost`, as a floor kill without a harness ends it. Control,
/// first, in-test: until the floor is crossed its calls go on being recorded, and the host's is
/// answered.
#[test]
fn rt_ag_09_a_floor_kill_ends_the_harness_before_the_workspace() {
    let Some(_serial) = floor_serial("rt_ag_09_a_floor_kill_ends_the_harness_before_the_workspace")
    else {
        return;
    };
    let (dir, _cleanup) = holding("harness-first");
    rt().block_on(async {
        let (floor, x) = floor_and(START_ROOM, |floor| {
            Lx::with_floor_and_podman(floor, |real| holding_podman(&dir, real))
        });
        x.f.tree("code/myproject", &[], &[]);
        let reg = x.registry(x.events.clone(), Some(test_image()));
        let manifest = format!("{}tools:\n  builtin: [fs_list]\n", writes_no_host_folder());
        let s = reg.start(Arc::new(x.f.validated(&manifest))).await.unwrap();
        let h = launch_harness(&x, &s).await.unwrap();
        let harness = h.name().to_owned();
        reg.attach_harness(h).await.unwrap();
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
            "name": "fs_list", "arguments": {"path": "/workspace/p"},
        }});
        let looping = format!(
            "while :; do printf '%s\\n' '{call}' | {SHIM} --stdio /run/sallyport/agent.sock; done"
        );
        let looping = {
            let name = harness.clone();
            std::thread::spawn(move || exec_in(&name, &["sh", "-c", &looping]))
        };
        let end = Instant::now() + Duration::from_secs(30);
        while calls(&x) < 5 {
            assert!(Instant::now() < end, "control: {:#?}", x.events.all());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let before = calls(&x);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(calls(&x) > before, "control: its calls go on");
        let answered = call_from_the_host(&x, &s, &call).await;
        assert!(answered.contains("\"isError\":false"), "{answered}");
        assert!(x.events.args("session.resource_limit").is_none());

        std::fs::write(dir.join("holdkill"), b"").unwrap();
        let fill = Fill::at(x.audit_dir.join("fill"));
        let killing = held_below_until(&fill, floor, || dir.join("killing").exists()).await;
        assert!(killing, "no kill in 20 s below the floor");
        let gone = gone_within(&harness, Duration::from_secs(20)).await;
        assert!(gone, "the harness is there: {:#?}", x.events.all());
        // What it had sent by then may still be recorded.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let last = calls(&x);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            calls(&x),
            last,
            "a call after its end: {:#?}",
            x.events.all()
        );
        let denied = call_from_the_host(&x, &s, &call).await;
        assert!(denied.contains("session-stopping"), "{denied}");
        assert!(exists(&s.container), "control: that kill is still held");
        assert!(x.events.args("session.stop").is_none(), "it still runs");
        std::fs::remove_file(dir.join("holdkill")).unwrap();
        assert!(gone_within(&s.container, Duration::from_secs(20)).await);
        let end = Instant::now() + Duration::from_secs(60);
        while x.events.args("session.closed").is_none() {
            assert!(Instant::now() < end, "{:#?}", x.events.all());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let limit = x.events.args("session.resource_limit").unwrap();
        assert_eq!(limit["reason"], "disk-floor", "{limit}");
        let exit = x.events.args("harness.exit").unwrap();
        assert_eq!(exit["reason"], "stopped", "{exit}");
        assert_eq!(
            x.events.args("session.stop").unwrap()["reason"],
            "relay-lost"
        );
        let _ = looping.join();
    });
}

/// A floor kill that comes while the session's harness is launching leaves none: the launch is
/// refused `no-session` before its `podman start`, by the kill alone (the session's stop has not
/// begun, since the workspace's `podman kill` is held). Control, first, in-test: a harness of the
/// same session is started before.
#[test]
fn rt_ag_09_a_floor_kill_during_a_harness_launch_starts_none() {
    let Some(_serial) = floor_serial("rt_ag_09_a_floor_kill_during_a_harness_launch_starts_none")
    else {
        return;
    };
    let (dir, _cleanup) = holding("harness-launching");
    rt().block_on(async {
        let (floor, x) = floor_and(START_ROOM, |floor| {
            Lx::with_floor_and_podman(floor, |real| holding_podman(&dir, real))
        });
        let x = Arc::new(x);
        x.f.tree("code/myproject", &[], &[]);
        let reg = x.registry(x.events.clone(), Some(test_image()));
        let v = x.f.validated(&writes_no_host_folder());
        let s = reg.start(Arc::new(v)).await.unwrap();
        let started = dir.join("started");
        std::fs::remove_file(&started).unwrap();
        let h = launch_harness(&x, &s).await.unwrap();
        assert!(started.exists(), "control: a launch asks for a start");
        x.launcher.stop_role(h).await.unwrap();
        std::fs::remove_file(&started).unwrap();

        std::fs::write(dir.join("park"), b"").unwrap();
        let launching = {
            let (x, s) = (Arc::clone(&x), s.clone());
            tokio::spawn(async move { launch_harness(&x, &s).await.map(drop) })
        };
        let end = Instant::now() + Duration::from_secs(60);
        while !dir.join("parked").exists() {
            assert!(Instant::now() < end, "the launch never got that far");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        std::fs::write(dir.join("holdkill"), b"").unwrap();
        let fill = Fill::at(x.audit_dir.join("fill"));
        let killing = held_below_until(&fill, floor, || dir.join("killing").exists()).await;
        assert!(killing, "no kill in 20 s below the floor");
        std::fs::remove_file(dir.join("park")).unwrap();
        let e = launching.await.unwrap().unwrap_err();
        assert!(!started.exists(), "it was started: {e}");
        let refusal = x.events.args("sandbox.refuse").unwrap();
        assert_eq!(refusal["reason"], "no-session", "{e}: {refusal}");
        assert!(x.events.args("session.stop").is_none(), "control: no stop");
        std::fs::remove_file(dir.join("holdkill")).unwrap();
        assert!(gone_within(&s.container, Duration::from_secs(20)).await);
        let end = Instant::now() + Duration::from_secs(60);
        while x.events.args("session.closed").is_none() {
            assert!(Instant::now() < end, "{:#?}", x.events.all());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for name in [format!("sp-h-{}", s.id), format!("sp-probe-h-{}", s.id)] {
            assert!(!exists(&name), "{name} is left");
        }
    });
}

/// RT-AG-09: a session that writes no host folder is refused at launch when the audit log's
/// filesystem is below the floor. Control: in-test, first, the same launch above its floor is
/// accepted. The refusal is 1 TiB away from admission; the disk-free lock is for the control.
#[test]
fn rt_ag_09_a_launch_that_writes_no_host_folder_is_refused_below_the_floor_on_the_audit_filesystem()
{
    let Some(_serial) = floor_serial(
        "rt_ag_09_a_launch_that_writes_no_host_folder_is_refused_below_the_floor_on_the_audit_filesystem",
    ) else {
        return;
    };
    rt().block_on(async {
        launches_with_room(floor_below_free(START_ROOM), &writes_no_host_folder()).await;
        let x = Lx::with_floor(DiskFloor {
            min_bytes: free_now().saturating_add(1 << 40),
            percent: 0,
        });
        let v = x.f.load(&writes_no_host_folder());
        let e = x.launch(&v, "audit-below").await.unwrap_err();
        match &e {
            LaunchError::DiskSpace(msg) => {
                // Below the floor, not a missing directory or a failed reading.
                assert!(msg.starts_with("audit: "), "{msg}");
                assert!(msg.contains(" free, the launch needs "), "{msg}");
            }
            other => panic!("{other}"),
        }
        assert_eq!(x.events.list(), ["sandbox.refuse"]);
        assert_eq!(
            x.events.args("sandbox.refuse").unwrap()["reason"],
            "disk-floor"
        );
    });
}

/// The re-review's HIGH: renaming files in a loop, within a directory and across directories,
/// does not hide data from `stage_size`. The walk runs on the frozen container, so it never
/// meets an entry that vanished between its listing and its `stat`: the verdict is
/// `stage-size`, never `unmeasurable`. A race that rarely fires cannot show a walk that is
/// not frozen, so the host also watches the container's cgroup: it must be seen frozen.
/// The session's own growth has to be enough to wake the walk. Space that other processes free
/// would hide it (THREAT_MODEL §6, a known gap of `stage_size`), so a host file takes that back
/// ([`Held`]).
#[test]
fn rt_ag_09_rename_churn_does_not_evade_stage_size() {
    let _serial = serial();
    rt().block_on(async {
        let x = Lx::with_floor(DiskFloor::default());
        let v = x.f.load(&format!(
            "{}runtime:\n  stage_size: 64MiB\n",
            mounts(&[mount("~/code/other", "/workspace/o", "staged")])
        ));
        let r = x.launch(&v, "churn").await.unwrap();
        let cg = cgroup(&x, &r).await;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let frozen = watch_frozen(vec![cg.clone(), cg.join("container")], stop.clone());
        // The renamer starts first, so every file is moving (within d1, and between d1 and
        // d2) for the whole time the data grows past the limit. The writer opens all four
        // files before the renamer starts and writes through those fds: `dd of=<name>` would
        // re-create a name the renamer had just moved away, and the renamer's next `mv` would
        // then replace that new file, so as little as 24 of the 96 MiB was kept (6c-2: a run
        // ended at 48 MiB, under the limit, and was rightly not killed).
        let script = "cd /workspace/o; mkdir -p d1 d2; \
             exec 3>>d1/f1 4>>d1/f2 5>>d1/f3 6>>d1/f4; \
             (while :; do for i in 1 2 3 4; do mv d1/f$i d1/g$i; mv d1/g$i d2/f$i; \
             mv d2/f$i d1/f$i; done; done) & \
             for fd in 3 4 5 6; do dd if=/dev/zero bs=1M count=24 2>/dev/null >&$fd; done; \
             sleep 30";
        // The same four files, empty and open on the host before the data comes.
        let made = "cd /workspace/o; mkdir -p d1 d2; for i in 1 2 3 4; do : > d1/f$i; done";
        let (code, out) = sh(&r, made).await;
        assert_eq!(code, 0, "{out}");
        let upper = r.paths().stage(0).upper;
        let files = [1, 2, 3, 4].map(|i| upper.join(format!("d1/f{i}")));
        let mut held = Held::start(Fill::at(x.f.root.join("hog")), &files, None, 0);
        let (_, out) = sh(&r, script).await;
        let du = sh(&r, "du -sk /workspace/o").await;
        let gone = gone_within(r.container(), Duration::from_secs(20)).await;
        let saw = held.end();
        assert!(
            gone,
            "not killed: exec {out:?}, du {du:?}, {saw:?}, events {:?}, args {:?}",
            x.events.list(),
            x.events.args("session.resource_limit")
        );
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let seen = frozen.join().unwrap();
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(a["resource"], "stage_size", "{a}");
        assert_eq!(a["reason"], "stage-size", "{a}");
        assert!(
            seen > 0,
            "the container was never seen frozen while it was walked"
        );
        x.stop(r).await;
    });
}

/// From the host, every millisecond until `stop`: how many polls found `frozen 1` in the
/// `cgroup.events` of any of `dirs` (a directory gone reads as not frozen).
fn watch_frozen(
    dirs: Vec<std::path::PathBuf>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::thread::JoinHandle<u64> {
    std::thread::spawn(move || {
        let mut seen = 0;
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            let frozen = dirs.iter().any(|d| {
                std::fs::read_to_string(d.join("cgroup.events"))
                    .is_ok_and(|t| t.lines().any(|l| l == "frozen 1"))
            });
            seen += u64::from(frozen);
            std::thread::sleep(Duration::from_millis(1));
        }
        seen
    })
}

/// How long after the crossing the floor's entry may come: eight of its polls. Never more: a later
/// entry is a finding about the floor.
const ENTRY_WITHIN: Duration = Duration::from_secs(2);

/// How long after the crossing the test may take to see the writer's container gone. Counted from
/// the crossing: before it the floor has nothing to do, and a slow machine takes long to start the
/// writer and to fill the disk. It ends when [`write_until_killed`] is back: its own `podman exec`
/// has returned, `podman container exists` has said no, and the host file is removed. So it is
/// never shorter than the container's own time, and on a loaded disk it can be much longer. Never
/// more: a later end is looked into, and is no reason for a wider limit.
const GONE_WITHIN: Duration = Duration::from_secs(20);

/// When a writer crossed the floor and when the floor's entry came, both since the clock's start.
#[derive(Debug, Default)]
struct Times {
    /// The writer's file holds its first byte.
    first_byte: Option<Duration>,
    /// The last reading at or above the floor before the first one below it, and what the
    /// writer's file held then.
    crossing: Option<(Duration, u64)>,
    /// The first look that found the writer's `session.resource_limit` entry: the other session is
    /// on the same filesystem, so its floor writes one as well.
    entry: Option<Duration>,
    /// What the writer's file held at the last look.
    written: u64,
}

impl Times {
    /// How long after the crossing `at` was; `None` too when it was before it.
    fn after_crossing(&self, at: Duration) -> Option<Duration> {
        self.crossing.and_then(|(c, _)| at.checked_sub(c))
    }

    /// The four times and what was written past the crossing, for a message.
    fn told(&self, gone: Duration) -> String {
        let past = self
            .crossing
            .map(|(_, held)| self.written.saturating_sub(held) / MIB);
        format!(
            "first byte {:?}, crossing {:?}, entry {:?}, container gone {gone:?} after the start; \
             {past:?} MiB written past the crossing",
            self.first_byte,
            self.crossing.map(|(c, _)| c),
            self.entry,
        )
    }
}

/// Looks every few milliseconds for the [`Times`] of a writer, on a thread of its own: the floor
/// under test runs on the test's runtime. A look that is held up makes the time from the crossing
/// to the entry longer, never shorter. The thread ends with the value, also when the test fails.
struct Looker {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Times>>,
}

impl Looker {
    /// `fill` is the file `writer` writes, on the host.
    fn start(started: Instant, x: &Lx, writer: &Running, fill: PathBuf, floor: u64) -> Looker {
        let events = Arc::clone(&x.events);
        let sid = writer.name().strip_prefix("sp-ws-").unwrap().to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let ended = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut t = Times::default();
            let mut above = (Duration::ZERO, 0);
            while !ended.load(Ordering::Relaxed) {
                let at = started.elapsed();
                t.written = std::fs::metadata(&fill).map_or(0, |m| m.blocks() * 512);
                if t.written > 0 {
                    t.first_byte.get_or_insert(at);
                }
                if t.crossing.is_none() {
                    if free_now() < floor {
                        t.crossing = Some(above);
                    } else {
                        above = (at, t.written);
                    }
                }
                let its = |e: &String| e.contains("session.resource_limit") && e.contains(&sid);
                if t.entry.is_none() && events.debug().iter().any(its) {
                    t.entry = Some(started.elapsed());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            t
        });
        Looker {
            stop,
            thread: Some(thread),
        }
    }

    fn end(mut self) -> Times {
        self.stop.store(true, Ordering::Relaxed);
        let thread = self.thread.take().expect("ended once");
        thread.join().expect("the looker")
    }
}

impl Drop for Looker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// One session busy with a walk of a large tree does not delay another session's floor: the floor
/// never waits for the walk permit, and so for no other session's walk. The busy session's
/// `podman pause` is held, and its stage task takes the one walk permit before it pauses, so the
/// permit is held from before the writer starts until its container is gone. The floor's entry
/// comes within [`ENTRY_WITHIN`] of the crossing, and the writer's container is gone within
/// [`GONE_WITHIN`] of it. Control, first, in-test: that session's `podman pause` is seen held; and
/// it is still held at the end.
#[test]
fn rt_ag_09_a_busy_walk_does_not_delay_another_sessions_floor() {
    let Some(_serial) = floor_serial("rt_ag_09_a_busy_walk_does_not_delay_another_sessions_floor")
    else {
        return;
    };
    rt().block_on(async {
        // In here, so that a failure ends the hold before the runtime waits for its commands.
        let (dir, _cleanup) = holding("busy-walk");
        let (floor, x) = floor_and(START_ROOM, |floor| {
            Lx::with_floor_and_podman(floor, |real| holding_podman(&dir, real))
        });
        let tree = x.f.load(&format!(
            "{}runtime:\n  stage_size: 32MiB\n",
            mounts(&[mount("~/code/other", "/workspace/o", "staged")])
        ));
        let busy = x.launch(&tree, "busy").await.unwrap();
        let script = "cd /workspace/o; for d in $(seq 1 100); do mkdir t$d; \
             (cd t$d; seq 1 2000 | xargs touch); done";
        let (code, out) = sh(&busy, script).await;
        assert_eq!(code, 0, "{out}");
        let rw =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let writer = x.launch(&rw, "writer").await.unwrap();
        let mut hog = Fill::at(x.f.root.join("hog"));
        // The host file's growth wakes the busy session's stage task; its walk before this one may
        // make it wait first. A walk that ends just after the growth counts it as measured and
        // wakes nothing, so the file goes and grows again until the pause is there.
        std::fs::write(dir.join("holdpause"), b"").unwrap();
        hog.down_to(floor + 768 * MIB);
        let held = || std::fs::read_to_string(dir.join("pausing")).unwrap_or_default();
        let end = Instant::now() + Duration::from_secs(60);
        let mut again = Instant::now() + Duration::from_secs(5);
        while !held().contains(busy.container()) {
            assert!(Instant::now() < end, "control: no walk: {:?}", held());
            if Instant::now() >= again {
                drop(hog);
                // More than two of the floor's polls, so that it reads the space as free.
                tokio::time::sleep(Duration::from_millis(600)).await;
                hog = Fill::at(x.f.root.join("hog"));
                hog.down_to(floor + 768 * MIB);
                again = Instant::now() + Duration::from_secs(5);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        hog.down_to(floor + 768 * MIB);
        let started = Instant::now();
        let fill = x.f.root.join("home/code/myproject/fill");
        let looker = Looker::start(started, &x, &writer, fill.clone(), floor);
        write_until_killed(&writer, ("/workspace/p/fill", fill), hog, floor, 768 * MIB).await;
        let gone = started.elapsed();
        let still_held = held().contains(busy.container());
        let times = looker.end();
        let told = times.told(gone);
        assert!(still_held, "control: the walk ended before that: {told}");
        let entry = times.entry.and_then(|e| times.after_crossing(e));
        assert!(
            entry.is_some_and(|e| e <= ENTRY_WITHIN),
            "the floor's entry came {entry:?} after the crossing: {told}"
        );
        let killed = times.after_crossing(gone);
        assert!(
            killed.is_some_and(|k| k < GONE_WITHIN),
            "the writer was gone {killed:?} after the crossing: {told}"
        );
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(a["reason"], "disk-floor", "{a}");
        std::fs::remove_file(dir.join("holdpause")).unwrap();
        x.stop(writer).await;
        x.stop(busy).await;
    });
}
