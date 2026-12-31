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
//! A test of the floor whose disk-free lock never came free has not run: under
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
use sallyd::sandbox::{CleanupSchedule, DiskFloor, LaunchError, RoleRunning, Running};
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

/// The tests of the floor, those of a refused launch too: the disk-free lock first (a mutation run
/// in either worktree frees and takes gigabytes and so moves their margin), then [`serial`].
/// `None`: the lock never came free, so test `name` has not run; under the wrapper it is listed
/// for a re-run and the caller returns at once.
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
    sh_then(r, script, || ()).await
}

/// [`sh`], with `then` called once the script runs, the gate is free and no other `podman exec` of
/// this is under way.
async fn sh_then(r: &Running, script: &str, then: impl FnOnce()) -> (i32, String) {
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
    then();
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
    write_and_wait(r, (path, host), hog, floor, room, None)
        .await
        .killed("");
}

/// What [`write_and_wait`] saw.
struct Wrote {
    /// Whether the container was gone in time.
    gone: bool,
    saw: fill::Figures,
}

impl Wrote {
    /// The writer was killed, and made the crossing itself. `told` ends the message of a failure.
    fn killed(&self, told: &str) {
        let Wrote { gone, saw } = self;
        assert!(*gone, "not killed: {saw:?} {told}");
        assert!(saw.written >= WRITER_STRETCH, "crossing: {saw:?} {told}");
    }
}

/// [`write_until_killed`] without its checks, for a caller with more to say when they fail. With
/// `go`, a file in the container and on the host, the writer waits for it, and the host makes it
/// when no `podman exec` of the test but the writer's own is under way: one that still starts when
/// the floor freezes the container holds up podman's kill (PROBE_NOTES). Control, in-test: the
/// writer has written nothing by then.
async fn write_and_wait(
    r: &Running,
    (path, host): (&str, PathBuf),
    hog: Fill,
    floor: u64,
    room: u64,
    go: Option<(&str, PathBuf)>,
) -> Wrote {
    let (code, out) = sh(r, &format!(": > {path}")).await;
    assert_eq!(code, 0, "{out}");
    let on_host = host.clone();
    let mut held = Held::start(hog, &[host], Some(floor + room), floor + WRITER_STRETCH);
    let count = 2 * room / MIB;
    let write = format!("dd if=/dev/zero of={path} bs=1M count={count} 2>/dev/null; sleep 30");
    let _ = match go {
        None => sh(r, &write).await,
        Some((inside, outside)) => {
            let script = format!("while [ ! -e {inside} ]; do sleep 0.1; done; {write}");
            let give = || {
                let size = std::fs::metadata(&on_host).unwrap().len();
                assert_eq!(size, 0, "control: the writer did not wait");
                std::fs::write(outside, b"").unwrap();
            };
            sh_then(r, &script, give).await
        }
    };
    let gone = gone_within(r.container(), Duration::from_secs(20)).await;
    let saw = held.end();
    Wrote { gone, saw }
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

/// How long after the crossing a session may still run: one reading's wait (250 ms), the reading
/// and the freeze.
const FROZEN_WITHIN: Duration = Duration::from_millis(500);

/// The room a paced writer has before the host crosses the floor.
const PACED_ROOM: u64 = 256 * MIB;

/// Appends a few bytes to `<dir>/ticks` every 10 ms, in the background. Small and paced, so that
/// no call of it is long in the kernel: a freeze waits for those, and one that takes over 100 ms
/// ends in a kill.
fn paced(dir: &str) -> String {
    format!("(while :; do echo tick >> {dir}/ticks; sleep 0.01; done) >/dev/null 2>&1 &")
}

/// What the kernel says of a container's cgroup, read on the host. Its scope is what the floor
/// freezes; the one inside it is what podman pauses.
#[derive(Clone)]
struct Scope(PathBuf);

impl Scope {
    async fn of(x: &Lx, r: &Running) -> Scope {
        Scope(cgroup(x, r.container()).await)
    }

    fn has(&self, file: &str, line: &str) -> bool {
        std::fs::read_to_string(self.0.join(file)).is_ok_and(|t| t.lines().any(|l| l == line))
    }

    /// Whether every process is frozen: a cgroup reads so when it or the one above it is.
    fn frozen(&self) -> bool {
        self.has("container/cgroup.events", "frozen 1")
    }

    /// Whether the scope itself is asked to be frozen, which podman never does.
    fn asked(&self) -> bool {
        self.has("cgroup.freeze", "1")
    }

    /// Whether a process of it is left. It says no only on the kernel's word: `populated 0`, or the
    /// scope is gone. Any other answer is an error, and no end.
    fn populated(&self) -> std::io::Result<bool> {
        let gone = [
            rustix::io::Errno::NOENT.raw_os_error(),
            rustix::io::Errno::NODEV.raw_os_error(),
        ];
        match std::fs::read_to_string(self.0.join("cgroup.events")) {
            Ok(t) if t.lines().any(|l| l == "populated 1") => Ok(true),
            Ok(t) if t.lines().any(|l| l == "populated 0") => Ok(false),
            Ok(t) => Err(std::io::Error::other(t)),
            Err(e) if e.raw_os_error().is_some_and(|n| gone.contains(&n)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// [`Self::populated`], for a test that is red on an error.
    fn alive(&self) -> bool {
        self.populated().expect("cgroup.events")
    }
}

/// Waits up to 20 s for `f`.
async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < end, "never came: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The size of a paced writer's file, once it is seen to grow.
async fn growing(ticks: &std::path::Path) -> u64 {
    let size = || std::fs::metadata(ticks).map_or(0, |m| m.len());
    let before = size();
    until("control: the writer writes", || size() > before).await;
    size()
}

/// What the host saw while the daemon's loop was held.
struct Stopped {
    /// From the crossing to the first `frozen 1` of the container's cgroup, if it came in time.
    after: Option<Duration>,
    /// From the crossing until no process was left, if that came.
    dead: Option<Duration>,
    /// The writer's file when it was frozen, and just before the loop ran again.
    written: (u64, u64),
}

/// Holds this thread, and so the runtime on it, for `hold` in a plain sleep, while a thread of
/// the host crosses the floor with `hog` and looks at the container of `scope`.
fn cross_with_the_loop_held(
    hold: Duration,
    hog: Fill,
    floor: u64,
    scope: Scope,
    ticks: PathBuf,
) -> (Stopped, Fill) {
    let size = move || std::fs::metadata(&ticks).unwrap().len();
    let host = std::thread::spawn(move || {
        hog.down_to(floor - HOLD);
        let crossed = Instant::now();
        // Seen before the loop runs again, with half a second to spare.
        let last = crossed + hold - Duration::from_millis(500);
        let (mut after, mut dead, mut then) = (None, None, 0);
        while Instant::now() < last {
            if after.is_none() && scope.frozen() {
                after = Some(crossed.elapsed());
                then = size();
            }
            if dead.is_none() && !scope.alive() {
                dead = Some(crossed.elapsed());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let written = (then, size());
        let saw = Stopped {
            after,
            dead,
            written,
        };
        (saw, hog)
    });
    std::thread::sleep(hold);
    host.join().unwrap()
}

/// The floor does not wait for the daemon's loop. The launcher runs on this test's one-thread
/// runtime, as `sallyd`'s does on its own. The loop is held on purpose, by a plain sleep of 5 s,
/// and the host crosses the floor meanwhile: the container is frozen within [`FROZEN_WITHIN`],
/// and its writer writes nothing more. The entry and the kill follow once the loop runs again.
/// Controls, in-test: the writer writes, and the container is not frozen, until the crossing; and
/// no entry is there while the loop is held, so the loop did not run in between.
#[test]
fn rt_ag_09_a_held_loop_does_not_delay_the_floor() {
    let Some(_serial) = floor_serial("rt_ag_09_a_held_loop_does_not_delay_the_floor") else {
        return;
    };
    rt().block_on(async {
        let (floor, x) = floor_and_launcher(START_ROOM);
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let r = x.launch(&v, "held-loop").await.unwrap();
        let scope = Scope::of(&x, &r).await;
        assert_eq!(sh(&r, &paced("/workspace/p")).await.0, 0);
        let ticks = x.f.root.join("home/code/myproject/ticks");
        let hog = Fill::at(x.f.root.join("hog"));
        hog.down_to(floor + PACED_ROOM);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        growing(&ticks).await;
        assert!(!scope.frozen(), "control: not frozen above the floor");
        assert_eq!(x.events.list(), ["sandbox.launch"], "control");

        let hold = Duration::from_secs(5);
        let (saw, hog) = cross_with_the_loop_held(hold, hog, floor, scope, ticks);
        assert_eq!(
            x.events.list(),
            ["sandbox.launch"],
            "control: the loop was not held"
        );
        assert!(
            saw.after.is_some_and(|t| t <= FROZEN_WITHIN),
            "frozen after {:?}",
            saw.after
        );
        assert_eq!(saw.written.0, saw.written.1, "written while frozen");
        assert!(saw.dead.is_none(), "the kill is the loop's: {:?}", saw.dead);
        assert!(gone_while_held_below(r.container(), &hog, floor).await);
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(a["reason"], "disk-floor", "{a}");
        assert_eq!(a["filesystem"], "filesystem.mounts[0]", "{a}");
        assert_eq!(a["held"], "frozen", "{a}");
        x.stop(r).await;
    });
}

/// A frozen session ends also when the loop does not come back: 10 s after the freeze the floor's
/// own thread kills it, while the loop is still held. The entry follows, and says so. Control,
/// in-test: it was alive until then, so the kill is that one.
#[test]
fn rt_ag_09_a_frozen_session_ends_while_the_loop_is_held() {
    let Some(_serial) = floor_serial("rt_ag_09_a_frozen_session_ends_while_the_loop_is_held")
    else {
        return;
    };
    rt().block_on(async {
        let (floor, x) = floor_and_launcher(START_ROOM);
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let r = x.launch(&v, "held-long").await.unwrap();
        let scope = Scope::of(&x, &r).await;
        assert_eq!(sh(&r, &paced("/workspace/p")).await.0, 0);
        let ticks = x.f.root.join("home/code/myproject/ticks");
        let hog = Fill::at(x.f.root.join("hog"));
        hog.down_to(floor + PACED_ROOM);
        growing(&ticks).await;

        let hold = Duration::from_secs(13);
        let (saw, _hog) = cross_with_the_loop_held(hold, hog, floor, scope, ticks);
        let none = ["sandbox.launch"];
        assert_eq!(x.events.list(), none, "control: the loop was not held");
        assert!(saw.after.is_some(), "control: frozen first");
        let dead = saw.dead.expect("still alive after 12.5 s");
        assert!(dead >= Duration::from_secs(10), "control: {dead:?}");
        until("the entry", || x.events.list().len() > 1).await;
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(
            (&a["reason"], &a["held"]),
            (&json!("disk-floor"), &json!("killed"))
        );
        x.stop(r).await;
        let all = ["sandbox.launch", "session.resource_limit", "sandbox.stop"];
        assert_eq!(x.events.list(), all);
    });
}

/// A podman that notes each command it is given and does as the test says, by files in its own
/// folder: `hold-<verb>` keeps a command from beginning, `after-<verb>` keeps one that is done
/// from returning and has it noted as held (for `pause`, `unpause` and `start`), `fail-<verb>` makes
/// one fail without running it, and `spoil-<verb>` makes one that ran report a failure.
struct Gates(PathBuf, #[allow(dead_code)] RemoveOnDrop);

impl Gates {
    fn make(tag: &str) -> Gates {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("gates-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Gates(dir.clone(), RemoveOnDrop(dir))
    }

    fn wrap(&self, real: &std::path::Path) -> PathBuf {
        wrap_podman(&self.0, real, |at, real| {
            format!(
                "#!/bin/sh\nv=; skip=\nfor a; do\n\
                 if [ -n \"$skip\" ]; then skip=; continue; fi\n\
                 case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
                 done\n\
                 echo \"$v\" >>'{at}/log'\n\
                 while [ -e \"{at}/hold-$v\" ]; do sleep 0.05; done\n\
                 [ -e \"{at}/fail-$v\" ] && exit 125\n\
                 case \"$v\" in pause|unpause|start) ;; *) exec '{real}' \"$@\" ;; esac\n\
                 '{real}' \"$@\"; s=$?\n\
                 echo \"$v done\" >>'{at}/log'\n\
                 if [ -e \"{at}/after-$v\" ]; then\n\
                 echo \"$v held\" >>'{at}/log'\n\
                 while [ -e \"{at}/after-$v\" ]; do sleep 0.05; done\n\
                 fi\n\
                 [ -e \"{at}/spoil-$v\" ] && exit 125\n\
                 exit $s\n"
            )
        })
    }

    fn set(&self, what: &[&str]) {
        for w in what {
            std::fs::write(self.0.join(w), b"").unwrap();
        }
    }

    fn lift(&self, what: &[&str]) {
        for w in what {
            std::fs::remove_file(self.0.join(w)).unwrap();
        }
    }

    /// How often `line` was noted.
    fn noted(&self, line: &str) -> usize {
        let log = std::fs::read_to_string(self.0.join("log")).unwrap_or_default();
        log.lines().filter(|l| *l == line).count()
    }
}

/// A launcher over `gates` with its floor `START_ROOM` below the free space and short pauses in a
/// failed launch's cleanup, and the floor.
fn gated_floor(gates: &Gates) -> (u64, Lx) {
    let floor = free_now()
        .checked_sub(START_ROOM)
        .filter(|f| *f >= 8192 * MIB)
        .expect("the floor tests need 10 GiB free");
    let at = DiskFloor {
        min_bytes: floor,
        percent: 0,
    };
    let cleanup = CleanupSchedule::with_pauses([Duration::from_millis(100); 9]);
    let x = Lx::with_floor_podman_and_cleanup(at, |real| gates.wrap(real), cleanup);
    (floor, x)
}

/// A staged session whose limit the host file passes on its way to the floor, so that it is
/// measured then.
fn measured_soon() -> String {
    let staged = mounts(&[mount("~/code/other", "/workspace/o", "staged")]);
    format!("{staged}runtime:\n  stage_size: 64MiB\n")
}

/// Every way of podman's to thaw a container leaves one alone that the floor froze. The floor is
/// crossed while a measurement has the container paused; the measurement ends and unpauses it.
/// Then the test pauses and unpauses it once more, by the command that a measurement which is cut
/// short leaves behind. Neither lets a process run: the writer's file does not grow. The kill is
/// held back meanwhile, and ends the session at last. Controls, in-test: the measurement had it
/// paused, its unpause ran and the inner cgroup is thawed; and the writer wrote before.
#[test]
fn rt_ag_09_no_unpause_thaws_what_the_floor_froze() {
    let Some(_serial) = floor_serial("rt_ag_09_no_unpause_thaws_what_the_floor_froze") else {
        return;
    };
    let gates = Gates::make("thaw");
    rt().block_on(async {
        let (floor, x) = gated_floor(&gates);
        let r = x.launch(&x.f.load(&measured_soon()), "thaw").await.unwrap();
        let scope = Scope::of(&x, &r).await;
        assert_eq!(sh(&r, &paced("/workspace/o")).await.0, 0);
        let ticks = r.paths().stage(0).upper.join("ticks");
        growing(&ticks).await;
        // Whatever else writes on this filesystem may have made a measurement due already. With
        // the gate, which each holds from before its pause until after its unpause, none is under
        // way here, so the next one is held at its pause.
        let gate = r.exec_gate();
        let between = gate.lock().await;
        gates.set(&["after-pause", "hold-kill", "hold-rm"]);
        drop(between);
        let hog = Fill::at(x.f.root.join("hog"));
        hog.down_to(floor + PACED_ROOM);
        until("a held measurement", || {
            // Then something else filled this disk past the floor, and the freeze is the floor's.
            assert!(
                !scope.asked(),
                "the floor acted before a held measurement was seen"
            );
            gates.noted("pause held") > 0
        })
        .await;
        assert!(scope.frozen() && !scope.asked(), "control: podman's pause");
        let unpaused = gates.noted("unpause done");

        hog.down_to(floor - HOLD);
        until("the floor's freeze", || scope.asked()).await;
        let size = || std::fs::metadata(&ticks).unwrap().len();
        let then = size();
        gates.lift(&["after-pause"]);
        until("the measurement's unpause", || {
            gates.noted("unpause done") > unpaused
        })
        .await;
        let thawed = || scope.has("container/cgroup.freeze", "0");
        assert!(thawed(), "control: podman thawed its own");
        assert!(scope.frozen(), "thawed by the measurement's end");
        for verb in ["pause", "unpause"] {
            x.hermetic(&[verb.into(), r.container().into()]).await;
        }
        assert!(thawed(), "control");
        assert!(scope.frozen(), "thawed by an unpause");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(size(), then, "written while frozen");

        gates.lift(&["hold-kill", "hold-rm"]);
        assert!(gone_while_held_below(r.container(), &hog, floor).await);
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(
            (&a["reason"], &a["held"]),
            (&json!("disk-floor"), &json!("frozen"))
        );
        x.stop(r).await;
    });
}

/// A removal that fails does not thaw what the floor froze: it is killed through its cgroup before
/// the next try, although podman can neither kill nor remove it. Control, in-test: both failed,
/// and the container was alive then.
#[test]
fn rt_ag_09_a_failed_removal_kills_what_the_floor_froze() {
    let Some(_serial) = floor_serial("rt_ag_09_a_failed_removal_kills_what_the_floor_froze") else {
        return;
    };
    let gates = Gates::make("retry");
    rt().block_on(async {
        let (floor, x) = gated_floor(&gates);
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
        let r = x.launch(&v, "retry").await.unwrap();
        let scope = Scope::of(&x, &r).await;
        assert_eq!(sh(&r, &paced("/workspace/p")).await.0, 0);
        let ticks = x.f.root.join("home/code/myproject/ticks");
        let hog = Fill::at(x.f.root.join("hog"));
        hog.down_to(floor + PACED_ROOM);
        growing(&ticks).await;
        // Before the first `rm` of the kill, which waits for the test.
        let removals = gates.noted("rm");
        gates.set(&["fail-kill", "hold-rm", "fail-rm"]);
        hog.down_to(floor - HOLD);
        let crossed = Instant::now();
        until("the first removal", || gates.noted("rm") > removals).await;
        assert!(scope.frozen() && scope.alive(), "control: frozen, not dead");
        let then = std::fs::metadata(&ticks).unwrap().len();
        gates.lift(&["hold-rm"]);
        until("its end", || !scope.alive()).await;
        assert!(
            crossed.elapsed() < Duration::from_secs(9),
            "ended by the floor's own thread, not by the removal"
        );
        assert_eq!(gates.noted("unpause"), 0, "thawed for the retry");
        assert_eq!(std::fs::metadata(&ticks).unwrap().len(), then);
        gates.lift(&["fail-kill", "fail-rm"]);
        assert!(gone_while_held_below(r.container(), &hog, floor).await);
        x.stop(r).await;
    });
}

/// The floor can act while a removal is being tried again for another reason: here the
/// `stage_size` limit ended the session, and podman can neither kill nor remove it, so each try
/// thaws it. From the floor's act on it is killed through its cgroup and not thawed: the floor is
/// looked at before each try, not once for all of them. One unpause may have been under way.
/// Control, in-test: it was thawed for a retry, and alive, before the crossing.
#[test]
fn rt_ag_09_the_floor_is_looked_at_before_each_removal_retry() {
    let Some(_serial) = floor_serial("rt_ag_09_the_floor_is_looked_at_before_each_removal_retry")
    else {
        return;
    };
    let gates = Gates::make("each-retry");
    rt().block_on(async {
        let (floor, x) = gated_floor(&gates);
        let hog = Fill::at(x.f.root.join("hog"));
        let r = x
            .launch(&x.f.load(&measured_soon()), "each-retry")
            .await
            .unwrap();
        let scope = Scope::of(&x, &r).await;
        gates.set(&["fail-kill", "fail-rm"]);
        let over = "dd if=/dev/zero of=/workspace/o/big bs=1M count=80 2>/dev/null";
        let _ = sh(&r, over).await;
        // On its way to the floor the host file makes the measurement due.
        hog.down_to(floor + PACED_ROOM);
        until("the stage limit", || limits(&x) == ["stage-size"]).await;
        let measured = gates.noted("unpause");
        until("a retry", || gates.noted("unpause") > measured).await;
        assert!(scope.alive(), "control: podman cannot end it");
        hog.down_to(floor - HOLD);
        let crossed = Instant::now();
        until("the floor's freeze", || scope.asked()).await;
        let acted = gates.noted("unpause");
        until("its end", || !scope.alive()).await;
        assert!(
            crossed.elapsed() < Duration::from_secs(9),
            "ended by the floor's own thread, not by the removal"
        );
        assert!(gates.noted("unpause") <= acted + 1, "thawed for a retry");
        gates.lift(&["fail-kill", "fail-rm"]);
        assert!(gone_while_held_below(r.container(), &hog, floor).await);
        x.stop(r).await;
    });
}

/// The room left when a first measurement has been made due, far enough above [`PACED_ROOM`] that
/// the rest of the way makes another one due.
const FIRST_ROOM: u64 = 1024 * MIB;

/// A measurement that was due before the floor froze the session does not begin after it. The
/// test holds the session's exec gate, which a measurement waits for, over the crossing. Control,
/// in-test: growth of the same kind begins one while the gate is free.
#[test]
fn rt_ag_09_no_measurement_begins_once_the_floor_froze() {
    let Some(_serial) = floor_serial("rt_ag_09_no_measurement_begins_once_the_floor_froze") else {
        return;
    };
    let gates = Gates::make("late-walk");
    rt().block_on(async {
        let (floor, x) = gated_floor(&gates);
        let r = x
            .launch(&x.f.load(&measured_soon()), "late-walk")
            .await
            .unwrap();
        let scope = Scope::of(&x, &r).await;
        let hog = Fill::at(x.f.root.join("hog"));
        hog.down_to(floor + FIRST_ROOM);
        until("control: a measurement", || gates.noted("unpause done") > 0).await;
        gates.set(&["hold-kill", "hold-rm"]);
        let gate = r.exec_gate();
        let held = gate.lock().await;
        let begun = gates.noted("pause");
        hog.down_to(floor + PACED_ROOM);
        // Measurements are 2 s apart at least. After that and several readings the growth is seen
        // and the next one waits for the gate.
        tokio::time::sleep(Duration::from_millis(3500)).await;
        hog.down_to(floor - HOLD);
        until("the floor's freeze", || scope.asked()).await;
        drop(held);
        // The gate is given in turn, so this comes after the measurement had it.
        let after = tokio::time::timeout(Duration::from_secs(5), gate.lock()).await;
        assert!(after.is_ok(), "the gate is not free");
        drop(after);
        assert_eq!(gates.noted("pause"), begun, "a measurement began");
        gates.lift(&["hold-kill", "hold-rm"]);
        assert!(gone_while_held_below(r.container(), &hog, floor).await);
        x.stop(r).await;
    });
}

/// How long after the crossing a process of a frozen container may still be there when a command
/// holds up podman's kill: the 10 s until the floor's thread kills, and some room.
const ENDED_WITHIN: Duration = Duration::from_secs(15);

/// A command begun in a frozen container, or still starting when it was frozen, cannot start, and
/// holds the session's exec gate; podman's own kill and removal wait behind it (PROBE_NOTES). The
/// session and the command end all the same: no process is left [`ENDED_WITHIN`] after the
/// crossing. Controls, a pair, each enough alone: the command gives up by itself 10 s after it was
/// begun (`START_LIMIT`), and the floor's thread kills through the cgroup 10 s after the freeze.
/// In-test: the floor froze the container and did not kill it, and the gate was held meanwhile.
/// The test's tools have operations of their own, which the kill does not close: in the product a
/// command gets this far only between the freeze and that.
#[test]
fn rt_ag_09_a_command_begun_in_a_frozen_session_ends_with_it() {
    let Some(_serial) = floor_serial("rt_ag_09_a_command_begun_in_a_frozen_session_ends_with_it")
    else {
        return;
    };
    let gates = Gates::make("frozen-exec");
    rt().block_on(async {
        let (floor, x) = gated_floor(&gates);
        let rw = mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]);
        let v =
            x.f.load(&format!("{rw}tools:\n  builtin: [shell]\n  shell: allow\n"));
        let r = x.launch(&v, "frozen-exec").await.unwrap();
        let scope = Scope::of(&x, &r).await;
        let s = session(&x, &v, &r, Duration::from_secs(30));
        let touch = |name: &str| json!({"cmd": ["touch", format!("/workspace/p/{name}")]});
        let out = s.call("shell", touch("before")).await;
        assert!(!out.is_error, "control: {}", out.text);
        gates.set(&["hold-kill", "hold-rm"]);
        let hog = Fill::at(x.f.root.join("hog"));
        hog.down_to(floor + PACED_ROOM);
        let crossed = Instant::now();
        hog.down_to(floor - HOLD);
        until("the floor's freeze", || scope.frozen()).await;

        let gate = r.exec_gate();
        let host = async {
            until("control: the command has the gate", || {
                gate.try_lock().is_err()
            })
            .await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(gate.try_lock().is_err(), "control: it did not start");
            assert!(
                scope.asked() && scope.alive(),
                "control: killed, so not seen frozen within 100 ms (a loaded host?)"
            );
            gates.lift(&["hold-kill", "hold-rm"]);
            // From the kernel, not through podman, whose commands are what waits.
            while scope.alive() {
                let after = crossed.elapsed();
                assert!(after < ENDED_WITHIN, "a process is left {after:?} after it");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            until("the gate", || gate.try_lock().is_ok()).await;
        };
        let (out, ()) = tokio::join!(s.call("shell", touch("after")), host);
        assert!(out.is_error, "{}", out.text);
        let project = x.f.root.join("home/code/myproject");
        assert!(project.join("before").exists() && !project.join("after").exists());
        assert!(gone_while_held_below(r.container(), &hog, floor).await);
        x.stop(r).await;
    });
}

/// The reasons of every `session.resource_limit` so far.
fn limits(x: &Lx) -> Vec<String> {
    let all = x.events.all();
    let of = all.iter().filter(|(e, _)| e == "session.resource_limit");
    of.map(|(_, a)| a["reason"].as_str().unwrap().to_owned())
        .collect()
}

/// The floor's entry is written also when something else is ending the session already: the
/// `stage_size` limit, whose kill is held back, and a stop, whose removal is. Each time the
/// container is frozen meanwhile.
#[test]
fn rt_ag_09_the_floor_has_its_entry_whoever_ends_the_session() {
    let Some(_serial) = floor_serial("rt_ag_09_the_floor_has_its_entry_whoever_ends_the_session")
    else {
        return;
    };
    let gates = Gates::make("both");
    rt().block_on(async {
        let (floor, x) = gated_floor(&gates);
        let hog = Fill::at(x.f.root.join("hog"));
        let v = x.f.load(&measured_soon());
        let r = x.launch(&v, "stage-first").await.unwrap();
        let scope = Scope::of(&x, &r).await;
        gates.set(&["hold-kill", "hold-rm"]);
        let over = "dd if=/dev/zero of=/workspace/o/big bs=1M count=80 2>/dev/null";
        let _ = sh(&r, over).await;
        // On its way to the floor the host file makes the measurement due.
        hog.down_to(floor + PACED_ROOM);
        until("the stage limit", || limits(&x) == ["stage-size"]).await;
        hog.down_to(floor - HOLD);
        until("the floor's entry", || limits(&x).len() > 1).await;
        assert_eq!(limits(&x), ["stage-size", "disk-floor"]);
        assert!(scope.asked() && scope.alive(), "frozen, and not yet killed");
        gates.lift(&["hold-kill", "hold-rm"]);
        assert!(gone_while_held_below(r.container(), &hog, floor).await);
        x.stop(r).await;
        assert_eq!(limits(&x).len(), 2, "once each");
    });
    let gates = Gates::make("stop-first");
    rt().block_on(async {
        let (floor, x) = gated_floor(&gates);
        let hog = Fill::at(x.f.root.join("hog"));
        let v = x.f.load(&writes_no_host_folder());
        let r = x.launch(&v, "stop-first").await.unwrap();
        let removals = gates.noted("rm");
        gates.set(&["hold-kill", "hold-rm"]);
        let host = async {
            until("the stop's removal", || gates.noted("rm") > removals).await;
            assert_eq!(x.events.list(), ["sandbox.launch", "sandbox.stop"]);
            hog.down_to(floor - HOLD);
            until("the floor's entry", || !limits(&x).is_empty()).await;
            gates.lift(&["hold-kill", "hold-rm"]);
        };
        tokio::join!(x.stop(r), host);
        let all = ["sandbox.launch", "sandbox.stop", "session.resource_limit"];
        assert_eq!(x.events.list(), all);
    });
}

/// The floor holds from before the container starts, so also while a launch still looks at what it
/// started, and a launch that then fails has the floor's entry before its refusal. Here the
/// `start` ran, and reports a failure once the floor has acted. The cleanup, whose `rm` fails too,
/// kills the frozen container and never thaws it.
#[test]
fn rt_ag_09_a_launch_is_held_to_the_floor_from_its_start() {
    let Some(_serial) = floor_serial("rt_ag_09_a_launch_is_held_to_the_floor_from_its_start")
    else {
        return;
    };
    let gates = Gates::make("launching");
    rt().block_on(async {
        let (floor, x) = gated_floor(&gates);
        let hog = Fill::at(x.f.root.join("hog"));
        let v = x.f.load(&writes_no_host_folder());
        gates.set(&["after-start", "spoil-start"]);
        let host = async {
            until("the start", || gates.noted("start done") > 0).await;
            assert_eq!(x.events.list(), ["sandbox.launch"], "control");
            hog.down_to(floor - HOLD);
            until("the floor's act", || {
                x.oplog_text()
                    .contains("the free-space floor ended a session")
            })
            .await;
            // Podman does not remove it either: the cleanup ends it through its cgroup.
            gates.set(&["fail-rm"]);
            gates.lift(&["after-start"]);
        };
        let (launched, ()) = tokio::join!(x.launch(&v, "launching"), host);
        let e = launched.unwrap_err();
        assert!(
            matches!(e, LaunchError::Command { verb: "start", .. }),
            "{e}"
        );
        let all = ["sandbox.launch", "session.resource_limit", "sandbox.refuse"];
        assert_eq!(x.events.list(), all);
        assert_eq!(limits(&x), ["disk-floor"]);
        assert_eq!(gates.noted("unpause"), 0, "thawed by the cleanup");
        assert!(!x.listed(), "nothing is left");
    });
}

/// A failed launch's cleanup gives up when podman neither removes the container nor says whether
/// it is there. The container may still run, so it is held to the floor all the same: frozen at
/// the crossing, with its entry, and killed 10 s later by the floor's own thread. Control,
/// in-test: it ran, and was not frozen, after the cleanup had given up.
#[test]
fn rt_ag_09_a_container_the_cleanup_gave_up_on_is_held_to_the_floor() {
    let Some(_serial) =
        floor_serial("rt_ag_09_a_container_the_cleanup_gave_up_on_is_held_to_the_floor")
    else {
        return;
    };
    let gates = Gates::make("given-up");
    rt().block_on(async {
        let (floor, x) = gated_floor(&gates);
        let hog = Fill::at(x.f.root.join("hog"));
        let v = x.f.load(&writes_no_host_folder());
        gates.set(&["after-start", "spoil-start"]);
        let host = async {
            until("the start", || gates.noted("start done") > 0).await;
            gates.set(&["fail-rm", "fail-container"]);
            gates.lift(&["after-start"]);
        };
        let (launched, ()) = tokio::join!(x.launch(&v, "given-up"), host);
        assert!(launched.is_err());
        until("the end of the cleanup", || {
            x.events.args("sandbox.cleanup_abandoned").is_some()
        })
        .await;
        let name = format!("sp-ws-{}-given-up", x.scope);
        let scope = Scope(cgroup(&x, &name).await);
        assert!(scope.alive() && !scope.frozen(), "control: it runs");
        hog.down_to(floor - HOLD);
        until("the floor's freeze", || scope.asked()).await;
        until("the floor's entry", || limits(&x) == ["disk-floor"]).await;
        until("its end", || !scope.alive()).await;
        gates.lift(&["fail-rm", "fail-container"]);
    });
}

/// Once a failed launch has its refusal, a log that hangs holds back no further try at its cleanup.
/// The floor is crossed while a try is under way that podman lets fail: the entry is asked for with
/// the container still there, and with that entry held the next removal begins all the same. Only
/// the cleanup's own last entry waits, and follows the floor's: `sandbox.cleaned` once podman
/// removes the container, `sandbox.cleanup_abandoned` when it never does. Controls, in-test: the
/// launch failed at its `start`, with nothing crossed; the floor's entry is seen waiting, and then
/// the cleanup's end behind it.
#[test]
fn rt_ag_09_a_log_that_hangs_does_not_hold_back_a_failed_launchs_cleanup() {
    let Some(_serial) =
        floor_serial("rt_ag_09_a_log_that_hangs_does_not_hold_back_a_failed_launchs_cleanup")
    else {
        return;
    };
    for (tag, last) in [
        ("hangs-cleaned", "sandbox.cleaned"),
        ("hangs-given-up", "sandbox.cleanup_abandoned"),
    ] {
        let gates = Gates::make(tag);
        rt().block_on(a_crossing_during_the_retries(&gates, tag, last));
    }
}

/// One leg: the cleanup of the launch `tag` ends with the entry `last`.
async fn a_crossing_during_the_retries(gates: &Gates, tag: &str, last: &str) {
    let (floor, x) = gated_floor(gates);
    let hog = Fill::at(x.f.root.join("hog"));
    let v = x.f.load(&writes_no_host_folder());
    let id = x.paths(tag).id().as_str().to_owned();
    // Not before the start: the launch removes its probe through the same podman.
    gates.set(&["after-start", "spoil-start"]);
    let host = async {
        until("the start", || gates.noted("start done") > 0).await;
        gates.set(&["fail-rm", "fail-container"]);
        gates.lift(&["after-start"]);
    };
    let (launched, ()) = tokio::join!(x.launch(&v, tag), host);
    let e = launched.unwrap_err();
    let at_start = matches!(e, LaunchError::Command { verb: "start", .. });
    assert!(at_start, "control: {e}");
    let refused = ["sandbox.launch", "sandbox.refuse"];
    assert_eq!(x.events.list(), refused, "control: nothing crossed yet");

    // A try is kept waiting where it asks for the container, until the floor has acted.
    let asked = gates.noted("container");
    gates.set(&["hold-container"]);
    until("a try", || gates.noted("container") > asked).await;
    let held = x.events.held(&["session.resource_limit"]);
    hog.down_to(floor - HOLD);
    until("the floor's act", || {
        x.oplog_text()
            .contains("the free-space floor ended a session")
    })
    .await;
    let removals = gates.noted("rm");
    gates.set(&["hold-rm"]);
    gates.lift(&["hold-container"]);
    x.events.until_parked("session.resource_limit", 1).await;
    until("the next try", || gates.noted("rm") > removals).await;

    if last == "sandbox.cleaned" {
        gates.lift(&["fail-rm", "fail-container"]);
    }
    gates.lift(&["hold-rm"]);
    until("the cleanup's end", || x.launcher.entries_waiting(&id) == 2).await;
    assert_eq!(x.events.list(), refused, "written before the floor's");
    drop(held);
    until("the last entry", || x.events.args(last).is_some()).await;
    let all = [refused[0], refused[1], "session.resource_limit", last];
    assert_eq!(x.events.list(), all);
    assert_eq!(gates.noted("unpause"), 0, "thawed by the cleanup");
    if last != "sandbox.cleaned" {
        gates.lift(&["fail-rm", "fail-container"]);
    }
    until("the container's end", || !x.listed()).await;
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
/// audit log's entry, not a state or mount entry, killed it. The entry comes before the kill:
/// while it waits the container still has its processes.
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
        let cg = cgroup(&x, r.container()).await;
        let hold = x.events.held(&["session.resource_limit"]);
        let (seen, gone) = tokio::join!(
            while_its_entry_waits(&x, &cg, hold),
            gone_while_held_below(r.container(), &fill, floor)
        );
        assert!(
            gone,
            "not killed in 20 s with the free space held below the floor"
        );
        assert!(seen.contains("populated 1"), "killed first: {seen:?}");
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
        let events = cgroup(&x, r.container()).await.join("cgroup.events");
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
/// the launcher gives one podman command, by the uptime, since the wall clock can be set forward
/// meanwhile; while it waits, `<at>/pausing` holds its arguments. Otherwise the real one;
/// `<at>/started` says that it was asked for a `start`.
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
             now() {{ read -r up _ < /proc/uptime; up=${{up%.*}}${{up#*.}}; }}\n\
             now; end=$((up + 10000))\n\
             printf '%s' \"$*\" > '{at}/pausing'\n\
             while [ -e '{at}/holdpause' ] && now && [ $up -lt $end ]; do sleep 0.1; done\n\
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
    let dir = std::fs::File::open(x.session_paths(&s.id).harness_sockets())
        .expect("the session's folder; without it the session has ended (a loaded host?)");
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
/// it as well, and first: with the workspace's `podman kill` held, the harness is gone while the
/// workspace is still there, and no call of its is recorded any more. The session's operations are
/// closed by then too: a call that still arrives, here from the host, is denied `session-stopping`.
/// The harness's end is `stopped` and the session's `relay-lost`, as a floor kill without a harness
/// ends it. What needs the workspace there comes first, since it has 10 s from the freeze: then the
/// floor's own thread kills the workspace. Control, first, in-test: until the floor is crossed its
/// calls go on being recorded, and the host's is answered.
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
        assert!(
            exists(&s.container),
            "the harness went no earlier than the workspace"
        );
        let denied = call_from_the_host(&x, &s, &call).await;
        assert!(denied.contains("session-stopping"), "{denied}");
        assert!(exists(&s.container), "control: that kill is still held");
        assert!(x.events.args("session.stop").is_none(), "it still runs");
        // What it had sent by its end may still be recorded.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let last = calls(&x);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            calls(&x),
            last,
            "a call after its end: {:#?}",
            x.events.all()
        );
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
/// begun, since the workspace's `podman kill` is held and the floor's own thread kills only 10 s
/// after the freeze). Control, first, in-test: a harness of the same session is started before.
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
        let cg = cgroup(&x, r.container()).await;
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

/// How long after the crossing a process of the writer's container may still be there. Counted from
/// the crossing: before it the floor has nothing to do, and a slow machine takes long to start the
/// writer and to fill the disk. The floor's thread kills a second time 10 s after its first act,
/// which comes after the crossing. So an end within this is the work of that act or of podman's
/// kill, never of the second one. What podman still tidies up after the last process is not in it:
/// the container's removal has its own limit, from the end of the writer's command
/// ([`write_and_wait`]). Never more: a later end is a finding about the kill.
const DEAD_WITHIN: Duration = Duration::from_secs(10);

/// When a writer crossed the floor, when the floor's entry came and when the writer's last process
/// was gone, all since the clock's start.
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
    /// After the first look that found no process in the writer's container, one having been seen
    /// before.
    dead: Option<Duration>,
    /// What the writer's file held at the last look.
    written: u64,
}

impl Times {
    /// How long after the crossing `at` was; `None` too when it was before it.
    fn after_crossing(&self, at: Duration) -> Option<Duration> {
        self.crossing.and_then(|(c, _)| at.checked_sub(c))
    }

    /// The five times and what was written past the crossing, for a message. `gone` is `None` when
    /// the container was still there.
    fn told(&self, gone: Option<Duration>) -> String {
        let past = self
            .crossing
            .map(|(_, held)| self.written.saturating_sub(held) / MIB);
        format!(
            "first byte {:?}, crossing {:?}, entry {:?}, last process gone {:?}, container gone \
             {gone:?} after the start; {past:?} MiB written past the crossing",
            self.first_byte,
            self.crossing.map(|(c, _)| c),
            self.entry,
            self.dead,
        )
    }
}

/// Looks every few milliseconds for the [`Times`] of a writer, on a thread of its own: the floor
/// under test runs on the test's runtime. A look that is held up makes the time from the crossing
/// to the entry, and to the last process's end, longer and never shorter. The thread ends with the
/// value, also when the test fails.
struct Looker {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Times>>,
}

impl Looker {
    /// `fill` is the file `writer` writes, on the host, and `scope` the writer's.
    fn start(
        started: Instant,
        x: &Lx,
        writer: &Running,
        scope: Scope,
        fill: PathBuf,
        floor: u64,
    ) -> Looker {
        let events = Arc::clone(&x.events);
        let sid = writer.name().strip_prefix("sp-ws-").unwrap().to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let ended = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut t = Times::default();
            let mut above = (Duration::ZERO, 0);
            let mut ran = false;
            loop {
                // One look more once the test is done, so that nothing it saw is missing here.
                let last = ended.load(Ordering::Relaxed);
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
                match scope.populated() {
                    Ok(true) => ran = true,
                    Ok(false) if ran && t.dead.is_none() => t.dead = Some(started.elapsed()),
                    _ => {}
                }
                if last {
                    return t;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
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
/// comes within [`ENTRY_WITHIN`] of the crossing, no process of the writer's container is left
/// [`DEAD_WITHIN`] after it, read from its cgroup, and the container is removed within 20 s of the
/// writer's command ending. Controls, first, in-test: that session's `podman pause` is seen held;
/// and it is still held at the end. The writer starts when no other command of the test is starting
/// in its container; `rt_ag_09_a_command_begun_in_a_frozen_session_ends_with_it` has that case.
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
            // The host file grows only when others have left it room to.
            let room = free_now().saturating_sub(floor) / MIB;
            assert!(
                Instant::now() < end,
                "control: no walk: {:?}, {room} MiB above the floor, events {:?}",
                held(),
                x.events.list()
            );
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
        let scope = Scope::of(&x, &writer).await;
        let started = Instant::now();
        let project = x.f.root.join("home/code/myproject");
        let (fill, go) = (project.join("fill"), project.join("go"));
        let looker = Looker::start(started, &x, &writer, scope, fill.clone(), floor);
        let (fill, go) = (("/workspace/p/fill", fill), ("/workspace/p/go", go));
        let wrote = write_and_wait(&writer, fill, hog, floor, 768 * MIB, Some(go)).await;
        let gone = started.elapsed();
        let still_held = held().contains(busy.container());
        let times = looker.end();
        // The floor's own lines about the writer: what its entry says as `held`, and whether its
        // thread killed a second time.
        let sid = writer.name().strip_prefix("sp-ws-").unwrap();
        let log = x.oplog_text();
        let of_it = |l: &&str| l.contains("free-space floor") && l.contains(sid);
        let floor_said = log.lines().filter(of_it).collect::<Vec<_>>();
        let told = times.told(wrote.gone.then_some(gone));
        let told = format!("{told}; {floor_said:?}");
        wrote.killed(&told);
        assert!(still_held, "control: the walk ended before that: {told}");
        let entry = times.entry.and_then(|e| times.after_crossing(e));
        assert!(
            entry.is_some_and(|e| e <= ENTRY_WITHIN),
            "the floor's entry came {entry:?} after the crossing: {told}"
        );
        let dead = times.dead.and_then(|d| times.after_crossing(d));
        assert!(
            dead.is_some_and(|d| d < DEAD_WITHIN),
            "the writer's last process was gone {dead:?} after the crossing: {told}"
        );
        let a = x.events.args("session.resource_limit").expect("audited");
        assert_eq!(a["reason"], "disk-floor", "{a}");
        std::fs::remove_file(dir.join("holdpause")).unwrap();
        x.stop(writer).await;
        x.stop(busy).await;
    });
}
