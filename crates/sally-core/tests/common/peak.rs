//! Peak resident memory of work run in a child copy of the test binary: RT-MAN-01's and
//! RT-MDL-03's memory clauses. No allocator, no dependency.
//!
//! A test calls [`measure`] with the name of its child entry and a batch name: the test binary
//! runs again with only that entry selected and [`CHILD`] set to the batch. The entry is a
//! `#[test]` of its own, never the `rt_` test that measures: in the child, [`batch`] returns the
//! batch; the entry does that batch's work and calls [`report`], which prints the child's peak
//! resident memory (`VmHWM` in `/proc/self/status`), and [`measure`] returns it. Without
//! [`CHILD`] the entry returns at once. The `rt_` test never reads [`CHILD`], so a value its
//! environment already holds cannot turn it into a child that asserts nothing; [`measure`]
//! refuses an `rt_` name as the entry. Each batch gets a fresh process, so one batch's peak never
//! hides another's. The peak includes the process's own baseline: compare it with a control child
//! that does the same setup and leaves out only the work under test.
//!
//! [`measure_both`] runs the same child and returns a second meter beside the first: its peak
//! address space (`VmPeak`), which also counts memory reserved and never written, that `VmHWM`
//! cannot see.
// TODO(#433): RT-MAN-01 reads `VmHWM` alone, through `measure`, with the inherited environment.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The environment variable that makes a test binary's run a measuring child, set to its batch.
pub const CHILD: &str = "SALLY_PEAK_CHILD";

/// How a child prints its peak, before the value in KiB.
const REPORT: &str = "sally-peak-kib ";
/// How [`measure`] and [`measure_both`] say on standard error, before the batch, that this
/// process measured a child: it ran as the parent.
const MEASURED: &str = "sally-peak-measured ";
/// How a child prints its peak address space, before the value in KiB.
const REPORT_ADDRESS: &str = "sally-peak-address-kib ";

/// A child's two peaks, in KiB.
#[derive(Clone, Copy, Debug)]
pub struct Peaks {
    /// Peak resident memory (`VmHWM`): what was written.
    pub resident: u64,
    /// Peak address space (`VmPeak`): what was reserved, written or not.
    pub address: u64,
}

/// The longest [`measure`] and [`measure_both`] wait for a child: a corpus batch is a few parses,
/// far under a second; RT-MDL-03's cap-sized batches parse a 64 MiB header each, under a second
/// in a debug build; RT-INF-03's growing child checks 32 bodies in about 2 s, and in about 9 s
/// on a loaded machine. A child still running then is killed and the test fails (mutation runs
/// bound every wait). For those cap-sized batches this wait is the only time bound.
pub const CHILD_WAIT: Duration = Duration::from_secs(15);

/// The longest [`assert_preset_child_still_measures`] waits for a whole memory test, which runs
/// one child per batch, each under [`CHILD_WAIT`]. Measured in a debug test build: RT-MAN-01's
/// memory test about 0.3 s, RT-MDL-03's two about 3 s together, RT-INF-03's chat body test about
/// 7 s (14 s under load), RT-INF-08's engine reply test about 7 s (37 s once under heavy load), so
/// this leaves room for a loaded or instrumented run. A guard that times out is looked into, not
/// given a larger bound.
pub const PARENT_WAIT: Duration = Duration::from_secs(60);

/// How often a measure looks whether the child has ended.
const POLL: Duration = Duration::from_millis(10);

/// The batch this process runs as a measuring child, if it is one.
pub fn batch() -> Option<String> {
    std::env::var(CHILD).ok()
}

/// The value of `field` (`VmHWM:`, `VmPeak:`) in this process's status, in KiB.
fn status_kib(field: &str) -> u64 {
    kib_in("/proc/self/status", field)
}

/// The value of `field` in the `/proc` file `path`, in KiB.
fn kib_in(path: &str, field: &str) -> u64 {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    text.lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|v| v.trim().strip_suffix("kB"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("no {field} in {path}:\n{text}"))
}

/// The peak resident memory of this process so far, in KiB (`VmHWM`).
pub fn peak_kib() -> u64 {
    status_kib("VmHWM:")
}

/// The resident memory of this process now, in KiB: `Rss` in `/proc/self/smaps_rollup`, which
/// walks the pages. `VmRSS` adds up counters kept for each CPU, and some kernels leave out what a
/// CPU has not handed in yet.
pub fn resident_kib() -> u64 {
    kib_in("/proc/self/smaps_rollup", "Rss:")
}

/// The peak address space of this process so far, in KiB (`VmPeak`).
pub fn peak_address_kib() -> u64 {
    status_kib("VmPeak:")
}

/// In the child: prints its two peaks for [`measure`] and [`measure_both`] to read, each on a
/// line of its own (the harness may have left `test <name> ... ` open).
pub fn report() {
    println!(
        "\n{REPORT}{}\n{REPORT_ADDRESS}{}",
        peak_kib(),
        peak_address_kib()
    );
}

/// Runs the child entry `entry` of this binary as a child for `batch`, and returns the peak
/// resident memory it reported, in KiB. Fails when `entry` is an `rt_` test, or when the child
/// fails, reports nothing, or is still running after [`CHILD_WAIT`] (it is killed first).
pub fn measure(entry: &str, batch: &str) -> u64 {
    resident(&run(child_entry(entry), batch, &[], &[], CHILD_WAIT), batch)
}

/// [`measure`], with the child's allocator settings the caller's: it inherits none of
/// [`ALLOCATOR_ENV`], and gets `env`.
pub fn measure_with(entry: &str, batch: &str, env: &[(&str, &str)]) -> u64 {
    let child = run(child_entry(entry), batch, env, ALLOCATOR_ENV, CHILD_WAIT);
    resident(&child, batch)
}

/// [`measure_with`], for a child that may run as long as `wait` and says on its way how far it
/// is: what it printed is printed again, but for its report, so a failure of the caller's shows it.
pub fn measure_for(entry: &str, batch: &str, env: &[(&str, &str)], wait: Duration) -> u64 {
    let child = run(child_entry(entry), batch, env, ALLOCATOR_ENV, wait);
    let said = |l: &&str| !l.contains(REPORT) && !l.contains(REPORT_ADDRESS);
    child.out.lines().filter(said).for_each(|l| println!("{l}"));
    resident(&child, batch)
}

/// The peak resident memory `child` reported for `batch`, in KiB.
fn resident(child: &Child, batch: &str) -> u64 {
    let kib = reported(child, REPORT, batch);
    eprintln!("{MEASURED}{batch}: {kib} KiB");
    kib
}

/// Allocator settings a measuring child of [`measure_with`], [`measure_for`] or [`measure_both`]
/// never inherits: each would move what its meters see. `MALLOC_TOP_PAD_`,
/// `MALLOC_MMAP_THRESHOLD_`, `MALLOC_TRIM_THRESHOLD_`, `MALLOC_MMAP_MAX_` and `GLIBC_TUNABLES`
/// change when the heap grows, shrinks or maps, so a large pad or threshold gives every child room
/// a parse's reservations hide in (address-space meter); `MALLOC_PERTURB_` makes glibc write what
/// it hands out, so reserved memory turns resident (both meters, and the reserved control);
/// `LD_PRELOAD` can replace the allocator altogether; `MALLOC_CHECK_` and `MALLOC_ARENA_TEST`
/// change its bookkeeping and arenas.
// TODO(#433): RT-MAN-01's children take the same list when it reads both meters.
pub const ALLOCATOR_ENV: &[&str] = &[
    "GLIBC_TUNABLES",
    "LD_PRELOAD",
    "MALLOC_TOP_PAD_",
    "MALLOC_MMAP_THRESHOLD_",
    "MALLOC_TRIM_THRESHOLD_",
    "MALLOC_MMAP_MAX_",
    "MALLOC_PERTURB_",
    "MALLOC_CHECK_",
    "MALLOC_ARENA_TEST",
];

/// [`measure`], returning both of the child's peaks. The child runs with one malloc arena
/// (`MALLOC_ARENA_MAX=1`): without it, glibc gives the test's thread an arena of its own, whose
/// creation maps 128 MiB of address space and trims it to 64 MiB, and that passing peak would
/// hide in every child's `VmPeak` up to 64 MiB of what the work under test reserves. It inherits
/// none of [`ALLOCATOR_ENV`]; everything else in the environment passes through.
pub fn measure_both(entry: &str, batch: &str) -> Peaks {
    let child = run(
        child_entry(entry),
        batch,
        &[("MALLOC_ARENA_MAX", "1")],
        ALLOCATOR_ENV,
        CHILD_WAIT,
    );
    let peaks = Peaks {
        resident: reported(&child, REPORT, batch),
        address: reported(&child, REPORT_ADDRESS, batch),
    };
    eprintln!("{MEASURED}{batch}: {peaks:?}");
    peaks
}

/// Runs the test `test` of this binary again with [`CHILD`] already set to `preset`, as an
/// environment the test inherits could hold it, and asserts that the run still measured its
/// children as the parent and never ran as a measuring child itself: an inherited value must not
/// turn a memory test into one that asserts nothing. `preset` is a batch the test's child accepts,
/// so a test that took the child branch would pass.
pub fn assert_preset_child_still_measures(test: &str, preset: &str) {
    let Child { out, err } = run(test, preset, &[], &[], PARENT_WAIT);
    assert!(
        !out.contains(REPORT),
        "{test} ran as a measuring child with {CHILD}={preset} preset:\n{out}\n{err}"
    );
    assert!(
        err.contains(MEASURED),
        "{test} measured no child with {CHILD}={preset} preset:\n{out}\n{err}"
    );
}

/// `entry`, when it may be measured as a child: never an `rt_` test, whose assertions must not
/// depend on [`CHILD`].
fn child_entry(entry: &str) -> &str {
    assert!(
        !entry.starts_with("rt_"),
        "{entry}: a measuring child is an entry of its own, never an rt_ test"
    );
    entry
}

/// What a measuring child printed.
struct Child {
    out: String,
    err: String,
}

/// The value the child printed after `label`, in KiB.
fn reported(child: &Child, label: &str, batch: &str) -> u64 {
    let Child { out, err } = child;
    out.lines()
        .find_map(|l| l.split_once(label).map(|(_, v)| v))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("{batch}: the child reported no {label}:\n{out}\n{err}"))
}

/// Runs the test `test` of this binary with [`CHILD`] set to `batch`, `env` added to its
/// environment and `unset` taken out of it, kills it after `wait`, and returns what it printed.
fn run(test: &str, batch: &str, env: &[(&str, &str)], unset: &[&str], wait: Duration) -> Child {
    let exe = std::env::current_exe().expect("the test binary's path");
    let mut command = Command::new(exe);
    for name in unset {
        command.env_remove(name);
    }
    let mut child = command
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, batch)
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the measuring child");
    // Read both pipes while the child runs, so a full pipe never stalls it.
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let out = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        s
    });
    let err = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + wait;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait for the measuring child") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{batch}: {test} ran past {wait:?}");
        }
        std::thread::sleep(POLL);
    };
    let out = out.join().unwrap_or_default();
    let err = err.join().unwrap_or_default();
    assert!(
        status.success(),
        "{batch}: the child failed: {status}\n{out}\n{err}"
    );
    Child { out, err }
}
