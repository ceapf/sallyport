//! Peak resident memory of work run in a child copy of the test binary: RT-MAN-01's and
//! RT-MDL-03's memory clauses. No allocator, no dependency.
//!
//! A test calls [`measure`] with its own name and a batch name: the test binary runs again with
//! only that test selected and [`CHILD`] set to the batch. In the child, [`batch`] returns the
//! batch; the test does that batch's work and calls [`report`], which prints the child's peak
//! resident memory (`VmHWM` in `/proc/self/status`), and [`measure`] returns it. Each batch gets a
//! fresh process, so one batch's peak never hides another's. The peak includes the process's
//! own baseline: compare it with a control child that does the same setup and leaves out only
//! the work under test.
//!
//! [`measure_both`] runs the same child and returns a second meter beside the first: its peak
//! address space (`VmPeak`), which also counts memory reserved and never written, that `VmHWM`
//! cannot see.
// TODO(#433): RT-MAN-01 reads `VmHWM` alone, through `measure`.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The environment variable that makes a test binary's run a measuring child, set to its batch.
pub const CHILD: &str = "SALLY_PEAK_CHILD";

/// How a child prints its peak, before the value in KiB.
const REPORT: &str = "sally-peak-kib ";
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

/// The longest [`measure`] waits for a child: one batch is a few parses, far under a second; a
/// child still running then is killed and the test fails (mutation runs bound every wait).
pub const CHILD_WAIT: Duration = Duration::from_secs(15);

/// How often [`measure`] looks whether the child has ended.
const POLL: Duration = Duration::from_millis(10);

/// The batch this process runs as a measuring child, if it is one.
pub fn batch() -> Option<String> {
    std::env::var(CHILD).ok()
}

/// The value of `field` (`VmHWM:`, `VmPeak:`) in this process's status, in KiB.
fn status_kib(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    status
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|v| v.trim().strip_suffix("kB"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("no {field} in /proc/self/status:\n{status}"))
}

/// The peak resident memory of this process so far, in KiB (`VmHWM`).
pub fn peak_kib() -> u64 {
    status_kib("VmHWM:")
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

/// Runs the test `test` of this binary again as a child for `batch`, and returns the peak
/// resident memory it reported, in KiB. Fails when the child fails, reports nothing, or is still
/// running after [`CHILD_WAIT`] (it is killed first).
pub fn measure(test: &str, batch: &str) -> u64 {
    let out = run(test, batch, &[]);
    reported(&out, REPORT, batch)
}

/// [`measure`], returning both of the child's peaks. The child runs with one malloc arena
/// (`MALLOC_ARENA_MAX=1`): without it, glibc gives the test's thread an arena of its own, whose
/// creation maps 128 MiB of address space and trims it to 64 MiB, and that passing peak would
/// hide in every child's `VmPeak` up to 64 MiB of what the work under test reserves.
pub fn measure_both(test: &str, batch: &str) -> Peaks {
    let out = run(test, batch, &[("MALLOC_ARENA_MAX", "1")]);
    Peaks {
        resident: reported(&out, REPORT, batch),
        address: reported(&out, REPORT_ADDRESS, batch),
    }
}

/// The value the child printed after `label`, in KiB.
fn reported(out: &str, label: &str, batch: &str) -> u64 {
    out.lines()
        .find_map(|l| l.split_once(label).map(|(_, v)| v))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("{batch}: the child reported no {label}:\n{out}"))
}

/// Runs the child for `batch`, with `env` added to its environment, and returns its standard
/// output.
fn run(test: &str, batch: &str, env: &[(&str, &str)]) -> String {
    let exe = std::env::current_exe().expect("the test binary's path");
    let mut child = Command::new(exe)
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
    let deadline = Instant::now() + CHILD_WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait for the measuring child") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{batch}: the measuring child ran past {CHILD_WAIT:?}");
        }
        std::thread::sleep(POLL);
    };
    let out = out.join().unwrap_or_default();
    let err = err.join().unwrap_or_default();
    assert!(
        status.success(),
        "{batch}: the child failed: {status}\n{out}\n{err}"
    );
    out
}
