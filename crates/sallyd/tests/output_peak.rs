//! RT-AG-09's clause on a harness that prints without end: what reading its output costs the
//! broker. Each batch is a harness's three connections, real sockets, read as `sallyd` reads them
//! (`session/output.rs`) for a few seconds and then to their end, in a child process of its own
//! (`common::peak`, sally-core's), by its peak resident memory. The writers are threads of the
//! child with one buffer each, so that what a child holds beyond the control, whose harness prints
//! nothing, is the reader's.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../sally-core/tests/common/peak.rs"]
mod peak;

use std::io::Write as _;
use std::time::Duration;

use sallyd::daemon::startup::MMAP_THRESHOLD;
use sallyd::rpc::attach::OUTPUT_QUEUE;
use sallyd::sandbox::harness_output::End;
use sallyd::session::byte_rate::{ByteRate, OUTPUT_BURST_BYTES, OUTPUT_BYTES_PER_SECOND};
use sallyd::session::output::read;
use sallyd::session::taking::Taken;
use tokio::io::AsyncReadExt as _;
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

/// The measuring child's entry: its own test, never the one that asserts.
const CHILD: &str = "peak_child_of_one_harnesss_output";
/// The test that measures, run again with the child variable preset.
const TEST: &str = "rt_ag_09_a_harness_that_prints_without_end_costs_a_bounded_memory";
/// A child's allocator settings: `sallyd`'s own, and one arena (`llm_engine_peak.rs`).
const SETTINGS: [(&str, &str); 2] = [MMAP_THRESHOLD, ("MALLOC_ARENA_MAX", "1")];
/// What a harness's output may add to the control's peak, in KiB: 2 MiB.
const BOUND: u64 = 2 * 1024;
/// How long the harness prints before it ends.
const SPAN: Duration = Duration::from_secs(6);
/// Bytes of raw output, twice [`BOUND`]: what is read at least of the endless harness, and what the
/// reader that keeps everything takes. So one that kept what it reads would go past the bound.
const KEPT: usize = 4 * 1024 * 1024;
/// Four times the rate of a session, so that [`KEPT`] is read in half of [`SPAN`], and within it on
/// a machine that is slow to wake the reader; what is held at once has nothing to do with the rate.
const FASTER: u32 = 4;

/// Writes without end where `prints`, and holds the connection otherwise. The byte is one whose
/// text is the longest, four characters.
fn write(to: UnixStream, prints: bool) {
    let mut to = to.into_std().unwrap();
    to.set_nonblocking(false).unwrap();
    std::thread::spawn(move || {
        let buf = [0xff_u8; 4096];
        to.write_all(&buf[..1]).unwrap();
        while prints && to.write_all(&buf).is_ok() {}
        std::thread::park();
    });
}

/// The output of a harness that does what `batch` says, read until its end.
async fn printed(batch: &str) {
    let [out, err, report] = [(); 3].map(|()| UnixStream::pair().unwrap());
    let prints = batch != "quiet";
    write(out.1, prints);
    write(err.1, prints);
    if batch == "kept" {
        let mut all = Vec::new();
        let read = out.0.take(KEPT as u64).read_to_end(&mut all).await;
        assert_eq!(read.unwrap(), KEPT);
        std::hint::black_box(all);
        return;
    }
    let taken = Taken {
        stdout: out.0,
        stderr: err.0,
        report: report.0,
    };
    let (each, burst) = (OUTPUT_BYTES_PER_SECOND, OUTPUT_BURST_BYTES);
    let rate = ByteRate::starting(each * FASTER, burst * FASTER, Instant::now());
    // The product's own queue before the text's reader.
    let (to, unread) = mpsc::channel(OUTPUT_QUEUE);
    // A reader that is gone, or one that takes nothing.
    let unread = (batch == "unread").then_some(unread);
    let (end, ends) = watch::channel(None);
    let reading = tokio::spawn(async move { read(taken, rate, &to, ends).await });
    tokio::time::sleep(SPAN).await;
    end.send_replace(Some(End::Itself));
    let rest = std::hint::black_box(reading.await.unwrap());
    let got = rest.read();
    let least = match batch {
        "quiet" => 1,
        // The queue and the chunk before it.
        "unread" => 128 * 1024,
        _ => KEPT as u64,
    };
    assert!(got.stdout + got.stderr >= least, "{batch}: {got:?}");
    drop(unread);
}

/// With [`peak::CHILD`] set: reads the batch's output and reports its peaks; otherwise nothing.
#[test]
fn peak_child_of_one_harnesss_output() {
    let Some(batch) = peak::batch() else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(printed(&batch));
    peak::report();
}

/// RT-AG-09: a harness that prints without end on both streams costs `sallyd` at most 2 MiB more
/// than one that prints nothing, whether its text's reader is gone or takes none of it, and what
/// is left at its end is read within that too. Control: in-test, the same bytes, kept as they
/// come, go past the bound.
#[test]
fn rt_ag_09_a_harness_that_prints_without_end_costs_a_bounded_memory() {
    let batches = ["quiet", "endless", "unread", "kept"];
    let peaks = std::thread::scope(|s| {
        batches
            .map(|batch| s.spawn(move || peak::measure_with(CHILD, batch, &SETTINGS)))
            .map(|child| child.join().unwrap())
    });
    let [quiet, endless, unread, kept] = peaks;
    let kept = kept.saturating_sub(quiet);
    assert!(kept > BOUND, "control: only {kept} KiB were seen");
    for (batch, peak) in [("endless", endless), ("unread", unread)] {
        let added = peak.saturating_sub(quiet);
        println!("{batch}: added {added} KiB of {BOUND} KiB");
        assert!(
            added <= BOUND,
            "{batch}: {added} KiB over the quiet harness's {quiet} KiB; the bound is {BOUND} KiB"
        );
    }
}

/// With the child variable already set to a batch the child accepts, the memory test still
/// measures as the parent.
#[test]
fn the_memory_test_still_measures_with_the_child_variable_preset() {
    peak::assert_preset_child_still_measures(TEST, "quiet");
}
