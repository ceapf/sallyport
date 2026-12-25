//! Fuzz target: arbitrary bytes → what a harness's container says on `out.sock` beside its output,
//! the byte that names a connection and the report of how the command ended (CONTRIBUTING.md:
//! every parser of untrusted bytes has one).
//!
//! Invariants: never panics; an accepted report is one of the three written forms, whole, and
//! never as long as what is read at most; no report names an end that is `sallyd`'s to name.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sallyd::sandbox::HarnessExit;
use sallyd::sandbox::harness_report::{Carries, MAX_REPORT_BYTES, Report};

fuzz_target!(|data: &[u8]| {
    if let Some(&first) = data.first() {
        assert_eq!(Carries::named(first).is_some(), b"12r".contains(&first));
    }
    if let Some(report) = Report::parse(data) {
        assert!(data.len() < MAX_REPORT_BYTES, "accepted a cut report");
        assert!(
            matches!(data, [b'e', _] | [b's', 1..=64] | [b'l']),
            "accepted another form"
        );
        let end = HarnessExit::from(report);
        assert!(!matches!(
            end,
            HarnessExit::Stopped | HarnessExit::Oom | HarnessExit::Unknown
        ));
    }
});
