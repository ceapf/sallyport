#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};

use super::super::observer::open_pidfd;
use super::*;

const LAUNCHED: [(Resource, u64); 2] = [(Resource::Pids, 3), (Resource::Memory, 1)];
/// A memory kill counted after launch.
const KILLED_ONCE: [(Resource, u64); 2] = [(Resource::Pids, 3), (Resource::Memory, 2)];
/// Refused forks alone.
const FORKS: [(Resource, u64); 2] = [(Resource::Pids, 9), (Resource::Memory, 1)];

#[test]
fn the_reasons_have_their_names() {
    let all = [HarnessExit::Stopped, HarnessExit::Oom, HarnessExit::Unknown];
    assert_eq!(all.map(HarnessExit::as_str), ["stopped", "oom", "unknown"]);
    let reported = REPORTS.map(|r| HarnessExit::from(r).as_str());
    assert_eq!(reported, ["done", "failed", "killed", "relay"]);
    assert_eq!(HARNESS_EXIT_EVENT, "harness.exit");
}

/// The client is told that output was cut when the harness ended by itself and its reader said so,
/// or said nothing; never of a harness that `sallyd` ended, which is read no further.
#[test]
fn an_end_tells_of_cut_output_only_for_a_harness_that_ended_by_itself() {
    let read = |cut| {
        Some(OutputRead {
            cut,
            ..OutputRead::default()
        })
    };
    for (reason, read, cut) in [
        (HarnessExit::Done, read(false), false),
        (HarnessExit::Done, read(true), true),
        (HarnessExit::Unknown, None, true),
        (HarnessExit::Stopped, None, false),
        (HarnessExit::Stopped, read(true), false),
    ] {
        assert_eq!(HarnessEnd::of(reason, read), HarnessEnd { reason, cut });
    }
}

/// Every report there is.
const REPORTS: [Report; 4] = [Report::Done, Report::Failed, Report::Killed, Report::Relay];

/// The entry's report names an end that nothing else explains, and is worth nothing against
/// `sallyd`'s own mark or a counted memory kill. Without one the end is `unknown`.
#[test]
fn a_report_counts_only_when_nothing_else_says_why() {
    for report in REPORTS {
        let reason = |stopped, seen: &[(Resource, u64)], after| {
            exit_reason(stopped, &LAUNCHED, seen, after, Some(report))
        };
        assert_eq!(reason(false, &LAUNCHED, None), report.into());
        assert_eq!(reason(false, &FORKS, Some(&FORKS)), report.into());
        assert_eq!(reason(false, &KILLED_ONCE, None), HarnessExit::Oom);
        let after = Some(KILLED_ONCE.as_slice());
        assert_eq!(reason(false, &LAUNCHED, after), HarnessExit::Oom);
        assert_eq!(reason(true, &LAUNCHED, None), HarnessExit::Stopped);
        assert_eq!(reason(true, &KILLED_ONCE, after), HarnessExit::Stopped);
    }
    let none = exit_reason(false, &LAUNCHED, &LAUNCHED, None, None);
    assert_eq!(none, HarnessExit::Unknown);
}

#[test]
fn an_end_of_its_own_is_oom_only_after_a_counted_memory_kill() {
    use HarnessExit::{Oom, Unknown};
    for (seen, after, reason) in [
        (&LAUNCHED, None, Unknown),
        (&LAUNCHED, Some(&LAUNCHED), Unknown),
        (&FORKS, None, Unknown),
        (&FORKS, Some(&FORKS), Unknown),
        (&KILLED_ONCE, None, Oom),
        (&LAUNCHED, Some(&KILLED_ONCE), Oom),
        (&KILLED_ONCE, Some(&KILLED_ONCE), Oom),
    ] {
        let after = after.map(|a: &[(Resource, u64); 2]| a.as_slice());
        let got = exit_reason(false, &LAUNCHED, seen, after, None);
        assert_eq!(got, reason, "{seen:?} {after:?}");
    }
}

/// A harness that lost a process to its memory limit an hour ago and is then stopped was stopped.
#[test]
fn a_harness_sallyd_ended_is_stopped_whatever_was_counted() {
    for seen in [&LAUNCHED, &FORKS, &KILLED_ONCE] {
        for after in [None, Some(seen.as_slice())] {
            let got = exit_reason(true, &LAUNCHED, seen, after, None);
            assert_eq!(got, HarnessExit::Stopped, "{seen:?} {after:?}");
        }
    }
}

/// A child that runs until it is killed, as a harness's init.
fn running() -> (Child, HarnessInit) {
    let child = Command::new("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let init = HarnessInit::of(open_pidfd(child.id()).unwrap());
    (child, init)
}

#[test]
fn a_harness_that_still_runs_is_marked_and_not_touched() {
    let (mut child, init) = running();
    assert!(!init.stopped(), "control: not before the stop");
    init.stopping();
    assert!(init.stopped());
    assert!(child.try_wait().unwrap().is_none(), "a mark ends nothing");
    // The mark stays once the harness has ended.
    child.kill().unwrap();
    child.wait().unwrap();
    init.stopping();
    assert!(init.stopped());
}

#[test]
fn a_harness_that_had_ended_is_not_marked() {
    let (mut child, init) = running();
    child.kill().unwrap();
    child.wait().unwrap();
    init.stopping();
    assert!(!init.stopped());
    assert_eq!(init.kill(), Ok(()), "nothing is left to kill");
    assert!(!init.stopped());
}

#[test]
fn a_kill_marks_the_harness_and_ends_it() {
    let (mut child, init) = running();
    assert_eq!(init.kill(), Ok(()));
    assert!(init.stopped());
    assert_eq!(child.wait().unwrap().signal(), Some(9));
    // Again, as a retry does.
    assert_eq!(init.kill(), Ok(()));
}
