#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::*;

const POLL: Duration = Duration::from_millis(20);

fn cmd(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

fn exited(end: RunEnd) -> ExitStatus {
    match end {
        RunEnd::Exited(s) => s,
        RunEnd::Ended(cause) => panic!("ended: {cause:?}"),
    }
}

#[test]
fn the_statuses_and_the_poll() {
    assert_eq!(NOT_UP, 1);
    assert_eq!(USAGE_ERROR, 2);
    assert_eq!(CHILD_POLL, Duration::from_millis(50));
}

#[test]
fn the_childs_exit_is_the_runs_with_or_without_a_sender() {
    let three = cmd(&["/bin/sh", "-c", "exit 3"]);
    // A live sender (the ender's) does not end the run: the child's exit does.
    let (tx, rx) = mpsc::channel::<Cause>();
    let with = exited(run_child(&three, &rx, POLL).unwrap());
    assert_eq!(with.code(), Some(3));
    drop(tx);
    // With every sender gone, the child alone is waited for.
    let alone = exited(run_child(&three, &rx, POLL).unwrap());
    assert_eq!(alone.code(), Some(3));
}

#[test]
fn any_cause_ends_the_child_first() {
    let long = cmd(&["/bin/sleep", "30"]);
    for cause in [
        Cause::ListenerFailed(Some(24)),
        Cause::ListenerReturned,
        Cause::StalledConnect(Duration::from_secs(5)),
        Cause::NoThread,
        Cause::Panic,
    ] {
        let (tx, rx) = mpsc::channel::<Cause>();
        let begun = Instant::now();
        tx.send(cause).unwrap();
        let RunEnd::Ended(got) = run_child(&long, &rx, POLL).unwrap() else {
            panic!("the child outlived the relay's end ({cause:?})");
        };
        assert_eq!(got, cause);
        // The child was killed and reaped before the return: a 30 s sleep returned at once.
        assert!(begun.elapsed() < Duration::from_secs(10), "{cause:?}");
    }
}

#[test]
fn a_command_runs_only_by_its_absolute_path() {
    let (tx, rx) = mpsc::channel::<Cause>();
    // A directory path is refused as the parser refuses it, before any spawn.
    for bad in [&[][..], &["sh", "-c", "exit 0"], &["./sh"], &["/bin/"]] {
        let e = run_child(&cmd(bad), &rx, POLL).unwrap_err();
        assert!(e.to_string().contains("run"), "{bad:?}: {e}");
        assert_ne!(
            e.kind(),
            io::ErrorKind::PermissionDenied,
            "{bad:?}: spawned: {e}"
        );
    }
    // Control: the same command by its absolute path runs.
    let ok = exited(run_child(&cmd(&["/bin/sh", "-c", "exit 0"]), &rx, POLL).unwrap());
    assert!(ok.success());
    // A path that does not exist is the spawn's error, named by its step, never by the path.
    let e = run_child(&cmd(&["/nonexistent/h"]), &rx, POLL).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
    assert!(
        e.to_string().starts_with("run's command did not start"),
        "{e}"
    );
    assert!(!e.to_string().contains("nonexistent"), "{e}");
    drop(tx);
}

#[test]
fn the_status_is_the_code_or_128_plus_the_signal() {
    // A raw wait status: an exit code sits in the second byte, a signal in the low seven bits.
    assert_eq!(status_code(ExitStatus::from_raw(0)), 0);
    assert_eq!(status_code(ExitStatus::from_raw(3 << 8)), 3);
    assert_eq!(status_code(ExitStatus::from_raw(255 << 8)), 255);
    assert_eq!(status_code(ExitStatus::from_raw(9)), 137);
    assert_eq!(status_code(ExitStatus::from_raw(15)), 143);
}
