#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{self, Read};
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::*;

const POLL: Duration = Duration::from_millis(20);

fn cmd(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

/// [`super::run_child`] with this process's own standard output and error.
fn run_child(command: &[String], causes: &Receiver<Cause>, poll: Duration) -> io::Result<RunEnd> {
    let own = (Stdio::inherit(), Stdio::inherit());
    super::run_child(command, own, causes, poll)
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

/// A connect to the output socket that waited past its bound has ended `run` also when it comes
/// through, or fails, before the process exits: the relay's own status, and no command. That none
/// was started is read from the report: one that was started and killed at once says so there, and
/// may leave no other trace. Controls: without a cause the command runs and is reported, and a
/// missing socket is the relay's error.
#[test]
fn a_cause_that_came_while_the_output_opened_starts_no_command() {
    let dir = std::env::temp_dir().join(format!("shim-entry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let there = dir.join("o");
    let listener = std::os::unix::net::UnixListener::bind(&there).unwrap();
    // The connections of a run that has ended wait in the queue: a missing one is an error here.
    listener.set_nonblocking(true).unwrap();
    // What the three connections of a run that has ended carried: output, error, report.
    let carried = || {
        [(); 3].map(|()| {
            let (mut stream, _) = listener.accept().unwrap();
            let bound = Some(Duration::from_secs(10));
            stream.set_read_timeout(bound).unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).unwrap();
            got
        })
    };
    // How `run` with this output socket and this cause ends, and whether its command ran.
    let ends = |out: &Path, cause: Option<Cause>| {
        let mark = dir.join("ran");
        let (ender, causes) = end::ender(Duration::ZERO, Arc::new(|_| {}));
        if let Some(cause) = cause {
            ender.end(cause);
        }
        let wiring = Wiring {
            serve: |_, _, _| Ok(()),
            exit: Arc::new(|_| {}),
            end_wait: Duration::ZERO,
            last_line_wait: Duration::from_secs(5),
            poll: POLL,
            out: out.to_owned(),
        };
        let listeners = Listeners {
            specs: Vec::new(),
            max_connections: 1,
        };
        let command = cmd(&["/bin/touch", mark.to_str().unwrap()]);
        let ended = run(listeners, &command, &ender, &causes, &wiring);
        let ran = std::fs::remove_file(&mark).is_ok();
        (ended.map_err(|e| e.kind()), ran)
    };
    let missing = dir.join("none");
    let stalled = Some(Cause::StalledConnect(Duration::from_secs(5)));
    let control = (ends(&there, None), carried());
    let no_socket = ends(&missing, None);
    let through = (ends(&there, stalled), carried());
    let failed = ends(&missing, stalled);
    let _ = std::fs::remove_dir_all(&dir);
    let not_found = io::ErrorKind::NotFound;
    let with_report = |report: &[u8]| [b"1".to_vec(), b"2".to_vec(), report.to_vec()];
    let ran = ((Ok(0), true), with_report(b"re\0"));
    assert_eq!(control, ran, "control: no cause");
    assert_eq!(no_socket, (Err(not_found), false), "control: no socket");
    let ended = ((Ok(RESERVED), false), with_report(b"r"));
    assert_eq!(through, ended, "it came through");
    assert_eq!(failed, (Ok(RESERVED), false), "it failed");
}

/// Set only by [`under_ignored_sigchld`], in the copy of this test binary it starts.
const IGNORED_CHLD: &str = "SALLY_SHIM_TEST_IGNORED_CHLD";

/// Runs the test `leg` again in a fresh copy of this test binary, started by a shell that set
/// SIGCHLD to ignored before its exec: an ignored signal passes an exec, so the copy starts with
/// it ignored, as a relay started that way would (bash passes it on; PROBE_NOTES "An ignored
/// SIGCHLD"). Asserts the copy ran that one test and it passed.
fn under_ignored_sigchld(leg: &str) {
    let out = std::process::Command::new("/bin/bash")
        .args([
            "-c",
            r#"trap '' CHLD; exec "$0" --exact "$1" --nocapture --test-threads=1"#,
        ])
        .arg(std::env::current_exe().unwrap())
        .arg(format!("entry::tests::{leg}"))
        .env(IGNORED_CHLD, "1")
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    // Control: the copy ran the leg, rather than finding no test of that name.
    assert!(said.contains("test result: ok. 1 passed"), "{said}");
}

/// Linux's SIGCHLD number; signal `n` is bit `n - 1` of a `/proc` signal mask.
const SIGCHLD: u32 = 17;

/// Linux's "no child processes" error number.
const ECHILD: i32 = 10;

/// Whether this process starts with SIGCHLD ignored.
fn sigchld_ignored() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let mask = status
        .lines()
        .find_map(|l| l.strip_prefix("SigIgn:"))
        .unwrap()
        .trim();
    u64::from_str_radix(mask, 16).unwrap() & (1 << (SIGCHLD - 1)) != 0
}

/// With SIGCHLD ignored the kernel reaps the child itself, so reaping it after a cause fails
/// (ECHILD). The cause still decides the end: the run ends for that cause (so the relay exits
/// 70, as for every lost listener). Control: the copy runs with SIGCHLD ignored.
#[test]
fn a_cause_ends_the_run_even_when_its_child_cannot_be_reaped() {
    if std::env::var_os(IGNORED_CHLD).is_none() {
        under_ignored_sigchld("a_cause_ends_the_run_even_when_its_child_cannot_be_reaped");
        return;
    }
    assert!(
        sigchld_ignored(),
        "the copy did not start with SIGCHLD ignored"
    );
    let (tx, rx) = mpsc::channel::<Cause>();
    tx.send(Cause::ListenerReturned).unwrap();
    let begun = Instant::now();
    let end = run_child(&cmd(&["/bin/sleep", "30"]), &rx, POLL);
    assert!(
        matches!(end, Ok(RunEnd::Ended(Cause::ListenerReturned))),
        "{end:?}"
    );
    assert!(begun.elapsed() < Duration::from_secs(10), "killed at once");
}

/// With SIGCHLD ignored and no cause, a child that exits leaves no status to read: the run's
/// error (the relay then exits 1, as for a command whose status could not be read). Waiting on
/// a live child that way only waits for it to end, so no child is left running.
#[test]
fn a_child_whose_status_cannot_be_read_is_the_runs_error() {
    if std::env::var_os(IGNORED_CHLD).is_none() {
        under_ignored_sigchld("a_child_whose_status_cannot_be_read_is_the_runs_error");
        return;
    }
    assert!(
        sigchld_ignored(),
        "the copy did not start with SIGCHLD ignored"
    );
    let three = cmd(&["/bin/sh", "-c", "exit 3"]);
    let (tx, rx) = mpsc::channel::<Cause>();
    // A command that does not exist is still the spawn's error, not a panic or a wait error.
    let missing = run_child(&cmd(&["/nonexistent/h"]), &rx, POLL).unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound, "{missing}");
    assert!(
        missing
            .to_string()
            .starts_with("run's command did not start"),
        "{missing}"
    );
    // A live sender: the child is looked at between polls.
    let polled = run_child(&three, &rx, POLL).unwrap_err();
    assert_unread(&polled);
    drop(tx);
    // Every sender gone: the child alone is waited for.
    let waited = run_child(&three, &rx, POLL).unwrap_err();
    assert_unread(&waited);
}

/// The wait's ECHILD, named by its step.
fn assert_unread(e: &io::Error) {
    let said = e.to_string();
    assert!(
        said.starts_with("run's command's status could not be read: "),
        "{said}"
    );
    assert!(said.ends_with(&format!("(os error {ECHILD})")), "{said}");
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
