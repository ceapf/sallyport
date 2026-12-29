#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Read;
use std::os::unix::net::UnixListener;
use std::process::Command;

use super::*;

/// A folder for one test's socket, removed on drop.
struct Folder(std::path::PathBuf);

impl Folder {
    fn made(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("shim-out-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A limiter for the connects alone: no watchdog, and nobody reads its lines.
fn limiter() -> std::sync::Arc<Limiter> {
    Limiter::new(1, std::sync::mpsc::sync_channel(0).0)
}

/// All of `stream`.
fn all(mut stream: UnixStream) -> Vec<u8> {
    let mut got = Vec::new();
    stream.read_to_end(&mut got).unwrap();
    got
}

/// `sallyd` reads these: a change here raises `images/contract`.
#[test]
fn the_socket_and_the_names_are_fixed() {
    assert_eq!(OUT_SOCKET, "/run/sallyport/out.sock");
    assert_eq!([STDOUT, STDERR, REPORT], *b"12r");
}

#[test]
fn a_report_is_the_status_the_signal_or_the_relay() {
    // A wait status: the exit code in the second byte, the signal in the first.
    for (raw, want) in [
        (0, Report::Exited(0)),
        (3 << 8, Report::Exited(3)),
        (255 << 8, Report::Exited(255)),
        (9, Report::Signalled(9)),
        (15, Report::Signalled(15)),
        (64, Report::Signalled(64)),
    ] {
        assert_eq!(Report::of(ExitStatus::from_raw(raw)), Some(want), "{raw}");
    }
    // Stopped, not ended: neither.
    assert_eq!(Report::of(ExitStatus::from_raw(0x137f)), None);
    assert_eq!(Report::Exited(3).bytes(), [b'e', 3]);
    assert_eq!(Report::Signalled(9).bytes(), [b's', 9]);
    assert_eq!(Report::Relay.bytes(), [b'l']);
}

/// Three connections, each named first; a command given the first two writes to them raw, and
/// they end with it, while this process still holds the report's.
#[test]
fn the_command_has_two_connections_and_the_report_is_the_third() {
    let dir = Folder::made("three");
    let path = dir.0.join("o");
    let listener = UnixListener::bind(&path).unwrap();
    let (streams, reporter) = open(&limiter(), &path).unwrap();
    let mut taken = (0..3).map(|_| listener.accept().unwrap().0);
    let (out, err) = streams.into_stdio();
    let script = "printf 'a\\377b'; printf 'c\\001' >&2; exit 3";
    let ended = Command::new("/bin/sh")
        .args(["-c", script])
        .stdout(out)
        .stderr(err)
        .status()
        .unwrap();
    assert_eq!(all(taken.next().unwrap()), b"1a\xffb");
    assert_eq!(all(taken.next().unwrap()), b"2c\x01");
    reporter.send(Report::of(ended).unwrap());
    assert_eq!(all(taken.next().unwrap()), b"re\x03");
}

/// A report whose reader is gone is no failure, and one never sent leaves the name alone.
#[test]
fn a_report_that_cannot_be_sent_is_left() {
    let dir = Folder::made("gone");
    let path = dir.0.join("o");
    let listener = UnixListener::bind(&path).unwrap();
    let (_streams, unsent) = open(&limiter(), &path).unwrap();
    let [_, _, third] = [(); 3].map(|()| listener.accept().unwrap().0);
    drop(unsent);
    assert_eq!(all(third), b"r");
    let (_streams, reporter) = open(&limiter(), &path).unwrap();
    drop(listener);
    reporter.send(Report::Relay);
}

/// Without the socket nothing opens, and the error names the step and not the path.
#[test]
fn a_missing_socket_is_an_error_without_its_path() {
    let dir = Folder::made("none");
    let e = open(&limiter(), &dir.0.join("o")).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound);
    let said = e.to_string();
    assert!(
        said.starts_with("the output socket could not be opened: "),
        "{said}"
    );
    assert!(!said.contains("shim-out"), "{said}");
}
