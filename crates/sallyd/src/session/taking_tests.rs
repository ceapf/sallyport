use std::path::{Path, PathBuf};

use tokio::io::AsyncWriteExt as _;

use super::*;
use crate::egress::scratch::{Scratch, scratch_for_sockets as scratch};

/// Longer than anything here takes; a test that waits it out fails.
const LONG: Duration = Duration::from_secs(20);
/// For what has to end by its limit.
const SHORT: Duration = Duration::from_millis(200);

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

fn socket(name: &str) -> (Scratch, PathBuf, UnixListener) {
    let dir = scratch("taking", name);
    let path = dir.join("o");
    let listener = UnixListener::bind(&path).unwrap();
    (dir, path, listener)
}

/// A connection to `path` that has written `bytes`.
async fn says(path: &Path, bytes: &[u8]) -> UnixStream {
    let mut c = UnixStream::connect(path).await.unwrap();
    c.write_all(bytes).await.unwrap();
    c
}

/// What is left to read of `stream`, once its writer has gone.
async fn rest(mut stream: UnixStream) -> Vec<u8> {
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.unwrap();
    got
}

/// In any order, each by its name, with nothing after the name read.
#[tokio::test]
async fn three_named_connections_are_taken_in_any_order() {
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let (_dir, path, listener) = socket("order");
        let words: [&[u8]; 3] = [b"1out", b"2err", b"re\0"];
        for i in order {
            says(&path, words[i]).await;
        }
        let t = take(listener, me(), LONG).await.unwrap();
        assert_eq!(rest(t.stdout).await, b"out", "{order:?}");
        assert_eq!(rest(t.stderr).await, b"err", "{order:?}");
        assert_eq!(rest(t.report).await, b"e\0", "{order:?}");
    }
}

/// A fourth connection that waited is closed with nothing read of it, and a later one is refused by
/// the kernel; the three go on.
#[tokio::test]
async fn nothing_listens_once_the_three_are_taken() {
    let (_dir, path, listener) = socket("fourth");
    let mut out = says(&path, b"1").await;
    let _others = (says(&path, b"2").await, says(&path, b"r").await);
    let mut fourth = says(&path, b"1late").await;
    let mut t = take(listener, me(), LONG).await.unwrap();
    let mut byte = [0; 1];
    let read = fourth.read(&mut byte).await;
    assert!(!matches!(read, Ok(1..)), "{read:?}");
    let e = UnixStream::connect(&path).await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
    out.write_all(b"on").await.unwrap();
    let mut on = [0; 2];
    t.stdout.read_exact(&mut on).await.unwrap();
    assert_eq!(&on, b"on");
}

#[tokio::test]
async fn an_unknown_name_none_and_a_second_of_one_are_refused() {
    for (words, twice) in [
        (&[&b"x"[..]][..], false),
        (&[b"1", b"\0"], false),
        (&[b"1", b"2", b"R"], false),
        // Closed before its first byte.
        (&[b"1", b""], false),
        (&[b"1", b"1"], true),
        (&[b"r", b"2", b"r"], true),
    ] {
        let (_dir, path, listener) = socket("names");
        for word in words {
            says(&path, word).await;
        }
        let e = take(listener, me(), LONG).await.unwrap_err();
        let got = match e {
            NotTaken::Twice => true,
            NotTaken::Unnamed => false,
            other => panic!("{words:?}: {other}"),
        };
        assert_eq!(got, twice, "{words:?}");
        let e = UnixStream::connect(&path).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
    }
}

/// RT-AG-19, a harness's `out.sock`: another uid is refused before its name is read: one without a
/// name yet is refused for its uid.
#[tokio::test]
async fn rt_ag_19_another_uids_connection_is_refused_before_a_byte_is_read() {
    let (_dir, path, listener) = socket("uid");
    let _silent = says(&path, b"").await;
    let e = take(listener, me().wrapping_add(1), LONG)
        .await
        .unwrap_err();
    assert!(matches!(e, NotTaken::Peer(Some(uid)) if uid == me()), "{e}");
}

/// One limit for all of it: no connection, two of three, and one that never says its name.
#[tokio::test]
async fn the_three_have_one_time_limit() {
    for words in [&[][..], &[&b"1"[..], b"2"], &[b"1", b"2", b""]] {
        let (_dir, path, listener) = socket("late");
        let mut held = Vec::new();
        for word in words {
            held.push(says(&path, word).await);
        }
        let e = take(listener, me(), SHORT).await.unwrap_err();
        assert!(matches!(e, NotTaken::Late), "{words:?}: {e}");
    }
    assert_eq!(TAKING_TIMEOUT, Duration::from_secs(10));
}
