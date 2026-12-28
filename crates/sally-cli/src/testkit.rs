//! Test helpers: a fake control socket, and a stream that fills up.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{self, BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread::JoinHandle;

use serde_json::{Value, json};

/// A stream that takes this many bytes and then none, as a full disk does.
pub(crate) struct Full(pub(crate) usize);

impl io::Write for Full {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let taken = b.len().min(self.0);
        self.0 -= taken;
        if taken == 0 {
            return Err(io::ErrorKind::StorageFull.into());
        }
        Ok(taken)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A control socket that answers each request with the next of `replies` (a result, or an
/// error object), and records every request it read. A request past the replies is not
/// answered and the connection closes.
pub(crate) struct Fake {
    pub(crate) path: std::path::PathBuf,
    thread: Option<JoinHandle<Vec<Value>>>,
}

/// How long the fake waits for the client's next request before it gives up and closes the
/// connection. A real request comes within milliseconds; a client that never sends one then fails
/// its test well inside cargo-mutants' 20 s minimum timeout instead of hanging it.
const FAKE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

pub(crate) fn daemon(tag: &str, replies: Vec<Result<Value, Value>>) -> Fake {
    noting(tag, replies.into_iter().map(|r| (vec![], r)).collect())
}

/// [`daemon`], each reply after the notifications beside it.
pub(crate) fn noting(tag: &str, replies: Vec<(Vec<Value>, Result<Value, Value>)>) -> Fake {
    let path = std::env::temp_dir().join(format!("sp-cli-d-{tag}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let thread = std::thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(FAKE_WAIT)).unwrap();
        let mut w = s.try_clone().unwrap();
        let mut r = BufReader::new(s);
        let mut seen = Vec::new();
        for (notes, reply) in replies {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap() == 0 {
                break;
            }
            assert_ne!(line, NOBODY);
            let req: Value = serde_json::from_str(&line).unwrap();
            let body = match reply {
                Ok(result) => json!({"jsonrpc": "2.0", "id": req["id"], "result": result}),
                Err(error) => json!({"jsonrpc": "2.0", "id": req["id"], "error": error}),
            };
            seen.push(req);
            // In one write: a client that leaves at a note it refuses may be gone before the
            // rest, which is no fault of its test.
            let mut said: String = notes.iter().map(|n| format!("{n}\n")).collect();
            said.push_str(&format!("{body}\n"));
            match w.write_all(said.as_bytes()) {
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break,
                written => written.unwrap(),
            }
        }
        seen
    });
    Fake {
        path,
        thread: Some(thread),
    }
}

/// What [`Fake::ended`] says on a connection of its own.
const NOBODY: &str = "no client came\n";

impl Fake {
    pub(crate) fn requests(&mut self) -> Vec<Value> {
        self.ended().unwrap().unwrap()
    }

    /// How the thread ended, if nobody has asked before. One that still waits for its first client
    /// gets one that says so, and panics: a test whose client never came fails instead of hanging.
    fn ended(&mut self) -> Option<std::thread::Result<Vec<Value>>> {
        let thread = self.thread.take()?;
        if let Ok(mut s) = UnixStream::connect(&self.path) {
            let _ = s.write_all(NOBODY.as_bytes());
        }
        Some(thread.join())
    }
}

impl Drop for Fake {
    /// A test that never asked for the requests still learns how its fake ended: a fake that
    /// panicked (no client, a read that timed out, a request that is not JSON) fails it. A test
    /// that is already failing does not join.
    fn drop(&mut self) {
        let failed = !std::thread::panicking() && matches!(self.ended(), Some(Err(_)));
        let _ = std::fs::remove_file(&self.path);
        assert!(!failed, "the fake daemon failed (see its panic above)");
    }
}
