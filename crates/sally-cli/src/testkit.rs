//! Test helpers: a fake control socket, and a stream that fills up.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::io::{self, BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread::JoinHandle;

use serde_json::{Value, json};

use crate::approve::Size;
use crate::commands::Out;
use crate::marked::Sink;

/// What a terminal that is wide enough shows of `written`: a carriage return goes back to the first
/// column, and what comes next stands over what was there.
pub(crate) fn on_screen(written: &[u8]) -> String {
    let written = std::str::from_utf8(written).unwrap();
    let mut shown = String::new();
    for line in written.split_inclusive('\n') {
        let mut row: Vec<char> = Vec::new();
        for part in line.trim_end_matches('\n').split('\r') {
            let part: Vec<char> = part.chars().collect();
            let over = row.len().min(part.len());
            row.splice(..over, part);
        }
        shown.extend(row);
        shown.push_str(if line.ends_with('\n') { "\n" } else { "" });
    }
    shown
}

/// Text kept in memory, taken for a terminal of 50 columns.
#[derive(Default)]
pub(crate) struct Screen(Vec<u8>);

impl Screen {
    pub(crate) fn shown(&self) -> String {
        on_screen(&self.0)
    }
}

impl io::Write for Screen {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink for Screen {
    fn terminal(&self) -> Option<Size> {
        Some(Size {
            columns: 50,
            rows: 24,
        })
    }
}

/// What a terminal `shown` says, each line that was broken there put together again.
pub(crate) fn rejoined(shown: &str) -> String {
    shown.replace("\n  : ", "")
}

/// What `print` writes on standard output and standard error is the same on two terminals of 50
/// columns as elsewhere, but for its lines being broken: no row is one that the terminal would
/// break, and those rows are put together again to compare. Returns what it writes elsewhere and
/// the rows of the two terminals.
pub(crate) fn same_on_terminals(print: impl Fn(&mut Out<'_>)) -> ([String; 2], [String; 2]) {
    fn both(out: Vec<u8>, err: Vec<u8>) -> [String; 2] {
        [out, err].map(|text| String::from_utf8(text).unwrap())
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    print(&mut Out {
        out: &mut out,
        err: &mut err,
    });
    let whole = both(out, err);
    let (mut out, mut err) = (Screen::default(), Screen::default());
    print(&mut Out {
        out: &mut out,
        err: &mut err,
    });
    let rows = [out.shown(), err.shown()];
    assert!(rows.iter().flat_map(|t| t.lines()).all(|r| r.len() < 50));
    assert_eq!(rows.each_ref().map(|t| rejoined(t)), whole);
    (whole, rows)
}

impl Sink for Full {
    fn terminal(&self) -> Option<Size> {
        None
    }
}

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

/// The public key that [`keys_program`]'s stand-in makes.
pub(crate) const STAND_IN_KEY: &str = "age1pq1qpzry9x8gf2tvdw0";

/// What [`keys_program`]'s stand-in answers when it works: a pair whose file is `file`, and for
/// `lock` and `open` the last 32 bytes that it was given, so that what it locks it opens again.
pub(crate) const WORKS: &str = "case $1 in
make) printf '\\000\\000\\000\\000\\027age1pq1qpzry9x8gf2tvdw0\\000\\000\\000\\004file' ;;
*) printf '\\000\\000\\000\\000\\040'; /usr/bin/tail -c 32 \"$d/$1\" ;;
esac";

/// A stand-in for `sally-keys` in `folder`: a script that greets, keeps its arguments, its
/// environment and what it was given in files beside it (`args`, `env`, and one named after the
/// step), and then does `answer`.
pub(crate) fn keys_program(folder: &std::path::Path, answer: &str) {
    script(
        folder,
        &format!(
            "d=${{0%/*}}\necho \"$#:$*\" >>\"$d/args\"\n/bin/cat /proc/$$/environ >>\"$d/env\"\n\
             printf 'sally-keys 1\\n'\n/bin/cat >\"$d/$1\"\n{answer}\n"
        ),
    );
}

/// `body` as the script `sally-keys` in `folder`.
pub(crate) fn script(folder: &std::path::Path, body: &str) {
    let text = folder.join("text");
    std::fs::write(&text, format!("#!/bin/sh\n{body}")).unwrap();
    // Put there by another process: a file that this one still held open for writing, in a child
    // that another test starts at the same moment, could not be run.
    let put = std::process::Command::new("install")
        .args(["-m", "700"])
        .args([&text, &folder.join("sally-keys")])
        .status();
    assert!(put.unwrap().success());
    std::fs::remove_file(text).unwrap();
}

/// A terminal of 10 columns that takes `left` characters, fails once, and `more` times after that,
/// and takes everything from there; two references to it are two streams on one terminal.
pub(crate) struct FailsOnce {
    left: Cell<Option<usize>>,
    more: Cell<usize>,
    taken: RefCell<String>,
}

impl FailsOnce {
    pub(crate) fn after(left: usize) -> Self {
        Self {
            left: Cell::new(Some(left)),
            more: Cell::new(0),
            taken: RefCell::default(),
        }
    }

    /// It fails twice in a row: the write after the failed one is not taken either.
    pub(crate) fn twice_after(left: usize) -> Self {
        let out = Self::after(left);
        out.more.set(1);
        out
    }

    pub(crate) const SIZE: Size = Size {
        columns: 10,
        rows: 24,
    };

    /// What it shows; it has failed.
    pub(crate) fn shown(&self) -> String {
        on_screen(self.taken().as_bytes())
    }

    /// What it took, byte for byte: a row that is drawn over a part of another one shows as if it
    /// had one of its own. It has failed.
    pub(crate) fn taken(&self) -> String {
        assert_eq!(self.left.get(), None, "it has not failed");
        self.taken.take()
    }
}

impl io::Write for &FailsOnce {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.left.get().map_or(b.len(), |left| left.min(b.len()));
        if n == 0 && !b.is_empty() {
            let more = self.more.get().checked_sub(1);
            self.left.set(more.map(|_| 0));
            self.more.set(more.unwrap_or_default());
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.left.set(self.left.get().map(|left| left - n));
        *self.taken.borrow_mut() += std::str::from_utf8(&b[..n]).unwrap();
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink for &FailsOnce {
    fn terminal(&self) -> Option<Size> {
        Some(FailsOnce::SIZE)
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
