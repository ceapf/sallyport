//! Shared fixture of the `sally-shim` relay tests: scratch socket directories, a counting UDS
//! server, an in-process shim and connection helpers, and the helpers of the tests that run the
//! shim binary (relay_bin.rs, relay_stall.rs).
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use sally_shim::entry::{self, CHILD_POLL, Serve, Wiring};
use sally_shim::{END_WAIT, LAST_LINE_WAIT, Limiter, ListenSpec, bind, logger, serve};

pub const T: Duration = Duration::from_secs(5);
/// A closed connection must be seen well inside this; a read timeout is a failure.
pub const PROMPT: Duration = Duration::from_secs(2);

pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        // Short: a Unix socket path is limited to 107 bytes.
        let d = std::env::temp_dir().join(format!("sh{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }
    pub fn sock(&self) -> PathBuf {
        self.0.join("u.sock")
    }
    /// The path of `run` mode's output socket.
    pub fn out(&self) -> PathBuf {
        self.0.join("o.sock")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A UDS server running `handler` on every accepted connection; counts accepts.
pub fn uds_server(path: &Path, handler: fn(UnixStream)) -> Arc<AtomicUsize> {
    let listener = UnixListener::bind(path).unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { return };
            counter.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || handler(conn));
        }
    });
    accepts
}

/// A Unix listener at `path` that never accepts, its queue filled by a thread, so a later
/// connect to it waits for room. Returns once the filler's count has reached the host's
/// `somaxconn` (std's `listen` asks for that) and stood still for three samples in a row, with
/// its thread still waiting in a connect; the filler's own blocked connect fails when the
/// listener is dropped, and the thread then ends.
///
/// # Panics
/// If the filler stopped on an error (EMFILE under a soft `nofile` below the queue's length),
/// or was starved short of `somaxconn` for the whole wait: its queue is not full.
pub fn full_backlog(path: &Path) -> (UnixListener, thread::JoinHandle<Vec<UnixStream>>) {
    let listener = UnixListener::bind(path).unwrap();
    let queued = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&queued);
    let path = path.to_owned();
    let filler = thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok(s) = UnixStream::connect(&path) {
            held.push(s);
            count.fetch_add(1, Ordering::SeqCst);
        }
        held
    });
    let full = somaxconn();
    let (mut last, mut still) = (usize::MAX, 0);
    let deadline = Instant::now() + T + T;
    while (still < 3 || last < full) && !filler.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(200));
        let now = queued.load(Ordering::SeqCst);
        still = if now == last { still + 1 } else { 0 };
        last = now;
    }
    assert!(
        !filler.is_finished() && last >= full,
        "the filler stopped after {last} connects, before the queue filled ({full}; nofile \
         below somaxconn + 1?)"
    );
    (listener, filler)
}

/// The host's cap on a listener's queue.
pub fn somaxconn() -> usize {
    std::fs::read_to_string("/proc/sys/net/core/somaxconn")
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

pub fn echo(mut s: UnixStream) {
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if s.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
}

/// A logger thread writing the shim's diagnostics to this test's stderr.
pub fn log() -> SyncSender<String> {
    logger(std::io::stderr()).unwrap()
}

/// Starts a shim on an ephemeral loopback port forwarding to `sock`.
pub fn start_shim(sock: &Path, max: usize) -> SocketAddr {
    start_shim_with(sock, Limiter::new(max, log()))
}

pub fn start_shim_with(sock: &Path, limiter: Arc<Limiter>) -> SocketAddr {
    let spec = ListenSpec {
        addr: "127.0.0.1:0".parse().unwrap(),
        socket: sock.to_owned(),
    };
    let listener = bind(&spec).unwrap();
    let addr = listener.local_addr().unwrap();
    let sock = sock.to_owned();
    thread::spawn(move || {
        let _ = serve(listener, &sock, &limiter);
    });
    addr
}

pub fn connect(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(T)).unwrap();
    s.set_write_timeout(Some(T)).unwrap();
    s
}

pub fn read_exact_vec(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    s.read_exact(&mut v).unwrap();
    v
}

pub fn close_at_once(s: UnixStream) {
    drop(s);
}

pub fn read_exact_one(c: &mut TcpStream) -> Option<u8> {
    let mut b = [0u8; 1];
    c.read_exact(&mut b).ok().map(|()| b[0])
}

// ---- the shim binary (relay_bin, relay_stall) ---------------------------------------------

pub fn shim_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sally-shim"))
}

// ---- a variant of the binary (relay_bin, relay_panic, relay_stall) -------------------------

/// Set only by the tests, to the variant's arguments, one per line.
const VARIANT: &str = "SALLY_SHIM_TEST_VARIANT_ARGS";
/// Set only by the tests, to the variant's output socket.
const VARIANT_OUT: &str = "SALLY_SHIM_TEST_VARIANT_OUT";

/// The body of a test binary's `variant_entry`: with [`VARIANT`] set, the shim binary's own
/// `entry::main` over that output socket and with `serve` as its accept loop, whose status ends
/// the process; otherwise nothing. The binary's output socket has one fixed path, which only a
/// container has, so `run` mode runs on the host as this variant alone.
pub fn variant_main(accept_loop: Serve) {
    let Some(args) = std::env::var_os(VARIANT) else {
        return;
    };
    let args: Vec<OsString> = args.to_str().unwrap().lines().map(OsString::from).collect();
    let wiring = Wiring {
        serve: accept_loop,
        exit: Arc::new(|code| std::process::exit(code)),
        end_wait: END_WAIT,
        last_line_wait: LAST_LINE_WAIT,
        poll: CHILD_POLL,
        out: std::env::var_os(VARIANT_OUT).unwrap().into(),
    };
    std::process::exit(i32::from(entry::main(args.into_iter(), &wiring)));
}

/// This test binary, re-run as its `variant_entry` with `args` and the output socket `out`.
pub fn variant(args: &[&str], out: &Path) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "variant_entry",
        "--nocapture",
        "--test-threads=1",
    ])
    .env(VARIANT, args.join("\n"))
    .env(VARIANT_OUT, out);
    cmd
}

/// Takes three connections at `path` and reads each to its end: what each carried, its naming
/// byte first, in the order of those bytes.
pub fn out_server(path: &Path) -> thread::JoinHandle<Vec<Vec<u8>>> {
    let listener = UnixListener::bind(path).unwrap();
    thread::spawn(move || {
        let read = |mut s: UnixStream| {
            thread::spawn(move || {
                let mut got = Vec::new();
                s.read_to_end(&mut got).unwrap();
                got
            })
        };
        let taken = [(); 3].map(|()| read(listener.accept().unwrap().0));
        let mut got = taken.map(|t| t.join().unwrap()).to_vec();
        got.sort();
        got
    })
}

/// Bound on waiting for a line from the shim binary. It only guards against a hang: the test
/// waits for the line itself, never for time to pass.
pub const LINE_WAIT: Duration = Duration::from_secs(30);

/// Base of the fixed ports the shim binary listens on; test `n` uses `BIN_PORT + n`.
const BIN_PORT: u16 = 23128;

/// The shim binary's listen address for test `n` of this process (issue #23). The address is
/// unique to the process: it encodes the whole pid (`pid_max` is at most 2^22, so 22 bits fit
/// below the second octet's high bit, which is set to stay clear of the `127.0.0.x` the other
/// tests bind). Nothing else binds it, so the fixed port is free without a probe. Each test
/// binary is its own process, so `n` need only be unique within one binary.
///
/// A probe (bind port 0, read it, close) is forbidden here: it is what #23 was. A child that a
/// sibling test is forking holds a copy of every descriptor until its exec, so the closed probe
/// can still be listening when the shim binds (EADDRINUSE), and the test's connect then lands in
/// a backlog nobody accepts.
pub fn private_loopback(n: u16) -> SocketAddr {
    let [_, b2, b1, b0] = std::process::id().to_be_bytes();
    let ip = Ipv4Addr::new(127, 128 | (b2 & 127), b1, b0);
    SocketAddr::new(ip.into(), BIN_PORT + n)
}

/// The shim binary in listen mode, its stderr read line by line on a thread.
pub struct BinShim {
    pub child: Reaper,
    lines: mpsc::Receiver<String>,
    seen: Vec<String>,
}

impl BinShim {
    /// Starts `cmd` (the shim binary, possibly wrapped) and waits for its readiness line for
    /// `addr`. Panics with the shim's stderr if it exits first.
    pub fn start(mut cmd: Command, addr: SocketAddr) -> Self {
        let mut child = Reaper(
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let err = child.0.stderr.take().unwrap();
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(err).lines() {
                let Ok(line) = line else { return };
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        let mut shim = Self {
            child,
            lines,
            seen: Vec::new(),
        };
        shim.expect_line(&format!("sally-shim: listening on {addr}"));
        shim
    }

    /// Waits for `want` on stderr; panics with everything seen if stderr ends or stalls first.
    pub fn expect_line(&mut self, want: &str) {
        self.expect_line_where(want, |line| line == want);
    }

    /// Waits for a line `pred` accepts (`what` describes it); panics with everything seen if
    /// stderr ends or stalls first.
    pub fn expect_line_where(&mut self, what: &str, pred: impl Fn(&str) -> bool) {
        let deadline = Instant::now() + LINE_WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    let found = pred(&line);
                    self.seen.push(line);
                    if found {
                        return;
                    }
                }
                Err(e) => panic!("no {what} ({e:?}); stderr so far: {:?}", self.seen),
            }
        }
    }
}

/// Adds a listener to `cmd`, after the `idle` mode word when it is the first.
pub fn listen_args(cmd: &mut Command, addr: SocketAddr, sock: &Path) {
    if cmd.get_args().next().is_none() {
        cmd.arg("idle");
    }
    cmd.args(["--listen", &format!("{addr}={}", sock.display())]);
}

/// Fills the pipe behind `w` until a write blocks: one byte per write, so the last page fills
/// too and even a short diagnostic line finds no room. Returns once at least a page is written
/// and the count has stood still for three samples in a row (a starved filler is not a full
/// pipe); the writing thread stays blocked until the read end goes away.
pub fn fill_pipe(w: std::io::PipeWriter) -> thread::JoinHandle<()> {
    let written = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&written);
    let filler = thread::spawn(move || {
        let mut w = w;
        while w.write_all(b"x").is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let (mut last, mut still) = (usize::MAX, 0);
    loop {
        thread::sleep(Duration::from_millis(200));
        let now = written.load(Ordering::SeqCst);
        still = if now == last { still + 1 } else { 0 };
        if still >= 3 && now >= 4096 {
            return filler;
        }
        last = now;
    }
}

/// Kills the child when dropped, so a failing test cannot leave a shim running.
pub struct Reaper(pub std::process::Child);

impl Drop for Reaper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
