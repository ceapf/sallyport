//! The `sally-shim` binary's real-time bounds: a connect to the server's socket still pending
//! past its bound ends the relay with the reserved status (#313), in each mode (in `run` mode
//! the child first, in stdio mode too), also while its stderr is stalled; a connect of `run`
//! mode's to its output socket ends it the same way, before the command starts; and accept
//! failures past their bound in a row end it the same way. A stop of the whole process longer
//! than the bound ends nothing.
//!
//! These tests wait out the binary's real bounds, which nothing in the environment or the argv
//! changes: 5 s, a stall ended at the sixth check after the one its connect began under (5 to
//! 6 s), up to the last line's 1 s wait, or the 2 s after which the process ends without its
//! main thread, with the queue and pipe filled first; 100 failed accepts 50 ms apart; a stop of
//! 7 s. They take about 5 s to 9 s, around the mutation profile's 7.5 s slow
//! period (.config/nextest.toml), whose limit is not raised. So this binary is not run per
//! mutant (Makefile `MUTANTS_WIDE_TESTS_SHIM`); `make test` and CI run it every time. The
//! logic is under mutation through fast library tests with short bounds set through the
//! limiter and scripted accepts (relay_tests.rs, end_tests.rs).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use common::{
    BinShim, LINE_WAIT, Reaper, Scratch, T, connect, echo, fill_pipe, full_backlog, listen_args,
    out_server, private_loopback, read_exact_vec, shim_bin, somaxconn, uds_server, variant,
    variant_main,
};
use sally_shim::END_WAIT;

/// The binary with an output socket of the tests' ([`common::variant`]); otherwise nothing. Not a
/// test of anything: `run` mode's tests below run it.
#[test]
fn variant_entry() {
    variant_main(sally_shim::serve);
}

/// How long the relay lets a connect to the server's socket stay pending.
const CONNECT_BOUND: Duration = Duration::from_secs(5);

#[test]
fn a_connect_still_pending_past_its_bound_ends_the_relay() {
    // Control: with room in the queue, the same connection is relayed, and a relayed
    // connection kept open past the bound does not end the relay.
    let room = Scratch::new("stallctl");
    uds_server(&room.sock(), echo);
    let ctl_addr = private_loopback(9);
    let mut cmd = shim_bin();
    listen_args(&mut cmd, ctl_addr, &room.sock());
    let mut ctl = BinShim::start(cmd, ctl_addr);
    let mut relayed = connect(ctl_addr);
    relayed.write_all(b"x").unwrap();
    assert_eq!(read_exact_vec(&mut relayed, 1), b"x", "control: relayed");
    // A socket whose queue is full and never drained.
    let s = Scratch::new("stall");
    let (listener, filler) = full_backlog(&s.sock());
    let addr = private_loopback(10);
    let mut cmd = shim_bin();
    listen_args(&mut cmd, addr, &s.sock());
    let mut shim = BinShim::start(cmd, addr);
    let started = Instant::now();
    let _waiting = connect(addr);
    // The watchdog ends the relay once a connect is still pending more than five checks (a
    // check being a fifth of the bound) after the check it began under: never before the bound,
    // at most the bound plus one check, then a margin for a loaded machine.
    let deadline = started + CONNECT_BOUND + CONNECT_BOUND / 5 + T;
    let status = loop {
        if let Some(status) = shim.child.0.try_wait().unwrap() {
            assert!(
                started.elapsed() >= CONNECT_BOUND,
                "ended before the bound: {:?}",
                started.elapsed()
            );
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };
    assert!(
        ctl.child.0.try_wait().unwrap().is_none(),
        "control: a relayed connection past the bound ended the relay"
    );
    relayed.write_all(b"y").unwrap();
    assert_eq!(
        read_exact_vec(&mut relayed, 1),
        b"y",
        "control: still relaying"
    );
    drop(listener);
    filler.join().unwrap();
    let status = status.unwrap_or_else(|| {
        panic!(
            "the relay still waits {:?} after its connect began",
            started.elapsed()
        )
    });
    assert_eq!(status.code(), Some(RESERVED), "{status:?}");
    shim.expect_line_where("the line saying why", |l| {
        l.starts_with("sally-shim: ") && l.contains("still pending")
    });
}

/// How long the binary waits for its last line on the way out (`LAST_LINE_WAIT` in main.rs).
const LAST_LINE_WAIT: Duration = Duration::from_secs(1);

#[test]
fn a_stalled_connect_ends_the_relay_while_its_stderr_is_stalled_too() {
    // The last line goes on a thread of its own, waited for at most LAST_LINE_WAIT: written
    // directly, it would block on the full pipe for ever and the relay would never exit.
    let s = Scratch::new("stallerr");
    let (listener, filler) = full_backlog(&s.sock());
    let addr = private_loopback(11);
    let (read_end, write_end) = std::io::pipe().unwrap();
    let mut cmd = shim_bin();
    listen_args(&mut cmd, addr, &s.sock());
    let mut child = Reaper(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(write_end.try_clone().unwrap())
            .spawn()
            .unwrap(),
    );
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut r = BufReader::new(read_end);
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        let _ = tx.send((line, r));
    });
    let (line, read_end) = rx.recv_timeout(LINE_WAIT).unwrap();
    assert_eq!(
        line,
        format!("sally-shim: listening on {addr}\n"),
        "control: the shim's stderr was read before the pipe was filled"
    );
    // From here on nobody reads the shim's stderr, and the pipe is full.
    let pipe_filler = fill_pipe(write_end);
    let started = Instant::now();
    let _waiting = connect(addr);
    let deadline = started + CONNECT_BOUND + CONNECT_BOUND / 5 + LAST_LINE_WAIT + T;
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };
    drop(read_end); // the pipe filler's blocked write fails now
    pipe_filler.join().unwrap();
    drop(listener);
    filler.join().unwrap();
    let status = status.unwrap_or_else(|| {
        panic!(
            "the relay still runs {:?} after its connect began, its stderr stalled",
            started.elapsed()
        )
    });
    assert_eq!(status.code(), Some(RESERVED), "{status:?}");
}

/// The status a relay that was serving ends with, whatever ended it (`sally_shim::RESERVED`,
/// written out here so a change to it shows).
const RESERVED: i32 = 70;
/// Consecutive transient accept failures a listener survives (`ACCEPT_RETRIES`), and the pause
/// after each (`ACCEPT_BACKOFF`).
const ACCEPT_RETRIES: u32 = 100;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// The pid of `parent`'s one child, by `/proc/<pid>/stat`'s parent field.
fn only_child(parent: u32) -> u32 {
    let deadline = Instant::now() + T;
    loop {
        let kids: Vec<u32> = std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .filter(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
                    s.rsplit_once(") ")
                        .and_then(|(_, rest)| rest.split(' ').nth(1))
                        == Some(parent.to_string().as_str())
                })
            })
            .collect();
        if let [kid] = kids[..] {
            return kid;
        }
        assert!(Instant::now() < deadline, "children of {parent}: {kids:?}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Whether `pid` is gone, or a zombie its new parent has yet to reap.
fn gone(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| {
        s.rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('Z'))
    })
}

/// `run` mode: a stalled connect ends the child first, then the relay with the reserved status
/// and a line saying why. Control: the child is alive while the relay serves.
#[test]
fn a_stalled_connect_in_run_mode_ends_the_child_first() {
    let s = Scratch::new("stallrun");
    let (listener, filler) = full_backlog(&s.sock());
    let addr = private_loopback(12);
    let listen = format!("{addr}={}", s.sock().display());
    out_server(&s.out());
    let args = ["run", "--listen", &listen, "--", "/bin/sleep", "60"];
    let mut shim = BinShim::start(variant(&args, &s.out()), addr);
    let child = only_child(shim.child.0.id());
    assert!(!gone(child), "control: the child runs");
    let started = Instant::now();
    let _waiting = connect(addr);
    let deadline = started + CONNECT_BOUND + CONNECT_BOUND / 5 + T;
    let status = loop {
        if let Some(status) = shim.child.0.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };
    // Read before anything else: an orphaned child is reaped by its new parent soon after.
    let child_gone = gone(child);
    drop(listener);
    filler.join().unwrap();
    let status = status.unwrap_or_else(|| panic!("the relay still waits"));
    assert!(child_gone, "the relay exited and left its child running");
    assert_eq!(status.code(), Some(RESERVED), "{status:?}");
    shim.expect_line_where("the line saying why", |l| {
        l.starts_with("sally-shim: ") && l.contains("still pending") && l.contains("command")
    });
}

/// `run` mode's connects to its output socket have the same bound: with a server whose queue is
/// full, the relay ends with the reserved status before a listener is bound or the command starts.
/// The main thread is the one that waits, so the process ends [`END_WAIT`] after the bound, with
/// no line. Control: with room in the queue, the listener is bound and the command runs.
#[test]
fn a_stalled_connect_to_the_output_socket_ends_run_mode_with_no_command() {
    let start = |s: &Scratch, addr| {
        let (listen, mark) = (format!("{addr}=/none"), s.sock());
        let command = ["--", "/bin/touch", mark.to_str().unwrap()];
        let args = [&["run", "--listen", &listen], &command[..]].concat();
        let mut cmd = variant(&args, &s.out());
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        Reaper(cmd.spawn().unwrap())
    };
    // The relay's own lines, once it has exited (the variant is a test binary, with its own).
    let lines = |relay: &mut Reaper| {
        let mut all = String::new();
        let mut err = relay.0.stderr.take().unwrap();
        err.read_to_string(&mut all).unwrap();
        let own = all.lines().filter(|l| l.starts_with("sally-shim: "));
        own.map(str::to_owned).collect::<Vec<_>>()
    };
    let (room, addr) = (Scratch::new("outctl"), private_loopback(15));
    let streams = out_server(&room.out());
    let mut ctl = start(&room, addr);
    assert_eq!(ctl.0.wait().unwrap().code(), Some(0), "control");
    assert!(room.sock().exists(), "control: the command ran");
    let listening = format!("sally-shim: listening on {addr}");
    assert_eq!(lines(&mut ctl), [listening], "control: the listener");
    streams.join().unwrap();

    let s = Scratch::new("outstall");
    let (listener, filler) = full_backlog(&s.out());
    let started = Instant::now();
    let addr = private_loopback(16);
    let mut relay = start(&s, addr);
    let deadline = started + CONNECT_BOUND + CONNECT_BOUND / 5 + END_WAIT + T;
    let mut bound = false;
    let status = loop {
        if let Some(status) = relay.0.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        bound |= TcpStream::connect(addr).is_ok();
        thread::sleep(Duration::from_millis(50));
    };
    let took = started.elapsed();
    let ran = s.sock().exists();
    drop(listener);
    filler.join().unwrap();
    let status = status.unwrap_or_else(|| panic!("the relay still waits for its output socket"));
    assert!(took >= CONNECT_BOUND, "ended before the bound: {took:?}");
    assert_eq!(status.code(), Some(RESERVED), "{status:?}");
    assert!(!ran, "the command ran");
    assert!(!bound, "a listener was bound");
    assert_eq!(lines(&mut relay), [""; 0], "a line of the relay's");
}

/// Sends `signal` to `pid`.
fn signal(pid: u32, signal: &str) {
    let sent = Command::new("kill")
        .args([signal, &pid.to_string()])
        .status()
        .unwrap();
    assert!(sent.success(), "kill {signal}: {sent:?}");
}

/// Whether every thread of `pid` is stopped.
fn stopped(pid: u32) -> bool {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .unwrap()
        .all(|t| {
            std::fs::read_to_string(t.unwrap().path().join("stat")).is_ok_and(|s| {
                s.rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with('T'))
            })
        })
}

/// Whether `pid` has a thread of this name that sleeps.
fn sleeps(pid: u32, name: &str) -> bool {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .unwrap()
        .any(|t| {
            std::fs::read_to_string(t.unwrap().path().join("stat"))
                .is_ok_and(|s| s.contains(&format!(" ({name}) S ")))
        })
}

/// A stop of the whole process (a paused container, a machine that slept) is no stalled connect,
/// however long it lasts: the bound counts the watchdog's checks, which stop too. A relay stopped
/// past the bound with a connect pending carries that connection once the server takes it, and
/// serves on. Controls: the queue is full before the relay connects, its connect waits before the
/// stop, and the process was really stopped.
#[test]
fn a_relay_stopped_past_the_bound_with_a_connect_pending_serves_on() {
    let s = Scratch::new("stopped");
    let listener = UnixListener::bind(s.sock()).unwrap();
    // Exactly what fills the queue, so that taking these leaves it empty (`full_backlog`'s filler
    // would fill it again meanwhile).
    let queued = somaxconn() + 1;
    let held: Vec<_> = (0..queued)
        .map(|_| UnixStream::connect(s.sock()).unwrap())
        .collect();
    // Before the relay's connect, so that it cannot be this one that took the last place.
    let path = s.sock();
    let probe = thread::spawn(move || UnixStream::connect(path));
    thread::sleep(Duration::from_millis(300));
    assert!(!probe.is_finished(), "control: the queue has room");
    let addr = private_loopback(14);
    let mut cmd = shim_bin();
    listen_args(&mut cmd, addr, &s.sock());
    let mut shim = BinShim::start(cmd, addr);
    let pid = shim.child.0.id();
    let mut client = connect(addr);
    client.write_all(b"x").unwrap();
    // The thread that took the client does nothing else before its connect that waits.
    let deadline = Instant::now() + T;
    while !sleeps(pid, "conn") {
        assert!(
            Instant::now() < deadline,
            "control: the relay's connect never waited"
        );
        thread::sleep(Duration::from_millis(20));
    }

    signal(pid, "-STOP");
    let deadline = Instant::now() + T;
    while !stopped(pid) {
        assert!(
            Instant::now() < deadline,
            "control: the relay never stopped"
        );
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(CONNECT_BOUND + CONNECT_BOUND / 5 + Duration::from_secs(1));
    assert!(stopped(pid), "control: the relay was stopped all along");
    signal(pid, "-CONT");
    // Long enough for the watchdog's first check after the stop to find the connect still pending,
    // far shorter than the checks that end the relay.
    thread::sleep(Duration::from_millis(500));

    thread::spawn(move || {
        for _ in 0..queued {
            drop(listener.accept().unwrap());
        }
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            thread::spawn(move || echo(stream));
        }
    });
    let mut got = [0; 1];
    let read = client.read_exact(&mut got);
    let ended = shim.child.0.try_wait().unwrap();
    assert!(ended.is_none(), "the stop ended the relay: {ended:?}");
    read.unwrap();
    assert_eq!(&got, b"x");
    let mut second = connect(addr);
    second.write_all(b"y").unwrap();
    assert_eq!(read_exact_vec(&mut second, 1), b"y", "a second client");
    assert!(shim.child.0.try_wait().unwrap().is_none());
    drop((held, probe.join().unwrap().unwrap()));
}

/// Stdio mode's one connect has the same bound: into a queue that is full and never drained,
/// the relay exits with the reserved status within the bound and a margin, and says why.
/// Control: with room in the queue, the same stdio relay carries the bytes.
#[test]
fn a_stalled_connect_ends_the_stdio_relay() {
    let room = Scratch::new("stdioctl");
    uds_server(&room.sock(), echo);
    let mut ctl = shim_bin()
        .args(["--stdio", room.sock().to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    ctl.stdin.take().unwrap().write_all(b"ok").unwrap();
    let ctl = ctl.wait_with_output().unwrap();
    assert_eq!(ctl.stdout, b"ok", "control: relayed");
    assert_eq!(ctl.status.code(), Some(0), "control");
    let s = Scratch::new("stdiostall");
    let (listener, filler) = full_backlog(&s.sock());
    let started = Instant::now();
    let mut child = Reaper(
        shim_bin()
            .args(["--stdio", s.sock().to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = started + CONNECT_BOUND + CONNECT_BOUND / 5 + T;
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };
    drop(listener);
    filler.join().unwrap();
    let status = status.unwrap_or_else(|| panic!("the stdio relay still waits"));
    assert_eq!(status.code(), Some(RESERVED), "{status:?}");
    let mut err = String::new();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert!(
        err.starts_with("sally-shim: ") && err.contains("still pending"),
        "{err:?}"
    );
}

/// Accept errors are retried a bounded number of times in a row, then the listener stops and
/// the relay ends with the reserved status, saying why. With the descriptor limit held below
/// what accept needs and a connection waiting, every accept fails. Control: the back-off test in
/// relay_bin.rs, where the limit rises within the bound and the relay serves again.
#[test]
fn accept_errors_past_the_bound_end_the_relay() {
    let s = Scratch::new("acceptbound");
    uds_server(&s.sock(), echo);
    let addr = private_loopback(13);
    let mut cmd = shim_bin();
    listen_args(&mut cmd, addr, &s.sock());
    let mut shim = BinShim::start(cmd, addr);
    let pid = shim.child.0.id();
    let fds = || -> Vec<usize> {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_str().unwrap().parse().unwrap())
            .collect()
    };
    let idle = fds().len();
    let mut relayed = connect(addr);
    relayed.write_all(b"x").unwrap();
    assert_eq!(read_exact_vec(&mut relayed, 1), b"x", "control: relayed");
    drop(relayed);
    // The control connection's descriptors close after the client's; until they have, the
    // lowest free number below would rise again when they do.
    let deadline = Instant::now() + T;
    while fds().len() != idle {
        assert!(
            Instant::now() < deadline,
            "the control connection stays open"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let listed = fds();
    let lowest_free = (0..).find(|n| !listed.contains(n)).unwrap();
    let status = Command::new("prlimit")
        .args([
            "--pid",
            &pid.to_string(),
            &format!("--nofile={lowest_free}:"),
        ])
        .status()
        .unwrap();
    assert!(status.success(), "prlimit: {status:?}");
    let started = Instant::now();
    // Two, so one is still waiting if accept took the first before the limit fell.
    let _a = connect(addr);
    let _b = connect(addr);
    let bound = ACCEPT_BACKOFF * ACCEPT_RETRIES;
    let deadline = started + bound + T;
    let status = loop {
        if let Some(status) = shim.child.0.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };
    let status = status.unwrap_or_else(|| panic!("the relay still retries"));
    assert!(
        started.elapsed() >= bound,
        "ended early: {:?}",
        started.elapsed()
    );
    assert_eq!(status.code(), Some(RESERVED), "{status:?}");
    shim.expect_line_where("the line saying why", |l| {
        l.starts_with("sally-shim: ") && l.contains("listener")
    });
}
