//! The `sally-shim` binary's connect watchdog (#313), in real time: a connect to the server's
//! socket still pending past the bound ends the relay, also while its stderr is stalled.
//!
//! These tests wait out the binary's real bound, which nothing in the environment or the argv
//! changes: 5 s, a stall confirmed at two checks a fifth of the bound apart, and up to the last
//! line's 1 s wait, with the queue and pipe filled first. They take about 7 s and 9 s, past
//! the mutation profile's 7.5 s slow period
//! (.config/nextest.toml), whose limit is not raised. So this binary is not run per mutant
//! (Makefile `MUTANTS_WIDE_TESTS_SHIM`); `make test` and CI run it every time. The watchdog's
//! logic and the last-line function are under mutation through fast library tests with short
//! bounds set through the limiter (relay_tests.rs).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use common::{
    BinShim, LINE_WAIT, Reaper, Scratch, T, connect, echo, fill_pipe, full_backlog, listen_args,
    private_loopback, read_exact_vec, shim_bin, uds_server,
};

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
    // The watchdog reports a connect seen past the bound at two ticks in a row, a tick being a
    // fifth of the bound: at most the bound plus two ticks, then a margin for a loaded machine.
    let deadline = started + CONNECT_BOUND + CONNECT_BOUND * 2 / 5 + T;
    let status = loop {
        if let Some(status) = shim.child.0.try_wait().unwrap() {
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
    assert!(!status.success(), "{status:?}");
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
    let deadline = started + CONNECT_BOUND + CONNECT_BOUND * 2 / 5 + LAST_LINE_WAIT + T;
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
    assert!(!status.success(), "{status:?}");
}
