//! The `sally-shim` binary: usage errors (RT-NET-10's shim clause), stdio mode, listen mode and
//! readiness, descriptor exhaustion, a stderr that stops draining, the thread count. The connect
//! watchdog's real-time tests are in relay_stall.rs (not run per mutant: its header says why).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use common::{
    BinShim, LINE_WAIT, PROMPT, Reaper, Scratch, T, close_at_once, connect, echo, fill_pipe,
    listen_args, out_server, private_loopback, read_exact_vec, shim_bin, uds_server, variant,
    variant_main,
};
use sally_shim::output::OUT_SOCKET;
use sally_shim::serve;

// ---- the binary ---------------------------------------------------------------------------

#[test]
fn rt_net_10_the_binary_rejects_bad_usage_with_exit_code_2() {
    // Control: the same binary with a good `--listen` prints its readiness line and stays up.
    let s = Scratch::new("goodusage");
    let addr = private_loopback(8);
    let mut cmd = shim_bin();
    listen_args(&mut cmd, addr, &s.sock());
    let mut good = BinShim::start(cmd, addr);
    assert!(
        good.child.0.try_wait().unwrap().is_none(),
        "control: a good --listen keeps the shim up"
    );
    // The listener forms follow the `idle` mode word, so each is refused for its listener.
    let bad: [&[&str]; 10] = [
        &[],
        &["--bogus"],
        &["idle", "--listen"],
        &["idle", "--listen", "127.0.0.1:3128"],
        &["idle", "--listen", "0.0.0.0:3128=/run/x.sock"],
        &["idle", "--listen", "127.0.0.1:0=/run/x.sock"],
        &["idle", "--listen", "127.0.0.1:3128=relative.sock"],
        &["run", "--", "sh"],
        &["--stdio"],
        &[
            "--stdio",
            "/run/a.sock",
            "--listen",
            "127.0.0.1:3128=/run/x.sock",
        ],
    ];
    for args in bad {
        let out = shim_bin().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        // The first line names the problem; the usage text follows.
        let first = err.lines().next().unwrap_or_default();
        assert!(
            first
                .strip_prefix("sally-shim: ")
                .is_some_and(|m| !m.is_empty() && !m.starts_with("usage")),
            "{args:?}: {err}"
        );
        assert!(err.contains("usage"), "{args:?}");
    }
}

/// The binary with an output socket of the tests' ([`common::variant`]); otherwise nothing. Not a
/// test of anything: `run` mode's tests below run it.
#[test]
fn variant_entry() {
    variant_main(serve);
}

/// `run` mode: the listeners are bound (readiness on stderr) before the child runs, the shim
/// exits with the child's status (128 plus the signal for a killed one), and writes nothing to
/// stdout itself: no more there than a usage error does (the test harness's own words). What the
/// child writes, a line shaped like the shim's own among it, is raw on its two connections and
/// nowhere else, and the third says how it ended.
#[test]
fn the_binary_in_run_mode_exits_with_its_childs_status_and_writes_no_stdout() {
    let usage = Scratch::new("runusage");
    let nothing = variant(&["run"], &usage.out()).output().unwrap();
    assert_eq!(nothing.status.code(), Some(2), "control");
    let said = |end: &str| format!("printf 'o\\377'; echo 'sally-shim: x' >&2; {end}");
    for (n, end, code, report) in [
        (12, "exit 3", 3, b"re\x03"),
        (13, "kill -9 $$", 137, b"rs\x09"),
        (14, "exit 0", 0, b"re\x00"),
    ] {
        let s = Scratch::new(&format!("runmode{n}"));
        let addr = private_loopback(n);
        let listen = format!("{addr}={}", s.sock().display());
        let streams = out_server(&s.out());
        let script = said(end);
        let args = ["run", "--listen", &listen, "--", "/bin/sh", "-c", &script];
        let out = variant(&args, &s.out())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{script}");
        assert_eq!(out.stdout, nothing.stdout, "{script}");
        let streams = streams.join().unwrap();
        assert_eq!(streams[0], b"1o\xff", "{script}");
        assert_eq!(streams[1], b"2sally-shim: x\n", "{script}");
        assert_eq!(streams[2], report, "{script}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            err,
            format!("sally-shim: listening on {addr}\n"),
            "{script}"
        );
    }
}

/// `run` mode gives the child an empty standard input: a child reading it sees its end at once,
/// whatever the shim's own input holds. Control: the same child reads a line when given the
/// shim's input directly.
#[test]
fn the_binary_in_run_mode_gives_its_child_an_empty_stdin() {
    const SCRIPT: &str = "if read -r x; then echo \"read:$x\"; else echo eof; fi";
    let feed = |mut cmd: Command| {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"secret\n").unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    let mut direct = Command::new("/bin/sh");
    direct.args(["-c", SCRIPT]);
    assert_eq!(
        feed(direct),
        (Some(0), "read:secret\n".to_owned()),
        "control"
    );
    let s = Scratch::new("runstdin");
    let streams = out_server(&s.out());
    let run = variant(&["run", "--", "/bin/sh", "-c", SCRIPT], &s.out());
    assert_eq!(feed(run).0, Some(0));
    assert_eq!(streams.join().unwrap()[0], b"1eof\n");
}

/// The real binary's output socket is the one fixed path, which this host does not have: `run`
/// mode ends as a relay that never came up, says which step failed, and starts no command.
/// Control: the variant with a socket starts the same command.
#[test]
fn the_binary_in_run_mode_starts_nothing_without_its_output_socket() {
    assert!(
        !Path::new(OUT_SOCKET).exists(),
        "this host has {OUT_SOCKET}"
    );
    let s = Scratch::new("runnoout");
    let mark = s.sock();
    let args = ["run", "--", "/bin/touch", mark.to_str().unwrap()];
    let out = shim_bin().args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    let want = "sally-shim: the output socket could not be opened: entity not found\n";
    assert_eq!(err, want);
    assert!(!mark.exists(), "the command ran");

    let streams = out_server(&s.out());
    let ran = variant(&args, &s.out()).output().unwrap();
    assert_eq!(ran.status.code(), Some(0), "control");
    assert!(mark.exists(), "control");
    streams.join().unwrap();
}

/// `idle` mode with no listener stays up: nothing can end it. Control: a bad mode word exits at
/// once.
#[test]
fn the_binary_idle_with_no_listener_stays_up() {
    let mut idle = Reaper(
        shim_bin()
            .arg("idle")
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    thread::sleep(Duration::from_millis(500));
    assert!(idle.0.try_wait().unwrap().is_none(), "idle exited");
    let bad = shim_bin()
        .arg("Idle")
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(bad.code(), Some(2), "control");
}

#[test]
fn the_binary_in_stdio_mode_relays_both_ways_and_exits_when_the_server_closes() {
    let s = Scratch::new("stdio");
    uds_server(&s.sock(), echo);
    let mut child = Reaper(
        shim_bin()
            .args(["--stdio"])
            .arg(s.sock())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut stdin = child.0.stdin.take().unwrap();
    let mut stdout = child.0.stdout.take().unwrap();
    let line: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n";
    stdin.write_all(line).unwrap();
    let mut got = vec![0u8; line.len()];
    stdout.read_exact(&mut got).unwrap();
    assert_eq!(got, line);
    drop(stdin);
    let status = child.0.wait().unwrap();
    assert!(status.success(), "{status:?}");
}

#[test]
fn the_binary_in_stdio_mode_fails_cleanly_without_a_socket() {
    let s = Scratch::new("stdionosock");
    let out = shim_bin()
        .args(["--stdio"])
        .arg(s.sock())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn the_binary_in_listen_mode_serves_on_the_given_port() {
    let s = Scratch::new("binlisten");
    uds_server(&s.sock(), echo);
    let addr = private_loopback(1);
    let mut cmd = shim_bin();
    listen_args(&mut cmd, addr, &s.sock());
    let _shim = BinShim::start(cmd, addr);
    let mut c = connect(addr);
    c.write_all(b"ping").unwrap();
    assert_eq!(read_exact_vec(&mut c, 4), b"ping");
}

#[test]
fn the_binary_reports_no_readiness_unless_every_listener_is_bound() {
    // The second address is already taken (by this test), so the start fails as a whole: no
    // "listening" line for the first one, which did bind.
    let s = Scratch::new("binhalf");
    let (first, taken) = (private_loopback(3), private_loopback(4));
    let _holder = TcpListener::bind(taken).unwrap();
    let mut cmd = shim_bin();
    listen_args(&mut cmd, first, &s.sock());
    listen_args(&mut cmd, taken, &s.sock());
    let out = cmd.stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("listening"), "{err}");
    assert!(err.contains("(os error 98)"), "{err}"); // EADDRINUSE; strerror text varies by libc
}

/// Sets the soft descriptor limit of process `pid` (the hard limit stays, so it can be raised
/// again without privilege).
fn set_soft_nofile(pid: u32, soft: &str) {
    let status = Command::new("prlimit")
        .args(["--pid", &pid.to_string(), &format!("--nofile={soft}:")])
        .status()
        .unwrap();
    assert!(status.success(), "prlimit: {status:?}");
}

/// The soft descriptor limit of process `pid`.
fn soft_nofile(pid: u32) -> String {
    let out = Command::new("prlimit")
        .args([
            "--pid",
            &pid.to_string(),
            "--nofile",
            "--noheadings",
            "--output=SOFT",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "prlimit: {:?}", out.status);
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// A diagnostic the shim writes when a descriptor could not be had. The strerror text varies by
/// libc (glibc and musl differ), so only the prefix and the errno are fixed.
fn is_emfile_note(line: &str) -> bool {
    line == "sally-shim: accept failed; backing off"
        || (line.starts_with("sally-shim: relay failed: ") && line.ends_with("(os error 24)"))
}

#[test]
fn the_binary_backs_off_on_descriptor_exhaustion_and_serves_again() {
    // EMFILE from accept() is transient: within the bound on failures in a row (relay_stall.rs
    // has the run past it), the shim must back off and serve again once descriptors are
    // available, not exit.
    let s = Scratch::new("emfile");
    uds_server(&s.sock(), echo);
    let addr = private_loopback(2);
    let mut cmd = shim_bin();
    listen_args(&mut cmd, addr, &s.sock());
    let mut shim = BinShim::start(cmd, addr);
    // A soft limit equal to the lowest free descriptor number puts every new descriptor over the
    // limit (inherited descriptors can leave gaps higher up, so the listed count would not do).
    // Linux reserves accept()'s descriptor before blocking, unlisted in /proc. So if the serve
    // thread was already waiting when the limit fell, `a` gets that reserved descriptor and its
    // Unix connection fails; otherwise accept() itself fails. Either way the shim notes it, and
    // from then on every accept() fails with EMFILE until the limit rises.
    let pid = shim.child.0.id();
    let listed: Vec<usize> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_str().unwrap().parse().unwrap())
        .collect();
    let lowest_free = (0..).find(|n| !listed.contains(n)).unwrap();
    let original = soft_nofile(pid);
    set_soft_nofile(pid, &lowest_free.to_string());
    let _a = connect(addr);
    shim.expect_line_where("EMFILE note", is_emfile_note);
    let mut b = connect(addr); // completes in the kernel's backlog
    b.write_all(b"b").unwrap();
    // Not a timing assumption for the shim: it only gives a shim that wrongly exits on EMFILE
    // ample time to have done so before the limit rises.
    thread::sleep(Duration::from_millis(200));
    set_soft_nofile(pid, &original);
    assert_eq!(read_exact_vec(&mut b, 1), b"b");
    assert!(
        shim.child.0.try_wait().unwrap().is_none(),
        "the shim exited"
    );
}

/// A connection whose thread cannot start ends the relay with the reserved status (70): a
/// thread that cannot be spawned is fatal, never a dropped connection. The process limit is
/// lowered from outside to one (this user runs more), so no new thread starts. Control: with
/// threads available the same connection is relayed.
#[test]
fn a_connection_whose_thread_cannot_start_ends_the_relay() {
    let s = Scratch::new("nothread");
    uds_server(&s.sock(), echo);
    let addr = private_loopback(3);
    let mut cmd = shim_bin();
    listen_args(&mut cmd, addr, &s.sock());
    let mut shim = BinShim::start(cmd, addr);
    let mut relayed = connect(addr);
    relayed.write_all(b"x").unwrap();
    assert_eq!(read_exact_vec(&mut relayed, 1), b"x", "control: relayed");
    drop(relayed);
    let pid = shim.child.0.id();
    let status = Command::new("prlimit")
        .args(["--pid", &pid.to_string(), "--nproc=1:"])
        .status()
        .unwrap();
    assert!(status.success(), "prlimit: {status:?}");
    let _c = connect(addr);
    let deadline = Instant::now() + T;
    let status = loop {
        if let Some(status) = shim.child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the relay dropped the connection and lives on"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(70), "{status:?}");
}

/// One echo exchange on a fresh connection; `false` if the shim dropped it (at the limit) or
/// did not answer within `wait`.
fn served(addr: SocketAddr, wait: Duration) -> bool {
    let mut c = connect(addr);
    c.set_read_timeout(Some(wait.max(Duration::from_millis(1))))
        .unwrap();
    let mut b = [0u8; 1];
    c.write_all(b"c").is_ok() && c.read_exact(&mut b).is_ok() && b == *b"c"
}

#[test]
fn a_stderr_that_stops_draining_does_not_stop_the_accept_loop() {
    let s = Scratch::new("stderrfull");
    uds_server(&s.sock(), echo);
    let addr = private_loopback(5);
    let (read_end, write_end) = std::io::pipe().unwrap();
    let mut cmd = shim_bin();
    listen_args(&mut cmd, addr, &s.sock());
    let _child = Reaper(
        cmd.args(["--max-connections", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(write_end.try_clone().unwrap())
            .spawn()
            .unwrap(),
    );
    // The readiness line, read on a thread so a shim that never gets there fails the test.
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut r = BufReader::new(read_end);
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        let _ = tx.send((line, r));
    });
    let (line, read_end) = rx.recv_timeout(LINE_WAIT).unwrap();
    assert_eq!(line, format!("sally-shim: listening on {addr}\n"));
    // From here on nobody reads the shim's stderr, and the pipe is full.
    let filler = fill_pipe(write_end);
    let mut a = connect(addr);
    a.write_all(b"a").unwrap();
    assert_eq!(read_exact_vec(&mut a, 1), b"a", "the one slot serves");
    // Over the limit: a diagnostic line is due, and the connection is closed only after the
    // accept loop has offered it. So its close, seen promptly, shows the loop got past the line.
    let mut b = connect(addr);
    b.set_read_timeout(Some(PROMPT)).unwrap();
    match b.read(&mut [0u8; 1]) {
        Ok(0) => {}
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe) => {}
        other => panic!("the connection over the limit was not closed: {other:?}"),
    }
    drop((a, b));
    let deadline = Instant::now() + PROMPT;
    let mut ok = false;
    while !ok && Instant::now() < deadline {
        ok = served(addr, deadline.saturating_duration_since(Instant::now()));
        if !ok {
            thread::sleep(Duration::from_millis(50));
        }
    }
    drop(read_end); // the filler's blocked write fails now
    filler.join().unwrap();
    assert!(
        ok,
        "no new connection served within {PROMPT:?} of a stalled stderr"
    );
}

/// Threads of process `pid` now.
fn threads(pid: u32) -> usize {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .expect("the shim exited")
        .count()
}

/// Waits until process `pid` has `want` threads; panics with the last count after `LINE_WAIT`.
fn expect_threads(pid: u32, want: usize, what: &str) {
    let deadline = Instant::now() + LINE_WAIT;
    loop {
        let now = threads(pid);
        if now == want {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: {now} threads, want {want}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_binary_costs_two_threads_per_connection_plus_one_per_listener_and_three() {
    let s = Scratch::new("threads");
    uds_server(&s.sock(), echo);
    let addrs = [private_loopback(6), private_loopback(7)];
    let mut cmd = shim_bin();
    for addr in addrs {
        listen_args(&mut cmd, addr, &s.sock());
    }
    let mut shim = BinShim::start(cmd, addrs[0]);
    shim.expect_line(&format!("sally-shim: listening on {}", addrs[1]));
    let pid = shim.child.0.id();
    // main, the logger, the watchdog, and one accept loop per listener.
    let fixed = addrs.len() + 3;
    expect_threads(pid, fixed, "idle");
    let mut live = Vec::new();
    for k in 1..=3 {
        let mut c = connect(addrs[k % 2]);
        c.write_all(b"x").unwrap();
        assert_eq!(read_exact_vec(&mut c, 1), b"x");
        live.push(c);
        expect_threads(pid, 2 * k + fixed, "with live connections");
    }
    drop(live);
    expect_threads(pid, fixed, "after the connections closed");
}

/// A stdio relay runs three threads while connected: main (copying the socket to stdout), the
/// stdin feeder and the connect watchdog. Control: the relay carries a byte both ways first.
#[test]
fn a_stdio_relay_costs_three_threads() {
    let s = Scratch::new("stdiothreads");
    uds_server(&s.sock(), echo);
    let mut child = Reaper(
        shim_bin()
            .args(["--stdio"])
            .arg(s.sock())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut input = child.0.stdin.take().unwrap();
    let mut output = child.0.stdout.take().unwrap();
    input.write_all(b"x").unwrap();
    let mut got = [0u8; 1];
    output.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"x", "control: relayed");
    expect_threads(child.0.id(), 3, "a stdio relay");
}

#[test]
fn stdio_mode_exits_when_the_server_closes_even_if_stdin_stays_open() {
    let s = Scratch::new("stdiodetach");
    uds_server(&s.sock(), close_at_once);
    let mut child = Reaper(
        shim_bin()
            .args(["--stdio"])
            .arg(s.sock())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let _keep_stdin_open = child.0.stdin.take().unwrap();
    let started = Instant::now();
    let status = child.0.wait().unwrap();
    assert!(status.success(), "{status:?}");
    assert!(started.elapsed() < PROMPT, "the shim waited for stdin");
}

#[test]
fn stdio_mode_fails_cleanly_when_stdout_is_closed() {
    let s = Scratch::new("stdioepipe");
    uds_server(&s.sock(), echo);
    let mut child = Reaper(
        shim_bin()
            .args(["--stdio"])
            .arg(s.sock())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    drop(child.0.stdout.take()); // the reader of the shim's stdout goes away
    let mut stdin = child.0.stdin.take().unwrap();
    // Keep sending until the shim exits. One write is not enough in a multithreaded test
    // binary: a sibling test's fork() can hold a copy of the pipe's read end until its exec, and
    // a write that lands in that window succeeds instead of failing with EPIPE.
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            started.elapsed() < T,
            "the shim kept running with its stdout closed"
        );
        let _ = stdin.write_all(b"hello\n");
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(1), "{status:?}");
    let mut err = String::new();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert!(err.contains("sally-shim"), "{err}");
}
