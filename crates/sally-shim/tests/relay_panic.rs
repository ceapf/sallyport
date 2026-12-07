//! A panic in a listener thread ends the relay with the reserved status, saying why, and in
//! `run` mode ends the child first.
//!
//! A panic cannot be provoked in the real binary without a test-only path in it, so these tests
//! run a variant of it: this test binary, re-run as [`variant_entry`], is the binary's own
//! `entry::main` with one argument changed, an accept loop that panics after its first
//! connection. Everything else, the panic hook's install included, is the binary's. The variant
//! is never a `[[bin]]`, never built by `make shim` and never in an image. Control: the real
//! binary relays the same connection (relay_bin.rs, relay.rs).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::ffi::OsString;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use common::{BinShim, Reaper, Scratch, T, connect, echo, private_loopback, uds_server};
use sally_shim::entry::{self, CHILD_POLL, Wiring};
use sally_shim::{END_WAIT, LAST_LINE_WAIT, Limiter};

/// Set only by these tests, to the variant's arguments, one per line.
const VARIANT: &str = "SALLY_SHIM_TEST_VARIANT_ARGS";

/// The accept loop the variant differs in: it accepts one connection, then panics.
fn panicking_serve(listener: TcpListener, _: &Path, _: &Arc<Limiter>) -> io::Result<()> {
    let _accepted = listener.accept()?;
    panic!("a listener thread panics");
}

/// The variant binary when run with [`VARIANT`] set (by the tests below); otherwise nothing.
///
/// This is the variant's entry point, not a test of anything: it passes at once in an ordinary
/// run, and counts as no coverage. It is a `#[test]` only so the test harness builds it into this
/// binary and `--exact variant_entry` can re-run it. The tests that spawn it are the ones that
/// assert: `a_panic_in_a_listener_thread_ends_the_relay`,
/// `a_panic_in_a_listener_thread_ends_the_child_first` and
/// `a_panic_with_stderr_closed_still_ends_the_child_first_inside_the_bound`.
#[test]
fn variant_entry() {
    let Some(args) = std::env::var_os(VARIANT) else {
        return;
    };
    let args: Vec<OsString> = args.to_str().unwrap().lines().map(OsString::from).collect();
    let wiring = Wiring {
        serve: panicking_serve,
        exit: Arc::new(|code| std::process::exit(code)),
        end_wait: END_WAIT,
        last_line_wait: LAST_LINE_WAIT,
        poll: CHILD_POLL,
    };
    std::process::exit(i32::from(entry::main(args.into_iter(), &wiring)));
}

/// The variant with `args`.
fn variant(args: &[&str]) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "variant_entry",
        "--nocapture",
        "--test-threads=1",
    ])
    .env(VARIANT, args.join("\n"));
    cmd
}

/// Waits at most `T` for `shim` to exit.
fn exit_of(shim: &mut BinShim) -> std::process::ExitStatus {
    let deadline = Instant::now() + T;
    loop {
        if let Some(status) = shim.child.0.try_wait().unwrap() {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "the relay lives on after the panic"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_panic_in_a_listener_thread_ends_the_relay() {
    let s = Scratch::new("panicidle");
    uds_server(&s.sock(), echo);
    let addr = private_loopback(1);
    let listen = format!("{addr}={}", s.sock().display());
    let mut shim = BinShim::start(variant(&["idle", "--listen", &listen]), addr);
    let _c = connect(addr);
    let status = exit_of(&mut shim);
    assert_eq!(status.code(), Some(70), "{status:?}");
    shim.expect_line("sally-shim: a thread panicked; exiting");
}

#[test]
fn a_panic_in_a_listener_thread_ends_the_child_first() {
    let s = Scratch::new("panicrun");
    uds_server(&s.sock(), echo);
    let addr = private_loopback(2);
    let listen = format!("{addr}={}", s.sock().display());
    let mut shim = BinShim::start(
        variant(&["run", "--listen", &listen, "--", "/bin/sleep", "60"]),
        addr,
    );
    let child = only_child(shim.child.0.id());
    let _c = connect(addr);
    let status = exit_of(&mut shim);
    let child_gone = gone(child);
    assert!(child_gone, "the relay exited and left its child running");
    assert_eq!(status.code(), Some(70), "{status:?}");
    shim.expect_line("sally-shim: a thread panicked; the command was ended; exiting");
}

/// As `a_panic_in_a_listener_thread_ends_the_child_first`, with the variant's standard error
/// closed (`2>&-`): no line can be written, and the end must not wait on one. Still 70, the
/// child still ended first, inside the ender's own bound. With stderr closed there is no
/// readiness line, so the first connect that succeeds is the one the variant panics after.
#[test]
fn a_panic_with_stderr_closed_still_ends_the_child_first_inside_the_bound() {
    let s = Scratch::new("panicclosed");
    uds_server(&s.sock(), echo);
    let addr = private_loopback(3);
    let listen = format!("{addr}={}", s.sock().display());
    let variant = variant(&["run", "--listen", &listen, "--", "/bin/sleep", "60"]);
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(r#"exec "$0" "$@" 2>&-"#)
        .arg(variant.get_program())
        .args(variant.get_args())
        .envs(variant.get_envs().filter_map(|(k, v)| Some((k, v?))))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut shim = Reaper(cmd.spawn().unwrap());
    let child = only_child(shim.0.id());
    let deadline = Instant::now() + T;
    let (_c, triggered) = loop {
        if let Ok(c) = TcpStream::connect(addr) {
            break (c, Instant::now());
        }
        assert!(
            Instant::now() < deadline,
            "the variant never listened on {addr}"
        );
        thread::sleep(Duration::from_millis(20));
    };
    let bound = triggered + END_WAIT + T;
    let status = loop {
        if let Some(status) = shim.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < bound,
            "the relay lives on {:?} after the panic, its stderr closed",
            triggered.elapsed()
        );
        thread::sleep(Duration::from_millis(20));
    };
    let child_gone = gone(child);
    assert!(child_gone, "the relay exited and left its child running");
    assert_eq!(status.code(), Some(70), "{status:?}");
}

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
