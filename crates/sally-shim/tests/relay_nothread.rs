//! `serve` when a connection's thread cannot start: the accept loop ends with the no-thread
//! error, never a dropped connection. One test in a binary of its own: it lowers this process's
//! limit on processes to one (this user runs more), so no thread can start here afterwards.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::mpsc::sync_channel;
use std::thread;

use common::{Scratch, connect, echo, private_loopback, read_exact_vec, start_shim, uds_server};
use sally_shim::end::is_no_thread;
use sally_shim::{Limiter, serve};

#[test]
fn serve_ends_with_no_thread_when_a_connections_thread_cannot_start() {
    let s = Scratch::new("nothreadlib");
    uds_server(&s.sock(), echo);
    // Control: with threads available, the same accept loop relays a connection.
    let served = start_shim(&s.sock(), 1);
    let mut relayed = connect(served);
    relayed.write_all(b"x").unwrap();
    assert_eq!(read_exact_vec(&mut relayed, 1), b"x", "control: relayed");
    let listener = TcpListener::bind(private_loopback(21)).unwrap();
    // Waits in the kernel's queue until serve accepts it.
    let _waiting = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let status = Command::new("prlimit")
        .args(["--pid", &std::process::id().to_string(), "--nproc=1:"])
        .status()
        .unwrap();
    assert!(status.success(), "prlimit: {status:?}");
    // Without this the test would wait for ever where the limit binds nothing (root, or a
    // process with CAP_SYS_RESOURCE or CAP_SYS_ADMIN): fail at once there instead.
    assert!(
        thread::Builder::new().spawn(|| {}).is_err(),
        "the limit binds nothing here: a thread still starts"
    );
    // A log with no thread behind it: none can start from here on.
    let end = serve(listener, &s.sock(), &Limiter::new(1, sync_channel(4).0));
    let e = end.expect_err("serve returned without an error");
    assert!(is_no_thread(&e), "{e:?}");
}
