//! RT-NET-15 on the listener itself: the last close of what a client's stream holds waits in the
//! kernel ([`lingering`]), and whoever reads or closes that stream waits with it. The runtime of
//! each test stands for the daemon's one thread: what it did not run for is measured
//! ([`longest_pause`]).
//!
//! In each test the control is the wait itself: the thread that has the clients was held for as
//! long as the socket lingers.

use std::io::{IoSlice, Write as _};
use std::mem::MaybeUninit;
use std::net::{TcpListener, TcpStream as StdTcp};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream as StdUnix;
use std::time::Instant as Real;

use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg, sockopt};

use super::super::super::carry::COPY_BYTES;
use super::super::super::pair::PIPE_BYTES;
use super::super::super::server::ADMISSION_BURST;
use super::*;
use crate::egress::held::{HELD, longest_pause};

/// How long a socket's close waits, where a test waits for the end of it.
const LINGER: Duration = Duration::from_secs(3);
/// What a wait may be short of its time by the kernel's own clock.
const TICK: Duration = Duration::from_millis(50);
/// The session of these tests has all the descriptors there are, so another gets one only once
/// the first is released and its thread has ended.
const ALL_FDS: u64 = 10;

/// A connected socket whose last close waits for `time` unless the peer, the second, is dropped.
fn lingering(time: Duration) -> (StdTcp, StdTcp) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut socket = StdTcp::connect(listener.local_addr().unwrap()).unwrap();
    let (peer, _) = listener.accept().unwrap();
    socket.set_nonblocking(true).unwrap();
    while socket.write(&[0; 65536]).is_ok() {}
    sockopt::set_socket_linger(&socket, Some(time)).unwrap();
    (socket, peer)
}

/// What the wait of these tests hangs on: `client`'s other end has `text` and `socket`'s last close.
fn send_with(client: impl AsFd, text: &[u8], socket: StdTcp) {
    let mut room = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut room);
    let fds = [socket.as_fd()];
    assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
    let sent = sendmsg(
        client,
        &[IoSlice::new(text)],
        &mut control,
        SendFlags::empty(),
    );
    assert_eq!(sent.unwrap(), text.len());
}

/// [`send_with`] for a client whose thread reads already, so that the wait is that thread's and
/// never the test's own: `ahead` is more than the proxy's side holds, and this test's runtime,
/// which is the proxy's, does not run in between.
fn send_behind(client: &UnixStream, ahead: &[u8], text: &[u8], socket: StdTcp) {
    assert!(ahead.len() > PIPE_BYTES + COPY_BYTES);
    let sent = rustix::net::send(client, ahead, SendFlags::empty());
    assert_eq!(sent.unwrap(), ahead.len());
    send_with(client, text, socket);
}

/// A listener whose thread is counted by `sessions`, for a session that holds [`ALL_FDS`].
struct Counted {
    handle: EgressHandle,
    sessions: Arc<Sessions>,
    audit: Arc<Ends>,
}

fn counted(audit: Ends, max_connections: usize, sock: &Path) -> Counted {
    let sessions = Arc::new(Sessions::new(ALL_FDS, 9));
    sessions.reserve("s-1", vec![], ALL_FDS).unwrap();
    let audit = Arc::new(audit);
    let mut s = session(
        Arc::clone(&audit),
        max_connections,
        None,
        CrashReporter::channel().0,
    );
    s.clients.sessions = Arc::clone(&sessions);
    let handle = start_session(Arc::new(OnePublic), sock, s);
    Counted {
        handle,
        sessions,
        audit,
    }
}

/// Resolves once the thread of the released session has ended: its descriptors are free then.
async fn thread_ended(sessions: &Sessions) {
    sessions.release("s-1");
    until("the thread to end", || {
        sessions.reserve("next", vec![], 1).is_ok()
    })
    .await;
}

/// Gives `client`'s stream, which nobody reads, a close that waits for [`LINGER`].
async fn unread(client: &mut UnixStream) -> StdTcp {
    client.write_all(&[b'x'; 16 * 1024]).await.unwrap();
    let (socket, peer) = lingering(LINGER);
    send_with(client, b"x", socket);
    peer
}

/// RT-NET-15: a read of a client's bytes that waits in the kernel.
#[tokio::test]
async fn rt_net_15_a_read_that_waits_does_not_hold_the_daemon() {
    let dir = scratch("linger-read");
    let sock = dir.join("net.sock");
    let c = counted(Ends::default(), 4, &sock);
    let mut client = UnixStream::connect(&sock).await.unwrap();
    let (socket, _peer) = lingering(LINGER);
    let sent = Real::now();
    let ahead = format!("GET / HTTP/1.1\r\nX-Long: {}\r\n\r", "a".repeat(7000));
    send_behind(&client, ahead.as_bytes(), b"\n", socket);
    let mut reply = String::new();
    let (read, held) = longest_pause(client.read_to_string(&mut reply)).await;
    read.unwrap();
    assert!(held < HELD, "the daemon's thread was held for {held:?}");
    assert!(reply.starts_with("HTTP/1.1 4"), "{reply}");
    assert!(sent.elapsed() >= LINGER - TICK, "control: the read waited");
    assert_eq!(c.handle.shutdown().await, Left::default());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// RT-NET-15: the close of a client over the admission rate, with what it had sent. The clock of
/// the rate stands still, so the client is over it for certain.
#[tokio::test(start_paused = true)]
async fn rt_net_15_a_close_over_the_rate_does_not_hold_the_daemon() {
    let dir = scratch("linger-rate");
    let sock = dir.join("net.sock");
    let frozen = freeze();
    let c = counted(Ends::default(), 32, &sock);
    let burst = ADMISSION_BURST as usize;
    assert_eq!(flood(&sock, burst + 1).await, (burst, 1));
    let sent = Real::now();
    let ((), held) = longest_pause(async {
        // Connected and sent with no wait in between: the loop that closes this client runs here,
        // and so cannot before the bytes are there.
        let (socket, peer) = lingering(LINGER);
        let client = StdUnix::connect(&sock).unwrap();
        send_with(&client, b"GET / HTTP/1.1\r\n\r\n", socket);
        client.set_nonblocking(true).unwrap();
        let mut client = UnixStream::from_std(client).unwrap();
        let mut reply = Vec::new();
        // The end or an error, as the close leaves it.
        let _ = bounded("the close", client.read_to_end(&mut reply)).await;
        assert!(reply.is_empty(), "closed unread");
        // One client more is within the rate again, and waits for the thread.
        tokio::time::advance(Duration::from_secs(1)).await;
        let next = flood_exchange(&sock, "evil.test:443").await;
        assert!(next.is_some_and(|r| r.starts_with("HTTP/1.1 403 ")));
        drop(peer);
    })
    .await;
    assert!(held < HELD, "the daemon's thread was held for {held:?}");
    assert!(sent.elapsed() >= LINGER - TICK, "control: the close waited");
    frozen.thaw().await;
    // The thread ends in real time: a paused clock would be past the wait for it at once.
    tokio::time::resume();
    assert_eq!(c.handle.shutdown().await, Left::default());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// RT-NET-15: the close of an admitted client that its session's end aborts.
#[tokio::test]
async fn rt_net_15_an_aborted_client_does_not_hold_the_daemon() {
    let dir = scratch("linger-abort");
    let sock = dir.join("net.sock");
    let (gate, open) = Gate::shut();
    let audit = Ends {
        gate: Some(gate),
        ..Ends::default()
    };
    // Cap 0: the client's 429 waits for its entry, and nobody reads it.
    let c = counted(audit, 0, &sock);
    let mut client = UnixStream::connect(&sock).await.unwrap();
    let _peer = unread(&mut client).await;
    until("the client's entry to wait", waiting(&c.handle, 1)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let aborted = Real::now();
    drop(c.handle);
    let ((), held) = longest_pause(thread_ended(&c.sessions)).await;
    assert!(held < HELD, "the daemon's thread was held for {held:?}");
    assert!(
        aborted.elapsed() >= LINGER - TICK,
        "control: the close waited"
    );
    drop(open);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// RT-NET-15: the close of a client that nobody had accepted, with the listener's own.
#[tokio::test]
async fn rt_net_15_a_client_in_the_queue_does_not_hold_the_daemon() {
    let dir = scratch("linger-queue");
    let sock = dir.join("net.sock");
    let (gate, open) = Gate::shut();
    let audit = Ends {
        gate: Some(gate),
        ..Ends::default()
    };
    let c = counted(audit, 0, &sock);
    let bound = Limits::new(0).in_flight();
    // Every slot, and the one ahead of them.
    let full = connect_paced(&sock, bound + 1).await;
    until("the slots to fill", waiting(&c.handle, bound)).await;
    let mut client = UnixStream::connect(&sock).await.unwrap();
    let _peer = unread(&mut client).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let ended = Real::now();
    drop(c.handle);
    let ((), held) = longest_pause(thread_ended(&c.sessions)).await;
    assert!(held < HELD, "the daemon's thread was held for {held:?}");
    assert!(
        ended.elapsed() >= LINGER - TICK,
        "control: the close waited"
    );
    drop((full, open));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// RT-NET-15: a stop while a read waits for half a minute ends within its own limits, says that the
/// thread is left behind, and has written the close of every connection. The thread keeps the
/// session's descriptors until its wait is over.
#[tokio::test]
async fn rt_net_15_a_stop_during_a_long_wait_ends_in_time() {
    let dir = scratch("linger-stop");
    let sock = dir.join("net.sock");
    let c = counted(Ends::default(), 4, &sock);
    let mut clients = Vec::new();
    for _ in 0..2 {
        let mut client = UnixStream::connect(&sock).await.unwrap();
        client
            .write_all(b"CONNECT a.mock.test:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut ok = vec![0u8; super::super::super::server::ESTABLISHED.len()];
        client.read_exact(&mut ok).await.unwrap();
        clients.push(client);
    }
    let (socket, peer) = lingering(Duration::from_secs(30));
    // A hello that is not whole yet, so the proxy waits for the rest of it.
    let mut hello = vec![0u8; 7000];
    hello[..5].copy_from_slice(&[0x16, 3, 1, 0x3e, 0x80]);
    send_behind(&clients[0], &hello, b"x", socket);
    let ((left, took), held) = longest_pause(async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let asked = Real::now();
        (c.handle.shutdown().await, asked.elapsed())
    })
    .await;
    assert!(held < HELD, "the daemon's thread was held for {held:?}");
    assert!(took < THREAD_GRACE + HELD, "the stop took {took:?}");
    let stuck = Left {
        entries: 0,
        thread: true,
    };
    assert_eq!(left, stuck, "control: the thread was held");
    let rows = c.audit.rows();
    let closed = rows.iter().filter(|r| r.starts_with("egress.close "));
    assert_eq!(closed.count(), 2, "{rows:?}");

    c.sessions.release("s-1");
    assert!(c.sessions.reserve("next", vec![], 1).is_err());
    // The peer's reset ends the socket's wait, and with it the read.
    drop(peer);
    thread_ended(&c.sessions).await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Whether `n` connections of `handle` wait for their entry.
fn waiting(handle: &EgressHandle, n: usize) -> impl Fn() -> bool + use<> {
    let asked = super::waiting(handle);
    move || asked() == n
}
