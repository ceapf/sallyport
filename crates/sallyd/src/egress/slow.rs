//! Test-only: streams whose close waits, a stand-in's and the kernel's own, for the tests of the
//! threads that own a sandbox's streams (RT-NET-15).

use std::io::{self, IoSlice, Write as _};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::pin::Pin;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg, sockopt};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

/// The longest that a drop waits at its gate, longer than any test keeps one shut.
const MOST: Duration = Duration::from_secs(10);

/// What a stream's drop waits for.
pub(crate) struct Gate {
    /// Told as the drop begins.
    begun: Sender<()>,
    open: Receiver<()>,
}

/// A gate, the way to open it, and what tells that a drop waits at it.
pub(crate) fn gate() -> (Gate, Sender<()>, Receiver<()>) {
    let (begun, closing) = channel();
    let (opens, open) = channel();
    (Gate { begun, open }, opens, closing)
}

/// A stream whose drop waits until its gate is opened or gone, as a close in the kernel waits.
pub(crate) struct Slow {
    pub(crate) io: DuplexStream,
    pub(crate) gate: Option<Gate>,
    /// Polls of its reading side.
    pub(crate) read: Arc<Mutex<usize>>,
}

impl Drop for Slow {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.take() {
            let _ = gate.begun.send(());
            // Bounded: a close on the test's own thread would wait for itself.
            let _ = gate.open.recv_timeout(MOST);
        }
    }
}

impl AsyncRead for Slow {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        *self.read.lock().unwrap() += 1;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Slow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A connected socket whose last close waits for `time` unless the peer, the second, is dropped.
pub(crate) fn lingering(time: Duration) -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (peer, _) = listener.accept().unwrap();
    socket.set_nonblocking(true).unwrap();
    while socket.write(&[0; 65536]).is_ok() {}
    sockopt::set_socket_linger(&socket, Some(time)).unwrap();
    (socket, peer)
}

/// What the wait of these tests hangs on: `stream`'s other end has `text` and `socket`'s last close.
pub(crate) fn send_with(stream: impl AsFd, text: &[u8], socket: TcpStream) {
    let mut room = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut room);
    let fds = [socket.as_fd()];
    assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
    let sent = sendmsg(
        stream,
        &[IoSlice::new(text)],
        &mut control,
        SendFlags::empty(),
    );
    assert_eq!(sent.unwrap(), text.len());
}
