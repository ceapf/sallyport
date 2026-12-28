//! The thread of its own that an inference instance has for the broker's connections to its
//! `infer.sock` (RT-NET-15). It alone connects, reads, writes and closes these streams, because each
//! of these can wait in the kernel for as long as the engine likes: with its bytes a stream carries
//! open files, and whoever reads or closes it last closes them too. `sallyd`'s one scheduler thread,
//! which serves every session, never holds such a stream, not even when a connect is given up.
//!
//! The thread decides nothing: it connects when the engine's backend asks ([`Asks::dial`]), runs the
//! checks of `connect.rs`, and copies bytes (`egress/carry.rs`) between the stream and the half the
//! backend gets. A backend that drops its half is done with the engine: the stream is closed at
//! once, and what was still on its way to the engine is dropped with it.
//!
//! It lasts as long as the instance's container ([`Way`]). Nobody waits for its end: an instance's
//! stop has no time left for that. One that has not ended by then cannot be ended. It stays behind,
//! counted (`threads.rs`), until the kernel lets it go.

use std::io;
use std::time::Duration;

use rustix::fd::OwnedFd;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use super::argv::INFER_SOCKET;
use super::connect::{ConnectError, check, connect, instance_root};
use super::overlap::ThreadHeld;
use super::types::UserIds;
use crate::egress::carry::{FailedWrite, carry};
use crate::egress::pair::{ProxyHalf, ThreadHalf, pair};
use crate::egress::thread::{Kept, Loop};
use crate::egress::tunnel::IDLE_LIMIT;

/// The thread's name, and that of a panic on it.
const NAME: &str = "infer.sock";

/// One that ends later than this after its container is told in the operations log. Every thread
/// ends a little after it, since nobody waits for it.
const LATE: Duration = Duration::from_secs(1);

/// One connection asked for.
#[derive(Debug)]
struct Ask {
    /// Whose the socket and its listener must be.
    ids: UserIds,
    answer: oneshot::Sender<Result<ProxyHalf, ConnectError>>,
}

/// What an instance's handle holds of its thread, until its container is gone. Dropped, it tells the
/// thread to close everything, and lets go of it.
#[derive(Debug)]
pub(super) struct Way {
    asks: Asks,
    /// Its drop ends the thread's work. Before `held`: the thread is told, then let go.
    _cut: oneshot::Sender<()>,
    _held: ThreadHeld,
}

impl Way {
    /// How the thread is asked.
    pub(super) fn asks(&self) -> Asks {
        self.asks.clone()
    }
}

/// Asks an instance's thread for connections, for as long as there is one.
#[derive(Debug, Clone)]
pub(super) struct Asks(mpsc::Sender<Ask>);

impl Asks {
    /// One connection to the instance's socket, whose owner and peer must be `ids`. Dropped before
    /// it answers, it gives the connection up, which the thread then closes. A thread that is held
    /// answers only once the kernel lets it go: how long to wait is the caller's to bound.
    ///
    /// # Errors
    /// [`ConnectError`]; [`ConnectError::Gone`] from a thread that ends or has ended.
    pub(super) async fn dial(&self, ids: UserIds) -> Result<ProxyHalf, ConnectError> {
        let (answer, answered) = oneshot::channel();
        let ask = Ask { ids, answer };
        self.0.send(ask).await.map_err(|_| ConnectError::Gone)?;
        answered.await.unwrap_or(Err(ConnectError::Gone))
    }
}

/// Starts the thread of the instance whose init's `/proc/<pid>` is `proc_dir`.
///
/// # Errors
/// The runtime cannot be built or the thread not started: nothing of it is left.
pub(super) fn start(proc_dir: OwnedFd, kept: Kept) -> io::Result<Way> {
    start_with(move |ids| reach(&proc_dir, ids), kept)
}

/// [`start`] over what `reach` gives, called on the thread.
fn start_with<S, R>(reach: R, kept: Kept) -> io::Result<Way>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
    R: Fn(UserIds) -> Result<S, ConnectError> + Send + 'static,
{
    let runtime = Loop::build()?;
    let Kept {
        thread: (runs, held),
        crash,
        oplog,
        session,
    } = kept;
    let (asks, asked) = mpsc::channel(1);
    let (cut, cutting) = oneshot::channel();
    let work = serve(reach, asked, cutting);
    runtime.run(NAME, crash, runs, work, move |left| {
        if let Some(after) = late(left) {
            let after = after.as_millis().to_string();
            oplog.warn(
                "sandbox",
                "an infer.sock thread that its instance had left behind has ended",
                &[("session", &session), ("after_ms", &after)],
            );
        }
    })?;
    Ok(Way {
        asks: Asks(asks),
        _cut: cut,
        _held: held,
    })
}

/// How long after its container a thread ended, if that is worth a line; `left` is how long before
/// its end it was let go, if it was.
fn late(left: Option<Duration>) -> Option<Duration> {
    left.filter(|after| *after > LATE)
}

/// A connection to the socket of the instance whose init's `/proc/<pid>` is `proc_dir`. The connect
/// waits for nobody; whatever does wait in here waits on the caller's thread.
fn reach(proc_dir: &OwnedFd, ids: UserIds) -> Result<UnixStream, ConnectError> {
    let root = instance_root(proc_dir)?;
    let checked = check(&root, INFER_SOCKET.trim_start_matches('/'), ids)?;
    UnixStream::from_std(connect(&checked)?).map_err(|e| ConnectError::Task(e.to_string()))
}

/// The thread's work: [`attend`] to its end, or until `cutting` is dropped, whatever it does by then.
/// Every stream is closed when it returns.
async fn serve<S, R>(reach: R, asked: mpsc::Receiver<Ask>, cutting: oneshot::Receiver<()>)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
    R: Fn(UserIds) -> Result<S, ConnectError>,
{
    let mut streams = JoinSet::new();
    tokio::select! {
        biased;
        _ = cutting => {}
        () = attend(reach, asked, &mut streams) => {}
    }
    streams.shutdown().await;
}

/// Connects for whoever asks until nobody can ask any more, then waits for the streams to end.
async fn attend<S, R>(reach: R, mut asked: mpsc::Receiver<Ask>, streams: &mut JoinSet<()>)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
    R: Fn(UserIds) -> Result<S, ConnectError>,
{
    loop {
        let ask = tokio::select! {
            biased;
            // TODO(#49): log a connection's task that panicked. The backend sees it fail.
            Some(_) = streams.join_next(), if !streams.is_empty() => continue,
            ask = asked.recv() => ask,
        };
        let Some(Ask { ids, answer }) = ask else {
            break;
        };
        // Given up while the thread was held: the engine is not asked for nobody.
        if answer.is_closed() {
            continue;
        }
        // An answer nobody takes any more drops its half, which closes the stream here.
        let _ = answer.send(reach(ids).map(|stream| {
            let (half, mine) = pair();
            streams.spawn(connection(stream, mine));
            half
        }));
    }
    while streams.join_next().await.is_some() {}
}

/// One connection: its bytes both ways, until it ends or the backend's half is dropped. What the
/// engine answered is read whole, also when it closed before it had all of the request.
async fn connection<S: AsyncRead + AsyncWrite>(stream: S, half: ThreadHalf) {
    let failed = FailedWrite::ReadsWhatAClosedPeerSent;
    let dropped = half.proxy_gone();
    tokio::select! {
        biased;
        () = dropped => {}
        // Its own wait for the rest of a backend that left never begins: the line above ends it.
        () = carry(stream, half, failed, IDLE_LIMIT) => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "infer_thread_tests.rs"]
mod tests;
