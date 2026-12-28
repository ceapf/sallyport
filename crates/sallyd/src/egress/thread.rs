//! The thread of its own that a session's `net.sock` has (RT-NET-15). It alone accepts, reads,
//! writes and closes the streams of the workspace, because each of these can wait in the kernel
//! for as long as the workspace likes: with its bytes a stream carries open files, and whoever
//! reads or closes it last closes them too. `sallyd`'s one scheduler thread, which serves every
//! session, never holds such a stream.
//!
//! The thread decides nothing. It hands each accepted client over as a [`Caller`], unread, and
//! copies its bytes (`carry.rs`) only once the session's accept loop (`net.rs`) has admitted it;
//! one that is not admitted is closed unread. The slots, the rate, the peer's uid, the policy, the
//! secrets, the entries and the connections to upstreams stay with the daemon's thread.
//!
//! A stuck thread holds no more than its places: one is taken before each accept, and comes back
//! only when that stream is closed. At most one client waits ahead of a slot.
//!
//! The session lets go of the thread after a limit ([`Door::gone`]). A thread that has not ended by
//! then cannot be ended: it stays behind, counted (`sandbox::threads`), until the kernel lets it go.

use std::future::Future;
use std::io;
use std::os::unix::net::UnixListener as StdListener;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::Runtime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;

use super::carry::{FailedWrite, carry};
use super::net::{ACCEPT_BACKOFF, NET_SOCK};
use super::pair::{ProxyHalf, ThreadHalf, pair};
use super::tunnel::IDLE_LIMIT;
use crate::daemon::crash::CrashReporter;
use crate::oplog::Oplog;
use crate::sandbox::{ThreadHeld, ThreadRuns};

/// The end of the time a session gives its thread, for which the thread is told to close whatever
/// it still has. Closing a stream takes far less, unless the kernel makes it wait.
const CUT_GRACE: Duration = Duration::from_millis(100);

/// What the thread accepts from: `net.sock`, or a stand-in of the tests.
pub(super) trait Listen: Send + Sync + 'static {
    /// A client's stream.
    type Stream: AsyncRead + AsyncWrite + Send + 'static;

    /// The next client, with the uid of its process; `None` when the kernel does not say.
    /// Cancel-safe.
    fn accept(&self) -> impl Future<Output = io::Result<(Self::Stream, Option<u32>)>> + Send;
}

impl Listen for UnixListener {
    type Stream = UnixStream;

    async fn accept(&self) -> io::Result<(UnixStream, Option<u32>)> {
        let (stream, _) = Self::accept(self).await?;
        let uid = stream.peer_cred().ok().map(|peer| peer.uid());
        Ok((stream, uid))
    }
}

/// A client that was accepted and is not admitted. Dropped, its stream is closed unread.
#[derive(Debug)]
pub(super) struct Caller {
    uid: Option<u32>,
    half: ProxyHalf,
    admitted: oneshot::Sender<()>,
}

impl Caller {
    /// The uid of the client's process.
    pub(super) fn uid(&self) -> Option<u32> {
        self.uid
    }

    /// Lets the thread read the client; the proxy's side of the connection.
    pub(super) fn admit(self) -> ProxyHalf {
        // A client whose thread is gone reads as cut.
        let _ = self.admitted.send(());
        self.half
    }
}

/// What the session holds of its thread. Dropped, it tells the thread to close everything, and lets
/// go of it.
#[derive(Debug)]
pub(super) struct Door {
    /// Its drop ends the thread's work. Before `held`: the thread is told, then let go.
    cut: Option<oneshot::Sender<()>>,
    /// Closed once the thread has ended and is counted no more.
    over: oneshot::Receiver<()>,
    _held: ThreadHeld,
}

impl Door {
    /// Waits up to `grace` until the thread has ended, which it does by itself once the loop that
    /// takes its [`Caller`]s is gone and every client has what was left for it. For the last
    /// [`CUT_GRACE`] of that time it is told to close what is left: one that only waited for a
    /// client to read ends then, and one that waits in the kernel does not. It is let go in the
    /// end; whether it had ended.
    pub(super) async fn gone(self, grace: Duration) -> bool {
        self.let_go(grace.saturating_sub(CUT_GRACE), CUT_GRACE)
            .await
    }

    /// Waits up to `alone` for the thread's own end, then up to `told` for the one it is told to.
    async fn let_go(mut self, alone: Duration, told: Duration) -> bool {
        if tokio::time::timeout(alone, &mut self.over).await.is_ok() {
            return true;
        }
        drop(self.cut.take());
        tokio::time::timeout(told, &mut self.over).await.is_ok()
    }
}

/// The thread's runtime. Its drop waits for nothing, so that it may go anywhere: also on the
/// daemon's thread, when the thread cannot be started.
pub(crate) struct Loop(Option<Runtime>);

impl Loop {
    /// A runtime for one thread.
    pub(crate) fn build() -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(Self(Some(runtime)))
    }

    /// Runs `work` on a thread of its own, both called `name`, and a panic in it is reported as
    /// one of `name`. Every stream is closed on that thread, what a panic left too, before it
    /// counts as ended; `ended` is told then, with how long the thread had been left behind.
    pub(crate) fn run(
        self,
        name: &'static str,
        crash: CrashReporter,
        runs: ThreadRuns,
        work: impl Future<Output = ()> + Send + 'static,
        ended: impl FnOnce(Option<Duration>) + Send + 'static,
    ) -> io::Result<()> {
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                if let Some(runtime) = &self.0 {
                    runtime.block_on(async { crash.owned(name, work).await });
                }
                drop(self);
                ended(runs.ended());
            })?;
        Ok(())
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// How a thread is counted and reported.
pub(crate) struct Kept {
    /// Its count and its session's hold on it.
    pub(crate) thread: (ThreadRuns, ThreadHeld),
    /// Where a panic on it is reported, as one of its socket.
    pub(crate) crash: CrashReporter,
    /// Where the end of one that was left behind is told.
    pub(crate) oplog: Oplog,
    /// The session, for that line.
    pub(crate) session: String,
}

/// Starts the thread over `listener`, for at most `in_flight` admitted clients and the one ahead of
/// them. The clients come from the receiver, one at a time; with the receiver closed or gone the
/// thread accepts no more.
///
/// # Errors
/// The runtime cannot be built, the listener not registered or the thread not started: nothing of
/// it is left.
pub(super) fn start(
    listener: StdListener,
    in_flight: usize,
    kept: Kept,
) -> io::Result<(mpsc::Receiver<Caller>, Door)> {
    start_with(|| UnixListener::from_std(listener), in_flight, kept)
}

/// [`start`] over what `listen` gives, called within the thread's runtime.
fn start_with<L: Listen>(
    listen: impl FnOnce() -> io::Result<L>,
    in_flight: usize,
    kept: Kept,
) -> io::Result<(mpsc::Receiver<Caller>, Door)> {
    let runtime = Loop::build()?;
    let listener = {
        let _within = runtime.0.as_ref().map(Runtime::enter);
        listen()?
    };
    let Kept {
        thread: (runs, held),
        crash,
        oplog,
        session,
    } = kept;
    let (callers, taken) = mpsc::channel(1);
    let (cut, cutting) = oneshot::channel();
    let (ended, over) = oneshot::channel::<()>();
    let work = serve(listener, callers, in_flight.saturating_add(1), cutting);
    runtime.run(NET_SOCK, crash, runs, work, move |left| {
        if let Some(after) = left {
            let after = after.as_millis().to_string();
            oplog.warn(
                "egress",
                "a net.sock thread that its session had left behind has ended",
                &[("session", &session), ("after_ms", &after)],
            );
        }
        drop(ended);
    })?;
    let door = Door {
        cut: Some(cut),
        over,
        _held: held,
    };
    Ok((taken, door))
}

/// The thread's work: [`attend`] to its end, or until `cutting` is sent or dropped, whatever it does
/// by then. Every stream is closed when it returns.
async fn serve<L: Listen>(
    listener: L,
    callers: mpsc::Sender<Caller>,
    places: usize,
    cutting: oneshot::Receiver<()>,
) {
    let mut clients = JoinSet::new();
    tokio::select! {
        biased;
        _ = cutting => {}
        () = attend(listener, callers, places, &mut clients) => {}
    }
    clients.shutdown().await;
}

/// Accepts into `clients` until nobody takes callers any more, then waits for the clients to end.
async fn attend<L: Listen>(
    listener: L,
    callers: mpsc::Sender<Caller>,
    places: usize,
    clients: &mut JoinSet<()>,
) {
    let places = Arc::new(Semaphore::new(places));
    loop {
        let accepted = tokio::select! {
            biased;
            () = callers.closed() => break,
            // TODO(#49): log a client's task that panicked. The proxy sees its connection fail.
            Some(_) = clients.join_next(), if !clients.is_empty() => continue,
            accepted = next(&listener, &callers, &places) => accepted,
        };
        let Ok(Accepted {
            place,
            to,
            stream,
            uid,
        }) = accepted
        else {
            tokio::time::sleep(ACCEPT_BACKOFF).await;
            continue;
        };
        let (half, mine) = pair();
        let (admitted, admission) = oneshot::channel();
        to.send(Caller {
            uid,
            half,
            admitted,
        });
        clients.spawn(client(stream, mine, admission, place));
    }
    // With whatever nobody accepted: closed unread, on this thread.
    drop(listener);
    // A caller sent while the other side went away is still in the channel, which holds it for as
    // long as either side is there: its client would wait for an admission that nobody can give.
    drop(callers);
    while clients.join_next().await.is_some() {}
}

/// A client just accepted, and its way to the daemon's loop.
struct Accepted<'a, S> {
    place: OwnedSemaphorePermit,
    to: mpsc::Permit<'a, Caller>,
    stream: S,
    uid: Option<u32>,
}

/// Waits for a place, for room to hand a client over, and for a client, in this order: so none is
/// accepted that must wait here for either. Cancel-safe.
async fn next<'a, L: Listen>(
    listener: &L,
    callers: &'a mpsc::Sender<Caller>,
    places: &Arc<Semaphore>,
) -> io::Result<Accepted<'a, L::Stream>> {
    let place = Arc::clone(places)
        .acquire_owned()
        .await
        .map_err(io::Error::other)?;
    let to = callers.reserve().await.map_err(io::Error::other)?;
    let (stream, uid) = listener.accept().await?;
    Ok(Accepted {
        place,
        to,
        stream,
        uid,
    })
}

/// One client: nothing of it is read before its admission, and all of it is closed before its
/// place is free.
async fn client<S: AsyncRead + AsyncWrite>(
    stream: S,
    half: ThreadHalf,
    admission: oneshot::Receiver<()>,
    place: OwnedSemaphorePermit,
) {
    if admission.await.is_ok() {
        carry(stream, half, FailedWrite::EndsBoth, IDLE_LIMIT).await;
    } else {
        drop(stream);
    }
    drop(place);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "thread_tests.rs"]
mod tests;
