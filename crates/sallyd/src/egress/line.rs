//! The one line in which all connections of a session wait to read (RT-NET-15). `sallyd`'s one
//! scheduler thread parses what clients and upstreams send, and whoever sends without an end always
//! has more ready. A bound for each connection would add up over all of a session's; so one of them
//! reads at a time, at most [`TURN_BYTES`] from both of its sides together, and then the next in
//! order. However many a session opens, no more than one of its turns waits to run.
//!
//! Nor does one turn follow on the other: the next one is called only once the runtime has gone
//! round, that is once nothing is ready or 61 tasks have run, and past its timers. Called at once,
//! by a task on the runtime's own thread, it would come ahead of nearly all that other threads have
//! woken, and so would each one after it; what the clients of every other session's `net.sock` send
//! comes from another thread.
//!
//! A turn is one poll of the connection's task ([`Spot::turns`]) and ends with it, whatever the task
//! did: one that finds no bytes, or that waits for something else than bytes, holds nobody up. Who
//! wants to read outside a turn gets in line and is woken for it. A connection that ends leaves the
//! line, or gives back the turn it was woken for, as its [`Spot`] is dropped.

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::yield_now;

/// Bytes a connection reads at most in one turn, from its client and its upstream together.
pub const TURN_BYTES: usize = 16 * 1024;

/// A session's line.
#[derive(Debug, Default)]
pub struct Line(Mutex<Standing>);

#[derive(Debug, Default)]
struct Standing {
    /// The number that the next one to get in line takes.
    next: u64,
    /// Who waits, by number: the lowest came first.
    waiting: BTreeMap<u64, Waker>,
    /// The number whose turn it is, from when it is woken for it until it gives it back.
    turn: Option<u64>,
}

impl Standing {
    /// Gives the turn to the first in line, if nobody has it; whom to wake for it.
    fn call(&mut self) -> Option<Waker> {
        if self.turn.is_some() {
            return None;
        }
        let (number, waker) = self.waiting.pop_first()?;
        self.turn = Some(number);
        Some(waker)
    }
}

impl Line {
    /// A connection's spot, not in line yet.
    #[must_use]
    pub fn spot(self: &Arc<Self>) -> Arc<Spot> {
        Arc::new(Spot {
            line: Arc::clone(self),
            mine: Mutex::default(),
        })
    }

    /// Changes the line, then calls the next if the turn is free, with the lock released.
    fn change<T>(&self, change: impl FnOnce(&mut Standing) -> T) -> T {
        let mut standing = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let out = change(&mut standing);
        let called = standing.call();
        drop(standing);
        if let Some(waker) = called {
            waker.wake();
        }
        out
    }
}

/// What a connection knows of its place in line.
#[derive(Debug, Default)]
struct Mine {
    /// Its number, from when it gets in line until its turn begins.
    number: Option<u64>,
    /// The bytes it may still read in its turn, and none once that has ended, until it is given back.
    left: Option<usize>,
}

/// One connection's place in the [`Line`], shared by its two streams and its task.
#[derive(Debug)]
pub struct Spot {
    line: Arc<Line>,
    mine: Mutex<Mine>,
}

impl Spot {
    fn mine(&self) -> MutexGuard<'_, Mine> {
        self.mine.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `work`, the whole of this connection, so that each of its polls is one turn at most. Boxed:
    /// moved in here it would take its size twice.
    pub fn turns<F: Future>(self: Arc<Self>, work: F) -> impl Future<Output = F::Output> {
        let mut work = Box::pin(work);
        poll_fn(move |cx| {
            let turn = self.begin();
            let out = work.as_mut().poll(cx);
            if turn {
                self.end();
            }
            out
        })
    }

    /// Begins the turn that this connection was woken for; whether it was.
    fn begin(&self) -> bool {
        let mut mine = self.mine();
        let called = mine.number.is_some() && self.line.change(|l| l.turn) == mine.number;
        if called {
            *mine = Mine {
                number: None,
                left: Some(TURN_BYTES),
            };
        }
        called
    }

    /// Ends its turn. The next one is called when the runtime has gone round: [`yield_now`] leaves
    /// the waker with it until then.
    fn end(self: &Arc<Self>) {
        self.mine().left = Some(0);
        let round = Waker::from(Arc::clone(self));
        let _ = pin!(yield_now()).poll(&mut Context::from_waker(&round));
    }

    /// Gives its turn back, if it has one, and so calls the next.
    fn give_back(&self) {
        if self.mine().left.take().is_some() {
            self.line.change(|l| l.turn = None);
        }
    }

    /// The bytes that this connection may read now; without any left it is in line afterwards.
    fn may_read(&self, cx: &Context<'_>) -> Poll<usize> {
        let mut mine = self.mine();
        if let Some(left @ 1..) = mine.left {
            return Poll::Ready(left);
        }
        self.line.change(|l| {
            let number = *mine.number.get_or_insert_with(|| {
                l.next += 1;
                l.next
            });
            // One that is called already keeps its turn.
            if l.turn != Some(number) {
                l.waiting.insert(number, cx.waker().clone());
            }
        });
        Poll::Pending
    }

    /// `n` of them were read.
    fn has_read(&self, n: usize) {
        if let Some(left) = &mut self.mine().left {
            *left = left.saturating_sub(n);
        }
    }
}

/// The runtime has gone round since the turn of this one ended.
impl Wake for Spot {
    fn wake(self: Arc<Self>) {
        self.give_back();
    }
}

impl Drop for Spot {
    /// Gives a turn back directly, never through [`yield_now`]: this may run while the runtime wakes
    /// what was left with it, and to leave one more there would panic, with the turn never given
    /// back.
    fn drop(&mut self) {
        self.give_back();
        if let Some(number) = self.mine().number {
            self.line.change(|l| {
                l.waiting.remove(&number);
                l.turn = l.turn.filter(|turn| *turn != number);
            });
        }
    }
}

/// A stream of a connection that is read in its turns only. Writes do not wait for one: what they
/// carry was read in one.
#[derive(Debug)]
pub struct InLine<S> {
    inner: S,
    spot: Arc<Spot>,
}

impl<S> InLine<S> {
    /// `inner`, read in the turns of `spot`.
    pub fn new(inner: S, spot: Arc<Spot>) -> Self {
        Self { inner, spot }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for InLine<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let most = ready!(this.spot.may_read(cx)).min(buf.remaining());
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(most));
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        buf.advance(n);
        this.spot.has_read(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for InLine<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "line_tests.rs"]
mod tests;
