//! A place on the daemon's blocking pool for the audit entries of one part of a session (SI-4;
//! RT-AUD-06; ARCHITECTURE §7).
//!
//! An append holds a thread of the pool while it waits for the audit log, and the pool is one for
//! the whole daemon: other sessions' entries, file walks and the free-space check need threads of
//! it too. A session's proxy and its recorder each have one [`Place`]: a queue that one blocking
//! call works off. What waits in it costs no thread, so the entries of a session's connections,
//! calls and chats hold two threads at most. The daemon's own few entries about a session (its
//! start and stop, its watchdog, its engine, the recorder's last one) take no place and are not
//! counted here. Nothing is refused, dropped or timed here while the runtime lives; what still
//! waits when `sallyd` exits gets at most the 1 s that its exit gives every blocking call
//! (`EXIT_WAIT`, `daemon/serve.rs`), and is then lost.

use std::collections::VecDeque;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sally_core::audit::NewEntry;
use sally_core::manifest::AuditLevel;
use tokio::sync::oneshot;

use super::launch::AuditSink;

/// Work given to a place that has no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the work gave no result: it panicked, or the runtime shut down before it ended")]
pub struct NoResult;

/// Work given to a place, its answer sent from within.
type Work = Box<dyn FnOnce() + Send>;

/// What waits in a place, first come, first served.
#[derive(Default)]
struct Queue {
    waiting: VecDeque<Work>,
    /// A blocking call works the queue off, or is about to.
    served: bool,
    /// It is at work taken from the queue.
    working: bool,
}

/// One place; clones share it.
#[derive(Clone, Default)]
pub struct Place(Arc<Mutex<Queue>>);

impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Place({} asked for)", self.asked())
    }
}

impl Place {
    /// Runs `work` on the blocking pool once the work given to this place before it has ended, in
    /// the order of these calls. It needs no one to wait for it: dropping the future, which only
    /// gives the result, stops nothing.
    ///
    /// # Errors
    /// [`NoResult`]: `work` panicked, and the next work runs, or the runtime shut down first.
    ///
    /// # Panics
    /// Outside a tokio runtime.
    pub fn run<T, W>(&self, work: W) -> impl Future<Output = Result<T, NoResult>> + Send + use<T, W>
    where
        T: Send + 'static,
        W: FnOnce() -> T + Send + 'static,
    {
        let (tell, told) = oneshot::channel();
        let work: Work = Box::new(move || {
            // Nobody may be left to hear it.
            let _ = tell.send(work());
        });
        if self.add(work) {
            let server = Server(Some(self.clone()));
            tokio::task::spawn_blocking(move || server.serve());
        }
        // The work is in the queue already: only its result waits for this to be polled.
        async move { told.await.map_err(|_| NoResult) }
    }

    /// How much work given to this place has not ended.
    pub fn asked(&self) -> usize {
        let queue = self.queue();
        queue.waiting.len() + usize::from(queue.working)
    }

    /// Adds `work`; whether a call must be started to work the queue off.
    fn add(&self, work: Work) -> bool {
        let mut queue = self.queue();
        queue.waiting.push_back(work);
        !std::mem::replace(&mut queue.served, true)
    }

    /// The next work; with none left the queue is no longer served.
    fn next(&self) -> Option<Work> {
        let mut queue = self.queue();
        let next = queue.waiting.pop_front();
        queue.working = next.is_some();
        queue.served = queue.working;
        next
    }

    /// No work runs under this lock, so a poisoned one holds a whole queue.
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The one call that works a place off, which it holds until it runs. Dropped before that, by a
/// runtime that is gone, it drops what waits, so that nobody waits for an answer that never comes.
struct Server(Option<Place>);

impl Server {
    fn serve(mut self) {
        let Some(place) = self.0.take() else { return };
        while let Some(work) = place.next() {
            // A panic is told by the answer that does not come; the panic hook logs it.
            let _ = std::panic::catch_unwind(AssertUnwindSafe(work));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(place) = self.0.take() {
            // Dropped outside the lock: what waits may hold clones of the place.
            let left = std::mem::take(&mut *place.queue());
            drop(left);
        }
    }
}

/// An audit log to append to in a place, and in no other way.
#[derive(Clone)]
pub struct PlacedLog {
    sink: Arc<dyn AuditSink>,
    place: Place,
}

impl PlacedLog {
    /// `sink`, in `place`.
    pub fn over(sink: Arc<dyn AuditSink>, place: &Place) -> Self {
        let place = place.clone();
        Self { sink, place }
    }

    /// Appends `entry` as [`Place::run`] does its work; whether it was written.
    pub fn append(
        &self,
        entry: NewEntry,
        level: AuditLevel,
    ) -> impl Future<Output = bool> + Send + use<> {
        let sink = Arc::clone(&self.sink);
        let written = self.place.run(move || sink.append(entry, level));
        async move { matches!(written.await, Ok(Ok(()))) }
    }
}

#[cfg(test)]
#[path = "audit_place_tests.rs"]
pub(crate) mod tests;
