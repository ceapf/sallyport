//! A place on the daemon's blocking pool for the audit entries of one part of a session (SI-4;
//! RT-AUD-06; ARCHITECTURE §7).
//!
//! An append holds a thread of the pool while it waits for the audit log, and the pool is one for
//! the whole daemon: other sessions' entries, file walks and the free-space check need threads of
//! it too. A session's proxy and its recorder each have one [`Place`]. An append waits for it as a
//! task, which costs no thread, so a session's waiting entries hold two threads and no more.
//! Nothing is refused, dropped or timed here.

use std::future::Future;
use std::sync::Arc;

use sally_core::audit::NewEntry;
use sally_core::manifest::AuditLevel;
use tokio::sync::Semaphore;
use tokio::task::JoinError;

use super::launch::AuditSink;

/// How many threads the appends of one place hold at once.
pub const THREADS: usize = 1;

/// One place; clones share it.
#[derive(Debug, Clone)]
pub struct Place(Arc<Semaphore>);

impl Default for Place {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(THREADS)))
    }
}

impl Place {
    /// Runs `work` on the blocking pool once the work given to this place before it has ended,
    /// first come, first served. It begins with this call, on a task of its own, and runs to its
    /// end also when the caller drops the future, which only gives the result. A panic of `work`
    /// is the error and passes the place on.
    ///
    /// # Panics
    /// Outside a tokio runtime.
    pub fn run<T, W>(
        &self,
        work: W,
    ) -> impl Future<Output = Result<T, JoinError>> + Send + use<T, W>
    where
        T: Send + 'static,
        W: FnOnce() -> T + Send + 'static,
    {
        let place = Arc::clone(&self.0);
        let done = tokio::spawn(async move {
            // The semaphore is never closed, so there is always a permit to wait for.
            let turn = place.acquire_owned().await;
            tokio::task::spawn_blocking(move || {
                let _turn = turn;
                work()
            })
            .await
        });
        async move { done.await? }
    }

    /// Who holds this place's semaphore: each clone, and each work given to it that has not ended.
    #[cfg(test)]
    pub(crate) fn holders(&self) -> usize {
        Arc::strong_count(&self.0)
    }
}

/// An audit log to append to in a place, and in no other way.
#[derive(Clone)]
pub struct Placed {
    sink: Arc<dyn AuditSink>,
    place: Place,
}

impl Placed {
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
