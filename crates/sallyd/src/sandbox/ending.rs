//! The audit entries that a session's stop waits for, written one after the other.
//!
//! What ends a session writes from several places: its supervisor (`session.timeout`,
//! `session.crash`, `approval.withdraw`, `session.stop`), its watchdog (`session.resource_limit`,
//! `session.kill_failed`), its instance's observer (`infer.unload`), its harness's observer
//! (`harness.exit`, `session.resource_limit`) and the launcher (`sandbox.stop`,
//! `sandbox.stop_failed`). All of them hand their entries to the session's one [`Ending`], which
//! writes each once those handed over before it have ended. So the log has them in the order they
//! were asked for, a writer that is gone (a dropped watchdog) loses none, and `session.closed`,
//! which waits for [`Ending::ended`], follows all that were handed over by then. A watchdog or an observer is told to end and not waited for (TODO(#156)): one that is
//! just then on its way from a reading to its entry could hand that over later.
//!
//! An entry handed over is written once, whether or not its asker is still there, as long as
//! `sallyd` runs: one that is ended by force drops the entries still waiting. Nothing here decides
//! what an entry holds or what its failure means: its asker does, and says with
//! [`Ending::hand_or`] what to do when it is gone by then.
//!
//! A stop waits for its entries with [`Handing::within`], for as long as the session's one
//! [`Limit`] lets it. The entry stays in its place either way. A session whose log answers waits
//! for each of them, as everything else does.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use sally_core::audit::Wait;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::limit::{Carried, Limit};
use super::unwaited::Entrusted;
use crate::daemon::crash::join_text;
use crate::daemon::unaudited::Notes;
use crate::oplog::Oplog;

/// The writer of one session's ending entries. Clones share it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Ending(Arc<Queue>);

#[derive(Debug, Default)]
struct Queue {
    /// The task of the entry handed over last, which waits for the one before it.
    last: Mutex<Option<JoinHandle<()>>>,
    /// Entries handed over that have not ended.
    waiting: AtomicUsize,
    /// How long the session's end waits for them. `None` only for a recorder without a launcher,
    /// which has no container to end: it waits as long as it takes.
    limit: Option<Arc<Limit>>,
}

/// What a stop hears of an entry it handed over.
#[derive(Debug)]
pub(crate) enum Heard<T> {
    /// It ended: what its write returned, or why nobody knows.
    Ended(Result<T, String>),
    /// The stop waits no longer, and the entry is still to be written.
    Left(Entrusted),
}

/// Where one entry of a stop is, for the stop's retries: they write what is due, and nothing
/// twice.
#[derive(Debug, Clone, Default)]
pub(crate) enum Stand {
    /// Not written, and nobody is writing it.
    #[default]
    Due,
    /// On its way to the log, unless that refused it meanwhile.
    Handed(Entrusted),
    Written,
}

impl Stand {
    /// Whether a try is to write it.
    pub(crate) fn is_due(&self) -> bool {
        match self {
            Self::Due => true,
            Self::Handed(entry) => entry.refused(),
            Self::Written => false,
        }
    }
}

impl Ending {
    /// Hands `write` over, now and not when the answer is first asked for: it runs off the
    /// runtime once everything handed over before it has ended. The answer is what it returned.
    /// Within the runtime.
    ///
    /// # Errors
    /// Why there is no answer: `write` panicked, or the runtime is shutting down, when it may
    /// have run or not.
    pub(crate) fn hand<T: Send + 'static, W: FnOnce() -> T + Send + 'static>(
        &self,
        write: W,
    ) -> impl Future<Output = Result<T, String>> + Send + use<T, W> {
        self.hand_or(write, |_| ())
    }

    /// [`Self::hand`], and `unheard` is given the answer when nobody waits for it any more. What
    /// is handed over next is written after that.
    ///
    /// # Errors
    /// As [`Self::hand`].
    pub(crate) fn hand_or<T, W, U>(
        &self,
        write: W,
        unheard: U,
    ) -> impl Future<Output = Result<T, String>> + Send + use<T, W, U>
    where
        T: Send + 'static,
        W: FnOnce() -> T + Send + 'static,
        U: FnOnce(Result<T, String>) + Send + 'static,
    {
        let answer = self.hand_over(write, unheard);
        async move { known(answer.await) }
    }

    /// [`Self::hand_or`] for an entry that a stop may have to go on without, an `event`: handed
    /// over now, and waited for as the asker says on the [`Handing`]. `write` gets the [`Wait`]
    /// that its entry carries, which is how the log says that it is late; `written` says of what
    /// `write` returned whether the entry is in the log.
    pub(crate) fn entrust<T, W, U>(
        &self,
        event: &str,
        write: W,
        written: fn(&T) -> bool,
        unheard: U,
    ) -> Handing<T>
    where
        T: Send + 'static,
        W: FnOnce(&Wait) -> T + Send + 'static,
        U: FnOnce(Result<T, String>) + Send + 'static,
    {
        let entry = Entrusted::begin();
        let limit = self.0.limit.clone();
        let mut carried = limit.as_ref().map(|l| Carried::of(l, &entry));
        let wait = entry.wait().clone();
        let write = move || {
            let wrote = write(&wait);
            if let Some(carried) = &mut carried {
                carried.wrote(written(&wrote));
            }
            wrote
        };
        Handing {
            answer: self.hand_over(write, unheard),
            event: event.to_owned(),
            entry,
            limit,
        }
    }

    /// A stop waits for `entry`, an `event` that somebody else has handed over, as for one of its
    /// own ([`Handing::within`]).
    pub(crate) async fn wait_for(&self, entry: &Entrusted, event: &str) {
        let Some(limit) = &self.0.limit else {
            return self.ended().await;
        };
        if limit.wait(self.ended()).await.is_none() && limit.leave(entry, event) {
            limit.note(event).await;
        }
    }

    /// `what`'s answer, waited for on the time that the session's end has for its entries: a lock
    /// that is held across one of them. `None` once that is used up and `what` is not ready.
    pub(crate) async fn within<F: Future>(&self, what: F) -> Option<F::Output> {
        match &self.0.limit {
            Some(limit) => limit.wait(what).await,
            None => Some(what.await),
        }
    }

    /// Why the session ends, for its note. The first one counts.
    pub(crate) fn because(&self, reason: &'static str) {
        if let Some(limit) = &self.0.limit {
            limit.because(reason);
        }
    }

    /// The session was held, for `reason`, before the `event` that says so could be handed over:
    /// a `sallyd` that ends before it is written leaves a note of it. On any thread. Blocking.
    pub(crate) fn owe(&self, event: &str, reason: &'static str) {
        if let Some(limit) = &self.0.limit {
            limit.owe(event, reason);
        }
    }

    /// The entry of [`Self::owe`] ended, `written` or not; also when it was not owed yet.
    /// Blocking.
    pub(crate) fn paid(&self, written: bool) {
        if let Some(limit) = &self.0.limit {
            limit.paid(written);
        }
    }

    /// Puts `write` behind what was handed over before it.
    fn hand_over<T, W, U>(&self, write: W, unheard: U) -> oneshot::Receiver<Result<T, String>>
    where
        T: Send + 'static,
        W: FnOnce() -> T + Send + 'static,
        U: FnOnce(Result<T, String>) + Send + 'static,
    {
        let (told, answer) = oneshot::channel();
        let mut last = self.0.last.lock().unwrap_or_else(PoisonError::into_inner);
        let before = last.take();
        let waiting = Waiting::of(&self.0);
        *last = Some(tokio::spawn(async move {
            if let Some(before) = before {
                let _ = before.await;
            }
            let wrote = tokio::task::spawn_blocking(write).await;
            // Counted no more, but found by who asks for this session's writer until the end.
            let queue = Arc::clone(&waiting.0);
            drop(waiting);
            if let Err(answer) = told.send(wrote.map_err(|e| join_text(&e).into())) {
                unheard(answer);
            }
            drop(queue);
        }));
        drop(last);
        answer
    }

    /// Resolves once everything handed over before this call has ended.
    pub(crate) async fn ended(&self) {
        let _ = self.hand(|| ()).await;
    }

    /// How many entries were handed over and have not ended.
    pub(crate) fn waiting(&self) -> usize {
        self.0.waiting.load(Ordering::Acquire)
    }
}

/// An entry that was handed over ([`Ending::entrust`]), for whoever waits for it. Dropped, the
/// entry is written all the same.
pub(crate) struct Handing<T> {
    answer: oneshot::Receiver<Result<T, String>>,
    event: String,
    entry: Entrusted,
    limit: Option<Arc<Limit>>,
}

impl<T> Handing<T> {
    /// The entry, whose outcome can be asked for later.
    pub(crate) fn entry(&self) -> Entrusted {
        self.entry.clone()
    }

    /// How it ended, however long that takes.
    ///
    /// # Errors
    /// As [`Ending::hand`].
    pub(crate) async fn ended(self) -> Result<T, String> {
        known(self.answer.await)
    }

    /// For a stop, which waits as long as the session's [`Limit`] lets it. When it goes on
    /// without the entry, the note for the next start is made before this returns, and the one
    /// who is told of an unheard answer is given it.
    pub(crate) async fn within(mut self) -> Heard<T> {
        let Some(limit) = self.limit.take() else {
            return Heard::Ended(self.ended().await);
        };
        if let Some(got) = limit.wait(&mut self.answer).await {
            return Heard::Ended(known(got));
        }
        if !limit.leave(&self.entry, &self.event) {
            return Heard::Ended(self.ended().await);
        }
        // From here on the other one is told, unless the answer came this moment.
        self.answer.close();
        if let Ok(got) = self.answer.try_recv() {
            return Heard::Ended(got);
        }
        limit.note(&self.event).await;
        Heard::Left(self.entry)
    }
}

/// What a writer answered; one that went away without an answer leaves it open.
fn known<T>(answer: Result<Result<T, String>, oneshot::error::RecvError>) -> Result<T, String> {
    answer.unwrap_or_else(|_| Err("whether the entry was written is not known".to_owned()))
}

/// An entry handed over that has not ended. It holds its queue, so whoever asks for the session's
/// writer meanwhile finds this one.
struct Waiting(Arc<Queue>);

impl Waiting {
    fn of(queue: &Arc<Queue>) -> Self {
        queue.waiting.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(queue))
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The [`Ending`] of each session that has one in use: held by somebody, or with an entry still to
/// write. A session's limit lives as long, so a container's handle holds its session's writer: a
/// limit made anew would have all its time again.
#[derive(Debug)]
pub(crate) struct Endings {
    used: Mutex<HashMap<String, Weak<Queue>>>,
    notes: Arc<Notes>,
    oplog: Oplog,
}

impl Endings {
    /// With `notes` for the next start, of stops that did not wait for their entries.
    pub(crate) fn with(notes: Arc<Notes>, oplog: Oplog) -> Self {
        Self {
            used: Mutex::default(),
            notes,
            oplog,
        }
    }

    /// Session `id`'s writer, the same one for everybody who asks while it is in use.
    pub(crate) fn of(&self, id: &str) -> Ending {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        used.retain(|_, q| q.strong_count() > 0);
        if let Some(queue) = used.get(id).and_then(Weak::upgrade) {
            return Ending(queue);
        }
        let limit = Limit::of(id, Arc::clone(&self.notes), self.oplog.clone());
        let ending = Ending(Arc::new(Queue {
            limit: Some(Arc::new(limit)),
            ..Queue::default()
        }));
        used.insert(id.to_owned(), Arc::downgrade(&ending.0));
        ending
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::super::limit::tests::Site;
    use super::*;

    /// What was written, in order.
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<&'static str>>>);

    impl Log {
        fn write(&self, what: &'static str) -> impl FnOnce() -> &'static str + Send + 'static {
            let log = self.clone();
            move || {
                log.0.lock().unwrap().push(what);
                what
            }
        }

        /// A write that waits until the sender is used or dropped.
        fn held(
            &self,
            what: &'static str,
        ) -> (
            mpsc::Sender<()>,
            impl FnOnce() -> &'static str + Send + 'static,
        ) {
            let (go, wait) = mpsc::channel();
            let write = self.write(what);
            (go, move || {
                let _ = wait.recv();
                write()
            })
        }

        fn lines(&self) -> Vec<&'static str> {
            self.0.lock().unwrap().clone()
        }
    }

    const SOON: Duration = Duration::from_millis(50);

    /// Two entries handed over behind one that hangs are written after it, in the order they
    /// were handed over, although nobody waits for the first two and the third is asked about
    /// first.
    #[tokio::test]
    async fn entries_are_written_in_the_order_they_were_handed_over() {
        let (log, ending) = (Log::default(), Ending::default());
        let (go, first) = log.held("first");
        drop(ending.hand(first));
        drop(ending.hand(log.write("second")));
        let third = ending.clone().hand(log.write("third"));
        tokio::time::sleep(SOON).await;
        assert!(log.lines().is_empty());
        assert_eq!(ending.waiting(), 3);
        go.send(()).unwrap();
        assert_eq!(third.await.unwrap(), "third");
        assert_eq!(log.lines(), ["first", "second", "third"]);
        assert_eq!(ending.waiting(), 0);
    }

    #[tokio::test]
    async fn the_end_waits_for_what_was_handed_over_before_it() {
        let (log, ending) = (Log::default(), Ending::default());
        ending.ended().await;
        let (go, first) = log.held("first");
        drop(ending.hand(first));
        let mut ended = std::pin::pin!(ending.ended());
        assert!(tokio::time::timeout(SOON, &mut ended).await.is_err());
        go.send(()).unwrap();
        ended.await;
        assert_eq!(log.lines(), ["first"]);
    }

    /// A write that panics tells its asker why, and the next one is written.
    #[tokio::test]
    async fn a_write_that_panics_holds_nothing_back() {
        let (log, ending) = (Log::default(), Ending::default());
        let first = ending.hand(|| -> () { panic!("the disk is gone") });
        let second = ending.hand(log.write("second"));
        let why = first.await.unwrap_err();
        assert!(why.contains("panicked") && !why.contains("disk"), "{why}");
        assert_eq!(second.await.unwrap(), "second");
    }

    /// The answer goes to the asker, or to `unheard` when the asker is gone, never to both, and
    /// before the next entry is written. A panic is an answer too.
    #[tokio::test]
    async fn an_answer_nobody_waits_for_is_not_lost() {
        let (log, ending) = (Log::default(), Ending::default());
        let unheard = |log: &Log| {
            let log = log.clone();
            move |answer: Result<&'static str, String>| {
                let what = if answer.is_ok() { "told" } else { "told why" };
                log.0.lock().unwrap().push(what);
            }
        };
        let (go, first) = log.held("first");
        drop(ending.hand_or(first, unheard(&log)));
        drop(ending.hand_or(|| panic!("the disk is gone"), unheard(&log)));
        let heard = ending.hand_or(log.write("heard"), unheard(&log));
        go.send(()).unwrap();
        assert_eq!(heard.await.unwrap(), "heard");
        ending.ended().await;
        assert_eq!(log.lines(), ["first", "told", "told why", "heard"]);
    }

    /// The writer of a session whose last entry nobody waits for is still the same one while
    /// `unheard` is given the answer.
    #[tokio::test]
    async fn a_sessions_writer_is_found_until_the_answer_is_given() {
        let all = Arc::new(Site::make("until-the-answer").endings);
        let (seen, found) = mpsc::channel();
        let first = all.of("a");
        let queue = Arc::downgrade(&first.0);
        let there = Arc::clone(&all);
        drop(first.hand_or(
            || (),
            move |_| {
                let same = Weak::ptr_eq(&queue, &Arc::downgrade(&there.of("a").0));
                seen.send(same).unwrap();
            },
        ));
        drop(first);
        let same = tokio::task::spawn_blocking(move || found.recv_timeout(Duration::from_secs(20)));
        assert!(same.await.unwrap().unwrap());
    }

    /// The runtime ends before an entry could be written: its asker hears that nobody knows.
    #[test]
    fn a_runtime_that_ends_leaves_the_outcome_unknown() {
        let (log, ending) = (Log::default(), Ending::default());
        let (go, first) = log.held("first");
        let runtime = || {
            let mut one = tokio::runtime::Builder::new_current_thread();
            one.build().unwrap()
        };
        let rt = runtime();
        let within = rt.enter();
        drop(ending.hand(first));
        let second = ending.hand(log.write("second"));
        drop(within);
        rt.shutdown_background();
        let why = runtime().block_on(second).unwrap_err();
        assert!(why.contains("not known"), "{why}");
        drop(go);
    }

    /// A session's writer is found again while it is held or has an entry to write; another
    /// session's is another one, and one that is done is forgotten.
    #[tokio::test]
    async fn a_session_has_one_writer_while_it_is_in_use() {
        let (log, all) = (Log::default(), Site::make("one-writer").endings);
        let (go, first) = log.held("first");
        let first = all.of("a").hand(first);
        // Nobody holds it, but its entry is still to come.
        let second = all.of("a").hand(log.write("second"));
        let other = all.of("b").hand(log.write("other"));
        assert_eq!(other.await.unwrap(), "other");
        go.send(()).unwrap();
        first.await.unwrap();
        second.await.unwrap();
        assert_eq!(log.lines(), ["other", "first", "second"]);
        let held = all.of("c");
        assert!(Arc::ptr_eq(&held.0, &all.of("c").0));
        assert_eq!(all.used.lock().unwrap().len(), 1, "only c's is kept");
    }
}
