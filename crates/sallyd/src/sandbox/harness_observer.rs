//! The observer of a harness: the counters as they change, as an inference instance's
//! (`observer.rs`), and its end (`harness_exit.rs`). It writes no end by itself. It keeps the
//! reason of the end it sees and says that there was one, which ends the session unless `sallyd`
//! ended the harness; the stop writes the one `harness.exit`, before the session's `session.stop`.
//!
//! The reading at the end is the observer's. A stop that finds the harness ended waits for it,
//! once and at most [`EVENTS_TIMEOUT`], and reads nothing itself; an end whose reading takes longer is
//! `unknown`. A harness that still ran when the stop began needs no reading.
//!
//! Beside that reading, the reader of the harness's output (`harness_output.rs`), if it has one, is
//! told of the end, and reads what is left and the entry's report. The output of a harness that
//! `sallyd` ends is read until the stop writes `harness.exit`.

use std::sync::Arc;

use super::entries::harness_exit_entry;
use super::harness_exit::{HARNESS_EXIT_EVENT, HarnessEnd, HarnessExit, HarnessInit, exit_reason};
use super::harness_output::{End, OutputLink};
use super::launch::LaunchError;
use super::observer::{Eye, Over, Watched, Watching};
use super::unload::Once;
use super::watchdog::{EVENTS_TIMEOUT, Reader, Reading};
use crate::daemon::crash::CrashReporter;

struct Shared {
    eye: Eye,
    /// The init, with the mark of whoever ends it.
    init: Arc<HarnessInit>,
    /// The reader of its output; `None` for a harness launched without one.
    output: Option<Arc<OutputLink>>,
    once: tokio::sync::Mutex<Once<HarnessExit>>,
    /// Whether the observer has seen the end and kept its reason.
    over: Over,
}

impl Watched for Shared {
    fn eye(&self) -> &Eye {
        &self.eye
    }

    async fn end(&self, read: bool) {
        let eye = &self.eye;
        // Nobody marks a harness that has ended.
        let stopped = self.init.stopped();
        let counters = async { if read { eye.last_read().await.0 } else { None } };
        let output = async {
            match &self.output {
                Some(o) if !stopped => o.ended(End::Itself).await?.report,
                _ => None,
            }
        };
        let (after, reported) = tokio::join!(counters, output);
        let seen = eye.observed.seen().await;
        let launched = eye.observed.launched();
        let counts = after.as_ref().map(Reading::counts);
        let reason = exit_reason(stopped, launched, &seen, counts, reported);
        // Written by the stop: the drain's entries come first.
        let _ = self.once.lock().await.keep(reason);
        self.over.told();
        if let Some(reading) = after {
            eye.settled(reading, Reader::Observer).await;
        }
    }
}

/// A running harness observer.
pub(super) struct HarnessObserver {
    shared: Arc<Shared>,
    /// Ends the observer when it is dropped.
    _watching: Watching,
}

impl std::fmt::Debug for HarnessObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HarnessObserver").finish_non_exhaustive()
    }
}

impl HarnessObserver {
    /// Starts the observer of a started harness, whose `init` is `eye`'s and whose output the
    /// reader at `output` reads.
    pub(super) fn spawn(
        eye: Eye,
        init: Arc<HarnessInit>,
        output: Option<Arc<OutputLink>>,
        crash: &CrashReporter,
    ) -> Self {
        let shared = Arc::new(Shared {
            eye,
            init,
            output,
            once: tokio::sync::Mutex::new(Once::default()),
            over: Over::default(),
        });
        let watching = Watching::spawn(Arc::clone(&shared), crash);
        Self {
            shared,
            _watching: watching,
        }
    }

    /// A stop of the harness: `harness.exit`, unless it was written. `stopped` when `sallyd` ended
    /// it, which a stop of a harness that still runs does now; else the end the observer saw. It
    /// waits for the entry within the session's limit; then the stop goes on, and the entry is
    /// written all the same.
    ///
    /// # Errors
    /// [`LaunchError::Audit`] when the entry cannot be written: a retry of the stop writes it.
    pub(super) async fn stopping(&self) -> Result<(), LaunchError> {
        let s = &self.shared;
        s.init.stopping();
        // What was read of its output, by both ways without a wait of its own: a reader that is
        // told of a stop answers at once.
        let (reason, read) = if s.init.stopped() {
            let read = match &s.output {
                Some(o) => o.ended(End::Stopped).await,
                None => None,
            };
            (HarnessExit::Stopped, read)
        } else {
            // Once at most, whatever the observer does: this try keeps a reason, and a later one
            // finds it. Not under the lock, which the end takes to keep its own.
            let kept = s.once.lock().await.kept();
            if kept.is_none() {
                let _ = tokio::time::timeout(EVENTS_TIMEOUT, s.over.wait()).await;
            }
            // Unless another is kept.
            (
                HarnessExit::Unknown,
                s.output.as_ref().and_then(|o| o.read()),
            )
        };
        let eye = &s.eye;
        let mut once = eye.once_for_stop(&s.once, HARNESS_EXIT_EVENT).await;
        let Some(reason) = once.keep(reason) else {
            return Ok(());
        };
        let entry = harness_exit_entry(&eye.subject, reason, read);
        let handed = eye.hand(&mut once, entry);
        drop(once);
        eye.heard(handed, HARNESS_EXIT_EVENT).await
    }

    /// How the harness ended, once a stop has kept its reason, written or not.
    pub(super) async fn told(&self) -> Option<HarnessEnd> {
        let s = &self.shared;
        let reason = s.once.lock().await.kept()?;
        let read = s.output.as_ref().and_then(|o| o.read());
        Some(HarnessEnd::of(reason, read))
    }

    /// The counters one last time, before the container is removed. Their entries are waited for
    /// within the session's limit.
    pub(super) async fn last_reading(&self) {
        let eye = &self.shared.eye;
        if let (Some(reading), _) = eye.last_read().await {
            eye.settled(reading, Reader::Stop).await;
        }
    }

    /// Resolves once the harness has ended by itself; never when `sallyd` ended it.
    pub(super) async fn ended_by_itself(&self) {
        self.shared.over.wait().await;
        if self.shared.init.stopped() {
            std::future::pending().await
        }
    }
}
