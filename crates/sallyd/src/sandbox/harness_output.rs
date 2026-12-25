//! What the observer of a harness (`harness_observer.rs`) and the reader of its output
//! (`session/output.rs`) tell each other: the observer how the harness ended, the reader what it
//! had read by then. Neither holds the other up for longer than [`EVENTS_TIMEOUT`], and one that is
//! gone holds nothing up.

use tokio::sync::watch;

use super::harness_report::Report;
use super::watchdog::EVENTS_TIMEOUT;

/// How a harness's end reaches the reader of its output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// It ended by itself: what is left is read.
    Itself,
    /// `sallyd` ends it: nothing more is read.
    Stopped,
}

/// What was read of a harness's three connections, for its `harness.exit`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutputRead {
    /// Bytes of its standard output.
    pub stdout: u64,
    /// Bytes of its standard error.
    pub stderr: u64,
    /// Whether it ended by itself and a stream was not read to its end.
    pub cut: bool,
    /// Its entry's report, of a harness that ended by itself.
    pub report: Option<Report>,
}

/// The observer's side.
#[derive(Debug)]
pub struct OutputLink {
    end: watch::Sender<Option<End>>,
    read: watch::Receiver<Option<OutputRead>>,
}

/// The reader's side. Dropped, it says that nothing was read.
#[derive(Debug)]
pub struct OutputSide {
    /// How the harness ended, once it has.
    pub end: watch::Receiver<Option<End>>,
    /// What was read, once nothing more is.
    pub read: watch::Sender<Option<OutputRead>>,
}

/// The two sides for one harness.
#[must_use]
pub fn output_link() -> (OutputLink, OutputSide) {
    let (end, ends) = watch::channel(None);
    let (reads, read) = watch::channel(None);
    (
        OutputLink { end, read },
        OutputSide {
            end: ends,
            read: reads,
        },
    )
}

impl OutputLink {
    /// Tells the reader that the harness ended, unless it was told before, and waits for what it
    /// read. `None`: there was no reader any more, or it did not answer in time.
    pub(super) async fn ended(&self, how: End) -> Option<OutputRead> {
        self.end.send_if_modified(|told| {
            let first = told.is_none();
            told.get_or_insert(how);
            first
        });
        let mut read = self.read.clone();
        let answer = tokio::time::timeout(EVENTS_TIMEOUT, read.wait_for(Option::is_some)).await;
        answer.ok()?.ok().and_then(|read| *read)
    }

    /// What was read, if the reader has said so.
    pub(super) fn read(&self) -> Option<OutputRead> {
        *self.read.borrow()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const READ: OutputRead = OutputRead {
        stdout: 3,
        stderr: 4,
        cut: true,
        report: Some(Report::Done),
    };

    /// The first end is the one the reader hears of, and its answer stays for whoever asks again.
    #[tokio::test]
    async fn the_reader_is_told_once_and_its_answer_stays() {
        let (link, mut side) = output_link();
        assert_eq!(link.read(), None);
        let reader = tokio::spawn(async move {
            let how = *side.end.wait_for(Option::is_some).await.unwrap();
            side.read.send_replace(Some(READ));
            (how, side)
        });
        assert_eq!(link.ended(End::Itself).await, Some(READ));
        let (how, side) = reader.await.unwrap();
        assert_eq!(how, Some(End::Itself));
        assert_eq!(link.ended(End::Stopped).await, Some(READ));
        assert_eq!(*side.end.borrow(), Some(End::Itself));
        assert_eq!(link.read(), Some(READ));
    }

    /// A reader that is gone is not waited for; one that does not answer is, for the bound.
    #[tokio::test(start_paused = true)]
    async fn a_reader_that_says_nothing_holds_nothing_up() {
        let started = tokio::time::Instant::now();
        let (link, side) = output_link();
        drop(side);
        assert_eq!(link.ended(End::Itself).await, None);
        assert_eq!(started.elapsed(), std::time::Duration::ZERO);
        let (link, _side) = output_link();
        assert_eq!(link.ended(End::Stopped).await, None);
        assert_eq!(started.elapsed(), EVENTS_TIMEOUT);
    }
}
