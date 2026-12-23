//! A stop's wait for the operations its drain left in flight, which has no bound, and the rounds
//! that remove the session's instance meanwhile (RT-AG-08b): the instance's first round comes
//! before the wait, and one it leaves is tried again during the wait, so an operation that never
//! returns does not hold the one model slot.
//!
//! What a round does is the caller's (`Registry::stop_instance`), so this file starts no
//! container and its tests need none.

use std::future::Future;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;

use super::instance::Message;
use super::registry::{Reply, StopOutcome};
use crate::tools::ops::Ops;

/// A session whose drain has ended.
pub(super) struct Wait<'a> {
    pub(super) sid: &'a str,
    pub(super) ops: &'a Ops,
    /// The operations in flight when the drain ended.
    pub(super) in_flight: usize,
    /// Where the stop's requests so far are answered.
    pub(super) replies: &'a mut Vec<Reply>,
    pub(super) requests: &'a mut mpsc::Receiver<Message>,
}

impl Wait<'_> {
    /// `left`'s first round, then the wait until no operation is in flight; at once when the
    /// drain left none. What `left` still is comes back.
    ///
    /// While operations run, `stuck` is called once, every request is answered `Failed`, and
    /// `left` gets further rounds: after `pause` of the rounds so far, or at once at a request.
    /// An attach is refused and starts none. A round is never cut, so an operation that returns
    /// during one is seen at its end.
    pub(super) async fn out<T, F>(
        self,
        mut left: Option<T>,
        mut round: impl FnMut(T) -> F,
        pause: impl Fn(u32) -> Duration,
        stuck: impl FnOnce(),
    ) -> Option<T>
    where
        F: Future<Output = Option<T>>,
    {
        if let Some(l) = left.take() {
            left = round(l).await;
        }
        if self.in_flight == 0 {
            return left;
        }
        stuck();
        for r in self.replies.drain(..) {
            let _ = r.send(failed(self.in_flight, self.sid));
        }
        let mut rounds = 1_u32;
        let mut next = Instant::now() + pause(rounds);
        // Whether the registry still holds the channel; without it the pauses alone pace the
        // rounds.
        let mut open = true;
        loop {
            tokio::select! {
                () = self.ops.idle() => return left,
                m = self.requests.recv(), if open => match m.map(Message::request) {
                    Some(Some((_, reply))) => {
                        if let Some(r) = reply {
                            let _ = r.send(failed(self.ops.in_flight(), self.sid));
                        }
                        next = Instant::now();
                    }
                    Some(None) => continue,
                    None => {
                        open = false;
                        continue;
                    }
                },
                () = tokio::time::sleep_until(next), if left.is_some() => {}
            }
            if let Some(l) = left.take() {
                left = round(l).await;
                rounds = rounds.saturating_add(1);
                next = Instant::now() + pause(rounds);
            }
        }
    }
}

/// The answer to a stop request while `n` operations of session `sid` run.
fn failed(n: usize, sid: &str) -> StopOutcome {
    StopOutcome::Failed(format!("{n} operations of session {sid} still running"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::cell::{Cell, RefCell};

    use tokio::sync::oneshot;

    use super::*;
    use crate::session::types::StopReason;

    /// The pause after round `n`: 10 s, 20 s, 30 s, and so on.
    fn pause(n: u32) -> Duration {
        Duration::from_secs(10) * n
    }

    /// What a wait did, each with the seconds since it began.
    #[derive(Default)]
    struct Seen(RefCell<Vec<(&'static str, u64)>>);

    impl Seen {
        fn add(&self, what: &'static str, began: Instant) {
            self.0.borrow_mut().push((what, began.elapsed().as_secs()));
        }
    }

    /// Runs a wait on `ops` with something left that `rounds` rounds remove, beside `meanwhile`,
    /// which is given the channel's sender. What it did, the replies it was given and what is
    /// left.
    async fn waited<M: Future<Output = ()>>(
        ops: &Ops,
        rounds: u32,
        meanwhile: impl FnOnce(mpsc::Sender<Message>) -> M,
    ) -> (Vec<(&'static str, u64)>, StopOutcome, Option<u32>) {
        let began = Instant::now();
        let seen = Seen::default();
        let (tx, mut requests) = mpsc::channel(4);
        let (first, mut answer) = oneshot::channel();
        let mut replies = vec![first];
        let wait = Wait {
            sid: "s",
            ops,
            in_flight: ops.in_flight(),
            replies: &mut replies,
            requests: &mut requests,
        };
        let round = |n: u32| {
            seen.add("round", began);
            std::future::ready(n.checked_sub(1).filter(|n| *n > 0))
        };
        let stuck = || seen.add("stuck", began);
        let (left, ()) = tokio::join!(wait.out(Some(rounds), round, pause, stuck), meanwhile(tx));
        seen.add("returned", began);
        // A reply the wait kept is the caller's to answer.
        let answered = answer.try_recv().unwrap_or(StopOutcome::Stopped);
        (seen.0.into_inner(), answered, left)
    }

    fn still(n: usize) -> StopOutcome {
        StopOutcome::Failed(format!("{n} operations of session s still running"))
    }

    /// A stop request, and where its answer comes.
    fn request() -> (Message, oneshot::Receiver<StopOutcome>) {
        let (reply, answer) = oneshot::channel();
        (Message::Stop((StopReason::Request, Some(reply))), answer)
    }

    #[tokio::test(start_paused = true)]
    async fn with_nothing_in_flight_there_is_one_round_and_no_answer() {
        let (seen, answered, left) = waited(&Ops::new(), 3, |_tx| async {}).await;
        assert_eq!(seen, [("round", 0), ("returned", 0)]);
        assert_eq!(answered, StopOutcome::Stopped, "the reply is kept");
        assert_eq!(left, Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_round_comes_before_the_wait_and_its_answers() {
        let ops = Ops::new();
        let op = ops.enter().unwrap();
        let (seen, answered, left) = waited(&ops, 1, |_tx| async move {
            tokio::time::sleep(Duration::from_secs(100)).await;
            drop(op);
        })
        .await;
        assert_eq!(seen, [("round", 0), ("stuck", 0), ("returned", 100)]);
        assert_eq!(answered, still(1));
        assert_eq!(left, None);
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_left_is_tried_again_after_each_pause_until_it_is_gone() {
        let ops = Ops::new();
        let op = ops.enter().unwrap();
        let (seen, _, left) = waited(&ops, 3, |tx| async move {
            tokio::time::sleep(Duration::from_secs(100)).await;
            drop((op, tx));
        })
        .await;
        let rounds = [("round", 0), ("stuck", 0), ("round", 10), ("round", 30)];
        assert_eq!(seen[..4], rounds);
        assert_eq!(seen[4..], [("returned", 100)]);
        assert_eq!(left, None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_operations_end_ends_the_wait_with_what_is_left() {
        let ops = Ops::new();
        let op = ops.enter().unwrap();
        let (seen, _, left) = waited(&ops, 3, |tx| async move {
            tokio::time::sleep(Duration::from_secs(15)).await;
            drop((op, tx));
        })
        .await;
        let rounds = [("round", 0), ("stuck", 0), ("round", 10), ("returned", 15)];
        assert_eq!(seen, rounds);
        assert_eq!(left, Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_is_answered_and_starts_a_round_at_once() {
        let ops = Ops::new();
        let (a, b) = (ops.enter().unwrap(), ops.enter().unwrap());
        let answers = Cell::new(None);
        let (seen, answered, left) = waited(&ops, 4, |tx| {
            let answers = &answers;
            async move {
                tokio::time::sleep(Duration::from_secs(4)).await;
                drop(a);
                let (asked, answer) = request();
                tx.send(asked).await.unwrap();
                answers.set(Some(answer.await.unwrap()));
                // The pause starts again at that round: 20 s, the second one's.
                tokio::time::sleep(Duration::from_secs(19)).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                drop(b);
            }
        })
        .await;
        assert_eq!(answered, still(2));
        assert_eq!(answers.take(), Some(still(1)), "the count of that moment");
        let rounds = [
            ("round", 0),
            ("stuck", 0),
            ("round", 4),
            ("round", 24),
            ("returned", 25),
        ];
        assert_eq!(seen, rounds);
        assert_eq!(left, Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_with_nothing_left_is_only_answered() {
        let ops = Ops::new();
        let op = ops.enter().unwrap();
        let answers = Cell::new(None);
        let (seen, _, left) = waited(&ops, 1, |tx| {
            let answers = &answers;
            async move {
                let (asked, answer) = request();
                tx.send(asked).await.unwrap();
                answers.set(Some(answer.await.unwrap()));
                tokio::time::sleep(Duration::from_secs(50)).await;
                drop(op);
            }
        })
        .await;
        assert_eq!(answers.take(), Some(still(1)));
        assert_eq!(seen, [("round", 0), ("stuck", 0), ("returned", 50)]);
        assert_eq!(left, None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_pauses_go_on_once_the_registry_dropped_the_channel() {
        let ops = Ops::new();
        let op = ops.enter().unwrap();
        let (seen, _, left) = waited(&ops, 2, |tx| async move {
            drop(tx);
            tokio::time::sleep(Duration::from_secs(50)).await;
            drop(op);
        })
        .await;
        let rounds = [("round", 0), ("stuck", 0), ("round", 10), ("returned", 50)];
        assert_eq!(seen, rounds);
        assert_eq!(left, None);
    }
}
