//! Tests of `rounds.rs`, on a paused clock with rounds that start no container.
#![allow(clippy::unwrap_used)]

use std::cell::{Cell, RefCell};
use std::sync::Mutex;

use tokio::sync::oneshot;

use super::*;
use crate::session::types::StopReason;

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Rounds a test scripts: each takes so many seconds and leaves its container or not. A round
/// past its script's end finds its container gone at once.
struct Script {
    began: Instant,
    instance: Mutex<Vec<(u64, bool)>>,
    workspace: Mutex<Vec<(u64, bool)>>,
    /// When the work on the instance that is not the stop's ends, from `began`; `None`: there is
    /// none.
    work_ends: Option<Duration>,
    seen: Mutex<Vec<(&'static str, u64)>>,
}

impl Script {
    /// The rounds of each container, in order: the seconds one takes, and whether it leaves the
    /// container.
    fn of(instance: &[(u64, bool)], workspace: &[(u64, bool)]) -> Self {
        let reversed = |rounds: &[(u64, bool)]| Mutex::new(rounds.iter().rev().copied().collect());
        Self {
            began: Instant::now(),
            instance: reversed(instance),
            workspace: reversed(workspace),
            work_ends: None,
            seen: Mutex::default(),
        }
    }

    fn see(&self, what: &'static str) {
        let at = self.began.elapsed().as_secs();
        self.seen.lock().unwrap().push((what, at));
    }

    /// What happened, each with the seconds since the start.
    fn seen(&self) -> Vec<(&'static str, u64)> {
        self.seen.lock().unwrap().clone()
    }

    async fn round(&self, script: &Mutex<Vec<(u64, bool)>>, names: [&'static str; 3]) -> bool {
        let [begins, left, gone] = names;
        self.see(begins);
        let (takes, leaves) = script.lock().unwrap().pop().unwrap_or((0, false));
        if takes > 0 {
            tokio::time::sleep(secs(takes)).await;
        }
        self.see(if leaves { left } else { gone });
        leaves
    }
}

impl Containers for Script {
    /// Whether it waits for work that is not the stop's.
    type Instance = bool;
    type Workspace = ();
    type Done = &'static str;

    async fn instance_round(&self, _: bool) -> Round<bool, ()> {
        let names = ["i", "i left", "i gone"];
        if self.round(&self.instance, names).await {
            let working = |end| self.began.elapsed() < end;
            Round::Left(self.work_ends.is_some_and(working))
        } else {
            Round::Gone(())
        }
    }

    async fn workspace_round(&self, (): ()) -> Round<(), &'static str> {
        let names = ["w", "w left", "w gone"];
        if self.round(&self.workspace, names).await {
            Round::Left(())
        } else {
            Round::Gone("done")
        }
    }

    /// 10 s, 20 s, 30 s, and so on; as the launcher's, never none.
    fn pause(&self, failed: u32) -> Duration {
        secs(10) * failed.max(1)
    }

    fn waits_for_work(left: &bool) -> bool {
        *left
    }

    async fn work_ended(&self) {
        let end = self.work_ends.expect("nothing waits for work");
        tokio::time::sleep_until(self.began + end).await;
    }

    fn waiting_for(&self) -> Vec<String> {
        vec!["c-i".to_owned(), "c-w".to_owned()]
    }
}

/// A stop request, and where its answer comes.
fn request() -> (Message, oneshot::Receiver<StopOutcome>) {
    let (reply, answer) = oneshot::channel();
    (Message::Stop((StopReason::Request, Some(reply))), answer)
}

fn still(n: usize) -> StopOutcome {
    StopOutcome::Failed(format!(
        "{n} operations of session s still running; not confirmed gone: c-i, c-w"
    ))
}

fn left() -> StopOutcome {
    StopOutcome::Failed("session s is still closing; not confirmed gone: c-i, c-w".to_owned())
}

#[test]
fn an_answer_with_no_container_left_says_so() {
    let text = "session s is still closing; its containers are gone";
    assert_eq!(why(0, "s", &[]), text);
}

/// The answer to the stop's first request, `after` seconds, `None` when it was kept for the
/// caller.
type First = Option<(StopOutcome, u64)>;

/// Runs `c`'s rounds with one request at the start and `ops`, beside `meanwhile`, which is given
/// the channel's sender. The first request's answer.
async fn run<M: Future<Output = ()>>(
    c: &Script,
    ops: &Ops,
    has_instance: bool,
    meanwhile: impl FnOnce(mpsc::Sender<Message>) -> M,
) -> First {
    let (tx, mut requests) = mpsc::channel(4);
    let (first, answer) = oneshot::channel();
    let answered = async {
        let answer = answer.await.ok()?;
        Some((answer, c.began.elapsed().as_secs()))
    };
    let ended = async {
        let mut replies = vec![first];
        let rounds = Rounds {
            sid: "s",
            ops,
            in_flight: ops.in_flight(),
            replies: &mut replies,
            requests: &mut requests,
        };
        let done = rounds.run(c, has_instance.then_some(false), (), 0).await;
        assert_eq!(done, "done");
        c.see("end");
        // A reply still held is the caller's: dropping it ends `answered` with `None`.
        drop(replies);
    };
    // Far past every script here: a wait that never ends fails instead of hanging.
    let all = async { tokio::join!(answered, ended, meanwhile(tx)) };
    let (answered, (), ()) = tokio::time::timeout(secs(1_000_000), all).await.unwrap();
    answered
}

/// Holds the channel open and sends nothing.
async fn quiet(tx: mpsc::Sender<Message>) {
    tokio::time::sleep(secs(10_000)).await;
    drop(tx);
}

#[tokio::test(start_paused = true)]
async fn both_first_rounds_begin_at_once_the_instances_first() {
    let c = Script::of(&[(5, false)], &[(3, false)]);
    let first = run(&c, &Ops::new(), true, quiet).await;
    let seen = [("i", 0), ("w", 0), ("w gone", 3), ("i gone", 5), ("end", 5)];
    assert_eq!(c.seen(), seen);
    assert_eq!(first, None, "the reply is kept for the caller");
}

/// A stop nobody asked for (a timeout, a crash) begins its rounds at once too.
#[tokio::test(start_paused = true)]
async fn the_first_rounds_need_no_request() {
    let c = Script::of(&[(1, false)], &[(1, false)]);
    let (_tx, mut requests) = mpsc::channel(1);
    let rounds = Rounds {
        sid: "s",
        ops: &Ops::new(),
        in_flight: 0,
        replies: &mut Vec::new(),
        requests: &mut requests,
    };
    assert_eq!(rounds.run(&c, Some(false), (), 0).await, "done");
    assert_eq!(c.seen(), [("i", 0), ("w", 0), ("i gone", 1), ("w gone", 1)]);
}

/// The answer waits for one full round of each container and not for a later one, begun after
/// its own pause; that one goes on to its end all the same.
#[tokio::test(start_paused = true)]
async fn a_later_round_of_the_other_container_does_not_delay_the_answer() {
    let (later, other) = ([(1, true), (50, false)], [(15, true)]);
    for (instance, workspace, begins, gone) in [
        (&later[..], &other[..], "i", "i gone"),
        (&other[..], &later[..], "w", "w gone"),
    ] {
        let c = Script::of(instance, workspace);
        let first = run(&c, &Ops::new(), true, quiet).await;
        assert_eq!(first, Some((left(), 15)), "{begins}");
        let seen = c.seen();
        let of_it: Vec<_> = seen
            .iter()
            .filter(|(what, _)| [begins, gone].contains(what))
            .copied()
            .collect();
        assert_eq!(of_it, [(begins, 0), (begins, 11), (gone, 61)], "{seen:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn without_an_instance_only_the_workspace_has_rounds() {
    let c = Script::of(&[], &[(1, true), (1, false)]);
    let first = run(&c, &Ops::new(), false, quiet).await;
    let seen = [
        ("w", 0),
        ("w left", 1),
        ("w", 11),
        ("w gone", 12),
        ("end", 12),
    ];
    assert_eq!(c.seen(), seen);
    assert_eq!(first, Some((left(), 1)));
}

/// While the instance's round hangs the workspace gets its next rounds, each after its own
/// pause, and the stop is not answered: the instance's round has not ended.
#[tokio::test(start_paused = true)]
async fn a_hung_instance_holds_back_neither_the_workspaces_rounds_nor_its_pauses() {
    let c = Script::of(&[(1000, false)], &[(1, true), (1, true), (1, false)]);
    let first = run(&c, &Ops::new(), true, quiet).await;
    let seen = [
        ("i", 0),
        ("w", 0),
        ("w left", 1),
        ("w", 11),
        ("w left", 12),
        ("w", 32),
        ("w gone", 33),
        ("i gone", 1000),
        ("end", 1000),
    ];
    assert_eq!(c.seen(), seen);
    assert_eq!(first, None, "both were gone at the end of that round");
}

#[tokio::test(start_paused = true)]
async fn a_hung_workspace_holds_back_neither_the_instances_rounds_nor_its_pauses() {
    let c = Script::of(&[(1, true), (1, false)], &[(1000, false)]);
    let first = run(&c, &Ops::new(), true, quiet).await;
    let seen = [
        ("i", 0),
        ("w", 0),
        ("i left", 1),
        ("i", 11),
        ("i gone", 12),
        ("w gone", 1000),
        ("end", 1000),
    ];
    assert_eq!(c.seen(), seen);
    assert_eq!(first, None);
}

/// A round that ended with someone else's work still running is followed by the next one when
/// that work ends, not at the end of its pause; the round after that one, left with no such
/// work, waits out its pause again.
#[tokio::test(start_paused = true)]
async fn an_instances_pause_ends_with_the_work_it_waits_for() {
    let mut c = Script::of(&[(5, true), (1, true), (1, false)], &[(1, false)]);
    c.work_ends = Some(secs(8));
    let first = run(&c, &Ops::new(), true, quiet).await;
    assert_eq!(first, Some((left(), 5)));
    let begun: Vec<_> = c.seen().into_iter().filter(|s| s.0 == "i").collect();
    assert_eq!(begun, [("i", 0), ("i", 8), ("i", 29)]);
}

/// Never on one container's result alone, whichever fails first.
#[tokio::test(start_paused = true)]
async fn a_request_is_answered_once_both_rounds_have_ended() {
    for (instance, workspace, at) in [
        ((1, true), (50, true), 50),
        ((50, true), (1, true), 50),
        ((1, true), (50, false), 50),
        ((50, false), (1, true), 50),
        ((50, true), (1, false), 50),
        ((1, false), (50, true), 50),
    ] {
        // Three alike, so that a container left once is still there at the answer.
        let c = Script::of(&[instance; 3], &[workspace; 3]);
        let first = run(&c, &Ops::new(), true, quiet).await;
        assert_eq!(first, Some((left(), at)), "{instance:?} {workspace:?}");
    }
}

/// A request while both containers wait out their pauses starts a round of each at once, and
/// is answered when both have ended.
#[tokio::test(start_paused = true)]
async fn a_request_ends_both_pauses() {
    let c = Script::of(&[(1, true), (2, true)], &[(1, true), (4, true)]);
    let answer = RefCell::new(None);
    run(&c, &Ops::new(), true, async |tx| {
        tokio::time::sleep(secs(5)).await;
        let (m, a) = request();
        tx.send(m).await.unwrap();
        *answer.borrow_mut() = Some((a.await.unwrap(), c.began.elapsed().as_secs()));
        quiet(tx).await;
    })
    .await;
    let seen = c.seen();
    assert_eq!(seen[4..6], [("i", 5), ("w", 5)], "{seen:?}");
    assert_eq!(answer.take(), Some((left(), 9)));
    // The pauses start again at the end of those rounds, 20 s each.
    let later: Vec<_> = seen
        .iter()
        .filter(|(what, at)| ["i", "w"].contains(what) && *at > 5)
        .collect();
    assert_eq!(later, [&("i", 27), &("w", 29)], "{seen:?}");
}

/// A request during a round is not answered by that round: the container's next one starts
/// without the pause, and its end answers.
#[tokio::test(start_paused = true)]
async fn a_request_during_a_round_is_answered_by_the_next() {
    let c = Script::of(&[(10, true), (2, true)], &[(1, false)]);
    let answer = RefCell::new(None);
    let first = run(&c, &Ops::new(), true, async |tx| {
        tokio::time::sleep(secs(5)).await;
        let (m, a) = request();
        tx.send(m).await.unwrap();
        *answer.borrow_mut() = Some((a.await.unwrap(), c.began.elapsed().as_secs()));
        quiet(tx).await;
    })
    .await;
    assert_eq!(first, Some((left(), 10)), "the round it asked for");
    assert_eq!(answer.take(), Some((left(), 12)));
    let begun: Vec<_> = c.seen().into_iter().filter(|s| s.0 == "i").collect();
    assert_eq!(begun[..2], [("i", 0), ("i", 10)]);
}

/// Requests queued together share one round of each container.
#[tokio::test(start_paused = true)]
async fn queued_requests_share_their_rounds() {
    let c = Script::of(&[(0, true), (0, true), (0, false)], &[(0, false)]);
    run(&c, &Ops::new(), true, async |tx| {
        tokio::time::sleep(secs(4)).await;
        let (asked, answers): (Vec<_>, Vec<_>) = (0..3).map(|_| request()).unzip();
        for m in asked {
            tx.try_send(m).ok().unwrap();
        }
        for a in answers {
            assert_eq!(a.await.unwrap(), left());
        }
        quiet(tx).await;
    })
    .await;
    let begun: Vec<_> = c.seen().into_iter().filter(|s| s.0 == "i").collect();
    assert_eq!(begun, [("i", 0), ("i", 4), ("i", 24)]);
}

/// A request nobody waits for (its caller sent no reply) still gets its rounds.
#[tokio::test(start_paused = true)]
async fn a_request_without_a_reply_starts_a_round() {
    let c = Script::of(&[(0, true)], &[(0, false)]);
    run(&c, &Ops::new(), true, async |tx| {
        tokio::time::sleep(secs(4)).await;
        let m = Message::Stop((StopReason::Request, None));
        tx.send(m).await.ok().unwrap();
        quiet(tx).await;
    })
    .await;
    assert_eq!(c.seen()[4..], [("i", 4), ("i gone", 4), ("end", 4)]);
}

/// An operation past the drain: the instance goes, the workspace waits for the operation, and
/// the answer names the operations and comes once the instance is gone.
#[tokio::test(start_paused = true)]
async fn an_operation_past_the_drain_holds_back_the_workspace_alone() {
    let ops = Ops::new();
    let op = ops.enter().unwrap();
    let c = Script::of(&[(3, false)], &[(1, false)]);
    let first = run(&c, &ops, true, async |tx| {
        tokio::time::sleep(secs(100)).await;
        drop(op);
        quiet(tx).await;
    })
    .await;
    let seen = [
        ("i", 0),
        ("i gone", 3),
        ("w", 100),
        ("w gone", 101),
        ("end", 101),
    ];
    assert_eq!(c.seen(), seen);
    assert_eq!(first, Some((still(1), 3)));
}

/// An instance left by its round gets its next ones while the operation runs.
#[tokio::test(start_paused = true)]
async fn an_instance_is_tried_again_while_an_operation_runs() {
    let ops = Ops::new();
    let op = ops.enter().unwrap();
    let c = Script::of(&[(0, true), (0, true), (0, false)], &[]);
    let first = run(&c, &ops, true, async |tx| {
        tokio::time::sleep(secs(100)).await;
        drop(op);
        quiet(tx).await;
    })
    .await;
    let seen = c.seen();
    let begun: Vec<_> = seen.iter().filter(|s| s.0.len() == 1).copied().collect();
    assert_eq!(begun, [("i", 0), ("i", 10), ("i", 30), ("w", 100)]);
    assert_eq!(first, Some((still(1), 0)));
}

/// An operation that ended during the instance's first round holds nothing back: the stop is not
/// answered `Failed` for it.
#[tokio::test(start_paused = true)]
async fn an_operation_that_ends_during_the_instances_round_fails_no_stop() {
    let ops = Ops::new();
    let op = ops.enter().unwrap();
    let c = Script::of(&[(5, false)], &[(1, false)]);
    let first = run(&c, &ops, true, async |tx| {
        tokio::time::sleep(secs(2)).await;
        drop(op);
        quiet(tx).await;
    })
    .await;
    assert_eq!(first, None);
    assert_eq!(c.seen()[1..3], [("w", 2), ("w gone", 3)]);
}

/// With no instance the drain's count stands: a stop that ran past the drain says so at once,
/// although the operation has ended since (RT-AG-15, RT-DRV-03).
#[tokio::test(start_paused = true)]
async fn without_an_instance_the_drains_count_is_answered() {
    let c = Script::of(&[], &[]);
    let (_tx, mut requests) = mpsc::channel(1);
    let (reply, answer) = oneshot::channel();
    let rounds = Rounds {
        sid: "s",
        ops: &Ops::new(),
        in_flight: 1,
        replies: &mut vec![reply],
        requests: &mut requests,
    };
    assert_eq!(rounds.run(&c, None, (), 0).await, "done");
    assert_eq!(answer.await.unwrap(), still(1));
    assert_eq!(c.seen(), [("w", 0), ("w gone", 0)]);
}

/// A request while operations run, with the instance gone, is answered at once with the count of
/// that moment.
#[tokio::test(start_paused = true)]
async fn a_request_while_operations_run_is_answered_with_their_count() {
    let ops = Ops::new();
    let (a, b) = (ops.enter().unwrap(), ops.enter().unwrap());
    let c = Script::of(&[], &[]);
    let answered = Cell::new(false);
    let first = run(&c, &ops, true, async |tx| {
        tokio::time::sleep(secs(4)).await;
        drop(a);
        let (m, answer) = request();
        tx.send(m).await.unwrap();
        assert_eq!(answer.await.unwrap(), still(1));
        assert_eq!(c.began.elapsed().as_secs(), 4);
        answered.set(true);
        drop(b);
        quiet(tx).await;
    })
    .await;
    assert!(answered.get());
    assert_eq!(first, Some((still(2), 0)));
}

/// Operations that only wait for an entry of theirs hold no round of the workspace, whose first
/// begins once the last one with an effect is inside its entry too. The answer names them all.
#[tokio::test(start_paused = true)]
async fn an_operation_that_only_waits_for_its_entry_holds_no_round() {
    let ops = Ops::new();
    let (a, b) = (ops.enter().unwrap(), ops.enter().unwrap());
    let _waits = a.recording();
    let c = Script::of(&[], &[(1, false)]);
    let first = run(&c, &ops, false, async |tx| {
        tokio::time::sleep(secs(4)).await;
        let _waits = b.recording();
        quiet(tx).await;
    })
    .await;
    assert_eq!(first, Some((still(2), 0)));
    assert_eq!(c.seen(), [("w", 4), ("w gone", 5), ("end", 5)]);
}

/// A workspace whose first round was another's (a failed start's) begins with that round's
/// pause; a request ends it.
#[tokio::test(start_paused = true)]
async fn a_workspace_that_failed_before_begins_with_its_pause() {
    for asked in [false, true] {
        let c = Script::of(&[], &[(0, true), (0, false)]);
        let (tx, mut requests) = mpsc::channel(1);
        let mut replies = Vec::new();
        let rounds = Rounds {
            sid: "s",
            ops: &Ops::new(),
            in_flight: 0,
            replies: &mut replies,
            requests: &mut requests,
        };
        let asks = async {
            tokio::time::sleep(secs(3)).await;
            if asked {
                let (m, answer) = request();
                tx.send(m).await.unwrap();
                assert_eq!(answer.await.unwrap(), left());
            }
        };
        let (done, ()) = tokio::join!(rounds.run(&c, None, (), 2), asks);
        assert_eq!(done, "done");
        let begun: Vec<_> = c.seen().into_iter().filter(|s| s.0 == "w").collect();
        // Two rounds failed before: a pause of 20 s, then one of 30 s.
        let at = if asked { 3 } else { 20 };
        assert_eq!(begun, [("w", at), ("w", at + 30)]);
    }
}

/// A request that comes while the last round ends well is kept for the caller, who answers it
/// `Stopped`.
#[tokio::test(start_paused = true)]
async fn a_request_open_at_the_end_is_kept_for_the_caller() {
    let c = Script::of(&[(5, false)], &[(5, false)]);
    let (tx, mut requests) = mpsc::channel(4);
    let mut replies = Vec::new();
    let rounds = Rounds {
        sid: "s",
        ops: &Ops::new(),
        in_flight: 0,
        replies: &mut replies,
        requests: &mut requests,
    };
    let (m, mut answer) = request();
    let (done, ()) = tokio::join!(rounds.run(&c, Some(false), (), 0), async {
        tokio::time::sleep(secs(1)).await;
        tx.send(m).await.unwrap();
    });
    assert_eq!(done, "done");
    assert_eq!(replies.len(), 1);
    assert!(answer.try_recv().is_err(), "not answered here");
}

#[tokio::test(start_paused = true)]
async fn the_pauses_go_on_once_the_registry_dropped_the_channel() {
    let c = Script::of(&[(0, true), (0, false)], &[(0, true), (0, false)]);
    run(&c, &Ops::new(), true, async |tx| drop(tx)).await;
    let seen = c.seen();
    assert_eq!(seen[4..6], [("i", 10), ("i gone", 10)], "{seen:?}");
    assert_eq!(seen[6..], [("w", 10), ("w gone", 10), ("end", 10)]);
}

/// The last read of the channel waits for a sender that has its place in it.
#[tokio::test(start_paused = true)]
async fn the_last_requests_include_one_on_its_way() {
    let (tx, mut requests) = mpsc::channel(4);
    let place = tx.reserve().await.unwrap();
    let (queued, _a) = request();
    tx.try_send(queued).ok().unwrap();
    let (late, _b) = request();
    let mut replies = Vec::new();
    tokio::join!(last_requests(&mut requests, &mut replies), async {
        tokio::time::sleep(secs(1)).await;
        place.send(late);
    });
    assert_eq!(replies.len(), 2);
    assert!(tx.try_send(request().0).is_err(), "the channel is closed");
}
