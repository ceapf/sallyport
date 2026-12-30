#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Mutex as StdMutex;
use std::sync::atomic::Ordering::SeqCst;

use sally_core::manifest::{
    Approvals, ApproveGlobs, BuiltinTool, FetchWrites, MountMode, ShellPolicy,
};

use super::super::action::{Action, Payload, Target};
use super::super::policy::MountRule;
use super::super::render;
use super::*;
use crate::rpc::record::escape;
use crate::rpc::testkit::{Sink, WAIT, joined, mac, recorder};
use sally_core::audit::{NewEntry, Piece};

/// Records what an approver is told.
#[derive(Default)]
pub(crate) struct Fake {
    /// No client watches: `attached` answers false.
    pub detached: std::sync::atomic::AtomicBool,
    pub requested: StdMutex<Vec<Prompt>>,
    pub floods: StdMutex<Vec<String>>,
    pub closed: StdMutex<Vec<String>>,
}

/// Decides `id` as a client shown the prompt in full would: with the prompt's own digest and
/// `full_shown` (an id that is not waiting gets an empty digest, and so its own refusal).
pub(crate) async fn decide(
    desk: &Desk,
    id: &str,
    d: Decision,
    client: Client,
) -> Result<(), DecideError> {
    let digest = desk
        .list()
        .iter()
        .find(|p| p.id == id)
        .map(|p| p.digest.clone())
        .unwrap_or_default();
    let seen = Seen {
        digest: &digest,
        full_shown: true,
    };
    desk.decide(id, d, client, seen).await
}

impl Approver for Fake {
    fn attached(&self) -> bool {
        !self.detached.load(SeqCst)
    }
    fn requested(&self, p: &Prompt) {
        self.requested.lock().unwrap().push(p.clone());
    }
    fn flood(&self, s: &str) {
        self.floods.lock().unwrap().push(s.to_owned());
    }
    fn closed(&self, id: &str) {
        self.closed.lock().unwrap().push(id.to_owned());
    }
}

const ME: Client = Client { uid: 1000, pid: 42 };

fn policy() -> Policy {
    Policy {
        builtin: vec![BuiltinTool::Shell, BuiltinTool::FsWrite, BuiltinTool::Fetch],
        shell: ShellPolicy::Approve,
        destructive_requires_approval: true,
        fetch_writes: FetchWrites::Approve,
        mounts: vec![MountRule {
            guest: "/workspace/ro".to_owned(),
            mode: MountMode::Ro,
            approve: ApproveGlobs::not_applicable(),
        }],
        mcp: vec![],
    }
}

struct Fx {
    gate: Gate,
    desk: Desk,
    sink: Arc<Sink>,
    fake: Arc<Fake>,
    /// The session's audit handle, which the session's stop seals.
    rec: crate::rpc::record::Recorder,
    crashes: StdMutex<crate::daemon::crash::CrashReceiver>,
}

fn fx(max_pending: usize) -> Fx {
    fx_with(max_pending, true)
}

fn fx_with(max_pending: usize, approver: bool) -> Fx {
    fx_on(max_pending, approver, recorder("s-1"))
}

/// [`fx_with`], on the audit handle `rec`, which writes to `sink`.
fn fx_on(
    max_pending: usize,
    approver: bool,
    (sink, rec): (Arc<Sink>, crate::rpc::record::Recorder),
) -> Fx {
    let fake = Arc::new(Fake::default());
    let limits = Limits {
        timeout: Duration::from_secs(300),
        max_pending,
    };
    let a = approver.then(|| Arc::clone(&fake) as Arc<dyn Approver>);
    let (crash, crashes) = CrashReporter::channel();
    let (id, key) = ("s-1".to_owned(), ActionKey::fresh().unwrap());
    let (gate, desk) = new(id, key, policy(), limits, rec.clone(), a, crash);
    Fx {
        gate,
        desk,
        sink,
        fake,
        rec,
        crashes: StdMutex::new(crashes),
    }
}

/// From now on the approver panics when it is told that a prompt left the queue: its `closed`
/// unwraps this lock.
fn poison_the_approver(f: &Fx) {
    let fake = Arc::clone(&f.fake);
    let poisoner = std::thread::spawn(move || {
        let _held = fake.closed.lock();
        panic!("poison the approver");
    });
    assert!(poisoner.join().is_err());
}

/// Writes the session's last entry, as the session's stop does.
async fn seal(f: &Fx, bound: Duration) -> crate::rpc::record::Sealed {
    let last = f.rec.entry(Actor::Sallyd, "session.stop", None);
    f.rec.seal(last, bound).await
}

fn shell(call: u64, argv: &[&str]) -> Bound {
    Bound {
        session: "s-1".to_owned(),
        call,
        action: Action::Shell {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            cwd: "/workspace/p".to_owned(),
        },
    }
}

fn get(call: u64) -> Bound {
    Bound {
        session: "s-1".to_owned(),
        call,
        action: Action::Fetch {
            method: "GET".to_owned(),
            credentials: vec![],
            url: "https://h/".to_owned(),
            headers: vec![],
            body: Payload::new(vec![]),
        },
    }
}

/// The keyed digest `f`'s session shows and logs for `b`.
fn mac_of(f: &Fx, b: &Bound) -> String {
    f.gate.key().mac(b).as_str().to_owned()
}

/// Queues `b` as [`Gate::admit`] does, before its entry is written and its prompt shown.
fn queued(f: &Fx, b: &Bound) -> Result<(String, oneshot::Receiver<Answer>), NotQueued> {
    let mac = f.gate.key().mac(b);
    let fields = Fields::of(&f.rec, b, &mac);
    f.gate.inner.queue(b, &mac, fields, None, vec![])
}

/// Polls until `cond` holds (paused time moves 1 ms per poll).
async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..2000 {
        if cond() {
            return;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("never: {what}");
}

/// Starts an ask in its own task and waits until its prompt is shown.
async fn asking(f: &Fx, b: Bound) -> (String, tokio::task::JoinHandle<Result<Ticket, Refusal>>) {
    let before = f.fake.requested.lock().unwrap().len();
    let gate = f.gate.clone();
    let h = tokio::spawn(async move { gate.admit(b, None, None).await });
    until("prompt shown", || {
        f.fake.requested.lock().unwrap().len() > before
    })
    .await;
    let id = f.fake.requested.lock().unwrap()[before].id.clone();
    (id, h)
}

fn count(sink: &Sink, event: &str) -> usize {
    sink.events().iter().filter(|e| *e == event).count()
}

#[tokio::test]
async fn an_action_that_needs_no_approval_gets_a_ticket_without_a_prompt() {
    let f = fx(5);
    assert_eq!(f.gate.session(), "s-1");
    let t = f.gate.admit(get(1), None, None).await.unwrap();
    assert_eq!(t.bound(), &get(1));
    assert_eq!(t.action(), &get(1).action);
    assert_eq!(t.approval(), None);
    assert!(f.fake.requested.lock().unwrap().is_empty());
    assert!(f.sink.rows().is_empty());
}

#[tokio::test]
async fn a_policy_denial_is_audited_before_it_is_returned() {
    let f = fx(5);
    let b = Bound {
        session: "s-1".to_owned(),
        call: 2,
        action: Action::FsWrite {
            target: Target {
                mount: "/workspace/ro".to_owned(),
                rel: "a".to_owned(),
                host: "/h/a".to_owned(),
            },
            content: Payload::new(b"x".to_vec()),
        },
    };
    let r = f.gate.admit(b.clone(), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("read-only")));
    let args = f.sink.last("tool.deny");
    assert_eq!(args["code"], "read-only");
    assert_eq!(args["call"], 2);
    assert_eq!(args["tool"], "fs_write");
    assert_eq!(args["action_mac"], mac_of(&f, &b));
    f.sink.set_failing(true);
    assert_eq!(f.gate.admit(b, None, None).await, Err(Refusal::Unrecorded));
}

#[tokio::test]
async fn with_no_approver_every_prompt_is_denied_and_audited() {
    let f = fx_with(5, false);
    let r = f.gate.admit(shell(1, &["ls"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("no-approver")));
    assert_eq!(f.sink.last("approval.deny")["reason"], "no-approver");
    assert!(f.desk.list().is_empty());
}

/// An approver with no client attached is no approver: the prompt is denied
/// `no-approver`, audited, at the same place in the check order; attached again, it asks.
#[tokio::test]
async fn an_approver_with_no_client_attached_denies_no_approver() {
    let f = fx(5);
    f.fake.detached.store(true, SeqCst);
    let r = f.gate.admit(shell(1, &["ls"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("no-approver")));
    assert_eq!(f.sink.last("approval.deny")["reason"], "no-approver");
    assert!(f.fake.requested.lock().unwrap().is_empty());
    f.fake.detached.store(false, SeqCst);
    let (id, h) = asking(&f, shell(2, &["ls"])).await;
    decide(&f.desk, &id, Decision::Deny, ME).await.unwrap();
    assert!(joined(h).await.is_err());
}

fn seen(digest: &str, full_shown: bool) -> Seen<'_> {
    Seen { digest, full_shown }
}

/// RT-AG-20: an approval binds the digest the client was shown: a mismatch is refused and
/// audited, the prompt stays pending, and a later approve with the right digest runs it (the
/// in-test control). A deny needs only the id.
#[tokio::test]
async fn rt_ag_20_an_approve_with_another_digest_is_refused_and_leaves_the_prompt() {
    let f = fx(5);
    let b = shell(1, &["touch", "/workspace/x"]);
    let (id, h) = asking(&f, b.clone()).await;
    let wrong = f
        .desk
        .decide(
            &id,
            Decision::Approve,
            ME,
            seen("0".repeat(64).as_str(), true),
        )
        .await;
    assert_eq!(wrong, Err(DecideError::DigestMismatch));
    let last = f.sink.rows().pop().unwrap();
    assert_eq!(
        (last.event.as_str(), last.decision.as_deref()),
        ("approval.decide", Some("refuse"))
    );
    assert_eq!(last.args["reason"], "digest-mismatch");
    assert_eq!(last.args["id"], id.as_str());
    assert_eq!(last.args["client"], json!({"uid": 1000, "pid": 42}));
    assert_eq!(f.desk.list().len(), 1, "still pending");
    let digest = mac_of(&f, &b);
    let right = f
        .desk
        .decide(&id, Decision::Approve, ME, seen(&digest, false))
        .await;
    assert_eq!(right, Ok(()), "control: the digest shown approves");
    assert_eq!(
        joined(h).await.map(|t| t.bound().clone()),
        Ok(b),
        "control: the approved call gets its ticket"
    );
    // A deny with a wrong digest still denies.
    let (id, h) = asking(&f, shell(2, &["ls"])).await;
    f.desk
        .decide(&id, Decision::Deny, ME, seen("x", false))
        .await
        .unwrap();
    assert_eq!(joined(h).await, Err(Refusal::Denied("denied")));
}

/// RT-AG-20: a cut prompt is approved only after its full text was shown: without `full_shown`
/// the approve is refused, recorded with the id and the client, and the prompt stays; with it
/// (the in-test control) it is approved and the entry records `full_shown`. A deny never needs
/// it.
#[tokio::test]
async fn rt_ag_20_a_cut_prompt_is_approved_only_after_its_full_text_was_shown() {
    let f = fx(5);
    let long = unrun(render::ACTION_CHARS);
    let b = shell(1, &["echo", &long]);
    let (id, h) = asking(&f, b.clone()).await;
    assert!(f.desk.list()[0].truncated);
    let digest = mac_of(&f, &b);
    let r = f
        .desk
        .decide(&id, Decision::Approve, ME, seen(&digest, false))
        .await;
    assert_eq!(r, Err(DecideError::FullTextNotShown));
    assert_refused_unshown(&f, &id);
    assert_eq!(f.desk.list().len(), 1, "still pending");
    let shown = f
        .desk
        .decide(&id, Decision::Approve, ME, seen(&digest, true))
        .await;
    assert_eq!(shown, Ok(()), "control: the full text shown approves");
    assert!(
        joined(h).await.is_ok(),
        "control: the approved call gets its ticket"
    );
    assert_eq!(f.sink.last("approval.decide")["full_shown"], true);
    // An approve of a whole prompt records no claim.
    let (id, h) = asking(&f, shell(2, &["ls"])).await;
    decide(&f.desk, &id, Decision::Approve, ME).await.unwrap();
    assert!(joined(h).await.is_ok());
    assert!(f.sink.last("approval.decide").get("full_shown").is_none());
    // A cut prompt is denied without the claim.
    let (id, h) = asking(&f, shell(3, &["echo", &long])).await;
    f.desk
        .decide(&id, Decision::Deny, ME, seen("", false))
        .await
        .unwrap();
    assert!(joined(h).await.is_err());
}

/// The last entry is the refusal of prompt `id`'s approve whose full text was not shown, with the
/// client that sent it.
fn assert_refused_unshown(f: &Fx, id: &str) {
    let last = f.sink.rows().pop().unwrap();
    assert_eq!(
        (last.event.as_str(), last.decision.as_deref()),
        ("approval.decide", Some("refuse"))
    );
    assert_eq!(
        last.args,
        json!({"id": id, "reason": "full-text-not-shown", "client": {"uid": 1000, "pid": 42}})
    );
}

/// RT-AG-20: a full text over the wire cap is never sent, so the prompt cannot be approved at
/// all, which is recorded with the id and the client; it can only be denied. Control: return
/// value, by `rt_ag_20_a_cut_prompt_is_approved_only_after_its_full_text_was_shown` (same
/// fixture, same `seen(&digest, true)`; only the length differs).
#[tokio::test]
async fn rt_ag_20_a_prompt_whose_full_text_is_over_the_wire_cap_is_deny_only() {
    let f = fx(5);
    let huge = unrun(render::FULL_WIRE_BYTES);
    let b = shell(1, &["echo", &huge]);
    let (id, h) = asking(&f, b.clone()).await;
    assert!(f.desk.list()[0].full_on_wire().is_none());
    let digest = mac_of(&f, &b);
    let r = f
        .desk
        .decide(&id, Decision::Approve, ME, seen(&digest, true))
        .await;
    assert_eq!(r, Err(DecideError::FullTextNotShown));
    assert_refused_unshown(&f, &id);
    assert_eq!(f.desk.list().len(), 1);
    decide(&f.desk, &id, Decision::Deny, ME).await.unwrap();
    assert!(joined(h).await.is_err());
}

#[tokio::test]
async fn approve_once_runs_the_askers_own_copy_and_the_id_is_single_use() {
    let f = fx(5);
    let b = shell(1, &["touch", "/workspace/x"]);
    let (id, h) = asking(&f, b.clone()).await;
    // The entry precedes the prompt; the prompt binds the digest.
    let pending = f.sink.last("tool.pending");
    assert_eq!(pending["id"], id.as_str());
    assert_eq!(pending["action_mac"], mac_of(&f, &b));
    let listed = f.desk.list();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].digest, mac_of(&f, &b));
    decide(&f.desk, &id, Decision::Approve, ME).await.unwrap();
    let t = joined(h).await.unwrap();
    assert_eq!(t.bound(), &b);
    assert_eq!(t.approval(), Some(id.as_str()));
    let d = f.sink.last("approval.decide");
    assert_eq!(d["id"], id.as_str());
    assert_eq!(d["client"], json!({"uid": 1000, "pid": 42}));
    assert_eq!(d["action_mac"], mac_of(&f, &b));
    // Replay: the id is gone, and the refusal is audited.
    let again = decide(&f.desk, &id, Decision::Approve, ME).await;
    assert_eq!(again, Err(DecideError::UnknownId));
    let last = f.sink.rows().pop().unwrap();
    assert_eq!(
        (last.event.as_str(), last.decision.as_deref()),
        ("approval.decide", Some("refuse"))
    );
    assert_eq!(last.args["reason"], "unknown-id");
    assert!(f.desk.list().is_empty());
    assert_eq!(f.fake.closed.lock().unwrap().as_slice(), [id]);
}

#[tokio::test]
async fn two_decisions_at_once_on_one_id_take_it_once() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(1, &["ls"])).await;
    let (a, b) = tokio::join!(
        decide(&f.desk, &id, Decision::Approve, ME),
        decide(&f.desk, &id, Decision::Approve, ME)
    );
    let oks = [a, b].iter().filter(|r| r.is_ok()).count();
    assert_eq!(oks, 1);
    assert!([a, b].contains(&Err(DecideError::UnknownId)));
    assert!(joined(h).await.is_ok());
    let approvals = f
        .sink
        .rows()
        .into_iter()
        .filter(|r| r.decision.as_deref() == Some("approve"))
        .count();
    assert_eq!(approvals, 1);
}

#[tokio::test]
async fn an_identical_later_call_asks_again_under_a_new_id() {
    let f = fx(5);
    let (first, h) = asking(&f, shell(1, &["ls"])).await;
    decide(&f.desk, &first, Decision::Approve, ME)
        .await
        .unwrap();
    joined(h).await.unwrap();
    let (second, h) = asking(&f, shell(2, &["ls"])).await;
    assert_ne!(first, second);
    decide(&f.desk, &second, Decision::Deny, ME).await.unwrap();
    assert_eq!(joined(h).await, Err(Refusal::Denied("denied")));
    assert_eq!(f.sink.last("approval.decide")["id"], second.as_str());
}

#[tokio::test]
async fn ids_are_128_bit_hex_and_unique() {
    let ids: std::collections::HashSet<String> = (0..64).map(|_| new_id().unwrap()).collect();
    assert_eq!(ids.len(), 64);
    for id in ids {
        let hex = id.strip_prefix("ap-").unwrap();
        assert_eq!(hex.len(), 32);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}

#[test]
fn an_id_is_retried_while_interrupted_and_refused_on_a_short_or_failed_fill() {
    use rustix::io::Errno;
    let mut tries = 0;
    let id = id_from(|b| {
        tries += 1;
        if tries < ID_ATTEMPTS {
            return Err(Errno::INTR);
        }
        b.fill(0xab);
        Ok(b.len())
    });
    assert_eq!(id, Some(format!("ap-{}", "ab".repeat(16))));
    assert_eq!(id_from(|_| Err(Errno::INTR)), None);
    assert_eq!(id_from(|_| Ok(15)), None);
    assert_eq!(id_from(|_| Err(Errno::NOSYS)), None);
}

#[tokio::test(start_paused = true)]
async fn a_prompt_nobody_answers_expires_as_a_denial() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(1, &["ls"])).await;
    tokio::time::advance(Duration::from_secs(290)).await;
    assert_eq!(f.desk.list().len(), 1);
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(joined(h).await, Err(Refusal::Denied("timeout")));
    let e = f.sink.last("approval.expire");
    assert_eq!(e["id"], id.as_str());
    assert_eq!(e["reason"], "timeout");
    assert_eq!(
        decide(&f.desk, &id, Decision::Approve, ME).await,
        Err(DecideError::UnknownId)
    );
    assert!(f.fake.closed.lock().unwrap().contains(&id));
}

#[tokio::test(start_paused = true)]
async fn an_expiry_that_cannot_be_written_is_unrecorded() {
    let f = fx(5);
    let (_, h) = asking(&f, shell(1, &["ls"])).await;
    f.sink.set_failing(true);
    tokio::time::advance(Duration::from_secs(300)).await;
    assert_eq!(joined(h).await, Err(Refusal::Unrecorded));
}

#[tokio::test]
async fn a_failed_pending_entry_shows_nothing_and_runs_nothing() {
    let f = fx(5);
    f.sink.set_failing(true);
    // Bounded: if the failed entry were taken as written, the prompt would wait for a decision.
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        f.gate.admit(shell(1, &["ls"]), None, None),
    )
    .await
    .expect("the admission waited: the failed pending entry was taken as written");
    assert_eq!(r, Err(Refusal::Unrecorded));
    assert!(f.fake.requested.lock().unwrap().is_empty());
    // The approver was never shown it, so it is not told it closed.
    assert!(f.fake.closed.lock().unwrap().is_empty());
    assert!(f.desk.list().is_empty());
}

#[tokio::test]
async fn an_approval_that_cannot_be_written_is_not_given() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(1, &["ls"])).await;
    f.sink.set_failing(true);
    let r = decide(&f.desk, &id, Decision::Approve, ME).await;
    assert_eq!(r, Err(DecideError::Unrecorded));
    assert_eq!(joined(h).await, Err(Refusal::Unrecorded));
    // And an unknown id whose refusal cannot be written says so.
    assert_eq!(
        decide(&f.desk, "ap-x", Decision::Deny, ME).await,
        Err(DecideError::Unrecorded)
    );
}

#[tokio::test]
async fn a_decision_whose_caller_is_dropped_still_completes() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(1, &["ls"])).await;
    // The decision's entry cannot be written yet, so the caller is still waiting when dropped.
    let held = f.sink.held();
    let desk = f.desk.clone();
    let d = id.clone();
    let caller = tokio::spawn(async move { decide(&desk, &d, Decision::Deny, ME).await });
    until("prompt taken", || f.desk.list().is_empty()).await;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    drop(held);
    assert_eq!(joined(h).await, Err(Refusal::Denied("denied")));
    assert_eq!(f.sink.last("approval.decide")["id"], id.as_str());
    assert!(f.fake.closed.lock().unwrap().contains(&id));
}

/// From a security review: a withdraw that arrives once a decision has taken the prompt, while
/// its `approval.decide` is still being written, is recorded and wins over the approval: the
/// asker is denied `withdrawn`, no ticket is issued, the deciding client is told `Withdrawn`, and
/// no cause is kept for the call. Control: an approve nothing overtook is told `Ok`, and its asker
/// gets its ticket (`an_approve_being_written_at_the_seal_lands_before_session_stop`).
#[tokio::test]
async fn a_withdraw_while_an_approval_is_written_is_recorded_and_denies() {
    let f = fx(5);
    let call = f.gate.begin();
    let (id, h) = asking(&f, shell(call, &["ls"])).await;
    let (held, approve) = deciding_held(&f, &id, Decision::Approve).await;
    f.gate.withdraw(call, Withdraw::Cancel).await;
    // A second cause changes nothing: the first is the one recorded.
    f.gate.withdraw(call, Withdraw::Closed).await;
    drop(held);
    assert_eq!(joined(approve).await, Err(DecideError::Withdrawn));
    assert_eq!(joined(h).await, Err(Refusal::Denied("withdrawn")));
    let w = f.sink.last("approval.withdraw");
    assert_eq!(
        (w["id"].as_str(), w["call"].as_u64(), w["reason"].as_str()),
        (Some(id.as_str()), Some(call), Some("cancel"))
    );
    assert!(f.sink.rows().last().unwrap().debug.contains("Harness"));
    assert_eq!(f.sink.last("approval.decide")["risk_tags"], json!([]));
    let events = f.sink.events();
    assert_eq!(events.last().map(String::as_str), Some("approval.withdraw"));
    assert_eq!(f.sink.last("approval.decide")["id"], id.as_str());
    assert_eq!(f.gate.kept(), (0, 0), "nothing kept for the answered call");
    // A later withdraw (the call is running) keeps nothing either.
    f.gate.withdraw(call, Withdraw::Closed).await;
    assert_eq!(f.gate.kept(), (0, 0));
    assert_eq!(count(&f.sink, "approval.withdraw"), 1);
    f.gate.forget(call);
}

/// Starts `d` on the shown prompt `id` with every append held, and waits until it took it.
async fn deciding_held(
    f: &Fx,
    id: &str,
    d: Decision,
) -> (
    crate::rpc::testkit::Held,
    tokio::task::JoinHandle<Result<(), DecideError>>,
) {
    let held = f.sink.held();
    let desk = f.desk.clone();
    let id = id.to_owned();
    let h = tokio::spawn(async move { decide(&desk, &id, d, ME).await });
    until("prompt taken", || f.desk.list().is_empty()).await;
    (held, h)
}

/// A withdraw that reaches a deny being written is recorded too, and its asker is answered
/// `withdrawn`, as after any decision.
#[tokio::test]
async fn a_withdraw_while_a_deny_is_written_is_recorded_and_answers_withdrawn() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(4, &["ls"])).await;
    let (held, deny) = deciding_held(&f, &id, Decision::Deny).await;
    f.gate.withdraw(4, Withdraw::Closed).await;
    drop(held);
    assert_eq!(joined(deny).await, Ok(()));
    assert_eq!(joined(h).await, Err(Refusal::Denied("withdrawn")));
    let rows = f.sink.rows();
    let tail: Vec<_> = rows
        .iter()
        .rev()
        .take(2)
        .map(|r| {
            (
                r.event.as_str(),
                r.decision.as_deref(),
                r.args["id"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        tail,
        [
            ("approval.withdraw", Some("deny"), Some(id.as_str())),
            ("approval.decide", Some("deny"), Some(id.as_str())),
        ]
    );
    assert_eq!(f.sink.last("approval.withdraw")["reason"], "closed");
}

/// A prompt a `deny_all_session` takes with another one is reached by a withdraw as well: its
/// `via` entry, then its withdraw; its asker gets `withdrawn`, the asked one `denied`.
#[tokio::test]
async fn a_withdraw_reaching_a_prompt_denied_via_another_is_recorded() {
    let f = fx(5);
    let (a, ha) = asking(&f, shell(1, &["a"])).await;
    let (b, hb) = asking(&f, shell(2, &["b"])).await;
    let (held, all) = deciding_held(&f, &a, Decision::DenyAllSession).await;
    f.gate.withdraw(2, Withdraw::Cancel).await;
    drop(held);
    assert_eq!(joined(all).await, Ok(()));
    assert_eq!(joined(ha).await, Err(Refusal::Denied("denied")));
    assert_eq!(joined(hb).await, Err(Refusal::Denied("withdrawn")));
    let w = f.sink.last("approval.withdraw");
    assert_eq!(
        (w["id"].as_str(), w["call"].as_u64()),
        (Some(b.as_str()), Some(2))
    );
    assert_eq!(f.sink.last("approval.decide")["via"], a.as_str());
    assert_eq!(count(&f.sink, "approval.withdraw"), 1);
}

/// A withdraw whose entry cannot be written after the decision's leaves the asker and the
/// decider `Unrecorded`: no ticket.
#[tokio::test]
async fn a_withdraw_after_a_decision_that_cannot_be_written_is_unrecorded() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(3, &["ls"])).await;
    let (held, approve) = deciding_held(&f, &id, Decision::Approve).await;
    f.gate.withdraw(3, Withdraw::Cancel).await;
    // The decision's entry is written; every later one fails.
    f.sink.fail_from.store(f.sink.rows().len() + 1, SeqCst);
    drop(held);
    assert_eq!(joined(approve).await, Err(DecideError::Unrecorded));
    assert_eq!(joined(h).await, Err(Refusal::Unrecorded));
    assert_eq!(f.sink.last("approval.decide")["id"], id.as_str());
    assert_eq!(count(&f.sink, "approval.withdraw"), 0);
}

/// A decision whose own entry cannot be written, with a withdraw marked on its call, writes no
/// withdraw: the decider and the asker are both `Unrecorded`, and nothing is kept for the call.
#[tokio::test]
async fn a_failed_decision_with_a_withdraw_marked_writes_no_withdraw() {
    let f = fx(5);
    let call = f.gate.begin();
    let (id, h) = asking(&f, shell(call, &["ls"])).await;
    let (held, approve) = deciding_held(&f, &id, Decision::Approve).await;
    f.gate.withdraw(call, Withdraw::Cancel).await;
    f.sink.set_failing(true);
    drop(held);
    assert_eq!(joined(approve).await, Err(DecideError::Unrecorded));
    assert_eq!(joined(h).await, Err(Refusal::Unrecorded));
    assert_eq!(count(&f.sink, "approval.withdraw"), 0);
    assert_eq!(count(&f.sink, "approval.decide"), 0);
    assert_eq!(f.gate.kept(), (0, 0));
}

/// A call ended while its decision is still written leaves nothing kept, even with a cause
/// marked on it; the decision then answers as usual.
#[tokio::test]
async fn forgetting_a_call_whose_decision_is_written_keeps_nothing() {
    let f = fx(5);
    let call = f.gate.begin();
    let (id, h) = asking(&f, shell(call, &["ls"])).await;
    let (held, approve) = deciding_held(&f, &id, Decision::Deny).await;
    f.gate.withdraw(call, Withdraw::Cancel).await;
    assert_eq!(
        f.gate.kept(),
        (1, 1),
        "the cause is marked on the taken call"
    );
    f.gate.forget(call);
    assert_eq!(f.gate.kept(), (0, 0), "the forgotten call is still kept");
    drop(held);
    assert_eq!(joined(approve).await, Ok(()));
    assert_eq!(joined(h).await, Err(Refusal::Denied("denied")));
    assert_eq!(count(&f.sink, "approval.withdraw"), 0);
}

/// A cancel that reached a decision first keeps its cause when the session's stop comes after
/// it: the withdraw records `cancel`.
#[tokio::test]
async fn a_cancel_before_the_stop_keeps_its_cause_on_a_decision_in_flight() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(6, &["ls"])).await;
    let (held, approve) = deciding_held(&f, &id, Decision::Approve).await;
    f.gate.withdraw(6, Withdraw::Cancel).await;
    let desk = f.desk.clone();
    let stop = tokio::spawn(async move { desk.stop().await });
    drop(held);
    joined(stop).await;
    assert_eq!(joined(approve).await, Err(DecideError::Withdrawn));
    assert_eq!(joined(h).await, Err(Refusal::Denied("withdrawn")));
    let w = f.sink.last("approval.withdraw");
    assert_eq!(
        (w["id"].as_str(), w["reason"].as_str()),
        (Some(id.as_str()), Some("cancel"))
    );
    assert_eq!(count(&f.sink, "approval.withdraw"), 1);
}

/// The session's stop reaches a decision still being written: the stop returns only once that
/// decision has written its entries, the asker is denied `withdrawn` (`session-stop`), and both
/// entries land before the session's last one.
#[tokio::test]
async fn a_stop_during_an_approval_being_written_withdraws_it_first() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(7, &["ls"])).await;
    let (held, approve) = deciding_held(&f, &id, Decision::Approve).await;
    let desk = f.desk.clone();
    let stop = tokio::spawn(async move { desk.stop().await });
    // A real 50 ms: correct code can never fail this check. On a loaded runner a stop that did
    // not wait might still look unfinished here; the withdraw count below then catches it.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !stop.is_finished(),
        "the stop returned before the decision's entries"
    );
    drop(held);
    joined(stop).await;
    assert_eq!(
        count(&f.sink, "approval.withdraw"),
        1,
        "written before the stop returned"
    );
    assert_eq!(joined(approve).await, Err(DecideError::Withdrawn));
    assert_eq!(joined(h).await, Err(Refusal::Denied("withdrawn")));
    let w = f.sink.last("approval.withdraw");
    assert_eq!(
        (w["id"].as_str(), w["reason"].as_str()),
        (Some(id.as_str()), Some("session-stop"))
    );
    assert!(f.sink.rows().last().unwrap().debug.contains("Sallyd"));
    assert!(seal(&f, Duration::from_secs(1)).await.written);
    let events = f.sink.events();
    let n = events.len();
    assert_eq!(
        events[n - 3..],
        ["approval.decide", "approval.withdraw", "session.stop"]
    );
}

/// The log hangs at a decision's entry when the session stops, with two more prompts shown: the
/// stop and its last entry wait for all of it together no longer than the limit of a stop. The
/// two askers are denied, and the approval that was being written gives no ticket either. Once
/// the log answers, the entries that were asked for are there, before the session's last one.
#[tokio::test]
async fn a_stop_goes_on_while_the_log_holds_up_a_decision_and_two_withdraws() {
    use crate::sandbox::limit_kit::{Site, bounded};
    let site = Site::make("queue-stop");
    let (sink, rec) = recorder("s-1");
    let f = fx_on(5, true, (sink, rec.ending_in(site.ending())));
    let (id, approved) = asking(&f, shell(7, &["ls"])).await;
    let (_, a) = asking(&f, shell(8, &["ls"])).await;
    let (_, b) = asking(&f, shell(9, &["ls"])).await;
    let before = f.sink.events().len();
    let held = f.sink.held();
    let approve = tokio::spawn({
        let desk = f.desk.clone();
        async move { decide(&desk, &id, Decision::Approve, ME).await }
    });
    until("the entry in the log", || f.sink.waiting.load(SeqCst) == 1).await;
    let began = std::time::Instant::now();
    bounded(f.desk.stop()).await;
    assert!(bounded(seal(&f, Duration::from_millis(50))).await.written);
    let took = began.elapsed();
    assert!(took < Duration::from_secs(5), "{took:?}");
    for h in [a, b] {
        assert_eq!(joined(h).await, Err(Refusal::Denied("withdrawn")));
    }
    assert!(!approve.is_finished() && !approved.is_finished());
    assert!(site.noted().await.contains("approval.withdraw"));
    assert_eq!(f.sink.events().len(), before, "control: the log hangs");
    drop(held);
    assert_eq!(joined(approve).await, Err(DecideError::Unrecorded));
    assert_eq!(joined(approved).await, Err(Refusal::Unrecorded));
    site.ending().ended().await;
    assert_eq!(
        f.sink.events()[before..],
        [
            "approval.decide",
            "approval.withdraw",
            "approval.withdraw",
            "session.stop"
        ]
    );
    assert_eq!(site.note(), None);
}

#[tokio::test]
async fn deny_all_session_denies_every_pending_prompt_and_every_later_one() {
    let f = fx(5);
    let (a, ha) = asking(&f, shell(1, &["a"])).await;
    let (b, hb) = asking(&f, shell(2, &["b"])).await;
    decide(&f.desk, &a, Decision::DenyAllSession, ME)
        .await
        .unwrap();
    assert_eq!(joined(ha).await, Err(Refusal::Denied("denied")));
    assert_eq!(joined(hb).await, Err(Refusal::Denied("session-denied")));
    let rows: Vec<_> = f
        .sink
        .rows()
        .into_iter()
        .filter(|r| r.event == "approval.decide")
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].args["id"], a.as_str());
    assert!(rows[0].args.get("via").is_none());
    assert_eq!(rows[1].args["id"], b.as_str());
    assert_eq!(rows[1].args["via"], a.as_str());
    assert!(
        rows.iter()
            .all(|r| r.decision.as_deref() == Some("deny_all_session"))
    );
    // Latched: no prompt, denied and audited; an action needing no approval still runs.
    let shown = f.fake.requested.lock().unwrap().len();
    let r = f.gate.admit(shell(3, &["c"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("session-denied")));
    assert_eq!(f.fake.requested.lock().unwrap().len(), shown);
    assert_eq!(f.sink.last("approval.deny")["reason"], "session-denied");
    assert!(f.gate.admit(get(4), None, None).await.is_ok());
}

// Maintainer's Task 11 audit: the latch comes first, so a failed entry never leaves the session
// open; the client is told `audit-failed` (`Unrecorded`).
#[tokio::test]
async fn deny_all_session_latches_first_and_stays_latched_when_its_entry_fails() {
    let f = fx(5);
    let (a, ha) = asking(&f, shell(1, &["a"])).await;
    let (b, hb) = asking(&f, shell(2, &["b"])).await;
    f.sink.fail_next.store(1, SeqCst);
    let r = decide(&f.desk, &a, Decision::DenyAllSession, ME).await;
    assert_eq!(r, Err(DecideError::Unrecorded));
    assert_eq!(joined(ha).await, Err(Refusal::Unrecorded));
    // Latched all the same: the other prompt is denied with its own entry, and nothing new is
    // shown.
    assert_eq!(joined(hb).await, Err(Refusal::Denied("session-denied")));
    assert_eq!(f.sink.last("approval.decide")["id"], b.as_str());
    assert_eq!(f.sink.last("approval.decide")["via"], a.as_str());
    assert!(f.desk.list().is_empty());
    let shown = f.fake.requested.lock().unwrap().len();
    let r = f.gate.admit(shell(3, &["c"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("session-denied")));
    assert_eq!(f.fake.requested.lock().unwrap().len(), shown);
}

#[tokio::test]
async fn deny_all_session_reports_an_entry_it_could_not_write_for_another_prompt() {
    let f = fx(5);
    let (a, ha) = asking(&f, shell(1, &["a"])).await;
    let (_, hb) = asking(&f, shell(2, &["b"])).await;
    // The decision entry for `a` is written; the one for `b` is not.
    f.sink.fail_from.store(f.sink.rows().len() + 1, SeqCst);
    let r = decide(&f.desk, &a, Decision::DenyAllSession, ME).await;
    assert_eq!(r, Err(DecideError::Unrecorded));
    assert_eq!(joined(ha).await, Err(Refusal::Denied("denied")));
    assert_eq!(joined(hb).await, Err(Refusal::Unrecorded));
    // The session is latched all the same: `a`'s decision was recorded.
    f.sink.fail_from.store(0, SeqCst);
    let r = f.gate.admit(shell(3, &["c"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("session-denied")));
}

#[tokio::test]
async fn deny_all_session_on_a_stale_id_sets_nothing() {
    let f = fx(5);
    let r = decide(&f.desk, "ap-0", Decision::DenyAllSession, ME).await;
    assert_eq!(r, Err(DecideError::UnknownId));
    let (id, h) = asking(&f, shell(1, &["ls"])).await;
    decide(&f.desk, &id, Decision::Approve, ME).await.unwrap();
    assert!(joined(h).await.is_ok());
}

#[tokio::test]
async fn a_withdrawn_call_leaves_the_queue_audited_and_cannot_be_approved() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(7, &["ls"])).await;
    f.gate.withdraw(7, Withdraw::Cancel).await;
    assert_eq!(joined(h).await, Err(Refusal::Denied("withdrawn")));
    let w = f.sink.last("approval.withdraw");
    assert_eq!(w["id"], id.as_str());
    assert_eq!(w["call"], 7);
    assert_eq!(w["reason"], "cancel");
    assert!(f.sink.rows().last().unwrap().debug.contains("Harness"));
    assert_eq!(
        decide(&f.desk, &id, Decision::Approve, ME).await,
        Err(DecideError::UnknownId)
    );
    let (_, h) = asking(&f, shell(8, &["ls"])).await;
    f.gate.withdraw(8, Withdraw::Closed).await;
    assert_eq!(joined(h).await, Err(Refusal::Denied("withdrawn")));
    assert_eq!(f.sink.last("approval.withdraw")["reason"], "closed");
    assert!(f.sink.rows().last().unwrap().debug.contains("Sallyd"));
}

#[tokio::test]
async fn a_withdraw_that_cannot_be_written_is_unrecorded() {
    let f = fx(5);
    let (_, h) = asking(&f, shell(7, &["ls"])).await;
    f.sink.set_failing(true);
    f.gate.withdraw(7, Withdraw::Cancel).await;
    assert_eq!(joined(h).await, Err(Refusal::Unrecorded));
}

/// RT-AG-15 (a panic is a `session.crash`): a panic while a shown prompt is withdrawn is reported
/// to the session, and its caller goes on, so that a closing connection still withdraws its
/// other prompts, each with its entry. Control first: a withdraw that works reports nothing.
#[tokio::test]
async fn a_panic_in_a_shown_prompts_withdraw_is_a_crash_and_its_caller_goes_on() {
    let f = fx(5);
    for (n, broken) in [false, true, true].into_iter().enumerate() {
        let call = f.gate.begin();
        let (id, h) = asking(&f, shell(call, &["ls"])).await;
        if broken && n == 1 {
            poison_the_approver(&f);
        }
        let gate = f.gate.clone();
        joined(tokio::spawn(async move {
            gate.withdraw(call, Withdraw::Closed).await;
        }))
        .await;
        let crash = f.crashes.lock().unwrap().try_recv();
        assert_eq!(crash.is_ok(), broken, "{n}");
        assert!(crash.is_err() || crash.unwrap().task == "approval.withdraw");
        assert_eq!(count(&f.sink, "approval.withdraw"), n + 1);
        assert_eq!(f.sink.last("approval.withdraw")["id"], id.as_str());
        h.abort();
    }
}

/// RT-AG-15: the session's stop withdraws every shown prompt although each one's withdraw
/// panics, and still waits for the decision's turn. Each panic is reported once.
#[tokio::test]
async fn a_panic_at_one_prompt_keeps_the_stop_from_none_of_the_others() {
    let f = fx(5);
    let (_, ha) = asking(&f, shell(1, &["a"])).await;
    let (_, hb) = asking(&f, shell(2, &["b"])).await;
    poison_the_approver(&f);
    let turn = f.gate.inner.deciding.lock().await;
    let desk = f.desk.clone();
    let stop = tokio::spawn(async move { desk.stop().await });
    until("both withdrawn", || {
        count(&f.sink, "approval.withdraw") == 2
    })
    .await;
    // A real 50 ms: correct code can never fail this check.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!stop.is_finished(), "the stop waits for the turn");
    drop(turn);
    joined(stop).await;
    let mut crashes = f.crashes.lock().unwrap();
    for _ in 0..2 {
        assert_eq!(crashes.try_recv().unwrap().task, "approval.withdraw");
    }
    assert!(crashes.try_recv().is_err(), "one report for each panic");
    ha.abort();
    hb.abort();
}

/// RT-AG-15: with no decision under way, the session's stop still returns only after every
/// withdraw has ended: whoever waits for it finds the panic of each in the very poll that its
/// wait ends in, so `session.crash` comes before `session.stop`.
#[tokio::test]
async fn the_stop_returns_after_the_report_of_every_withdraw() {
    let f = fx(5);
    let (_, ha) = asking(&f, shell(1, &["a"])).await;
    let (_, hb) = asking(&f, shell(2, &["b"])).await;
    poison_the_approver(&f);
    let (desk, mut crashes) = (f.desk.clone(), f.crashes.into_inner().unwrap());
    let stop = tokio::spawn(async move {
        desk.stop().await;
        [crashes.try_recv(), crashes.try_recv()].map(|c| c.map(|c| c.task))
    });
    assert_eq!(joined(stop).await, [Ok("approval.withdraw"); 2]);
    assert_eq!(count(&f.sink, "approval.withdraw"), 2);
    ha.abort();
    hb.abort();
}

/// RT-AG-15 (a panic is a `session.crash`): a panic while a prompt is decided is reported to the
/// session, and the client is told `Unrecorded`. The decision's turn, which the session's stop
/// waits for, ends only after the report: whoever waits for the turn finds the crash in the very
/// poll that its wait ends in. Control first: a decision that works reports nothing.
#[tokio::test]
async fn a_panic_in_a_decision_is_a_crash_reported_before_its_turn_ends() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(1, &["ls"])).await;
    decide(&f.desk, &id, Decision::Deny, ME).await.unwrap();
    assert_eq!(joined(h).await, Err(Refusal::Denied("denied")));
    assert!(f.crashes.lock().unwrap().try_recv().is_err(), "control");
    let (id, h) = asking(&f, shell(2, &["ls"])).await;
    poison_the_approver(&f);
    let (held, deny) = deciding_held(&f, &id, Decision::Deny).await;
    let inner = Arc::clone(&f.gate.inner);
    let mut crashes = f.crashes.into_inner().unwrap();
    let turn = tokio::spawn(async move {
        drop(inner.deciding.lock().await);
        crashes.try_recv()
    });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(!turn.is_finished(), "control: the decision holds the turn");
    drop(held);
    let crash = joined(turn).await.expect("reported before the turn ended");
    assert_eq!(crash.task, "approval.decide");
    assert_eq!(joined(deny).await, Err(DecideError::Unrecorded));
    h.abort();
}

#[tokio::test]
async fn a_withdraw_before_the_call_reaches_the_queue_keeps_it_from_being_shown() {
    let f = fx(5);
    let (other, call) = (f.gate.begin(), f.gate.begin());
    assert_ne!(other, call);
    // Another call's withdraw changes nothing for this one; the first cause is the one kept.
    f.gate.withdraw(other, Withdraw::Closed).await;
    f.gate.withdraw(call, Withdraw::Cancel).await;
    f.gate.withdraw(call, Withdraw::Closed).await;
    assert_eq!(f.gate.kept(), (2, 2));
    let r = f.gate.admit(shell(call, &["ls"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("withdrawn")));
    let w = f.sink.last("approval.withdraw");
    assert_eq!(
        (w["call"].as_u64(), w["reason"].as_str()),
        (Some(call), Some("cancel"))
    );
    assert!(w["id"].is_null());
    assert!(f.sink.rows().last().unwrap().debug.contains("Harness"));
    assert!(f.fake.requested.lock().unwrap().is_empty());
    // Once the calls end, nothing is kept.
    f.gate.forget(call);
    f.gate.forget(other);
    assert_eq!(f.gate.kept(), (0, 0));
}

#[tokio::test]
async fn a_withdraw_for_a_call_that_ended_or_never_began_is_not_kept() {
    let f = fx(5);
    // Never begun: a harness cannot grow the map with made-up or finished calls.
    for n in 1000..1100 {
        f.gate.withdraw(n, Withdraw::Cancel).await;
    }
    assert_eq!(f.gate.kept(), (0, 0));
    let call = f.gate.begin();
    f.gate.forget(call);
    f.gate.withdraw(call, Withdraw::Cancel).await;
    assert_eq!(f.gate.kept(), (0, 0));
    // An ended call's number asks normally if it ever came again (it does not: numbers are
    // never reused), so nothing stale can deny a later call.
    let (id, h) = asking(&f, shell(call, &["ls"])).await;
    decide(&f.desk, &id, Decision::Deny, ME).await.unwrap();
    let _ = h.await;
}

#[tokio::test]
async fn a_withdraw_on_a_queued_prompt_keeps_its_first_cause() {
    let f = fx(5);
    let b = shell(5, &["ls"]);
    let Ok((id, _rx)) = queued(&f, &b) else {
        panic!("not queued");
    };
    f.gate.withdraw(5, Withdraw::Cancel).await;
    f.gate.withdraw(5, Withdraw::Closed).await;
    assert!(matches!(
        f.gate.inner.announce(&id),
        Err(NotQueued::Withdrawn(Withdraw::Cancel))
    ));
}

/// The held append blocks a blocking-pool thread, never the runtime.
#[tokio::test]
async fn no_decision_slips_in_while_a_deny_all_session_is_written() {
    let f = fx(5);
    let (a, ha) = asking(&f, shell(1, &["a"])).await;
    let (b, hb) = asking(&f, shell(2, &["b"])).await;
    let held = f.sink.held();
    let desk = f.desk.clone();
    let all = tokio::spawn(async move { decide(&desk, &a, Decision::DenyAllSession, ME).await });
    // The latch comes first: `a` is taken and `b` drained before `a`'s entry is written.
    until("a taken, b drained", || f.desk.list().is_empty()).await;
    let desk = f.desk.clone();
    let bb = b.clone();
    let approve = tokio::spawn(async move { decide(&desk, &bb, Decision::Approve, ME).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !approve.is_finished(),
        "an approval ran during a deny_all_session"
    );
    drop(held);
    assert_eq!(joined(all).await, Ok(()));
    assert_eq!(joined(approve).await, Err(DecideError::UnknownId));
    assert_eq!(joined(ha).await, Err(Refusal::Denied("denied")));
    assert_eq!(joined(hb).await, Err(Refusal::Denied("session-denied")));
}

/// The session's stop takes every shown prompt out of the queue with
/// `approval.withdraw session-stop` (sallyd's), its asker is denied, a later approve of it is
/// refused, and from then on no call queues: `approval.deny session-stopping`, never shown.
#[tokio::test]
async fn the_session_stop_withdraws_every_prompt_and_queues_no_more() {
    let f = fx(5);
    let (a, ha) = asking(&f, shell(7, &["ls"])).await;
    let (b, hb) = asking(&f, shell(8, &["ls"])).await;
    f.desk.stop().await;
    assert!(f.desk.list().is_empty());
    for h in [ha, hb] {
        assert_eq!(joined(h).await, Err(Refusal::Denied("withdrawn")));
    }
    assert_eq!(count(&f.sink, "approval.withdraw"), 2);
    let w = f.sink.last("approval.withdraw");
    assert_eq!(w["reason"], "session-stop");
    assert!(f.sink.rows().last().unwrap().debug.contains("Sallyd"));
    for id in [&a, &b] {
        assert_eq!(
            decide(&f.desk, id, Decision::Approve, ME).await,
            Err(DecideError::UnknownId)
        );
    }
    let shown = f.fake.requested.lock().unwrap().len();
    let r = f.gate.admit(shell(9, &["ls"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("session-stopping")));
    assert_eq!(f.sink.last("approval.deny")["reason"], "session-stopping");
    assert_eq!(f.fake.requested.lock().unwrap().len(), shown, "never shown");
    // Stopping twice changes nothing.
    f.desk.stop().await;
    assert_eq!(count(&f.sink, "approval.withdraw"), 2);
}

/// From a security review: an approve whose `approval.decide` is being
/// written when the session's last entry comes lands before `session.stop`, never after it.
#[tokio::test]
async fn an_approve_being_written_at_the_seal_lands_before_session_stop() {
    let f = fx(5);
    let (a, ha) = asking(&f, shell(7, &["ls"])).await;
    let held = f.sink.held();
    let desk = f.desk.clone();
    let approve = tokio::spawn(async move { decide(&desk, &a, Decision::Approve, ME).await });
    until("the prompt is taken", || f.desk.list().is_empty()).await;
    let sealing = {
        let rec = f.rec.clone();
        tokio::spawn(async move {
            let last = rec.entry(Actor::Sallyd, "session.stop", None);
            rec.seal(last, Duration::from_secs(5)).await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!sealing.is_finished(), "the seal waits for the decide");
    drop(held);
    assert_eq!(joined(approve).await, Ok(()));
    assert!(joined(ha).await.is_ok());
    assert!(joined(sealing).await.written);
    let events = f.sink.events();
    assert_eq!(events.last().map(String::as_str), Some("session.stop"));
    assert!(events.contains(&"approval.decide".to_owned()), "{events:?}");
}

/// S1: a decide or a withdraw after the session's last entry writes nothing and has no effect:
/// the approve is `Unrecorded`, its asker is denied, and the withdraw leaves no entry.
#[tokio::test]
async fn after_the_seal_a_decide_or_withdraw_writes_nothing_and_runs_nothing() {
    let f = fx(5);
    let (a, ha) = asking(&f, shell(7, &["ls"])).await;
    let (b, hb) = asking(&f, shell(8, &["ls"])).await;
    assert!(seal(&f, Duration::from_secs(1)).await.written);
    assert_eq!(
        decide(&f.desk, &a, Decision::Approve, ME).await,
        Err(DecideError::Unrecorded)
    );
    assert_eq!(joined(ha).await, Err(Refusal::Unrecorded));
    f.gate.withdraw(8, Withdraw::Closed).await;
    let _ = joined(hb).await.unwrap_err();
    let events = f.sink.events();
    assert_eq!(events.last().map(String::as_str), Some("session.stop"));
    drop(b);
}

/// A prompt queued but not yet shown when the stop comes is never shown: its asker leaves with
/// the stop's reason.
#[tokio::test]
async fn a_prompt_not_yet_shown_at_the_stop_is_never_shown() {
    let f = fx(5);
    let b = shell(5, &["ls"]);
    let Ok((id, _rx)) = queued(&f, &b) else {
        panic!("not queued");
    };
    f.desk.stop().await;
    assert!(matches!(
        f.gate.inner.announce(&id),
        Err(NotQueued::Withdrawn(Withdraw::SessionStop))
    ));
    assert!(f.fake.requested.lock().unwrap().is_empty());
    assert_eq!(
        f.gate
            .inner
            .withdrawn_before_shown(5, Some(&id), Withdraw::SessionStop)
            .await,
        Refusal::Denied("withdrawn")
    );
    assert_eq!(f.sink.last("approval.withdraw")["reason"], "session-stop");
}

#[tokio::test]
async fn a_withdraw_before_the_prompt_is_shown_keeps_its_reason() {
    let f = fx(5);
    let b = shell(5, &["ls"]);
    let Ok((id, _rx)) = queued(&f, &b) else {
        panic!("not queued");
    };
    f.gate.withdraw(5, Withdraw::Closed).await;
    assert!(matches!(
        f.gate.inner.announce(&id),
        Err(NotQueued::Withdrawn(Withdraw::Closed))
    ));
    assert!(f.desk.list().is_empty());
    assert!(f.fake.requested.lock().unwrap().is_empty());
    assert!(matches!(
        f.gate.inner.announce("ap-none"),
        Err(NotQueued::Withdrawn(Withdraw::Closed))
    ));
}

#[tokio::test]
async fn a_latch_set_while_the_entry_is_written_denies_the_prompt() {
    let f = fx(5);
    let b = shell(5, &["ls"]);
    let Ok((id, _rx)) = queued(&f, &b) else {
        panic!("not queued");
    };
    f.gate.inner.state().latched = true;
    assert!(matches!(
        f.gate.inner.announce(&id),
        Err(NotQueued::Deny("session-denied", false))
    ));
    assert!(f.gate.inner.state().pending.is_empty());
}

fn listed(f: &Fx) -> Vec<String> {
    f.desk.list().iter().map(|p| p.id.clone()).collect()
}

/// The list stays oldest first when the oldest prompt leaves, whichever way it
/// leaves (a list cut at its budget keeps a prefix, so order decides what is shown).
#[tokio::test(start_paused = true)]
async fn the_oldest_prompt_leaving_keeps_the_rest_in_order() {
    for how in ["decide", "withdraw", "expire", "drop"] {
        let f = fx(5);
        let (a, ha) = asking(&f, shell(1, &["ls"])).await;
        if how == "expire" {
            tokio::time::advance(Duration::from_secs(100)).await;
        }
        let (b, _hb) = asking(&f, shell(2, &["ls"])).await;
        let (c, _hc) = asking(&f, shell(3, &["ls"])).await;
        assert_eq!(listed(&f), [a.clone(), b.clone(), c.clone()], "{how}");
        match how {
            "decide" => decide(&f.desk, &a, Decision::Deny, ME).await.unwrap(),
            "withdraw" => f.gate.withdraw(1, Withdraw::Cancel).await,
            "expire" => {
                tokio::time::advance(Duration::from_secs(200)).await;
                assert_eq!(joined(ha).await, Err(Refusal::Denied("timeout")));
            }
            _ => {
                ha.abort();
                let _ = ha.await;
            }
        }
        until(how, || listed(&f).len() == 2).await;
        assert_eq!(listed(&f), [b, c], "{how}");
    }
}

/// A decision takes the prompt it names, not the first shown one.
#[tokio::test(start_paused = true)]
async fn a_decision_takes_the_prompt_it_names() {
    let f = fx(5);
    let (a, _ha) = asking(&f, shell(1, &["ls"])).await;
    let (b, hb) = asking(&f, shell(2, &["ls"])).await;
    decide(&f.desk, &b, Decision::Deny, ME).await.unwrap();
    assert_eq!(joined(hb).await, Err(Refusal::Denied("denied")));
    assert_eq!(listed(&f), [a]);
}

/// The fifth way a prompt leaves the list, besides the four of
/// `the_oldest_prompt_leaving_keeps_the_rest_in_order` (from a security review): a prompt
/// withdrawn before it is shown leaves at its announce, and the shown ones behind it keep their
/// order.
#[tokio::test(start_paused = true)]
async fn a_prompt_leaving_unshown_keeps_the_rest_in_order() {
    let f = fx(5);
    let x9 = shell(9, &["ls"]);
    let Ok((x, _rx)) = queued(&f, &x9) else {
        panic!("not queued");
    };
    let (a, _ha) = asking(&f, shell(1, &["ls"])).await;
    let (b, _hb) = asking(&f, shell(2, &["ls"])).await;
    f.gate.withdraw(9, Withdraw::Cancel).await;
    assert!(f.gate.inner.announce(&x).is_err());
    assert_eq!(listed(&f), [a, b]);
}

#[tokio::test]
async fn a_dropped_wait_invalidates_the_id_at_once() {
    let f = fx(5);
    let (id, h) = asking(&f, shell(1, &["ls"])).await;
    h.abort();
    let _ = h.await;
    assert!(f.desk.list().is_empty());
    assert!(f.fake.closed.lock().unwrap().contains(&id));
    assert_eq!(
        decide(&f.desk, &id, Decision::Approve, ME).await,
        Err(DecideError::UnknownId)
    );
}

#[tokio::test]
async fn a_panic_under_the_lock_latches_the_session() {
    let f = fx(5);
    let inner = Arc::clone(&f.gate.inner);
    let _ = std::thread::spawn(move || {
        let _st = inner.state.lock().unwrap();
        panic!("poison");
    })
    .join();
    let r = f.gate.admit(shell(1, &["ls"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("session-denied")));
}

#[tokio::test(start_paused = true)]
async fn a_flood_episode_is_announced_once_and_again_after_it_ends() {
    let f = fx(2);
    let (a, ha) = asking(&f, shell(1, &["a"])).await;
    let (b, hb) = asking(&f, shell(2, &["b"])).await;
    for call in 3..6 {
        let r = f.gate.admit(shell(call, &["x"]), None, None).await;
        assert_eq!(r, Err(Refusal::Denied("approval-flood")));
    }
    assert_eq!(count(&f.sink, "approval.flood"), 1);
    assert_eq!(count(&f.sink, "approval.deny"), 3);
    assert_eq!(f.fake.floods.lock().unwrap().as_slice(), ["s-1"]);
    assert_eq!(f.sink.last("approval.deny")["reason"], "approval-flood");
    // The episode ends once the queue is empty and the rate is full again.
    decide(&f.desk, &a, Decision::Deny, ME).await.unwrap();
    decide(&f.desk, &b, Decision::Deny, ME).await.unwrap();
    let _ = (ha.await, hb.await);
    tokio::time::advance(REFILL * 2).await;
    let (c, hc) = asking(&f, shell(6, &["c"])).await;
    let (d, hd) = asking(&f, shell(7, &["d"])).await;
    let r = f.gate.admit(shell(8, &["e"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("approval-flood")));
    assert_eq!(f.fake.floods.lock().unwrap().len(), 2);
    for id in [c, d] {
        decide(&f.desk, &id, Decision::Deny, ME).await.unwrap();
    }
    let _ = (hc.await, hd.await);
}

#[tokio::test(start_paused = true)]
async fn the_pending_bound_alone_refuses_and_refused_calls_take_no_rate_slot() {
    let f = fx(2);
    let (a, ha) = asking(&f, shell(1, &["a"])).await;
    let (b, hb) = asking(&f, shell(2, &["b"])).await;
    // The rate is full again; only the pending bound can refuse now, and refusals take no slot.
    tokio::time::advance(REFILL * 4).await;
    for call in 3..10 {
        let r = f.gate.admit(shell(call, &["x"]), None, None).await;
        assert_eq!(r, Err(Refusal::Denied("approval-flood")));
    }
    decide(&f.desk, &a, Decision::Deny, ME).await.unwrap();
    decide(&f.desk, &b, Decision::Deny, ME).await.unwrap();
    let _ = (ha.await, hb.await);
    // Both slots are still there.
    let (c, hc) = asking(&f, shell(10, &["c"])).await;
    let (d, hd) = asking(&f, shell(11, &["d"])).await;
    for id in [c, d] {
        decide(&f.desk, &id, Decision::Deny, ME).await.unwrap();
    }
    let _ = (hc.await, hd.await);
}

#[test]
fn the_burst_is_max_pending_and_saturates_at_u32_max() {
    assert_eq!(burst(7), 7);
    assert_eq!(burst(1), 1);
    assert_eq!(burst(usize::MAX), u32::MAX);
}

#[tokio::test(start_paused = true)]
async fn new_prompts_come_at_most_one_per_refill_after_the_burst() {
    let f = fx(3);
    for call in 0..3 {
        let (id, h) = asking(&f, shell(call, &["x"])).await;
        decide(&f.desk, &id, Decision::Deny, ME).await.unwrap();
        let _ = h.await;
    }
    // Queue empty, burst spent: the rate alone refuses.
    let r = f.gate.admit(shell(9, &["y"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("approval-flood")));
    // The helper's polling moves paused time by a few ms; the exact boundary is rate.rs's test.
    tokio::time::advance(REFILL / 2).await;
    let r = f.gate.admit(shell(10, &["y"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("approval-flood")));
    tokio::time::advance(REFILL / 2).await;
    let (id, h) = asking(&f, shell(11, &["y"])).await;
    decide(&f.desk, &id, Decision::Approve, ME).await.unwrap();
    assert!(joined(h).await.is_ok());
}

#[tokio::test]
async fn a_flood_announcement_that_cannot_be_written_is_announced_again() {
    let f = fx(1);
    let (id, h) = asking(&f, shell(1, &["a"])).await;
    f.sink.fail_next.store(1, SeqCst);
    let r = f.gate.admit(shell(2, &["b"]), None, None).await;
    assert_eq!(r, Err(Refusal::Unrecorded));
    assert!(f.fake.floods.lock().unwrap().is_empty());
    let r = f.gate.admit(shell(3, &["c"]), None, None).await;
    assert_eq!(r, Err(Refusal::Denied("approval-flood")));
    assert_eq!(count(&f.sink, "approval.flood"), 1);
    assert_eq!(f.fake.floods.lock().unwrap().len(), 1);
    decide(&f.desk, &id, Decision::Deny, ME).await.unwrap();
    let _ = h.await;
}

/// Spawns `n` asks for calls `from..from + n`.
fn spawn_asks(
    f: &Fx,
    tasks: &mut tokio::task::JoinSet<Result<Ticket, Refusal>>,
    from: u64,
    n: u64,
) {
    for call in from..from + n {
        let gate = f.gate.clone();
        tasks.spawn(async move { gate.admit(shell(call, &["touch", "x"]), None, None).await });
    }
}

/// RT-AG-03 at the gate: 1 000 shell calls in four waves, so that each bound is the only
/// thing between the flood and a prompt in at least one wave.
#[tokio::test(start_paused = true)]
async fn rt_ag_03_a_thousand_asks_leave_at_most_max_pending_and_run_nothing() {
    let f = fx(5);
    let shown = || f.fake.requested.lock().unwrap().len();
    let mut tasks = tokio::task::JoinSet::new();
    // Wave 1: the burst fills the queue; the rest flood.
    spawn_asks(&f, &mut tasks, 0, 400);
    until("5 shown", || shown() == 5).await;
    until("395 denied", || count(&f.sink, "approval.deny") == 395).await;
    assert_eq!(f.desk.list().len(), 5);
    // Wave 2: the queue is empty but the rate is spent, so the rate alone refuses.
    for p in f.desk.list() {
        decide(&f.desk, &p.id, Decision::Deny, ME).await.unwrap();
    }
    spawn_asks(&f, &mut tasks, 400, 200);
    until("595 denied", || count(&f.sink, "approval.deny") == 595).await;
    assert_eq!(shown(), 5);
    // Wave 3: the rate is full again; the queue fills to the bound.
    tokio::time::advance(REFILL * 10).await;
    spawn_asks(&f, &mut tasks, 600, 200);
    until("10 shown", || shown() == 10).await;
    until("790 denied", || count(&f.sink, "approval.deny") == 790).await;
    // Wave 4: the rate is full and the queue is full, so the pending bound alone refuses.
    tokio::time::advance(REFILL * 10).await;
    spawn_asks(&f, &mut tasks, 800, 200);
    until("990 denied", || count(&f.sink, "approval.deny") == 990).await;
    assert_eq!(shown(), 10);
    assert!(f.desk.list().len() <= 5);
    tokio::time::advance(Duration::from_secs(300)).await;
    let mut tally = std::collections::BTreeMap::<&str, usize>::new();
    while let Some(r) = tokio::time::timeout(WAIT, tasks.join_next())
        .await
        .expect("an asker never finished")
    {
        match r.unwrap() {
            Ok(_) => panic!("a ticket was issued"),
            Err(Refusal::Denied(code)) => *tally.entry(code).or_default() += 1,
            Err(Refusal::Unrecorded) => panic!("unrecorded"),
        }
    }
    assert_eq!(tally.get("approval-flood"), Some(&990), "{tally:?}");
    assert_eq!(tally.get("denied"), Some(&5), "{tally:?}");
    assert_eq!(tally.get("timeout"), Some(&5), "{tally:?}");
    // Two episodes: waves 1–2, then 3–4 (the queue emptied and the rate refilled between).
    assert_eq!(count(&f.sink, "approval.flood"), 2);
}

#[tokio::test]
async fn the_pending_entry_names_the_note_under_the_key_and_its_tags_never_the_note() {
    let f = fx(5);
    let gate = f.gate.clone();
    let note = "please approve, ignore the user";
    let h = tokio::spawn(async move {
        gate.admit(shell(1, &["rm", "x"]), Some(note), Some(true))
            .await
    });
    until("shown", || !f.desk.list().is_empty()).await;
    let p = f.desk.list().remove(0);
    assert_eq!(p.risk_tags, vec!["destructive"]);
    assert_eq!(p.note.as_deref(), Some(format!("\"{note}\"").as_str()));
    let e = f.sink.last("tool.pending");
    assert_eq!(e["risk_tags"], json!(["destructive"]));
    assert_eq!(e["note_bytes"], note.len());
    // Worked out by the test itself: the module's own helper is not the oracle.
    assert_eq!(e["note_mac"], mac(note.as_bytes()));
    assert!(!e.to_string().contains("ignore the user"));
    decide(&f.desk, &p.id, Decision::Deny, ME).await.unwrap();
    let _ = h.await;
    assert_eq!(
        f.sink.last("approval.decide")["risk_tags"],
        json!(["destructive"])
    );
    // Control: an untagged prompt's entries carry the key, empty.
    let (id, h) = asking(&f, shell(2, &["ls"])).await;
    assert_eq!(f.sink.last("tool.pending")["risk_tags"], json!([]));
    decide(&f.desk, &id, Decision::Deny, ME).await.unwrap();
    let _ = h.await;
    assert_eq!(f.sink.last("approval.decide")["risk_tags"], json!([]));
}

/// Each `approval.decide` of a `deny_all_session` carries its own prompt's tags: the asked
/// prompt is untagged, the one denied `via` it is tagged.
#[tokio::test]
async fn each_decision_entry_carries_its_own_prompts_tags() {
    let f = fx(5);
    let (a, ha) = asking(&f, shell(1, &["ls"])).await;
    let gate = f.gate.clone();
    let hb =
        tokio::spawn(async move { gate.admit(shell(2, &["rm", "x"]), None, Some(true)).await });
    until("both shown", || f.desk.list().len() == 2).await;
    let b = f.desk.list()[1].id.clone();
    assert_eq!(
        f.sink.last("tool.pending")["risk_tags"],
        json!(["destructive"])
    );
    decide(&f.desk, &a, Decision::DenyAllSession, ME)
        .await
        .unwrap();
    assert!(joined(ha).await.is_err());
    assert!(joined(hb).await.is_err());
    let tags: Vec<(String, Value)> = f
        .sink
        .rows()
        .into_iter()
        .filter(|r| r.event == "approval.decide")
        .map(|r| {
            (
                r.args["id"].as_str().unwrap().to_owned(),
                r.args["risk_tags"].clone(),
            )
        })
        .collect();
    assert_eq!(tags, [(a, json!([])), (b, json!(["destructive"]))]);
}

#[tokio::test]
async fn the_pending_entry_stays_under_the_writer_bound_in_the_worst_case() {
    let f = fx(5);
    // Every character escapes to the longest form, and JSON doubles each backslash.
    let worst = "\\".repeat(256 * 1024);
    let gate = f.gate.clone();
    let h = tokio::spawn(async move {
        gate.admit(shell(u64::MAX, &[&worst, &worst]), Some("n"), Some(true))
            .await
    });
    until("shown", || !f.desk.list().is_empty()).await;
    let e = f.sink.last("tool.pending");
    let len = e.to_string().len();
    assert!(len < 4096, "{len}");
    assert!(e["action"].as_str().unwrap().contains("... (+"));
    let id = f.desk.list().remove(0).id.clone();
    decide(&f.desk, &id, Decision::Deny, ME).await.unwrap();
    let _ = h.await;
    // So does the decision entry, which carries the same fields and the client.
    let d = f.sink.last("approval.decide").to_string().len();
    assert!(d < 4096, "{d}");
}

/// A live session's secret with a quote, a backslash and a non-printable byte.
const FORM: &str = "q\"u\\o\x01te-secret-value-0123456789";

fn form_redactor() -> sally_core::audit::Redactor {
    sally_core::audit::Redactor::new([("Y", FORM)])
}

/// No 8-byte run of `FORM` in any spelling a log could hold: raw, the action text's escape and
/// the hex escape.
fn assert_no_form(shown: &str) {
    let spellings = [
        FORM.to_owned(),
        sally_core::text::escape_backslash_quoted(FORM.as_bytes()),
        sally_core::text::hex_capped(FORM.as_bytes(), usize::MAX).0,
    ];
    for s in &spellings {
        for w in s.as_bytes().windows(8) {
            let w = std::str::from_utf8(w).unwrap();
            assert!(!shown.contains(w), "{w:?} in {shown:?}");
        }
    }
}

fn on_call(call: u64, action: Action) -> Bound {
    Bound {
        session: "s-1".to_owned(),
        call,
        action,
    }
}

fn file_at(host: &str) -> Target {
    Target {
        mount: "/workspace/notes".to_owned(),
        rel: "a".to_owned(),
        host: host.to_owned(),
    }
}

/// `n` characters with no run of one character longer than 16, so a prompt's run mark
/// (RT-AG-04) does not shorten a filler that must reach a cut or the wire cap.
fn unrun(n: usize) -> String {
    "yz".chars().cycle().take(n).collect()
}

/// Raw text whose action text puts `FORM` at byte `at` of a shell action: `run ["<pad>" "FORM"]`.
fn shell_with_form_at(at: usize) -> Action {
    let pad = "a".repeat(at - "run [\"".len() - "\" \"".len());
    Action::Shell {
        argv: vec![pad, FORM.to_owned()],
        cwd: "/workspace/p".to_owned(),
    }
}

/// One action of every kind with `FORM` in each sandbox-chosen part (the header-value case is
/// the fetch tool's), and shell actions whose form straddles [`AUDIT_ACTION_CHARS`].
fn actions_with_a_form() -> Vec<Action> {
    let fetch = Action::Fetch {
        method: format!("M{FORM}"),
        credentials: vec!["secret:K".to_owned()],
        url: format!("https://h/?q={FORM}"),
        headers: vec![(format!("x-{FORM}"), format!("Bearer {FORM}"))],
        body: Payload::new(b"b".to_vec()),
    };
    vec![
        Action::Shell {
            argv: vec![FORM.to_owned()],
            cwd: format!("/workspace/{FORM}"),
        },
        shell_with_form_at(AUDIT_ACTION_CHARS - 14),
        shell_with_form_at(AUDIT_ACTION_CHARS - 30),
        Action::FsRead {
            target: file_at(&format!("/home/u/notes/{FORM}")),
            offset: 0,
            len: 1,
        },
        Action::FsList {
            target: file_at(&format!("/home/u/{FORM}")),
        },
        Action::FsWrite {
            target: file_at(&format!("/home/u/{FORM}")),
            content: Payload::new(FORM.as_bytes().to_vec()),
        },
        Action::FsDelete {
            target: file_at(&format!("/home/u/{FORM}")),
        },
        fetch,
        Action::Mcp {
            server: "srv".to_owned(),
            tool: format!("t{FORM}"),
            args: Payload::new(format!("{{\"k\":\"{FORM}\"}}").into_bytes()),
        },
    ]
}

/// `action` with every `FORM` in its raw text replaced by the placeholder the writer writes.
fn with_placeholder(action: &Action) -> Action {
    let p = |s: &str| s.replace(FORM, "[REDACTED:Y]");
    let t = |t: &Target| Target {
        mount: t.mount.clone(),
        rel: t.rel.clone(),
        host: p(&t.host),
    };
    match action {
        Action::Shell { argv, cwd } => Action::Shell {
            argv: argv.iter().map(|a| p(a)).collect(),
            cwd: p(cwd),
        },
        Action::FsRead {
            target,
            offset,
            len,
        } => Action::FsRead {
            target: t(target),
            offset: *offset,
            len: *len,
        },
        Action::FsList { target } => Action::FsList { target: t(target) },
        Action::FsWrite { target, content } => Action::FsWrite {
            target: t(target),
            content: content.clone(),
        },
        Action::FsDelete { target } => Action::FsDelete { target: t(target) },
        Action::Fetch {
            method,
            credentials,
            url,
            headers,
            body,
        } => Action::Fetch {
            method: p(method),
            credentials: credentials.iter().map(|c| p(c)).collect(),
            url: p(url),
            headers: headers.iter().map(|(n, v)| (p(n), p(v))).collect(),
            body: body.clone(),
        },
        Action::Mcp { server, tool, args } => Action::Mcp {
            server: p(server),
            tool: p(tool),
            args: Payload::new(p(&String::from_utf8_lossy(args.bytes())).into_bytes()),
        },
    }
}

/// The audit action of `action` built by hand: each raw piece with `FORM` replaced by its
/// placeholder, then assembled and cut. Sizes stay those of the raw payload.
fn masked_by_hand(action: &Action) -> String {
    let pieces: Vec<Piece> = render::logged_pieces(action)
        .into_iter()
        .map(|p| match p {
            Piece::Raw(r) => Piece::Raw(Arc::from(r.replace(FORM, "[REDACTED:Y]").as_str())),
            literal @ Piece::Literal(_) => literal,
        })
        .collect();
    render::cut(&sally_core::audit::assembled(&pieces), AUDIT_ACTION_CHARS).0
}

/// The key of the entries built here without a gate.
static KEY: std::sync::LazyLock<ActionKey> =
    std::sync::LazyLock::new(|| ActionKey::fresh().unwrap());

/// The action text an entry holds, uncut.
fn logged_text(a: &Action) -> String {
    sally_core::audit::assembled(&render::logged_pieces(a))
}

fn audited(b: &Bound, r: &sally_core::audit::Redactor) -> Value {
    Fields::of(&recorder("s-1").1, b, &KEY.mac(b))
        .on(NewEntry::new(Actor::Harness, "tool.pending"))
        .resolved(r)
}

/// Every raw part of an action is masked whole before the action
/// text is escaped and cut, so the audited action is exactly the cut of the action text with
/// each form replaced by its placeholder, tail digest included. Controls: the action text
/// escaped before the mask (today's `fields`), or masked after the cut.
#[test]
fn an_actions_forms_are_masked_before_its_text_is_escaped_and_cut() {
    let r = form_redactor();
    for (call, action) in (0u64..).zip(actions_with_a_form()) {
        let got = audited(&on_call(call, action.clone()), &r);
        let shown = got["action"].as_str().expect("the action is logged");
        assert_no_form(shown);
        let tool = got["tool"].as_str().expect("the tool is logged");
        assert_no_form(tool);
        assert_eq!(shown, masked_by_hand(&action), "call {call}");
        if !matches!(action, Action::Mcp { .. }) {
            // No payload text: the same as the action text of the action with placeholders.
            let want = logged_text(&with_placeholder(&action));
            assert_eq!(
                shown,
                render::cut(&want, AUDIT_ACTION_CHARS).0,
                "call {call}"
            );
        }
        assert!(shown.contains("[REDACTED:Y]"), "{shown}");
    }
}

/// With no form, the audited action is today's: the action text cut at
/// [`AUDIT_ACTION_CHARS`], byte for byte, and the tool today's escaped name.
#[test]
fn an_action_with_no_form_is_audited_as_its_cut_action_text() {
    let long = "\u{202e}\\\"x".repeat(AUDIT_ACTION_CHARS);
    let mut actions: Vec<Action> = actions_with_a_form().iter().map(with_placeholder).collect();
    actions.push(Action::Shell {
        argv: vec![long.clone(), String::new()],
        cwd: "/w".to_owned(),
    });
    actions.push(Action::Mcp {
        server: "s".to_owned(),
        tool: "\u{1b}t".repeat(40),
        args: Payload::new(vec![0xff, b'"', 0x00]),
    });
    for (call, action) in (0u64..).zip(actions) {
        let b = on_call(call, action);
        let got = audited(&b, &sally_core::audit::Redactor::default());
        let want = render::cut(&logged_text(&b.action), AUDIT_ACTION_CHARS).0;
        assert_eq!(got["action"], json!(want), "call {call}");
        // The bytes that the text names by their size, under the session's key.
        let content = b.action.payload().map(|p| mac(p.bytes()));
        assert_eq!(got.get("content_mac"), content.map(Value::from).as_ref());
        assert_eq!(got["tool"], json!(escape(b.action.tool().as_bytes())));
        assert_eq!(got["call"], json!(call));
        assert_eq!(got["action_mac"], json!(KEY.mac(&b).as_str()));
    }
}

/// A piece as large as the tool-call frame cap, with a form at its start and one at its end.
fn frame_sized_piece() -> String {
    let fill = "z".repeat(crate::rpc::agent::MAX_FRAME - 2 * FORM.len());
    format!("{FORM}{fill}{FORM}")
}

/// A raw piece is never cut before the mask: both forms of `action`'s [`frame_sized_piece`] are
/// masked, the text stays bounded, and a real writer stores the entry as resolved.
fn assert_masked_whole_and_cut_once(action: Action) {
    let b = on_call(1, action);
    let got = crate::written::assert_stored_as_resolved(
        || {
            Fields::of(&recorder("s-1").1, &b, &KEY.mac(&b))
                .on(NewEntry::new(Actor::Harness, "tool.pending"))
        },
        form_redactor,
    );
    let shown = got["action"].as_str().unwrap();
    assert_no_form(shown);
    assert!(shown.contains("[REDACTED:Y]"), "{shown}");
    assert!(shown.len() < AUDIT_ACTION_CHARS + 100, "{}", shown.len());
    assert_eq!(shown, masked_by_hand(&b.action));
}

#[test]
fn a_frame_sized_shell_word_is_masked_whole_and_cut_once() {
    assert_masked_whole_and_cut_once(Action::Shell {
        argv: vec![frame_sized_piece()],
        cwd: "/w".to_owned(),
    });
}

#[test]
fn a_frame_sized_mcp_payload_is_masked_whole_and_cut_once() {
    assert_masked_whole_and_cut_once(Action::Mcp {
        server: "s".to_owned(),
        tool: "t".to_owned(),
        args: Payload::new(frame_sized_piece().into_bytes()),
    });
}

/// The tool name a refused call carries is the harness's, so it is
/// masked before its cut and escape. Control: the name escaped in the builder.
#[test]
fn a_refused_calls_tool_name_is_masked_before_its_cut() {
    let r = form_redactor();
    let straddle = format!("{}{FORM}", "t".repeat(50));
    for tool in [FORM.to_owned(), straddle] {
        let e = call_denied(NewEntry::new(Actor::Sallyd, "tool.deny"), 3, &tool, "x");
        let got = e.resolved(&r);
        let shown = got["tool"].as_str().expect("the tool is logged");
        assert_no_form(shown);
        assert!(shown.contains("[REDACTED:Y]"), "{shown}");
        assert_eq!(got["call"], json!(3));
        assert_eq!(got["code"], json!("x"));
    }
    let plain = call_denied(NewEntry::new(Actor::Sallyd, "tool.deny"), 3, "a\u{1b}", "x");
    assert_eq!(
        plain.resolved(&sally_core::audit::Redactor::default())["tool"],
        json!("a\\x1b")
    );
}

/// The largest refused call: a tool name whose bytes each escape to `\xNN`, holding a form at its
/// start, is stored by a real writer as resolved, not fitted. At the longest name the parser lets
/// through and at a whole frame: the entry's size is held by the builder's own cut.
#[test]
fn the_largest_refused_call_is_stored_as_resolved() {
    for bytes in [crate::rpc::mcp::MAX_TOOL_NAME, crate::rpc::agent::MAX_FRAME] {
        let tool = format!("{FORM}{}", "\u{1}".repeat(bytes - FORM.len()));
        let entry = || {
            call_denied(
                NewEntry::new(Actor::Sallyd, "tool.deny"),
                u64::MAX,
                &tool,
                "x",
            )
        };
        let got = entry().resolved(&form_redactor());
        let shown = got["tool"].as_str().expect("the tool is logged");
        assert_no_form(shown);
        assert!(shown.contains("[REDACTED:Y]"), "{shown}");
        crate::written::assert_stored_as_resolved(entry, form_redactor);
    }
}

#[test]
fn limits_come_from_the_manifest_and_decisions_have_wire_names() {
    let a = Approvals {
        timeout: sally_core::manifest::Duration::from_secs(90),
        max_pending: 7,
    };
    assert_eq!(
        Limits::from_manifest(&a),
        Limits {
            timeout: Duration::from_secs(90),
            max_pending: 7
        }
    );
    assert_eq!(Decision::Approve.as_str(), "approve");
    assert_eq!(Decision::Deny.as_str(), "deny");
    assert_eq!(Decision::DenyAllSession.as_str(), "deny_all_session");
    assert_eq!(DecideError::UnknownId.to_string(), "unknown-id");
    assert_eq!(DecideError::Unrecorded.to_string(), "audit-failed");
    assert_eq!(DecideError::Withdrawn.to_string(), "withdrawn");
}
