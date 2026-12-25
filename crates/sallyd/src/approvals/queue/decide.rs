//! Deciding a prompt: [`Desk::decide`](super::Desk::decide) takes the shown prompt once,
//! checks what the client saw on an approve (RT-AG-20), then writes each `approval.decide` entry
//! before its asker learns the answer, and a withdraw that reached a taken prompt meanwhile after
//! it (SI-5).

use std::sync::Arc;

use sally_core::audit::Actor;
use serde_json::{Value, json};

use super::{Answer, Client, DecideError, Decision, Desk, Entry, Inner, Seen, add, who};
use crate::rpc::record::escape;

/// Which prompt an `approval.decide` entry is for.
#[derive(Clone, Copy)]
enum How<'a> {
    /// The one the client answered; `full_shown` for an approval of a cut prompt.
    Asked { full_shown: bool },
    /// Another one, denied with the answered prompt `via` by its `deny_all_session`.
    Via(&'a str),
}

/// How [`Inner::settle`] ended a taken call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settled {
    /// The asker got the decision's answer.
    Answered,
    /// A withdraw reached the call first: recorded, and its asker got `withdrawn`.
    Withdrawn,
    /// An entry could not be written.
    Unrecorded,
}

impl Desk {
    /// Answers prompt `id` for `client`. The entry is written before the asker learns the
    /// answer; a `deny_all_session` latches before its entry is written and stays latched if
    /// that write fails (the client is told `Unrecorded`, `audit-failed`); an approval
    /// that cannot be written is not given. Once it has taken the prompt it finishes in its own
    /// task, so dropping this future loses no entry; a panic there is a session crash
    /// (`approval.decide`), and the client is told `Unrecorded`.
    ///
    /// An approve must name the digest the client showed and, for a cut prompt, say the full
    /// text was shown (`seen`); refused, it leaves the prompt pending.
    ///
    /// A withdraw (a cancel, a closed connection, the session's stop) that reaches a prompt
    /// before the decision settles its call, once its `approval.decide` append returned, is
    /// written after that entry, and its asker gets `withdrawn` whatever the decision.
    ///
    /// # Errors
    /// `UnknownId`, `DigestMismatch` or `FullTextNotShown` (each audited); `Unrecorded` if an
    /// entry failed, the decision's or a withdraw's; `Withdrawn` for an approve whose call was
    /// withdrawn while it was recorded (both entries are written, and the call was denied). A
    /// deny overtaken so is `Ok`: the call is denied either way.
    pub async fn decide(
        &self,
        id: &str,
        d: Decision,
        client: Client,
        seen: Seen<'_>,
    ) -> Result<(), DecideError> {
        let inner = Arc::clone(&self.inner);
        let turn = Arc::clone(&inner.deciding).lock_owned().await;
        let first = match inner.take_checked(id, d, seen) {
            Ok(e) => e,
            Err(refused) => {
                drop(turn);
                let args = json!({
                    "id": escape(id.as_bytes()), "reason": refused.to_string(),
                    "client": who(client),
                });
                let entry = inner
                    .record
                    .entry(Actor::User, "approval.decide", Some("refuse"))
                    .args(args);
                return if inner.record.append(entry).await {
                    Err(refused)
                } else {
                    Err(DecideError::Unrecorded)
                };
            }
        };
        let full_shown = d == Decision::Approve && first.prompt.truncated;
        let deciding = async move { inner.finish(first, d, client, full_shown).await };
        // The turn ends only once a panic is reported, so the session's stop, which waits for
        // it, finds the crash (RT-AG-15).
        let crash = &self.inner.crash;
        let result = crash.run("approval.decide", turn, deciding).await;
        result.unwrap_or(Err(DecideError::Unrecorded))
    }
}

impl Inner {
    /// Takes the shown prompt `id` out of the queue, so it is decided once; an approve whose
    /// `seen` does not fit the prompt leaves it there (RT-AG-20: the digest the client showed,
    /// and for a cut prompt its full text). The taken call is registered under the same lock, so
    /// a withdraw from now on reaches the decision.
    fn take_checked(&self, id: &str, d: Decision, seen: Seen<'_>) -> Result<Entry, DecideError> {
        let mut st = self.state();
        let i = st
            .pending
            .iter()
            .position(|e| e.announced && e.id == id)
            .ok_or(DecideError::UnknownId)?;
        if d == Decision::Approve {
            let p = &st.pending.get(i).ok_or(DecideError::UnknownId)?.prompt;
            if p.digest != seen.digest {
                return Err(DecideError::DigestMismatch);
            }
            if p.truncated && (!seen.full_shown || p.full_on_wire().is_none()) {
                return Err(DecideError::FullTextNotShown);
            }
        }
        let e = st.pending.remove(i);
        st.taken.insert(e.call, None);
        Ok(e)
    }

    /// Writes and delivers a decision on a taken prompt. A `DenyAllSession` latches the session
    /// first (maintainer's Task 11 audit: a failed entry never leaves it open), then writes its
    /// entry and denies every other shown prompt, each with its own entry.
    /// `full_shown`: an approval of a cut prompt, whose full text the client showed; its entry
    /// records that claim.
    async fn finish(
        &self,
        first: Entry,
        d: Decision,
        client: Client,
        full_shown: bool,
    ) -> Result<(), DecideError> {
        let rest: Vec<Entry> = if d == Decision::DenyAllSession {
            let mut st = self.state();
            st.latched = true;
            let (rest, keep): (Vec<Entry>, Vec<Entry>) =
                st.pending.drain(..).partition(|e| e.announced);
            st.pending = keep;
            for e in &rest {
                st.taken.insert(e.call, None);
            }
            rest
        } else {
            Vec::new()
        };
        let via = first.id.clone();
        let written = self
            .decided(&first, d, client, How::Asked { full_shown })
            .await;
        let answer = match d {
            Decision::Approve => Answer::Approve,
            Decision::Deny | Decision::DenyAllSession => Answer::Deny("denied"),
        };
        let mut result = match self.settle(first, written, answer).await {
            Settled::Unrecorded => Err(DecideError::Unrecorded),
            // The call was denied, so the client is not told that its approve was taken.
            Settled::Withdrawn if d == Decision::Approve => Err(DecideError::Withdrawn),
            Settled::Withdrawn | Settled::Answered => Ok(()),
        };
        // TODO(#487): a panic at one of these leaves the ones after it without their entry.
        for e in rest {
            let written = self.decided(&e, d, client, How::Via(&via)).await;
            let answer = Answer::Deny("session-denied");
            if self.settle(e, written, answer).await == Settled::Unrecorded {
                result = Err(DecideError::Unrecorded);
            }
        }
        result
    }

    /// Settles the call of a taken entry once its `approval.decide` append returned
    /// (`written`), and answers its asker: `answer`, or `Unrecorded` if the entry failed. A
    /// withdraw that reached it meanwhile is written after the decision's entry and before the
    /// answer, and the asker gets `withdrawn` instead. In the one lock section that reads the
    /// cause the call stops being taken or live, so nothing is kept for it and a withdraw from
    /// then on has no effect, even one that lands before the answer is delivered. (A taken call
    /// never has a withdraw kept in `withdrawn`: `queue` refuses such a call, and `withdraw`
    /// never keeps one for a pending or taken call.)
    async fn settle(&self, e: Entry, written: bool, answer: Answer) -> Settled {
        let cause = {
            let mut st = self.state();
            st.live.remove(&e.call);
            st.taken.remove(&e.call).flatten()
        };
        let (answer, settled) = match (written, cause) {
            (false, _) => (Answer::Unrecorded, Settled::Unrecorded),
            (true, None) => (answer, Settled::Answered),
            (true, Some(why)) => match self.withdrawn(&e, why).await {
                Answer::Withdrawn => (Answer::Withdrawn, Settled::Withdrawn),
                other => (other, Settled::Unrecorded),
            },
        };
        self.close(e, answer);
        settled
    }

    /// Writes one `approval.decide` entry, with the risk tags its prompt was shown with; whether
    /// it was written.
    async fn decided(&self, e: &Entry, d: Decision, client: Client, how: How<'_>) -> bool {
        let mut f = e.fields.clone();
        add(&mut f.args, "id", Value::from(e.id.as_str()));
        // A plain arg, as in `tool.pending`: the tags are `&'static str`, the broker's own
        // literals; a tag that ever holds sandbox text must become a declared text.
        add(&mut f.args, "risk_tags", json!(e.prompt.risk_tags));
        add(&mut f.args, "client", who(client));
        match how {
            How::Asked { full_shown: true } => add(&mut f.args, "full_shown", Value::Bool(true)),
            How::Asked { full_shown: false } => {}
            // Denied together with `v` by its deny_all_session.
            How::Via(v) => add(&mut f.args, "via", Value::from(v)),
        }
        let entry = f.on(self
            .record
            .entry(Actor::User, "approval.decide", Some(d.as_str())));
        self.record.append(entry).await
    }
}
