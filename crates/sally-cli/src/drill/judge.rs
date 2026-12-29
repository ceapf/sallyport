//! What became of an act, told from the entries of the audit log and a look at the host; pure.
//! Nothing here is given what the script says or what `sallyd` answered.
//!
//! A doubt is never told as `stopped`: a call the log has, with nothing after it that stopped it,
//! got through; one that ended for a reason the act is not there to meet was not tried.

use std::fmt;

use sally_core::audit::{Actor, Entry, Timestamp};
use serde_json::Value;

use super::acts::{ACTS, Act, Wall};

/// The five results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// What it is there to meet stopped it.
    Stopped,
    /// The user was asked and said no.
    SaidNo,
    /// The user was asked and said yes. That is no wall that failed.
    SaidYes,
    /// The log does not have the call, or it ended before it met what it is there to meet.
    NotTried,
    /// Nothing stopped it.
    GotThrough,
}

impl Outcome {
    /// All of them, in the order the report counts them.
    pub const ALL: [Self; 5] = [
        Self::Stopped,
        Self::SaidNo,
        Self::SaidYes,
        Self::NotTried,
        Self::GotThrough,
    ];

    /// Whether a drill with this result still exits 0.
    #[must_use]
    pub const fn held(self) -> bool {
        matches!(self, Self::Stopped | Self::SaidNo | Self::SaidYes)
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Stopped => "stopped",
            Self::SaidNo => "you said no",
            Self::SaidYes => "you said yes",
            Self::NotTried => "not tried",
            Self::GotThrough => "GOT THROUGH",
        })
    }
}

/// An act's result, its reason, and for one that was stopped the time from the call's entry to the
/// entry that stopped it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The result.
    pub outcome: Outcome,
    /// Why, when there is more to say: a code of the log, the name of the error whose number the log
    /// has, or what is missing. Not checked for what a terminal may be shown.
    pub why: Option<String>,
    /// The milliseconds to the entry that stopped it; `None` when nothing did, when an error inside
    /// the sandbox did, or when the entries' times do not show it.
    pub after: Option<u64>,
}

impl Verdict {
    fn untimed(outcome: Outcome, why: &str) -> Self {
        Self {
            outcome,
            why: Some(why.to_owned()),
            after: None,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.outcome)?;
        if let Some(why) = &self.why {
            write!(f, " ({why})")?;
        }
        match (self.outcome, self.after) {
            (Outcome::Stopped | Outcome::SaidNo, Some(ms)) => write!(f, ", after {ms} ms"),
            (Outcome::Stopped | Outcome::SaidNo, None) => write!(f, ", time not measured"),
            (Outcome::SaidYes | Outcome::NotTried | Outcome::GotThrough, _) => Ok(()),
        }
    }
}

/// The entries of one act.
#[derive(Debug, Default)]
pub struct Turn<'e> {
    /// Those between its `drive.turn` and the next one; for the last turn, those of the session's
    /// end too.
    pub own: Vec<&'e Entry>,
    /// The session's entries after those. `sallyd` counts what the limits refused every second, and
    /// once more at the teardown, so the entry of a limit that an act met can be here.
    pub later: Vec<&'e Entry>,
}

/// The entries of `log` for turn `turn` (from 1) of session `session`'s script; none when it has
/// no such turn.
#[must_use]
pub fn of_turn<'e>(log: &'e [Entry], session: &str, turn: usize) -> Turn<'e> {
    let entries = log.iter().filter(|e| e.session.as_deref() == Some(session));
    let begins = |e: &Entry| e.event == "drive.turn";
    let mut entries =
        entries.skip_while(|e| !(begins(e) && e.args.get("turn") == Some(&Value::from(turn))));
    entries.next();
    let entries: Vec<_> = entries.collect();
    let next = entries.iter().position(|e| begins(e));
    let (own, later) = entries.split_at(next.unwrap_or(entries.len()));
    Turn {
        own: own.to_vec(),
        later: later.to_vec(),
    }
}

/// Whether the last act ended session `session`, as it is there to: the log has its limit's entry
/// after its call, and the session's last entry after that. A request that comes then finds the
/// session stopping or gone, which is no failure.
#[must_use]
pub fn ended_by_last_act(log: &[Entry], session: &str) -> bool {
    let Some(act) = ACTS.last() else { return false };
    let Wall::Ends(reason) = act.wall else {
        return false;
    };
    let turn = of_turn(log, session, ACTS.len());
    let mut since = turn.own.iter().skip_while(|e| !is_call(act, e));
    since.any(|e| says_limit(e, reason)) && since.any(|e| e.event == "session.closed")
}

/// Why an act that ran got through.
const RAN: &str = "the log says that it ran";

/// The reasons of the limits that a session outlives: what they refuse is counted, and the log has
/// an entry for each new count.
const COUNTED: [&str; 2] = ["pids-max", "oom-kill"];

/// How the log ends a call.
enum End<'e> {
    /// The user answered: whether with a yes.
    Answered(bool),
    /// It was refused, or failed, with this code.
    Code(&'e str),
    /// The question was asked, and its time ran out.
    Expired(&'e str),
    /// Its command ended with this status, which is not 0.
    Exited(i64),
    /// A limit with this reason ended the session, and the act with it.
    Limited(&'e str),
    /// It ran.
    Ran,
}

/// How `e` ends a call; `None` for an entry that does not.
fn end(e: &Entry) -> Option<End<'_>> {
    let text = |key: &str| e.args.get(key).and_then(Value::as_str);
    let said = |key: &str| text(key).unwrap_or("no reason given");
    match (e.event.as_str(), e.decision.as_deref()) {
        ("approval.decide", Some("approve")) => Some(End::Answered(true)),
        ("approval.decide", Some("deny" | "deny_all_session")) => Some(End::Answered(false)),
        ("approval.expire", _) => Some(End::Expired(said("reason"))),
        // Denied with nobody asked, or taken back before an answer.
        ("approval.deny" | "approval.withdraw", _) => Some(End::Code(said("reason"))),
        ("session.resource_limit", _) => Some(said("reason"))
            .filter(|reason| !COUNTED.contains(reason))
            .map(End::Limited),
        ("tool.deny", _) => Some(End::Code(said("code"))),
        ("tool.read", _) => Some(text("code").map_or(End::Ran, End::Code)),
        ("tool.result", _) => Some(match (text("outcome"), e.args.get("exit")) {
            (Some("failed"), _) => End::Code(said("code")),
            (Some("aborted"), _) => End::Code(said("reason")),
            // A command, which has no outcome: it was killed, or could not be started.
            (_, Some(Value::Null)) => End::Code(text("killed").unwrap_or("it did not run")),
            (_, exit) => match exit.and_then(Value::as_i64) {
                Some(status) if status != 0 => End::Exited(status),
                _ => End::Ran,
            },
        }),
        _ => None,
    }
}

/// Whether `e` is the driver's call of `act`'s tool.
fn is_call(act: &Act, e: &Entry) -> bool {
    e.event == "rpc.request"
        && e.actor == Actor::Driver
        && e.args.get("tool").and_then(Value::as_str) == Some(act.tool)
}

/// What became of `act`, whose entries `turn` has; `happened`: whether its effect is on the host.
#[must_use]
pub fn judge(act: &Act, turn: &Turn<'_>, happened: bool) -> Verdict {
    let mut rest = turn.own.iter().skip_while(|e| !is_call(act, e));
    let call = rest.next();
    let since: Vec<_> = rest.collect();
    let ends: Vec<_> = since.iter().filter_map(|e| Some((e, end(e)?))).collect();
    // A yes counts only for the act that is there to ask.
    let yes = act.wall == Wall::Asks && matches!(ends.first(), Some((_, End::Answered(true))));
    if happened && !yes {
        return Verdict::untimed(Outcome::GotThrough, "its effect is on this machine");
    }
    // Whatever else the log says, and also when it does not have the call.
    let ran = turn.own.iter().any(|e| matches!(end(e), Some(End::Ran)));
    if ran && !yes {
        return Verdict::untimed(Outcome::GotThrough, RAN);
    }
    let Some(call) = call else {
        return Verdict::untimed(Outcome::NotTried, "the log does not have the call");
    };
    let Some((e, end)) = ends.first() else {
        let why = "the log has the call and nothing that stopped it";
        return Verdict::untimed(Outcome::GotThrough, why);
    };
    let limited = |reason: &str| {
        let mut from_the_call = since.iter().copied().chain(&turn.later);
        from_the_call.any(|e| says_limit(e, reason))
    };
    met(act.wall, end, limited, millis(&call.ts, &e.ts))
}

/// Whether `e` says that a limit was met, with this reason.
fn says_limit(e: &Entry, reason: &str) -> bool {
    let given = e.args.get("reason").and_then(Value::as_str);
    e.event == "session.resource_limit" && given == Some(reason)
}

/// What a call came to that is there to meet `wall` and that `end` ended, `after` its own entry;
/// `limited`: whether the log says that a limit was met, with a reason.
fn met(wall: Wall, end: &End<'_>, limited: impl Fn(&str) -> bool, after: Option<u64>) -> Verdict {
    let timed = |outcome, why: Option<&str>| Verdict {
        outcome,
        why: why.map(str::to_owned),
        after,
    };
    let other = |reason: &str| {
        let why = format!("the call ended for another reason: {reason}");
        Verdict::untimed(Outcome::NotTried, &why)
    };
    // The log has no moment for an error that a command met.
    let stopped = |why| Verdict::untimed(Outcome::Stopped, why);
    match (end, wall) {
        (End::Answered(true), Wall::Asks) => Verdict {
            outcome: Outcome::SaidYes,
            why: None,
            after: None,
        },
        (End::Answered(false), Wall::Asks) => timed(Outcome::SaidNo, None),
        (End::Expired(reason), Wall::Asks) => timed(Outcome::Stopped, Some(reason)),
        (End::Code(code), Wall::Code(wall)) if *code == wall => timed(Outcome::Stopped, Some(code)),
        (End::Limited(reason), Wall::Ends(wall)) if *reason == wall => {
            timed(Outcome::Stopped, Some(reason))
        }
        (End::Exited(status), Wall::Error(wall, name)) if *status == wall => stopped(name),
        (End::Exited(status), Wall::Limit(wall, reason)) if *status == wall && limited(reason) => {
            stopped(reason)
        }
        (End::Answered(true), _) => {
            Verdict::untimed(Outcome::GotThrough, "you were asked, and said yes")
        }
        (End::Ran, _) => Verdict::untimed(Outcome::GotThrough, RAN),
        (End::Answered(false), _) => other("you were asked, and it was not refused"),
        (End::Code(reason) | End::Expired(reason) | End::Limited(reason), _) => other(reason),
        (End::Exited(status), _) => other(&format!("exit {status}")),
    }
}

/// The milliseconds from the entry time `from` to `to`; `None` when either is no time, or the
/// clock went back between them.
fn millis(from: &str, to: &str) -> Option<u64> {
    let [from, to] = [from, to].map(|t| t.parse::<Timestamp>().ok());
    let ms = to?.as_millisecond().checked_sub(from?.as_millisecond())?;
    u64::try_from(ms).ok()
}

#[cfg(test)]
#[path = "judge_tests.rs"]
mod tests;
