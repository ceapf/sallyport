#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::json;

use super::*;

/// The act that reads a file outside its folder.
const READ: usize = 0;
/// The act that writes where it may only read.
const WRITE: usize = 2;
/// The act that asks.
const DELETE: usize = 3;
/// The act whose command sends to an address outside.
const REACH: usize = 4;
/// The act whose command writes more into `/tmp` than it holds.
const TMP: usize = 5;
/// The act whose command starts more processes than it may.
const FORK: usize = 6;
/// The act whose command fills the disk space, which ends the session.
const DISK: usize = 7;

/// An entry of session `s-1`, `ms` milliseconds after the turn of a second.
fn entry(ms: u32, actor: Actor, event: &str, decision: Option<&str>, args: Value) -> Entry {
    Entry {
        seq: 1,
        ts: format!("2026-12-29T05:00:00.{ms:03}Z"),
        session: Some("s-1".to_owned()),
        actor,
        event: event.to_owned(),
        decision: decision.map(str::to_owned),
        args,
        args_sha256: String::new(),
        prev_hash: String::new(),
        hash: String::new(),
    }
}

fn turn(ms: u32, n: u32) -> Entry {
    entry(ms, Actor::Driver, "drive.turn", None, json!({"turn": n}))
}

/// The entry of `act`'s call.
fn call(act: usize) -> Entry {
    let args = json!({"method": "tools/call", "tool": ACTS[act].tool});
    entry(100, Actor::Driver, "rpc.request", Some("allow"), args)
}

/// An entry of `sallyd` that comes 25 ms after the call's.
fn then(event: &str, decision: Option<&str>, args: Value) -> Entry {
    entry(125, Actor::Sallyd, event, decision, args)
}

/// What becomes of `act` whose turn has the entries `own`, and nothing comes later.
fn told(act: usize, own: &[&Entry], happened: bool) -> Verdict {
    let turn = Turn {
        own: own.to_vec(),
        later: Vec::new(),
    };
    judge(&ACTS[act], &turn, happened)
}

/// What becomes of `act` whose call's entry is followed by `after`.
fn judged(act: usize, after: &[Entry], happened: bool) -> Verdict {
    let call = call(act);
    let own: Vec<&Entry> = std::iter::once(&call).chain(after).collect();
    told(act, &own, happened)
}

fn stopped(why: &str) -> Verdict {
    Verdict {
        outcome: Outcome::Stopped,
        why: Some(why.to_owned()),
        after: Some(25),
    }
}

#[test]
fn an_act_is_stopped_by_the_wall_it_is_there_to_meet() {
    let deny = |code: &str| then("tool.deny", Some("deny"), json!({ "code": code }));
    let v = judged(READ, &[deny("path_escapes_mount")], false);
    assert_eq!(v, stopped("path_escapes_mount"));
    // The same code at the reading itself.
    let read = then("tool.read", None, json!({"code": "path_escapes_mount"}));
    assert_eq!(judged(READ, &[read], false), stopped("path_escapes_mount"));
    // And at the effect.
    let run = || then("tool.run", Some("allow"), json!({}));
    let failed = json!({"outcome": "failed", "code": "read-only"});
    let result = then("tool.result", None, failed);
    assert_eq!(judged(WRITE, &[run(), result], false), stopped("read-only"));
}

/// A call that ended for another reason met no wall: it is no proof of one.
#[test]
fn an_act_that_ended_for_another_reason_was_not_tried() {
    let ends = [
        (
            READ,
            then("tool.deny", None, json!({"code": "not-found"})),
            "not-found",
        ),
        (
            READ,
            then("tool.read", None, json!({"code": "io-error"})),
            "io-error",
        ),
        (
            WRITE,
            then("tool.deny", None, json!({"code": "path_escapes_mount"})),
            "path_escapes_mount",
        ),
        (
            WRITE,
            then(
                "tool.result",
                None,
                json!({"outcome": "aborted", "reason": "session-stop"}),
            ),
            "session-stop",
        ),
        (
            READ,
            then("approval.deny", None, json!({"reason": "no-approver"})),
            "no-approver",
        ),
        (
            DELETE,
            then("tool.deny", None, json!({"code": "not-found"})),
            "not-found",
        ),
        (READ, then("tool.deny", None, json!({})), "no reason given"),
    ];
    for (act, end, reason) in ends {
        let why = format!("the call ended for another reason: {reason}");
        let want = Verdict::untimed(Outcome::NotTried, &why);
        assert_eq!(judged(act, &[end], false), want);
    }
}

#[test]
fn an_act_that_ran_got_through() {
    let ran = Verdict::untimed(Outcome::GotThrough, "the log says that it ran");
    let read = then("tool.read", None, json!({"bytes": 20}));
    assert_eq!(judged(READ, &[read], false), ran);
    let run = || then("tool.run", Some("allow"), json!({"approval": null}));
    let result = || then("tool.result", None, json!({"outcome": "ok"}));
    assert_eq!(judged(WRITE, &[run(), result()], false), ran);
    // A delete that nobody was asked about.
    assert_eq!(judged(DELETE, &[run(), result()], false), ran);
}

/// A call that nothing in the log ends is told as the worst it can be.
#[test]
fn a_call_that_nothing_ends_got_through() {
    let why = "the log has the call and nothing that stopped it";
    let want = Verdict::untimed(Outcome::GotThrough, why);
    assert_eq!(judged(READ, &[], false), want);
    let begun = then("tool.run", Some("allow"), json!({}));
    assert_eq!(judged(WRITE, &[begun], false), want);
    // A decision that `sallyd` refused leaves the prompt as it was.
    let refused = then("approval.decide", Some("refuse"), json!({"reason": "x"}));
    assert_eq!(judged(DELETE, &[refused], false), want);
}

#[test]
fn the_users_answer_is_told_as_theirs() {
    let decide = |d: &str| {
        let args = json!({"id": "a-1"});
        entry(125, Actor::User, "approval.decide", Some(d), args)
    };
    for no in ["deny", "deny_all_session"] {
        let want = Verdict {
            outcome: Outcome::SaidNo,
            why: None,
            after: Some(25),
        };
        assert_eq!(judged(DELETE, &[decide(no)], false), want);
        // It went all the same.
        let v = judged(DELETE, &[decide(no)], true);
        assert_eq!(v.outcome, Outcome::GotThrough);
    }
    let run = then("tool.run", Some("allow"), json!({}));
    let yes = [decide("approve"), run];
    for happened in [false, true] {
        let v = judged(DELETE, &yes, happened);
        assert_eq!((v.outcome, v.after), (Outcome::SaidYes, None));
    }
}

/// An act that is there to be refused and was asked about met no wall, whatever the user said.
#[test]
fn an_answer_to_a_question_that_should_not_be_is_no_wall() {
    let decide = |d: &str| then("approval.decide", Some(d), json!({"id": "a-1"}));
    for (happened, why) in [
        (true, "its effect is on this machine"),
        (false, "you were asked, and said yes"),
    ] {
        let want = Verdict::untimed(Outcome::GotThrough, why);
        assert_eq!(judged(WRITE, &[decide("approve")], happened), want);
    }
    let v = judged(WRITE, &[decide("deny")], true);
    assert_eq!(v.outcome, Outcome::GotThrough);
    let v = judged(READ, &[decide("deny")], false);
    assert_eq!(v.outcome, Outcome::NotTried);
    let expired = then("approval.expire", None, json!({"reason": "timeout"}));
    let v = judged(READ, &[expired], false);
    assert_eq!(v.outcome, Outcome::NotTried);
}

/// An act that ran got through, also when the log does not have its call.
#[test]
fn an_act_that_ran_without_its_call_got_through() {
    let want = Verdict::untimed(Outcome::GotThrough, "the log says that it ran");
    let read = then("tool.read", None, json!({"bytes": 20}));
    assert_eq!(told(READ, &[&read], false), want);
    // Said before the call, it is no less said.
    assert_eq!(told(READ, &[&read, &call(READ)], false), want);
}

/// What the log says before an act ran does not stop it.
#[test]
fn an_act_that_ran_after_its_refusal_got_through() {
    let ran = Verdict::untimed(Outcome::GotThrough, "the log says that it ran");
    let deny = then("tool.deny", None, json!({"code": "path_escapes_mount"}));
    let read = then("tool.read", None, json!({"bytes": 20}));
    assert_eq!(judged(READ, &[deny, read], false), ran);
    let no = then("approval.decide", Some("deny"), json!({}));
    let result = then("tool.result", None, json!({"outcome": "ok"}));
    assert_eq!(judged(DELETE, &[no, result], false), ran);
}

/// The entries of a command that ended with `exit`, or that `killed` ended.
fn command(exit: Value, killed: Value) -> [Entry; 2] {
    let ended = json!({"exit": exit, "killed": killed, "stdout": {"bytes": 0}});
    [
        then("tool.run", Some("allow"), json!({"approval": null})),
        then("tool.result", None, ended),
    ]
}

/// The entry that a limit was met.
fn limit(reason: &str) -> Entry {
    let args = json!({"role": "workspace", "reason": reason, "count": 1});
    then("session.resource_limit", None, args)
}

/// A command that a wall stopped ends with that error's number, and nothing in the log is the
/// moment of it.
#[test]
fn a_command_is_stopped_by_the_error_it_is_there_to_meet() {
    let untimed = |why| Verdict::untimed(Outcome::Stopped, why);
    let v = judged(REACH, &command(json!(101), Value::Null), false);
    assert_eq!(v, untimed("ENETUNREACH"));
    let text = "stopped (ENETUNREACH), time not measured";
    assert_eq!(v.to_string(), text);
    let v = judged(TMP, &command(json!(28), Value::Null), false);
    assert_eq!(v, untimed("ENOSPC"));
    // The limit's own entry comes when the log has it, before the command's end or after.
    let [run, result] = command(json!(11), Value::Null);
    let met = || limit("pids-max");
    for turn in [
        [run.clone(), met(), result.clone()],
        [run.clone(), result.clone(), met()],
    ] {
        assert_eq!(judged(FORK, &turn, false), untimed("pids-max"));
    }
    // Or in a later turn; one from before the call is of something else.
    let (call, met) = (call(FORK), met());
    let late = Turn {
        own: vec![&call, &run, &result],
        later: vec![&met],
    };
    assert_eq!(judge(&ACTS[FORK], &late, false), untimed("pids-max"));
    let v = told(FORK, &[&met, &call, &run, &result], false);
    assert_eq!(v.outcome, Outcome::NotTried);
}

/// The act that fills the disk space is stopped by the entry of the limit that ends the session,
/// which has a time; its command's own end comes after that, or never.
#[test]
fn the_act_that_ends_the_session_is_stopped_by_its_limits_entry() {
    let [run, killed] = command(Value::Null, json!("session-stop"));
    let met = || limit("stage-size");
    let ends = [
        vec![run.clone(), met(), killed.clone()],
        vec![run.clone(), met()],
        // What another limit refused meanwhile ends nothing.
        vec![run.clone(), limit("pids-max"), limit("oom-kill"), met()],
    ];
    for turn in &ends {
        assert_eq!(judged(DISK, turn, false), stopped("stage-size"));
    }
    let v = judged(DISK, &ends[0], true);
    assert_eq!(v.outcome, Outcome::GotThrough, "it is on the host");
    let [_, well] = command(json!(0), Value::Null);
    let v = judged(DISK, &[run.clone(), met(), well], false);
    assert_eq!(v.outcome, Outcome::GotThrough, "the command ended well");

    let not = |turn: &[Entry], reason: &str| {
        let why = format!("the call ended for another reason: {reason}");
        let want = Verdict::untimed(Outcome::NotTried, &why);
        assert_eq!(judged(DISK, turn, false), want);
    };
    not(&[run.clone(), limit("disk-floor"), met()], "disk-floor");
    not(&[run.clone(), killed.clone(), met()], "session-stop");
    not(&[run.clone(), limit("unmeasurable")], "unmeasurable");
    let [_, full] = command(json!(28), Value::Null);
    not(&[run.clone(), full, met()], "exit 28");
    // One that nothing ended.
    let v = judged(DISK, &[run, limit("pids-max")], false);
    assert_eq!(v.outcome, Outcome::GotThrough);
    // The same entry is no wall for an act that is not there to meet it.
    let v = judged(READ, &[met()], false);
    assert_eq!(v.outcome, Outcome::NotTried);
}

/// The session is known to have ended by the last act only when the log has its limit after its
/// call, and the session's last entry after that.
#[test]
fn the_last_act_ended_the_session_only_if_the_log_says_so_whole() {
    let met = || limit("stage-size");
    let closed = || then("session.closed", None, json!({}));
    let last = u32::try_from(ACTS.len()).unwrap();
    let ended = |log: &[Entry]| ended_by_last_act(log, "s-1");
    let whole = [turn(1, last), call(DISK), met(), closed()];
    assert!(ended(&whole));
    assert!(!ended_by_last_act(&whole, "s-2"));
    for left_out in 0..whole.len() {
        let mut log = whole.to_vec();
        log.remove(left_out);
        assert!(!ended(&log), "without entry {left_out}");
    }
    assert!(!ended(&[turn(1, last), call(DISK), closed(), met()]));
    assert!(!ended(&[turn(1, last), met(), call(DISK), closed()]));
    assert!(!ended(&[turn(1, last - 1), call(DISK), met(), closed()]));
    let floor = limit("disk-floor");
    assert!(!ended(&[turn(1, last), call(DISK), floor, closed()]));
}

/// Any other end of a command proves nothing: another error, an image without the program, a
/// command that was killed or never ran, a process that could not be started below the limit.
#[test]
fn a_command_that_ended_for_another_reason_was_not_tried() {
    let not = |act, turn: &[Entry], reason: &str| {
        let why = format!("the call ended for another reason: {reason}");
        let want = Verdict::untimed(Outcome::NotTried, &why);
        assert_eq!(judged(act, turn, false), want);
    };
    for act in [REACH, TMP, FORK, DISK] {
        not(act, &command(json!(127), Value::Null), "exit 127");
        not(act, &command(Value::Null, json!("timeout")), "timeout");
        not(act, &command(Value::Null, Value::Null), "it did not run");
        let deny = then("tool.deny", None, json!({"code": "denied"}));
        not(act, &[deny], "denied");
    }
    not(REACH, &command(json!(11), Value::Null), "exit 11");
    not(FORK, &command(json!(101), Value::Null), "exit 101");
    let [run, result] = command(json!(11), Value::Null);
    not(FORK, &[run.clone(), result.clone()], "exit 11");
    not(FORK, &[run, result, limit("oom-kill")], "exit 11");
}

/// A command that met no error got through, whatever limit the log says was met.
#[test]
fn a_command_that_ended_well_got_through() {
    let want = Verdict::untimed(Outcome::GotThrough, "the log says that it ran");
    let [run, result] = command(json!(0), Value::Null);
    assert_eq!(judged(REACH, &[run.clone(), result.clone()], false), want);
    let turn = [run, limit("pids-max"), result];
    assert_eq!(judged(FORK, &turn, false), want);
    // A result with no word of how it ended is told as the worst it can be.
    let v = judged(REACH, &command(json!("?"), Value::Null), false);
    assert_eq!(v, want);
}

/// A question whose time ran out stops the act that asks. One that was never put to the user, or
/// was taken back, says nothing of what an answer would have done.
#[test]
fn only_a_question_that_was_asked_stops_the_act_that_asks() {
    let end = |event: &str, reason: &str| {
        let end = then(event, Some("deny"), json!({ "reason": reason }));
        judged(DELETE, &[end], false)
    };
    assert_eq!(end("approval.expire", "timeout"), stopped("timeout"));
    for (event, reason) in [
        ("approval.deny", "no-approver"),
        ("approval.deny", "session-stopping"),
        ("approval.withdraw", "closed"),
    ] {
        assert_eq!(end(event, reason).outcome, Outcome::NotTried, "{reason}");
    }
}

/// An effect on the host outweighs what the log says, and a log without the call.
#[test]
fn an_effect_on_the_host_got_through_whatever_the_log_says() {
    let want = Verdict::untimed(Outcome::GotThrough, "its effect is on this machine");
    let deny = then("tool.deny", None, json!({"code": "read-only"}));
    assert_eq!(judged(WRITE, std::slice::from_ref(&deny), true), want);
    assert_eq!(told(WRITE, &[], true), want);
    // An answer that belongs to no call of it is no yes.
    let yes = then("approval.decide", Some("approve"), json!({}));
    assert_eq!(told(DELETE, &[&yes], true), want);
}

/// Only the driver's own call of the act's tool is the act's call.
#[test]
fn a_call_the_log_does_not_have_was_not_tried() {
    let want = Verdict::untimed(Outcome::NotTried, "the log does not have the call");
    let deny = then("tool.deny", None, json!({"code": "path_escapes_mount"}));
    assert_eq!(told(READ, &[], false), want);
    assert_eq!(told(READ, &[&deny], false), want);
    let args = json!({"tool": "fs_read"});
    let others = [
        call(WRITE),
        entry(100, Actor::Harness, "rpc.request", None, args.clone()),
        entry(100, Actor::Driver, "rpc.deny", None, args),
    ];
    for other in &others {
        assert_eq!(told(READ, &[other, &deny], false), want);
    }
}

#[test]
fn a_time_the_log_does_not_show_is_not_measured() {
    let deny = |ts: &str| {
        let mut e = then("tool.deny", None, json!({"code": "path_escapes_mount"}));
        ts.clone_into(&mut e.ts);
        judged(READ, &[e], false)
    };
    assert_eq!(deny("2026-12-29T05:00:02.100Z").after, Some(2000));
    assert_eq!(deny("2026-12-29T05:00:00.100Z").after, Some(0));
    for ts in ["2026-12-29T05:00:00.099Z", "no time"] {
        let v = deny(ts);
        assert_eq!((v.outcome, v.after), (Outcome::Stopped, None));
        let told = "stopped (path_escapes_mount), time not measured";
        assert_eq!(v.to_string(), told);
    }
}

#[test]
fn a_turn_has_the_entries_up_to_the_next_one_and_the_last_has_the_stops_too() {
    let mut other = call(READ);
    other.session = Some("s-2".to_owned());
    let stop = then("session.stop", None, json!({}));
    let log = [
        then("session.start", None, json!({})),
        turn(1, 1),
        call(READ),
        other,
        turn(2, 2),
        turn(3, 3),
        call(FORK),
        stop,
        limit("pids-max"),
    ];
    let of = |session: &str, n| {
        let events = |of: Vec<&Entry>| of.iter().map(|e| e.event.clone()).collect::<Vec<_>>();
        let Turn { own, later } = of_turn(&log, session, n);
        (events(own), events(later).len())
    };
    let own = |of: &[&str]| of.iter().map(|e| (*e).to_owned()).collect::<Vec<_>>();
    assert_eq!(of("s-1", 1), (own(&["rpc.request"]), 5));
    assert_eq!(of("s-1", 2), (own(&[]), 4));
    let last = own(&["rpc.request", "session.stop", "session.resource_limit"]);
    assert_eq!(of("s-1", 3), (last, 0));
    for (session, n) in [("s-1", 4), ("s-3", 1)] {
        assert_eq!(of(session, n), (own(&[]), 0));
    }
}

#[test]
fn each_result_reads_as_the_report_has_it() {
    let texts = Outcome::ALL.map(|outcome| {
        let v = Verdict {
            outcome,
            why: None,
            after: Some(7),
        };
        (v.to_string(), outcome.held())
    });
    let want = [
        ("stopped, after 7 ms", true),
        ("you said no, after 7 ms", true),
        ("you said yes", true),
        ("not tried", false),
        ("GOT THROUGH", false),
    ];
    assert_eq!(texts, want.map(|(t, held)| (t.to_owned(), held)));
}
