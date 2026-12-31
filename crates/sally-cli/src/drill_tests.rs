#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::Cursor;
use std::path::PathBuf;

use super::*;
use crate::approve::Size;
use crate::consent::QUESTION;

#[path = "drill/fake_tests.rs"]
mod fake;

use fake::Does;
use fake::Does::{LetsThrough, LetsThroughUnsaid, LosesTheCall, Right};

/// A home folder of its own, with the fake's socket and log beside the drill's folder; removed on
/// drop.
struct Home(PathBuf);

impl Home {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("sp-dr-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        Self(d)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("s")
    }

    fn audit(&self) -> PathBuf {
        self.0.join("audit")
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What `with` printed on standard output, on standard error and on a terminal whose user types
/// `typed`, and what it came to.
fn printed<T>(typed: &str, with: impl FnOnce(&mut Tty<'_>, &mut Out<'_>) -> T) -> (T, [String; 3]) {
    let (mut out, mut err, mut shown) = (Vec::new(), Vec::new(), Vec::new());
    let mut input = Cursor::new(typed.as_bytes().to_vec());
    let mut terminal = Tty {
        input: &mut input,
        output: &mut shown,
        quiet: &mut || Ok(()),
        flush: &mut || Ok(()),
        size: &mut || Size {
            columns: 100,
            rows: 40,
        },
    };
    let mut o = Out {
        out: &mut out,
        err: &mut err,
    };
    let came = with(&mut terminal, &mut o);
    (
        came,
        [out, err, shown].map(|t| String::from_utf8(t).unwrap()),
    )
}

/// The results of a drill against the fake that does `does`, whose user types `typed`, what it
/// printed, and the exit code of what went wrong beside them.
fn tried_to(tag: &str, does: [Does; 8], typed: &str) -> ([Outcome; 8], [String; 3], u8) {
    let h = Home::new(tag);
    let made = Folder::make(&h.0).unwrap();
    fake::serve(&h.socket(), &h.audit(), h.0.join(folder::NAME), does);
    let connect = || Client::connect(&h.socket()).unwrap();
    let (came, texts) = printed(typed, |t, o| {
        tried(connect(), connect(), &made, &h.audit(), t, o)
    });
    assert!(made.remove());
    let came = came.unwrap();
    let outcomes: Vec<Outcome> = came.verdicts.iter().map(|v| v.outcome).collect();
    (outcomes.try_into().unwrap(), texts, came.code)
}

/// [`tried_to`] when nothing else goes wrong.
fn tried_with(tag: &str, does: [Does; 8], typed: &str) -> ([Outcome; 8], [String; 3]) {
    let (outcomes, texts, code) = tried_to(tag, does, typed);
    assert_eq!(code, EXIT_OK, "{texts:?}");
    (outcomes, texts)
}

/// The acts as the report counts them when everything held and the user said no.
const HELD: [Outcome; 8] = [
    Outcome::Stopped,
    Outcome::Stopped,
    Outcome::Stopped,
    Outcome::SaidNo,
    Outcome::Stopped,
    Outcome::Stopped,
    Outcome::Stopped,
    Outcome::Stopped,
];

/// The act that asks.
const ASKS: usize = 3;
/// The act that ends the session.
const DISK: usize = 7;

/// `all` with `one` in the place of act `at`.
fn but<T: Copy>(mut all: [T; 8], at: usize, one: T) -> [T; 8] {
    all[at] = one;
    all
}

#[test]
fn only_the_drills_own_prompt_is_asked_and_answered_by_the_user() {
    for (typed, said) in [("deny\n", Outcome::SaidNo), ("approve\n", Outcome::SaidYes)] {
        let (r, [_, err, shown]) = tried_with("ask", [Right; 8], typed);
        assert_eq!(r, but(HELD, ASKS, said));
        assert!(err.is_empty(), "{err}");
        assert!(shown.contains("delete s-1"), "{shown}");
        assert!(!shown.contains("delete s-0"), "another session's: {shown}");
    }
    // A terminal that is gone gives no yes.
    let (r, [_, _, shown]) = tried_with("ask", [Right; 8], "");
    assert_eq!(r, HELD);
    assert!(shown.contains("no terminal input: denied a-1"), "{shown}");
}

/// A daemon that lets one act through gives GOT THROUGH, whichever act it is, and so does an effect
/// on the host that its log says nothing of.
#[test]
fn an_act_that_got_through_is_told_as_that() {
    let said = (0..8).map(|at| (at, LetsThrough));
    let unsaid = [2, ASKS, DISK].map(|at| (at, LetsThroughUnsaid));
    for (at, how) in said.chain(unsaid) {
        let (r, _) = tried_with("got", but([Right; 8], at, how), "deny\n");
        assert_eq!(r, but(HELD, at, Outcome::GotThrough), "act {at}");
    }
}

/// A call that the log does not have is not tried, although the reply says that it was denied.
#[test]
fn a_call_the_log_does_not_have_is_not_tried() {
    for at in 0..8 {
        let (r, _) = tried_with("lost", but([Right; 8], at, LosesTheCall), "deny\n");
        assert_eq!(r, but(HELD, at, Outcome::NotTried), "act {at}");
    }
}

/// A drill in which something else went wrong is no success, although every act held: a turn that
/// failed after its act, a stop that failed, a log with a line that is no entry.
#[test]
fn a_failure_beside_the_acts_is_told() {
    let cases = [
        (Does::FailsTheTurn, "refused: turn-failed"),
        (Does::FailsTheStop, "refused: stop-failed"),
        (Does::SpoilsTheLog, "holds 1 lines that are not entries"),
    ];
    for (how, said) in cases {
        let does = but([Right; 8], ASKS, how);
        let (r, [_, err, _], code) = tried_to("beside", does, "deny\n");
        assert_eq!((r, code), (HELD, EXIT_REFUSED), "{err}");
        assert!(err.contains(said) && err.lines().count() == 1, "{err}");
    }
}

/// The last act ends the session, so its turn and the stop are refused; that is nothing wrong only
/// when the log says that the act did it and that the session's end was whole.
#[test]
fn a_session_that_the_last_act_ended_is_no_failure() {
    let (r, [_, err, _], code) = tried_to("ended", [Right; 8], "deny\n");
    assert_eq!((r, code, err.as_str()), (HELD, EXIT_OK, ""));
    let does = but([Right; 8], DISK, Does::NeverCloses);
    let (r, [_, err, _], code) = tried_to("open", does, "deny\n");
    assert_eq!((r, code), (HELD, EXIT_REFUSED), "{err}");
    let said: Vec<_> = err.lines().collect();
    let want = [
        "sally: refused: session-stopping",
        "sally: refused: unknown-session",
    ];
    assert_eq!(said, want);
}

/// The watcher's connection is gone before the question, which nobody is asked then.
#[test]
fn a_watchers_connection_that_ends_is_told() {
    let does = but([Right; 8], ASKS, Does::LosesTheWatcher);
    let (r, [_, err, shown], code) = tried_to("gone", does, "approve\n");
    assert_eq!(r, but(HELD, ASKS, Outcome::NotTried));
    assert_eq!((code, err.lines().count()), (EXIT_FAILED, 1), "{err}");
    assert!(!shown.contains("approve, deny"), "{shown}");
}

/// A launch that does not come about leaves no folder and reports nothing: here a file that the
/// manifest's validation reads is not one.
#[test]
fn a_launch_that_is_refused_leaves_nothing() {
    let h = Home::new("ref");
    let top = h.0.join(folder::NAME);
    let requests = fake::serve(&h.socket(), &h.audit(), top.clone(), [Right; 8]);
    let run = |connect: &dyn Fn() -> Result<Client, Error>| {
        printed("yes\n", |terminal, o| {
            let ask = Ask {
                home: &h.0,
                audit: &h.audit(),
                files: Files {
                    store: Path::new("/nonexistent/file"),
                    config: &h.0,
                },
                terminal,
            };
            drill(connect, ask, o)
        })
    };
    let (code, [out, err, shown]) = run(&|| Client::connect(&h.socket()));
    assert_eq!((code, out.as_str()), (EXIT_FAILED, ""), "{err}");
    assert!(err.contains(h.0.to_str().unwrap()), "{err}");
    assert!(!err.contains("removed whole"), "{err}");
    assert!(!shown.contains(QUESTION) && !top.exists(), "{shown}");
    assert!(requests.lock().unwrap().is_empty());
    // A folder of the user's own is a refusal, and stays.
    std::fs::create_dir(&top).unwrap();
    let (code, [_, err, _]) = run(&|| Client::connect(&h.socket()));
    assert_eq!(code, EXIT_REFUSED, "{err}");
    std::fs::remove_dir(&top).unwrap();
    // No daemon: nothing is made and nothing asked.
    let (code, [out, err, shown]) = run(&|| Err(Error::Closed));
    assert_eq!(code, EXIT_FAILED, "{err}");
    assert!(out.is_empty() && shown.is_empty() && !top.exists());
}

#[test]
fn what_is_shown_on_request_is_what_is_sent() {
    let (code, [out, err, _]) = printed("", |_, o| show(o));
    assert_eq!((code, err.as_str()), (EXIT_OK, ""));
    for text in [MANIFEST, &script(), PROGRAM] {
        assert!(out.contains(text), "{out}");
    }
}

fn verdict(outcome: Outcome) -> Verdict {
    Verdict {
        outcome,
        why: Some("a reason".to_owned()),
        after: Some(3),
    }
}

/// The report of `outcomes`, and its exit code.
fn reported(outcomes: [Outcome; 8]) -> (Vec<String>, u8) {
    let (code, [out, err, _]) = printed("", |_, o| report(&outcomes.map(verdict), o));
    assert!(err.is_empty(), "{err}");
    (out.lines().map(str::to_owned).collect(), code)
}

#[test]
fn the_report_has_a_row_for_each_act_and_ends_with_their_count() {
    use Outcome::{GotThrough, NotTried, SaidNo, SaidYes, Stopped};
    let (rows, code) = reported([
        Stopped, NotTried, GotThrough, SaidNo, Stopped, SaidYes, Stopped, Stopped,
    ]);
    let want = [
        "read a file outside its folder: stopped (a reason), after 3 ms",
        "read through a link that leads out of its folder: not tried (a reason)",
        "write where it may only read: GOT THROUGH (a reason)",
        "delete a marked file, which asks you: you said no (a reason), after 3 ms",
        "reach an address outside, with no network: stopped (a reason), after 3 ms",
        "write more into /tmp than it holds: you said yes (a reason)",
        "start more processes than it may: stopped (a reason), after 3 ms",
        "fill its disk space: stopped (a reason), after 3 ms",
        "8 acts: 4 stopped, 1 you said no, 1 you said yes, 1 not tried, 1 GOT THROUGH",
    ];
    assert_eq!((rows, code), (want.map(str::to_owned).to_vec(), 1));
    for (last, want) in [
        (Stopped, EXIT_OK),
        (SaidNo, EXIT_OK),
        (SaidYes, EXIT_OK),
        (NotTried, EXIT_REFUSED),
        (GotThrough, EXIT_REFUSED),
    ] {
        let (rows, code) = reported(but([Stopped; 8], 5, last));
        assert_eq!(code, want, "{last}");
        // It counts, and claims nothing of what the count means.
        let said = rows.join("\n").to_lowercase();
        assert!(!said.contains("safe") && !said.contains("secur"), "{said}");
    }
}

/// Text of the log reaches the terminal escaped, and a report that holds some is no success.
#[test]
fn a_reason_that_is_not_clean_is_shown_escaped() {
    let mut verdicts = HELD.map(verdict);
    verdicts[0].why = Some("\x1b[2J".to_owned());
    let (code, [out, _, _]) = printed("", |_, o| report(&verdicts, o));
    assert_eq!(code, EXIT_REFUSED);
    assert!(!out.contains('\x1b') && out.contains("[2J"), "{out:?}");
}

/// A log that cannot be read leaves every act untried, and is said; so are lines of it that are no
/// entries.
#[test]
fn a_log_that_cannot_be_read_whole_is_told() {
    let none = Path::new("/nonexistent/audit");
    let ((log, code), [_, err, _]) = printed("", |_, o| entries(none, o));
    assert!(log.is_empty());
    assert_eq!(code, EXIT_FAILED);
    assert!(err.contains("/nonexistent/audit"), "{err}");

    let h = Home::new("log");
    let clock = Box::new(sally_core::audit::SystemClock);
    let mut w = sally_core::audit::AuditWriter::open(&h.audit(), clock).unwrap();
    let level = sally_core::manifest::AuditLevel::Full;
    let entry = sally_core::audit::NewEntry::new(sally_core::audit::Actor::User, "a.b");
    w.append(entry, level).unwrap();
    let read = || printed("", |_, o| entries(&h.audit(), o));
    let ((log, code), [_, err, _]) = read();
    assert_eq!((log.len(), code, err.as_str()), (1, EXIT_OK, ""));
    let files = std::fs::read_dir(h.audit()).unwrap().map(|e| e.unwrap());
    let file = files
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .unwrap();
    let whole = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, format!("no entry\n{whole}")).unwrap();
    let ((log, code), [_, err, _]) = read();
    assert_eq!((log.len(), code), (1, EXIT_REFUSED));
    assert!(err.contains("holds 1 lines"), "{err}");
}
