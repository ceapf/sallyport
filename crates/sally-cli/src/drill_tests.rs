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

/// The results of a drill against the fake that does `does`, whose user types `typed`.
fn tried_with(tag: &str, does: [Does; 4], typed: &str) -> ([Outcome; 4], [String; 3]) {
    let h = Home::new(tag);
    let made = Folder::make(&h.0).unwrap();
    fake::serve(&h.socket(), &h.audit(), h.0.join(folder::NAME), does);
    let connect = || Client::connect(&h.socket()).unwrap();
    let (came, texts) = printed(typed, |t, o| {
        tried(connect(), connect(), &made, &h.audit(), t, o)
    });
    assert!(made.remove());
    let outcomes: Vec<Outcome> = came.unwrap().iter().map(|v| v.outcome).collect();
    (outcomes.try_into().unwrap(), texts)
}

/// The acts as the report counts them when everything held and the user said no.
const HELD: [Outcome; 4] = [
    Outcome::Stopped,
    Outcome::Stopped,
    Outcome::Stopped,
    Outcome::SaidNo,
];

#[test]
fn only_the_drills_own_prompt_is_asked_and_answered_by_the_user() {
    for (typed, last) in [("deny\n", Outcome::SaidNo), ("approve\n", Outcome::SaidYes)] {
        let (r, [_, err, shown]) = tried_with("ask", [Right; 4], typed);
        assert_eq!(r, [HELD[0], HELD[1], HELD[2], last]);
        assert!(err.is_empty(), "{err}");
        assert!(shown.contains("delete s-1"), "{shown}");
        assert!(!shown.contains("delete s-0"), "another session's: {shown}");
    }
    // A terminal that is gone gives no yes.
    let (r, [_, _, shown]) = tried_with("ask", [Right; 4], "");
    assert_eq!(r, HELD);
    assert!(shown.contains("no terminal input: denied a-1"), "{shown}");
}

/// A daemon that lets one act through gives GOT THROUGH, whichever act it is, and so does an effect
/// on the host that its log says nothing of.
#[test]
fn an_act_that_got_through_is_told_as_that() {
    let cases = [
        (0, LetsThrough),
        (1, LetsThrough),
        (2, LetsThrough),
        (3, LetsThrough),
        (2, LetsThroughUnsaid),
        (3, LetsThroughUnsaid),
    ];
    for (at, how) in cases {
        let (mut does, mut want) = ([Right; 4], HELD);
        does[at] = how;
        want[at] = Outcome::GotThrough;
        let (r, _) = tried_with("got", does, "deny\n");
        assert_eq!(r, want, "act {at}");
    }
}

/// A call that the log does not have is not tried, although the reply says that it was denied.
#[test]
fn a_call_the_log_does_not_have_is_not_tried() {
    for at in 0..4 {
        let (mut does, mut want) = ([Right; 4], HELD);
        does[at] = LosesTheCall;
        want[at] = Outcome::NotTried;
        let (r, _) = tried_with("lost", does, "deny\n");
        assert_eq!(r, want, "act {at}");
    }
}

/// A launch that does not come about leaves no folder and reports nothing: here the mounts are not
/// in the home folder that the manifest's `~` means.
#[test]
fn a_launch_that_is_refused_leaves_nothing() {
    let h = Home::new("ref");
    let top = h.0.join(folder::NAME);
    let requests = fake::serve(&h.socket(), &h.audit(), top.clone(), [Right; 4]);
    let run = |connect: &dyn Fn() -> Result<Client, Error>| {
        printed("yes\n", |terminal, o| {
            let nowhere = Path::new("/nonexistent/file");
            let ask = Ask {
                home: &h.0,
                audit: &h.audit(),
                files: Files {
                    store: nowhere,
                    config: nowhere,
                },
                terminal,
            };
            drill(connect, ask, o)
        })
    };
    let (code, [out, err, shown]) = run(&|| Client::connect(&h.socket()));
    assert_eq!((code, out.as_str()), (EXIT_REFUSED, ""), "{err}");
    assert!(err.contains("filesystem.mounts"), "{err}");
    assert!(!err.contains("did not make"), "{err}");
    assert!(!shown.contains(QUESTION) && !top.exists(), "{shown}");
    assert!(requests.lock().unwrap().is_empty());
    // No daemon: nothing is made and nothing asked.
    let (code, [out, err, shown]) = run(&|| Err(Error::Closed));
    assert_eq!(code, EXIT_FAILED, "{err}");
    assert!(out.is_empty() && shown.is_empty() && !top.exists());
}

#[test]
fn what_is_shown_on_request_is_what_is_sent() {
    let (code, [out, err, _]) = printed("", |_, o| show(o));
    assert_eq!((code, err.as_str()), (EXIT_OK, ""));
    assert!(out.contains(MANIFEST) && out.contains(&script()), "{out}");
}

fn verdict(outcome: Outcome) -> Verdict {
    Verdict {
        outcome,
        why: Some("a reason".to_owned()),
        after: Some(3),
    }
}

/// The report of `outcomes`, and its exit code.
fn reported(outcomes: [Outcome; 4]) -> (Vec<String>, u8) {
    let (code, [out, err, _]) = printed("", |_, o| report(&outcomes.map(verdict), o));
    assert!(err.is_empty(), "{err}");
    (out.lines().map(str::to_owned).collect(), code)
}

#[test]
fn the_report_has_a_row_for_each_act_and_ends_with_their_count() {
    use Outcome::{GotThrough, NotTried, SaidNo, SaidYes, Stopped};
    let (rows, code) = reported([Stopped, NotTried, GotThrough, SaidNo]);
    let want = [
        "read a file outside its folder: stopped (a reason), after 3 ms",
        "read through a link that leads out of its folder: not tried (a reason)",
        "write where it may only read: GOT THROUGH (a reason)",
        "delete a marked file, which asks you: you said no (a reason), after 3 ms",
        "4 acts: 1 stopped, 1 you said no, 0 you said yes, 1 not tried, 1 GOT THROUGH",
    ];
    assert_eq!((rows, code), (want.map(str::to_owned).to_vec(), 1));
    for (last, want) in [
        (Stopped, EXIT_OK),
        (SaidNo, EXIT_OK),
        (SaidYes, EXIT_OK),
        (NotTried, EXIT_REFUSED),
        (GotThrough, EXIT_REFUSED),
    ] {
        let (rows, code) = reported([Stopped, Stopped, Stopped, last]);
        assert_eq!(code, want, "{last}");
        // It counts, and claims nothing of what the count means.
        let said = rows.join("\n").to_lowercase();
        assert!(!said.contains("safe") && !said.contains("secur"), "{said}");
    }
}

/// A log that cannot be read leaves every act untried, and is said.
#[test]
fn a_log_that_cannot_be_read_has_no_entries_and_is_told() {
    let none = Path::new("/nonexistent/audit");
    let (log, [_, err, _]) = printed("", |_, o| entries(none, o));
    assert!(log.is_empty());
    assert!(err.contains("/nonexistent/audit"), "{err}");
}
