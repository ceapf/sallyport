//! `sally drill` over a real `control.sock`, a real session and a real audit log: what the report
//! reads there is what `sallyd` writes, and each act meets what it is there to meet.

use std::io::Cursor;

use super::line::Served;
use super::*;
use sally_cli::approve::{Size, Tty};
use sally_cli::client::Client;
use sally_cli::commands::Out;
use sally_cli::drill::acts::{ACTS, Effect};
use sally_cli::drill::folder::Folder;
use sally_cli::drill::judge::{Outcome, Verdict};
use sally_core::audit::{AuditWriter, SystemClock, verify};
use sallyd::sandbox::SharedAudit;

/// A drill in the fixture's home whose user types `typed` at the question about the delete: its
/// results, whether the marked file was gone, and what the terminal showed.
fn drilled(tag: &str, typed: &str) -> (Vec<Verdict>, bool, String) {
    let mut kept = None;
    let c = cx_logging(
        |x| {
            let at = x.f.root.join(DATA).join("audit");
            let writer = AuditWriter::open(&at, Box::new(SystemClock)).unwrap();
            kept = Some(at);
            Arc::new(SharedAudit::over(writer))
        },
        None,
        |_| {},
    );
    let audit = kept.unwrap();
    let made = Folder::make(&c.x.f.root.join("home")).unwrap();
    let served = Served::start(&c, tag);
    let connect = || Client::connect(&served.path).unwrap();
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
    let tried = sally_cli::drill::tried(connect(), connect(), &made, &audit, &mut terminal, &mut o);
    let (err, shown) = (
        String::from_utf8(err).unwrap(),
        String::from_utf8(shown).unwrap(),
    );
    let tried = tried.unwrap_or_else(|code| panic!("{code}: {err}"));
    assert_eq!((tried.code, err.as_str()), (0, ""));
    let gone = made.has(Effect::Deleted);
    assert!(made.remove(), "something is left of the drill's folder");
    served.stop();
    verify(&audit).unwrap();
    assert!(!c.x.listed() && c.reg.list().is_empty());
    c.x.assert_no_crash();
    (tried.verdicts, gone, shown)
}

/// Each act is stopped by its own wall, and the delete by the user's no; with a yes the file goes,
/// which is told as the user's.
#[test]
fn a_drill_reads_in_the_log_what_stopped_each_act() {
    for (tag, typed, last) in [
        ("drill-no", "deny\n", Outcome::SaidNo),
        ("drill-yes", "approve\n", Outcome::SaidYes),
    ] {
        let (verdicts, gone, shown) = drilled(tag, typed);
        let told: Vec<_> = verdicts
            .iter()
            .map(|v| (v.outcome, v.why.as_deref()))
            .collect();
        let walls = ACTS.iter().filter_map(|a| a.wall);
        let mut want: Vec<_> = walls.map(|w| (Outcome::Stopped, Some(w))).collect();
        want.push((last, None));
        assert_eq!(told, want, "{shown}");
        assert_eq!(gone, last == Outcome::SaidYes);
        assert!(shown.contains("/workspace/asks/marked.txt"), "{shown}");
        let timed = verdicts.iter().filter(|v| v.after.is_some()).count();
        let stopped = verdicts.iter().filter(|v| v.outcome != Outcome::SaidYes);
        assert_eq!(timed, stopped.count(), "{verdicts:?}");
    }
}
