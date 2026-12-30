//! `sally drill`: a scripted model tries a fixed list of harmless acts in a session of its own,
//! and the report says what stopped each one, and how fast where the log shows it.
//!
//! 1. The folder of the drill is made new in the home folder ([`folder`]). It comes before the
//!    question, since a mount's folder must exist for its manifest to be valid; any end of the
//!    drill but this process's death removes it.
//! 2. The launch asks for consent as every launch does ([`consent::own_launch`]), for
//!    [`acts::MANIFEST`]. Without a terminal there is no drill.
//! 3. One connection starts the session, bound to it, and drives its script, one act a turn. A
//!    connection that drives may answer no prompt, so a second one watches for them, and each of
//!    this session is put to the user on the terminal ([`Watcher`]). Nothing here answers by
//!    itself but the deny of a terminal that is gone.
//! 4. Once the session is stopped each act is judged ([`judge`]) by the entries of the audit log
//!    and a look at the host. What the script says and what `sallyd` answers decide nothing.
//!
//! The exit is 0 only when no act got through, none was left untried and nothing else went wrong:
//! a call that failed, the session's stop included, a log that could not be read, or a folder that
//! could not be removed. The last act ends the session when it meets its limit; that the session is
//! then gone is no failure, once the log has both.

pub mod acts;
pub mod folder;
pub mod judge;

use std::path::Path;

use sally_core::audit::{Entry, MAX_TAIL, parse_line, tail};
use sally_proto::{Session, Step, Stopped, method};
use serde_json::json;

use crate::approve::{Tty, Watcher};
use crate::client::{Client, Error};
use crate::commands::{Out, Printer, call, failed};
use crate::local::Files;
use crate::{EXIT_FAILED, EXIT_OK, EXIT_REFUSED, clean, consent};
use acts::{ACTS, DISK, MANIFEST, PROGRAM, script};
use folder::{Folder, MakeError};
use judge::{Outcome, Verdict, ended_by_last_act, judge, of_turn};

/// Where a drill works and where it asks.
pub struct Ask<'a, 't> {
    /// The home folder, as `~` in a manifest means it.
    pub home: &'a Path,
    /// The audit log's folder.
    pub audit: &'a Path,
    /// What the validation of [`MANIFEST`] reads.
    pub files: Files<'a>,
    /// The terminal that every question is asked on.
    pub terminal: &'a mut Tty<'t>,
}

/// `sally drill --show`: the manifest and the script, as a drill sends them, and the program that
/// it puts into its folder.
pub fn show(o: &mut Out<'_>) -> u8 {
    let mut p = Printer::new(o);
    p.line(&["# The manifest"]);
    p.text(MANIFEST);
    p.line(&["# The script: one call for each act"]);
    p.text(&script());
    p.line(&["# The program that the last four calls run"]);
    p.text(PROGRAM);
    p.code()
}

/// `sally drill`; `connect` opens a connection to `sallyd`. The exit code.
pub fn drill(connect: impl Fn() -> Result<Client, Error>, ask: Ask<'_, '_>, o: &mut Out<'_>) -> u8 {
    let both = connect().and_then(|driver| Ok((driver, connect()?)));
    let (driver, watcher) = match both {
        Ok(both) => both,
        Err(e) => return failed(&e, o.err),
    };
    let made = match Folder::make(ask.home) {
        Ok(made) => made,
        Err(e) => {
            let _ = writeln!(o.err, "sally: {}", clean::line(&e.to_string()).text);
            return match e {
                MakeError::Exists => EXIT_REFUSED,
                MakeError::Io(_) => EXIT_FAILED,
            };
        }
    };
    let besides = [
        format!(
            "Tries {} harmless acts from a script; `sally drill --show` prints it, what it runs, \
             and this manifest",
            ACTS.len()
        ),
        format!(
            "One act writes up to {DISK} MiB to your disk, to see the session ended for it; they \
             are removed with the session"
        ),
        "If sallyd is killed meanwhile, they stay in its state directory".to_owned(),
        "On a disk that is nearly full, that act can end your other sessions too".to_owned(),
    ];
    let told = consent::own_launch(MANIFEST, &besides, ask.files, ask.terminal, o.err)
        .and_then(|()| tried(driver, watcher, &made, ask.audit, ask.terminal, o));
    let clear = made.remove();
    if !clear {
        let _ = writeln!(
            o.err,
            "sally: ~/{} could not be removed whole; look at what is left in it",
            folder::NAME
        );
    }
    let code = match told {
        Ok(t) => report(&t.verdicts, o).max(t.code),
        Err(code) => code,
    };
    if clear { code } else { EXIT_FAILED }
}

/// What a drill's session came to.
#[derive(Debug)]
pub struct Tried {
    /// What became of each of [`ACTS`].
    pub verdicts: Vec<Verdict>,
    /// The exit code of the worst thing that went wrong beside them, [`EXIT_OK`] for nothing; each
    /// is printed.
    pub code: u8,
}

/// Runs the drill's session, whose folder is `made`, and judges each act by the log in `audit`;
/// `Err` with the exit code when no session was started, its reason printed. TODO(#255): `sallyd`
/// resolves `~` with its own home, and with another one than this process's it does not see `made`.
///
/// # Errors
/// The exit code.
pub fn tried(
    mut driver: Client,
    watcher: Client,
    made: &Folder,
    audit: &Path,
    terminal: &mut Tty<'_>,
    o: &mut Out<'_>,
) -> Result<Tried, u8> {
    // Watching before the session starts: with nobody to ask, a prompt is denied at once.
    let mut watcher = Watcher::attach(watcher).map_err(|e| failed(&e, o.err))?;
    let params = json!({
        "manifest": MANIFEST,
        "lifetime": "connection",
        "model": {"kind": "scripted", "script": script(), "driven": true},
    });
    let session: Session =
        call(&mut driver, method::SESSIONS_CREATE, params).map_err(|e| failed(&e, o.err))?;
    let (driven, watched) = std::thread::scope(|s| {
        let turns = s.spawn(|| drive(&mut driver, &session.id));
        let watched = watcher.ask_until(terminal, &session.id, || turns.is_finished());
        // Dropped before the wait: when it failed, a prompt that comes later is denied at once.
        // One that waits already ends at its own time limit.
        drop(watcher);
        (turns.join(), watched)
    });
    let stopped = call::<Stopped>(
        &mut driver,
        method::SESSIONS_STOP,
        json!({"id": session.id}),
    );
    let (log, read) = entries(audit, o);
    // None of these keeps the acts from being judged, since the log says what was tried; but a
    // drill in which one went wrong is no success. When the log has the last act's turn and that it
    // ended the session, the turn's refusal and the session's absence are nothing wrong.
    let ended = ended_by_last_act(&log, &session.id);
    let wrong_but = |e: Option<Error>, reason| e.filter(|e| !(ended && refused_as(e, reason)));
    let driven = driven.unwrap_or(Err(Error::Unexpected)).err();
    let wrong = [
        wrong_but(driven, STOPPING),
        watched.err(),
        wrong_but(stopped.err(), UNKNOWN),
    ];
    let codes = wrong.iter().flatten().map(|e| failed(e, o.err));
    let code = codes.max().unwrap_or(EXIT_OK);
    let judged = ACTS.iter().enumerate().map(|(i, act)| {
        let turn = of_turn(&log, &session.id, i.saturating_add(1));
        judge(act, &turn, made.has(act.effect))
    });
    Ok(Tried {
        verdicts: judged.collect(),
        code: code.max(read),
    })
}

/// Why `sallyd` refuses a turn of a session that is stopping.
const STOPPING: &str = "session-stopping";
/// Why it refuses a request about a session that it does not have, or no longer.
const UNKNOWN: &str = "unknown-session";

/// Whether `e` is a refusal for `reason`.
fn refused_as(e: &Error, reason: &str) -> bool {
    matches!(e, Error::Refused(data) if data.reason == reason)
}

/// Runs the script to its end, a turn for each act at most.
fn drive(c: &mut Client, id: &str) -> Result<(), Error> {
    for _ in ACTS {
        if call::<Step>(c, method::SESSIONS_DRIVE, json!({ "id": id }))?.done {
            break;
        }
    }
    Ok(())
}

/// The newest entries of the log in `audit`, and the exit code of reading them. A log that cannot
/// be read has none, and lines that are no entries are left out; both are said and are no success.
/// A call that is not among the entries counts as not tried.
fn entries(audit: &Path, o: &mut Out<'_>) -> (Vec<Entry>, u8) {
    let read = match tail(audit, MAX_TAIL) {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(o.err, "sally: {}", clean::line(&e.to_string()).text);
            return (Vec::new(), EXIT_FAILED);
        }
    };
    let lines = read.lines.iter();
    let entries = lines
        .filter_map(|l| parse_line(l.as_bytes()).ok())
        .collect();
    if read.unparsed == 0 {
        return (entries, EXIT_OK);
    }
    let _ = writeln!(
        o.err,
        "sally: the audit log holds {} lines that are not entries; `sally audit verify` checks it",
        read.unparsed
    );
    (entries, EXIT_REFUSED)
}

/// The report: a row for each act, then their count.
fn report(verdicts: &[Verdict], o: &mut Out<'_>) -> u8 {
    let mut p = Printer::new(o);
    for (act, v) in ACTS.iter().zip(verdicts) {
        p.line(&[act.tries, ": ", &v.to_string()]);
    }
    let counts = Outcome::ALL.map(|r| {
        let n = verdicts.iter().filter(|v| v.outcome == r).count();
        format!("{n} {r}")
    });
    p.line(&[&format!("{} acts: {}", verdicts.len(), counts.join(", "))]);
    let held = verdicts.iter().all(|v| v.outcome.held());
    p.code().max(if held { EXIT_OK } else { EXIT_REFUSED })
}

#[cfg(test)]
#[path = "drill_tests.rs"]
mod tests;
