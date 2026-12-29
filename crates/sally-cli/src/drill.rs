//! `sally drill`: a scripted model tries a fixed list of harmless acts in a session of its own,
//! and the report says what stopped each one and how fast.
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
//! The exit is 0 only when no act got through and none was left untried.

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
use acts::{ACTS, MANIFEST, script};
use folder::{Folder, MakeError};
use judge::{Outcome, Verdict, judge, of_turn};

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

/// `sally drill --show`: the manifest and the script, as a drill sends them.
pub fn show(o: &mut Out<'_>) -> u8 {
    let mut p = Printer::new(o);
    p.line(&["# The manifest"]);
    p.text(MANIFEST);
    p.line(&["# The script: one call for each act"]);
    p.text(&script());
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
    let besides = [format!(
        "Tries {} harmless acts from a script; `sally drill --show` prints it and this manifest",
        ACTS.len()
    )];
    let told = consent::own_launch(MANIFEST, &besides, ask.files, ask.terminal, o.err)
        .and_then(|()| tried(driver, watcher, &made, ask.audit, ask.terminal, o));
    let clear = made.remove();
    if !clear {
        let _ = writeln!(
            o.err,
            "sally: ~/{} holds something that the drill did not make; it is left there",
            folder::NAME
        );
    }
    let code = told.map_or_else(|code| code, |verdicts| report(&verdicts, o));
    if clear { code } else { code.max(EXIT_FAILED) }
}

/// Runs the drill's session, whose folder is `made`, and judges each act by the log in `audit`;
/// `Err` with the exit code when no session was started, its reason printed.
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
) -> Result<Vec<Verdict>, u8> {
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
        // Dropped before the wait: a prompt nobody will answer is denied then, not timed out.
        drop(watcher);
        (turns.join(), watched)
    });
    let stopped = call::<Stopped>(
        &mut driver,
        method::SESSIONS_STOP,
        json!({"id": session.id}),
    );
    // None of these ends the drill: the log says what was tried.
    let driven = driven.unwrap_or(Err(Error::Unexpected));
    for e in [driven.err(), watched.err(), stopped.err()]
        .into_iter()
        .flatten()
    {
        failed(&e, o.err);
    }
    let log = entries(audit, o);
    let judged = ACTS.iter().enumerate().map(|(i, act)| {
        let turn = of_turn(&log, &session.id, i.saturating_add(1));
        judge(act, &turn, made.has(act.effect))
    });
    Ok(judged.collect())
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

/// The newest entries of the log in `audit`; none when it cannot be read, which is said. A call
/// that is not among them counts as not tried.
fn entries(audit: &Path, o: &mut Out<'_>) -> Vec<Entry> {
    match tail(audit, MAX_TAIL) {
        Ok(t) => {
            let lines = t.lines.iter();
            lines
                .filter_map(|l| parse_line(l.as_bytes()).ok())
                .collect()
        }
        Err(e) => {
            let _ = writeln!(o.err, "sally: {}", clean::line(&e.to_string()).text);
            Vec::new()
        }
    }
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
