//! The commands that need no daemon: `manifest validate|summary`
//! and `audit verify|tail`. They read files of the user's own (the secrets store's names too,
//! when a manifest names a secret); nothing here writes.
//!
//! A local manifest verdict is advisory for `manifest validate|summary`: `sallyd` validates
//! again, against the host facts it read at start, when a session starts. At a launch the same
//! validation ([`validated_text`]) is a gate that can only refuse ([`crate::consent`]).

use std::io;
use std::path::Path;

use sally_core::audit::{HeadStatus, VerifyErrorKind, VerifyReport, tail, verify};
use sally_core::config::read_config;
use sally_core::manifest::{HostEnv, Rejected, Validated, load, summary};
use sally_core::secrets::StoreNames;

use crate::commands::{Out, Printer, read_manifest};
use crate::marked::Sink;
use crate::{EXIT_FAILED, EXIT_OK, EXIT_REFUSED, clean, consent, marked};

/// The default and the most entries `audit tail` prints.
pub const TAIL_DEFAULT: usize = 20;

/// The user's own files a local validation reads besides the manifest.
#[derive(Debug, Clone, Copy)]
pub struct Files<'a> {
    /// The secrets store, for its names.
    pub store: &'a Path,
    /// `config.toml`, for the binaries it names (their folders are denylist rules).
    pub config: &'a Path,
}

/// Loads `path` as `sallyd` does: the CLI's host facts and the names in the secrets store,
/// read through the same catalog type, only if the manifest names a secret. A
/// store that cannot be read is a failure to read (2), never a missing name.
pub(crate) fn validated(
    path: &Path,
    files: Files<'_>,
    o: &mut Out<'_>,
) -> Result<(String, Validated, HostEnv), u8> {
    let text = read_manifest(path).map_err(|e| {
        marked::tell(o.err, &format!("sally: {}: {e}", path.display()));
        EXIT_FAILED
    })?;
    let (v, env) = validated_text(&text, files, o.err)?;
    Ok((text, v, env))
}

/// Validates `text` as [`validated`] does, its reasons on `err`: rejected 1; the host facts,
/// `config.toml` or the store unreadable 2. Returns the host facts it validated under, read
/// once. A launch calls it on the text it read once, before anything is shown.
pub(crate) fn validated_text(
    text: &str,
    files: Files<'_>,
    err: &mut dyn Sink,
) -> Result<(Validated, HostEnv), u8> {
    let fail = |e: &dyn std::fmt::Display, err: &mut dyn Sink| {
        marked::tell(err, &format!("sally: {e}"));
        EXIT_FAILED
    };
    // The file sallyd reads at its start, through the same reader. TODO(#255): sallyd's copy
    // is read at another time, so a folder rule may differ (it only ever adds a refusal). So
    // do the rules sallyd alone makes: the folders it holds from its start for the binaries it
    // runs, and the default runtime's when the setting is unset (sallyd only ever refuses more).
    let config = read_config(files.config).map_err(|e| fail(&e, err))?;
    let env = HostEnv::from_process(&config).map_err(|e| fail(&e, err))?;
    let names = StoreNames::new(files.store.to_owned());
    let verdict = load(text, &env, &names);
    if let Some(e) = names.failed() {
        return Err(fail(&e, err));
    }
    verdict.map(|v| (v, env)).map_err(|r| rejected(&r, err))
}

/// Prints every error and warning of a rejected manifest (checked) to `err`. A missing secret's
/// error names the `sally secrets set` line that stores it.
fn rejected(r: &Rejected, err: &mut dyn Sink) -> u8 {
    for d in r.errors.iter().chain(&r.warnings) {
        marked::tell(err, &d.to_string());
    }
    EXIT_REFUSED
}

/// `sally manifest validate FILE`: 0 valid (its warnings, then the `valid` line, on `out`; 1
/// instead when one of them fails the clean-check, or when a launch could not show its block,
/// which [`unshowable`] names on `err`), 1 rejected (errors and warnings on `err`), 2
/// unreadable (the manifest, the host facts, `config.toml`, or the secrets store when the
/// manifest names a secret).
pub fn manifest_validate(path: &Path, files: Files<'_>, o: &mut Out<'_>) -> u8 {
    let (_, v, _) = match validated(path, files, o) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let mut p = Printer::new(o);
    for w in &v.warnings {
        p.own(&[&w.to_string()]);
    }
    p.own(&["valid (sallyd checks again when a session starts)"]);
    match consent::block(&v) {
        Ok(_) => p.code(),
        Err(dirty) => unshowable(p.o.err, &dirty),
    }
}

/// Says on `err` that a launch cannot show `dirty` (a line of its block, escaped, with the
/// reason), so it starts nothing; 1.
pub(crate) fn unshowable(err: &mut dyn Sink, dirty: &str) -> u8 {
    let why = format!("sally: a launch cannot show this line, so it starts nothing: {dirty}");
    let _ = marked::own(err, &why);
    EXIT_REFUSED
}

/// `sally manifest summary FILE`: the plain-English summary of a valid manifest only, validated
/// against the same files as `manifest validate` is, then a last line
/// `sha256 <hex>`: the hash of the text read, which a launch's `--accept-manifest` names. The
/// warnings and acknowledged risks a launch shows go to `err`, so a review sees everything the
/// hash accepts, and so does a mount host not written as the folder it is (a launch accepted by
/// the hash alone refuses it). A manifest whose launch block holds a line that cannot be shown
/// starts nothing: no hash for it, and 1. Nor is there one when some of this was not taken where it
/// was written: 2.
pub fn manifest_summary(path: &Path, files: Files<'_>, o: &mut Out<'_>) -> u8 {
    let (text, v, env) = match validated(path, files, o) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let reviewed = review(&v, &env, o.err);
    let shown = consent::block(&v);
    let mut p = Printer::new(o);
    p.own_text(&summary(&v.manifest));
    match shown {
        Ok(_) => p.value(&reviewed, &[&["sha256 ", consent::digest(&text).as_hex()]]),
        Err(dirty) => unshowable(p.o.err, &dirty),
    }
}

/// What a review of `v` says on `err` besides its summary: each warning and acknowledged risk, and
/// a mount host that is not written as the folder it is.
///
/// # Errors
/// `err` did not take all of it.
pub(crate) fn review(v: &Validated, env: &HostEnv, err: &mut dyn Sink) -> io::Result<()> {
    let hosts = v.manifest.check_hosts_as_written(&env.home);
    let said = consent::besides_summary(v).into_iter();
    said.chain(hosts.err().map(|e| e.to_string()))
        .map(|line| marked::own(err, &clean::line(&line).text))
        .fold(Ok(()), io::Result::and)
}

/// `sally audit verify`: 0 verified; 1 the log failed verification (the first
/// bad `seq` is named), or holds no entry a head confirms and `allow_empty` is false
/// (RT-AUD-01: removing every file of the log and its head leaves a chain with nothing to
/// break, and so does cutting it to its first entry and removing the head); 2 the log could
/// not be read (a missing directory, a file that cannot be opened, or one replaced by a
/// directory or symlink). Scripts treat any non-zero as not verified. With 0, the lines after
/// the first name the sessions with no recorded end ([`open_sessions`]), which does not change
/// the exit code.
pub fn audit_verify(dir: &Path, allow_empty: bool, o: &mut Out<'_>) -> u8 {
    match verify(dir) {
        Ok(r) => match unconfirmed(&r).filter(|_| !allow_empty) {
            Some(why) => {
                let _ = writeln!(
                    o.err,
                    "sally: the audit log holds {why}; --allow-empty accepts a log nothing has \
                     been written to yet, or whose first write did not finish"
                );
                EXIT_REFUSED
            }
            None => {
                let _ = writeln!(o.out, "{}", report(&r));
                for l in open_sessions(&r) {
                    let _ = writeln!(o.out, "{l}");
                }
                EXIT_OK
            }
        },
        Err(e) => {
            let _ = writeln!(o.err, "sally: {}", clean::line(&e.to_string()).text);
            if e.kind == VerifyErrorKind::Unreadable {
                EXIT_FAILED
            } else {
                EXIT_REFUSED
            }
        }
    }
}

/// Why a log that verified holds no entry a head confirms, or `None` when it holds one: no
/// entries at all, or one entry and no head. Both are what a first write cut short leaves, and
/// what removing the files, or all but the first entry, and the head leaves.
fn unconfirmed(r: &VerifyReport) -> Option<&'static str> {
    match (r.entries, r.head) {
        (0, _) if r.torn_tail => {
            Some("only an unterminated first line (a crash during the first write?)")
        }
        (0, _) => Some("no entries, so its files and head may have been removed"),
        (1, HeadStatus::Absent) => Some(
            "one entry and no head (a crash between the first entry and its head?), so it may \
             have been cut to its first entry and its head removed",
        ),
        _ => None,
    }
}

/// A line for each session with a start and no end, the newest first, and one that counts those
/// not named. An id is data: it is escaped.
fn open_sessions(r: &VerifyReport) -> Vec<String> {
    let named = r.open.iter().map(|s| {
        let line = format!(
            "session {}, started {}, has no session.closed entry: it may still be running",
            s.id, s.started
        );
        clean::line(&line).text
    });
    let cut = (r.open_unnamed > 0).then(|| {
        format!(
            "and {} older session(s) with no session.closed entry are not named; they may still \
             be running",
            r.open_unnamed
        )
    });
    named.chain(cut).collect()
}

fn report(r: &VerifyReport) -> String {
    let head = match r.head {
        HeadStatus::Current => "current",
        HeadStatus::LogAhead => "behind the log (an append in flight)",
        HeadStatus::Absent => "absent",
    };
    let torn = if r.torn_tail {
        "; an unterminated last line was ignored"
    } else {
        ""
    };
    format!(
        "ok: {} entries in {} file(s), last seq {}, head {head}{torn}",
        r.entries, r.files, r.last_seq
    )
}

/// `sally audit tail [-n N]`: the newest entries, one line each, escaped (it does not verify). An
/// entry can hold what a sandbox chose, so on a terminal each stands on marked rows.
/// TODO(#120): `--follow` across rotation, and `--session`/`--event` filters.
/// 1 when a line in the files read was not an entry; 2 when the log could not be read.
pub fn audit_tail(dir: &Path, n: usize, o: &mut Out<'_>) -> u8 {
    let t = match tail(dir, n) {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(o.err, "sally: {}", clean::line(&e.to_string()).text);
            return EXIT_FAILED;
        }
    };
    for l in &t.lines {
        // Escaped, not clean-checked: these bytes come from disk, not from a reply `sallyd`
        // promised clean, so an escape here is no sign of a fault and does not change the code.
        let _ = marked::item(o.out, &sally_core::text::escape(l.as_bytes()));
    }
    if t.unparsed > 0 {
        let _ = writeln!(
            o.err,
            "sally: {} line(s) are not audit entries and were not shown; run `sally audit \
             verify`",
            t.unparsed
        );
        return EXIT_REFUSED;
    }
    EXIT_OK
}

#[cfg(test)]
#[path = "local_tests.rs"]
mod tests;
