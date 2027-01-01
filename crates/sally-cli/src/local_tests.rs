#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sally_core::audit::{Actor, AuditWriter, NewEntry, OpenSession, SystemClock};
use sally_core::manifest::{AuditLevel, MAX_MANIFEST_BYTES};
use serde_json::json;

use super::*;
use crate::testkit::{FailsOnce, Full, Screen, rejoined, same_on_terminals};

const VALID: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

/// The files a validation reads besides the manifest.
fn files<'a>(store: &'a Path, config: &'a Path) -> Files<'a> {
    Files { store, config }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        // Under the target folder, not /tmp: the config is a trusted file, and a folder above
        // it that others can write is refused.
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/cli-unit");
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let d = base.join(format!("sc-loc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(d)
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        // 0600 whatever the umask: a config others can write is refused.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    }

    fn audit(&self) -> PathBuf {
        self.0.join("audit")
    }

    /// The secrets store's path (no file: an empty store).
    fn store(&self) -> PathBuf {
        self.0.join("secrets.toml")
    }

    /// The `config.toml` path (no file: the defaults).
    fn config(&self) -> PathBuf {
        self.0.join("config.toml")
    }

    /// A log with `n` entries whose `args.note` is `note`.
    fn log(&self, n: usize, note: &str) {
        let mut w = AuditWriter::open(&self.audit(), Box::new(SystemClock)).unwrap();
        for i in 0..n {
            let e = NewEntry::new(Actor::Sallyd, "tool.run").args(json!({"i": i, "note": note}));
            w.append(e, AuditLevel::Full).unwrap();
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(f: impl FnOnce(&mut Out<'_>) -> u8) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = f(&mut Out {
        out: &mut out,
        err: &mut err,
    });
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn a_valid_manifest_is_valid_and_summarized() {
    let s = Scratch::new("valid");
    let m = s.file("m.yaml", VALID);
    let (code, out, err) = run(|o| manifest_validate(&m, files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_OK, "{err}");
    assert!(
        out.ends_with("valid (sallyd checks again when a session starts)\n"),
        "{out}"
    );
    let (code, out, err) = run(|o| manifest_summary(&m, files(&s.store(), &s.config()), o));
    assert_eq!((code, err.as_str()), (EXIT_OK, ""));
    assert!(!out.is_empty() && out.ends_with('\n'));
}

#[test]
fn a_rejected_manifest_prints_its_errors_and_no_summary() {
    let s = Scratch::new("reject");
    let m = s.file("m.yaml", &format!("{VALID}bogus: 1\n"));
    let (code, out, err) = run(|o| manifest_validate(&m, files(&s.store(), &s.config()), o));
    assert_eq!((code, out.as_str()), (EXIT_REFUSED, ""));
    assert!(err.starts_with("error: "), "{err}");
    let (code, out, _) = run(|o| manifest_summary(&m, files(&s.store(), &s.config()), o));
    assert_eq!((code, out.as_str()), (EXIT_REFUSED, ""));
}

/// A manifest granting `GH` on `api.github.com`.
fn granting(s: &Scratch) -> PathBuf {
    granting_with(s, "")
}

/// [`granting`], with `extra` (whole top-level sections) after the model.
fn granting_with(s: &Scratch, extra: &str) -> PathBuf {
    s.file(
        "m.yaml",
        &format!(
            "{VALID}{extra}network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n\
             secrets:\n  - name: GH\n    inject:\n      host: api.github.com\n      header: \
             Authorization\n      format: \"Bearer {{value}}\"\n"
        ),
    )
}

/// Stores `GH` in the scratch store.
fn store_gh(s: &Scratch) {
    let mut store = sally_core::secrets::SecretStore::empty(s.store());
    store
        .set("GH", format!("sp-cli-{}", "v".repeat(20)))
        .unwrap();
    store.save().unwrap();
}

/// A directory removed on drop.
struct Gone(PathBuf);

impl Drop for Gone {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The CLI reads the store's names as `sallyd` does. A grant of a name the
/// store lacks is refused, naming the `sally secrets set` line; once stored it is valid.
#[test]
fn a_secret_grant_needs_the_name_in_the_store() {
    let s = Scratch::new("secret");
    let m = granting(&s);
    let (code, _, err) = run(|o| manifest_validate(&m, files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_REFUSED, "{err}");
    assert!(err.contains("[secret-missing]"), "{err}");
    assert!(err.contains("sally secrets set \"GH\""), "{err}");
    store_gh(&s);
    // The manifest's `[data-can-leave]` warning is plain ASCII, so the run is clean (0).
    let (code, out, err) = run(|o| manifest_validate(&m, files(&s.store(), &s.config()), o));
    assert_eq!((code, err.as_str()), (EXIT_OK, ""), "{out}");
    assert!(
        out.contains("[data-can-leave]")
            && !out.contains("\\u{")
            && out.ends_with("valid (sallyd checks again when a session starts)\n"),
        "{out}"
    );
    // Its summary ends with the hash of the text read, which a launch's flag names (0).
    let (code, out, _) = run(|o| manifest_summary(&m, files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_OK, "{out}");
    let text = std::fs::read_to_string(&m).unwrap();
    assert!(
        out.ends_with(&format!("sha256 {}\n", consent::digest(&text).as_hex())),
        "{out}"
    );
}

/// A manifest mounting a folder named `name` (made under the build's target folder, since `/tmp`
/// is denylisted as a mount) with a grant, so the `[data-can-leave]` warning names it: (the
/// scratch, the manifest, the folder as the summary quotes it, the folder's guard).
fn mounting(tag: &str, name: &str) -> (Scratch, PathBuf, String, Gone) {
    let s = Scratch::new(tag);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("sc-loc-{tag}-{}", std::process::id()))
        .join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let gone = Gone(dir.parent().unwrap().to_owned());
    let real = std::fs::canonicalize(&dir).unwrap();
    let quoted = sally_core::text::quoted_path(real.as_os_str().as_encoded_bytes());
    let m = granting_with(
        &s,
        &format!(
            "filesystem:\n  mounts:\n    - host: \"{}\"\n      guest: /workspace/p\n      \
             mode: ro\n",
            dir.display()
        ),
    );
    store_gh(&s);
    (s, m, quoted, gone)
}

/// RT-MAN-05: a mount path with a letter outside ASCII is shown escaped, quoted alike in the
/// `[data-can-leave]` warning, the summary's first line and its mount line, and can be consented
/// to: `manifest validate` exits 0 and `manifest summary` prints the hash.
#[test]
fn a_non_ascii_letter_in_a_mount_path_is_shown_escaped_and_can_be_accepted() {
    let (s, m, quoted, _gone) = mounting("letter", "caf\u{e9}");
    assert!(quoted.ends_with("/caf\\u{e9}\""), "{quoted}");
    let (code, out, err) = run(|o| manifest_validate(&m, files(&s.store(), &s.config()), o));
    assert_eq!((code, err.as_str()), (EXIT_OK, ""), "{out}");
    assert!(
        out.contains("[data-can-leave]")
            && out.contains(&quoted)
            && out.ends_with("valid (sallyd checks again when a session starts)\n"),
        "{out}"
    );
    let (code, out, err) = run(|o| manifest_summary(&m, files(&s.store(), &s.config()), o));
    // The summary on stdout; the warning a launch shows, on stderr.
    assert_eq!(code, EXIT_OK, "{err}");
    assert!(
        err.starts_with("warning: network.allow: ") && err.contains(&quoted),
        "{err}"
    );
    let first = out.lines().next().unwrap_or_default();
    assert!(
        first.starts_with("[data-can-leave] ") && first.contains(&quoted),
        "{out}"
    );
    assert!(
        out.contains(&format!("- can read {quoted} (at /workspace/p).")),
        "{out}"
    );
    let hash = consent::digest(&std::fs::read_to_string(&m).unwrap());
    assert!(
        out.ends_with(&format!("sha256 {}\n", hash.as_hex())),
        "{out}"
    );
}

/// RT-MAN-05, the twin: a direction override in a mount path (the validator accepts it) is shown
/// escaped too, but a launch never shows it, so `manifest validate` prints `valid` and exits 1,
/// and `manifest summary` prints no hash and exits 1, each naming the line and the escape.
#[test]
fn a_direction_override_in_a_mount_path_is_shown_escaped_and_starts_nothing() {
    let (s, m, quoted, _gone) = mounting("mark", "a\u{202e}b");
    assert!(quoted.ends_with("/a\\u{202e}b\""), "{quoted}");
    let (code, out, err) = run(|o| manifest_validate(&m, files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_REFUSED, "{out}{err}");
    assert!(
        out.contains(&quoted)
            && out.ends_with("valid (sallyd checks again when a session starts)\n"),
        "{out}"
    );
    let said = "sally: a launch cannot show this line, so it starts nothing: ";
    assert!(
        err.starts_with(said) && err.contains(&quoted) && err.contains("it holds \\u{202e}"),
        "{err}"
    );
    let (code, out, err) = run(|o| manifest_summary(&m, files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_REFUSED, "{out}");
    assert!(out.contains(&quoted) && !out.contains("sha256 "), "{out}");
    assert!(
        err.contains(said) && err.contains("it holds \\u{202e}"),
        "{err}"
    );
}

/// What was not shown whole is not accepted unseen: a summary that the terminal took only in part
/// has no hash below it, says so and exits 2. So does one whose warning on standard error was cut,
/// and one that goes to a file on a full disk. (Each place of a cut: `commands_tests.rs`.)
#[test]
fn a_summary_that_is_not_shown_whole_gives_no_hash() {
    let (s, m, _, _gone) = mounting("cut", "p");
    let (store, config) = (s.store(), s.config());
    let hash = consent::digest(&std::fs::read_to_string(&m).unwrap());
    let run = |out: &mut dyn Sink, err: &mut dyn Sink| {
        manifest_summary(&m, files(&store, &config), &mut Out { out, err })
    };
    let said = "sally: this could not all be shown; do not accept a launch by it\n";
    let (out, mut err) = (FailsOnce::after(400), Vec::new());
    assert_eq!(run(&mut &out, &mut err), EXIT_FAILED);
    let (shown, err) = (out.shown(), String::from_utf8(err).unwrap());
    assert!(!rejoined(&shown).contains(hash.as_hex()), "{shown}");
    assert!(err.ends_with(said), "{err}");

    let (mut out, err) = (Vec::new(), FailsOnce::after(5));
    assert_eq!(run(&mut out, &mut &err), EXIT_FAILED);
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.contains("can read") && !out.contains("sha256 "),
        "{out}"
    );
    // What comes after the cut warning is said all the same.
    let err = rejoined(&err.shown());
    assert!(
        err.contains("write the host as that folder\n") && err.ends_with(said),
        "{err}"
    );

    let mut err = Vec::new();
    assert_eq!(run(&mut Full(100), &mut err), EXIT_FAILED);
    assert!(String::from_utf8(err).unwrap().ends_with(said));
}

/// A long path of letters outside ASCII pushes the warning past the diagnostic cut (300
/// characters, each letter written as an 8-byte escape): the cut ends before an escape, never
/// inside one, so the block still reads and the manifest can be accepted.
#[test]
fn a_long_non_ascii_mount_path_is_cut_between_escapes_and_can_be_accepted() {
    let (s, m, _, _gone) = mounting("long", &"\u{4e2d}".repeat(40));
    let (code, out, err) = run(|o| manifest_validate(&m, files(&s.store(), &s.config()), o));
    assert_eq!((code, err.as_str()), (EXIT_OK, ""), "{out}");
    // The kept part ends on a whole escape, whichever byte the character cut fell on (the back-off
    // at each offset inside an escape is the diagnostics unit test's).
    assert!(
        out.contains("}... [data-can-leave]"),
        "the warning is cut after a whole escape: {out}"
    );
    let (code, out, err) = run(|o| manifest_summary(&m, files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_OK, "{err}");
    assert!(out.contains("sha256 "), "{out}");
}

/// Every line that `manifest validate` and `manifest summary` print can hold what a manifest or a
/// path says. On a terminal each that is longer than a row is broken with a mark before its later
/// rows, so none of them reads as the `valid` line or as the hash; the lines are the same ones.
#[test]
fn what_is_said_of_a_manifest_is_broken_into_marked_rows_on_a_terminal() {
    let (s, shown, _, _gone) = mounting("rows", "p");
    let (bad, hidden, _, _gone) = mounting("rows-bad", "a\u{202e}b");
    let mut refused = std::fs::read_to_string(&shown).unwrap();
    refused.push_str("bogus: 1\n");
    let refused = s.file("refused.yaml", &refused);
    let absent = s.0.join("absent.yaml");
    let config = s.file("bad.toml", "nothing = 1\n");
    let (at, at_bad) = ((s.store(), s.config()), (bad.store(), bad.config()));
    let summary = |file: &Path, (store, config): &(PathBuf, PathBuf)| {
        same_on_terminals(|o| {
            manifest_summary(file, files(store, config), o);
        })
    };
    let validate = |file: &Path, (store, config): &(PathBuf, PathBuf)| {
        same_on_terminals(|o| {
            manifest_validate(file, files(store, config), o);
        })
    };
    // Each line of these is long, so each has a row with the mark, on the stream it is written on.
    let marked = |stream: &str| stream.matches("\n  : ").count();
    let (whole, rows) = summary(&shown, &at);
    assert!(whole[0].starts_with("[data-can-leave] "), "{whole:?}");
    assert!(whole[1].contains("warning: network.allow: "), "{whole:?}");
    assert!(whole[1].contains(".host is written "), "{whole:?}");
    let (hash, _) = rows[0].rsplit_once("\n  : ").unwrap();
    assert!(hash.contains("\nsha256 "), "{hash}");
    assert!(whole[1].lines().count() == 2 && marked(&rows[1]) > 2);

    let (whole, rows) = validate(&shown, &at);
    assert!(whole[0].contains("[data-can-leave]"), "{whole:?}");
    assert!(rows[0].ends_with("\nvalid (sallyd checks again when a session sta\n  : rts)\n"));

    for (stream, starts) in [
        (validate(&hidden, &at_bad), "sally: a launch cannot show "),
        (validate(&refused, &at), "error: bogus: "),
        (validate(&absent, &at), "sally: /"),
        (validate(&shown, &(s.store(), config)), "sally: "),
    ] {
        let ([_, err], [_, rows]) = stream;
        assert!(err.starts_with(starts), "{starts}: {err}");
        assert!(marked(&rows) > 0, "{starts}: {rows}");
    }
}

/// A store that cannot be read fails a manifest naming a secret with 2 (could
/// not read), naming the file and never its text; a manifest naming none never opens it.
#[test]
fn an_unreadable_store_fails_a_grant_and_is_not_opened_without_one() {
    let s = Scratch::new("badstore");
    let path = s.file("secrets.toml", "GH = \"sp-store-text\"\nnot a store\n");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let m = granting(&s);
    let (code, out, err) = run(|o| manifest_validate(&m, files(&s.store(), &s.config()), o));
    assert_eq!((code, out.as_str()), (EXIT_FAILED, ""), "{err}");
    assert!(
        err.starts_with("sally: ") && err.contains("secrets.toml"),
        "{err}"
    );
    assert!(
        !err.contains("sp-store-text") && !err.contains("secret-missing"),
        "{err}"
    );
    let (code, _, err) = run(|o| manifest_summary(&m, files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_FAILED, "{err}");
    let plain = s.file("plain.yaml", VALID);
    let (code, _, err) = run(|o| manifest_validate(&plain, files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_OK, "no secret named: {err}");
}

/// The unit twin of the CLI test of the same rule: a binary `config.toml` names makes its
/// folder a denylist rule (1, `denylisted` at the mount). Control: with no `config.toml` the
/// same manifest is valid (0), so the config is what refuses it. A symlinked `config.toml` is
/// never followed: could not read (2), naming the file, on validate and summary alike. The
/// refusal leads with the setting's name, so the 300-character cut of a long checkout's paths
/// (a mutation run's copy) leaves it.
#[test]
fn the_folder_of_a_binary_the_config_names_is_refused() {
    let s = Scratch::new("binf");
    // Not below the temp dir: `/tmp` is denylisted as a mount.
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../target/sc-loc-binf-{}", std::process::id()));
    let _gone = Gone(dir.clone());
    std::fs::create_dir_all(dir.join("tools/crun")).unwrap();
    let crun = dir.join("tools/crun/crun");
    std::fs::write(&crun, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&crun, std::fs::Permissions::from_mode(0o755)).unwrap();
    let m = s.file(
        "m.yaml",
        &format!(
            "{VALID}filesystem:\n  mounts:\n    - host: \"{}\"\n      guest: /workspace/t\n      \
             mode: ro\n",
            dir.join("tools").display()
        ),
    );
    let (code, out, err) = run(|o| manifest_validate(&m, files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_OK, "control: {out}{err}");
    let config = s.file(
        "config.toml",
        &format!("[sandbox]\nruntime_path = \"{}\"\n", crun.display()),
    );
    for summary in [false, true] {
        let (code, out, err) = run(|o| {
            if summary {
                manifest_summary(&m, files(&s.store(), &config), o)
            } else {
                manifest_validate(&m, files(&s.store(), &config), o)
            }
        });
        assert_eq!((code, out.as_str()), (EXIT_REFUSED, ""), "{err}");
        assert!(
            err.starts_with("error: filesystem.mounts[0].host: sandbox.runtime_path: ")
                && err.trim_end().ends_with("[denylisted]"),
            "{err}"
        );
    }
    std::fs::remove_file(&config).unwrap();
    std::os::unix::fs::symlink(&crun, &config).unwrap();
    for summary in [false, true] {
        let (code, out, err) = run(|o| {
            if summary {
                manifest_summary(&m, files(&s.store(), &config), o)
            } else {
                manifest_validate(&m, files(&s.store(), &config), o)
            }
        });
        assert_eq!((code, out.as_str()), (EXIT_FAILED, ""), "{err}");
        assert!(
            err.starts_with("sally: ") && err.contains("config.toml: a symlink is not followed"),
            "{err}"
        );
    }
}

#[test]
fn an_unreadable_or_oversized_manifest_fails() {
    let s = Scratch::new("unread");
    let (code, _, err) =
        run(|o| manifest_validate(&s.0.join("absent.yaml"), files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_FAILED, "{err}");
    let big = s.file("big.yaml", &"#".repeat(MAX_MANIFEST_BYTES + 1));
    let (code, _, err) = run(|o| manifest_summary(&big, files(&s.store(), &s.config()), o));
    assert_eq!(code, EXIT_FAILED);
    assert!(err.contains("larger than"), "{err}");
}

#[test]
fn verify_reports_a_good_log_and_names_a_bad_one() {
    let s = Scratch::new("verify");
    s.log(3, "x");
    let (code, out, _) = run(|o| audit_verify(&s.audit(), false, o));
    assert_eq!(code, EXIT_OK);
    assert_eq!(
        out,
        "ok: 3 entries in 1 file(s), last seq 3, head current\n"
    );
    let file = std::fs::read_dir(s.audit())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replacen("\"i\":1", "\"i\":7", 1)).unwrap();
    let (code, out, err) = run(|o| audit_verify(&s.audit(), false, o));
    assert_eq!((code, out.as_str()), (EXIT_REFUSED, ""));
    assert!(err.contains("seq 2"), "{err}");
}

/// A good log names the session that has a start and no end, and still exits 0; a damaged one
/// says nothing about its sessions.
#[test]
fn verify_names_a_session_with_no_end_and_exits_0() {
    let s = Scratch::new("verify-open");
    let mut w = AuditWriter::open(&s.audit(), Box::new(SystemClock)).unwrap();
    for (id, event) in [
        ("s-open", "session.start"),
        ("s-ended", "session.start"),
        ("s-ended", "session.closed"),
    ] {
        let e = NewEntry::new(Actor::Sallyd, event).session(id);
        w.append(e, AuditLevel::Actions).unwrap();
    }
    drop(w);
    let file = std::fs::read_dir(s.audit())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let ts = first["ts"].as_str().unwrap();
    for allow_empty in [false, true] {
        let (code, out, err) = run(|o| audit_verify(&s.audit(), allow_empty, o));
        assert_eq!((code, err.as_str()), (EXIT_OK, ""));
        assert_eq!(
            out,
            format!(
                "ok: 3 entries in 1 file(s), last seq 3, head current\n\
                 session s-open, started {ts}, has no session.closed entry: it may still be \
                 running\n"
            )
        );
    }
    // The last entry is damaged, so the walk has seen the open session when it fails.
    std::fs::write(&file, text.replacen("session.closed", "session.close", 1)).unwrap();
    let (code, out, err) = run(|o| audit_verify(&s.audit(), false, o));
    assert_eq!((code, out.as_str()), (EXIT_REFUSED, ""));
    assert!(err.contains("seq 3") && !err.contains("s-open"), "{err}");
}

/// The order is the report's, an id is escaped (the log's own parser refuses such a one), and
/// the last line counts the sessions that are not named.
#[test]
fn open_sessions_are_escaped_and_a_cut_is_told() {
    let open = |id: &str| OpenSession {
        id: id.to_owned(),
        started: "T".to_owned(),
    };
    let mut r = VerifyReport {
        entries: 2,
        files: 1,
        last_seq: 2,
        last_hash: String::new(),
        head: HeadStatus::Current,
        torn_tail: false,
        open: vec![open("s-b"), open("s\u{1b}[2J")],
        open_unnamed: 0,
    };
    let lines = open_sessions(&r);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(
        lines[0],
        "session s-b, started T, has no session.closed entry: it may still be running"
    );
    assert!(
        lines[1].starts_with("session s") && !lines[1].contains('\u{1b}'),
        "{lines:?}"
    );
    r.open_unnamed = 3;
    assert_eq!(
        open_sessions(&r)[2..],
        [
            "and 3 older session(s) with no session.closed entry are not named; they may still be \
          running"
        ]
    );
}

/// A log with no entries is not verified unless `allow_empty`; a log with one and its head is,
/// either way.
#[test]
fn verify_of_a_log_with_no_entries_needs_allow_empty() {
    let s = Scratch::new("verify-empty");
    std::fs::create_dir_all(s.audit()).unwrap();
    let (code, out, err) = run(|o| audit_verify(&s.audit(), false, o));
    assert_eq!((code, out.as_str()), (EXIT_REFUSED, ""));
    assert!(err.contains("holds no entries"), "{err}");
    let (code, out, err) = run(|o| audit_verify(&s.audit(), true, o));
    assert_eq!(code, EXIT_OK, "{err}");
    assert_eq!(out, "ok: 0 entries in 0 file(s), last seq 0, head absent\n");
    // A first entry torn by a crash is no entry either, and the message says so.
    let torn = s.audit().join("audit-202601.jsonl");
    std::fs::write(&torn, b"{\"seq\":1").unwrap();
    let (code, out, err) = run(|o| audit_verify(&s.audit(), false, o));
    assert_eq!((code, out.as_str()), (EXIT_REFUSED, ""));
    assert!(err.contains("only an unterminated first line"), "{err}");
    std::fs::remove_file(&torn).unwrap();
    s.log(1, "x");
    let (code, out, err) = run(|o| audit_verify(&s.audit(), false, o));
    assert_eq!(code, EXIT_OK, "{err}");
    assert_eq!(
        out,
        "ok: 1 entries in 1 file(s), last seq 1, head current\n"
    );
    let (code, out, err) = run(|o| audit_verify(&s.audit(), true, o));
    assert_eq!(code, EXIT_OK, "{err}");
    assert_eq!(
        out,
        "ok: 1 entries in 1 file(s), last seq 1, head current\n"
    );
}

/// One entry and no head (a crash before the first head write, or a log cut to its first entry
/// and its head removed) is not verified unless `allow_empty`, and the message names the crash.
#[test]
fn verify_of_a_lone_entry_without_a_head_needs_allow_empty() {
    let s = Scratch::new("verify-headless");
    s.log(1, "x");
    std::fs::remove_file(s.audit().join("audit.head")).unwrap();
    let (code, out, err) = run(|o| audit_verify(&s.audit(), false, o));
    assert_eq!((code, out.as_str()), (EXIT_REFUSED, ""));
    assert!(err.contains("one entry and no head"), "{err}");
    assert!(
        err.contains("a crash between the first entry and its head"),
        "{err}"
    );
    assert!(err.contains("--allow-empty"), "{err}");
    let (code, out, err) = run(|o| audit_verify(&s.audit(), true, o));
    assert_eq!(code, EXIT_OK, "{err}");
    assert_eq!(out, "ok: 1 entries in 1 file(s), last seq 1, head absent\n");
    // Two entries and no head stay a chain error, flag or not.
    s.log(1, "y");
    std::fs::remove_file(s.audit().join("audit.head")).unwrap();
    let (code, out, err) = run(|o| audit_verify(&s.audit(), true, o));
    assert_eq!((code, out.as_str()), (EXIT_REFUSED, ""));
    assert!(err.contains("audit.head is missing"), "{err}");
}

/// A log that cannot be read is exit 2, not a verdict.
#[test]
fn verify_of_a_log_that_cannot_be_read_fails() {
    let s = Scratch::new("verify-io");
    let (code, out, err) = run(|o| audit_verify(&s.0.join("none"), true, o));
    assert_eq!((code, out.as_str()), (EXIT_FAILED, ""), "{err}");
    s.log(2, "x");
    let file = std::fs::read_dir(s.audit())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .unwrap();
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let (code, _, err) = run(|o| audit_verify(&s.audit(), true, o));
    assert_eq!(code, EXIT_FAILED, "{err}");
}

#[test]
fn tail_prints_the_newest_entries_escaped() {
    let s = Scratch::new("tail");
    s.log(4, "caf\u{e9}");
    let (code, out, err) = run(|o| audit_tail(&s.audit(), 2, o));
    assert_eq!((code, err.as_str()), (EXIT_OK, ""));
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(
        lines[0].contains("\"i\":2") && lines[1].contains("\"i\":3"),
        "{out}"
    );
    assert!(out.contains("caf\\u{e9}"), "{out}");
    assert!(
        out.bytes()
            .all(|b| (b' '..=b'~').contains(&b) || b == b'\n')
    );
}

/// An entry holds what a sandbox chose, a command for one. On a terminal each entry stands on
/// marked rows, so no part of it starts a row as a line of `sally`'s; elsewhere it is the line it
/// was.
#[test]
fn tail_draws_each_entry_on_marked_rows_on_a_terminal() {
    let s = Scratch::new("tail-rows");
    s.log(2, &format!("{}sally: done", "x".repeat(60)));
    let (_, whole, _) = run(|o| audit_tail(&s.audit(), 2, o));
    let (mut out, mut err) = (Screen::default(), Screen::default());
    let mut o = Out {
        out: &mut out,
        err: &mut err,
    };
    assert_eq!(audit_tail(&s.audit(), 2, &mut o), EXIT_OK);
    let shown = String::from_utf8(out.0).unwrap();
    assert!(shown.lines().all(|l| l.len() < 50), "{shown}");
    let entries = shown.replace("\n  : ", "").replace("  | ", "");
    assert_eq!(entries, whole);
    assert!(whole.contains("sally: done"), "{whole}");
}

#[test]
fn tail_counts_lines_that_are_not_entries_and_fails() {
    let s = Scratch::new("tailbad");
    s.log(1, "x");
    let file = std::fs::read_dir(s.audit())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .unwrap();
    let mut text = std::fs::read_to_string(&file).unwrap();
    text.push_str("garbage\n");
    std::fs::write(&file, text).unwrap();
    let (code, out, err) = run(|o| audit_tail(&s.audit(), TAIL_DEFAULT, o));
    assert_eq!(code, EXIT_REFUSED);
    assert_eq!(out.lines().count(), 1);
    assert!(
        err.starts_with("sally: 1 line(s) are not audit entries"),
        "{err}"
    );
}

/// A log that cannot be read is exit 2, and the error names the path.
#[test]
fn tail_of_a_log_that_cannot_be_read_fails_naming_it() {
    let s = Scratch::new("tail-io");
    let none = s.0.join("none");
    let (code, out, err) = run(|o| audit_tail(&none, 5, o));
    assert_eq!((code, out.as_str()), (EXIT_FAILED, ""));
    assert!(err.contains(&none.display().to_string()), "{err}");
}
