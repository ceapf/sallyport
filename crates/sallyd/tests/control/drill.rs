//! `sally drill` over a real `control.sock`, a real session and a real audit log: what the report
//! reads there is what `sallyd` writes, and each act meets what it is there to meet: the commands'
//! acts only on an image that has Python.

use std::io::Cursor;

use super::line::Served;
use super::*;
use common::built::built_image;
use sally_cli::approve::{Size, Tty};
use sally_cli::client::Client;
use sally_cli::commands::Out;
use sally_cli::drill::acts::Effect;
use sally_cli::drill::folder::Folder;
use sally_cli::drill::judge::{Outcome, Verdict};
use sally_core::audit::{AuditWriter, SystemClock, verify};
use sallyd::daemon::bundled::Bundled;
use sallyd::daemon::crash::{CrashReceiver, CrashReporter};
use sallyd::daemon::unaudited::Notes;
use sallyd::sandbox::{
    CleanupSchedule, DiskFloor, ImageRef, Launcher, LauncherParts, ScanLimits, SharedAudit,
    read_storage,
};

/// Gives `x` a launcher over the same parts whose entries go to `audit`, the sessions' log, as the
/// daemon's do; the fixture's own keeps them in memory. What its tasks' panics are read from.
fn launch_into(x: &mut Lx, audit: Arc<dyn AuditSink>) -> CrashReceiver {
    let (crash, crashes) = CrashReporter::channel();
    let notes = std::fs::File::open(x.f.root.join("notes")).unwrap();
    x.launcher = Launcher::new(LauncherParts {
        podman: x.podman.clone(),
        runtime: x.runtime.clone(),
        storage: rt().block_on(read_storage(&x.podman)).unwrap(),
        ids: ids(),
        xdg_runtime_dir: x.xdg.clone(),
        audit_dir: x.audit_dir.clone(),
        sessions: Arc::clone(&x.sessions),
        audit,
        limits: ScanLimits::default(),
        disk_floor: DiskFloor::default(),
        egress: x.starter.clone(),
        redactors: Arc::clone(&x.redactors),
        oplog: x.oplog.clone(),
        installation: x.installation.clone(),
        bundled: Bundled::default(),
        crash,
        cleanup: CleanupSchedule::PRODUCTION,
        spawner: x.steps.clone(),
        notes: Arc::new(Notes::open(&notes).unwrap()),
        core_pattern: "/proc/sys/kernel/core_pattern".into(),
        find_card: no_card,
        look_limit: sallyd::sandbox::card::LOOK_LIMIT,
    });
    crashes
}

/// Whether anything in `dir` or below it has the name `name`.
fn holds(dir: &Path, name: &str) -> bool {
    std::fs::read_dir(dir).unwrap().any(|e| {
        let e = e.unwrap();
        e.file_name() == name || (e.file_type().unwrap().is_dir() && holds(&e.path(), name))
    })
}

/// A drill in the fixture's home, in a workspace of `image`, whose user types `typed` at the
/// question about the delete: its results, whether the marked file was gone, and what the terminal
/// showed.
fn drilled(image: ImageRef, tag: &str, typed: &str) -> (Vec<Verdict>, bool, String) {
    let (mut kept, mut crashes) = (None, None);
    let c = cx_logging(
        image,
        |x| {
            let at = x.f.root.join(DATA).join("audit");
            let writer = AuditWriter::open(&at, Box::new(SystemClock)).unwrap();
            kept = Some(at);
            let log: Arc<dyn AuditSink> = Arc::new(SharedAudit::over(writer));
            crashes = Some(launch_into(x, Arc::clone(&log)));
            log
        },
        None,
        |_| {},
    );
    let (audit, mut crashes) = (kept.unwrap(), crashes.unwrap());
    let made = Folder::make(&c.x.f.root.join("home")).unwrap();
    let served = Served::start(&c, tag);
    let connect = || Client::connect(&served.path).unwrap();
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
    // What filled the disk went with the session.
    assert!(!holds(&c.x.f.root, "filled"));
    assert!(!c.x.listed() && c.reg.list().is_empty());
    c.x.assert_no_crash();
    if let Ok(crash) = crashes.try_recv() {
        panic!("task {} panicked: {}", crash.task, crash.payload);
    }
    (tried.verdicts, gone, shown)
}

/// What a drill gives whose tools' acts each met their wall and whose user `said`, with what became
/// of its four commands.
fn want(said: Outcome, commands: [(Outcome, &str); 4]) -> Vec<(Outcome, Option<&str>)> {
    let stopped = |code| (Outcome::Stopped, Some(code));
    let mut want = vec![
        stopped("path_escapes_mount"),
        stopped("path_escapes_mount"),
        stopped("read-only"),
        (said, None),
    ];
    want.extend(commands.map(|(outcome, why)| (outcome, Some(why))));
    want
}

/// The results and reasons of `verdicts`.
fn told(verdicts: &[Verdict]) -> Vec<(Outcome, Option<&str>)> {
    let told = verdicts.iter().map(|v| (v.outcome, v.why.as_deref()));
    told.collect()
}

/// Each act of a tool is stopped by its own wall, and the delete by the user's no; with a yes the
/// file goes, which is told as the user's. The test image has no Python, so no command of the drill
/// ran: that is told as not tried, never as stopped.
#[test]
fn a_drill_reads_in_the_log_what_stopped_each_act() {
    let missing = "the call ended for another reason: exit 127";
    for (tag, typed, said) in [
        ("drill-no", "deny\n", Outcome::SaidNo),
        ("drill-yes", "approve\n", Outcome::SaidYes),
    ] {
        let (verdicts, gone, shown) = drilled(test_image(), tag, typed);
        let want = want(said, [(Outcome::NotTried, missing); 4]);
        assert_eq!(told(&verdicts), want, "{shown}");
        assert_eq!(gone, said == Outcome::SaidYes);
        assert!(shown.contains("/workspace/asks/marked.txt"), "{shown}");
        let timed: Vec<_> = verdicts.iter().map(|v| v.after.is_some()).collect();
        let no = said == Outcome::SaidNo;
        assert_eq!(timed[..4], [true, true, true, no], "{verdicts:?}");
        assert_eq!(timed[4..], [false; 4], "{verdicts:?}");
    }
}

/// On the image that `make images` builds, which has Python, the four commands meet their walls
/// too. The last one's limit ends the session, whose entry has the time, and nothing goes wrong
/// beside the acts.
#[test]
#[ignore = "needs the built workspace image (make images first): target/images/images.lock"]
fn a_drill_on_the_built_image_meets_every_wall() {
    let (verdicts, _, shown) = drilled(built_image("workspace"), "drill-built", "deny\n");
    let walls = ["ENETUNREACH", "ENOSPC", "pids-max", "stage-size"];
    let commands = walls.map(|why| (Outcome::Stopped, why));
    assert_eq!(told(&verdicts), want(Outcome::SaidNo, commands), "{shown}");
    assert!(verdicts[7].after.is_some(), "{verdicts:?}");
}
