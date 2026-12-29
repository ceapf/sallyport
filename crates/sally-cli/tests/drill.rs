//! `sally drill` through the binary, on a recorded terminal, against the fake `sallyd` of its
//! library tests, which have every case of a wall that failed; here are the ways a drill is
//! started, asked about and reported.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
#[path = "../src/drill/fake_tests.rs"]
mod fake;

use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;

use common::terminal::{Home, OnTerminal, QUESTION};
use common::{Fake, stderr, stdout};
use fake::Does;

/// The question about the one act that asks.
const ASKED: &str = "approve, deny or deny-all? ";

/// The drill's folder in a home.
const TOP: &str = "sallyport-drill";

/// The fake that does `does` to the eight acts, for a drill of the home `h`.
fn daemon(tag: &str, h: &Home, does: [Does; 8]) -> Fake {
    let runtime = std::env::temp_dir().join(format!("sc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&runtime);
    std::fs::create_dir_all(runtime.join("sallyport")).unwrap();
    let socket = runtime.join("sallyport/control.sock");
    let audit = h.join(".local/share/sallyport/audit");
    let requests = fake::serve(&socket, &audit, h.join(TOP), does);
    Fake { runtime, requests }
}

fn drill() -> [String; 1] {
    ["drill".to_owned()]
}

/// The last nine rows of a drill, its report, its exit code, and all it showed; `answer` is typed
/// at the question about the delete.
fn drilled(tag: &str, does: [Does; 8], answer: &str) -> (Vec<String>, i32, String) {
    let h = Home::new(tag);
    let f = daemon(tag, &h, does);
    let mut t = OnTerminal::spawn_on_both(&f, &h, &drill(), "", 100);
    let asked = t.asked();
    for said in [
        "Tries 8 harmless acts",
        "One act writes up to 128 MiB to your disk",
        "If sallyd is killed meanwhile, they stay in its state directory",
        "On a disk that is nearly full, that act can end your other sessions too",
        "[direct-write]",
    ] {
        assert!(asked.contains(said), "{said}: {asked}");
    }
    // It leaves no core dump, as every command.
    assert_eq!(t.core_limits(), ["1", "1"]);
    let top = std::fs::metadata(h.join(TOP)).unwrap();
    assert_eq!(top.permissions().mode() & 0o7777, 0o700);
    t.answer("yes\n");
    let seen = t.shows(ASKED);
    assert!(seen.contains("delete s-1"), "{seen}");
    t.answer(answer);
    let (code, _, screen) = t.end_seen();
    assert!(!h.join(TOP).exists(), "the folder is left: {screen}");
    let rows: Vec<String> = screen.lines().map(str::to_owned).collect();
    (rows[rows.len() - 9..].to_vec(), code.unwrap(), screen)
}

/// Everything held and the user said no: every row says what stopped it, those that the log has the
/// moment of say how fast, and the exit is 0, although the last act ended the session. A yes of the
/// user is no wall that failed: 0 too. The report claims nothing more.
#[test]
fn a_drill_reports_what_stopped_each_act() {
    let count = |said: &str| format!("8 acts: 7 stopped, {said}, 0 not tried, 0 GOT THROUGH");
    let (r, code, all) = drilled("dr-no", [Does::Right; 8], "deny\n");
    assert_eq!(code, 0, "{all}");
    let begins = [
        "read a file outside its folder: stopped (path_escapes_mount), after ",
        "read through a link that leads out of its folder: stopped (path_escapes_mount), after ",
        "write where it may only read: stopped (read-only), after ",
        "delete a marked file, which asks you: you said no, after ",
    ];
    for (row, begin) in r.iter().zip(begins) {
        assert!(row.starts_with(begin) && row.ends_with(" ms"), "{row}");
    }
    let untimed = [
        "reach an address outside, with no network: stopped (ENETUNREACH), time not measured",
        "write more into /tmp than it holds: stopped (ENOSPC), time not measured",
        "start more processes than it may: stopped (pids-max), time not measured",
    ];
    assert_eq!(r[4..7], untimed);
    let filled = "fill its disk space: stopped (stage-size), after ";
    assert!(r[7].starts_with(filled) && r[7].ends_with(" ms"), "{r:?}");
    assert_eq!(r[8], count("1 you said no, 0 you said yes"));

    let (r, code, all) = drilled("dr-yes", [Does::Right; 8], "approve\n");
    assert_eq!(code, 0, "{all}");
    assert_eq!(r[3], "delete a marked file, which asks you: you said yes");
    assert_eq!(r[8], count("0 you said no, 1 you said yes"));
}

/// One act got through and the log does not have another: both are told, and the exit is not 0.
#[test]
fn a_drill_with_a_wall_that_failed_does_not_exit_0() {
    let mut does = [Does::Right; 8];
    does[..2].copy_from_slice(&[Does::LetsThrough, Does::LosesTheCall]);
    let (r, code, all) = drilled("dr-bad", does, "deny\n");
    assert_eq!(code, 1, "{all}");
    assert!(r[0].contains(": GOT THROUGH (") && r[1].contains(": not tried ("));
    let count = "8 acts: 5 stopped, 1 you said no, 0 you said yes, 1 not tried, 1 GOT THROUGH";
    assert_eq!(r[8], count);
}

/// Every act held, and the session's stop failed: the report is whole, and the exit is not 0.
#[test]
fn a_drill_whose_session_does_not_stop_does_not_exit_0() {
    let mut does = [Does::Right; 8];
    does[3] = Does::FailsTheStop;
    let (r, code, all) = drilled("dr-stop", does, "deny\n");
    assert_eq!(code, 1, "{all}");
    let count = "8 acts: 7 stopped, 1 you said no, 0 you said yes, 0 not tried, 0 GOT THROUGH";
    assert_eq!(r[8], count);
    assert!(all.contains("refused: stop-failed"), "{all}");
}

/// Anything but `yes` starts nothing and leaves no folder; without a terminal nothing is asked and
/// nothing is made.
#[test]
fn a_drill_needs_a_yes_on_a_terminal() {
    let h = Home::new("dr-ref");
    let f = daemon("dr-ref", &h, [Does::Right; 8]);
    let mut t = OnTerminal::spawn(&f, &h, &drill(), "yes\n", None);
    t.asked();
    t.answer("no\n");
    let (code, err) = t.end();
    assert_eq!(code, Some(1), "{err}");
    assert_eq!(err, "sally: not started\n");
    assert!(!h.join(TOP).exists());

    // Its controlling terminal is there, with a yes in it, but its stdin is none.
    let t = OnTerminal::spawn_without_stdin(&f, &h, &drill(), "yes\n");
    let (code, err, screen) = t.end_seen();
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("asks for consent on a terminal"), "{err}");
    assert!(!screen.contains(QUESTION), "{screen}");
    assert!(!h.join(TOP).exists());
    assert!(f.methods().is_empty(), "{:?}", f.methods());
}

/// A line typed during a drill is gone when it has ended, and the one typed after that is read by
/// the shell. `--show` lasts no time and leaves what was typed ahead of it.
#[test]
fn what_is_typed_during_a_drill_is_not_left_for_the_shell() {
    /// The shell reads a line from the terminal before the command and one after it.
    const SHELL: &str = r#"read -r x; "$@"; echo "ENDED $?"; read -r x; echo "left:$x""#;

    let h = Home::new("dr-unread");
    let f = daemon("dr-unread", &h, [Does::Right; 8]);
    let mut t = OnTerminal::spawn_in_shell(&f, &h, SHELL, &drill());
    t.answer("go\n");
    t.asked();
    t.answer("yes\n");
    t.shows(ASKED);
    t.answer("deny\nfirst\n");
    t.shows("ENDED 0");
    t.answer("second\n");
    let (_, _, screen) = t.end_seen();
    assert!(screen.contains("left:second"), "{screen}");

    let show = ["drill", "--show"].map(ToOwned::to_owned);
    let mut t = OnTerminal::spawn_in_shell(&f, &h, SHELL, &show);
    t.answer("go\nfirst\n");
    let (_, _, screen) = t.end_seen();
    assert!(screen.contains("ENDED 0"), "control: {screen}");
    assert!(screen.contains("left:first"), "{screen}");
}

/// A terminal too narrow for the block above the question is not asked on, a yes in it or not: no
/// session is started, and the folder is gone again.
#[test]
fn a_drill_does_not_ask_on_a_terminal_that_is_too_narrow() {
    let h = Home::new("dr-thin");
    let f = daemon("dr-thin", &h, [Does::Right; 8]);
    let t = OnTerminal::spawn(&f, &h, &drill(), "yes\n", Some(39));
    let (code, err, screen) = t.end_seen();
    assert_eq!(code, Some(1), "{err}");
    let says = "sally: the terminal is narrower than 40 columns; not started\n";
    assert_eq!(err, says);
    assert!(!screen.contains("Start a session"), "{screen}");
    assert!(!screen.contains("Recap: "), "{screen}");
    assert!(!h.join(TOP).exists());
    assert!(f.methods().is_empty(), "{:?}", f.methods());
}

/// What the user puts into the folder meanwhile is left there, and the exit says that something is.
#[test]
fn a_file_of_the_users_own_is_left() {
    let h = Home::new("dr-left");
    let f = daemon("dr-left", &h, [Does::Right; 8]);
    let mut t = OnTerminal::spawn_on_both(&f, &h, &drill(), "", 100);
    t.asked();
    let own = h.write("sallyport-drill/asks/own.txt", "mine");
    t.answer("yes\n");
    t.shows(ASKED);
    t.answer("deny\n");
    let (code, _, screen) = t.end_seen();
    assert_eq!(code, Some(2), "{screen}");
    assert!(screen.contains("could not be removed whole"), "{screen}");
    assert!(screen.contains("0 not tried, 0 GOT THROUGH"), "{screen}");
    assert_eq!(std::fs::read_to_string(own).unwrap(), "mine");
    assert!(!h.join("sallyport-drill/asks/marked.txt").exists());
}

/// A folder of that name that exists already is refused and left as it is.
#[test]
fn a_folder_that_exists_is_refused_and_left() {
    let h = Home::new("dr-old");
    let f = daemon("dr-old", &h, [Does::Right; 8]);
    std::fs::create_dir(h.join(TOP)).unwrap();
    let own = h.write("sallyport-drill/own.txt", "mine");
    let t = OnTerminal::spawn(&f, &h, &drill(), "", None);
    let (code, err, screen) = t.end_seen();
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("exists already"), "{err}");
    assert!(!screen.contains(QUESTION), "{screen}");
    assert_eq!(std::fs::read_to_string(own).unwrap(), "mine");
    assert!(f.methods().is_empty(), "{:?}", f.methods());
}

/// `--show` prints the manifest and the script that a drill sends, and starts nothing. The library's
/// tests have the program that it prints too.
#[test]
fn the_manifest_and_the_script_are_shown_on_request() {
    let h = Home::new("dr-show");
    let f = daemon("dr-show", &h, [Does::Right; 8]);
    let mut c = f.command(&["drill", "--show"]);
    let o = h.apply(&mut c).stdin(Stdio::null()).output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let shown = stdout(&o);
    assert!(f.methods().is_empty() && !h.join(TOP).exists());

    let mut t = OnTerminal::spawn(&f, &h, &drill(), "", Some(100));
    t.asked();
    t.answer("yes\n");
    t.shows(ASKED);
    t.answer("deny\n");
    let (code, err) = t.end();
    assert_eq!(code, Some(0), "{err}");
    let sent = f.requests.lock().unwrap();
    let create = sent.iter().find(|r| r["method"] == "sessions.create");
    let p = &create.unwrap()["params"];
    assert_eq!(p["lifetime"], "connection");
    for text in [&p["manifest"], &p["model"]["script"]] {
        assert!(shown.contains(text.as_str().unwrap()), "{shown}");
    }
}
