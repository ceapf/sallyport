//! While a question that decides something is drawn, the terminal shows nothing that is typed and
//! takes none of it: the binary on a real terminal, against a fake `sallyd`. Echo and the signal
//! keys are on again for the answer, and after every end at the question.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::time::{Duration, Instant};

use common::terminal::{Home, OnTerminal, QUESTION, WAIT};
use common::{Fake, result};
use rustix::process::{Pid, Signal, kill_process};
use rustix::termios::LocalModes;
use serde_json::json;

const MANIFEST: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

/// Ctrl-S and Ctrl-Q: the terminal takes no more output, and takes it again.
const HOLD: &str = "\x13";
const RELEASE: &str = "\x11";

/// What a drawing turns off.
const OFF: LocalModes = LocalModes::ECHO
    .union(LocalModes::ECHONL)
    .union(LocalModes::ISIG);

/// What is on at a question, on a terminal whose user changed nothing.
const ON: LocalModes = LocalModes::ECHO
    .union(LocalModes::ISIG)
    .union(LocalModes::ICANON);

/// A command that asks, its question, an answer to it and the request that this answer sends.
struct Asks {
    tag: String,
    args: Vec<String>,
    question: &'static str,
    answer: &'static str,
    sends: &'static str,
}

/// The launch question and an approval screen, for the test that `test` names.
fn both(h: &Home, test: char) -> [Asks; 2] {
    let m = h.write("m.yaml", MANIFEST);
    let start = ["session", "start", m.to_str().unwrap()];
    [
        Asks {
            tag: format!("q-{test}-st"),
            args: start.map(ToOwned::to_owned).to_vec(),
            question: QUESTION,
            answer: "yes\n",
            sends: "sessions.create",
        },
        Asks {
            tag: format!("q-{test}-ap"),
            args: vec!["approve".to_owned()],
            question: "approve, deny or deny-all? ",
            answer: "approve\n",
            sends: "approvals.decide",
        },
    ]
}

/// A fake with one prompt that waits, which starts any session.
fn daemon(tag: &str) -> Fake {
    Fake::new(tag, |req| match req["method"].as_str().unwrap() {
        "approvals.watch" => {
            let p = json!({"id": "p1", "session": "s-1", "call": 3, "digest": "d-p1",
                           "truncated": false, "action": "run [\"ls\"]"});
            result(req, json!({"prompts": [p], "complete": true, "total": 1}))
        }
        "sessions.create" => {
            let none = json!({"kind": "none", "driven": false});
            let s = json!({"id": "s-1", "manifest": "t", "container": "sp-w-s-1",
                           "state": "running", "model": none});
            result(req, s)
        }
        _ => result(req, json!({})),
    })
}

/// Waits until `f` was asked `method`.
fn sent(f: &Fake, method: &str) {
    let end = Instant::now() + WAIT;
    while !f.methods().iter().any(|m| m == method) {
        assert!(Instant::now() < end, "no {method}: {:?}", f.methods());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Waits until the question of `asks` stands on `t` and is read, with echo and the signal keys on.
fn at_the_question(t: &OnTerminal, asks: &Asks) {
    t.shows(asks.question);
    t.modes_once("on at the question", |m| m.contains(ON));
}

/// A paste that is longer than the kernel's line buffer (4095 bytes), made while the question is
/// drawn, with a line behind it that would be the answer: none of it is shown or read. Without the
/// discard of what waits behind the buffer that line answers the question.
#[test]
fn a_long_paste_while_a_question_is_drawn_does_not_answer_it() {
    let h = Home::new("quiet-p");
    for asks in both(&h, 'p') {
        for before in [4095, 6000] {
            let f = daemon(&asks.tag);
            let mut t = OnTerminal::spawn(&f, &h, &asks.args, HOLD, Some(80));
            t.modes_once("quiet while it is drawn", |m| !m.intersects(OFF));
            t.answer(&format!("{}{}", "\n".repeat(before), asks.answer));
            t.answer(RELEASE);
            at_the_question(&t, &asks);
            std::thread::sleep(Duration::from_millis(300));
            let at = format!("{}, {before}", asks.tag);
            let screen = t.shows("");
            assert!(screen.ends_with(asks.question), "{at}: {screen:?}");
            assert!(!f.methods().iter().any(|m| m == asks.sends), "{at}");
            t.answer(asks.answer);
            sent(&f, asks.sends);
        }
    }
}

/// The terminal is held while the screen is drawn: the letters, the line that would be the answer,
/// Ctrl-C and Ctrl-Z typed meanwhile are not shown, end nothing and answer nothing. (That the
/// signal keys are off is what holds Ctrl-Z back: this `sally` leads its session, so the kernel
/// would not stop it.) The question then stands with echo and the signal keys on, and the answer
/// typed there is the one that counts.
#[test]
fn what_is_typed_while_a_question_is_drawn_is_not_shown_and_does_nothing() {
    let h = Home::new("quiet-d");
    for asks in both(&h, 'd') {
        let f = daemon(&asks.tag);
        let mut t = OnTerminal::spawn(&f, &h, &asks.args, HOLD, Some(80));
        t.modes_once("quiet while it is drawn", |m| !m.intersects(OFF));
        t.answer("early-letters\n");
        t.answer(asks.answer);
        t.answer("\x03\x1a");
        // Longer than a signal or an answer takes to be seen.
        std::thread::sleep(Duration::from_millis(300));
        assert!(t.runs(), "{}: {:?}", asks.tag, t.shows(""));
        assert_eq!(t.shows(""), "", "{}: it was not held", asks.tag);
        t.answer(RELEASE);
        at_the_question(&t, &asks);
        std::thread::sleep(Duration::from_millis(300));
        let screen = t.shows("");
        assert!(screen.ends_with(asks.question), "{}: {screen:?}", asks.tag);
        for typed in ["early-letters", "^C", "^Z"] {
            assert!(!screen.contains(typed), "{}: {screen:?}", asks.tag);
        }
        assert!(!f.methods().iter().any(|m| m == asks.sends), "{}", asks.tag);
        t.answer(asks.answer);
        sent(&f, asks.sends);
    }
}

/// Ctrl-C at the question, and a signal from outside, end `sally` with the terminal as it was. No
/// shell stands between, which could put it back.
#[test]
fn an_end_at_the_question_leaves_the_terminal_as_it_was() {
    let h = Home::new("quiet-e");
    for asks in both(&h, 'e') {
        for signal in [Signal::INT, Signal::TERM, Signal::HUP] {
            let at = format!("{}, {signal:?}", asks.tag);
            let f = daemon(&asks.tag);
            let mut t = OnTerminal::spawn(&f, &h, &asks.args, "", Some(80));
            at_the_question(&t, &asks);
            if signal == Signal::INT {
                t.answer("\x03");
            } else {
                let pid = Pid::from_raw(t.pid().cast_signed()).unwrap();
                kill_process(pid, signal).unwrap();
            }
            assert_eq!(t.ended_by(), Some(signal.as_raw()), "{at}");
            assert!(t.modes().contains(ON), "{at}: {:?}", t.modes());
            assert!(!f.methods().iter().any(|m| m == asks.sends), "{at}");
        }
    }
}

/// Ctrl-Z at the question stops `sally` with echo and the signal keys on, and after `fg` the
/// question takes its answer with both on.
#[test]
fn a_stop_at_the_question_and_fg_leave_echo_on() {
    let h = Home::new("quiet-z");
    // The second word comes once the job runs again: it is a job in front by then.
    let script = r#"set -m; "$@"; echo "HALTED $?"; read -r go; p=$(jobs -p)
        (while grep -q "^State:.T" /proc/$p/status; do sleep 0.05; done; echo "GOES ON") &
        fg %1; echo "ENDED $?""#;
    for asks in both(&h, 'z') {
        let f = daemon(&asks.tag);
        let mut t = OnTerminal::spawn_in_shell(&f, &h, script, &asks.args);
        at_the_question(&t, &asks);
        t.answer("\x1a");
        t.shows("HALTED");
        assert!(t.modes().contains(ON), "{}: {:?}", asks.tag, t.modes());
        t.answer("go\n");
        t.shows("GOES ON");
        assert!(t.modes().contains(ON), "{}: {:?}", asks.tag, t.modes());
        t.answer(asks.answer);
        sent(&f, asks.sends);
    }
}

/// Started in the background while the terminal's echo is off for another program, `sally` stops
/// before it draws or reads the settings: brought back once echo is on, it asks with echo on.
#[test]
fn a_question_from_the_background_takes_the_settings_it_finds_in_front() {
    let h = Home::new("quiet-b");
    let script = r#"set -m; stty -echo; "$@" & while ! grep -q "^State:.T" /proc/$!/status; do
        sleep 0.05; done; echo "HALTED"; stty echo; read -r go; fg; echo "ENDED $?""#;
    for asks in both(&h, 'b') {
        let f = daemon(&asks.tag);
        let mut t = OnTerminal::spawn_in_shell(&f, &h, script, &asks.args);
        let screen = t.shows("HALTED");
        assert!(!screen.contains(asks.question), "{}: {screen:?}", asks.tag);
        t.modes_once("echo is on again", |m| m.contains(ON));
        t.answer("go\n");
        at_the_question(&t, &asks);
        t.answer(asks.answer);
        sent(&f, asks.sends);
    }
}

/// Echo that the user had off is off at the question too; the signal keys come back.
#[test]
fn echo_that_was_off_stays_off() {
    let h = Home::new("quiet-o");
    for asks in both(&h, 'o') {
        let f = daemon(&asks.tag);
        let script = r#"stty -echo; exec "$@""#;
        let mut t = OnTerminal::spawn_in_shell(&f, &h, script, &asks.args);
        t.shows(asks.question);
        let on = LocalModes::ISIG | LocalModes::ICANON;
        let modes = t.modes_once("back", |m| m.contains(on));
        assert!(!modes.contains(LocalModes::ECHO), "{}", asks.tag);
        t.answer(asks.answer);
        sent(&f, asks.sends);
        let screen = t.shows("");
        let after = screen.rsplit(asks.question).next().unwrap();
        let echoed = asks.answer.replace('\n', "\r\n");
        assert!(!after.starts_with(&echoed), "{}: {screen:?}", asks.tag);
    }
}
