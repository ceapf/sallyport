//! What is typed at the terminal of a run or a chat while it lasts does not reach the shell after
//! it: the binary as the command of a shell on a recorded terminal, against a fake `sallyd`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::process::Stdio;
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use common::terminal::{Home, OnTerminal, WAIT};
use common::{Fake, result, stderr, stdout};
use serde_json::json;

const MANIFEST: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

/// The command, then what a shell does next: it reads a line from the terminal. The status tells a
/// command that ended from one that the kernel stopped.
const FOREGROUND: &str = r#""$@"; echo "ENDED $?"; read -r x; echo "left:$x""#;

/// The same with the command in a process group of its own that is not the terminal's.
const BACKGROUND: &str = r#"set -m; "$@" & wait $!; echo "ENDED $?"; read -r x; echo "left:$x""#;

/// The same with the command's standard input taken from elsewhere.
const EMPTY_STDIN: &str = r#""$@" </dev/null; echo "ENDED $?"; read -r x; echo "left:$x""#;

/// The same with none of the command's three streams a terminal.
const NO_TERMINAL: &str =
    r#""$@" </dev/null >/dev/null 2>&1; echo "ENDED $?"; read -r x; echo "left:$x""#;

fn digest() -> String {
    "ab".repeat(32)
}

/// A fake that answers `held` only once the returned end is sent to or dropped, and everything else
/// at once.
fn daemon(tag: &str, held: &'static str) -> (Fake, Sender<()>) {
    let (release, wait) = mpsc::channel::<()>();
    let fake = Fake::new(tag, move |req| {
        let method = req["method"].as_str().unwrap();
        if method == held {
            let _ = wait.recv();
        }
        let model = json!({"digest": digest(), "size": 42, "format": "gguf",
                           "source_name": "m.gguf", "imported_at": "2026-12-08T18:00:00Z"});
        match method {
            "models.inspect" => result(
                req,
                json!({"model": model, "templates": [], "templates_sha256": "cd".repeat(32)}),
            ),
            "sessions.create" => {
                let kind = json!({"kind": "library", "driven": false, "sha256": digest(),
                                  "context": 8192});
                let s = json!({"id": "s-1", "manifest": "t", "container": "sp-w-s-1",
                               "state": "running", "model": kind});
                let reply = result(req, s);
                if req["params"].get("harness").is_none() {
                    return reply;
                }
                let end = json!({"id": "s-1", "reason": "harness-exit", "harness": "done",
                                 "closed": true, "output_cut": false});
                let ended = json!({"jsonrpc": "2.0", "method": "session.ended", "params": end});
                format!("{reply}{ended}\n")
            }
            "sessions.changes" => result(req, json!({"changes": [], "complete": true, "total": 0})),
            "sessions.chat" => result(req, json!({"finish": "stop"})),
            "sessions.attach" => result(req, json!({"exit_code": 0})),
            _ => result(req, json!({"id": "s-1"})),
        }
    });
    (fake, release)
}

/// Waits until `f` was asked `method`.
fn asked(f: &Fake, method: &str) {
    let end = Instant::now() + WAIT;
    while !f.methods().iter().any(|m| m == method) {
        assert!(Instant::now() < end, "no {method}: {:?}", f.methods());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The value that accepts the manifest `m`, with the model when `model`: the last word that `sally
/// manifest summary` prints.
fn accepted(f: &Fake, h: &Home, m: &str, model: bool) -> String {
    let digest = digest();
    let model: &[&str] = if model { &["--model", &digest] } else { &[] };
    let mut c = f.command(&[&["manifest", "summary", m][..], model].concat());
    let o = h.apply(&mut c).stdin(Stdio::null()).output().unwrap();
    let out = stdout(&o);
    let value = out.trim_end().rsplit(' ').next();
    value.unwrap_or_else(|| panic!("{}", stderr(&o))).to_owned()
}

/// A command, the method during which a line is typed, and whether consent is typed first.
struct Case {
    tag: &'static str,
    script: &'static str,
    args: Vec<String>,
    held: &'static str,
    asks: bool,
}

/// What the shell's `read` got after the command of `case`, `first` typed during it and `then`
/// after it.
fn left(h: &Home, case: &Case, then: &str) -> String {
    let (f, release) = daemon(case.tag, case.held);
    let mut t = OnTerminal::spawn_in_shell(&f, h, case.script, &case.args);
    if case.asks {
        t.asked();
        t.answer("yes\n");
    }
    asked(&f, case.held);
    t.answer("first\n");
    // The terminal's echo: the line is in its input, before the command can end.
    t.shows("first");
    drop(release);
    t.shows("ENDED");
    t.answer(then);
    let (code, _, screen) = t.end_seen();
    assert_eq!(code, Some(0), "{}: {screen:?}", case.tag);
    let ended = screen.lines().any(|l| l.trim_end().ends_with("ENDED 0"));
    assert!(ended, "{}: {screen:?}", case.tag);
    let left = screen.lines().find_map(|l| l.strip_prefix("left:"));
    let left = left.unwrap_or_else(|| panic!("{}: {screen:?}", case.tag));
    left.trim_end().to_owned()
}

fn words(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| (*a).to_owned()).collect()
}

/// The command lines that run a harness, a chat and a sandbox's command: with a typed consent, and
/// the two that take one with its value.
struct Lines {
    run: Vec<String>,
    run_accepted: Vec<String>,
    chat: Vec<String>,
    sandbox: Vec<String>,
    sandbox_accepted: Vec<String>,
    with_stdin: Vec<String>,
}

/// `tag` names the fake that the values are asked of.
fn lines(h: &Home, tag: &str) -> Lines {
    let m = h.write("m.yaml", MANIFEST);
    let m = m.to_str().unwrap();
    let (f, _release) = daemon(tag, "none");
    let (run, sandbox) = (accepted(&f, h, m, true), accepted(&f, h, m, false));
    let d = digest();
    let accept = "--accept-manifest";
    let boxed = ["sandbox", "run", "--manifest", m];
    let end = ["--", "true"];
    Lines {
        run: words(&["run", "--manifest", m, "--model", &d, "a task"]),
        run_accepted: words(&[
            "run",
            "--manifest",
            m,
            "--model",
            &d,
            accept,
            &run,
            "a task",
        ]),
        chat: words(&["chat", "--model", &d, "a prompt"]),
        sandbox: words(&[&boxed[..], &end].concat()),
        sandbox_accepted: words(&[&boxed[..], &[accept, &sandbox], &end].concat()),
        with_stdin: words(&[&boxed[..], &[accept, &sandbox, "--stdin"], &end].concat()),
    }
}

/// The line typed during the command is gone when the command has ended, and the one typed after
/// that is read (the control: the shell reads this terminal).
#[test]
fn what_is_typed_during_a_command_is_not_left_for_the_shell() {
    let h = Home::new("unread");
    let l = lines(&h, "unr-sum");
    let case = |tag, args, held, asks| Case {
        tag,
        script: FOREGROUND,
        args,
        held,
        asks,
    };
    let cases = [
        // Its standard input is no terminal, and its output is one.
        Case {
            script: EMPTY_STDIN,
            ..case("unr-re", l.run_accepted.clone(), "sessions.create", false)
        },
        case("unr-r", l.run, "sessions.create", true),
        case("unr-ra", l.run_accepted, "sessions.create", false),
        case("unr-c", l.chat, "sessions.chat", true),
        case("unr-s", l.sandbox, "sessions.attach", true),
        case("unr-sa", l.sandbox_accepted, "sessions.attach", false),
    ];
    for case in &cases {
        assert_eq!(left(&h, case, "second\n"), "second", "{}", case.tag);
    }
}

/// Where the input is not the command's to discard, it stays: a command in the background, whose
/// terminal is in use by another (it ends, and is not stopped for having tried), one with nothing
/// on a terminal, and one that was given `--stdin`.
#[test]
fn what_is_typed_for_another_reader_stays() {
    let h = Home::new("unread-n");
    let l = lines(&h, "unr-sun");
    let cases = [
        Case {
            tag: "unr-bg",
            script: BACKGROUND,
            args: l.run_accepted.clone(),
            held: "sessions.create",
            asks: false,
        },
        Case {
            tag: "unr-no",
            script: NO_TERMINAL,
            args: l.run_accepted,
            held: "sessions.create",
            asks: false,
        },
        Case {
            tag: "unr-in",
            script: EMPTY_STDIN,
            args: l.with_stdin,
            held: "sessions.attach",
            asks: false,
        },
    ];
    for case in &cases {
        assert_eq!(left(&h, case, ""), "first", "{}", case.tag);
    }
}
