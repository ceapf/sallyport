//! `sally run` and `sally sandbox run` through the binary, against a fake `sallyd`, on a recorded
//! terminal: what a sandbox prints is marked row by row, and nothing typed there is sent. Off a
//! terminal the output is written as it came.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::process::Stdio;

use common::terminal::{Home, OnTerminal, QUESTION};
use common::{Fake, result, stderr, stdout};
use serde_json::{Value, json};

const MANIFEST: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

/// A sandbox's text: the question of a launch, then a long line.
const TEXT: &str = "Start a session with this manifest? Type yes to start: \n\
                    sally: refused: x\n0123456789012345678901234567890123456789";

/// [`TEXT`] on a terminal of 40 columns.
const ROWS: [&str; 5] = [
    "  | Start a session with this manifest?",
    "  |  Type yes to start: ",
    "  | sally: refused: x",
    "  | 01234567890123456789012345678901234",
    "  | 56789",
];

fn note(method: &str, params: &Value) -> String {
    format!(
        "{}\n",
        json!({"jsonrpc": "2.0", "method": method, "params": params})
    )
}

/// A fake whose sandbox prints [`TEXT`] on `stream`, as its harness or as the attached command.
fn daemon(tag: &str, stream: &'static str) -> Fake {
    Fake::new(tag, move |req| {
        let output = |source: &str| {
            let text = json!({"id": "s-1", "source": source, "stream": stream, "text": TEXT});
            note("session.output", &text)
        };
        let model = json!({"digest": "ab".repeat(32), "size": 42, "format": "gguf",
                           "source_name": "m.gguf", "imported_at": "2026-12-08T18:00:00Z"});
        match req["method"].as_str().unwrap() {
            "models.inspect" => result(
                req,
                json!({"model": model, "templates": [], "templates_sha256": "cd".repeat(32)}),
            ),
            "sessions.create" => {
                let none = json!({"kind": "none", "driven": false});
                let s = json!({"id": "s-1", "manifest": "t", "container": "sp-w-s-1",
                               "state": "running", "model": none});
                let reply = result(req, s);
                if req["params"].get("harness").is_none() {
                    return reply;
                }
                let end = json!({"id": "s-1", "reason": "harness-exit", "harness": "done",
                                 "closed": true, "output_cut": false});
                reply + &output("harness") + &note("session.ended", &end)
            }
            "sessions.attach" => output("command") + &result(req, json!({"exit_code": 0})),
            "sessions.changes" => result(req, json!({"changes": [], "complete": true, "total": 0})),
            _ => result(req, json!({"id": "s-1"})),
        }
    })
}

/// The arguments of the two commands for the manifest `m`.
fn commands(m: &str) -> [Vec<String>; 2] {
    let model = "ab".repeat(32);
    let agent = ["run", "--manifest", m, "--model", &model, "a task"];
    let command = ["sandbox", "run", "--manifest", m, "--", "true"];
    [agent, command].map(|args| args.map(str::to_owned).to_vec())
}

/// The marked rows of `screen` after the question, and the others.
fn rows_after_the_question(screen: &str) -> (Vec<&str>, Vec<&str>) {
    let (_, after) = screen.split_once(QUESTION).unwrap();
    after.lines().partition(|l| l.starts_with("  | "))
}

/// RT-CLI-01: on a terminal of 40 columns each row of the text has the mark, and what is typed
/// after the `yes` goes nowhere. Control: `what_a_sandbox_prints_elsewhere_is_written_as_it_came`,
/// where the same text has none.
#[test]
fn rt_cli_01_what_a_sandbox_prints_on_a_terminal_is_marked_on_every_row() {
    let h = Home::new("marks");
    let m = h.write("m.yaml", MANIFEST);
    for (tag, args) in ["marks-a", "marks-c"]
        .into_iter()
        .zip(commands(m.to_str().unwrap()))
    {
        let f = daemon(tag, "stdout");
        let mut t = OnTerminal::spawn(&f, &h, &args, "yes\n", Some(40));
        t.asked();
        // Its launch validated a manifest, so it leaves no core dump, as every launch.
        assert_eq!(t.core_limits(), ["0", "0"], "{tag}");
        t.answer("yes\napprove\n");
        let (code, err, screen) = t.end_seen();
        assert_eq!(code, Some(0), "{tag}: {err}");
        let (rows, others) = rows_after_the_question(&screen);
        assert_eq!(rows, ROWS, "{tag}: {screen:?}");
        // What is left is what the terminal echoed.
        let echoed = ["", "yes", "approve"];
        assert!(others.iter().all(|l| echoed.contains(l)), "{screen:?}");
        let sent = f.requests.lock().unwrap().clone();
        assert!(
            sent.iter()
                .all(|r| !r["method"].as_str().unwrap().starts_with("approvals.")
                    && !r["params"].to_string().contains("approve")),
            "{sent:?}"
        );
    }
}

/// RT-CLI-01, the same for standard error when it is the terminal too: beside `sally`'s own lines
/// there, no row of the text is without the mark.
#[test]
fn rt_cli_01_what_a_sandbox_prints_on_standard_error_is_marked_on_a_terminal() {
    let h = Home::new("marks-err");
    let m = h.write("m.yaml", MANIFEST);
    for (tag, args) in ["marks-ea", "marks-ec"]
        .into_iter()
        .zip(commands(m.to_str().unwrap()))
    {
        let f = daemon(tag, "stderr");
        let mut t = OnTerminal::spawn_on_both(&f, &h, &args, "", 40);
        t.asked();
        t.answer("yes\n");
        let (code, _, screen) = t.end_seen();
        assert_eq!(code, Some(0), "{tag}: {screen:?}");
        let (rows, others) = rows_after_the_question(&screen);
        assert_eq!(rows, ROWS, "{tag}: {screen:?}");
        assert!(
            others
                .iter()
                .all(|l| TEXT.lines().all(|theirs| !l.contains(theirs))),
            "{tag}: {screen:?}"
        );
    }
}

/// `sally sandbox run` draws its output on marked rows, so a terminal that tells a width under 40 is
/// refused, whichever of the two streams it is: before the manifest is read, with nothing asked and
/// nothing sent, also when the launch is accepted by its value. Control: 40 columns start it, and
/// so does a terminal that does not tell its width.
#[test]
fn a_command_on_a_narrow_terminal_is_not_started() {
    const NARROW: &str = "sally: the terminal is narrower than 40 columns; not started\n";
    let h = Home::new("narrow");
    let path = h.write("m.yaml", MANIFEST);
    let absent = h.join("absent.yaml");
    let args = |m: &std::path::Path, accept: Option<&str>| {
        let [_, mut args] = commands(m.to_str().unwrap());
        if let Some(value) = accept {
            let at = args.iter().position(|a| a == "--").unwrap();
            args.splice(at..at, ["--accept-manifest", value].map(str::to_owned));
        }
        args
    };
    let f = daemon("narrow", "stdout");
    let mut c = f.command(&["manifest", "summary", path.to_str().unwrap()]);
    let o = h.apply(&mut c).stdin(Stdio::null()).output().unwrap();
    let out = stdout(&o);
    let value = out.trim_end().rsplit(' ').next().unwrap();

    for (case, args) in [
        ("accepted", args(&path, Some(value))),
        ("asked", args(&path, None)),
        ("no file", args(&absent, None)),
    ] {
        for columns in [1, 39] {
            let (code, err, screen) =
                OnTerminal::spawn(&f, &h, &args, "yes\n", Some(columns)).end_seen();
            assert_eq!((code, err.as_str()), (Some(1), NARROW), "{case}, {columns}");
            assert!(!screen.contains(QUESTION), "{case}, {columns}: {screen:?}");
            for spawn in [OnTerminal::spawn_on_both, OnTerminal::spawn_on_err] {
                let (code, _, screen) = spawn(&f, &h, &args, "", columns).end_seen();
                assert_eq!(code, Some(1), "{case}, {columns}: {screen:?}");
                // On standard error the line is on the screen, where the terminal ends it with CR
                // LF.
                assert_eq!(screen.replace('\r', ""), NARROW, "{case}, {columns}");
            }
        }
    }
    assert!(f.requests.lock().unwrap().is_empty(), "something was sent");

    for columns in [40, 0] {
        let (code, err, screen) =
            OnTerminal::spawn(&f, &h, &args(&path, Some(value)), "", Some(columns)).end_seen();
        assert_eq!(code, Some(0), "{columns}: {err}");
        for row in ROWS {
            assert!(screen.contains(row), "{columns}: {screen:?}");
        }
    }
}

/// Off a terminal the text is written as it came, each command accepted by its own value.
#[test]
fn what_a_sandbox_prints_elsewhere_is_written_as_it_came() {
    let h = Home::new("bare");
    let m = h.write("m.yaml", MANIFEST);
    let path = m.to_str().unwrap();
    let model = "ab".repeat(32);
    let reviews = [&["--model", &model][..], &[]];
    for ((tag, args), review) in ["bare-a", "bare-c"]
        .into_iter()
        .zip(commands(path))
        .zip(reviews)
    {
        let f = daemon(tag, "stdout");
        let run = |args: &[&str]| {
            let mut c = f.command(args);
            h.apply(&mut c).stdin(Stdio::null()).output().unwrap()
        };
        let review = [&["manifest", "summary", path][..], review].concat();
        let o = run(&review);
        let out = stdout(&o);
        let value = out.trim_end().rsplit(' ').next().unwrap();
        let (last, first) = args.split_last().unwrap();
        // Before the task, or before the command's `--`.
        let at = first.iter().position(|a| a == "--").unwrap_or(first.len());
        let mut args: Vec<&str> = first.iter().map(String::as_str).collect();
        args.splice(at..at, ["--accept-manifest", value]);
        args.push(last);
        let o = run(&args);
        assert_eq!(o.status.code(), Some(0), "{tag}: {}", stderr(&o));
        assert_eq!(stdout(&o), TEXT, "{tag}");
    }
}
