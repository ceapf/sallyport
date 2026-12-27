//! `sally run` and `sally sandbox run` through the binary, against a fake `sallyd`, on a recorded
//! terminal: what a sandbox prints cannot pass for `sally`'s own rows, and nothing typed there is
//! sent. Off a terminal the output is written as it came.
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

/// A fake whose sandbox prints [`TEXT`], as its harness or as the attached command.
fn daemon(tag: &str) -> Fake {
    Fake::new(tag, |req| {
        let output = |source: &str| {
            let text = json!({"id": "s-1", "source": source, "stream": "stdout", "text": TEXT});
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

/// On a terminal of 40 columns each row of the text has the mark, and only a `yes` typed after the
/// question starts anything. What is typed after it goes nowhere.
#[test]
fn what_a_sandbox_prints_on_a_terminal_is_marked_on_every_row() {
    let h = Home::new("marks");
    let m = h.write("m.yaml", MANIFEST);
    for (tag, args) in ["marks-a", "marks-c"]
        .into_iter()
        .zip(commands(m.to_str().unwrap()))
    {
        let f = daemon(tag);
        let mut t = OnTerminal::spawn(&f, &h, &args, "yes\n", Some(40));
        t.asked();
        // Its launch validated a manifest, so it leaves no core dump, as every launch.
        assert_eq!(t.core_limits(), ["0", "0"], "{tag}");
        t.answer("yes\napprove\n");
        let (code, err, screen) = t.end_seen();
        assert_eq!(code, Some(0), "{tag}: {err}");
        let (_, after) = screen.split_once(QUESTION).unwrap();
        let rows: Vec<&str> = after.lines().filter(|l| l.starts_with("  | ")).collect();
        assert_eq!(rows, ROWS, "{tag}: {screen:?}");
        // What is left is what the terminal echoed.
        let others = after.lines().filter(|l| !l.starts_with("  | "));
        let echoed = ["", "yes", "approve"];
        assert!(others.clone().all(|l| echoed.contains(&l)), "{screen:?}");
        let sent = f.requests.lock().unwrap().clone();
        assert!(
            sent.iter()
                .all(|r| !r["method"].as_str().unwrap().starts_with("approvals.")
                    && !r["params"].to_string().contains("approve")),
            "{sent:?}"
        );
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
        let f = daemon(tag);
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
