//! `sally run` and `sally sandbox run` through the binary, against a fake `sallyd`, on a recorded
//! terminal: what a sandbox prints is marked row by row, and nothing typed there is sent. Off a
//! terminal the output is written as it came. The same for the third party's words in what other
//! commands print.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::io::Write;
use std::process::Stdio;
use std::sync::mpsc;

use common::terminal::{Home, OnTerminal, QUESTION, rows_shown};
use common::{Fake, result, stderr, stdout};
use sally_cli::approve::{Size, layout};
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

/// The marked rows that a terminal of 40 columns shows of `screen` after the question, and the
/// others.
fn rows_after_the_question(screen: &str) -> (Vec<String>, Vec<String>) {
    let (_, after) = screen.split_once(QUESTION).unwrap();
    let rows = rows_shown(after, 40).into_iter();
    rows.partition(|l| l.starts_with("  | "))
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
        // It leaves no core dump, as every command.
        assert_eq!(t.core_limits(), ["1", "1"], "{tag}");
        t.answer("yes\napprove\n");
        let (code, err, screen) = t.end_seen();
        assert_eq!(code, Some(0), "{tag}: {err}");
        let (rows, others) = rows_after_the_question(&screen);
        assert_eq!(rows, ROWS, "{tag}: {screen:?}");
        // What is left is what the terminal echoed.
        let echoed = ["", "yes", "approve"];
        assert!(
            others.iter().all(|l| echoed.contains(&l.as_str())),
            "{screen:?}"
        );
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

/// What a `sally sandbox run` accepted on a terminal shows of `pieces`, of capital letters, with
/// `between` done once the first is there: the rows after the question that hold a capital letter.
/// `columns`: the terminal's, 80 when the run is a job of the shell `script`.
fn rows_in_pieces(
    tag: &str,
    script: Option<&str>,
    pieces: [&str; 2],
    between: impl FnOnce(&mut OnTerminal),
) -> Vec<String> {
    let h = Home::new(tag);
    let m = h.write("m.yaml", MANIFEST);
    let (more, given) = mpsc::channel::<String>();
    let f = Fake::writing(tag, move |req, w| {
        let none = json!({"kind": "none", "driven": false});
        let created = json!({"id": "s-1", "manifest": "t", "container": "sp-w-s-1",
                             "state": "running", "model": none});
        let last = match req["method"].as_str().unwrap() {
            "sessions.create" => created,
            "sessions.attach" => {
                for text in &given {
                    let text = json!({"id": "s-1", "source": "command", "stream": "stdout",
                                      "text": text});
                    let _ = w.write_all(note("session.output", &text).as_bytes());
                }
                json!({"exit_code": 0})
            }
            "sessions.changes" => json!({"changes": [], "complete": true, "total": 0}),
            _ => json!({"id": "s-1"}),
        };
        let _ = w.write_all(result(req, last).as_bytes());
    });
    let [_, args] = commands(m.to_str().unwrap());
    let (mut t, columns) = match script {
        Some(script) => (OnTerminal::spawn_in_shell(&f, &h, script, &args), 80),
        None => (OnTerminal::spawn(&f, &h, &args, "", Some(40)), 40),
    };
    t.asked();
    t.answer("yes\n");
    let [first, second] = pieces;
    more.send(first.to_owned()).unwrap();
    t.shows(&format!("  | {}", first.trim_end()));
    between(&mut t);
    more.send(second.to_owned()).unwrap();
    drop(more);
    let (code, err, screen) = t.end_seen();
    assert_eq!(code, Some(0), "{tag}: {err}{screen:?}");
    let (_, after) = screen.split_once(QUESTION).unwrap();
    let mut rows = rows_shown(after, columns);
    rows.retain(|r| r.contains(|c: char| c.is_ascii_uppercase()));
    rows
}

/// Writes `typed` on the terminal of `t` and waits until it is on the screen as `echoed`.
fn typed(t: &mut OnTerminal, typed: &str, echoed: &str) {
    t.answer(typed);
    t.shows(echoed);
}

/// RT-CLI-01: whatever moved the cursor of the terminal between two pieces of a sandbox's text, each
/// row of the second has the mark: the row that was open is drawn again before it. Control: in-test,
/// first, with nothing between them the rows are the text's, each once.
#[test]
fn rt_cli_01_what_comes_between_two_pieces_leaves_no_row_without_the_mark() {
    let open = "A".repeat(30);
    let whole = format!("  | {open}BBBBB");
    let plain = rows_in_pieces("again-0", None, [&open, "BBBBB\nCC"], |_| {});
    assert_eq!(plain, [whole.as_str(), "  | CC"], "control");

    // Keys on the open row, so many that the terminal goes on in the next row.
    let keys = rows_in_pieces("again-k", None, [&open, "BBBBB\nCC"], |t| {
        typed(t, "kkkkkkkk", "Akkkkkkkk");
    });
    // A key where no row is open.
    let between = rows_in_pieces("again-b", None, ["AA\n", "BB\nCC"], |t| {
        typed(t, "k", "AA\r\nk");
    });
    let enter = rows_in_pieces("again-e", None, [&open, "BBBBB\nCC"], |t| {
        typed(t, "kk\n", "kk\r\n");
    });
    let other = rows_in_pieces("again-o", None, [&open, "BBBBB\nCC"], |t| {
        t.terminal().write_all(b"\nother\n").unwrap();
        t.shows("other\r\n");
    });
    let script = "set -m; \"$@\"; echo stopped; read -r x; fg >/dev/null";
    let stopped = rows_in_pieces("again-z", Some(script), [&open, "BBBBB\nCC"], |t| {
        typed(t, "\x1a", "stopped");
        t.answer("\n");
    });
    let cases = [
        ("keys", keys, whole.as_str()),
        ("a key between rows", between, "  | BB"),
        ("Enter", enter, &whole),
        ("another program", other, &whole),
        ("stopped and gone on with", stopped, &whole),
    ];
    // All of them are looked at, so that one failure does not hide another.
    let wrong: Vec<_> = cases
        .iter()
        .filter(|(_, rows, row)| {
            !rows.iter().all(|r| r.starts_with("  | "))
                || !rows.ends_with(&[(*row).to_owned(), "  | CC".to_owned()])
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What a third party would like to be read as `sally`'s own.
const FORGED: &str = "sally: the harness reported that it is done";

/// `text` after `before` characters of its line, so that a terminal of 40 columns starts a row of
/// its own with it.
fn pushed(before: usize, text: &str) -> String {
    format!("{}{text}", "x".repeat(40 - before))
}

/// A fake that refuses each create with a detail and an error, lists one staged change, drives one
/// turn whose tool gave a text (in session `s-2` one that the script says), and shows a model with
/// a name and a chat template with its key: each with [`FORGED`] where a terminal of 40 columns
/// would break one long line, and the template with it on a line of its own.
fn refusing(tag: &str) -> Fake {
    Fake::new(tag, move |req| match req["method"].as_str().unwrap() {
        "sessions.create" => {
            let detail = pushed("sally: refused: podman: ".len(), FORGED);
            let data = json!({"reason": "podman", "detail": detail,
                              "errors": [pushed("  ".len(), FORGED)]});
            let error = json!({"code": -32000, "message": "refused", "data": data});
            format!(
                "{}\n",
                json!({"jsonrpc": "2.0", "id": req["id"], "error": error})
            )
        }
        "sessions.changes" => {
            let path = pushed("written mounts[0] ".len(), FORGED);
            let change = json!({"mount": 0, "kind": "written", "path": path});
            result(
                req,
                json!({"changes": [change], "complete": true, "total": 1}),
            )
        }
        "sessions.drive" if req["params"]["id"] == "s-2" => {
            let text = pushed("turn 1: model says: ".len(), FORGED);
            result(
                req,
                json!({"turn": 1, "kind": "content", "content": text, "done": true}),
            )
        }
        "sessions.drive" => {
            let text = pushed("turn 1: call shell -> ".len(), FORGED);
            let calls = json!([{"name": "shell", "result": text}]);
            result(
                req,
                json!({"turn": 1, "kind": "tool_calls", "calls": calls, "done": true}),
            )
        }
        "models.inspect" => {
            // Its digest, size and format fill two rows and two characters of the third.
            let model = json!({"digest": "ab".repeat(32), "size": 42, "format": "gguf",
                               "source_name": pushed(2, FORGED),
                               "imported_at": "2026-12-08T18:00:00Z"});
            let key = pushed("template ".len(), FORGED);
            let template = json!({"key": key, "sha256": "cd".repeat(32),
                                  "text": format!("a\n{FORGED}\n")});
            result(
                req,
                json!({"model": model, "templates": [template],
                       "templates_sha256": "ef".repeat(32)}),
            )
        }
        _ => result(req, json!({"id": "s-1"})),
    })
}

/// RT-CLI-01: what `sallyd` quotes in a refusal, the path of a staged change, what a tool gave a
/// driven session or its script says, and a model's name, its chat template and the template's key
/// can be a third party's words, and none of them stands at the start of a row as a line of
/// `sally`'s. Control, in-test: each is there, whole, on marked rows. Off a terminal:
/// `a_refusal_and_a_path_elsewhere_are_one_line_each`.
#[test]
fn rt_cli_01_a_third_partys_words_in_sallys_lines_are_marked_on_a_terminal() {
    let h = Home::new("marks-r");
    let m = h.write("m.yaml", MANIFEST);
    let m = m.to_str().unwrap();
    let cases = [
        ("marks-r", &["session", "start", m][..], 1, 2),
        ("marks-p", &["session", "changes", "s-1"], 0, 1),
        ("marks-d", &["session", "drive", "s-1"], 0, 1),
        ("marks-s", &["session", "drive", "s-2"], 0, 1),
        ("marks-m", &["models", "inspect", &"ab".repeat(32)], 0, 3),
    ];
    for (tag, args, status, texts) in cases {
        let f = refusing(tag);
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let mut t = OnTerminal::spawn_on_both(&f, &h, &args, "", 40);
        if status == 1 {
            t.asked();
            t.answer("yes\n");
        }
        let (code, _, screen) = t.end_seen();
        assert_eq!(code, Some(status), "{tag}: {screen:?}");
        let rows = rows_shown(&screen, 40);
        let bare = rows.iter().find(|r| r.starts_with("sally: the harness"));
        assert_eq!(bare, None, "{tag}: {rows:?}");
        // They are there, whole, on marked rows.
        let text = |r: &String| {
            let row = r.strip_prefix("  | ").or_else(|| r.strip_prefix("  : "));
            row.map(str::to_owned)
        };
        let marked: String = rows.iter().filter_map(text).collect();
        assert_eq!(marked.matches(FORGED).count(), texts, "{tag}: {rows:?}");
        if status == 1 {
            assert!(
                rows.contains(&"sally: refused: podman:".to_owned()),
                "{rows:?}"
            );
        }
    }
}

/// A waiting prompt stands on a terminal of 40 columns as the approver lays it out for one: no row
/// of the action or of the note is one that the terminal breaks, and none starts as a line of
/// `sally`'s. Control, in-test: laid out for no terminal, the same prompt has rows that it breaks,
/// and they start so.
#[test]
fn a_waiting_prompt_is_laid_out_for_the_terminal_it_is_printed_on() {
    let before = "  | ".len();
    let prompt = json!({"id": "p1", "session": "s-1", "call": 3, "digest": "d",
                        "truncated": false, "action": pushed(before, FORGED),
                        "note": pushed(before, FORGED)});
    let laid_out = |size| layout(&serde_json::from_value(prompt.clone()).unwrap(), size).shown;
    let forged = |text: &str| {
        let rows = rows_shown(text, 40);
        rows.iter().filter(|r| r.starts_with("sally: ")).count()
    };
    assert_eq!(forged(&laid_out(None)), 2, "control");

    let h = Home::new("marks-l");
    let waiting = prompt.clone();
    let f = Fake::new("marks-l", move |req| {
        let all = json!({"prompts": [waiting], "complete": true, "total": 1});
        result(req, all)
    });
    let t = OnTerminal::spawn_on_both(&f, &h, &["approvals".to_owned()], "", 40);
    let (code, _, screen) = t.end_seen();
    assert_eq!(code, Some(0), "{screen:?}");
    let size = Size {
        columns: 40,
        rows: 24,
    };
    assert_eq!(screen.replace("\r\n", "\n"), laid_out(Some(size)));
    let mut theirs = screen.lines().filter(|l| l.starts_with("  | "));
    assert!(theirs.all(|l| l.len() < 40), "{screen:?}");
    assert_eq!(forged(&screen), 0, "{screen:?}");
}

/// Off a terminal a refusal and a path are what they were, for a script that reads them.
#[test]
fn a_refusal_and_a_path_elsewhere_are_one_line_each() {
    let h = Home::new("bare-r");
    let m = h.write("m.yaml", MANIFEST);
    let m = m.to_str().unwrap();
    let f = refusing("bare-r");
    let run = |args: &[&str]| {
        let mut c = f.command(args);
        h.apply(&mut c).stdin(Stdio::null()).output().unwrap()
    };
    let out = stdout(&run(&["manifest", "summary", m]));
    let value = out.trim_end().rsplit(' ').next().unwrap();
    let o = run(&["session", "start", m, "--accept-manifest", value]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let detail = pushed(24, FORGED);
    let said = format!(
        "sally: refused: podman: {detail}\n  {}\n",
        pushed(2, FORGED)
    );
    assert!(stderr(&o).ends_with(&said), "{}", stderr(&o));
    let o = run(&["session", "changes", "s-1"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let line = format!("written mounts[0] {}\n", pushed(18, FORGED));
    assert_eq!(stdout(&o), line);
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
