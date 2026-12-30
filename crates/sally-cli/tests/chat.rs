//! `sally chat` through the binary, against a fake `sallyd`, on a recorded terminal: consent is a
//! `yes` typed there and nowhere else, and what a model says cannot pass for `sally`'s own rows.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::process::Stdio;

use common::terminal::{Home, OnTerminal, QUESTION, rejoined, rows_shown};
use common::{Fake, result, stderr};
use serde_json::json;

/// What starts every row of a reply.
const MARK: &str = "  | ";

fn digest() -> String {
    "ab".repeat(32)
}

/// A fake with one model, `m.gguf`, that answers a chat with `texts`, then a whole reply.
fn daemon(tag: &str, texts: &'static [&'static str]) -> Fake {
    Fake::new(tag, move |req| {
        let model = json!({"digest": digest(), "size": 42, "format": "gguf",
                           "source_name": "m.gguf", "imported_at": "2026-12-08T18:00:00Z"});
        let method = req["method"].as_str().unwrap();
        match method {
            "models.list" => {
                let all = json!({"models": [model], "complete": true, "total": 1});
                result(req, all)
            }
            "models.inspect" => result(
                req,
                json!({"model": model, "templates": [], "templates_sha256": "cd".repeat(32)}),
            ),
            "sessions.create" => {
                let model = json!({"kind": "library", "driven": false, "sha256": digest(),
                                   "context": 8192});
                let s = json!({"id": "s-1", "manifest": "chat", "container": "sp-w-s-1",
                               "state": "running", "model": model});
                result(req, s)
            }
            "sessions.chat" => {
                let notes = texts.iter().map(|t| {
                    let params = json!({"id": "s-1", "text": t});
                    let note = json!({"jsonrpc": "2.0", "method": "session.reply",
                                      "params": params});
                    format!("{note}\n")
                });
                notes.collect::<String>() + &result(req, json!({"finish": "stop"}))
            }
            _ => result(req, json!({"id": "s-1"})),
        }
    })
}

fn args() -> Vec<String> {
    ["chat", "--model", "m.gguf", "a question"]
        .map(str::to_owned)
        .to_vec()
}

/// A `yes` typed ahead is discarded and `no` starts nothing; `yes` after the question starts the
/// chat. The terminal is 40 columns wide: a line of the reply that says what `sally` asks is
/// broken in two, and every row of the reply has the mark, which none of `sally`'s own has.
#[test]
fn a_reply_on_a_terminal_is_marked_on_every_row() {
    let h = Home::new("chat");
    // The question itself, then a long line, in pieces cut anywhere.
    let f = daemon(
        "chat",
        &[
            "Start a session with this manifest? Type yes to start: \nsal",
            "ly: refused: x\n0123456789012345678901234567890123456789",
        ],
    );
    let mut t = OnTerminal::spawn(&f, &h, &args(), "yes\n", Some(40));
    // The digest's line is longer than a row, so it is put together again.
    let screen = rejoined(&t.asked());
    assert!(screen.contains(&digest()), "{screen:?}");
    // It leaves no core dump, as every command.
    assert_eq!(t.core_limits(), ["1", "1"]);
    t.answer("no\n");
    let (code, err) = t.end();
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("not started"), "{err}");
    assert_eq!(f.methods(), ["models.list", "models.inspect"]);

    let mut t = OnTerminal::spawn(&f, &h, &args(), "", Some(40));
    t.asked();
    t.answer("yes\n");
    let (code, err, screen) = t.end_seen();
    assert_eq!(code, Some(0), "{err}");
    let (before, after) = screen.split_once(QUESTION).unwrap();
    // Above the question the one marked row is the model's name, which `sally` did not choose.
    let marked = before.lines().filter(|l| l.starts_with(MARK));
    assert_eq!(marked.collect::<Vec<_>>(), ["  | \"m.gguf\""]);
    // The echoed answer ends the question's row; the rest is the reply.
    let rows: Vec<String> = rows_shown(after, 40).split_off(1);
    // One column stays free.
    let want = [
        "  | Start a session with this manifest?",
        "  |  Type yes to start: ",
        "  | sally: refused: x",
        "  | 01234567890123456789012345678901234",
        "  | 56789",
    ];
    assert_eq!(rows, want);
    // So each is one row of the screen: the terminal broke none of them itself.
    assert!(rows.iter().all(|r| r.len() < 40), "{rows:?}");
    let sent = f.methods().split_off(2);
    assert_eq!(
        sent,
        [
            "models.list",
            "models.inspect",
            "sessions.create",
            "sessions.chat",
            "sessions.stop"
        ]
    );
}

/// With a terminal that is not its stdin nothing is asked on it and nothing starts: a `yes` that
/// waits there is no consent. Control: [`a_reply_on_a_terminal_is_marked_on_every_row`], the same
/// run with its stdin left as it is.
#[test]
fn a_chat_whose_stdin_is_no_terminal_asks_nothing() {
    let h = Home::new("chat-in");
    let f = daemon("chat-in", &[]);
    let t = OnTerminal::spawn_without_stdin(&f, &h, &args(), "yes\n");
    let (code, err, screen) = t.end_seen();
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("asks for consent on a terminal"), "{err}");
    assert!(!screen.contains(QUESTION), "{screen:?}");
    assert!(f.methods().is_empty(), "{:?}", f.methods());
}

/// Without a terminal on stdin nothing is asked of `sallyd` and nothing starts; nor for a prompt
/// it would not take.
#[test]
fn a_chat_needs_a_terminal_and_a_prompt() {
    let h = Home::new("chat-no");
    let f = daemon("chat-no", &[]);
    let args = args();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = |args: &[&str]| {
        let mut c = f.command(args);
        h.apply(&mut c).stdin(Stdio::null()).output().unwrap()
    };
    let o = run(&args);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(stderr(&o).contains("terminal"), "{}", stderr(&o));
    let o = run(&["chat", "--model", "m.gguf", ""]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains("a prompt is"), "{}", stderr(&o));
    assert!(f.methods().is_empty(), "{:?}", f.methods());
}
