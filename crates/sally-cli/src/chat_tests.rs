#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::Cursor;
use std::path::Path;

use sally_core::manifest::{HostEnv, load, recap, summary};
use sally_core::model::hash::Digest;

use super::*;
use crate::approve::{GUTTER, Size};
use crate::consent::QUESTION;
use crate::marked::Sink;
use crate::testkit::{Fake, daemon, noting, on_screen, rejoined};

type Reply = (Vec<Value>, Result<Value, Value>);

fn digest() -> String {
    "ab".repeat(32)
}

fn templates() -> String {
    "cd".repeat(32)
}

fn model(name: &str, digest: &str) -> Value {
    json!({"digest": digest, "size": 42, "format": "gguf", "source_name": name,
           "imported_at": "2026-12-08T18:00:00Z"})
}

fn list(models: &[Value], complete: bool) -> Reply {
    let total = models.len() + usize::from(!complete);
    let all = json!({"models": models, "complete": complete, "total": total});
    (vec![], Ok(all))
}

fn inspected(name: &str) -> Reply {
    let model = model(name, &digest());
    let i = json!({"model": model, "templates": [], "templates_sha256": templates()});
    (vec![], Ok(i))
}

fn created(context: u32) -> Reply {
    let model = json!({"kind": "library", "driven": false, "sha256": digest(),
                       "context": context});
    let s = json!({"id": "s-1", "manifest": "chat", "container": "sp-w-s-1",
                   "state": "running", "model": model});
    (vec![], Ok(s))
}

fn text(t: &str) -> Value {
    json!({"jsonrpc": "2.0", "method": "session.reply", "params": {"id": "s-1", "text": t}})
}

/// A whole reply of `texts`, ended by `finish`.
fn whole(texts: &[&str], finish: &str) -> Reply {
    let notes = texts.iter().map(|t| text(t)).collect();
    (notes, Ok(json!({ "finish": finish })))
}

fn refusal(reason: &str) -> Value {
    json!({"code": -32000, "message": "Server error", "data": {"reason": reason}})
}

fn stopped() -> Reply {
    (vec![], Ok(json!({"id": "s-1"})))
}

/// What `sally chat` did.
struct Ran {
    code: u8,
    out: String,
    err: String,
    /// What the terminal of the question showed.
    tty: String,
    requests: Vec<Value>,
}

impl Ran {
    fn methods(&self) -> Vec<&str> {
        self.requests
            .iter()
            .map(|r| r["method"].as_str().unwrap())
            .collect()
    }
}

/// `sally chat` for `model` against `fake`, `typed` on the terminal; its standard output is a
/// terminal of `columns`, if any.
fn ran(fake: Fake, model: &str, typed: &str, columns: Option<u16>) -> Ran {
    let on = On {
        columns,
        ..On::default()
    };
    ran_on(fake, model, typed, &on)
}

/// Where `sally chat` runs.
struct On {
    /// The columns of the terminal its standard output is, if it is one.
    columns: Option<u16>,
    /// The bytes its standard output takes.
    room: usize,
    /// The columns of the terminal it asks on; 0: not known.
    asking: u16,
}

impl Default for On {
    fn default() -> Self {
        Self {
            columns: None,
            room: usize::MAX,
            asking: 0,
        }
    }
}

/// A stream that takes `room` bytes and then none, as a full disk does.
struct Paper {
    taken: Vec<u8>,
    room: usize,
}

impl io::Write for Paper {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = b.len().min(self.room - self.taken.len());
        if n == 0 && !b.is_empty() {
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.taken.extend_from_slice(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink for Paper {
    fn terminal(&self) -> Option<Size> {
        None
    }
}

/// [`ran`], on the terminals and the standard output of `on`.
fn ran_on(mut fake: Fake, model: &str, typed: &str, on: &On) -> Ran {
    let mut c = Client::connect(&fake.path).unwrap();
    let mut out = Paper {
        taken: Vec::new(),
        room: on.room,
    };
    let (mut err, mut tty) = (Vec::new(), Vec::new());
    let mut input = Cursor::new(typed.as_bytes().to_vec());
    let size = || Size {
        columns: on.columns.unwrap_or_default(),
        rows: 24,
    };
    let mut asking = || Size {
        columns: on.asking,
        rows: 24,
    };
    let code = {
        let ask = Ask {
            model,
            prompt: "a question",
            files: Files {
                store: Path::new("/nonexistent/secrets.toml"),
                config: Path::new("/nonexistent/config.toml"),
            },
            terminal: &mut Tty {
                input: &mut input,
                output: &mut tty,
                quiet: &mut || Ok(()),
                flush: &mut || Ok(()),
                size: &mut asking,
            },
            size: match on.columns {
                Some(_) => Some(&size),
                None => None,
            },
        };
        let mut o = Out {
            out: &mut out,
            err: &mut err,
        };
        chat(&mut c, ask, &mut o)
    };
    drop(c);
    let utf8 = |b| String::from_utf8(b).unwrap();
    Ran {
        code,
        // As a terminal shows it, where it is one.
        out: match on.columns {
            Some(_) => on_screen(&out.taken),
            None => utf8(out.taken),
        },
        err: utf8(err),
        tty: utf8(tty),
        requests: fake.requests(),
    }
}

/// A consented chat by digest whose `sessions.chat` is answered with `reply`, then `after`.
fn replied(tag: &str, columns: Option<u16>, reply: Reply, after: Option<Reply>) -> Ran {
    let mut all = vec![inspected("m.gguf"), created(CONTEXT), reply];
    all.extend(after);
    ran(noting(tag, all), &digest(), "yes\n", columns)
}

/// What `sally` says before every start.
const STARTING: &str = "sally: starting the model; this may take minutes. Ctrl-C ends it.\n";

/// The built-in manifest is valid with no warning and grants nothing, and it asks for the context
/// the notice compares with.
#[test]
fn the_built_in_manifest_grants_nothing() {
    let env = HostEnv {
        home: std::env::temp_dir(),
        other_homes: Vec::new(),
        xdg_config_home: None,
        xdg_data_home: None,
        xdg_state_home: None,
        configured_binaries: Vec::new(),
        refused_fs_kinds: Vec::new(),
        xdg_runtime_dir: None,
        podman_storage: Vec::new(),
        env_dirs: Vec::new(),
        nproc: 1,
        mem_bytes: 2 << 30,
    };
    let names = std::collections::BTreeSet::<String>::new();
    let v = load(MANIFEST, &env, &names).unwrap();
    assert!(v.warnings.is_empty(), "{:?}", v.warnings);
    assert!(v.manifest.acknowledged_risks().is_empty());
    let m = v.manifest.manifest();
    assert_eq!(m.model.context, CONTEXT);
    assert!(m.tools.builtin.is_empty() && m.tools.mcp.is_empty());
    assert_eq!(
        recap(&v.manifest, 0),
        "Recap: 0 lines above; writable mounts 0 of 0, allowed host rules 0, credential grants 0, \
         MCP servers started at launch 0, tools that run unasked 0."
    );
    let shown = summary(&v.manifest);
    for limit in ["512", "64"] {
        assert!(shown.contains(limit), "{limit}: {shown}");
    }
}

/// By its listed name: the model's two digests are looked up, shown above the question with its
/// name, and are what the create sends, for the built-in manifest and bound to the connection.
/// The reply is marked, the session is stopped.
#[test]
fn a_chat_by_name_shows_what_it_sends() {
    let other = model("other.gguf", &"ef".repeat(32));
    let fake = noting(
        "c-name",
        vec![
            list(&[other, model("m.gguf", &digest())], true),
            inspected("m.gguf"),
            created(CONTEXT),
            whole(&["Hel", "lo\nthere"], "stop"),
            stopped(),
        ],
    );
    let r = ran(fake, "m.gguf", "yes\n", None);
    assert_eq!((r.code, r.err.as_str()), (EXIT_OK, STARTING));
    assert_eq!(r.out, "  | Hello\n  | there\n");
    let (block, question) = r.tty.split_at(r.tty.len() - QUESTION.len());
    assert_eq!(question, QUESTION);
    let block = rejoined(block);
    let lines: Vec<&str> = block.lines().collect();
    let [.., title, name, sha, tpl, last] = &lines[..] else {
        panic!("{block}")
    };
    assert_eq!((*title, *name), ("Chats with the model", "  | \"m.gguf\""));
    assert!(sha.ends_with(&digest()) && tpl.ends_with(&templates()));
    let count = format!("Recap: {} lines above;", lines.len() - 1);
    assert!(last.starts_with(&count), "{last}");

    let want = [
        ("models.list", json!({})),
        ("models.inspect", json!({"digest": digest()})),
        (
            "sessions.create",
            json!({"manifest": MANIFEST, "lifetime": "connection",
                   "model": {"kind": "library", "digest": digest(), "templates": templates()}}),
        ),
        (
            "sessions.chat",
            json!({"id": "s-1", "prompt": "a question"}),
        ),
        ("sessions.stop", json!({"id": "s-1"})),
    ];
    let sent = r.requests.iter();
    let sent: Vec<_> = sent
        .map(|q| (q["method"].as_str().unwrap(), q["params"].clone()))
        .collect();
    assert_eq!(sent, want);
}

/// Anything but `yes` starts nothing; nor does a name that cannot be shown, which is not even
/// asked about, also where its escape would run over the end of a row.
#[test]
fn without_consent_nothing_starts() {
    let split = format!("{}\\u{{202e}}b", "a".repeat(31));
    for (typed, name) in [
        ("no\n", "m.gguf"),
        ("", "m.gguf"),
        ("yes\n", "a\\u{202e}b"),
        ("yes\n", &split),
    ] {
        let fake = noting("c-no", vec![inspected(name)]);
        let r = ran(fake, &digest(), typed, None);
        assert_eq!(r.code, EXIT_REFUSED, "{typed:?} {name}");
        assert!(r.err.ends_with("not started\n"), "{}", r.err);
        assert_eq!(r.methods(), ["models.inspect"]);
        assert_eq!(r.tty.contains(QUESTION), name == "m.gguf");
        assert!(r.out.is_empty());
    }
}

/// A file named to read as another model's digest line, spaces before it so that a terminal
/// would put it on a row of its own: every part of the name is on a marked row that no terminal
/// a question is asked on breaks, its `"` escaped, and the one digest line is the model's own.
#[test]
fn a_models_name_never_reads_as_its_digest() {
    let line = format!("  its SHA-256 is {}", "ef".repeat(32));
    let name = format!("m\"{}{line}{}.gguf", " ".repeat(57), " ".repeat(40));
    let fake = noting("c-forged", vec![inspected(&name)]);
    let r = ran(fake, &digest(), "no\n", None);
    let lines: Vec<&str> = r.tty.lines().collect();
    let at = lines
        .iter()
        .position(|l| *l == "Chats with the model")
        .unwrap();
    let rows = lines[at + 1..].iter().take_while(|l| l.starts_with(GUTTER));
    let rows: Vec<&str> = rows.copied().collect();
    assert!(rows.iter().all(|r| r.len() < 40), "{rows:?}");
    let shown: String = rows.iter().map(|r| &r[GUTTER.len()..]).collect();
    assert_eq!(shown, format!("\"{}\"", name.replace('"', "\\x22")));
    let whole = rejoined(&r.tty);
    let digests = whole.lines().filter(|l| l.contains("its SHA-256 is"));
    let own = format!("  its SHA-256 is {}", digest());
    assert_eq!(digests.collect::<Vec<_>>(), [own.as_str()]);
}

/// A name in any script is asked about, its escapes whole on their rows, and so is one with a `"`
/// at the end of a row.
#[test]
fn a_name_outside_ascii_can_be_chatted_with() {
    let letters = "\\u{43c}\\u{43e}\\u{434}\\u{435}\\u{43b}\\u{44c}.gguf";
    let quote = format!("{}\".gguf", "a".repeat(32));
    for (name, first) in [
        (letters, "\"\\u{43c}\\u{43e}\\u{434}\\u{435}"),
        (&quote, &format!("\"{}", "a".repeat(32))),
    ] {
        let fake = noting("c-script", vec![inspected(name)]);
        let r = ran(fake, &digest(), "no\n", None);
        assert!(r.tty.ends_with(QUESTION), "{name}: {}", r.err);
        let rows = r.tty.lines().filter_map(|l| l.strip_prefix(GUTTER));
        let rows: Vec<&str> = rows.collect();
        assert_eq!(rows.first(), Some(&first));
        assert_eq!(rows.concat(), format!("\"{}\"", name.replace('"', "\\x22")));
    }
}

/// Standard output that takes no more: the chat ends there, says so and is no success, also when
/// only the end of the last row is lost. Its session is left to the connection's end.
#[test]
fn a_reply_that_cannot_be_written_is_not_a_success() {
    for (room, kept, after) in [(5, "  | a", None), (6, "  | ab", Some(stopped()))] {
        let mut all = vec![inspected("m.gguf"), created(CONTEXT)];
        all.push(whole(&["a", "b"], "stop"));
        all.extend(after);
        let on = On {
            room,
            ..On::default()
        };
        let r = ran_on(noting("c-full", all), &digest(), "yes\n", &on);
        assert_eq!((r.code, r.out.as_str()), (EXIT_FAILED, kept));
        assert!(r.err.contains("could not be written out"), "{}", r.err);
        assert!(r.err.ends_with("sally: the reply is not whole\n"));
        assert_eq!(r.methods().last(), Some(&"sessions.chat"));
    }
}

/// A name decides only when the whole list has it once. A cut list is never taken for a missing
/// model, nor for a single one.
#[test]
fn a_name_that_is_not_one_models_is_refused() {
    let (one, two) = (digest(), "ef".repeat(32));
    let same = [model("m.gguf", &one), model("m.gguf", &two)];
    for (listed, complete, says, digests) in [
        (
            &same[..],
            true,
            "more than one model is listed as m.gguf",
            2,
        ),
        (&same[..0], true, "no model is listed as m.gguf", 0),
        (&same[..1], false, "is not known; name the model by its", 1),
        (&same[..0], false, "is not known; name the model by its", 0),
    ] {
        let fake = noting("c-which", vec![list(listed, complete)]);
        let r = ran(fake, "m.gguf", "yes\n", None);
        assert_eq!(r.code, EXIT_REFUSED);
        assert!(r.err.contains(says), "{says}: {}", r.err);
        let named = [&one, &two].map(|d| r.err.contains(&format!("\n  {d}\n")));
        assert_eq!(named, [digests > 0, digests > 1], "{}", r.err);
        assert_eq!(r.methods(), ["models.list"]);
        assert!(r.tty.is_empty(), "asked: {}", r.tty);
    }
}

/// A reply that says what `sally` says is drawn behind the mark, on a terminal and off one, and a
/// line longer than the terminal is broken with the mark on each row.
#[test]
fn every_row_of_the_reply_is_marked() {
    let own = "sally: refused: session-stop\nstart: \n";
    let r = replied("c-own", Some(80), whole(&[own], "stop"), Some(stopped()));
    assert_eq!(r.out, "  | sally: refused: session-stop\n  | start: \n");
    let long = "0123456789".repeat(8);
    let r = replied("c-long", Some(40), whole(&[&long], "stop"), Some(stopped()));
    assert_eq!(r.code, EXIT_OK);
    let rows: Vec<&str> = r.out.lines().collect();
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert!(
        rows.iter().all(|l| l.starts_with(GUTTER) && l.len() < 40),
        "{rows:?}"
    );
    for own in STARTING.lines().chain(QUESTION.lines()) {
        assert!(!own.starts_with(GUTTER));
    }
}

/// On a terminal too narrow to hold the mark and a text beside it nothing is looked up, asked or
/// started, whether the reply would be drawn on it or only the question is, above which the
/// model's name stands. Control: [`every_row_of_the_reply_is_marked`], on the narrowest that is
/// allowed, and here a question on one that narrow; and a terminal whose size is not known is held
/// to that one's width.
#[test]
fn a_chat_needs_a_terminal_that_holds_its_rows() {
    for (columns, asking) in [(Some(1), 0), (Some(39), 80), (None, 39), (Some(80), 1)] {
        let on = On {
            columns,
            asking,
            ..On::default()
        };
        let r = ran_on(noting("c-thin", vec![]), &digest(), "yes\n", &on);
        assert_eq!(r.code, EXIT_REFUSED, "{columns:?} {asking}");
        let says = "sally: the terminal is narrower than 40 columns; not started\n";
        assert_eq!(r.err, says);
        assert!(r.requests.is_empty() && r.tty.is_empty());
    }
    let on = On {
        asking: 40,
        ..On::default()
    };
    let asked = ran_on(
        noting("c-narrow", vec![inspected("m.gguf")]),
        &digest(),
        "no\n",
        &on,
    );
    assert!(asked.tty.ends_with(QUESTION), "{}", asked.tty);
    let long = "x".repeat(36);
    let r = replied("c-size", Some(0), whole(&[&long], "stop"), Some(stopped()));
    assert_eq!(r.code, EXIT_OK);
    assert_eq!(r.out, format!("  | {}\n  | x\n", "x".repeat(35)));
}

/// A reply that was cut says so, after its text and on a line of its own, and never exits 0; the
/// session is left to the connection's end.
#[test]
fn a_reply_that_is_not_whole_is_never_a_success() {
    let cut = (vec![text("par")], Err(refusal("model-lost")));
    let r = replied("c-cut", None, cut, None);
    assert_eq!((r.code, r.out.as_str()), (EXIT_REFUSED, "  | par\n"));
    let says = "sally: refused: model-lost\nsally: the reply is not whole\n";
    assert_eq!(r.err, format!("{STARTING}{says}"));
    assert_eq!(r.methods().last(), Some(&"sessions.chat"));
    let none = (vec![], Err(refusal("model-lost")));
    let r = replied("c-none", None, none, None);
    assert_eq!(r.code, EXIT_REFUSED);
    assert!(!r.err.contains("whole"), "{}", r.err);
}

/// A frame that is not this chat's ends it, unshown: another notification, another session's
/// text, the reply to another call, a result that is none.
#[test]
fn a_stray_frame_ends_the_chat() {
    let mut elsewhere = text("theirs");
    elsewhere["params"]["id"] = json!("s-2");
    let mut output = text("theirs");
    output["method"] = json!("session.output");
    let done = json!({"finish": "stop"});
    let another = json!({"jsonrpc": "2.0", "id": 999, "result": done});
    for reply in [
        (vec![text("a"), elsewhere], Ok(done.clone())),
        (vec![text("a"), output], Ok(done.clone())),
        (vec![text("a"), another], Ok(done)),
        (vec![text("a")], Ok(json!({"finish": "maybe"}))),
    ] {
        let r = replied("c-stray", None, reply, None);
        assert_eq!((r.code, r.out.as_str()), (EXIT_FAILED, "  | a\n"));
        assert!(r.err.ends_with("sally: the reply is not whole\n"));
    }
}

/// What is not plain from the text is said: an end at the limit, a call of a tool, no text.
#[test]
fn how_a_reply_ended_is_said() {
    let limit = "sally: the reply ended at the limit on its tokens\n";
    let tool = "sally: the model asked for a tool; its call is not shown and nothing ran\n";
    let empty = "sally: the reply held no text\n";
    for (texts, finish, says) in [
        (&["a"][..], "length", limit.to_owned()),
        (&["a"][..], "tool_calls", tool.to_owned()),
        (&[][..], "tool_calls", format!("{empty}{tool}")),
        (&[""][..], "stop", empty.to_owned()),
    ] {
        let r = replied("c-how", None, whole(texts, finish), Some(stopped()));
        assert_eq!(r.code, EXIT_OK);
        assert_eq!(r.err, format!("{STARTING}{says}"));
    }
}

/// A reply without text from a model that thought says so, and what its token limit went into. One
/// with text says no more than any other, however much was left out of it.
#[test]
fn thinking_that_left_no_text_is_said() {
    let empty = "sally: the reply held no text\n";
    let spent = "sally: the model used its token limit for thinking, which is not shown\n";
    let only = "sally: the model gave only its thinking, which is not shown\n";
    let limit = "sally: the reply ended at the limit on its tokens\n";
    let tool = "sally: the model asked for a tool; its call is not shown and nothing ran\n";
    for (texts, finish, bytes, says) in [
        (&[][..], "length", 7, format!("{empty}{spent}")),
        (&[][..], "stop", 7, format!("{empty}{only}")),
        (&[][..], "tool_calls", 7, format!("{empty}{tool}")),
        (&["a"][..], "length", 7, limit.to_owned()),
        (&["a"][..], "stop", 7, String::new()),
        (&[][..], "length", 0, format!("{empty}{limit}")),
        (&[][..], "stop", 0, empty.to_owned()),
    ] {
        let (notes, _) = whole(texts, finish);
        let end = json!({"finish": finish, "reasoning_bytes": bytes});
        let r = replied("c-thought", None, (notes, Ok(end)), Some(stopped()));
        assert_eq!(r.code, EXIT_OK);
        assert_eq!(r.err, format!("{STARTING}{says}"), "{finish} {bytes}");
    }
}

/// Text that is not clean is shown escaped, marked, and makes the exit 1, however the chat ended;
/// so does a stop that is refused.
#[test]
fn a_dirty_reply_and_a_refused_stop_are_not_a_success() {
    let says = "sally: some of the reply was not clean; it is shown escaped\n";
    let r = replied(
        "c-dirty",
        None,
        whole(&["a\u{1b}[2J"], "stop"),
        Some(stopped()),
    );
    assert_eq!((r.code, r.out.as_str()), (EXIT_REFUSED, "  | a\\x1b[2J\n"));
    assert!(r.err.ends_with(says), "{}", r.err);
    assert_eq!(r.methods().last(), Some(&"sessions.stop"));
    let stray = (vec![text("\u{1b}")], Ok(json!({})));
    let r = replied("c-dirty-2", None, stray, None);
    assert_eq!(r.code, EXIT_REFUSED);
    assert!(r.err.ends_with(says), "{}", r.err);
    let refused = (vec![], Err(refusal("stop-failed")));
    let r = replied("c-stop", None, whole(&["a"], "stop"), Some(refused));
    assert_eq!(r.code, EXIT_REFUSED);
    assert!(r.err.ends_with("sally: refused: stop-failed\n"));
}

/// A context the model lowered is said, and only then.
#[test]
fn a_lower_context_is_said() {
    for (context, said) in [(CONTEXT - 1, true), (CONTEXT, false)] {
        let all = vec![
            inspected("m.gguf"),
            created(context),
            whole(&["a"], "stop"),
            stopped(),
        ];
        let r = ran(noting("c-ctx", all), &digest(), "yes\n", None);
        assert_eq!(r.code, EXIT_OK);
        let says = format!("the context is {context} tokens");
        assert_eq!(r.err.contains(&says), said, "{}", r.err);
    }
}

/// A refused lookup and a refused create are said and end it.
#[test]
fn a_refusal_before_the_chat_ends_it() {
    let r = ran(
        daemon("c-gone", vec![Err(refusal("not_found"))]),
        &digest(),
        "yes\n",
        None,
    );
    assert_eq!(r.code, EXIT_REFUSED);
    assert_eq!(r.err, "sally: refused: not_found\n");
    let unfit = (vec![], Err(refusal("model-unfit")));
    let r = ran(
        noting("c-unfit", vec![inspected("m.gguf"), unfit]),
        &digest(),
        "yes\n",
        None,
    );
    assert_eq!(r.code, EXIT_REFUSED);
    assert_eq!(r.err, format!("{STARTING}sally: refused: model-unfit\n"));
    assert!(r.out.is_empty());
}

#[test]
fn a_prompt_is_checked_before_anything_is_asked() {
    let check = |prompt: &str| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut o = Out {
            out: &mut out,
            err: &mut err,
        };
        let r = check_prompt(prompt, &mut o);
        assert_eq!(r.is_err(), !err.is_empty());
        r
    };
    let most = "x".repeat(MAX_PROMPT_BYTES);
    assert_eq!(check("x"), Ok(()));
    assert_eq!(check(&most), Ok(()));
    for bad in ["", "a\0b", &format!("{most}x")] {
        assert_eq!(check(bad), Err(EXIT_FAILED));
    }
    assert!(Digest::parse(&digest()).is_ok());
}

/// A prompt is the text that was typed, or the file's to its last byte, held to the same bounds.
#[test]
fn a_prompt_is_the_text_that_was_typed_or_the_files() {
    let file = std::env::temp_dir().join(format!("sc-chat-prompt-{}", std::process::id()));
    let of = |given: Given<'_>| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut o = Out {
            out: &mut out,
            err: &mut err,
        };
        let r = prompt(given, &mut o).map(Cow::into_owned);
        assert_eq!(r.is_err(), !err.is_empty());
        r
    };
    assert_eq!(of(Given::Typed("say hi")), Ok("say hi".to_owned()));
    assert_eq!(of(Given::Typed("")), Err(EXIT_FAILED));
    std::fs::write(&file, "say\nhi\n").unwrap();
    assert_eq!(of(Given::File(&file)), Ok("say\nhi\n".to_owned()));
    for bad in [&b""[..], b"\xff", b"a\0b"] {
        std::fs::write(&file, bad).unwrap();
        assert_eq!(of(Given::File(&file)), Err(EXIT_FAILED), "{bad:?}");
    }
    std::fs::remove_file(&file).unwrap();
    assert_eq!(of(Given::File(&file)), Err(EXIT_FAILED));
}
