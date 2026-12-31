#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::cell::{Cell, RefCell};
use std::io::{self, Cursor};
use std::path::PathBuf;

use super::*;
use crate::approve::{GUTTER, Size, layout};
use crate::consent::{QUESTION, digest};
use crate::marked::{Sink, SizeOf};
use crate::recording::tests::{Scratch, printed_by_setup};
use crate::testkit::{
    FailsOnce, Fake, Full, STAND_IN_KEY, noting, on_screen, rejoined, same_on_terminals,
};

type Reply = (Vec<Value>, Result<Value, Value>);

/// A manifest that leaves its model open and grants nothing.
const OPEN: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

const TASK: &str = "add a test";

fn model_digest() -> String {
    "ab".repeat(32)
}

fn templates() -> String {
    "cd".repeat(32)
}

/// [`OPEN`] with its model named by `reference`.
fn naming(reference: &str) -> String {
    OPEN.replace("ref: any", &format!("ref: {reference}"))
}

fn inspected_as(name: &str, digest: &str, templates: &str) -> Reply {
    let model = json!({"digest": digest, "size": 42, "format": "gguf", "source_name": name,
                       "imported_at": "2026-12-08T18:00:00Z"});
    let i = json!({"model": model, "templates": [], "templates_sha256": templates});
    (vec![], Ok(i))
}

fn inspected() -> Reply {
    inspected_as("m.gguf", &model_digest(), &templates())
}

/// `models.list` with one model, `m.gguf`, whose digest is `digest`.
fn listed(digest: &str) -> Reply {
    let model = json!({"digest": digest, "size": 42, "format": "gguf", "source_name": "m.gguf",
                       "imported_at": "2026-12-08T18:00:00Z"});
    (
        vec![],
        Ok(json!({"models": [model], "complete": true, "total": 1})),
    )
}

fn session() -> Value {
    let model = json!({"kind": "library", "driven": false, "sha256": model_digest(),
                       "context": 8192});
    json!({"id": "s-1", "manifest": "t", "container": "sp-w-s-1", "state": "running",
           "model": model})
}

fn output(stream: &str, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "method": "session.output",
           "params": {"id": "s-1", "source": "harness", "stream": stream, "text": text}})
}

fn end(harness: &str, reason: &str, closed: bool, output_cut: bool) -> Value {
    json!({"jsonrpc": "2.0", "method": "session.ended",
           "params": {"id": "s-1", "reason": reason, "harness": harness, "closed": closed,
                      "output_cut": output_cut}})
}

fn finished() -> Value {
    end("done", "harness-exit", true, false)
}

fn refusal(reason: &str) -> Value {
    json!({"code": -32000, "message": "Server error", "data": {"reason": reason}})
}

/// `sessions.changes` with these paths, `total` in all.
fn changes(paths: &[&str], total: usize) -> Reply {
    let all: Vec<Value> = paths
        .iter()
        .map(|p| json!({"mount": 0, "kind": "written", "path": p}))
        .collect();
    let complete = total == paths.len();
    (
        vec![],
        Ok(json!({"changes": all, "complete": complete, "total": total})),
    )
}

/// A manifest file of its own, removed with its folder when dropped.
struct File(PathBuf);

impl File {
    fn holding(tag: &str, text: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sp-cli-a-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("m.yaml");
        std::fs::write(&path, text).unwrap();
        Self(path)
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

/// How `sally run` is called, and where.
struct On<'a> {
    /// The manifest; empty: there is no such file.
    text: &'a str,
    /// `--model`; `ab` stands for the model's whole digest.
    model: Option<&'a str>,
    accept: Option<&'a str>,
    task: &'a str,
    /// What is typed on the terminal it asks on, and that one's columns; `None`: there is none.
    typed: Option<(&'a str, u16)>,
    /// The columns of the terminals that standard output and standard error are; `None`: it is none.
    columns: [Option<u16>; 2],
    /// The bytes standard output and standard error take.
    room: [usize; 2],
    /// Where `config.toml` and `sally-keys` are; `None`: there is neither.
    keys: Option<&'a Scratch>,
    /// The key that somebody else puts into `config.toml` once `sallyd` is connected to.
    then_key: Option<&'a str>,
}

/// Both streams on one terminal of 80 columns.
const WIDE: [Option<u16>; 2] = [Some(80); 2];

impl Default for On<'_> {
    fn default() -> Self {
        Self {
            text: OPEN,
            model: Some("ab"),
            accept: None,
            task: TASK,
            typed: Some(("yes\n", 80)),
            columns: [None; 2],
            room: [usize::MAX; 2],
            keys: None,
            then_key: None,
        }
    }
}

/// What a run did.
struct Ran {
    code: u8,
    out: String,
    err: String,
    /// The two streams as one terminal shows them.
    screen: String,
    /// What the terminal of the question showed.
    tty: String,
    /// Whether `sallyd` was connected to at all.
    connected: bool,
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

/// One of two streams that are one terminal: it takes `room` bytes and then none.
struct Paper<'a> {
    own: Vec<u8>,
    screen: &'a RefCell<Vec<u8>>,
    room: usize,
    columns: Option<u16>,
}

impl Sink for Paper<'_> {
    fn terminal(&self) -> Option<Size> {
        let wide = |columns| Size { columns, rows: 24 };
        self.columns.map(wide)
    }
}

impl io::Write for Paper<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = b.len().min(self.room - self.own.len());
        if n == 0 && !b.is_empty() {
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.own.extend_from_slice(&b[..n]);
        self.screen.borrow_mut().extend_from_slice(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `sally run` against a fake that answers with `replies`.
fn ran(tag: &str, replies: Vec<Reply>, on: &On<'_>) -> Ran {
    let file = File::holding(tag, on.text);
    if on.text.is_empty() {
        std::fs::remove_file(&file.0).unwrap();
    }
    let mut fake: Fake = noting(tag, replies);
    let screen = RefCell::new(Vec::new());
    let paper = |room, columns| Paper {
        own: Vec::new(),
        screen: &screen,
        room,
        columns,
    };
    let ([a, b], [c, d]) = (on.room, on.columns);
    let (mut out, mut err) = (paper(a, c), paper(b, d));
    let mut tty = Vec::new();
    let (typed, asking) = on.typed.unwrap_or_default();
    let mut input = Cursor::new(typed.as_bytes().to_vec());
    let wide = |columns| Size { columns, rows: 24 };
    let [a, b] = on.columns.map(|n| move || wide(n.unwrap_or_default()));
    let mut c = || wide(asking);
    let connected = Cell::new(false);
    let connect = || {
        connected.set(true);
        if let Some(key) = on.then_key {
            on.keys.expect("a place for the key").configure(key);
        }
        Client::connect(&fake.path)
    };
    let code = {
        let mut flush = || Ok(());
        let mut terminal = Tty {
            input: &mut input,
            output: &mut tty,
            quiet: &mut || Ok(()),
            flush: &mut flush,
            size: &mut c,
        };
        let (a, b): (SizeOf<'_>, SizeOf<'_>) = (&a, &b);
        let sizes = Sizes {
            out: on.columns[0].map(|_| a),
            err: on.columns[1].map(|_| b),
        };
        let digest = model_digest();
        let config = on
            .keys
            .map_or("/nonexistent/config.toml".into(), Scratch::config);
        let keys = || Ok(on.keys.expect("asked for the program").program());
        let ask = Ask {
            manifest: &file.0,
            model: on
                .model
                .map(|m| if m == "ab" { digest.as_str() } else { m }),
            accept: on.accept,
            task: Given::Typed(on.task),
            files: Files {
                store: Path::new("/nonexistent/secrets.toml"),
                config: &config,
            },
            keys: &keys,
            terminal: on.typed.map(|_| &mut terminal),
            sizes,
        };
        let mut o = Out {
            out: &mut out,
            err: &mut err,
        };
        run(connect, ask, &mut o)
    };
    let connected = connected.get();
    let utf8 = |b| String::from_utf8(b).unwrap();
    let (out, err) = (utf8(out.own), utf8(err.own));
    Ran {
        code,
        out,
        err,
        screen: on_screen(&screen.take()),
        tty: utf8(tty),
        connected,
        requests: if connected {
            fake.requests()
        } else {
            gone(fake)
        },
    }
}

/// A fake that nobody connected to still waits for its client: it is let go.
fn gone(mut fake: Fake) -> Vec<Value> {
    drop(std::os::unix::net::UnixStream::connect(&fake.path).unwrap());
    assert!(fake.requests().is_empty());
    vec![]
}

/// A consented run whose create is followed by `notes`, then `after`.
fn followed(tag: &str, notes: Vec<Value>, after: Vec<Reply>, on: &On<'_>) -> Ran {
    // The fake sends notes before the reply beside them, `sallyd` these after it: the client holds
    // them until the reply is there, so the run sees them in the same order.
    let mut all = vec![inspected(), (notes, Ok(session()))];
    all.extend(after);
    ran(tag, all, on)
}

/// The value that accepts a run of `text` with the one model.
fn accepted(text: &str) -> String {
    let parse = |hex: &str| Digest::parse(hex).unwrap();
    accept_value(text, &parse(&model_digest()), &parse(&templates()))
        .as_hex()
        .to_owned()
}

// ---- a run that is recorded ----------------------------------------------------------------------

/// A manifest that asks for a recording has its create bring a session's key, once the launch was
/// agreed to; its member has the three parts and no other. Control: [`a_run_sends_what_it_showed`],
/// whose create has no such member.
#[test]
fn a_recorded_run_sends_a_locked_key() {
    let s = Scratch::new("agent-recorded");
    s.configure(STAND_IN_KEY);
    let text = format!("{OPEN}audit:\n  record: conversation\n");
    let on = On {
        text: &text,
        keys: Some(&s),
        ..On::default()
    };
    let r = followed("a-recorded", vec![finished()], vec![changes(&[], 0)], &on);
    assert_eq!(r.code, EXIT_OK, "{}", r.err);
    assert!(r.tty.contains("records its conversation"), "{}", r.tty);
    let recording = r.requests[1]["params"]["recording"].as_object().unwrap();
    let names: Vec<_> = recording.keys().map(String::as_str).collect();
    assert_eq!(names, ["key", "locked", "public_key_sha256"]);
    let fingerprint = digest(STAND_IN_KEY);
    assert_eq!(recording["public_key_sha256"], fingerprint.as_hex());
    // The stand-in locks a key to itself.
    assert_eq!(recording["locked"], recording["key"]);
    let key = recording["key"].as_str().unwrap();
    assert!(!(r.screen + &r.tty).contains(key));

    let no = On {
        typed: Some(("no\n", 80)),
        ..on
    };
    let steps = s.steps();
    let r = ran("a-recorded-no", vec![inspected()], &no);
    assert_eq!(
        (r.code, r.methods()),
        (EXIT_REFUSED, vec!["models.inspect"])
    );
    assert_eq!(s.steps(), steps, "a refused launch makes no key");
}

/// The line of a run's block, or of a summary, that names the key for its recording.
fn key_line(text: &str) -> Option<&str> {
    text.lines().find(|l| l.starts_with("Recorded for"))
}

/// The block of a recorded run, and the summary of one, show the start of the configured public
/// key's SHA-256 before anything starts: another key in the configuration shows another value.
/// Control: in-test, first, the key that a setup made shows the first 16 characters of what that
/// setup printed. A run that is not recorded has no such line.
#[test]
fn a_recorded_run_shows_which_key_it_is_for() {
    const OTHER_KEY: &str = "age1pq1qqqqqq";
    let s = Scratch::new("agent-key-shown");
    let printed = printed_by_setup(&s);
    let (_, noted) = printed.split_once("public key: SHA-256 ").unwrap();
    let recorded = format!("{OPEN}audit:\n  record: conversation\n");
    let shown = |tag: &str, text: &str, accept: Option<&str>| {
        let on = On {
            text,
            keys: Some(&s),
            accept,
            typed: accept.is_none().then_some(("no\n", 80)),
            ..On::default()
        };
        let busy = (vec![], Err(refusal("busy")));
        let r = ran(tag, vec![inspected(), busy], &on);
        let block = rejoined(if accept.is_some() { &r.err } else { &r.tty });
        let summary = summary_in(tag, text, &model_digest(), vec![inspected()], &s.config());
        assert_eq!(summary.0, EXIT_OK, "{}", summary.2);
        assert_eq!(
            key_line(&summary.1),
            key_line(&block),
            "{tag}: {}",
            summary.1
        );
        key_line(&block).map(str::to_owned)
    };
    let line = |start: &str| {
        Some(format!(
            "Recorded for the key whose SHA-256 begins {start}: compare it with the one you noted \
             at `sally recording setup`."
        ))
    };
    assert_eq!(
        shown("a-key", &recorded, None),
        line(&noted[..16]),
        "control"
    );
    assert_eq!(shown("a-key-plain", OPEN, None), None);

    s.configure(OTHER_KEY);
    let other = digest(OTHER_KEY).as_hex()[..16].to_owned();
    assert_ne!(other, noted[..16]);
    assert_eq!(shown("a-key-other", &recorded, None), line(&other));
    let value = accepted(&recorded);
    assert_eq!(shown("a-key-flag", &recorded, Some(&value)), line(&other));
}

/// The key that a run shows is the one that it is locked for and that its create names, whatever is
/// in `config.toml` by the time of the question. Control: in-test, the file has another one by
/// then, which the next run shows.
#[test]
fn a_recorded_run_is_locked_for_the_key_it_showed() {
    const OTHER_KEY: &str = "age1pq1qqqqqq";
    let s = Scratch::new("agent-key-once");
    s.configure(STAND_IN_KEY);
    let text = format!("{OPEN}audit:\n  record: conversation\n");
    let on = On {
        text: &text,
        keys: Some(&s),
        then_key: Some(OTHER_KEY),
        ..On::default()
    };
    let run = |tag: &str| {
        let r = followed(tag, vec![finished()], vec![changes(&[], 0)], &on);
        assert_eq!(r.code, EXIT_OK, "{}", r.err);
        let named = r.requests[1]["params"]["recording"]["public_key_sha256"].clone();
        (key_line(&r.tty).unwrap().to_owned(), named)
    };
    for (tag, key) in [("a-key-first", STAND_IN_KEY), ("a-key-then", OTHER_KEY)] {
        let (shown, named) = run(tag);
        let fingerprint = digest(key);
        assert_eq!(named, fingerprint.as_hex(), "{tag}");
        let start = format!("begins {}:", &fingerprint.as_hex()[..16]);
        assert!(shown.contains(&start), "{tag}: {shown}");
        let given = s.given("lock");
        assert!(
            given.windows(key.len()).any(|w| w == key.as_bytes()),
            "{tag}"
        );
    }
}

/// The value that accepts a run covers neither the task nor the key for its recording, and the
/// summary says so; without a key it is refused as the run is.
#[test]
fn a_summary_of_a_recorded_run_says_what_its_value_leaves_out() {
    let s = Scratch::new("agent-sum-key");
    let recorded = format!("{OPEN}audit:\n  record: conversation\n");
    let of = |tag: &str, text: &str| {
        summary_in(tag, text, &model_digest(), vec![inspected()], &s.config())
    };
    let (code, out, err) = of("a-sum-none", &recorded);
    assert_eq!((code, out.as_str()), (EXIT_FAILED, ""));
    assert!(err.contains("sally recording setup"), "{err}");
    assert!(!err.contains("not started"), "{err}");

    s.configure(STAND_IN_KEY);
    let left_out = "It does not cover the key for the recording.";
    let (_, out, _) = of("a-sum-key", &recorded);
    assert!(
        out.contains("It does not cover the task.") && out.contains(left_out),
        "{out}"
    );
    let (_, out, _) = of("a-sum-plain", OPEN);
    assert!(!out.contains(left_out), "{out}");
}

/// Without a key for recordings the run is not asked about, and `sallyd` is not called.
#[test]
fn a_run_that_cannot_be_recorded_is_not_asked_about() {
    let s = Scratch::new("agent-no-key");
    let text = format!("{OPEN}audit:\n  record: conversation\n");
    let on = On {
        text: &text,
        keys: Some(&s),
        ..On::default()
    };
    let r = ran("a-no-key", vec![inspected()], &on);
    assert_eq!(
        (r.code, r.connected, r.tty.as_str()),
        (EXIT_FAILED, false, "")
    );
    assert!(r.err.contains("sally recording setup"), "{}", r.err);
}

// ---- what is asked, shown and sent ---------------------------------------------------------------

/// The model's digests and where approvals are answered are above the question; the create sends
/// the manifest's text, those digests and the task, bound to the connection; the list of changes is
/// asked for after `session.ended`; nothing else is ever sent.
#[test]
fn a_run_sends_what_it_showed() {
    let mut replies = vec![listed(&model_digest()), inspected()];
    replies.push((vec![output("stdout", "hi\n"), finished()], Ok(session())));
    replies.push(changes(&["src/a.rs"], 1));
    let on = On {
        model: Some("m.gguf"),
        ..On::default()
    };
    let r = ran("a-sends", replies, &on);
    assert_eq!(r.code, EXIT_OK, "{}", r.err);
    let block = rejoined(r.tty.strip_suffix(QUESTION).unwrap());
    let lines: Vec<&str> = block.lines().collect();
    let [.., title, name, sha, tpl, approvals, recap] = &lines[..] else {
        panic!("{block}")
    };
    assert_eq!((*title, *name), ("Runs with the model", "  | \"m.gguf\""));
    assert!(sha.ends_with(&model_digest()) && tpl.ends_with(&templates()));
    assert_eq!(*approvals, APPROVALS);
    let above = format!("Recap: {} lines above;", lines.len() - 1);
    assert!(recap.starts_with(&above), "{recap}");
    let sent: Vec<_> = r
        .requests
        .iter()
        .map(|q| (q["method"].as_str().unwrap(), q["params"].clone()))
        .collect();
    let model = json!({"kind": "library", "digest": model_digest(), "templates": templates()});
    let want = [
        ("models.list", json!({})),
        ("models.inspect", json!({"digest": model_digest()})),
        (
            "sessions.create",
            json!({"manifest": OPEN, "lifetime": "connection", "model": model,
                   "harness": {"task": TASK}}),
        ),
        ("sessions.changes", json!({"id": "s-1"})),
    ];
    assert_eq!(sent, want);
    assert_eq!(r.out, "hi\n");
    let own = format!(
        "{STARTING}\nsally: the harness reported that it is done (session s-1)\n\
         sally: staged changes:\nwritten mounts[0] src/a.rs\n"
    );
    assert_eq!(r.err, own);
}

/// What cannot start a run costs no connection: a malformed flag, a task `sallyd` would not take,
/// a terminal too narrow, a manifest that cannot be read or is not valid, and one whose model
/// `--model` cannot name.
#[test]
fn what_cannot_start_is_refused_before_sallyd_is_asked() {
    let (by_name, pinned) = (
        naming("library://qwen"),
        naming(&format!("library://{}", "ef".repeat(32))),
    );
    let long = "x".repeat(MAX_TASK_BYTES + 1);
    let base = On::default;
    let cases = [
        (
            "flag",
            On {
                accept: Some("AB"),
                ..base()
            },
            EXIT_FAILED,
            "64 lowercase hex digits that `sally manifest summary --model` prints last",
        ),
        (
            "blank",
            On {
                task: " \n",
                ..base()
            },
            EXIT_FAILED,
            "a task is 1 to 65536 bytes",
        ),
        (
            "long",
            On {
                task: &long,
                ..base()
            },
            EXIT_FAILED,
            "a task is 1 to 65536 bytes",
        ),
        (
            "thin-out",
            On {
                columns: [Some(39), Some(80)],
                ..base()
            },
            EXIT_REFUSED,
            "narrower than 40",
        ),
        (
            "thin-err",
            On {
                columns: [Some(80), Some(39)],
                ..base()
            },
            EXIT_REFUSED,
            "narrower than 40",
        ),
        (
            "unread",
            On { text: "", ..base() },
            EXIT_FAILED,
            "No such file",
        ),
        (
            "ask-thin",
            On {
                typed: Some(("yes\n", 39)),
                ..base()
            },
            EXIT_REFUSED,
            "narrower than 40",
        ),
        (
            "bad",
            On {
                text: "kind: x\n",
                ..base()
            },
            EXIT_REFUSED,
            "",
        ),
        (
            "open",
            On {
                model: None,
                ..base()
            },
            EXIT_REFUSED,
            "name one with --model; not started\n",
        ),
        (
            "name",
            On {
                text: &by_name,
                ..base()
            },
            EXIT_REFUSED,
            "and its SHA-256, or any; not started\n",
        ),
        (
            "pinned",
            On {
                text: &pinned,
                ..base()
            },
            EXIT_REFUSED,
            "may name no other; not started\n",
        ),
    ];
    for (tag, on, code, says) in cases {
        let r = ran(&format!("a-no-{tag}"), vec![], &on);
        assert_eq!(r.code, code, "{tag}: {}", r.err);
        assert!(r.err.contains(says), "{tag}: {}", r.err);
        assert!(!r.connected && !r.tty.contains(QUESTION), "{tag}");
    }
    // Controls: the narrowest terminal that is allowed, and a narrow one that nothing is asked on.
    let on = On {
        columns: [Some(40); 2],
        typed: Some(("no\n", 40)),
        ..On::default()
    };
    let r = ran("a-forty", vec![inspected()], &on);
    assert!(r.tty.ends_with(QUESTION), "{}", r.err);
    let value = accepted(OPEN);
    let on = On {
        accept: Some(&value),
        typed: Some(("", 39)),
        ..On::default()
    };
    let r = ran(
        "a-unasked",
        vec![inspected(), (vec![], Err(refusal("no")))],
        &on,
    );
    assert_eq!(
        r.methods(),
        ["models.inspect", "sessions.create"],
        "{}",
        r.err
    );
}

/// Anything but `yes` starts nothing, and nor does a model whose name cannot be shown.
#[test]
fn without_consent_no_session_is_asked_for() {
    for (typed, name) in [("no\n", "m.gguf"), ("", "m.gguf"), ("yes\n", "a\\u{202e}b")] {
        let on = On {
            typed: Some((typed, 80)),
            ..On::default()
        };
        let r = ran(
            "a-unyes",
            vec![inspected_as(name, &model_digest(), &templates())],
            &on,
        );
        assert_eq!(r.code, EXIT_REFUSED, "{typed:?} {name}");
        assert!(r.err.ends_with("not started\n"), "{}", r.err);
        assert_eq!(r.methods(), ["models.inspect"]);
        assert_eq!(r.tty.contains(QUESTION), name == "m.gguf");
    }
}

// ---- the value that accepts a run ----------------------------------------------------------------

/// Off a terminal the value alone is the consent. A model or templates that changed since, under
/// the same name, no longer match it; the hash of the text alone never does, and is told apart.
#[test]
fn the_accept_value_is_for_one_text_one_model_and_its_templates() {
    let value = accepted(OPEN);
    let off = |accept| On {
        accept,
        typed: None,
        model: Some("m.gguf"),
        ..On::default()
    };
    let (other, mine) = ("ef".repeat(32), model_digest());
    let refused = (vec![], Err(refusal("busy")));
    let on = off(Some(value.as_str()));
    let r = ran("a-value", vec![listed(&mine), inspected(), refused], &on);
    let sent = ["models.list", "models.inspect", "sessions.create"];
    assert_eq!(r.methods(), sent, "{}", r.err);
    let changed = "the manifest, the model or its templates are not what --accept-manifest names";
    // The name maps to another model now.
    let again = vec![listed(&other), inspected_as("m.gguf", &other, &templates())];
    // The same file, read with other templates.
    let templates = vec![listed(&mine), inspected_as("m.gguf", &mine, &other)];
    let text = digest(OPEN).as_hex().to_owned();
    let whole = || vec![listed(&mine), inspected()];
    for (tag, replies, accept, says) in [
        ("a-model", again, Some(value.as_str()), changed),
        ("a-templates", templates, Some(value.as_str()), changed),
        (
            "a-text",
            whole(),
            Some(text.as_str()),
            "names this manifest's text and not the model",
        ),
        (
            "a-none",
            whole(),
            None,
            "with the value `sally manifest summary --model` prints last",
        ),
    ] {
        let r = ran(tag, replies, &off(accept));
        assert_eq!(r.code, EXIT_REFUSED, "{tag}");
        assert!(r.err.contains(says), "{tag}: {}", r.err);
        assert_eq!(r.methods(), ["models.list", "models.inspect"], "{tag}");
        assert!(
            !r.err.contains(&value) && !r.err.contains(&text),
            "{tag}: {}",
            r.err
        );
    }
}

/// `sally manifest summary --model` for `text` and the flag `model`: the code, stdout, stderr.
fn summary_of(tag: &str, text: &str, model: &str, replies: Vec<Reply>) -> (u8, String, String) {
    let none = Path::new("/nonexistent/config.toml");
    summary_in(tag, text, model, replies, none)
}

/// [`summary_of`], with `config` as `config.toml`.
fn summary_in(
    tag: &str,
    text: &str,
    model: &str,
    replies: Vec<Reply>,
    config: &Path,
) -> (u8, String, String) {
    let file = File::holding(tag, text);
    let fake = noting(tag, replies);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut o = Out {
        out: &mut out,
        err: &mut err,
    };
    let files = Files {
        store: Path::new("/nonexistent/secrets.toml"),
        config,
    };
    let connected = Cell::new(false);
    let connect = || {
        connected.set(true);
        Client::connect(&fake.path)
    };
    let code = summary(connect, &file.0, model, files, &mut o);
    if !connected.get() {
        gone(fake);
    }
    let utf8 = |b| String::from_utf8(b).unwrap();
    (code, utf8(out), utf8(err))
}

/// The summary's one value is the one a run takes, for a model named by the flag and for one that
/// the manifest names; it is no line of the kind `sally session start` takes.
#[test]
fn the_summary_with_a_model_ends_with_the_value_a_run_takes() {
    let pinned = naming(&format!("library://{}", model_digest()));
    for (tag, text, model) in [("a-sum", OPEN, Some("ab")), ("a-sum-pin", &pinned, None)] {
        let (code, out, err) = summary_of(tag, text, &model_digest(), vec![inspected()]);
        assert_eq!((code, err.as_str()), (EXIT_OK, ""), "{tag}");
        assert!(out.starts_with("This agent:"), "{out}");
        assert!(
            out.contains("Runs with the model\n  | \"m.gguf\"\n"),
            "{out}"
        );
        assert!(
            out.contains("does not cover the task") && !out.contains("sha256 "),
            "{out}"
        );
        let (_, value) = out.trim_end().rsplit_once("\naccept ").unwrap();
        assert_eq!(value, accepted(text), "{tag}");
        let on = On {
            text,
            model,
            accept: Some(value),
            typed: None,
            ..On::default()
        };
        let r = ran(tag, vec![inspected(), (vec![], Err(refusal("busy")))], &on);
        assert_eq!(
            r.methods(),
            ["models.inspect", "sessions.create"],
            "{}",
            r.err
        );
    }
}

/// On a terminal the summary with a model says the same, its long lines broken into rows with a
/// mark, so that no text of the manifest's or of the model's stands where the value does.
#[test]
fn the_summary_with_a_model_is_broken_into_marked_rows_on_a_terminal() {
    let argument = "x".repeat(60);
    let server = format!("{OPEN}tools:\n  mcp:\n    - {{name: x, command: [srv, {argument}]}}\n");
    let file = File::holding("a-sum-rows", &server);
    let summarized = |name: &'static str| {
        same_on_terminals(|o| {
            let one = inspected_as(name, &model_digest(), &templates());
            let fake = noting("a-sum-rows", vec![one]);
            let files = Files {
                store: Path::new("/nonexistent/secrets.toml"),
                config: Path::new("/nonexistent/config.toml"),
            };
            let connect = || Client::connect(&fake.path);
            summary(connect, &file.0, &model_digest(), files, o);
        })
    };
    let ([whole, _], [rows, _]) = summarized("m.gguf");
    assert!(whole.contains(&argument), "{whole}");
    let (above, value) = rows.rsplit_once("\naccept ").unwrap();
    assert_eq!(value.matches("\n  : ").count(), 1, "{value}");
    for line in ["  its SHA-256 is ", "Approvals ", "The value below "] {
        let (_, after) = above.split_once(&format!("\n{line}")).unwrap();
        assert!(after.lines().nth(1).unwrap().starts_with("  : "), "{line}");
    }
    let ([_, err], [_, rows]) = summarized("a\\u{202e}b");
    assert!(err.starts_with("sally: a launch cannot show "), "{err}");
    assert!(rows.contains("\n  : "), "{rows}");
}

/// The summary with a model gives no value either when it was not shown whole: cut on a terminal, in
/// a file on a full disk, or with an acknowledged risk on standard error that was cut. Control: the
/// same manifest shown whole has its value. (Each place of a cut: `commands_tests.rs`.)
#[test]
fn a_summary_with_a_model_that_is_not_shown_whole_gives_no_value() {
    let any = format!(
        "{OPEN}network:\n  mode: proxy\n  acknowledge_unrestricted_egress: true\n  \
         allow:\n    - host: \"*\"\n"
    );
    let file = File::holding("a-sum-cut", &any);
    let run = |out: &mut dyn Sink, err: &mut dyn Sink| {
        let fake = noting("a-sum-cut", vec![inspected()]);
        let files = Files {
            store: Path::new("/nonexistent/secrets.toml"),
            config: Path::new("/nonexistent/config.toml"),
        };
        let connect = || Client::connect(&fake.path);
        summary(
            connect,
            &file.0,
            &model_digest(),
            files,
            &mut Out { out, err },
        )
    };
    let said = "sally: this could not all be shown; do not accept a launch by it\n";
    let text = |b| String::from_utf8(b).unwrap();

    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(run(&mut out, &mut err), EXIT_OK);
    let (out, err) = (text(out), text(err));
    assert!(out.ends_with(&format!("\naccept {}\n", accepted(&any))));
    assert!(
        err.contains("acknowledged: ") && !err.contains(said),
        "{err}"
    );

    let (out, mut err) = (FailsOnce::after(200), Vec::new());
    assert_eq!(run(&mut &out, &mut err), EXIT_FAILED);
    let shown = rejoined(&out.shown());
    assert!(!shown.contains("accept "), "{shown}");
    assert!(text(err).ends_with(said));

    let mut err = Vec::new();
    assert_eq!(run(&mut Full(100), &mut err), EXIT_FAILED);
    assert!(text(err).ends_with(said));

    let (mut out, err) = (Vec::new(), FailsOnce::after(5));
    assert_eq!(run(&mut out, &mut &err), EXIT_FAILED);
    let out = text(out);
    assert!(
        out.contains("Runs with the model") && !out.contains("accept "),
        "{out}"
    );
    assert!(rejoined(&err.shown()).ends_with(said));
}

/// Why a run cannot be recorded, which can quote a path, is broken into marked rows on a terminal, for
/// a run and for a summary, and says the same in one line anywhere else.
#[test]
fn why_a_run_cannot_be_recorded_is_broken_into_marked_rows_on_a_terminal() {
    let file = File::holding(
        "a-norec",
        &format!("{OPEN}audit:\n  record: conversation\n"),
    );
    let config = "/nonexistent/a folder with a name of some length/config.toml";
    let summarized = same_on_terminals(|o| {
        let files = Files {
            store: Path::new("/nonexistent/secrets.toml"),
            config: Path::new(config),
        };
        let connect = || panic!("nothing to ask sallyd for");
        let code = summary(connect, &file.0, &model_digest(), files, o);
        assert_eq!(code, EXIT_FAILED);
    });
    let run = same_on_terminals(|o| {
        let why = format!("{config} cannot be read");
        assert_eq!(not_recorded(&why, o), EXIT_FAILED);
    });
    for ([_, whole], [_, rows]) in [summarized, run] {
        assert!(whole.contains(config), "{whole}");
        assert!(rows.contains("\n  : "), "{rows}");
    }
}

/// A summary starts nothing, so its refusal of a model that the manifest does not name says nothing
/// of a start; the run's does.
#[test]
fn a_summary_for_another_model_than_the_manifests_is_refused() {
    let pinned = naming(&format!("library://{}", "ef".repeat(32)));
    let file = File::holding("a-sum-other", &pinned);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut o = Out {
        out: &mut out,
        err: &mut err,
    };
    let files = Files {
        store: Path::new("/nonexistent/secrets.toml"),
        config: Path::new("/nonexistent/config.toml"),
    };
    let connect = || panic!("nothing to ask sallyd for");
    let code = summary(connect, &file.0, &model_digest(), files, &mut o);
    let err = String::from_utf8(err).unwrap();
    assert_eq!((code, &out[..]), (EXIT_REFUSED, &b""[..]), "{err}");
    assert!(err.ends_with("--model may name no other\n"), "{err}");
}

/// No value for a model whose name cannot be shown.
#[test]
fn a_model_that_cannot_be_shown_has_no_value() {
    let bad = inspected_as("a\\u{202e}b", &model_digest(), &templates());
    let (code, out, err) = summary_of("a-sum-bad", OPEN, &model_digest(), vec![bad]);
    assert_eq!(code, EXIT_REFUSED);
    assert!(
        !out.contains("accept ") && err.contains("a launch cannot show"),
        "{out}{err}"
    );
}

// ---- what is shown of a run ----------------------------------------------------------------------

/// A harness that prints a request exactly as `sally approve` draws it: every row of it has the
/// mark, on whichever stream it comes, and no row of `sally`'s own has.
#[test]
fn a_harness_cannot_draw_a_prompt_of_the_approver() {
    let request = serde_json::from_value(json!({
        "id": "a-1", "session": "s-1", "call": 3, "digest": "d", "truncated": false,
        "action": "run [\"ls\"]",
    }));
    let wide = Size {
        columns: 80,
        rows: 24,
    };
    let drawn = layout(&request.unwrap(), Some(wide)).shown;
    let bare = drawn.lines().filter(|l| !l.starts_with(GUTTER)).count();
    assert!(bare > 1, "the approver has lines of its own: {drawn}");
    let prompt = format!("{drawn}approve, deny or deny-all? ");
    let notes = vec![
        output("stdout", &prompt),
        output("stderr", &prompt),
        finished(),
    ];
    let on = On {
        columns: WIDE,
        ..On::default()
    };
    let r = followed("a-forged", notes, vec![changes(&[], 0)], &on);
    assert_eq!(r.code, EXIT_OK, "{}", r.err);
    let theirs = r.screen.lines().filter_map(|l| l.strip_prefix(GUTTER));
    let theirs: Vec<&str> = theirs.collect();
    let twice: Vec<&str> = prompt.lines().chain(prompt.lines()).collect();
    assert_eq!(theirs, twice);
    let own: Vec<&str> = r
        .screen
        .lines()
        .filter(|l| !l.starts_with(GUTTER))
        .collect();
    assert_eq!(
        own,
        [
            STARTING,
            "sally: the harness reported that it is done (session s-1)",
            "sally: no staged changes",
        ]
    );
}

/// A prompt of any session, and any other frame out of turn, is not shown and ends the run; nothing
/// is sent after the create, whatever was typed.
#[test]
fn a_notification_of_an_approval_is_out_of_turn() {
    let asked = |session: &str| {
        json!({"jsonrpc": "2.0", "method": "approval.requested",
               "params": {"id": "MARKq7", "session": session, "call": 1, "digest": "d",
                          "action": "rm -rf MARKq7", "truncated": false}})
    };
    let mut of_another = output("stdout", "MARKq7");
    of_another["params"]["id"] = json!("s-2");
    let mut of_a_command = output("stdout", "MARKq7");
    of_a_command["params"]["source"] = json!("command");
    let mut end_of_another = finished();
    end_of_another["params"]["id"] = json!("s-2");
    let on = On {
        typed: Some(("yes\ny\nyes\n", 80)),
        ..On::default()
    };
    for (i, note) in [
        asked("s-1"),
        asked("s-2"),
        of_another,
        of_a_command,
        end_of_another,
    ]
    .into_iter()
    .enumerate()
    {
        let r = followed(&format!("a-stray-{i}"), vec![note, finished()], vec![], &on);
        assert_eq!(r.code, EXIT_FAILED, "{i}: {}", r.err);
        assert!(
            !format!("{}{}{}", r.out, r.err, r.tty).contains("MARKq7"),
            "{i}"
        );
        assert!(
            r.err.contains("sallyd sent an unexpected frame"),
            "{i}: {}",
            r.err
        );
        assert!(
            r.err.contains("the run did not finish; what session s-1"),
            "{i}: {}",
            r.err
        );
        assert_eq!(r.methods(), ["models.inspect", "sessions.create"], "{i}");
    }
}

/// `sally`'s own lines never stand at the end of a line of the harness's.
#[test]
fn a_line_left_open_is_ended_first() {
    let notes = vec![output("stdout", "half"), finished()];
    let r = followed("a-open", notes, vec![changes(&[], 0)], &On::default());
    assert_eq!((r.code, r.out.as_str()), (EXIT_OK, "half"));
    assert!(
        r.screen.contains("half\nsally: the harness reported"),
        "{}",
        r.screen
    );
}

// ---- how a run ended -----------------------------------------------------------------------------

/// Each thing that 0 asks for, broken alone.
#[test]
fn only_a_finished_run_is_a_success() {
    let of = |note: Value| serde_json::from_value(note["params"].clone()).unwrap();
    assert_eq!(verdict(&of(finished())), EXIT_OK);
    for word in [
        "failed", "killed", "oom", "relay", "stopped", "unknown", "new-word", "Done", "",
    ] {
        let note = end(word, HARNESS_EXIT, true, false);
        assert_eq!(verdict(&of(note)), EXIT_REFUSED, "{word}");
    }
    for reason in ["model-lost", "timeout", "stop", ""] {
        assert_eq!(
            verdict(&of(end(DONE, reason, true, false))),
            EXIT_REFUSED,
            "{reason}"
        );
    }
    assert_eq!(
        verdict(&of(end(DONE, HARNESS_EXIT, false, false))),
        EXIT_REFUSED
    );
    assert_eq!(
        verdict(&of(end(DONE, HARNESS_EXIT, true, true))),
        EXIT_REFUSED
    );
}

/// The line on the harness is another one for `done` and for every other word, and says when the
/// session ended for another reason; what was cut or is not over yet has a line of its own.
#[test]
fn the_closing_lines_say_how_it_ended() {
    let of = |note: Value| closing(&serde_json::from_value(note["params"].clone()).unwrap());
    assert_eq!(
        of(finished()),
        ["the harness reported that it is done (session s-1)"]
    );
    let lost = of(end(DONE, "model-lost", true, false));
    let says = "the harness reported that it is done, and the session ended for another reason: \
                model-lost (session s-1)";
    assert_eq!(lost, [says]);
    for word in ["failed", "killed", "oom", "relay", "stopped", "unknown"] {
        let lines = of(end(word, HARNESS_EXIT, true, false));
        let says = format!(
            "the run did not finish and its changes may be partial: the harness's end was {word} \
             (session s-1)"
        );
        assert_eq!(lines, [says]);
    }
    let rest = of(end("stopped", "timeout", false, true));
    assert!(rest[0].contains("stopped, and the session ended for another reason: timeout"));
    assert_eq!(
        rest[1..],
        [
            "not all of the harness's output was read",
            "sallyd is still ending the session, so the list of its changes may be partial",
        ]
    );
}

/// With no `session.ended` no list is asked for, and the run is a failure that names its session.
#[test]
fn a_connection_that_ends_early_is_no_end() {
    let r = followed(
        "a-early",
        vec![output("stdout", "a\n")],
        vec![],
        &On::default(),
    );
    assert_eq!((r.code, r.out.as_str()), (EXIT_FAILED, "a\n"));
    assert!(
        r.err.contains("sally: sallyd closed the connection\n"),
        "{}",
        r.err
    );
    assert!(r.err.contains("`sally session changes s-1`"), "{}", r.err);
    assert_eq!(r.methods(), ["models.inspect", "sessions.create"]);
}

/// Text that is not clean is shown escaped and makes the exit 1, however the run ended, its line
/// the last.
#[test]
fn text_that_is_not_clean_is_never_a_success() {
    let last = "sally: some output was not clean; it is shown escaped\n";
    let dirty = || output("stdout", "a\u{1b}[2J\n");
    let whole = || vec![changes(&[], 0)];
    for (tag, notes, after) in [
        ("a-dirty", vec![dirty(), finished()], whole()),
        ("a-dirty-early", vec![dirty()], vec![]),
        (
            "a-dirty-path",
            vec![finished()],
            vec![changes(&["a\u{1b}[2J"], 1)],
        ),
        (
            "a-dirty-both",
            vec![dirty(), finished()],
            vec![changes(&["a\u{1b}[2J"], 1)],
        ),
    ] {
        let r = followed(tag, notes, after, &On::default());
        assert_eq!(r.code, EXIT_REFUSED, "{tag}: {}", r.err);
        assert!(r.err.ends_with(last), "{tag}: {}", r.err);
        assert!(!r.screen.contains('\u{1b}'), "{tag}");
    }
}

/// Output that cannot be written ends the run at once: what the harness printed after it is not
/// waited for, and no list is asked for.
#[test]
fn output_that_cannot_be_written_ends_the_run() {
    let notes = vec![
        output("stdout", "abcd\n"),
        output("stderr", "later\n"),
        finished(),
    ];
    let on = On {
        room: [2, usize::MAX],
        ..On::default()
    };
    let r = followed("a-full", notes, vec![], &on);
    assert_eq!((r.code, r.out.as_str()), (EXIT_FAILED, "ab"));
    assert!(r.err.contains("the run did not finish"), "{}", r.err);
    assert!(
        r.err.contains("the output could not be written out"),
        "{}",
        r.err
    );
    assert!(!r.err.contains("later"), "{}", r.err);
    assert_eq!(r.methods(), ["models.inspect", "sessions.create"]);
    // The end of the last row is output too.
    let notes = vec![output("stdout", "abcd"), finished()];
    let on = On {
        room: [GUTTER.len() + 4, usize::MAX],
        columns: WIDE,
        ..On::default()
    };
    let r = followed("a-full-end", notes, vec![changes(&[], 0)], &on);
    assert_eq!(r.code, EXIT_FAILED, "{}", r.err);
}

// ---- the staged changes --------------------------------------------------------------------------

/// The list of a finished run: whole, empty, cut, refused.
#[test]
fn a_list_that_is_not_whole_is_not_a_success() {
    let refused = (vec![], Err(refusal("internal")));
    for (tag, reply, code, says) in [
        (
            "a-empty",
            changes(&[], 0),
            EXIT_OK,
            "sally: no staged changes\n",
        ),
        (
            "a-cut",
            changes(&["a"], 4),
            EXIT_REFUSED,
            "sally: 3 staged changes not shown\n",
        ),
        (
            "a-refused",
            refused,
            EXIT_REFUSED,
            "`sally session changes s-1`\n",
        ),
    ] {
        let r = followed(tag, vec![finished()], vec![reply], &On::default());
        assert_eq!(r.code, code, "{tag}: {}", r.err);
        assert!(r.err.ends_with(says), "{tag}: {}", r.err);
    }
    // A run that did not finish has its list too, and a whole one makes it no success.
    let notes = vec![end("failed", HARNESS_EXIT, true, false)];
    let r = followed("a-failed", notes, vec![changes(&["a"], 1)], &On::default());
    assert_eq!(r.code, EXIT_REFUSED);
    assert!(r.err.ends_with("written mounts[0] a\n"), "{}", r.err);
    // The connection gone instead of a list.
    let r = followed("a-gone", vec![finished()], vec![], &On::default());
    assert_eq!(r.code, EXIT_FAILED, "{}", r.err);
}

/// A list that standard error does not take whole is a failure: a path, or the one line of an empty
/// list.
#[test]
fn a_list_that_cannot_be_written_is_a_failure() {
    let before = format!("{STARTING}\nsally: the harness reported that it is done (session s-1)\n");
    let head = "sally: staged changes:\n";
    let whole = format!("{before}{head}written mounts[0] a\n").len();
    for (tag, room, paths, code) in [
        ("a-list-whole", whole, &["a"][..], EXIT_OK),
        ("a-list-path", whole - 1, &["a"], EXIT_FAILED),
        ("a-list-empty", before.len(), &[], EXIT_FAILED),
    ] {
        let on = On {
            room: [usize::MAX, room],
            ..On::default()
        };
        let after = vec![changes(paths, paths.len())];
        let r = followed(tag, vec![finished()], after, &on);
        assert_eq!((r.code, r.err.len()), (code, room), "{tag}: {}", r.err);
    }
}

/// A frame that comes between `session.ended` and the reply to the list is out of turn too: nobody
/// has seen it, and the run is no success.
#[test]
fn a_frame_beside_the_list_is_out_of_turn() {
    let (_, list) = changes(&["a"], 1);
    let after = vec![(vec![output("stdout", "MARKq7")], list)];
    let r = followed("a-late", vec![finished()], after, &On::default());
    assert_eq!(r.code, EXIT_FAILED, "{}", r.err);
    assert!(
        r.err.contains("sallyd sent an unexpected frame"),
        "{}",
        r.err
    );
    assert!(
        r.err.ends_with("see `sally session changes s-1`\n"),
        "{}",
        r.err
    );
    assert!(!r.screen.contains("MARKq7"), "{}", r.screen);
}

/// A model with a lower context than the manifest asks for is told of, once the session is there.
#[test]
fn a_lower_context_is_told_of() {
    let text = format!("{OPEN}  context: 16384\n");
    let on = On {
        text: &text,
        ..On::default()
    };
    let r = followed("a-ctx", vec![finished()], vec![changes(&[], 0)], &on);
    let says = format!("{STARTING}\nsally: the context is 8192 tokens, ");
    assert!(r.err.starts_with(&says), "{}", r.err);
    assert_eq!(r.code, EXIT_OK);
}

/// A long path that holds what `sally` says: on a terminal every row of it is marked, and the
/// rows after its first are told from the first row of another path.
#[test]
fn a_long_path_is_marked_on_every_row() {
    let path = format!(
        "{}sally: the harness reported{}",
        "x".repeat(63),
        "y".repeat(140)
    );
    let on = On {
        columns: WIDE,
        ..On::default()
    };
    let r = followed("a-path", vec![finished()], vec![changes(&[&path], 1)], &on);
    assert_eq!(r.code, EXIT_OK, "{}", r.err);
    let (_, list) = r.screen.split_once("sally: staged changes:\n").unwrap();
    assert!(list.lines().count() > 2, "{list}");
    assert!(list.lines().all(|l| l.len() < 80), "{list}");
    let mut rows = list.lines();
    let first = rows.next().and_then(|r| r.strip_prefix(GUTTER)).unwrap();
    let later: String = rows.map(|r| r.strip_prefix("  : ").unwrap()).collect();
    assert_eq!(
        first.to_owned() + &later,
        format!("written mounts[0] {path}")
    );
}
