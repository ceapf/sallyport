//! RT-MAN-03 through the binary, against a fake `sallyd`: a launch (`sally session start`,
//! `sally sandbox run`, `sally run`) shows what its manifest grants before it asks for a session,
//! refuses a manifest kept inside a folder that manifest lets the session write, and needs consent
//! bound to the exact text it sends, whatever its warnings: the text's SHA-256
//! (`--accept-manifest`; for `sally run` a value over the text and the model), or with no hash a
//! `yes` typed on a terminal. RT-MAN-05 through the binary: the launch shows a
//! non-ASCII folder name escaped and can be consented to, and refuses one holding a direction
//! mark. Each property runs once per command through one helper.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};

use common::terminal::{Home, OnTerminal, QUESTION, rejoined};
use common::{Fake, result, stderr, stdout};
use sally_core::model::hash::Digest;
use serde_json::json;

const HEAD: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

/// One acknowledged risk and its warning: shell commands run unapproved.
const RISKY: &str = "tools:\n  builtin: [shell]\n  shell: allow\n  \
                     destructive_requires_approval: false\n  acknowledge_unapproved: [shell]\n";

/// What the launch shows for [`RISKY`]'s acknowledgement.
const ACKNOWLEDGED: &str = "acknowledged: tools.acknowledge_unapproved: shell";

/// The three launch commands.
#[derive(Clone, Copy, Debug)]
enum Launch {
    /// `sally session start`.
    Start,
    /// `sally sandbox run`.
    Run,
    /// `sally run`, with the fake's one model.
    Agent,
}

impl Launch {
    /// The command line for `manifest`, with `extra` options before any `--`.
    fn args(self, manifest: &Path, extra: &[&str]) -> Vec<String> {
        let m = manifest.to_str().unwrap().to_owned();
        let mut a: Vec<String> = match self {
            Self::Start => vec!["session".into(), "start".into(), m],
            Self::Run => vec!["sandbox".into(), "run".into(), "--manifest".into(), m],
            Self::Agent => {
                let words = ["run", "--model", "m.gguf", "--manifest", &m];
                words.map(str::to_owned).to_vec()
            }
        };
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        match self {
            Self::Start => {}
            Self::Run => a.extend(["--".to_owned(), "true".to_owned()]),
            Self::Agent => a.push("a task".to_owned()),
        }
        a
    }

    /// What it says of an `--accept-manifest` that names something else.
    fn mismatch(self) -> &'static str {
        match self {
            Self::Start | Self::Run => "not the text --accept-manifest names",
            Self::Agent => "are not what --accept-manifest names",
        }
    }

    /// Whether it asked for nothing. `sally run` has asked which model it is for by then, which
    /// starts nothing.
    fn sent_nothing(self, f: &Fake) -> bool {
        match self {
            Self::Start | Self::Run => f.methods().is_empty(),
            Self::Agent => {
                let asks = |m: &String| m == "models.list" || m == "models.inspect";
                f.methods().iter().all(asks)
            }
        }
    }
}

/// The SHA-256 of the fake's one model, `m.gguf`.
fn model() -> String {
    "ab".repeat(32)
}

/// The SHA-256 of its chat templates.
fn templates() -> String {
    "cd".repeat(32)
}

/// A fake answering `sessions.create` with a running session, whose harness, if one is asked for,
/// is done at once; it has one model. Anything else it answers with `{}`; `on_create` runs when the
/// create arrives, before the reply.
fn daemon(tag: &str, on_create: impl Fn() + Send + 'static) -> Fake {
    daemon_with(tag, || [model(), templates()], on_create)
}

/// [`daemon`], its model's SHA-256 and that of its templates read from `digests` for each answer.
fn daemon_with(
    tag: &str,
    digests: impl Fn() -> [String; 2] + Send + 'static,
    on_create: impl Fn() + Send + 'static,
) -> Fake {
    Fake::new(tag, move |req| {
        let [digest, templates] = digests();
        let model = json!({"digest": digest, "size": 42, "format": "gguf",
                           "source_name": "m.gguf", "imported_at": "2026-12-08T18:00:00Z"});
        match req["method"].as_str().unwrap() {
            "models.list" => {
                let all = json!({"models": [model], "complete": true, "total": 1});
                result(req, all)
            }
            "models.inspect" => {
                let i = json!({"model": model, "templates": [], "templates_sha256": templates});
                result(req, i)
            }
            "sessions.create" => {
                on_create();
                let none = json!({"kind": "none", "driven": false});
                let s = json!({"id": "s-1", "manifest": "t", "container": "sp-w-s-1",
                               "state": "running", "model": none});
                let reply = result(req, s);
                if req["params"].get("harness").is_none() {
                    return reply;
                }
                let end = json!({"id": "s-1", "reason": "harness-exit", "harness": "done",
                                 "closed": true, "output_cut": false});
                let end = json!({"jsonrpc": "2.0", "method": "session.ended", "params": end});
                format!("{reply}{end}\n")
            }
            "sessions.changes" => result(req, json!({"changes": [], "complete": true, "total": 0})),
            _ => result(req, json!({})),
        }
    })
}

/// The manifest text of each `sessions.create` the fake received.
fn created(f: &Fake) -> Vec<String> {
    let reqs = f.requests.lock().unwrap();
    reqs.iter()
        .filter(|r| r["method"] == "sessions.create")
        .map(|r| r["params"]["manifest"].as_str().unwrap().to_owned())
        .collect()
}

/// A launch off a terminal (stdin is not one).
fn launch(f: &Fake, h: &Home, l: Launch, manifest: &Path, extra: &[&str]) -> Output {
    let args = l.args(manifest, extra);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    h.apply(&mut f.command(&args))
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// [`launch`] with its stderr written to the file `err` as it goes, so a fake can read what was
/// shown when a request arrives.
fn launch_logged(
    f: &Fake,
    h: &Home,
    l: Launch,
    manifest: &Path,
    extra: &[&str],
    err: &Path,
) -> Output {
    let args = l.args(manifest, extra);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    h.apply(&mut f.command(&args))
        .stdin(Stdio::null())
        .stderr(std::fs::File::create(err).unwrap())
        .output()
        .unwrap()
}

/// A fake that keeps what the file `err` held when each `sessions.create` arrived: (the fake,
/// the last such text, taken by the reader).
fn daemon_seeing(tag: &str, err: &Path) -> (Fake, Arc<Mutex<Option<String>>>) {
    let seen: Arc<Mutex<Option<String>>> = Arc::default();
    let (path, at_create) = (err.to_owned(), Arc::clone(&seen));
    let f = daemon(tag, move || {
        // Taken and removed, so a later create from a launch whose stderr is not logged reads
        // no file and keeps an empty text.
        *at_create.lock().unwrap() = Some(std::fs::read_to_string(&path).unwrap_or_default());
        let _ = std::fs::remove_file(&path);
    });
    (f, seen)
}

/// `sally manifest summary`'s output for `manifest`, with `extra` options.
fn summarized(f: &Fake, h: &Home, manifest: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["manifest", "summary", manifest.to_str().unwrap()];
    args.extend(extra);
    h.apply(&mut f.command(&args)).output().unwrap()
}

/// What a review of `manifest` before the launch `l` gives: (the summary's lines, the value on the
/// last line that `l` takes: the text's hash, or for `sally run` the one of the summary with the
/// model).
fn reviewed(f: &Fake, h: &Home, l: Launch, manifest: &Path) -> (String, String) {
    let last_of = |extra: &[&str], label: &str| {
        let o = summarized(f, h, manifest, extra);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let out = stdout(&o);
        let (above, last) = out.trim_end_matches('\n').rsplit_once('\n').unwrap();
        let value = last.strip_prefix(label).unwrap();
        assert_eq!(value.len(), 64, "{last}");
        (format!("{above}\n"), value.to_owned())
    };
    let (summary, hash) = last_of(&[], "sha256 ");
    match l {
        Launch::Start | Launch::Run => (summary, hash),
        Launch::Agent => (summary, last_of(&["--model", "m.gguf"], "accept ").1),
    }
}

/// What `sally manifest summary` prints on stderr for `manifest`.
fn summary_err(f: &Fake, h: &Home, manifest: &Path) -> String {
    let o = h
        .apply(&mut f.command(&["manifest", "summary", manifest.to_str().unwrap()]))
        .output()
        .unwrap();
    stderr(&o)
}

/// The warning lines `sally manifest validate` prints for `manifest`.
fn warnings(f: &Fake, h: &Home, manifest: &Path) -> Vec<String> {
    let o = h
        .apply(&mut f.command(&["manifest", "validate", manifest.to_str().unwrap()]))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let out = stdout(&o);
    let lines: Vec<String> = out.lines().map(ToOwned::to_owned).collect();
    let (_, warned) = lines.split_last().unwrap();
    assert!(!warned.is_empty(), "the fixture must warn: {out}");
    warned.to_vec()
}

fn mount(mode: &str) -> String {
    format!(
        "{HEAD}filesystem:\n  mounts:\n    - {{host: \"~/p\", guest: /workspace/p, mode: {mode}}}\n"
    )
}

// ---- the summary and the warnings come first ---------------------------------------------------

fn shows_the_summary_and_warnings_before_the_create(l: Launch, tag: &str) {
    let h = Home::new(tag);
    let text = format!("{HEAD}{RISKY}");
    let m = h.write("m.yaml", &text);
    let err_file = h.join("stderr");
    let (f, seen) = daemon_seeing(tag, &err_file);
    let (summary, hash) = reviewed(&f, &h, l, &m);
    let warned = warnings(&f, &h, &m);
    let o = launch_logged(&f, &h, l, &m, &["--accept-manifest", &hash], &err_file);
    assert_eq!(created(&f), [text], "{l:?}: {}", stdout(&o));
    // What was on stderr when the create arrived, not after the command ended.
    let shown = seen.lock().unwrap().clone().unwrap();
    assert!(shown.contains(&summary), "{l:?}: {shown}");
    for w in &warned {
        assert!(shown.contains(w.as_str()), "{l:?}: {w} not in {shown}");
    }
    assert!(shown.contains(ACKNOWLEDGED), "{l:?}: {shown}");
    assert!(
        !shown.contains(&hash),
        "{l:?}: the hash is never printed: {shown}"
    );
    // The block's last line is the recap, counting every line shown above it. `sally run` says
    // that it starts the model after the consent.
    let block = match l {
        Launch::Start | Launch::Run => shown.as_str(),
        Launch::Agent => {
            let (block, after) = shown.split_once("sally: ").unwrap();
            assert!(after.starts_with("starting the model; "), "{shown}");
            // What the manifest does not say and the create sends: which model it is.
            for digest in [model(), templates()] {
                assert!(block.contains(&digest), "{digest} not in {block}");
            }
            block
        }
    };
    let (last, above) = block.lines().collect::<Vec<_>>().split_last().map_or_else(
        || panic!("{l:?}: nothing shown"),
        |(last, above)| ((*last).to_owned(), above.len()),
    );
    assert!(
        last.starts_with(&format!("Recap: {above} lines above; writable mounts ")),
        "{l:?}: {shown}"
    );
}

/// The line just above the question on `screen` (a terminal's output, up to the question).
fn above_the_question(screen: &str) -> &str {
    let (before, _) = screen.rsplit_once(QUESTION).unwrap();
    before
        .trim_end_matches(['\r', '\n'])
        .rsplit(['\r', '\n'])
        .next()
        .unwrap()
}

#[test]
fn rt_man_03_session_start_shows_the_summary_and_warnings_before_the_create() {
    shows_the_summary_and_warnings_before_the_create(Launch::Start, "sum-s");
}

#[test]
fn rt_man_03_sandbox_run_shows_the_summary_and_warnings_before_the_create() {
    shows_the_summary_and_warnings_before_the_create(Launch::Run, "sum-r");
}

// ---- every launch needs consent, whatever its warnings ------------------------------------------

/// Asserts `sally manifest validate` finds no warning in `manifest` (and accepts it).
fn assert_no_warning(f: &Fake, h: &Home, manifest: &Path) {
    let o = h
        .apply(&mut f.command(&["manifest", "validate", manifest.to_str().unwrap()]))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(stdout(&o).lines().count(), 1, "a warning: {}", stdout(&o));
}

/// A manifest with no warning and no acknowledged risk needs consent too. Off a terminal, a
/// manifest of nothing but its header is sent only with its hash, its summary already on stderr
/// when the create arrives. The file rewritten after the review into another valid text with no
/// warning: no hash sends nothing, the reviewed text's hash refuses, the new text's hash sends
/// exactly the new text.
fn every_launch_needs_consent(l: Launch, tag: &str) {
    let h = Home::new(tag);
    let err_file = h.join("stderr");
    let (f, seen) = daemon_seeing(tag, &err_file);
    let m = h.write("m.yaml", HEAD);
    assert_no_warning(&f, &h, &m);
    let (summary, reviewed_hash) = reviewed(&f, &h, l, &m);
    let o = launch(&f, &h, l, &m, &[]);
    assert!(l.sent_nothing(&f), "{l:?}: {:?}", f.methods());
    assert_eq!(o.status.code(), Some(1), "{l:?}: {}", stderr(&o));
    assert!(stderr(&o).contains("--accept-manifest"), "{}", stderr(&o));
    // Control: the same launch with the text's hash is sent, after its summary was shown.
    let o = launch_logged(
        &f,
        &h,
        l,
        &m,
        &["--accept-manifest", &reviewed_hash],
        &err_file,
    );
    assert_eq!(created(&f), [HEAD], "{l:?}: {}", stdout(&o));
    let shown = seen.lock().unwrap().take().unwrap();
    assert!(shown.contains(&summary), "{l:?}: {shown}");

    // Rewritten after the review into another valid text with no warning: a folder mounted.
    let rewritten = mount("ro");
    std::fs::write(&m, &rewritten).unwrap();
    assert_no_warning(&f, &h, &m);
    let o = launch(&f, &h, l, &m, &[]);
    assert_eq!(o.status.code(), Some(1), "{l:?}: {}", stderr(&o));
    let o = launch(&f, &h, l, &m, &["--accept-manifest", &reviewed_hash]);
    assert_eq!(o.status.code(), Some(1), "{l:?}: {}", stderr(&o));
    assert!(stderr(&o).contains(l.mismatch()), "{}", stderr(&o));
    assert_eq!(created(&f), [HEAD], "{l:?}: nothing more sent");
    let (_, new) = reviewed(&f, &h, l, &m);
    let o = launch(&f, &h, l, &m, &["--accept-manifest", &new]);
    assert_eq!(
        created(&f),
        [HEAD.to_owned(), rewritten],
        "{l:?}: {}",
        stderr(&o)
    );
}

#[test]
fn rt_man_03_session_start_needs_consent_for_a_manifest_with_no_warning() {
    every_launch_needs_consent(Launch::Start, "any-s");
}

#[test]
fn rt_man_03_sandbox_run_needs_consent_for_a_manifest_with_no_warning() {
    every_launch_needs_consent(Launch::Run, "any-r");
}

// ---- a manifest inside a folder it lets the session write ------------------------------------

fn refuses_a_manifest_inside_a_folder_it_mounts_writable(l: Launch, tag: &str) {
    let h = Home::new(tag);
    let f = daemon(tag, || {});
    // Each refusal leg launches with the hash of its own text, so consent is given and the exit
    // code and the empty create log are the place check's alone.
    for mode in ["rw", "brokered"] {
        let m = h.write("p/m.yaml", &mount(mode));
        let (_, hash) = reviewed(&f, &h, l, &m);
        let asked = f.methods();
        let o = launch(&f, &h, l, &m, &["--accept-manifest", &hash]);
        assert_eq!(f.methods(), asked, "{l:?} {mode}: the place comes first");
        assert_eq!(o.status.code(), Some(1), "{l:?} {mode}: {}", stderr(&o));
        assert!(
            stderr(&o).contains("inside filesystem.mounts[0]")
                && stderr(&o).contains("which the session can write"),
            "{l:?} {mode}: {}",
            stderr(&o)
        );
        assert!(l.sent_nothing(&f), "{l:?} {mode}: {:?}", f.methods());
        // The same manifest reached through a name inside the folder: the session can re-point it.
        std::fs::remove_file(&m).unwrap();
        let outside = h.write("m.yaml", &mount(mode));
        let link = h.join("p/link.yaml");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let (_, hash) = reviewed(&f, &h, l, &link);
        let o = launch(&f, &h, l, &link, &["--accept-manifest", &hash]);
        assert_eq!(
            o.status.code(),
            Some(1),
            "{l:?} {mode} link: {}",
            stderr(&o)
        );
        assert!(
            stderr(&o).contains("which the session can write"),
            "{l:?} {mode} link: {}",
            stderr(&o)
        );
        assert!(l.sent_nothing(&f), "{l:?} {mode}: {:?}", f.methods());
        std::fs::remove_file(&link).unwrap();
    }
    // Control: staged and read-only mounts never refuse; with its hash, the create is sent.
    for mode in ["staged", "ro"] {
        let text = mount(mode);
        let m = h.write("p/m.yaml", &text);
        let (_, hash) = reviewed(&f, &h, l, &m);
        let o = launch(&f, &h, l, &m, &["--accept-manifest", &hash]);
        assert_eq!(
            created(&f).last(),
            Some(&text),
            "{l:?} {mode}: {}",
            stderr(&o)
        );
    }
}

#[test]
fn rt_man_03_session_start_refuses_a_manifest_inside_a_folder_it_mounts_writable() {
    refuses_a_manifest_inside_a_folder_it_mounts_writable(Launch::Start, "in-s");
}

#[test]
fn rt_man_03_sandbox_run_refuses_a_manifest_inside_a_folder_it_mounts_writable() {
    refuses_a_manifest_inside_a_folder_it_mounts_writable(Launch::Run, "in-r");
}

// ---- RT-MAN-05: a direction override in a shown path --------------------------------------------

/// A read-only mount of `~/<folder>` with a reachable host, so the `[data-can-leave]` finding
/// names the folder on the summary's first line and in the warning, besides its own mount line.
fn reading(folder: &str) -> String {
    format!(
        "{HEAD}filesystem:\n  mounts:\n    - {{host: \"~/{folder}\", guest: /workspace/p, mode: ro}}\n\
         network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n"
    )
}

/// RT-MAN-05 (G5): the launch gate refuses a shown line holding a direction override, which
/// the validator accepts in a mount's folder name; non-ASCII letters are shown escaped and can be
/// consented to. Control first: a folder named with a letter outside ASCII launches by its hash,
/// the fake receives exactly its text, and the first line, the mount line and the warning show
/// the same quoted, escaped realpath. Then U+202E in the folder name: the review gives no hash,
/// the launch (with the hash of its text) exits 1 naming the line, and nothing is sent.
fn refuses_a_mount_path_holding_a_direction_override(l: Launch, tag: &str) {
    let h = Home::new(tag);
    let f = daemon(tag, || {});
    let real = std::fs::canonicalize(&h.0).unwrap();
    let real = real.to_str().unwrap();

    std::fs::create_dir(h.join("caf\u{e9}")).unwrap();
    let letters = reading("caf\u{e9}");
    let m = h.write("m.yaml", &letters);
    let shown = format!("\"{real}/caf\\u{{e9}}\"");
    let (summary, hash) = reviewed(&f, &h, l, &m);
    let first = summary.lines().next().unwrap();
    assert!(
        first.starts_with("[data-can-leave] ") && first.contains(&shown),
        "{summary}"
    );
    assert!(
        summary.contains(&format!("- can read {shown} (at /workspace/p).")),
        "{summary}"
    );
    let warned = warnings(&f, &h, &m);
    assert!(warned.iter().any(|w| w.contains(&shown)), "{warned:?}");
    let o = launch(&f, &h, l, &m, &["--accept-manifest", &hash]);
    assert_eq!(
        created(&f),
        std::slice::from_ref(&letters),
        "{l:?}: {}",
        stderr(&o)
    );
    assert_eq!(stderr(&o).matches(&shown).count(), 3, "{}", stderr(&o));

    std::fs::create_dir(h.join("a\u{202e}b")).unwrap();
    let marked = reading("a\u{202e}b");
    std::fs::write(&m, &marked).unwrap();
    let o = h
        .apply(&mut f.command(&["manifest", "summary", m.to_str().unwrap()]))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(!stdout(&o).contains("sha256 "), "{}", stdout(&o));
    let hash = match l {
        Launch::Start | Launch::Run => sally_cli::consent::digest(&marked),
        Launch::Agent => {
            let o = summarized(&f, &h, &m, &["--model", "m.gguf"]);
            assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
            assert!(!stdout(&o).contains("accept "), "{}", stdout(&o));
            let [model, templates] = [model(), templates()].map(|d| Digest::parse(&d).unwrap());
            sally_cli::consent::accept_value(&marked, &model, &templates)
        }
    };
    let o = launch(&f, &h, l, &m, &["--accept-manifest", hash.as_hex()]);
    assert_eq!(o.status.code(), Some(1), "{l:?}: {}", stderr(&o));
    assert!(
        stderr(&o).contains("cannot be shown") && stderr(&o).contains("a\\u{202e}b"),
        "{l:?}: {}",
        stderr(&o)
    );
    assert_eq!(created(&f), [letters], "{l:?}: nothing more sent");
}

#[test]
fn rt_man_05_session_start_refuses_a_mount_path_holding_a_direction_override() {
    refuses_a_mount_path_holding_a_direction_override(Launch::Start, "dm-s");
}

#[test]
fn rt_man_05_sandbox_run_refuses_a_mount_path_holding_a_direction_override() {
    refuses_a_mount_path_holding_a_direction_override(Launch::Run, "dm-r");
}

/// The columns of the narrowest terminal a question is asked on.
const NARROW: usize = 40;

/// The rows without a mark that `text` takes on a terminal of [`NARROW`] columns, which breaks a
/// longer line itself.
fn bare_rows(text: &str) -> Vec<String> {
    let rows = text.lines().flat_map(|line| {
        let letters: Vec<char> = line.chars().collect();
        let rows = letters.chunks(NARROW).map(String::from_iter);
        rows.collect::<Vec<_>>()
    });
    rows.filter(|r| !r.starts_with("  : ") && !r.starts_with("  | "))
        .collect()
}

/// RT-MAN-05: an MCP argument padded so that a row of a terminal of 40 columns begins inside it,
/// with the words of the recap. No row without a mark begins so but the recap itself, just above
/// the question of each launch command; none does in the block that a launch by its hash shows, nor
/// in `sally manifest summary`. The argument is there whole, on marked rows; padded for the rows that
/// `sally` makes, its words begin one, behind the mark. Control: off a terminal it is one line, and a
/// terminal that broke that line would show the forged row.
#[test]
fn rt_man_05_no_manifest_text_begins_a_row_of_a_terminal_without_a_mark() {
    const FORGED: &str = "Recap: 1 lines above; writable mounts 0";
    let h = Home::new("rows");
    let f = daemon("rows", || {});
    let with = |pad: usize| {
        let argument = format!("{}{FORGED}", "x".repeat(pad));
        let text =
            format!("{HEAD}tools:\n  mcp:\n    - {{name: x, command: [srv, \"{argument}\"]}}\n");
        let m = h.write("m.yaml", &text);
        let (summary, hash) = reviewed(&f, &h, Launch::Start, &m);
        let line = summary.lines().find(|l| l.contains(FORGED)).unwrap();
        (m, hash, line.to_owned())
    };
    let at = with(0).2.find(FORGED).unwrap();
    let forged = |rows: &[String]| rows.iter().filter(|r| r.starts_with("Recap: ")).count();
    // A row of `sally`'s holds five characters fewer: the mark, and one that is left free.
    let row = NARROW - 5;
    let (m, _, _) = with(row - at % row);
    let mut t = OnTerminal::spawn(&f, &h, &Launch::Start.args(&m, &[]), "", Some(40));
    let screen = t.asked();
    t.answer("no\n");
    t.end();
    let behind = format!("\r\n  : {}\r\n", &FORGED[..row]);
    assert!(screen.contains(&behind), "{screen:?}");
    let (block, _) = screen.rsplit_once(QUESTION).unwrap();
    assert_eq!(forged(&bare_rows(block)), 1, "{screen:?}");

    let (m, hash, line) = with(NARROW - at % NARROW);
    assert_eq!(forged(&bare_rows(&line)), 1, "control: {line}");
    for l in [Launch::Start, Launch::Run, Launch::Agent] {
        let mut t = OnTerminal::spawn(&f, &h, &l.args(&m, &[]), "", Some(40));
        let screen = t.asked();
        t.answer("no\n");
        t.end();
        let (block, _) = screen.rsplit_once(QUESTION).unwrap();
        let bare = bare_rows(block);
        assert_eq!(forged(&bare), 1, "{l:?}: {screen:?}");
        // It is the recap itself, which counts more than the one line that the forged one says.
        let last = bare.last().unwrap();
        assert!(last.starts_with("Recap: "), "{l:?}: {bare:?}");
        assert!(!last.starts_with("Recap: 1 "), "{l:?}: {bare:?}");
        assert!(rejoined(&screen).contains(&line), "{l:?}: {screen:?}");
    }
    assert_eq!(created(&f), Vec::<String>::new());

    let by_hash = Launch::Start.args(&m, &["--accept-manifest", &hash]);
    let summary = ["manifest", "summary", m.to_str().unwrap()].map(str::to_owned);
    for (args, recaps) in [(by_hash, 1), (summary.to_vec(), 0)] {
        let t = OnTerminal::spawn_on_both(&f, &h, &args, "", 40);
        let (code, _, screen) = t.end_seen();
        assert_eq!(code, Some(0), "{args:?}: {screen:?}");
        assert_eq!(forged(&bare_rows(&screen)), recaps, "{args:?}: {screen:?}");
        assert!(rejoined(&screen).contains(&line), "{args:?}: {screen:?}");
    }
}

// ---- off a terminal: the hash of the text sent ------------------------------------------------

fn off_a_terminal_needs_the_hash_of_the_text_it_sends(l: Launch, tag: &str) {
    let h = Home::new(tag);
    let f = daemon(tag, || {});
    let first = format!("{HEAD}{RISKY}");
    let m = h.write("m.yaml", &first);
    // No flag: refused, naming the flag and where to find the hash, never the hash.
    let (_, old) = reviewed(&f, &h, l, &m);
    let o = launch(&f, &h, l, &m, &[]);
    assert_eq!(o.status.code(), Some(1), "{l:?}: {}", stderr(&o));
    assert!(stderr(&o).contains("--accept-manifest"), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("sally manifest summary"),
        "{}",
        stderr(&o)
    );
    assert!(!stderr(&o).contains(&old) && !stdout(&o).contains(&old));
    assert!(l.sent_nothing(&f), "{l:?}: {:?}", f.methods());
    // A malformed value: a fixed text that repeats nothing, before anything is sent.
    let o = launch(&f, &h, l, &m, &["--accept-manifest", "MARKq7zX"]);
    assert_eq!(o.status.code(), Some(2), "{l:?}: {}", stderr(&o));
    assert!(!stderr(&o).contains("MARKq7zX"), "{}", stderr(&o));
    assert!(l.sent_nothing(&f), "{l:?}: {:?}", f.methods());
    // The file rewritten into another valid, wider manifest after the review: the old hash
    // refuses it, the new summary is shown, the new hash is not.
    let wider = format!("{}{RISKY}", mount("rw"));
    std::fs::write(&m, &wider).unwrap();
    let (summary, new) = reviewed(&f, &h, l, &m);
    let o = launch(&f, &h, l, &m, &["--accept-manifest", &old]);
    assert_eq!(o.status.code(), Some(1), "{l:?}: {}", stderr(&o));
    assert!(stderr(&o).contains(&summary), "{l:?}: {}", stderr(&o));
    assert!(!stderr(&o).contains(&new) && !stdout(&o).contains(&new));
    assert!(l.sent_nothing(&f), "{l:?}: {:?}", f.methods());
    // Control: the hash of the text on disk sends exactly that text.
    let o = launch(&f, &h, l, &m, &["--accept-manifest", &new]);
    assert_eq!(
        created(&f),
        std::slice::from_ref(&wider),
        "{l:?}: {}",
        stderr(&o)
    );

    // The hash names the text, not the folders: a host written through a link could mount
    // another folder later with the same text. Control first: the folder written as itself.
    std::fs::create_dir_all(h.join("real/sub")).unwrap();
    std::os::unix::fs::symlink(h.join("real"), h.join("link")).unwrap();
    let host = |written: &str| {
        format!(
            "{HEAD}filesystem:\n  mounts:\n    - {{host: \"{written}\", guest: /workspace/p, \
             mode: rw}}\n{RISKY}"
        )
    };
    let direct = host("~/real/sub");
    std::fs::write(&m, &direct).unwrap();
    let (_, hash) = reviewed(&f, &h, l, &m);
    let as_written = "filesystem.mounts[0].host is written";
    assert!(!summary_err(&f, &h, &m).contains(as_written));
    let o = launch(&f, &h, l, &m, &["--accept-manifest", &hash]);
    assert_eq!(
        created(&f),
        [wider.clone(), direct.clone()],
        "{l:?}: {}",
        stderr(&o)
    );
    std::fs::write(&m, host("~/link/sub")).unwrap();
    // The review says so too, and still gives the hash (a terminal's yes can accept it).
    let (_, hash) = reviewed(&f, &h, l, &m);
    let said = summary_err(&f, &h, &m);
    assert!(
        said.contains(&format!("{as_written} \"~/link/sub\"")),
        "{said}"
    );
    let o = launch(&f, &h, l, &m, &["--accept-manifest", &hash]);
    assert_eq!(o.status.code(), Some(1), "{l:?}: {}", stderr(&o));
    assert!(
        stderr(&o).contains("filesystem.mounts[0].host is written \"~/link/sub\""),
        "{l:?}: {}",
        stderr(&o)
    );
    assert!(!stderr(&o).contains(&hash), "{}", stderr(&o));
    assert_eq!(created(&f), [wider, direct], "{l:?}: nothing more sent");
}

#[test]
fn rt_man_03_session_start_off_a_terminal_needs_the_hash_of_the_text_it_sends() {
    off_a_terminal_needs_the_hash_of_the_text_it_sends(Launch::Start, "off-s");
}

#[test]
fn rt_man_03_sandbox_run_off_a_terminal_needs_the_hash_of_the_text_it_sends() {
    off_a_terminal_needs_the_hash_of_the_text_it_sends(Launch::Run, "off-r");
}

// ---- on a terminal: a typed yes ---------------------------------------------------------------

/// The launch `l` of `manifest` on a terminal, with `ahead` typed before it starts.
fn on_terminal(
    f: &Fake,
    h: &Home,
    l: Launch,
    manifest: &Path,
    extra: &[&str],
    ahead: &str,
) -> OnTerminal {
    OnTerminal::spawn(f, h, &l.args(manifest, extra), ahead, None)
}

fn on_a_terminal_needs_a_typed_yes_or_the_hash(l: Launch, tag: &str) {
    let h = Home::new(tag);
    let f = daemon(tag, || {});
    let text = format!("{HEAD}{RISKY}");
    let m = h.write("m.yaml", &text);
    let (summary, hash) = reviewed(&f, &h, l, &m);
    // A yes typed ahead is discarded; the answer given after the question decides.
    let mut t = on_terminal(&f, &h, l, &m, &[], "yes\n");
    // The terminal does not tell its size, so long lines are broken as for the narrowest one.
    let screen = rejoined(&t.asked());
    assert!(
        screen.contains(summary.lines().next().unwrap()),
        "{screen:?}"
    );
    assert!(screen.contains(ACKNOWLEDGED), "{screen:?}");
    // The line just above the question is the recap.
    assert!(
        above_the_question(&screen).starts_with("Recap: "),
        "{l:?}: {screen:?}"
    );
    t.answer("no\n");
    let (code, err) = t.end();
    assert_eq!(code, Some(1), "{l:?}: {err}");
    assert!(err.contains("not started"), "{l:?}: {err}");
    assert!(l.sent_nothing(&f), "{l:?}: {:?}", f.methods());
    // The end of input refuses.
    let mut t = on_terminal(&f, &h, l, &m, &[], "");
    t.asked();
    t.answer("\x04");
    let (code, err) = t.end();
    assert_eq!(code, Some(1), "{l:?}: {err}");
    assert!(l.sent_nothing(&f), "{l:?}: {:?}", f.methods());
    // A hash of another text refuses on a terminal too, and nothing is asked.
    let other = h.write("other.yaml", HEAD);
    let (_, wrong) = reviewed(&f, &h, l, &other);
    let t = on_terminal(&f, &h, l, &m, &["--accept-manifest", &wrong], "");
    let (code, err, screen) = t.end_seen();
    assert_eq!(code, Some(1), "{l:?}: {err}");
    assert!(err.contains(l.mismatch()), "{l:?}: {err}");
    assert!(!screen.contains(QUESTION), "{l:?}: {screen:?}");
    assert!(l.sent_nothing(&f), "{l:?}: {:?}", f.methods());
    // The right hash replaces the yes: nothing is asked, the block is on stderr, and the text
    // is sent.
    let t = on_terminal(&f, &h, l, &m, &["--accept-manifest", &hash], "");
    let (_, err, screen) = t.end_seen();
    assert_eq!(created(&f), std::slice::from_ref(&text), "{l:?}: {err}");
    assert!(err.contains(ACKNOWLEDGED), "{l:?}: {err}");
    assert!(!screen.contains(QUESTION), "{l:?}: {screen:?}");
    // The hash names the text, not the folders: on a terminal too, a host written through a
    // link refuses the hash, and nothing is asked.
    std::fs::create_dir_all(h.join("real/sub")).unwrap();
    std::os::unix::fs::symlink(h.join("real"), h.join("link")).unwrap();
    let linked = format!(
        "{HEAD}filesystem:\n  mounts:\n    - {{host: \"~/link/sub\", guest: /workspace/p, \
         mode: rw}}\n{RISKY}"
    );
    let via = h.write("via.yaml", &linked);
    let (_, via_hash) = reviewed(&f, &h, l, &via);
    let t = on_terminal(&f, &h, l, &via, &["--accept-manifest", &via_hash], "");
    let (code, err, screen) = t.end_seen();
    assert_eq!(code, Some(1), "{l:?}: {err}");
    assert!(
        err.contains("filesystem.mounts[0].host is written \"~/link/sub\""),
        "{l:?}: {err}"
    );
    assert!(!screen.contains(QUESTION), "{l:?}: {screen:?}");
    assert_eq!(
        created(&f),
        std::slice::from_ref(&text),
        "{l:?}: nothing more sent"
    );
    // Control: yes, typed after the question, starts and sends the text shown.
    let mut t = on_terminal(&f, &h, l, &m, &[], "");
    t.asked();
    t.answer("yes\n");
    let (_, err) = t.end();
    assert_eq!(created(&f), [text.clone(), text.clone()], "{l:?}: {err}");
    // A manifest with no warning is asked too.
    let mut t = on_terminal(&f, &h, l, &other, &[], "");
    let screen = t.asked();
    assert!(screen.contains("This agent:"), "{l:?}: {screen:?}");
    t.answer("yes\n");
    let (_, err) = t.end();
    assert_eq!(
        created(&f),
        [text.clone(), text, HEAD.to_owned()],
        "{l:?}: {err}"
    );
}

/// Of the test helper itself: a test that fails while its run still asks drops the run, and nothing
/// of it stays on the machine.
#[test]
fn a_run_that_a_test_lets_go_of_is_ended() {
    let (h, f) = (Home::new("let-go"), daemon("let-go", || {}));
    let m = h.write("m.yaml", HEAD);
    let t = on_terminal(&f, &h, Launch::Start, &m, &[], "");
    t.asked();
    let process = format!("/proc/{}", t.pid());
    assert!(
        Path::new(&process).exists(),
        "control: it runs while it asks"
    );
    drop(t);
    assert!(!Path::new(&process).exists());
}

/// The CLI reads `config.toml` as `sallyd` does: a binary it names makes that binary's folder a
/// denylist rule, and the refusal names the setting. Control: with no `config.toml` the same
/// manifest is valid and its hash starts it. A `config.toml` that cannot be read fails (2),
/// naming it, before anything is shown or sent, on the hash path too.
#[test]
fn the_cli_refuses_the_folder_of_a_binary_its_config_names() {
    let f = daemon("binf", || {});
    let h = Home::new("binf");
    std::fs::create_dir_all(h.join("tools/crun")).unwrap();
    let crun = h.write("tools/crun/crun", "#!/bin/sh\n");
    std::fs::set_permissions(&crun, std::fs::Permissions::from_mode(0o755)).unwrap();
    let text = format!(
        "{HEAD}filesystem:\n  mounts:\n    - {{host: \"~/tools\", guest: /workspace/t, mode: rw}}\n"
    );
    let m = h.write("m.yaml", &text);
    let validate = || {
        h.apply(&mut f.command(&["manifest", "validate", m.to_str().unwrap()]))
            .output()
            .unwrap()
    };
    let (_, hash) = reviewed(&f, &h, Launch::Start, &m);
    let o = validate();
    assert_eq!(o.status.code(), Some(0), "control: {}", stderr(&o));
    std::fs::create_dir_all(h.join(".config/sallyport")).unwrap();
    let config = h.write(
        ".config/sallyport/config.toml",
        &format!("[sandbox]\nruntime_path = \"{}\"\n", crun.display()),
    );
    let o = validate();
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(
        err.contains("filesystem.mounts[0].host: sandbox.runtime_path: ")
            && err.contains("(the binary's folder)")
            && err.contains("denylisted"),
        "{err}"
    );
    // Unreadable: a symlink is never followed.
    std::fs::remove_file(&config).unwrap();
    std::os::unix::fs::symlink(&crun, &config).unwrap();
    let o = validate();
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains("config.toml: a symlink is not followed"));
    let o = launch(&f, &h, Launch::Start, &m, &["--accept-manifest", &hash]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    let err = stderr(&o);
    assert_eq!(err.lines().count(), 1, "nothing shown before: {err}");
    assert!(
        err.contains("config.toml: a symlink is not followed"),
        "{err}"
    );
    assert_eq!(created(&f), Vec::<String>::new());
    // Control: the config gone, the same hash starts the same text.
    std::fs::remove_file(&config).unwrap();
    let o = launch(&f, &h, Launch::Start, &m, &["--accept-manifest", &hash]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(created(&f), [text]);
}

#[test]
fn rt_man_03_session_start_on_a_terminal_needs_a_typed_yes_or_the_hash() {
    on_a_terminal_needs_a_typed_yes_or_the_hash(Launch::Start, "tty-s");
}

#[test]
fn rt_man_03_sandbox_run_on_a_terminal_needs_a_typed_yes_or_the_hash() {
    on_a_terminal_needs_a_typed_yes_or_the_hash(Launch::Run, "tty-r");
}

// ---- `sally run`: the consent covers the model too ----------------------------------------------

#[test]
fn rt_man_03_sally_run_shows_the_summary_and_warnings_before_the_create() {
    shows_the_summary_and_warnings_before_the_create(Launch::Agent, "sum-a");
}

#[test]
fn rt_man_03_sally_run_needs_consent_for_a_manifest_with_no_warning() {
    every_launch_needs_consent(Launch::Agent, "any-a");
}

#[test]
fn rt_man_03_sally_run_refuses_a_manifest_inside_a_folder_it_mounts_writable() {
    refuses_a_manifest_inside_a_folder_it_mounts_writable(Launch::Agent, "in-a");
}

#[test]
fn rt_man_05_sally_run_refuses_a_mount_path_holding_a_direction_override() {
    refuses_a_mount_path_holding_a_direction_override(Launch::Agent, "dm-a");
}

#[test]
fn rt_man_03_sally_run_off_a_terminal_needs_the_hash_of_the_text_it_sends() {
    off_a_terminal_needs_the_hash_of_the_text_it_sends(Launch::Agent, "off-a");
}

#[test]
fn rt_man_03_sally_run_on_a_terminal_needs_a_typed_yes_or_the_hash() {
    on_a_terminal_needs_a_typed_yes_or_the_hash(Launch::Agent, "tty-a");
}

/// The value that accepts a run is for one model with its chat templates: once its name is another
/// model's, or the same file is read with other templates, it refuses and no session is asked for.
/// Nor does the hash of the text alone start a run, or a run's value a session without the model.
/// Control: the reviewed value, before either moves, starts the run with the model that was
/// reviewed.
#[test]
fn rt_man_03_sally_run_takes_a_value_only_for_the_model_it_names() {
    let now = Arc::new(Mutex::new([model(), templates()]));
    let digests = Arc::clone(&now);
    let f = daemon_with("moved", move || digests.lock().unwrap().clone(), || {});
    let h = Home::new("moved");
    let m = h.write("m.yaml", HEAD);
    let (_, text) = reviewed(&f, &h, Launch::Start, &m);
    let (_, value) = reviewed(&f, &h, Launch::Agent, &m);
    let o = launch(&f, &h, Launch::Agent, &m, &["--accept-manifest", &text]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("names this manifest's text and not the model"),
        "{}",
        stderr(&o)
    );
    let o = launch(&f, &h, Launch::Start, &m, &["--accept-manifest", &value]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert_eq!(created(&f), Vec::<String>::new());

    let o = launch(&f, &h, Launch::Agent, &m, &["--accept-manifest", &value]);
    assert_eq!(o.status.code(), Some(0), "control: {}", stderr(&o));
    assert_eq!(created(&f), [HEAD]);
    let sent = f.requests.lock().unwrap().clone();
    let create = sent.iter().find(|r| r["method"] == "sessions.create");
    assert_eq!(
        create.unwrap()["params"]["model"],
        json!({"kind": "library", "digest": model(), "templates": templates()})
    );

    let other = "ef".repeat(32);
    for moved in [[other.clone(), templates()], [model(), other]] {
        *now.lock().unwrap() = moved.clone();
        let o = launch(&f, &h, Launch::Agent, &m, &["--accept-manifest", &value]);
        assert_eq!(o.status.code(), Some(1), "{moved:?}: {}", stderr(&o));
        assert!(
            stderr(&o).contains(Launch::Agent.mismatch()),
            "{moved:?}: {}",
            stderr(&o)
        );
        assert_eq!(created(&f), [HEAD], "{moved:?}: nothing more sent");
    }
}
