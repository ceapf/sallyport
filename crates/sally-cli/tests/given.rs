//! The task of `sally run` and the prompt of `sally chat` read from a file, through the binary,
//! against a fake `sallyd`: the text reaches the daemon byte for byte and stands in no command line.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::process::{Child, Stdio};
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use common::terminal::{Home, OnTerminal, WAIT};
use common::{Fake, result, stderr, stdout};
use serde_json::{Value, json};

const MANIFEST: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

/// The word that a process list must not show.
const WORD: &str = "quicksilver";

/// The file's text: two lines, a byte beyond ASCII, and a line end that belongs to it.
const TEXT: &str = "Look for quicksilver.\nThen say \u{e9}.\n";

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
            _ => result(req, json!({"id": "s-1"})),
        }
    });
    (fake, release)
}

/// The request `method` of `f`, once it came.
fn asked(f: &Fake, method: &str) -> Value {
    let end = Instant::now() + WAIT;
    loop {
        let all = f.requests.lock().unwrap().clone();
        if let Some(r) = all.into_iter().find(|r| r["method"] == method) {
            return r;
        }
        assert!(Instant::now() < end, "no {method}: {:?}", f.methods());
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn cmdline(pid: u32) -> String {
    let words = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
    assert!(!words.is_empty(), "control: the process is there");
    String::from_utf8_lossy(&words).into_owned()
}

/// The value that accepts the manifest `m` with the model, as `sally manifest summary` prints it.
fn accepted(f: &Fake, h: &Home, m: &str) -> String {
    let mut c = f.command(&["manifest", "summary", m, "--model", &digest()]);
    let o = h.apply(&mut c).stdin(Stdio::null()).output().unwrap();
    let out = stdout(&o);
    let value = out.trim_end().rsplit(' ').next();
    value.unwrap_or_else(|| panic!("{}", stderr(&o))).to_owned()
}

/// `sally run` of `m` off a terminal, its consent given by `value`, with the words `task`.
fn run(f: &Fake, h: &Home, m: &str, value: &str, task: &[&str]) -> Child {
    let model = digest();
    let first = ["run", "--manifest", m, "--model", &model];
    let args = [&first[..], &["--accept-manifest", value], task].concat();
    let mut c = f.command(&args);
    h.apply(&mut c)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// A typed task is in the process list for as long as the run lasts (the control); one from a file
/// is not, and the daemon gets the file's text to the byte.
#[test]
fn a_task_from_a_file_is_not_in_the_command_line() {
    let h = Home::new("given-t");
    let m = h.write("m.yaml", MANIFEST);
    let file = h.write("task.txt", TEXT);
    let (m, file) = (m.to_str().unwrap(), file.to_str().unwrap());
    let ways: [(&str, &[&str]); 2] = [("giv-t", &[TEXT]), ("giv-f", &["--task-file", file])];
    for (tag, task) in ways {
        let (f, release) = daemon(tag, "sessions.create");
        let value = accepted(&f, &h, m);
        let sally = run(&f, &h, m, &value, task);
        let create = asked(&f, "sessions.create");
        let typed = task.len() == 1;
        assert_eq!(cmdline(sally.id()).contains(WORD), typed, "{task:?}");
        drop(release);
        let o = sally.wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{task:?}: {}", stderr(&o));
        assert_eq!(create["params"]["harness"]["task"], TEXT, "{task:?}");
    }
}

/// The same for the prompt of a chat, which asks on its terminal.
#[test]
fn a_prompt_from_a_file_is_not_in_the_command_line() {
    let h = Home::new("given-p");
    let file = h.write("prompt.txt", TEXT);
    let file = file.to_str().unwrap();
    let ways: [(&str, &[&str]); 2] = [("giv-pt", &[TEXT]), ("giv-pf", &["--prompt-file", file])];
    for (tag, prompt) in ways {
        let (f, release) = daemon(tag, "sessions.chat");
        let model = digest();
        let args = [&["chat", "--model", &model][..], prompt].concat();
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let mut t = OnTerminal::spawn(&f, &h, &args, "", None);
        t.asked();
        t.answer("yes\n");
        let chat = asked(&f, "sessions.chat");
        let typed = prompt.len() == 1;
        assert_eq!(cmdline(t.pid()).contains(WORD), typed, "{prompt:?}");
        drop(release);
        let (code, err) = t.end();
        assert_eq!(code, Some(0), "{prompt:?}: {err}");
        assert_eq!(chat["params"]["prompt"], TEXT, "{prompt:?}");
    }
}

/// `sally` with `args` and no terminal: its exit code and standard error, within [`WAIT`].
fn refused(f: &Fake, h: &Home, args: &[&str]) -> (Option<i32>, String) {
    let mut c = f.command(args);
    let c = h.apply(&mut c).stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = c.stderr(Stdio::piped()).spawn().unwrap();
    let end = Instant::now() + WAIT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= end {
            let _ = child.kill();
            panic!("{args:?} did not end");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let o = child.wait_with_output().unwrap();
    (o.status.code(), stderr(&o))
}

/// A file that cannot be read, or whose text the daemon would not take, ends the command with
/// status 2 before anything is asked of the daemon, and no line holds its text. Control: a text of
/// the largest size gets past that, to what each command looks at next.
#[test]
fn a_file_that_is_no_task_or_prompt_starts_nothing() {
    const MOST: usize = 64 * 1024;
    let h = Home::new("given-r");
    let (f, _release) = daemon("giv-r", "none");
    let most = "x".repeat(MOST - 1) + "\n";
    let file = h.write("most", &most);
    let (link, pipe) = (h.join("link"), h.join("pipe"));
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    let bytes = |name: &str, text: &[u8]| {
        let path = h.join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let content = "bytes of UTF-8 text";
    let cases = [
        (h.join("missing"), "No such file"),
        (h.join("p"), "not a regular file"),
        (pipe, "not a regular file"),
        (link, "a link is not followed"),
        (h.write("over", &(most + "x")), content),
        (bytes("latin", b"quicksilver \xe9\n"), content),
        (h.write("nul", "quicksilver\0\n"), content),
        (h.write("empty", ""), content),
    ];
    let commands: [(&[&str], &str); 2] = [
        (&["run", "--manifest", "none.yaml", "--task-file"], "a task"),
        (&["chat", "--model", "m", "--prompt-file"], "a prompt"),
    ];
    for (command, what) in commands {
        let given = |path: &std::path::Path| {
            let args = [command, &[path.to_str().unwrap()]].concat();
            refused(&f, &h, &args)
        };
        for (path, why) in &cases {
            let (code, err) = given(path);
            assert_eq!(code, Some(2), "{path:?}: {err}");
            assert!(err.contains(why), "{path:?}: {err}");
            let line = format!("sally: {what} is 1 to");
            assert_eq!(err.contains(&line), *why == content, "{path:?}: {err}");
            assert!(!err.contains(WORD), "{path:?}: {err}");
        }
        let (_, err) = given(&file);
        let next = ["none.yaml", "asks for consent on a terminal"];
        assert!(next.iter().any(|n| err.contains(n)), "control: {err}");
    }
    // Blank is no task, and it is a prompt, as when it is typed.
    let blank = h.write("blank", " \n");
    let blank = blank.to_str().unwrap();
    let args = ["run", "--manifest", "none.yaml", "--task-file", blank];
    let (code, err) = refused(&f, &h, &args);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("not blank"), "{err}");
    let (_, err) = refused(&f, &h, &["chat", "--model", "m", "--prompt-file", blank]);
    assert!(err.contains("asks for consent on a terminal"), "{err}");
    assert!(f.methods().is_empty(), "{:?}", f.methods());
}

/// Exactly one of the two: neither and both are usage errors, and nothing is asked of the daemon.
#[test]
fn a_text_is_typed_or_in_a_file_and_never_both() {
    let h = Home::new("given-u");
    let file = h.write("t.txt", TEXT);
    let file = file.to_str().unwrap();
    let (f, _release) = daemon("giv-u", "none");
    let commands: [(&[&str], &str); 2] = [
        (&["run", "--manifest", "m.yaml"], "--task-file"),
        (&["chat", "--model", "m.gguf"], "--prompt-file"),
    ];
    for (command, option) in commands {
        for more in [&[][..], &[option, file, "typed"]] {
            let args = [command, more].concat();
            let mut c = f.command(&args);
            let o = h.apply(&mut c).stdin(Stdio::null()).output().unwrap();
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
            let err = stderr(&o);
            assert!(err.contains("nothing was done"), "{args:?}: {err}");
            assert!(!err.contains(file) && !err.contains("typed"), "{err}");
        }
    }
    assert!(f.methods().is_empty(), "{:?}", f.methods());
}
