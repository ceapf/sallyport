//! The `sally` binary against a fake `sallyd`: what it prints, byte for byte,
//! and its exit codes. The fake listens where the binary looks, under a temporary
//! `$XDG_RUNTIME_DIR`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use common::{Fake, result, stderr, stdout};
use serde_json::json;

/// A valid manifest with no warning and no acknowledged risk; a launch off a terminal still
/// needs its hash ([`accept`]).
const VALID: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

/// `--accept-manifest` with the hash of `text`: a launch's consent off a terminal.
fn accept(text: &str) -> [String; 2] {
    let hash = sally_cli::consent::digest(text).as_hex().to_owned();
    ["--accept-manifest".to_owned(), hash]
}

/// RT-FS-15 (client side): a path `sallyd` escaped is printed exactly as sent.
/// Control: `sallyd`'s escaping (the daemon-side test, `rt_fs_15_…` in sallyd's tests).
#[test]
fn changes_print_escaped_paths_exactly() {
    let f = Fake::new("changes", |req| {
        result(
            req,
            json!({
                "changes": [
                    {"mount": 0, "kind": "written", "path": "a\\x0a\\x1b[2J\\xff"},
                    {"mount": 2, "kind": "deleted", "path": "gone.txt"},
                    {"mount": 2, "kind": "replaced", "path": "dir"},
                ],
                "complete": true, "total": 3,
            }),
        )
    });
    let o = f.sally(&["session", "changes", "s-1"]);
    assert_eq!(
        stdout(&o),
        "written mounts[0] a\\x0a\\x1b[2J\\xff\ndeleted mounts[2] gone.txt\nreplaced mounts[2] dir\n"
    );
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let sent = f.requests.lock().unwrap()[0].clone();
    assert_eq!(sent["method"], "sessions.changes");
    assert_eq!(sent["params"], json!({"id": "s-1"}));
}

/// `--use-hub-token` is a bare flag that reaches the request as `use_token`; a value given to it,
/// or typed after it, is refused with the shell-history warning, never repeated and never sent.
#[test]
fn the_token_flag_is_sent_and_takes_no_value() {
    let f = Fake::new("pull", |req| {
        let error = json!({"code": -32000, "message": "refused",
                           "data": {"reason": "hf_timeout"}});
        format!(
            "{}\n",
            json!({"jsonrpc": "2.0", "id": req["id"], "error": error})
        )
    });
    f.sally(&["models", "pull", "org/m", "m.gguf"]);
    f.sally(&["models", "pull", "org/m", "m.gguf", "--use-hub-token"]);
    let sent: Vec<_> = f.requests.lock().unwrap().clone();
    let asked: Vec<_> = sent.iter().map(|r| &r["params"]["use_token"]).collect();
    assert_eq!(asked, [&json!(false), &json!(true)]);

    let value = "VALUEzq7Kp";
    let joined = format!("--use-hub-token={value}");
    for args in [
        &["models", "pull", "org/m", "m.gguf", &joined][..],
        &[
            "models",
            "pull",
            "org/m",
            "m.gguf",
            "--use-hub-token",
            value,
        ],
        &["models", "pull", "org/m", "--use-hub-token", value],
        &["models", "pull", "--use-hub-token", value, "org/m"],
    ] {
        let o = f.sally(args);
        assert_ne!(o.status.code(), Some(0), "{args:?}");
        let err = stderr(&o);
        assert!(err.contains("shell history"), "{args:?}: {err}");
        assert!(!format!("{err}{}", stdout(&o)).contains(value), "{args:?}");
    }
    assert_eq!(f.methods().len(), 2, "a value typed with the flag was sent");
}

/// RT-FS-15: a hostile reply with a raw newline and escape sequence in a path is
/// escaped before it reaches the terminal, and the command fails. Control: the CLI's
/// clean-check (`clean::line` in `commands::Printer`). Named `rt_` so `make redteam` runs it.
#[test]
fn rt_fs_15_a_raw_control_byte_from_the_daemon_is_escaped_and_fails() {
    let f = Fake::new("hostile", |req| {
        result(
            req,
            json!({
                "changes": [{"mount": 0, "kind": "written", "path": "a\n\u{1b}[2Jb"}],
                "complete": true, "total": 1,
            }),
        )
    });
    let o = f.sally(&["session", "changes", "s-1"]);
    assert_eq!(stdout(&o), "written mounts[0] a\\x0a\\x1b[2Jb\n");
    assert!(!o.stdout.contains(&0x1b));
    assert_eq!(o.status.code(), Some(1));
}

/// A cut listing names how many changes are not shown and fails.
#[test]
fn a_cut_listing_says_how_many_are_not_shown() {
    let f = Fake::new("cut", |req| {
        result(
            req,
            json!({
                "changes": [{"mount": 0, "kind": "written", "path": "a"}],
                "complete": false, "total": 4,
            }),
        )
    });
    let o = f.sally(&["session", "changes", "s-1"]);
    assert_eq!(stdout(&o), "written mounts[0] a\n3 changes not shown\n");
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn a_refusal_is_printed_clean_with_its_detail_and_errors() {
    let f = Fake::new("refused", |req| {
        let err = json!({"code": -32000, "message": "Server error", "data": {
            "reason": "manifest-invalid", "detail": "d\u{1b}",
            "errors": ["error: name: empty [required]", "x\ny"],
        }});
        format!(
            "{}\n",
            json!({"jsonrpc": "2.0", "id": req["id"], "error": err})
        )
    });
    let o = f.sally(&["session", "stop", "s-1"]);
    assert_eq!(
        stderr(&o),
        "sally: refused: manifest-invalid: d\\x1b\n  error: name: empty [required]\n  x\\x0ay\n"
    );
    assert_eq!(stdout(&o), "");
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn start_sends_the_manifest_text_and_prints_the_session() {
    let f = Fake::new("start", |req| {
        let r = match req["method"].as_str().unwrap() {
            "sessions.create" | "sessions.list" => {
                let none = json!({"kind": "none", "driven": false});
                let s = json!({"id": "s-1", "manifest": "t", "container": "sp-w-s-1",
                               "state": "running", "model": none});
                if req["method"] == "sessions.list" {
                    let library = json!({"kind": "library", "driven": false, "sha256": "c\u{1b}d"});
                    json!({"sessions": [s, {"id": "s-2", "manifest": "u",
                           "container": "sp-w-s-2", "state": "closing",
                           "waiting_for": ["sp-infer-s-2", "sp-w\u{1b}-s-2"], "model": none},
                           {"id": "s-3", "manifest": "v", "container": "sp-w-s-3",
                            "state": "running", "model": library}]})
                } else {
                    s
                }
            }
            _ => json!({"id": "s-1"}),
        };
        result(req, r)
    });
    let manifest = f.runtime.join("m.yaml");
    std::fs::write(&manifest, VALID).unwrap();
    let [flag, hash] = accept(VALID);
    let o = f.sally(&["session", "start", manifest.to_str().unwrap(), &flag, &hash]);
    assert_eq!(stdout(&o), "s-1  running  t  sp-w-s-1\n");
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        f.requests.lock().unwrap()[0]["params"],
        json!({"manifest": VALID})
    );
    let o = f.sally(&["session", "list"]);
    assert_eq!(
        stdout(&o),
        "s-1  running  t  sp-w-s-1\n\
         s-2  closing  u  sp-w-s-2  waiting for sp-infer-s-2, sp-w\\x1b-s-2\n\
         s-3  running  v  sp-w-s-3  model sha256 c\\x1bd\n"
    );
    let o = f.sally(&["session", "stop", "s-1"]);
    assert_eq!(stdout(&o), "stopped s-1\n");
}

#[test]
fn a_manifest_over_the_cap_is_never_sent() {
    let f = Fake::new("big", |req| result(req, json!({})));
    let manifest = f.runtime.join("m.yaml");
    std::fs::write(
        &manifest,
        "a".repeat(sally_core::manifest::MAX_MANIFEST_BYTES + 1),
    )
    .unwrap();
    let o = f.sally(&["session", "start", manifest.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("larger than"), "{}", stderr(&o));
    assert!(f.methods().is_empty());
}

#[test]
fn a_script_is_sent_as_a_scripted_model_declared_driven() {
    let f = Fake::new("script", |req| {
        let model = json!({"kind": "scripted", "driven": true, "sha256": "ab", "turns": 1});
        let s = json!({"id": "s-1", "manifest": "t", "container": "sp-w-s-1",
                       "state": "running", "model": model});
        result(req, s)
    });
    let manifest = f.runtime.join("m.yaml");
    std::fs::write(&manifest, VALID).unwrap();
    let script = f.runtime.join("s.jsonl");
    std::fs::write(&script, "{\"fail\":true}\n").unwrap();
    let [flag, hash] = accept(VALID);
    let o = f.sally(&[
        "session",
        "start",
        manifest.to_str().unwrap(),
        "--script",
        script.to_str().unwrap(),
        &flag,
        &hash,
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(
        f.requests.lock().unwrap()[0]["params"],
        json!({"manifest": VALID,
               "model": {"kind": "scripted", "script": "{\"fail\":true}\n", "driven": true}})
    );
    // The hash sallyd computed is printed, so the user can match it to their file.
    assert_eq!(
        stdout(&o),
        "s-1  running  t  sp-w-s-1  scripted, driven, 1 turns, sha256 ab\n"
    );
}

#[test]
fn a_script_over_the_cap_is_never_sent() {
    let f = Fake::new("bigscr", |req| result(req, json!({})));
    let manifest = f.runtime.join("m.yaml");
    std::fs::write(&manifest, VALID).unwrap();
    let script = f.runtime.join("s.jsonl");
    std::fs::write(&script, "a".repeat(sally_proto::MAX_SCRIPT_BYTES + 1)).unwrap();
    let [flag, hash] = accept(VALID);
    let o = f.sally(&[
        "session",
        "start",
        manifest.to_str().unwrap(),
        "--script",
        script.to_str().unwrap(),
        &flag,
        &hash,
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("larger than"), "{}", stderr(&o));
    assert!(f.methods().is_empty());
}

#[test]
fn drive_runs_to_the_end_over_one_connection_and_sends_only_drive() {
    let f = Fake::new("drive", |req| {
        let done = req["id"] == 2;
        let step = if done {
            json!({"turn": 2, "kind": "content", "content": "bye", "done": true})
        } else {
            json!({"turn": 1, "kind": "tool_calls", "done": false,
                   "calls": [{"name": "echo", "result": "ran"}]})
        };
        result(req, step)
    });
    let o = f.sally(&["session", "drive", "s-1"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(
        stdout(&o),
        "turn 1: call echo -> ran\nturn 2: model says: bye\n"
    );
    assert_eq!(f.methods(), ["sessions.drive", "sessions.drive"]);
    for r in f.requests.lock().unwrap().iter() {
        assert_eq!(r["params"], json!({"id": "s-1"}));
    }
}

/// A manifest of exactly the cap is read and sent (a valid one, padded with a comment).
#[test]
fn a_manifest_at_the_cap_is_sent() {
    let f = Fake::new("at-cap", |req| result(req, json!({})));
    let manifest = f.runtime.join("m.yaml");
    let pad = sally_core::manifest::MAX_MANIFEST_BYTES - VALID.len() - 2;
    let text = format!("{VALID}#{}\n", "a".repeat(pad));
    assert_eq!(text.len(), sally_core::manifest::MAX_MANIFEST_BYTES);
    std::fs::write(&manifest, &text).unwrap();
    let [flag, hash] = accept(&text);
    let o = f.sally(&["session", "start", manifest.to_str().unwrap(), &flag, &hash]);
    assert_eq!(f.methods(), ["sessions.create"], "{}", stderr(&o));
}

/// A complete, clean prompt list exits 0; one with a dirty action text is printed escaped and
/// exits 1.
#[test]
fn a_dirty_prompt_text_fails_the_listing() {
    for (tag, action, code) in [
        ("clean", "run [\"ls\"]", 0),
        ("dirty", "run [\"\x1b[2J\"]", 1),
    ] {
        let f = Fake::new(tag, move |req| {
            let p = json!({"id": "p1", "session": "s-1", "call": 3, "digest": "d",
                           "truncated": false, "action": action});
            result(req, json!({"prompts": [p], "complete": true, "total": 1}))
        });
        let o = f.sally(&["approvals"]);
        assert_eq!(o.status.code(), Some(code), "{tag}");
        assert!(!stdout(&o).contains('\x1b'), "{tag}");
    }
}

#[test]
fn approvals_lists_prompt_text_and_says_when_cut() {
    let f = Fake::new("prompts", |req| {
        let p = json!({"id": "p1", "session": "s-1", "call": 3, "digest": "d",
                       "truncated": false, "action": "run [\"ls\"]"});
        result(req, json!({"prompts": [p], "complete": false, "total": 3}))
    });
    // Not a terminal: the action's rows are left whole, behind the gutter.
    let o = f.sally(&["approvals"]);
    assert_eq!(
        stdout(&o),
        "\napproval p1 (session s-1, call 3)\n  action:\n  | run [\"ls\"]\n  digest: d\n\
         2 more pending not shown; list again after answering these\n"
    );
    assert_eq!(o.status.code(), Some(1));
}

/// Every command leaves no core dump, also one that validates no manifest and reads no secret:
/// what it prints can be a session's. Read while the daemon has not answered yet: the limit is 1,
/// or 0 where the command was started with a hard limit of 0, and the process is not dumpable
/// (its `/proc` files are root's then). Control: the first start has 0 and 2, which is neither.
#[test]
fn a_command_is_hardened_before_it_asks_the_daemon() {
    for args in [
        &["approvals"][..],
        &["session", "list"],
        &["models", "list"],
    ] {
        for (started_with, want) in [("0:2", ["1", "1"]), ("0:0", ["0", "0"])] {
            let (answer, wait) = std::sync::mpsc::channel::<()>();
            let f = Fake::new("harden", move |req| {
                let _ = wait.recv();
                result(req, json!({}))
            });
            let mut child = Command::new("prlimit")
                .arg(format!("--core={started_with}"))
                .arg(env!("CARGO_BIN_EXE_sally"))
                .args(args)
                .env("XDG_RUNTIME_DIR", &f.runtime)
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let end = Instant::now() + Duration::from_secs(20);
            while f.methods().is_empty() {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("{args:?}: ended before it asked: {status}");
                }
                if Instant::now() >= end {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("{args:?}: nothing was asked");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let proc = PathBuf::from(format!("/proc/{}", child.id()));
            let limits = std::fs::read_to_string(proc.join("limits"));
            let owner = std::fs::symlink_metadata(proc.join("fd")).map(|m| m.uid());
            drop(answer);
            child.wait().unwrap();
            let core = core_limits(&limits.unwrap());
            assert_eq!(core, want, "{args:?} started with {started_with}");
            assert_eq!(owner.unwrap(), 0, "{args:?} is dumpable");
        }
    }
}

/// The soft and the hard core limit in `limits`, a process's `/proc` file of that name.
fn core_limits(limits: &str) -> Vec<String> {
    let core = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max core file size"))
        .unwrap();
    core.split_whitespace().take(2).map(str::to_owned).collect()
}

/// `sally` leaves no core dump before it reads its command line: one that does not parse can hold a
/// secret. Its output goes to a pipe that is full, so the program stands at its first line of help
/// or of an error, which is all it does on such a line, and is looked at there. Control: it was
/// started with the limits 0 and 2, and without the call it would keep them.
#[test]
fn sally_is_hardened_before_it_reads_its_command_line() {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use std::io::Write as _;
    for line in ["--help", "no-such-command"] {
        let (reader, mut writer) = std::io::pipe().unwrap();
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        while poll(&mut [PollFd::new(&writer, PollFlags::OUT)], Some(&now)).unwrap() > 0 {
            writer.write_all(&[0; 4096]).unwrap();
        }
        let mut child = Command::new("prlimit")
            .arg("--core=0:2")
            .arg(env!("CARGO_BIN_EXE_sally"))
            .arg(line)
            .stdout(writer.try_clone().unwrap())
            .stderr(writer)
            .spawn()
            .unwrap();
        let proc = PathBuf::from(format!("/proc/{}", child.id()));
        let end = Instant::now() + Duration::from_secs(20);
        let seen = loop {
            // In this order: the limit is set before the process stops being dumpable.
            let owner = std::fs::symlink_metadata(proc.join("fd")).unwrap().uid();
            let limits = std::fs::read_to_string(proc.join("limits")).unwrap();
            let seen = (core_limits(&limits), owner);
            let ended = child.try_wait().unwrap();
            if ended.is_some() || seen.1 == 0 || Instant::now() >= end {
                break (seen, ended);
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let _ = child.kill();
        let _ = child.wait();
        drop(reader);
        let want = ((vec!["1".to_owned(), "1".to_owned()], 0), None);
        assert_eq!(seen, want, "sally {line}");
    }
}

/// `sally doctor` names a hard core limit of 0, under which `sallyd` does not start. `sally` has
/// set its own limit by then; what doctor reads still tells the two apart.
#[test]
fn doctor_fails_on_a_hard_core_limit_of_zero() {
    let f = Fake::new("doccore", |req| result(req, json!({})));
    let doctor = |limit: &str| {
        let o = Command::new("prlimit")
            .arg(format!("--core={limit}"))
            .arg(env!("CARGO_BIN_EXE_sally"))
            .arg("doctor")
            .env("XDG_RUNTIME_DIR", &f.runtime)
            .output()
            .unwrap();
        (o.status.code(), stdout(&o))
    };
    let (code, out) = doctor("0:0");
    assert_ne!(code, Some(0), "{out}");
    let failed = |out: &str| {
        out.lines()
            .any(|l| l.starts_with("FAIL ") && l.contains("hard limit on core dumps"))
    };
    assert!(failed(&out), "{out}");
    for allowed in ["0:1", "0:2"] {
        let (_, out) = doctor(allowed);
        assert!(!failed(&out), "{allowed}: {out}");
    }
}

/// With no terminal, `approve` exits non-zero before it watches.
#[test]
fn approve_without_a_terminal_exits_before_watching() {
    let f = Fake::new("no-tty", |req| result(req, json!({})));
    let o = Command::new("setsid")
        .arg("--wait")
        .arg(env!("CARGO_BIN_EXE_sally"))
        .arg("approve")
        .env("XDG_RUNTIME_DIR", &f.runtime)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains("needs a terminal"), "{}", stderr(&o));
    assert!(f.methods().is_empty(), "{:?}", f.methods());
}

/// No parse error repeats an argument (one may be a secret value typed in the
/// wrong place). Each line fails before any daemon is contacted.
#[test]
fn a_command_line_that_does_not_parse_repeats_no_argument() {
    const MARK: &str = "MARKq7zX";
    let f = Fake::new("parse", |req| result(req, json!({})));
    let flag = format!("--{MARK}");
    let lines: [&[&str]; 7] = [
        &["session", "stop", "ID", MARK],
        &["session", "list", &flag],
        &["audit", "tail", "-n", MARK],
        &[MARK],
        &["manifest", MARK],
        &["approvals", MARK],
        &[&flag, "session", "list"],
    ];
    for args in lines {
        let o = f.sally(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        let all = format!("{}{}", stdout(&o), stderr(&o));
        assert!(!all.contains(MARK), "{args:?} printed it: {all}");
        assert!(stderr(&o).contains("run `sally --help`"), "{all}");
        assert!(!stderr(&o).contains("shell history"), "{all}");
    }
    assert!(f.methods().is_empty(), "{:?}", f.methods());
}

/// `sandbox run` parse errors are the fixed texts, exit 2, and contact no daemon. There is no
/// terminal mode yet (TODO(#138)): `--tty` is an unknown flag, refused like any other and never
/// named back. Each line also carries a marker the output must not repeat.
#[test]
fn sandbox_run_parse_errors_are_fixed_texts_and_tty_is_unknown() {
    const MARK: &str = "MARKq7zX";
    const UNEXPECTED: &str =
        "sally: an argument was not expected; nothing was done (run `sally --help`)\n";
    const MISSING: &str = "sally: an argument is missing; nothing was done (run `sally --help`)\n";
    let f = Fake::new("runp", |req| result(req, json!({})));
    let flag = format!("--{MARK}");
    let lines: [(&[&str], &str); 6] = [
        (
            &["sandbox", "run", "--tty", "--manifest", MARK, "--", MARK],
            UNEXPECTED,
        ),
        (
            &["sandbox", "run", "--manifest", MARK, "--tty", "--", MARK],
            UNEXPECTED,
        ),
        (&["sandbox", "run", "--manifest", MARK, MARK], UNEXPECTED),
        (
            &["sandbox", "run", &flag, "--manifest", MARK, "--", MARK],
            UNEXPECTED,
        ),
        (&["sandbox", "run", "--manifest", MARK], MISSING),
        (&["sandbox", "run", "--", MARK], MISSING),
    ];
    for (args, text) in lines {
        let o = f.sally(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert_eq!(stderr(&o), text, "{args:?}");
        assert_eq!(stdout(&o), "", "{args:?}");
    }
    assert!(f.methods().is_empty(), "{:?}", f.methods());
}

/// A fake for `sandbox run`: the command ends with code 0 once its stdin has ended.
fn run_fake(tag: &str) -> Fake {
    let attach = std::sync::Mutex::new(serde_json::Value::Null);
    Fake::new(tag, move |req| match req["method"].as_str().unwrap() {
        "sessions.create" => {
            let none = json!({"kind": "none", "driven": false});
            let s = json!({"id": "s-1", "manifest": "t", "container": "sp-w-s-1",
                           "state": "running", "model": none});
            result(req, s)
        }
        "sessions.attach" => {
            *attach.lock().unwrap() = req["id"].clone();
            String::new()
        }
        "sessions.input" if req["params"]["eof"] == json!(true) => {
            let ended = json!({"id": attach.lock().unwrap().clone()});
            let code = result(&ended, json!({"exit_code": 0}));
            format!("{}{code}", result(req, json!({})))
        }
        _ => result(req, json!({})),
    })
}

/// The caller's input reaches the command only with `--stdin`. Without it the command's stdin
/// is empty, one end of input sent at once, so input piped into a script or typed ahead never
/// goes into the sandbox.
#[test]
fn sandbox_run_sends_the_callers_input_only_with_the_stdin_flag() {
    use std::io::Write as _;
    use std::process::Stdio;
    let end = json!({"id": "s-1", "data": "", "eof": true});
    let text = json!({"id": "s-1", "data": "typed-ahead\n", "eof": false});
    for (tag, forward, want) in [
        ("in-no", false, vec![end.clone()]),
        ("in-yes", true, vec![text, end]),
    ] {
        let f = run_fake(tag);
        let manifest = f.runtime.join("m.yaml");
        std::fs::write(&manifest, VALID).unwrap();
        let [flag, hash] = accept(VALID);
        let mut args = vec![
            "sandbox",
            "run",
            "--manifest",
            manifest.to_str().unwrap(),
            &flag,
            &hash,
        ];
        if forward {
            args.push("--stdin");
        }
        args.extend(["--", "cat"]);
        let mut child = f
            .command(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A run that does not read its stdin may be gone before this lands.
        let _ = child.stdin.take().unwrap().write_all(b"typed-ahead\n");
        // Bounded below cargo-mutants' 20 s minimum timeout: a run whose end of input never
        // comes (the fake answers the attach only after it) fails here instead of hanging.
        let start = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > std::time::Duration::from_secs(6) {
                let _ = child.kill();
                panic!("{tag}: the run did not end within 6 s");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let o = child.wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{tag}: {}", stderr(&o));
        let inputs: Vec<_> = f
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r["method"] == "sessions.input")
            .map(|r| r["params"].clone())
            .collect();
        assert_eq!(inputs, want, "{tag}");
    }
}

#[test]
fn help_and_version_still_print() {
    let f = Fake::new("help", |req| result(req, json!({})));
    let o = f.sally(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(stdout(&o).contains("Usage: sally"), "{}", stdout(&o));
    let o = f.sally(&["--version"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(stdout(&o).starts_with("sally "), "{}", stdout(&o));
}

#[test]
fn no_daemon_and_bad_arguments_fail_cleanly() {
    let f = Fake::new("gone", |req| result(req, json!({})));
    std::fs::remove_file(f.runtime.join("sallyport/control.sock")).unwrap();
    let o = f.sally(&["session", "list"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).starts_with("sally: "), "{}", stderr(&o));
    let o = f.sally(&["session", "bogus\u{1b}"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(!o.stderr.contains(&0x1b), "{}", stderr(&o));
    let o = Command::new(env!("CARGO_BIN_EXE_sally"))
        .args(["session", "list"])
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("XDG_RUNTIME_DIR"), "{}", stderr(&o));
}
