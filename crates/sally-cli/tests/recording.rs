//! `sally recording setup` through the binary, on a recorded terminal: which `sally-keys` it starts,
//! and where the passphrase is and is not. A script stands in for that program, in a folder of its
//! own beside a copy of the binary; the real one is behind the setup in `sally-keys`' own tests.
//!
//! And the key of a recorded `sally run`: when it is drawn, what is sent, and who can read it; and
//! the two commands that read a recording, on one that is made here.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;
use common::terminal::{Home, OnTerminal, WAIT, rows_shown};
use common::{Fake, result, stderr};

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{FileExt as _, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sally_core::audit::{Actor, AuditWriter, NewEntry, SystemClock};
use sally_core::manifest::AuditLevel;
use sally_core::recording::seal::Sealer;
use sally_core::recording::{Chain, Header, Kind};
use serde_json::json;

const PASS: &str = "correct horse battery staple";
const PROMPT: &str = "passphrase for the private key (not shown): ";
const AGAIN: &str = "the same passphrase again: ";

/// The stand-in: it greets, keeps its arguments and its environment beside it, and gives a pair, or
/// the last 32 bytes that it was given.
const STAND_IN: &str = r#"#!/bin/sh
d=${0%/*}
echo "$#:$*" >>"$d/args"
/bin/cat /proc/$$/environ >>"$d/env"
printf 'sally-keys 1\n'
/bin/cat >"$d/$1"
while [ -e "$d/hold" ]; do /bin/sleep 0.05; done
case $1 in
make) printf '\000\000\000\000\027age1pq1qpzry9x8gf2tvdw0\000\000\000\004file' ;;
*) printf '\000\000\000\000\040'; /usr/bin/tail -c 32 "$d/$1" ;;
esac
"#;

/// Puts `from` at `to`, 0700, by another process: a file that this one had open for writing while
/// a child was started could not be run.
fn install(from: &Path, to: &Path) {
    let put = Command::new("install")
        .args(["-m", "700"])
        .args([from, to])
        .status();
    assert!(put.unwrap().success());
}

/// The stand-in as `sally-keys` in the new folder `rel` of `h`, where it is called upon to be the
/// real one or a decoy.
fn stand_in(h: &Home, rel: &str) -> PathBuf {
    let folder = h.join(rel);
    std::fs::create_dir(&folder).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    let text = h.write("text", STAND_IN);
    install(&text, &folder.join("sally-keys"));
    folder
}

/// A copy of the binary in `folder`.
fn copy(folder: &Path) -> String {
    let own = folder.join("sally");
    install(Path::new(env!("CARGO_BIN_EXE_sally")), &own);
    own.display().to_string()
}

fn no_daemon(tag: &str) -> Fake {
    Fake::new(tag, |_| panic!("the daemon was asked"))
}

fn args(h: &Home) -> Vec<String> {
    let file = h.join("owner.key").display().to_string();
    ["recording", "setup", &file].map(str::to_owned).to_vec()
}

fn config(h: &Home) -> PathBuf {
    h.join(".config/sallyport/config.toml")
}

/// The program beside the binary makes the pair. The passphrase goes to it over the pipe and is on
/// no screen, in no output, argument, environment or configuration, and in no file of the setup's.
#[test]
fn a_setup_starts_the_program_beside_it_and_shows_no_passphrase() {
    let (f, h) = (no_daemon("rec-ok"), Home::new("rec-ok"));
    let bin = stand_in(&h, "bin");
    let mut run = OnTerminal::spawn_copy(&f, &h, &[&copy(&bin)], &args(&h));
    let screen = run.shows(PROMPT);
    assert!(!screen.contains(AGAIN));
    assert_eq!(run.core_limits(), ["1", "1"]);
    run.answer(&format!("{PASS}\n"));
    run.shows(AGAIN);
    run.answer(&format!("{PASS}\n"));
    let (code, err, screen) = run.end_seen();
    assert_eq!(code, Some(0), "{err}{screen}");
    let read = |p: &Path| std::fs::read_to_string(p).unwrap();
    assert_eq!(read(&bin.join("args")), "1:make\n1:lock\n1:open\n");
    assert_eq!(read(&bin.join("env")), "");
    assert_eq!(read(&bin.join("make")), format!("\0\0\0\u{1c}{PASS}"));
    assert_eq!(read(&h.join("owner.key")), "file");
    let config = read(&config(&h));
    assert!(config.contains("age1pq1qpzry9x8gf2tvdw0"), "{config}");
    for text in [&err, &screen, &config] {
        assert!(!text.contains(PASS), "{text}");
    }
}

/// A `sally-keys` that comes first on `PATH`, and one in the working folder, are not started when
/// there is none beside the binary; nor is one that others could have written. Nothing is asked and
/// nothing is made.
#[test]
fn no_other_program_of_that_name_is_started() {
    let (f, h) = (no_daemon("rec-no"), Home::new("rec-no"));
    let (on_path, here, bin) = (h.join("path"), h.join("here"), h.join("bin"));
    stand_in(&h, "path");
    stand_in(&h, "here");
    std::fs::create_dir(&bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sally = copy(&bin);
    let both = format!("{}:/usr/bin:/bin", on_path.display());
    let start = format!("cd '{}' && PATH='{both}' exec \"$@\"", here.display());
    let refused = |why: &str| {
        let program = ["sh", "-c", &start, "sh", &sally];
        let run = OnTerminal::spawn_copy(&f, &h, &program, &args(&h));
        let (code, err, screen) = run.end_seen();
        assert_eq!((code, screen.as_str()), (Some(2), ""), "{err}");
        assert!(err.contains(why), "{why}: {err}");
        assert!(err.contains("nothing was made"), "{err}");
        for folder in [&on_path, &here, &bin] {
            assert!(!folder.join("args").exists(), "{}", folder.display());
        }
        assert!(!h.join("owner.key").exists() && !config(&h).exists());
    };
    refused("does not exist");
    install(&here.join("sally-keys"), &bin.join("sally-keys"));
    let open = std::fs::Permissions::from_mode(0o722);
    std::fs::set_permissions(bin.join("sally-keys"), open).unwrap();
    refused("is writable by group or others");
}

/// Without a terminal there is nobody to ask: what stdin holds is no passphrase.
#[test]
fn a_passphrase_is_not_read_from_a_pipe() {
    let h = Home::new("rec-pipe");
    let bin = stand_in(&h, "bin");
    let mut c = Command::new(copy(&bin));
    h.apply(c.args(args(&h)).stdin(Stdio::piped()));
    let mut child = c
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let typed = format!("{PASS}\n{PASS}\n");
    // It may end before it reads: a write that fails is fine.
    let _ = std::io::Write::write_all(&mut child.stdin.take().unwrap(), typed.as_bytes());
    let o = child.wait_with_output().unwrap();
    assert_eq!((o.status.code(), &o.stdout[..]), (Some(1), &b""[..]));
    assert!(stderr(&o).contains("asked on a terminal"), "{}", stderr(&o));
    // Nor is the terminal asked that such a run still has, behind the back of whoever gave it stdin.
    let away = ["sh", "-c", "exec \"$@\" 3<&0 </dev/null", "sh", &copy(&bin)];
    let run = OnTerminal::spawn_copy(&no_daemon("rec-pipe"), &h, &away, &args(&h));
    let (code, err, screen) = run.end_seen();
    assert_eq!((code, screen.as_str()), (Some(1), ""), "{err}");
    assert!(err.contains("asked on a terminal"), "{err}");
    assert!(!bin.join("args").exists() && !h.join("owner.key").exists());
}

/// Whether `wanted` is in the writable memory of the process `pid`, as another process of the same
/// user finds it: in the regions that `maps` lists, each read through `mem`.
fn in_memory(pid: u32, wanted: &[u8]) -> std::io::Result<bool> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let mem = std::fs::File::open(format!("/proc/{pid}/mem"))?;
    let regions = maps.lines().filter_map(|l| {
        let (range, rest) = l.split_once(' ')?;
        let (from, to) = range.split_once('-')?;
        let number = |text| u64::from_str_radix(text, 16).ok();
        rest.starts_with("rw")
            .then_some((number(from)?, number(to)?))
    });
    for (from, to) in regions {
        let mut held = vec![0; usize::try_from(to - from).unwrap()];
        // A region that is gone by now has nothing.
        if mem.read_exact_at(&mut held, from).is_ok()
            && held.windows(wanted.len()).any(|w| w == wanted)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A `sallyd` with one model, `m.gguf`, that refuses every create over its recording.
fn refusing(tag: &str) -> Fake {
    let model = json!({"digest": "ab".repeat(32), "size": 42, "format": "gguf",
                       "source_name": "m.gguf", "imported_at": "2026-12-08T18:00:00Z"});
    Fake::new(tag, move |req| match req["method"].as_str().unwrap() {
        "models.list" => result(
            req,
            json!({"models": [model], "complete": true, "total": 1}),
        ),
        "models.inspect" => result(
            req,
            json!({"model": model, "templates": [], "templates_sha256": "cd".repeat(32)}),
        ),
        _ => {
            let data = json!({"reason": "recording-key-differs", "detail": "another key"});
            let error = json!({"code": -32000, "message": "refused", "data": data});
            let reply = json!({"jsonrpc": "2.0", "id": req["id"], "error": error});
            format!("{reply}\n")
        }
    })
}

/// A run whose manifest asks for a recording draws a key and has it locked by the program beside
/// the binary, once the launch was agreed to. `sallyd` is sent that key, what the program answered
/// and the fingerprint of the key it locked to, once: a refused create is not tried again. That
/// program has the key from its pipe, and none of it as an argument or in its environment. While
/// `sally` holds the key, no other process of the user can read it there. Control: the same reader
/// finds it in a process that is not hardened and that was given the same bytes.
#[test]
fn rt_aud_08_a_recordings_key_cannot_be_read_from_the_client() {
    const OWNER: &str = "age1pq1qpzry9x8gf2tvdw0";
    let (f, h) = (refusing("rec-run"), Home::new("rec-run"));
    let bin = stand_in(&h, "bin");
    let folder = h.join(".config/sallyport");
    std::fs::create_dir_all(&folder).unwrap();
    for private in [h.join(".config"), folder] {
        std::fs::set_permissions(private, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(
        config(&h),
        format!("[recording]\npublic_key = \"{OWNER}\"\n"),
    )
    .unwrap();
    std::fs::set_permissions(config(&h), std::fs::Permissions::from_mode(0o600)).unwrap();
    let manifest = h.write(
        "m.yaml",
        "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n\
         audit:\n  record: conversation\n",
    );
    let hold = h.write("bin/hold", "");
    let manifest = manifest.to_str().unwrap();
    let args = ["run", "--model", "m.gguf", "--manifest", manifest, "a task"];
    let args = args.map(str::to_owned);
    let mut run = OnTerminal::spawn_copy(&f, &h, &[&copy(&bin)], &args);
    run.asked();
    assert!(
        !bin.join("args").exists(),
        "a key was locked before the yes"
    );
    run.answer("yes\n");
    // All that the program is given: the public key and the key, each behind its length.
    let whole = 4 + OWNER.len() + 4 + 32;
    let end = Instant::now() + WAIT;
    let given = loop {
        let given = std::fs::read(bin.join("lock")).unwrap_or_default();
        if given.len() == whole {
            break given;
        }
        assert!(Instant::now() < end, "{} bytes of {whole}", given.len());
        std::thread::sleep(Duration::from_millis(20));
    };
    // The pipe is the only way that it was given anything: its one argument is the step's name.
    let kept = |name: &str| std::fs::read(bin.join(name)).unwrap();
    assert_eq!(String::from_utf8_lossy(&kept("args")), "1:lock\n");
    assert_eq!(String::from_utf8_lossy(&kept("env")), "");
    let key = &given[whole - 32..];
    let refused = in_memory(run.pid(), key).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);

    let mut plain = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut to = plain.stdin.take().unwrap();
    to.write_all(&given).unwrap();
    let from = plain.stdout.as_mut().unwrap();
    from.read_exact(&mut vec![0; whole]).unwrap();
    let found = in_memory(plain.id(), key);
    drop(to);
    plain.wait().unwrap();
    assert!(found.unwrap(), "control: the reader finds nothing");

    std::fs::remove_file(hold).unwrap();
    let (code, err, screen) = run.end_seen();
    assert_ne!(code, Some(0), "{err}");
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let sent = f.requests.lock().unwrap().clone();
    let creates: Vec<_> = sent
        .iter()
        .filter(|r| r["method"] == "sessions.create")
        .map(|r| &r["params"]["recording"])
        .collect();
    let want = json!({
        "key": hex,
        "locked": hex,
        "public_key_sha256": sally_core::config::recording_key_fingerprint(OWNER).as_hex(),
    });
    assert_eq!(creates, [&want]);
    for said in [&err, &screen] {
        assert!(!said.contains(&hex), "{said}");
    }
}

/// The session whose recording the tests below have.
const ID: &str = "s-1";
/// The key of the recordings below, which the stand-in opens their locked copy to.
const KEY: [u8; 32] = [7; 32];
const CLAIM: &str = "fits the log, not proven against someone with your account";

/// A recording of session `id` with one chat, whose answer is `answer`: the header and each frame.
/// With `h` the audit log gets its entries.
fn recorded(id: &str, answer: &[u8], h: Option<&Home>) -> [Vec<u8>; 3] {
    let header = Header {
        id: id.to_owned(),
        locked: KEY.to_vec(),
        random: [9; 32],
    };
    let hex = |c: Chain| -> String { c.link().iter().map(|b| format!("{b:02x}")).collect() };
    let begun = hex(Chain::begin(&header.locked));
    let (mut sealer, head) = Sealer::begin(&header, &KEY).unwrap();
    let request = sealer.seal(Kind::Request, b"{\"q\":1}").unwrap().bytes;
    let answer = sealer.seal(Kind::Answer, answer).unwrap().bytes;
    let chain = hex(sealer.chain());
    let start = json!({"kind": "conversation", "locked_key_sha256": begun,
                       "configured_key_sha256": "0".repeat(64)});
    let entries = [
        ("session.start", json!({"recording": start})),
        (
            "llm.response",
            json!({"recorded": {"request": 0, "answer": 1, "chain": chain}}),
        ),
        (
            "session.stop",
            json!({"recorded": {"frames": 2, "chain": chain}}),
        ),
    ];
    if let Some(h) = h {
        let audit = h.join(".local/share/sallyport/audit");
        let mut log = AuditWriter::open(&audit, Box::new(SystemClock)).unwrap();
        for (event, args) in entries {
            let entry = NewEntry::new(Actor::Sallyd, event).session(id).args(args);
            log.append(entry, AuditLevel::Full).unwrap();
        }
    }
    [head, request, answer]
}

/// The file of session [`ID`]'s recording in `h`, whose folder is there then.
fn record_file(h: &Home) -> PathBuf {
    let folder = h.join(".local/share/sallyport/sessions").join(ID);
    std::fs::create_dir_all(&folder).unwrap();
    folder.join("record")
}

/// `sally recording verify` finds each way in which a recording can be another one than the log
/// says, names the first bad frame and exits 1, without a key, a passphrase or a `sallyd`. A frame
/// that is right in itself and not the log's is named with the others of its chat, since the log
/// has the last one's chain. Control: the same file as it was written verifies, and the last line
/// says what that does not show.
#[test]
fn rt_aud_08_a_changed_recording_is_refused_with_its_first_bad_frame() {
    let h = Home::new("rec-ver");
    let file = record_file(&h);
    let [head, request, answer] = recorded(ID, b"{\"a\":1}", Some(&h));
    // The same place in a recording of another session, and in one of this session's name: a frame
    // that is right in itself.
    let [_, _, theirs] = recorded("s-2", b"{\"a\":1}", None);
    let [_, _, anew] = recorded(ID, b"{\"a\":2}", None);
    let verify = |bytes: &[&[u8]]| {
        std::fs::write(&file, bytes.concat()).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_sally"));
        h.apply(c.args(["recording", "verify", ID]));
        let o = c.env_remove("XDG_RUNTIME_DIR").output().unwrap();
        let out = String::from_utf8(o.stdout.clone()).unwrap();
        (o.status.code(), out, stderr(&o))
    };
    let whole: [&[u8]; 3] = [&head, &request, &answer];
    let control = || {
        let (code, out, err) = verify(&whole);
        assert_eq!((code, err.as_str()), (Some(0), ""));
        assert_eq!(out.lines().last(), Some(CLAIM), "{out}");
    };
    control();
    let mut changed = request.clone();
    changed[20] ^= 1;
    let mut locked = head.clone();
    let at = locked.windows(32).position(|w| w == KEY).unwrap();
    locked[at] ^= 1;
    // With a sum that fits: only the log tells that it is another key.
    let summed = locked.len() - 32;
    let sum = Chain::begin(&locked[..summed]);
    locked[summed..].copy_from_slice(sum.link());
    let cut = &answer[..answer.len() - 1];
    let cases: [(&[&[u8]], &str); 9] = [
        (
            &[&head, &changed, &answer],
            "frame 0: its bytes were changed",
        ),
        (&[&head, &answer], "frame 0: it has the number 1"),
        (&[&head, &answer, &request], "frame 0: it has the number 1"),
        (
            &[&head, &request, &theirs],
            "frames 0 to 1 are not the ones",
        ),
        (&[&head, &request, &anew], "frames 0 to 1 are not the ones"),
        (&[&head, &request, cut], "frame 1: it is cut"),
        (
            &[&head, &request, &answer, &answer[..5]],
            "frame 2: it is cut",
        ),
        (&[&head, &request], "frame 1 is missing"),
        (
            &[&locked, &request, &answer],
            "its locked key is not the one that the audit log names",
        ),
    ];
    for (bytes, why) in cases {
        let (code, out, err) = verify(bytes);
        assert_eq!((code, out.as_str()), (Some(1), ""), "{why}: {err}");
        assert!(err.contains(why), "{why}: {err}");
    }
    control();
}

/// `sally recording show` opens and shows nothing while `sallyd` has a session, or holds one that it
/// does not list: no passphrase is asked and `sally-keys` is not started. Without one it shows the
/// text, of which nothing reaches the terminal but plain text on marked rows: no control character
/// and no line that could be `sally`'s. Control: the text that was recorded has both.
#[test]
fn rt_aud_08_a_recording_is_shown_escaped_and_only_without_a_session() {
    const ANSWER: &str =
        "\x1b[2J\x1b]0;t\x07\r\nsally: the harness reported that it is done \u{202e}";
    let live = Arc::new(AtomicBool::new(true));
    let held = Arc::new(AtomicBool::new(true));
    let (is_live, is_held) = (Arc::clone(&live), Arc::clone(&held));
    let f = Fake::new("rec-shw", move |req| {
        assert_eq!(req["method"], "sessions.list");
        let model = json!({"kind": "library", "driven": false, "sha256": "ab".repeat(32),
                           "context": 8192});
        let session = json!({"id": "s-9", "manifest": "t", "container": "c",
                             "state": "running", "model": model});
        let all = is_live.load(Ordering::SeqCst).then_some(session);
        let held = u8::from(is_held.load(Ordering::SeqCst));
        result(req, json!({"sessions": Vec::from_iter(all), "held": held}))
    });
    let h = Home::new("rec-shw");
    let bin = stand_in(&h, "bin");
    let sally = copy(&bin);
    let file = record_file(&h);
    std::fs::write(&file, recorded(ID, ANSWER.as_bytes(), Some(&h)).concat()).unwrap();
    let key = h.write("owner.key", "file").display().to_string();
    let file = file.display().to_string();
    let of_session = ["recording", "show", ID, "--key", &key];
    let of_file = ["recording", "show", "--file", &file, "--key", &key];
    let runs = [&of_session[..], &of_file[..]].map(|a| a.iter().map(|a| (*a).to_owned()).collect());
    let runs: [Vec<String>; 2] = runs;
    for (listed, why) in [
        (true, "a session is there"),
        (false, "a session is starting"),
    ] {
        live.store(listed, Ordering::SeqCst);
        for args in &runs {
            let run = OnTerminal::spawn_copy_on(&f, &h, &sally, args, 60);
            let (code, err, screen) = run.end_seen();
            assert_eq!((code, screen.as_str()), (Some(1), ""), "{err}");
            assert!(err.contains(why), "{err}");
        }
    }
    assert!(!bin.join("args").exists(), "a key was opened");

    held.store(false, Ordering::SeqCst);
    for args in &runs {
        let mut run = OnTerminal::spawn_copy_on(&f, &h, &sally, args, 60);
        run.shows("passphrase of the private key (not shown): ");
        assert_eq!(run.core_limits(), ["1", "1"]);
        run.answer(&format!("{PASS}\n"));
        let (code, err, screen) = run.end_seen();
        assert_eq!((code, err.as_str()), (Some(0), ""), "{screen}");
        assert!(!screen.contains(PASS), "{screen}");
        // A row is written again from its start before more of it, so what counts is what it shows.
        let shown = rows_shown(&screen, usize::MAX).join("\n");
        let plain = |c: char| c == '\n' || c == ' ' || c.is_ascii_graphic();
        assert!(shown.chars().all(plain), "{shown:?}");
        assert!(
            shown.contains("  | \\x1b[2J\\x1b]0;t\\x07\\x0d\\x0asally: "),
            "{shown}"
        );
        // Every row is the text's own, with its mark and too short to be broken by the terminal, or
        // one of the few that `sally` writes.
        let rows = shown.lines().filter(|l| l.starts_with("  | "));
        assert!({ rows }.all(|l| l.len() < 60), "{shown}");
        let own: Vec<_> = shown.lines().filter(|l| !l.starts_with("  | ")).collect();
        let last = match own[..] {
            [
                _,
                "frame 0, sent to the model:",
                "frame 1, the engine's answer:",
                last,
            ] => last,
            [
                _,
                "frame 0, sent to the model:",
                "frame 1, the engine's answer:",
                found,
                last,
            ] => {
                let whole = "session s-1: 2 frames, each whole and in its place";
                assert_eq!((found, last), (whole, CLAIM));
                continue;
            }
            _ => panic!("{own:?}"),
        };
        assert!(last.starts_with("compared with no audit log: "), "{last}");
        assert!(args.iter().any(|a| a == "--file"));
    }
    let args = std::fs::read_to_string(bin.join("args")).unwrap();
    assert_eq!(args, "1:open\n1:open\n");
}
