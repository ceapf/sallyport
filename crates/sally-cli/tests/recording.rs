//! `sally recording setup` through the binary, on a recorded terminal: which `sally-keys` it starts,
//! and where the passphrase is and is not. A script stands in for that program, in a folder of its
//! own beside a copy of the binary; the real one is behind the setup in `sally-keys`' own tests.
#![allow(clippy::unwrap_used)]

mod common;
use common::terminal::{Home, OnTerminal};
use common::{Fake, stderr};

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
    assert_eq!(run.core_limits(), ["0", "0"]);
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
