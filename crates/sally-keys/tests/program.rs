//! The program itself: what it does before it is given a secret, and what it does when it is not
//! started as `sally` starts it.
#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::process::{Child, Command, Output, Stdio};

const GREETING: &[u8] = b"sally-keys 1\n";

const PROGRAM: &str = env!("CARGO_BIN_EXE_sally-keys");

/// The program with `args`, over pipes and with nothing in its environment.
fn start(args: &[&str]) -> Child {
    piped(PROGRAM, args)
}

fn piped(program: &str, args: &[&str]) -> Child {
    Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// What of `/proc/<pid>` a process of the same user can read.
fn readable(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/environ")).is_ok()
        && std::fs::File::open(format!("/proc/{pid}/mem")).is_ok()
}

fn core_limit(pid: u32) -> String {
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let line = limits.lines().find(|l| l.starts_with("Max core file size"));
    let words: Vec<_> = line.unwrap().split_whitespace().collect();
    words[4..6].join(" ")
}

/// `child`, once it has greeted.
fn greeted(mut child: Child) -> Child {
    let mut greeting = [0; GREETING.len()];
    let from = child.stdout.as_mut().unwrap();
    from.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, GREETING);
    child
}

/// Once it has greeted, and so before it is given anything, no other process of the user can read
/// it, and it leaves no core dump: the limit is 1, soft and hard, and 0 where the hard limit was
/// that already.
#[test]
fn it_is_hardened_before_it_greets() {
    let child = greeted(start(&["make"]));
    assert!(!readable(child.id()), "another process can read it");
    assert_eq!(core_limit(child.id()), "1 1");
    let none = greeted(piped("prlimit", &["--core=0:0", PROGRAM, "make"]));
    assert!(!readable(none.id()), "another process can read it");
    assert_eq!(core_limit(none.id()), "0 0");
    // Control: a process that does nothing of the kind. Where the hard limit of core dumps is 1 or
    // less already, this test cannot tell and fails.
    let plain = Command::new("cat").stdin(Stdio::piped()).spawn().unwrap();
    assert!(readable(plain.id()));
    let own = core_limit(plain.id());
    assert!(!["0 0", "1 1", "0 1"].contains(&own.as_str()), "{own}");
    for mut c in [child, none, plain] {
        drop(c.stdin.take());
        c.wait().unwrap();
    }
}

fn ended(mut child: Child, given: &[u8]) -> Output {
    // It may end before it has read anything.
    let _ = child.stdin.take().unwrap().write_all(given);
    child.wait_with_output().unwrap()
}

/// Without the name of a step, or with more than that, it does nothing and says who starts it.
#[test]
fn it_is_not_started_by_hand() {
    for args in [&[][..], &["setup"], &["make", "x"], &["--help"]] {
        let o = ended(start(args), b"\0\0\0\x01x");
        assert_eq!((o.status.code(), &o.stdout[..]), (Some(1), &b""[..]));
        let said = String::from_utf8(o.stderr).unwrap();
        assert!(said.contains("started by `sally recording`"), "{said}");
        assert!(
            !said.contains("setup") && !said.contains("--help"),
            "{said}"
        );
    }
}

/// What is wrong with a request is one byte; nothing of the request is on stderr.
#[test]
fn a_refusal_shows_nothing_of_the_request() {
    let o = ended(start(&["open"]), b"\0\0\0\x07apasswd\0\0\0\x01x\0\0\0\x01y");
    assert!(o.status.success());
    assert_eq!(o.stdout, [GREETING, &[3]].concat());
    assert_eq!(o.stderr, b"");
}
