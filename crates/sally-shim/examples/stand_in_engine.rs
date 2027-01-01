//! A stand-in for the inference engine in container tests: it takes the engine's fixed command
//! line, listens on the socket that names, and answers one connection at a time, as an engine
//! with one slot does. How it behaves is one word in the file [`MODE`] of the test's image,
//! never the environment or the command line, which are the engine's own.
//!
//! An example, so that it is built like the shim (static, std only) and is no product binary:
//! `make shim` does not build it and no shipped image holds it.
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

/// The file that holds the mode.
const MODE: &str = "/etc/stand-in-engine";
/// Made when it first answers with 503, for a test to see that it was asked.
const ASKED: &str = "/tmp/asked";
/// Holds the kernel's `/proc/uptime` as it was when the client of a `silent` stream had left.
const ENDED: &str = "/tmp/ended";
/// Answers with 503 before the first 200, in mode `loading`.
const LOADING: usize = 4;
/// How long the link stands at the socket's name in mode `planted`: the broker's first look comes
/// once the launch's last checks are over.
const LINKED: Duration = Duration::from_secs(5);
/// How long the file stands there after it: the broker looks four times a second by then.
const FILED: Duration = Duration::from_secs(2);
/// A stream's pause between two events.
const PAUSE: Duration = Duration::from_millis(100);
/// Events before a stream's end, or before what the mode does in its middle.
const EVENTS: usize = 3;
/// The tokens the `thinks` mode thinks before its answer, which is one more. A stream of them
/// lasts 10 s, far longer than the chat after a harness that left it may take
/// (`tests/session_model.rs` of `sallyd`).
const THOUGHTS: u32 = 100;
/// What the `grow` mode writes at a time.
const BLOCK: usize = 1024 * 1024;
/// The blocks it holds at its peak: 256 MiB.
const GROWN: usize = 256;
/// In a request, it makes the `spin` mode work for ever.
const MARKER: &str = "spin-on-this";

/// The key of the model file whose string holds the turns of the `turns` mode, one a line: a text
/// that the request must hold for the turn to be said (none when empty), a tab, and the reply's
/// body. The tests write it (`common::model::saying`).
const TURNS: &str = "stand-in.turns";
/// GGUF's number for a value that is a string.
const STRING: u32 = 8;

const DONE: &str = "data: [DONE]\n\n";

/// What it does with a chat.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Answers, whole or as a stream.
    Valid,
    /// As `Valid`, once it has answered 503 [`LOADING`] times.
    Loading,
    /// Never answers anything but 503.
    Never,
    /// Exits in the middle of a stream.
    Exit,
    /// Closes its connection in the middle of a stream, and runs on.
    Early,
    /// Takes [`GROWN`] blocks of memory in the middle of a stream, then goes on with it.
    Grow,
    /// Works for ever on a request that holds [`MARKER`]; answers others.
    Spin,
    /// Falls silent in the middle of a stream, until its client leaves.
    Silent,
    /// Thinks for [`THOUGHTS`] tokens in `reasoning_content`, then answers, as the bundled
    /// engine does with a model that thinks. It stops at the chat's token limit, so a small one
    /// leaves no text.
    Thinks,
    /// As `Valid`, once a link has stood at the socket's name for [`LINKED`] and then a file for
    /// [`FILED`].
    Planted,
    /// Never listens: a link stands at the socket's name for as long as it runs.
    Linked,
    /// Says the turns its model file holds under [`TURNS`], one a chat.
    Turns,
    /// Answers a chat with this status.
    Status(u16),
}

fn mode(word: &str) -> io::Result<Mode> {
    Ok(match word {
        "valid" => Mode::Valid,
        "loading" => Mode::Loading,
        "never" => Mode::Never,
        "exit" => Mode::Exit,
        "early" => Mode::Early,
        "grow" => Mode::Grow,
        "spin" => Mode::Spin,
        "silent" => Mode::Silent,
        "thinks" => Mode::Thinks,
        "planted" => Mode::Planted,
        "linked" => Mode::Linked,
        "turns" => Mode::Turns,
        "400" => Mode::Status(400),
        "500" => Mode::Status(500),
        other => return Err(io::Error::other(format!("no such mode: {other:?}"))),
    })
}

fn main() -> io::Result<()> {
    let mode = mode(std::fs::read_to_string(MODE)?.trim())?;
    let after = |flag: &str| {
        let value = std::env::args().skip_while(|a| a != flag).nth(1);
        value.ok_or_else(|| io::Error::other(format!("no {flag}")))
    };
    let socket = after("--host")?;
    let turns = match mode {
        Mode::Turns => turns(&std::fs::read(after("-m")?)?)?,
        _ => String::new(),
    };
    let mut turns = turns.lines();
    match mode {
        Mode::Planted => plant(&socket)?,
        Mode::Linked => {
            std::os::unix::fs::symlink("/tmp", &socket)?;
            loop {
                std::thread::park();
            }
        }
        _ => {}
    }
    let listener = UnixListener::bind(socket)?;
    let mut refusals = match mode {
        Mode::Loading => LOADING,
        Mode::Never => usize::MAX,
        _ => 0,
    };
    for conn in listener.incoming() {
        let mut conn = conn?;
        let served = if refusals > 0 {
            refusals = refusals.saturating_sub(1);
            std::fs::write(ASKED, b"")?;
            request(&mut conn).and_then(|_| status(&mut conn, 503))
        } else {
            serve(&mut conn, mode, &mut turns)
        };
        // A client that leaves is no reason to end.
        if let Err(e) = served {
            eprintln!("stand-in engine: {e}");
        }
    }
    Ok(())
}

/// Puts a link and then a file at `socket`, and takes each away again.
fn plant(socket: &str) -> io::Result<()> {
    std::os::unix::fs::symlink("/tmp", socket)?;
    std::thread::sleep(LINKED);
    std::fs::remove_file(socket)?;
    std::fs::write(socket, b"")?;
    std::thread::sleep(FILED);
    std::fs::remove_file(socket)
}

/// One request: its head and its body.
fn request(conn: &mut UnixStream) -> io::Result<(String, String)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        conn.read_exact(&mut byte)?;
        head.extend_from_slice(&byte);
    }
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|n| n.trim().parse().ok());
    let mut body = Vec::new();
    conn.take(length.unwrap_or(0)).read_to_end(&mut body)?;
    Ok((head, String::from_utf8_lossy(&body).into_owned()))
}

/// The text under [`TURNS`] in the GGUF file `model`. The file is one of the test's own, which the
/// library has checked, so the key is looked for and not parsed up to.
fn turns(model: &[u8]) -> io::Result<String> {
    let none = || io::Error::other(format!("no {TURNS} in the model file"));
    let at = model
        .windows(TURNS.len())
        .position(|w| w == TURNS.as_bytes());
    let rest = at.and_then(|at| model.get(at + TURNS.len()..));
    let (kind, rest) = rest.and_then(<[u8]>::split_first_chunk).ok_or_else(none)?;
    let (length, rest) = rest.split_first_chunk().ok_or_else(none)?;
    let length = usize::try_from(u64::from_le_bytes(*length)).map_err(io::Error::other)?;
    let text = rest.get(..length).ok_or_else(none)?;
    if u32::from_le_bytes(*kind) != STRING {
        return Err(none());
    }
    String::from_utf8(text.to_vec()).map_err(io::Error::other)
}

/// Says the next of `turns` to the chat `body`. A chat that streams, that comes after the last
/// turn, or that lacks the text its turn asks for is refused, and that turn is gone.
fn say(conn: &mut UnixStream, body: &str, turns: &mut std::str::Lines<'_>) -> io::Result<()> {
    let turn = turns.next().and_then(|t| t.split_once('\t'));
    match turn {
        Some((asks, reply)) if body.contains(asks) && !body.contains(r#""stream":true"#) => {
            whole(conn, reply)
        }
        _ => status(conn, 500),
    }
}

fn serve(conn: &mut UnixStream, mode: Mode, turns: &mut std::str::Lines<'_>) -> io::Result<()> {
    let (head, body) = request(conn)?;
    if head.starts_with("get /health ") {
        return whole(conn, r#"{"status":"ok"}"#);
    }
    if !head.starts_with("post /v1/chat/completions ") {
        return status(conn, 404);
    }
    if let Mode::Status(n) = mode {
        return status(conn, n);
    }
    if mode == Mode::Spin && body.contains(MARKER) {
        loop {
            std::hint::spin_loop();
        }
    }
    if mode == Mode::Thinks {
        return think(conn, &body);
    }
    if mode == Mode::Turns {
        return say(conn, &body, turns);
    }
    if !body.contains(r#""stream":true"#) {
        let one = [r#""max_tokens":1,"#, r#""max_tokens":1}"#];
        let one = one.iter().any(|m| body.contains(m));
        let finish = if one { "length" } else { "stop" };
        let message = r#"{"role":"assistant","content":"hello"}"#;
        let choice = format!(r#"{{"index":0,"message":{message},"finish_reason":"{finish}"}}"#);
        return whole(conn, &format!(r#"{{"choices":[{choice}]}}"#));
    }
    conn.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")?;
    for _ in 0..EVENTS {
        event(conn, r#"{"content":"hello"}"#, "null")?;
        std::thread::sleep(PAUSE);
    }
    match mode {
        Mode::Exit => std::process::exit(3),
        Mode::Early => return Ok(()),
        Mode::Grow => grow(),
        // The request was read whole: the next that comes is the end.
        Mode::Silent => {
            let left = conn.read(&mut [0u8; 1]).map(drop);
            std::fs::write(ENDED, std::fs::read("/proc/uptime")?)?;
            return left;
        }
        _ => {}
    }
    event(conn, "{}", r#""stop""#)?;
    piece(conn, DONE)?;
    conn.write_all(b"0\r\n\r\n")
}

/// Answers the chat `body` as mode `thinks` does.
fn think(conn: &mut UnixStream, body: &str) -> io::Result<()> {
    let limit = limit(body).ok_or_else(|| io::Error::other("a chat without its max_tokens"))?;
    let thoughts = limit.min(THOUGHTS);
    let says = limit > THOUGHTS;
    let finish = if says { "stop" } else { "length" };
    if !body.contains(r#""stream":true"#) {
        let thought = "hm ".repeat(thoughts as usize);
        let text = if says { "hello" } else { "" };
        let message =
            format!(r#"{{"role":"assistant","content":"{text}","reasoning_content":"{thought}"}}"#);
        let choice = format!(r#"{{"index":0,"message":{message},"finish_reason":"{finish}"}}"#);
        let made = thoughts + u32::from(says);
        let usage = format!(r#"{{"completion_tokens":{made}}}"#);
        return whole(
            conn,
            &format!(r#"{{"choices":[{choice}],"usage":{usage}}}"#),
        );
    }
    conn.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")?;
    event(conn, r#"{"role":"assistant","content":null}"#, "null")?;
    for _ in 0..thoughts {
        event(conn, r#"{"reasoning_content":"hm "}"#, "null")?;
        std::thread::sleep(PAUSE);
    }
    if says {
        event(conn, r#"{"content":"hello"}"#, "null")?;
    }
    event(conn, "{}", &format!(r#""{finish}""#))?;
    piece(conn, DONE)?;
    conn.write_all(b"0\r\n\r\n")
}

/// The chat's `max_tokens`, which the broker always writes.
fn limit(body: &str) -> Option<u32> {
    let (_, rest) = body.split_once(r#""max_tokens":"#)?;
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    rest.get(..end)?.parse().ok()
}

/// Takes and uses [`GROWN`] blocks of memory, and gives them back.
fn grow() {
    let mut held = Vec::new();
    while held.len() < GROWN {
        held.push(std::hint::black_box(vec![1u8; BLOCK]));
    }
}

fn event(conn: &mut UnixStream, delta: &str, finish: &str) -> io::Result<()> {
    let choice = format!(r#"{{"index":0,"delta":{delta},"finish_reason":{finish}}}"#);
    piece(conn, &format!("data: {{\"choices\":[{choice}]}}\n\n"))
}

/// One chunk of a chunked body.
fn piece(conn: &mut UnixStream, text: &str) -> io::Result<()> {
    write!(conn, "{:x}\r\n{text}\r\n", text.len())
}

fn whole(conn: &mut UnixStream, body: &str) -> io::Result<()> {
    let length = body.len();
    write!(
        conn,
        "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}"
    )
}

/// A status other than 200, with a body of its own.
fn status(conn: &mut UnixStream, n: u16) -> io::Result<()> {
    let body = r#"{"error":{"message":"from the stand-in engine"}}"#;
    let length = body.len();
    write!(
        conn,
        "HTTP/1.1 {n} Refused\r\nContent-Length: {length}\r\n\r\n{body}"
    )
}
