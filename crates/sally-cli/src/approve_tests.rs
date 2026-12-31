#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::VecDeque;
use std::io::{BufReader, Read};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::client::{Frame, frame_queue, spawn_reader};

/// Runs before a terminal read: frames it sends reach the client's queue at once, behind
/// whatever the reader already queued. `Send`, because `approve()` runs on a worker thread.
type Hook = Box<dyn FnMut(&SyncSender<Frame>) + Send>;

/// What the fake daemon answers one request with: frames to write, then whether to close (its
/// sending side: it still reads, so whatever the client sends after is kept).
type Handler = Box<dyn FnMut(&Value) -> (Vec<Value>, bool) + Send>;

/// How long the fake waits for the client's next request before it gives up and closes the
/// connection. A real request comes within milliseconds; a client that never sends one then fails
/// its test well inside cargo-mutants' 20 s minimum timeout instead of hanging it.
const FAKE_WAIT: Duration = Duration::from_secs(5);

/// How long a test waits for `approve()` to return. Above [`FAKE_WAIT`], so a fake that gives up
/// first fails the test with its own message; below cargo-mutants' 20 s minimum timeout, so a
/// mutant that makes `approve()` hang fails its test instead of timing it out.
const RUN_WAIT: Duration = Duration::from_secs(10);

/// Whether a read ended at [`FAKE_WAIT`] (Linux reports a socket read timeout as `WouldBlock`).
fn timed_out(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// A fake `sallyd` on a Unix socket: one connection, scripted replies, every request kept.
struct Fake {
    path: PathBuf,
    requests: Arc<Mutex<Vec<Value>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Fake {
    fn new(tag: &str, mut handler: Handler) -> Self {
        let path = std::env::temp_dir().join(format!("sp-cli-{tag}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs = Arc::clone(&requests);
        let thread = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(FAKE_WAIT)).unwrap();
            let mut w = s.try_clone().unwrap();
            for l in BufReader::new(s).lines() {
                let l = match l {
                    Ok(l) => l,
                    Err(e) => {
                        // A client that neither sends nor goes fails the test that joins this.
                        assert!(!timed_out(&e), "the client neither sent nor went: {e}");
                        return;
                    }
                };
                let req: Value = serde_json::from_str(&l).unwrap();
                reqs.lock().unwrap().push(req.clone());
                let (frames, close) = handler(&req);
                for f in frames {
                    let _ = writeln!(w, "{f}");
                }
                if close {
                    let _ = w.shutdown(std::net::Shutdown::Write);
                }
            }
        });
        Self {
            path,
            requests,
            thread: Some(thread),
        }
    }

    /// Waits until the client has gone and every request it sent is kept.
    fn join(&mut self) {
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }

    fn decides(&self) -> Vec<Value> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r["method"] == "approvals.decide")
            .map(|r| r["params"].clone())
            .collect()
    }

    fn methods(&self) -> Vec<String> {
        let reqs = self.requests.lock().unwrap();
        reqs.iter()
            .map(|r| r["method"].as_str().unwrap().to_owned())
            .collect()
    }
}

impl Drop for Fake {
    /// A test that never joined the fake still learns how it ended: a fake that gave up on a
    /// client which neither sent nor went fails it. A test already failing does not wait for the
    /// fake (its client may be held by an abandoned worker).
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if std::thread::panicking() {
            return;
        }
        if let Some(t) = self.thread.take()
            && t.join().is_err()
        {
            panic!("the fake daemon failed (see its panic above)");
        }
    }
}

fn ok(req: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": req["id"], "result": result})
}

fn prompt(id: &str) -> Value {
    json!({
        "id": id, "session": "s-1", "call": 3, "digest": format!("d-{id}"), "truncated": false,
        "action": "run [\"ls\"]",
    })
}

fn list(prompts: &[Value], complete: bool) -> Value {
    json!({"prompts": prompts, "complete": complete, "total": prompts.len() + usize::from(!complete)})
}

fn note(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "method": method, "params": params})
}

/// A daemon whose watch lists `first`; every decide is taken, and after `decides` of them the
/// connection closes (so the approver's wait for the next prompt ends).
fn daemon(tag: &str, first: Vec<Value>, decides: usize) -> Fake {
    let mut left = decides;
    Fake::new(
        tag,
        Box::new(move |req| match req["method"].as_str().unwrap() {
            "approvals.watch" => (vec![ok(req, list(&first, true))], false),
            "approvals.decide" => {
                left = left.saturating_sub(1);
                (vec![ok(req, json!({}))], left == 0)
            }
            _ => (vec![], true),
        }),
    )
}

/// A terminal that answers with `lines`, one per read, then reports end of input; `hook` runs
/// before the read it is keyed to (0 = the first).
struct Script {
    lines: VecDeque<String>,
    reads: usize,
    hook: Option<(usize, Hook)>,
    queue: SyncSender<Frame>,
}

impl Read for Script {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some((at, h)) = &mut self.hook
            && *at == self.reads
        {
            h(&self.queue);
        }
        self.reads += 1;
        let Some(l) = self.lines.pop_front() else {
            return Ok(0);
        };
        let n = l.len().min(buf.len());
        buf[..n].copy_from_slice(&l.as_bytes()[..n]);
        Ok(n)
    }
}

struct Run {
    code: u8,
    shown: String,
    err: String,
    flushes: usize,
}

/// A client on `f` whose frame queue the hook can also feed.
fn client(f: &Fake) -> (Client, SyncSender<Frame>) {
    let s = UnixStream::connect(&f.path).unwrap();
    let (tx, rx) = frame_queue();
    spawn_reader(&s, tx.clone()).unwrap();
    (Client::from_parts(s, rx), tx)
}

fn run_with(f: &Fake, lines: &[&str], hook: Option<(usize, Hook)>) -> Run {
    run_bounded(client(f), lines, hook)
}

/// Runs `approve()` with the client `(c, queue)` on a terminal that types `lines`, on a worker
/// thread that owns the client, the terminal and the buffers, and waits at most [`RUN_WAIT`] for
/// it. An `approve()` that hangs (spinning without a read, or waiting on a frame queue whose
/// sender the test still holds) fails the test, and its worker is left behind.
/// `std::thread::scope` cannot bound it: a scope joins its threads before it returns, even while
/// unwinding, so it would hang with them.
fn run_bounded(x: (Client, SyncSender<Frame>), lines: &[&str], hook: Option<(usize, Hook)>) -> Run {
    run_flushing(x, lines, hook, true)
}

/// [`run_bounded`] on a terminal whose typed-ahead input can be discarded (`flush_ok`) or not.
fn run_flushing(
    x: (Client, SyncSender<Frame>),
    lines: &[&str],
    hook: Option<(usize, Hook)>,
    flush_ok: bool,
) -> Run {
    run_sized(x, lines, hook, flush_ok, &[SCREEN_SIZE])
}

/// [`run_flushing`] on a terminal that is `sizes` in turn, one for each time it is asked, and
/// stays at the last.
fn run_sized(
    (mut c, queue): (Client, SyncSender<Frame>),
    lines: &[&str],
    hook: Option<(usize, Hook)>,
    flush_ok: bool,
    sizes: &[Size],
) -> Run {
    let lines: VecDeque<String> = lines.iter().map(|l| format!("{l}\n")).collect();
    let mut sizes: VecDeque<Size> = sizes.iter().copied().collect();
    let (done, result) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let script = Script {
            lines,
            reads: 0,
            hook,
            queue,
        };
        let mut input = BufReader::with_capacity(4096, script);
        let (mut shown, mut err, mut flushes) = (Vec::new(), Vec::new(), 0);
        let mut flush = || {
            flushes += 1;
            if flush_ok {
                Ok(())
            } else {
                Err(std::io::Error::other("tcflush failed"))
            }
        };
        let mut size = || {
            let now = *sizes.front().unwrap();
            if sizes.len() > 1 {
                sizes.pop_front();
            }
            now
        };
        let code = {
            let mut tty = Tty {
                input: &mut input,
                output: &mut shown,
                quiet: &mut || Ok(()),
                flush: &mut flush,
                size: &mut size,
            };
            approve(&mut c, &mut tty, &mut err)
        };
        let _ = done.send(Run {
            code,
            shown: String::from_utf8(shown).unwrap(),
            err: String::from_utf8(err).unwrap(),
            flushes,
        });
    });
    match result.recv_timeout(RUN_WAIT) {
        // Joined, so the client is dropped (its connection shut) before the test goes on.
        Ok(run) => {
            worker.join().unwrap();
            run
        }
        Err(RecvTimeoutError::Timeout) => {
            panic!("approve() neither returned nor failed within RUN_WAIT ({RUN_WAIT:?})")
        }
        Err(RecvTimeoutError::Disconnected) => match worker.join() {
            Err(p) => std::panic::resume_unwind(p),
            Ok(()) => panic!("the approve() worker ended without its result"),
        },
    }
}

#[test]
fn answers_are_whole_words() {
    assert_eq!(parse_answer("approve\n", false), Some(Answer::Approve));
    assert_eq!(parse_answer("  deny ", false), Some(Answer::Deny));
    assert_eq!(parse_answer("deny-all", false), Some(Answer::DenyAll));
    for no in [
        "a",
        "y",
        "yes",
        "approved",
        "Approve",
        "deny all",
        "",
        "approve deny",
    ] {
        assert_eq!(parse_answer(no, false), None, "{no:?}");
    }
    assert_eq!(parse_answer("approve", true), None, "deny only");
    assert_eq!(parse_answer("deny", true), Some(Answer::Deny));
    assert_eq!(parse_answer("deny-all", true), Some(Answer::DenyAll));
}

/// `a` and `y` ask again; input is flushed before every read; the decision names
/// the prompt's id and digest.
#[test]
fn anything_but_an_answer_asks_again() {
    let f = daemon("reask", vec![prompt("p1")], 1);
    let r = run_with(&f, &["a", "y", "approve"], None);
    assert_eq!(r.code, EXIT_FAILED, "the daemon closed after the decision");
    // Shown once, then its start again above each of the two questions asked again.
    assert_eq!(r.shown.matches("approval p1").count(), 3, "{}", r.shown);
    assert_eq!(
        r.shown.matches("the start of its action again").count(),
        2,
        "{}",
        r.shown
    );
    assert_eq!(r.shown.matches("approve, deny or deny-all? ").count(), 3);
    assert_eq!(r.flushes, 3);
    assert_eq!(
        f.decides(),
        [json!({"id": "p1", "decision": "approve", "digest": "d-p1", "full_shown": false})]
    );
}

/// The terminal closing denies the prompt on screen and exits non-zero.
#[test]
fn end_of_input_denies_the_prompt_on_screen() {
    let f = daemon("eof", vec![prompt("p1")], 9);
    let r = run_with(&f, &[], None);
    assert_eq!(r.code, EXIT_REFUSED);
    assert_eq!(
        f.decides(),
        [json!({"id": "p1", "decision": "deny", "digest": "d-p1", "full_shown": false})]
    );
    assert!(r.shown.contains("denied p1"), "{}", r.shown);
}

/// The terminal closing is never told as a deny that was not taken: a refused deny leaves the
/// prompt pending (another approver can still approve it), so it is told as not taken; a deny
/// whose reply never came may have been taken. Either way `sally` exits failed.
#[test]
fn end_of_input_tells_a_deny_that_was_not_taken_as_such() {
    let f = Fake::new(
        "eof-refused",
        Box::new(|req| match req["method"].as_str().unwrap() {
            "approvals.watch" => (vec![ok(req, list(&[prompt("p1")], true))], false),
            "approvals.decide" => {
                let refused = json!({"code": -32000, "message": "Server error",
                                     "data": {"reason": "digest-mismatch"}});
                let e = json!({"jsonrpc": "2.0", "id": req["id"], "error": refused});
                (vec![e], true)
            }
            _ => (vec![], true),
        }),
    );
    let r = run_with(&f, &[], None);
    assert_eq!(f.decides()[0]["decision"], "deny");
    assert!(!r.shown.contains("denied p1"), "{}", r.shown);
    assert!(
        r.shown
            .contains("no terminal input: the deny for p1 was not taken: digest-mismatch\n"),
        "{}",
        r.shown
    );
    assert_eq!(r.code, EXIT_FAILED);
    // The deny is sent and the connection ends before its reply.
    let f = Fake::new(
        "eof-lost",
        Box::new(|req| match req["method"].as_str().unwrap() {
            "approvals.watch" => (vec![ok(req, list(&[prompt("p1")], true))], false),
            _ => (vec![], true),
        }),
    );
    let r = run_with(&f, &[], None);
    assert_eq!(f.decides()[0]["decision"], "deny");
    assert!(!r.shown.contains("denied p1"), "{}", r.shown);
    assert!(
        r.shown.contains(
            "no terminal input: the deny for p1 may have been taken (see the audit log)\n"
        ),
        "{}",
        r.shown
    );
    assert_eq!(r.code, EXIT_FAILED);
}

/// A terminal whose typed-ahead input cannot be discarded is not read: the `approve` it holds
/// could have been typed before the question, so the prompt on screen is denied.
#[test]
fn a_terminal_that_cannot_discard_typed_ahead_input_denies() {
    let f = daemon("noflush", vec![prompt("p1")], 9);
    let r = run_flushing(client(&f), &["approve"], None, false);
    assert_eq!(r.code, EXIT_REFUSED);
    assert_eq!(
        f.decides(),
        [json!({"id": "p1", "decision": "deny", "digest": "d-p1", "full_shown": false})]
    );
    assert!(r.shown.contains("denied p1"), "{}", r.shown);
    assert_eq!(r.flushes, 1);
}

fn queued(frame: &Value) -> Frame {
    Ok((frame.clone(), frame.to_string().len()))
}

/// A line typed while the prompt on screen closed is discarded: never sent for it, never
/// applied to the next prompt.
#[test]
fn a_line_for_a_closed_prompt_is_not_applied_to_the_next() {
    let f = daemon("closed", vec![prompt("p1")], 1);
    let hook: Hook = Box::new(|q| {
        q.send(queued(&note("approval.closed", json!({"id": "p1"}))))
            .unwrap();
        q.send(queued(&note("approval.requested", prompt("p2"))))
            .unwrap();
    });
    let r = run_with(&f, &["approve", "deny"], Some((0, hook)));
    assert_eq!(r.code, EXIT_FAILED, "the daemon closed after the decision");
    assert!(
        r.shown.contains("that prompt closed meanwhile"),
        "{}",
        r.shown
    );
    assert_eq!(
        f.decides(),
        [json!({"id": "p2", "decision": "deny", "digest": "d-p2", "full_shown": false})],
        "nothing for p1; the first line was not p2's"
    );
}

/// The connection ending while a question is shown sends nothing for the line typed,
/// says so in one line, and exits non-zero.
#[test]
fn a_lost_connection_sends_nothing_for_the_line_typed() {
    let f = daemon("lost", vec![prompt("p1")], 9);
    let hook: Hook = Box::new(|q| q.send(Err(Error::Closed)).unwrap());
    let r = run_with(&f, &["approve"], Some((0, hook)));
    assert_eq!(r.code, EXIT_FAILED);
    assert!(f.decides().is_empty(), "{:?}", f.decides());
    assert_eq!(r.err.lines().count(), 1, "{}", r.err);
    assert!(
        r.err.contains("prompts still pending are denied"),
        "{}",
        r.err
    );
}

/// Security re-review LOW1: an answer sent but never replied to may have been taken; the
/// approver says so instead of implying it was not.
#[test]
fn an_answer_lost_before_its_reply_may_have_been_taken() {
    let f = Fake::new(
        "unanswered",
        Box::new(|req| match req["method"].as_str().unwrap() {
            "approvals.watch" => (vec![ok(req, list(&[prompt("p1")], true))], false),
            _ => (vec![], true),
        }),
    );
    let r = run_with(&f, &["approve"], None);
    assert_eq!(r.code, EXIT_FAILED);
    assert_eq!(f.decides().len(), 1);
    assert!(
        r.shown
            .contains("the approve for p1 may have been taken (see the audit log)"),
        "{}",
        r.shown
    );
}

/// Requested and closed prompts leave nothing behind but the one on screen.
#[test]
fn closed_prompts_leave_the_queue_empty() {
    let mut q = Queue::default();
    let mut out = Vec::new();
    q.on_screen = Some("p0".to_owned());
    for i in 0..1000 {
        let id = format!("p{i}");
        q.note(&note("approval.requested", prompt(&id)), &mut out);
        q.note(&note("approval.closed", json!({"id": id})), &mut out);
    }
    assert!(q.seen.is_empty() && q.waiting.is_empty());
    assert!(q.on_screen_closed, "the one on screen is known closed");
}

/// Rust review L3: a cut list is listed again only after something was answered or closed, not
/// in a loop when a new list brings nothing new.
#[test]
fn a_cut_list_is_listed_again_only_after_progress() {
    // The watch lists p1 of a cut list; the deny is not taken (p1 stays pending); the one
    // re-list brings only p1 again. The approver then waits for a note, which ends it once
    // that re-list is kept. A loop would have sent more lists by then.
    let mut f = Fake::new(
        "relist-progress",
        Box::new(move |req| match req["method"].as_str().unwrap() {
            "approvals.watch" => (vec![ok(req, list(&[prompt("p1")], false))], false),
            "approvals.decide" => {
                let refused = json!({"code": -32000, "message": "Server error",
                                     "data": {"reason": "digest-mismatch"}});
                let e = json!({"jsonrpc": "2.0", "id": req["id"], "error": refused});
                (vec![e], false)
            }
            _ => (vec![ok(req, list(&[prompt("p1")], false))], false),
        }),
    );
    let (c, queue) = client(&f);
    let (requests, end) = (Arc::clone(&f.requests), queue.clone());
    let ender = std::thread::spawn(move || {
        for _ in 0..500 {
            let listed = requests
                .lock()
                .unwrap()
                .iter()
                .any(|r| r["method"] == "approvals.list");
            if listed {
                std::thread::sleep(std::time::Duration::from_millis(50));
                let _ = end.send(Err(Error::Closed));
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("never listed again");
    });
    // The worker drops the client before run_bounded returns.
    let r = run_bounded((c, queue), &["deny"], None);
    ender.join().unwrap();
    f.join();
    assert_eq!(r.code, EXIT_FAILED);
    assert!(
        r.shown.contains("not taken: digest-mismatch"),
        "{}",
        r.shown
    );
    assert_eq!(
        f.methods(),
        ["approvals.watch", "approvals.decide", "approvals.list"],
        "listed again once, not in a loop"
    );
}

/// RT-AG-20: a cut prompt shows its full text before the question, and its approval says so.
/// It is the control (return value) of the two deny-only tests below: the same `daemon` and
/// `run_with` with a usable full text offer and send an approve.
#[test]
fn rt_ag_20_a_cut_prompt_shows_its_full_text_first() {
    let mut p = prompt("p1");
    p["truncated"] = json!(true);
    p["full"] = json!("FULL ACTION TEXT");
    let f = daemon("full", vec![p], 1);
    let r = run_with(&f, &["approve"], None);
    let full = r.shown.find("FULL ACTION TEXT").expect("the full text");
    let question = r.shown.find("approve, deny or deny-all? ").unwrap();
    assert!(full < question, "{}", r.shown);
    assert_eq!(f.decides()[0]["full_shown"], json!(true));
    assert_eq!(
        f.decides()[0]["decision"],
        "approve",
        "control: the approve is sent"
    );
}

/// RT-AG-20: a cut prompt whose full text could not be sent can only be denied.
#[test]
fn rt_ag_20_a_prompt_without_its_full_text_can_only_be_denied() {
    let mut p = prompt("p1");
    p["truncated"] = json!(true);
    p["full_unavailable"] = json!(true);
    let f = daemon("deny-only", vec![p], 1);
    let r = run_with(&f, &["approve", "deny"], None);
    assert_eq!(r.shown.matches("deny or deny-all? ").count(), 2);
    assert!(!r.shown.contains("approve, deny"));
    assert_eq!(
        f.decides(),
        [json!({"id": "p1", "decision": "deny", "digest": "d-p1", "full_shown": false})]
    );
}

/// RT-AG-20: a cut prompt can be approved only when its full text came and is clean: one marked
/// unavailable stays deny-only even if a full text came with it, a dirty full text makes it
/// deny-only, and so does one of which the daemon said nothing. Control: return value, by
/// `rt_ag_20_a_cut_prompt_shows_its_full_text_first`.
#[test]
fn rt_ag_20_a_cut_prompt_with_an_unusable_full_text_is_deny_only() {
    for (tag, sent) in [
        ("cut-unav", Some((true, "FULL"))),
        ("cut-dirty", Some((false, "FULL\x1b[2J"))),
        ("cut-unsaid", None),
    ] {
        let mut p = prompt("p1");
        p["truncated"] = json!(true);
        for member in ["full", "full_unavailable"] {
            p.as_object_mut().unwrap().remove(member);
        }
        if let Some((unavailable, full)) = sent {
            p["full"] = json!(full);
            p["full_unavailable"] = json!(unavailable);
        }
        let f = daemon(tag, vec![p], 1);
        let r = run_with(&f, &["approve", "deny"], None);
        assert!(!r.shown.contains("approve, deny"), "{tag}: {}", r.shown);
        assert_eq!(f.decides()[0]["decision"], "deny", "{tag}");
    }
}

/// A flood notification is told, its session id clean.
#[test]
fn a_flood_is_told() {
    let mut q = Queue::default();
    let mut out = Vec::new();
    q.note(
        &note("approval.flood", json!({"session": "s-1\x1b"})),
        &mut out,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "session s-1\\x1b is asking too often: its prompts are denied for now\n"
    );
}

/// RT-AG-03's CLI banner: an `approval.flood` frame the daemon sends reaches the terminal
/// through `approve()` as its one line.
#[test]
fn a_flood_frame_from_the_daemon_is_told_on_the_terminal() {
    let f = Fake::new(
        "flood",
        Box::new(|req| match req["method"].as_str().unwrap() {
            "approvals.watch" => {
                let flood = note("approval.flood", json!({"session": "s-1"}));
                (vec![ok(req, list(&[], true)), flood], true)
            }
            _ => (vec![], true),
        }),
    );
    let r = run_with(&f, &[], None);
    assert_eq!(r.code, EXIT_FAILED, "the daemon closed after the flood");
    assert_eq!(
        r.shown,
        "session s-1 is asking too often: its prompts are denied for now\n"
    );
}

/// The clean-check: prompt text that is not printable ASCII is shown escaped and can only be
/// denied.
#[test]
fn a_dirty_prompt_is_escaped_and_deny_only() {
    let mut p = prompt("p1");
    p["action"] = json!("run [\"\x1b[2J\"]");
    let f = daemon("dirty", vec![p], 1);
    let r = run_with(&f, &["approve", "deny-all"], None);
    assert!(!r.shown.contains('\x1b'));
    assert!(r.shown.contains("\\x1b[2J"), "{}", r.shown);
    // Approve is offered neither at first nor when the question is asked again.
    assert!(!r.shown.contains("approve, deny"), "{}", r.shown);
    assert_eq!(r.shown.matches("deny or deny-all? ").count(), 2);
    assert_eq!(f.decides()[0]["decision"], "deny_all_session");
}

/// A prompt is asked about once however often it arrives; one closed before it is shown
/// is never asked about.
#[test]
fn prompts_are_asked_once_and_never_after_they_close() {
    let f = Fake::new(
        "dedup",
        Box::new(|req| match req["method"].as_str().unwrap() {
            "approvals.watch" => (
                vec![
                    note("approval.requested", prompt("p2")),
                    note("approval.closed", json!({"id": "p1"})),
                    ok(req, list(&[prompt("p1"), prompt("p2")], true)),
                ],
                false,
            ),
            _ => (vec![ok(req, json!({}))], true),
        }),
    );
    let r = run_with(&f, &["deny"], None);
    assert!(!r.shown.contains("approval p1"), "{}", r.shown);
    assert_eq!(r.shown.matches("approval p2").count(), 1);
    assert_eq!(f.methods(), ["approvals.watch", "approvals.decide"]);
}

/// A cut list is listed again once the shown prompts are answered.
#[test]
fn a_cut_list_is_listed_again_when_empty() {
    let f = Fake::new(
        "relist",
        Box::new(|req| match req["method"].as_str().unwrap() {
            "approvals.watch" => (vec![ok(req, list(&[prompt("p1")], false))], false),
            "approvals.list" => (vec![ok(req, list(&[prompt("p2")], true))], false),
            "approvals.decide" if req["params"]["id"] == "p1" => (vec![ok(req, json!({}))], false),
            _ => (vec![ok(req, json!({}))], true),
        }),
    );
    let r = run_with(&f, &["deny", "deny"], None);
    assert_eq!(r.code, EXIT_FAILED);
    assert_eq!(
        f.methods(),
        [
            "approvals.watch",
            "approvals.decide",
            "approvals.list",
            "approvals.decide"
        ]
    );
}

/// Columns and rows of the screen RT-AG-04's padded case is judged on.
const SCREEN: (usize, usize) = (80, 24);
/// [`SCREEN`] as the terminal reports it to `approve()`.
const SCREEN_SIZE: Size = Size {
    columns: 80,
    rows: 24,
};
const APPROVE_QUESTION: &str = "approve, deny or deny-all? ";
const DENY_QUESTION: &str = "deny or deny-all? ";

/// The rows an 80-column terminal shows for `text`, counted here and by no product code: each
/// line wraps every 80 characters, an empty line is one row.
fn screen_rows(text: &str) -> Vec<String> {
    let mut rows = Vec::new();
    for line in text.split('\n') {
        let chars: Vec<char> = line.chars().collect();
        if chars.is_empty() {
            rows.push(String::new());
        }
        for row in chars.chunks(SCREEN.0) {
            rows.push(row.iter().collect());
        }
    }
    rows
}

/// `shown` as a terminal in canonical mode shows it: each answer in `typed` is echoed after the
/// question it answers, with its newline, so the next output starts on a row of its own.
fn echoed(shown: &str, typed: &[&str]) -> String {
    let mut out = String::new();
    let mut rest = shown;
    for answer in typed {
        let Some(at) = rest.find(DENY_QUESTION) else {
            break;
        };
        let end = at + DENY_QUESTION.len();
        out.push_str(&rest[..end]);
        out.push_str(answer);
        out.push('\n');
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// For every question `shown` asks: whether it offers approve, and whether `marker` is in the
/// rows above it on the last screen (the question's own row is the screen's last), the gutter
/// taken off each row: a marker may cross a row's edge.
fn questions(shown: &str, marker: &str) -> Vec<(bool, bool)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = shown.get(from..).and_then(|s| s.find(DENY_QUESTION)) {
        let at = from + at;
        let approvable = shown
            .get(..at + DENY_QUESTION.len())
            .is_some_and(|s| s.ends_with(APPROVE_QUESTION));
        let start = if approvable {
            at + DENY_QUESTION.len() - APPROVE_QUESTION.len()
        } else {
            at
        };
        let rows = screen_rows(shown.get(..start).unwrap_or_default());
        // The last row is the partial one the question is printed on.
        let above = rows.len().saturating_sub(SCREEN.1);
        let last = rows.get(above..rows.len().saturating_sub(1));
        let text: String = last
            .unwrap_or_default()
            .iter()
            .map(|r| r.strip_prefix(GUTTER).unwrap_or(r))
            .collect();
        let seen = text.contains(marker);
        out.push((approvable, seen));
        from = at + DENY_QUESTION.len();
    }
    out
}

/// About 100 KiB of words with no run of one character longer than 16.
fn unrun_padding() -> String {
    let mut s = String::new();
    let mut i = 0u32;
    while s.len() < 100 * 1024 {
        s.push_str(&format!("w{i} "));
        i += 1;
    }
    s
}

/// RT-AG-04, the padded case (#290), as the CLI shows it: a cut prompt whose full text is about
/// 100 KiB keeps its command in the last screen of 80 columns and 24 rows before every question
/// that offers approve, a question asked again included. No page offers it.
#[test]
fn rt_ag_04_a_padded_prompt_keeps_its_command_above_every_question() {
    let marker = "marker-cmd";
    let action = format!("run [\"{marker}\" \"w0 w1 w2\"]");
    let mut plain = prompt("p0");
    plain["action"] = json!(action);
    // Three answers that are not answers: each question asked again must still have the command
    // above it, with every typed line echoed (without the start printed again, the command
    // scrolls off by the third).
    let typed = ["maybe", "maybe", "maybe", "deny"];
    let f = daemon("padded-control", vec![plain], 1);
    let r = run_with(&f, &typed, None);
    let asked = questions(&echoed(&r.shown, &typed), marker);
    assert_eq!(
        asked.len(),
        4,
        "control: asked, then asked again three times"
    );
    for (approvable, seen) in asked {
        assert!(
            approvable && seen,
            "control: the unpadded twin:\n{}",
            r.shown
        );
    }

    let full = format!(
        "run [\"{marker}\" \"{}\" \"tail\"] in \"/workspace/p\"",
        unrun_padding()
    );
    let cut: String = full.chars().take(2000).collect();
    let mut p = prompt("p1");
    p["truncated"] = json!(true);
    p["action"] = json!(format!("{cut}... (+{} bytes)", full.len() - cut.len()));
    p["full"] = json!(full);
    let (typed, pages) = through_the_pages(&p, &typed);
    let f = daemon("padded", vec![p], 1);
    let r = run_with(&f, &typed, None);
    let asked = questions(&echoed(&r.shown, &typed), marker);
    assert_eq!(
        asked.len(),
        pages + 4,
        "every page, then asked, then asked again three times"
    );
    assert_eq!(asked[pages..], [(true, true); 4], "after the last page");
    for (approvable, seen) in asked {
        let tail: String = r
            .shown
            .chars()
            .rev()
            .take(400)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        assert!(
            !approvable || seen,
            "approvable, and the last screen before the question does not hold the command: ...{tail}"
        );
    }
}

/// Enter for every page `p` has on the test's screen, then `typed`; and the number of pages.
fn through_the_pages<'a>(p: &Value, typed: &[&'a str]) -> (Vec<&'a str>, usize) {
    let p: Prompt = serde_json::from_value(p.clone()).unwrap();
    let pages = layout(&p, Some(SCREEN_SIZE)).pages.len();
    assert!(pages > 1, "taller than the screen");
    let enters = std::iter::repeat_n("", pages);
    (enters.chain(typed.iter().copied()).collect(), pages)
}

/// RT-AG-04, the padding before the command, as the CLI shows it: a command at the end of a cut
/// prompt's full text of about 100 KiB is in the last screen of 80 columns and 24 rows before
/// every question that offers approve, a question asked again included. No page offers it.
///
/// Control, in-test (first): the unpadded twin through the same `approve()`.
#[test]
fn rt_ag_04_a_command_after_padding_is_above_every_question() {
    let marker = "marker-cmd";
    let typed = ["maybe", "maybe", "maybe", "deny"];
    let mut plain = prompt("p0");
    plain["action"] = json!(format!("run [\"w0 w1 w2\" \"{marker}\"]"));
    let f = daemon("after-control", vec![plain], 1);
    let r = run_with(&f, &typed, None);
    let asked = questions(&echoed(&r.shown, &typed), marker);
    assert_eq!(asked, [(true, true); 4], "control:\n{}", r.shown);

    let full = format!(
        "run [\"echo\" \"{}\" \"{marker}\"] in \"/workspace/p\"",
        unrun_padding()
    );
    let cut: String = full.chars().take(2000).collect();
    let mut p = prompt("p1");
    p["truncated"] = json!(true);
    p["action"] = json!(format!("{cut}... (+{} bytes)", full.len() - cut.len()));
    p["full"] = json!(full);
    let (typed, pages) = through_the_pages(&p, &typed);
    let f = daemon("after", vec![p], 1);
    let r = run_with(&f, &typed, None);
    let asked = questions(&echoed(&r.shown, &typed), marker);
    let (on_pages, after) = asked.split_at(pages);
    assert!(on_pages.iter().all(|(approvable, _)| !approvable));
    assert_eq!(after, [(true, true); 4], "(approvable, the command above)");
}

/// For every question `shown` asks, the guttered rows above it on the last screen of 80 columns
/// and 24 rows, joined without the gutter.
fn screens(shown: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = shown.get(from..).and_then(|s| s.find(DENY_QUESTION)) {
        let at = from + at;
        let rows = screen_rows(shown.get(..at).unwrap_or_default());
        // The last row is the question's own.
        let above = rows.len().saturating_sub(SCREEN.1);
        out.push(
            rows[above..rows.len() - 1]
                .iter()
                .filter_map(|r| r.strip_prefix(GUTTER))
                .collect(),
        );
        from = at + DENY_QUESTION.len();
    }
    out
}

/// A prompt whose action is cut, with a full text of 60 rows at 80 columns: with its header, its
/// label and its digest, three screens of 24 rows. `marker` is in the full text's middle.
fn three_screens(id: &str, marker: &str) -> (Value, String) {
    let half: String = unrun_padding().chars().take(2_200).collect();
    let full = format!("run [\"echo\" \"{half}\" \"{marker}\" \"{half}\"] in \"/workspace/p\"");
    let mut p = prompt(id);
    p["truncated"] = json!(true);
    p["action"] = json!(full.chars().take(2_000).collect::<String>() + "... (+2500 bytes)");
    p["full"] = json!(full);
    (p, full)
}

/// RT-AG-04, the padding on both sides of the command, as the CLI shows it: an action of three
/// screens is shown in pages, `approve` typed on one of them does not approve, and every row of
/// the action was on a page before approve is offered, the command in its middle included.
///
/// Control, in-test (first): the unpadded twin through the same `approve()` is approvable at once
/// with its command above the question.
#[test]
fn rt_ag_04_a_command_in_the_middle_is_on_a_page_before_approve_is_offered() {
    let marker = "marker-cmd";
    let mut plain = prompt("p0");
    plain["action"] = json!(format!("run [\"echo\" \"{marker}\" \"w0\"]"));
    let f = daemon("middle-control", vec![plain], 1);
    let r = run_with(&f, &["approve"], None);
    let asked = questions(&echoed(&r.shown, &["approve"]), marker);
    assert_eq!(asked, [(true, true)], "control:\n{}", r.shown);
    assert_eq!(f.decides()[0]["decision"], "approve", "control");

    let (p, full) = three_screens("p1", marker);
    let typed = ["approve", "", "", "", "approve"];
    let f = daemon("middle", vec![p], 1);
    let r = run_with(&f, &typed, None);
    let shown = echoed(&r.shown, &typed);
    let asked = questions(&shown, marker);
    let offered: Vec<bool> = asked.iter().map(|(approvable, _)| *approvable).collect();
    assert_eq!(
        offered,
        [false, false, false, false, true],
        "approve is offered after the third page only, the first one shown twice:\n{shown}"
    );
    let seen = screens(&shown);
    assert_eq!(seen[0], seen[1], "the page `approve` was typed on, again");
    assert_eq!(
        seen[1..4].concat(),
        full,
        "every row of the action was on a page"
    );
    assert!(
        !seen[4].contains(marker),
        "the command is off the last screen, so only a page showed it"
    );
    assert_eq!(r.flushes, 5, "typed-ahead input is discarded at every page");
    assert_eq!(
        f.decides(),
        [json!({"id": "p1", "decision": "approve", "digest": "d-p1", "full_shown": true})],
        "one decision, the last answer's"
    );
}

const PAGE_QUESTION: &str = "Enter, deny or deny-all? ";

/// Anything but Enter, `deny` or `deny-all` shows the same page again, and only Enter goes on.
#[test]
fn a_page_goes_on_at_enter_alone() {
    let (p, _) = three_screens("p1", "marker-cmd");
    let f = daemon("page-stays", vec![p], 1);
    let typed = ["approve", "next", "y", "  ", "deny"];
    let r = run_with(&f, &typed, None);
    assert_eq!(r.shown.matches(", rows 1 to 22 of 64, ").count(), 4);
    assert_eq!(r.shown.matches(", rows 23 to 44 of 64, ").count(), 1);
    assert_eq!(r.shown.matches(PAGE_QUESTION).count(), 5, "{}", r.shown);
    assert!(!r.shown.contains(APPROVE_QUESTION), "{}", r.shown);
    assert_eq!(f.decides()[0]["decision"], "deny");
}

/// `deny` and `deny-all` answer on any page, for the prompt on screen.
#[test]
fn a_page_can_be_denied() {
    for (tag, typed, decision) in [
        ("page-deny", &["deny"][..], "deny"),
        ("page-deny-all", &["", "deny-all"], "deny_all_session"),
    ] {
        let (p, _) = three_screens("p1", "marker-cmd");
        let f = daemon(tag, vec![p], 1);
        let r = run_with(&f, typed, None);
        assert_eq!(
            f.decides(),
            [json!({"id": "p1", "decision": decision, "digest": "d-p1", "full_shown": false})],
            "{tag}: {}",
            r.shown
        );
        assert_eq!(r.flushes, typed.len(), "{tag}");
    }
}

/// On a page as at the question: the terminal closing, or typed-ahead input that cannot be
/// discarded, denies the prompt on screen and exits non-zero.
#[test]
fn no_input_on_a_page_denies() {
    for (tag, typed, flush_ok, flushes) in [
        ("page-eof", &[""][..], true, 2),
        ("page-noflush", &["", "", "", "approve"], false, 1),
    ] {
        let (p, _) = three_screens("p1", "marker-cmd");
        let f = daemon(tag, vec![p], 9);
        let r = run_flushing(client(&f), typed, None, flush_ok);
        assert_eq!(r.code, EXIT_REFUSED, "{tag}");
        assert_eq!(f.decides().len(), 1, "{tag}");
        assert_eq!(f.decides()[0]["decision"], "deny", "{tag}");
        assert!(r.shown.contains("denied p1"), "{tag}: {}", r.shown);
        assert_eq!(r.flushes, flushes, "{tag}");
    }
}

/// A terminal that takes `left` screens (each ends with a flush), then fails every write. Its
/// flush fails with the last of them when `at_flush`, and never otherwise, as a file's does not.
struct Failing {
    left: usize,
    at_flush: bool,
}

impl Write for Failing {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::other("the terminal takes nothing"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.left = self.left.saturating_sub(1);
        if self.at_flush && self.left == 0 {
            return Err(std::io::Error::other("the terminal takes nothing"));
        }
        Ok(())
    }
}

/// A screen the terminal did not take was not shown: nothing typed under it is used, and the
/// prompt is denied. Control: the same terminal while it still takes them.
#[test]
fn a_screen_the_terminal_does_not_take_denies() {
    for (tag, left, at_flush, decision, code) in [
        ("write-ok", 9, false, "approve", EXIT_FAILED),
        ("write-first", 0, false, "deny", EXIT_REFUSED),
        ("write-page", 2, false, "deny", EXIT_REFUSED),
        ("write-question", 3, false, "deny", EXIT_REFUSED),
        ("flush-first", 1, true, "deny", EXIT_REFUSED),
        ("flush-page", 3, true, "deny", EXIT_REFUSED),
    ] {
        let (p, _) = three_screens("p1", "marker-cmd");
        let f = daemon(tag, vec![p], 1);
        let (mut c, _queue) = client(&f);
        let mut input = std::io::Cursor::new("\n\n\napprove\n");
        let (mut output, mut err) = (Failing { left, at_flush }, Vec::new());
        let (mut flush, mut size) = (|| Ok(()), || SCREEN_SIZE);
        let mut tty = Tty {
            input: &mut input,
            output: &mut output,
            quiet: &mut || Ok(()),
            flush: &mut flush,
            size: &mut size,
        };
        assert_eq!(approve(&mut c, &mut tty, &mut err), code, "{tag}");
        assert_eq!(f.decides().len(), 1, "{tag}");
        assert_eq!(f.decides()[0]["decision"], decision, "{tag}");
        drop(c);
    }
}

/// A prompt is denied on a terminal that cannot turn echo and the signal keys off: it is not drawn
/// there, and the `approve` that is there is not read.
#[test]
fn a_prompt_is_denied_on_a_terminal_that_cannot_be_quiet() {
    let f = daemon("not-quiet", vec![prompt("p1")], 1);
    let (mut c, _queue) = client(&f);
    let mut input = std::io::Cursor::new("approve\n");
    let (mut output, mut err) = (Vec::new(), Vec::new());
    let mut tty = Tty {
        input: &mut input,
        output: &mut output,
        quiet: &mut || Err(std::io::Error::other("tcsetattr failed")),
        flush: &mut || Ok(()),
        size: &mut || SCREEN_SIZE,
    };
    assert_eq!(approve(&mut c, &mut tty, &mut err), EXIT_REFUSED);
    assert_eq!(input.position(), 0);
    assert_eq!(f.decides().len(), 1);
    assert_eq!(f.decides()[0]["decision"], "deny");
    let shown = String::from_utf8(output).unwrap();
    let why = "the terminal: tcsetattr failed; what was typed or pasted may reach the shell";
    assert_eq!(shown, format!("\n{why}\n\nno terminal input: denied p1\n"));
}

/// The steps of a drawing, in their order, and which of them are left out behind one that fails: a
/// failed write still puts the settings back, and any failure is told.
#[test]
fn a_drawing_goes_quiet_first_and_always_comes_back() {
    let all = &["quiet", "write", "flush"][..];
    for (fails, want) in [
        ("none", all),
        ("quiet", &all[..1]),
        ("write", all),
        ("flush", all),
    ] {
        let steps = RefCell::new(Vec::new());
        let step = |name: &'static str| {
            steps.borrow_mut().push(name);
            if name == fails {
                return Err(std::io::Error::other(name));
            }
            Ok(())
        };
        let mut tty = Tty {
            input: &mut std::io::empty(),
            output: &mut Vec::new(),
            quiet: &mut || step("quiet"),
            flush: &mut || step("flush"),
            size: &mut || SCREEN_SIZE,
        };
        let drawn = tty.draw(|_| step("write"));
        let told = drawn.err().map_or("none".to_owned(), |e| e.to_string());
        assert_eq!(told, fails);
        assert_eq!(steps.take(), want, "{fails}");
    }
}

/// A terminal to ask on has echo, the echo of a newline and the signal keys off from `quiet` to
/// `flush` and nothing else changed; then it has the settings that it had, whatever they were. What
/// was typed meanwhile is gone. A panic in between puts them back too.
#[test]
fn a_real_terminal_is_quiet_until_the_flush() {
    use rustix::termios::{OptionalActions, tcgetattr, tcsetattr};
    let off = LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ISIG;
    for changed in [
        LocalModes::empty(),
        LocalModes::ECHO,
        LocalModes::ECHONL,
        LocalModes::ISIG,
    ] {
        let (mut controller, terminal) = crate::secrets::tests::pty();
        let mut had = tcgetattr(&terminal).unwrap();
        had.local_modes.toggle(changed);
        tcsetattr(&terminal, OptionalActions::Now, &had).unwrap();
        let modes = || tcgetattr(&terminal).unwrap().local_modes;
        let waits = || rustix::io::ioctl_fionread(&terminal).unwrap();
        asking(&terminal, |t| {
            // The second one changes nothing, and what the first one read is what comes back.
            for _ in 0..2 {
                (t.quiet)().unwrap();
                assert_eq!(modes(), had.local_modes - off, "{changed:?}");
            }
            // More than the line buffer holds, and a line behind it.
            let early = format!("{}early\n", "\n".repeat(4095));
            controller.write_all(early.as_bytes()).unwrap();
            let end = std::time::Instant::now() + RUN_WAIT;
            while waits() < 4095 {
                assert!(std::time::Instant::now() < end, "nothing was typed");
            }
            (t.flush)().unwrap();
            assert_eq!(modes(), had.local_modes, "{changed:?}");
            // Long enough for what waited behind the buffer to come after, if it were still there.
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(waits(), 0, "{changed:?}");
        })
        .unwrap();
        let panicked = std::panic::catch_unwind(|| {
            asking(&terminal, |t| {
                (t.quiet)().unwrap();
                assert_eq!(modes(), had.local_modes - off);
                panic!("while it is drawn");
            })
        });
        assert!(panicked.is_err());
        assert_eq!(modes(), had.local_modes, "{changed:?}");
    }
}

/// A terminal that is gone by the end of the drawing cannot be set back, and `flush` says so:
/// nothing is read then.
#[test]
fn a_terminal_that_cannot_be_set_back_is_an_error() {
    let (controller, terminal) = crate::secrets::tests::pty();
    asking(&terminal, |t| {
        (t.quiet)().unwrap();
        drop(controller);
        assert!((t.flush)().is_err());
    })
    .unwrap();
}

/// A prompt that closes while one of its pages is on screen is told so, and what was typed is
/// used for no prompt.
#[test]
fn a_prompt_that_closes_on_a_page_is_left() {
    let (p, _) = three_screens("p1", "marker-cmd");
    let f = daemon("page-closed", vec![p], 1);
    let hook: Hook = Box::new(|q| {
        q.send(queued(&note("approval.closed", json!({"id": "p1"}))))
            .unwrap();
        q.send(queued(&note("approval.requested", prompt("p2"))))
            .unwrap();
    });
    let r = run_with(&f, &["", "deny", "deny"], Some((1, hook)));
    assert_eq!(r.shown.matches(PAGE_QUESTION).count(), 2, "{}", r.shown);
    assert!(
        r.shown.contains("that prompt closed meanwhile"),
        "{}",
        r.shown
    );
    assert_eq!(
        f.decides(),
        [json!({"id": "p2", "decision": "deny", "digest": "d-p2", "full_shown": false})]
    );
}

/// How many pages of `shown` say that their first row is `from`.
fn pages_from(shown: &str, from: usize) -> usize {
    shown.matches(&format!(", rows {from} to ")).count()
}

/// A terminal whose size changed since the last screen starts again at page one, laid out for its
/// new size, from a later page and from the question alike.
#[test]
fn a_changed_size_starts_again_at_the_first_page() {
    let small = Size {
        columns: 60,
        rows: 24,
    };
    // Pages one and two at 80 columns, then 60: page one again. Two answers are left for it.
    let (p, _) = three_screens("p1", "marker-cmd");
    let f = daemon("resize-page", vec![p], 1);
    let sizes = [SCREEN_SIZE, SCREEN_SIZE, small];
    let r = run_sized(client(&f), &["", "", "approve", "deny"], None, true, &sizes);
    assert_eq!(pages_from(&r.shown, 1), 3, "{}", r.shown);
    assert_eq!(pages_from(&r.shown, 23), 1, "{}", r.shown);
    assert!(!r.shown.contains(APPROVE_QUESTION), "{}", r.shown);
    let last = r.shown.rsplit(PAGE_QUESTION).nth(1).unwrap();
    assert!(
        last.lines()
            .filter(|l| l.starts_with(GUTTER))
            .all(|l| l.len() < 60),
        "laid out for 60 columns: {last}"
    );
    assert_eq!(f.decides()[0]["decision"], "deny");
    // After the last page, the size of the question's own screen: the question is not reached.
    let (p, _) = three_screens("p1", "marker-cmd");
    let f = daemon("resize-last", vec![p], 1);
    let sizes = [SCREEN_SIZE, SCREEN_SIZE, SCREEN_SIZE, small];
    let r = run_sized(
        client(&f),
        &["", "", "", "approve", "deny"],
        None,
        true,
        &sizes,
    );
    assert!(!r.shown.contains(APPROVE_QUESTION), "{}", r.shown);
    assert_eq!(f.decides()[0]["decision"], "deny");
    // Asked, not answered, then narrower: a prompt that fitted has pages now.
    let mut fits = prompt("p1");
    fits["action"] = json!(unrun_padding().chars().take(1_400).collect::<String>());
    let f = daemon("resize-asked", vec![fits], 1);
    let r = run_sized(
        client(&f),
        &["maybe", "approve", "deny"],
        None,
        true,
        &[SCREEN_SIZE, small],
    );
    assert_eq!(r.shown.matches(APPROVE_QUESTION).count(), 1, "{}", r.shown);
    assert_eq!(pages_from(&r.shown, 1), 2, "{}", r.shown);
    assert_eq!(f.decides()[0]["decision"], "deny");
}

/// An `approve` typed at a question whose terminal has changed its size since is not taken: the
/// prompt starts again, laid out for the new size, and says why. `deny` is taken as it is.
#[test]
fn an_approve_on_a_changed_size_starts_again() {
    let small = Size {
        columns: 80,
        rows: 12,
    };
    let mut fits = prompt("p1");
    fits["action"] = json!(unrun_padding().chars().take(1_400).collect::<String>());
    for (tag, typed, starts) in [
        ("resize-approve", &["approve", "deny"][..], 1),
        ("resize-deny", &["deny"], 0),
    ] {
        let f = daemon(tag, vec![fits.clone()], 1);
        let sizes = [SCREEN_SIZE, small];
        let r = run_sized(client(&f), typed, None, true, &sizes);
        assert_eq!(r.shown.matches(APPROVE_QUESTION).count(), 1, "{tag}");
        assert_eq!(pages_from(&r.shown, 1), starts, "{tag}: {}", r.shown);
        let told = "the terminal's size changed: shown again from the start\n";
        assert_eq!(r.shown.matches(told).count(), starts, "{tag}");
        assert_eq!(
            f.decides(),
            [json!({"id": "p1", "decision": "deny", "digest": "d-p1", "full_shown": false})],
            "{tag}"
        );
    }
}

/// A prompt that could only be denied on one screen stays so on the next.
#[test]
fn a_changed_size_does_not_offer_approve_again() {
    let f = daemon("resize-deny-only", vec![prompt("p1")], 1);
    let narrow = Size {
        columns: 39,
        rows: 24,
    };
    let r = run_sized(
        client(&f),
        &["approve", "approve", "deny"],
        None,
        true,
        &[narrow, SCREEN_SIZE],
    );
    assert!(!r.shown.contains(APPROVE_QUESTION), "{}", r.shown);
    assert_eq!(f.decides()[0]["decision"], "deny");
}

/// A long prompt that can only be denied has its pages too, and then offers no approve.
#[test]
fn a_deny_only_prompt_is_shown_in_pages() {
    let (mut p, _) = three_screens("p1", "marker-cmd");
    p["full_unavailable"] = json!(true);
    let (typed, pages) = through_the_pages(&p, &["approve", "deny"]);
    let f = daemon("page-deny-only", vec![p], 1);
    let r = run_with(&f, &typed, None);
    assert_eq!(r.shown.matches(PAGE_QUESTION).count(), pages, "{}", r.shown);
    assert_eq!(r.shown.matches(DENY_QUESTION).count(), pages + 2);
    assert!(!r.shown.contains(APPROVE_QUESTION), "{}", r.shown);
    assert_eq!(f.decides()[0]["decision"], "deny");
}

/// Reads what the terminal shows from `controller` until it holds `count` questions; panics
/// after [`RUN_WAIT`], also when the terminal shows nothing more.
fn shown_until_questions(
    controller: &mut std::fs::File,
    shown: &mut Vec<u8>,
    count: usize,
) -> String {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let start = std::time::Instant::now();
    let mut chunk = [0_u8; 1024];
    loop {
        let text = String::from_utf8_lossy(shown).into_owned();
        if text.matches(APPROVE_QUESTION).count() >= count {
            return text;
        }
        let left = Timespec::try_from(RUN_WAIT.saturating_sub(start.elapsed())).unwrap();
        let ready = poll(&mut [PollFd::new(&*controller, PollFlags::IN)], Some(&left)).unwrap();
        assert!(ready > 0, "no question {count}: {text}");
        let n = controller.read(&mut chunk).unwrap();
        assert!(n > 0, "the terminal closed: {text}");
        shown.extend_from_slice(&chunk[..n]);
    }
}

/// On a real terminal (a pty), input typed ahead of a question is never its answer:
/// `on_terminal` discards the terminal's input before each read. Two prompts;
/// `deny` answers the first, and an `approve` typed in the same write waits in the terminal
/// until the second is asked. Without the discard the second prompt is approved; with it, the
/// terminal's hang-up denies it. The first `deny` is typed once the signal keys are on again, so
/// behind that question's own flush. The pty is in canonical mode, where a read returns
/// at most one line, so this does not guard the one-byte reads. It shows that something discards;
/// that the last discard before the read does is shown by `tests/quiet.rs` and
/// `a_real_terminal_is_quiet_until_the_flush`.
#[test]
fn on_a_real_terminal_input_typed_ahead_of_a_question_is_discarded() {
    let mut f = daemon("pty", vec![prompt("p1"), prompt("p2")], 2);
    let (mut controller, terminal) = crate::secrets::tests::pty();
    let size = rustix::termios::Winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    rustix::termios::tcsetwinsize(&terminal, size).unwrap();
    let (mut c, queue) = client(&f);
    drop(queue);
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || {
        let mut err = Vec::new();
        let code = on_terminal(&terminal, &mut c, &mut err);
        let _ = done.send((code, String::from_utf8(err).unwrap()));
    });
    let mut shown = Vec::new();
    shown_until_questions(&mut controller, &mut shown, 1);
    // The read waits behind the question's flush, which turns the signal keys on again: type then.
    let end = std::time::Instant::now() + RUN_WAIT;
    let modes = || rustix::termios::tcgetattr(&controller).unwrap().local_modes;
    while !modes().contains(LocalModes::ISIG) {
        assert!(std::time::Instant::now() < end, "the answer is not read");
        std::thread::sleep(Duration::from_millis(5));
    }
    controller.write_all(b"deny\napprove\n").unwrap();
    let text = shown_until_questions(&mut controller, &mut shown, 2);
    assert!(text.contains("deny: p1"), "{text}");
    // Long enough for a typed-ahead `approve` to be read and sent, if it were not discarded.
    std::thread::sleep(Duration::from_millis(300));
    drop(controller);
    let (code, err) = result.recv_timeout(RUN_WAIT).expect("on_terminal returned");
    f.join();
    assert_eq!(
        f.decides(),
        [
            json!({"id": "p1", "decision": "deny", "digest": "d-p1", "full_shown": false}),
            json!({"id": "p2", "decision": "deny", "digest": "d-p2", "full_shown": false}),
        ]
    );
    assert_eq!(code, EXIT_REFUSED, "{err}");
}
