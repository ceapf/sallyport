#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::time::Duration;

use sally_proto::{Attached, KillReason};
use serde_json::json;

use super::*;
use crate::rpc::testkit::{FakeExec, Mode, Sink, WAIT, joined, recorder};

struct Fx {
    line: Arc<Line<Arc<FakeExec>>>,
    fake: Arc<FakeExec>,
    sink: Arc<Sink>,
    ops: Ops,
    crashes: std::sync::Mutex<crate::daemon::crash::CrashReceiver>,
}

fn fx(mode: Mode) -> Fx {
    let (sink, record) = recorder("s1");
    let fake = FakeExec::new(mode);
    let ops = Ops::new();
    let (crash, crashes) = CrashReporter::channel();
    let line = Line::build(LineParts {
        exec: Arc::clone(&fake),
        record,
        ops: ops.clone(),
        crash,
        cwd: "/workspace/p".into(),
    });
    Fx {
        line,
        fake,
        sink,
        ops,
        crashes: std::sync::Mutex::new(crashes),
    }
}

const CLIENT: Client = Client { uid: 1000, pid: 7 };

async fn start(f: &Fx, argv: &[&str]) -> Result<Running, NotStarted> {
    let claim = f.line.claim().expect("free");
    let argv = argv.iter().map(|s| (*s).to_owned()).collect();
    f.line.start(claim, argv, "/w".into(), CLIENT).await
}

async fn end(r: Running) -> Option<Ended> {
    tokio::time::timeout(Duration::from_secs(10), r.done)
        .await
        .expect("the command did not end")
        .ok()
        .flatten()
}

/// `sandbox.exec` (the user's) before the command, `sandbox.exec_result`
/// (sallyd's) after it, numbered per session; never the output.
#[tokio::test]
async fn an_attach_is_audited_before_and_after_and_numbered() {
    let f = fx(Mode::Exit(3));
    let mut r = start(&f, &["sh", "-c", "x"]).await.unwrap();
    assert_eq!(r.output.recv().await.unwrap().text, "hi\n");
    assert_eq!(
        end(r).await,
        Some(Ended::Reply(Attached::Exited { exit_code: 3 }))
    );
    let rows = f.sink.rows();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].event, "sandbox.exec");
    assert_eq!(rows[0].decision.as_deref(), Some("allow"));
    assert!(rows[0].debug.contains("User"), "{}", rows[0].debug);
    assert_eq!(
        rows[0].args,
        json!({"exec": 1, "argv": ["sh", "-c", "x"], "cwd": "/w",
               "client": {"uid": 1000, "pid": 7}})
    );
    assert_eq!(rows[1].event, "sandbox.exec_result");
    assert!(rows[1].debug.contains("Sallyd"), "{}", rows[1].debug);
    assert_eq!(
        rows[1].args,
        json!({"exec": 1, "exit_code": 3, "stdin_bytes": 0, "stdout_bytes": 3, "stderr_bytes": 0})
    );
    assert_eq!(f.fake.seen.lock().unwrap()[0].1, "/w");
    let r = start(&f, &["true"]).await.unwrap();
    end(r).await;
    assert_eq!(f.sink.last("sandbox.exec")["exec"], 2);
    assert_eq!(f.sink.last("sandbox.exec_result")["exec"], 2);
}

/// One attach per session at a time; the claim is freed when the command's
/// task ends, after its result entry.
#[tokio::test]
async fn one_attach_per_session_at_a_time() {
    let f = fx(Mode::Deaf);
    let r = start(&f, &["sh"]).await.unwrap();
    assert!(f.line.claim().is_none(), "attach-busy while one runs");
    drop(r.disconnect);
    tokio::time::timeout(Duration::from_secs(10), r.done)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.sink.events().last().unwrap(), "sandbox.exec_result");
    assert!(f.line.claim().is_some(), "free once the command ended");
    // A claim not used frees the session too.
    let c = f.line.claim().unwrap();
    assert!(f.line.claim().is_none());
    drop(c);
    assert!(f.line.claim().is_some());
}

/// The attach is an operation of the session from before `sandbox.exec` to
/// after `sandbox.exec_result`, so the stop's drain waits for its result.
#[tokio::test]
async fn the_command_is_an_operation_until_its_result_is_written() {
    let f = fx(Mode::Deaf);
    let seen = f.sink.effects(&f.ops);
    assert_eq!(f.ops.in_flight(), 0);
    let r = start(&f, &["sh"]).await.unwrap();
    assert_eq!((f.ops.in_flight(), f.ops.in_effect()), (1, 1));
    r.disconnect.send_replace(true);
    assert_eq!(
        end(r).await,
        Some(Ended::Reply(Attached::Killed {
            killed: KillReason::Disconnect
        }))
    );
    assert_eq!(f.ops.in_flight(), 0);
    assert_eq!(f.sink.last("sandbox.exec_result")["killed"], "disconnect");
    // While either entry is written it only waits, which holds no container.
    let waits = |event: &str| (event.to_owned(), 0);
    let both = [waits("sandbox.exec"), waits("sandbox.exec_result")];
    assert_eq!(*seen.lock().unwrap(), both);
}

/// RT-AG-15 (a panic is a `session.crash`): a command that panics ends its operation only once
/// the panic is reported, so the session's stop, which waits for the operation, finds the crash
/// in the very poll that its wait ends in. No result entry is written and the claim is free.
/// Control first: before the panic the operation is in flight and nothing is reported.
#[tokio::test]
async fn a_panicked_commands_operation_ends_after_its_report() {
    let f = fx(Mode::Panic);
    let r = start(&f, &["sh"]).await.unwrap();
    assert_eq!(f.ops.in_flight(), 1, "control");
    assert!(f.crashes.lock().unwrap().try_recv().is_err(), "control");
    let (ops, mut crashes) = (f.ops.clone(), f.crashes.into_inner().unwrap());
    let stop = tokio::spawn(async move { (ops.drained(WAIT).await, crashes.try_recv()) });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    f.fake.release.notify_one();
    let (left, crash) = joined(stop).await;
    let crash = crash.expect("reported before the operation ended");
    assert_eq!(left, 0);
    assert_eq!(
        (crash.task, crash.payload.as_str()),
        ("sandbox.exec", "the command panics")
    );
    assert_eq!(end(r).await, None);
    assert_eq!(f.sink.events(), ["sandbox.exec"]);
    assert!(f.line.claim().is_some(), "the claim went with the command");
}

/// Once the stop began nothing starts and nothing is written.
#[tokio::test]
async fn nothing_starts_once_the_session_is_stopping() {
    let f = fx(Mode::Exit(0));
    f.ops.close();
    assert!(f.line.stopping());
    assert_eq!(start(&f, &["sh"]).await.unwrap_err(), NotStarted::Stopping);
    assert!(f.sink.rows().is_empty());
    assert!(f.fake.seen.lock().unwrap().is_empty());
    assert!(f.line.claim().is_some(), "the claim went with the refusal");
}

/// No `sandbox.exec`, no command; the operation ends with the refusal.
#[tokio::test]
async fn an_unwritable_exec_entry_runs_nothing() {
    let f = fx(Mode::Exit(0));
    f.sink.set_failing(true);
    assert_eq!(start(&f, &["sh"]).await.unwrap_err(), NotStarted::Unaudited);
    assert!(f.fake.seen.lock().unwrap().is_empty());
    assert_eq!(f.ops.in_flight(), 0);
}

/// A result that cannot be written gets no reply.
#[tokio::test]
async fn an_unwritable_result_entry_has_no_reply() {
    let f = fx(Mode::Exit(0));
    f.sink
        .fail_from
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let r = start(&f, &["sh"]).await.unwrap();
    assert_eq!(end(r).await, None);
    assert_eq!(f.sink.events(), ["sandbox.exec"]);
    assert_eq!(f.ops.in_flight(), 0);
}

/// Input reaches the command in order, each acknowledged after it was written.
#[tokio::test]
async fn inputs_reach_the_command_in_order() {
    let f = fx(Mode::Echo);
    let mut r = start(&f, &["cat"]).await.unwrap();
    for (data, eof) in [("ab", false), ("c\n", true)] {
        let (done, ack) = oneshot::channel();
        r.input
            .send(Input {
                data: data.as_bytes().to_vec(),
                eof,
                done,
            })
            .await
            .unwrap();
        assert!(ack.await.unwrap());
        assert_eq!(r.output.recv().await.unwrap().text, data);
    }
    end(r).await;
    assert_eq!(f.sink.last("sandbox.exec_result")["stdin_bytes"], 4);
}

/// The shell tool's default directory, and its check of an asked one.
#[test]
fn the_directory_is_the_shell_tools() {
    let f = fx(Mode::Exit(0));
    assert_eq!(f.line.cwd(None), Ok("/workspace/p".into()));
    assert_eq!(f.line.cwd(Some("//w/./a/")), Ok("/w/a".into()));
    for bad in ["w", "/a/../b", "/a\u{1}"] {
        assert_eq!(f.line.cwd(Some(bad)), Err(args::BAD), "{bad:?}");
    }
}
