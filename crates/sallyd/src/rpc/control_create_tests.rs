//! A create and its connection: a client that leaves before the reply ends the start, and what
//! the control log then says; a start that failed names its session; a create beside another
//! session.

use std::sync::atomic::Ordering::SeqCst;

use super::*;
use crate::sandbox::EngineKind;

/// The params of a create, bound to its connection or not.
fn params(bound: bool) -> Value {
    if bound {
        json!({"manifest": MANIFEST, "lifetime": "connection"})
    } else {
        json!({"manifest": MANIFEST})
    }
}

/// Beside another session, only a create that is to be recorded is refused for it, and before its
/// other refusals. Control: with no other session the same create is refused for its missing model.
#[tokio::test]
async fn only_a_create_that_is_recorded_is_refused_beside_another_session() {
    let recorded = json!({"manifest": format!("{MANIFEST}audit:\n  record: conversation\n")});
    let f = fx("create-beside");
    let mut w = f.connect();
    let r = w.call("sessions.create", recorded.clone()).await;
    assert_eq!(reason(&r), "recording-needs-model");

    f.fake.others.store(true, SeqCst);
    let r = w.call("sessions.create", recorded).await;
    assert_eq!(reason(&r), "recording-not-alone");
    assert_eq!(
        f.sink.last("session.refuse")["reason"],
        "recording-not-alone"
    );
    let r = w.call("sessions.create", params(false)).await;
    assert_eq!(r["result"]["id"], "s-new", "{r}");
}

/// The signal of the one start `f` saw, once it began.
async fn started(f: &Fx) -> ClientLeft {
    eventually(|| f.fake.lefts.lock().unwrap().len() == 1).await;
    f.fake.lefts.lock().unwrap()[0].clone()
}

/// Sends a create whose start answers `answer` (`None`: its session) once its client left, then
/// half-closes the connection; the connection closes with no reply.
async fn leave(f: &Fx, bound: bool, answer: Option<StartError>) {
    *f.fake.start_err.lock().unwrap() = answer;
    f.fake.until_left.store(true, SeqCst);
    let mut w = f.connect();
    w.send("sessions.create", params(bound)).await;
    let left = started(f).await;
    assert_eq!(left.at(), None, "told before the client left");
    w.w.shutdown().await.unwrap();
    w.ended().await;
    assert!(left.at().is_some());
}

/// The client leaves while its session starts, bound or not: the start is told, waited for, and
/// the session's log says how it ended, so the control log says nothing more.
#[tokio::test]
async fn a_client_that_leaves_ends_the_start() {
    for bound in [true, false] {
        let f = fx(&format!("left-{bound}"));
        let stop = StopOutcome::Stopped;
        let id = "s-8".to_owned();
        leave(&f, bound, Some(StartError::Left { id, stop })).await;
        assert_eq!(f.events(), ["rpc.request"]);
    }
}

/// As above, but the session's stop failed: `session.refuse`, as for a bound session's.
#[tokio::test]
async fn a_failed_stop_of_a_left_start_is_recorded() {
    for bound in [true, false] {
        let f = fx(&format!("left-unstopped-{bound}"));
        let stop = StopOutcome::Failed("not \x1b gone".into());
        let id = "s-8".to_owned();
        leave(&f, bound, Some(StartError::Left { id, stop })).await;
        assert_eq!(f.events(), ["rpc.request", "session.refuse"]);
        assert_eq!(
            f.sink.last("session.refuse"),
            json!({"id": "s-8", "reason": "stop-failed", "cause": "disconnect",
                   "detail": "not \\x1b gone"})
        );
    }
}

/// The client left before anything was launched: one refusal says so, and names the session if
/// one was minted.
#[tokio::test]
async fn a_client_that_leaves_before_the_launch_is_one_refusal() {
    for id in [None, Some("s-8")] {
        let f = fx(&format!("left-early-{}", id.is_some()));
        let unwanted = StartError::Unwanted {
            id: id.map(str::to_owned),
        };
        let detail = unwanted.to_string();
        leave(&f, false, Some(unwanted)).await;
        assert_eq!(f.events(), ["rpc.request", "session.refuse"]);
        let mut want = json!({"method": "sessions.create", "reason": "start-failed",
            "cause": "disconnect", "detail": detail, "client": client()});
        if let Some(id) = id {
            want["id"] = json!(id);
        }
        assert_eq!(f.sink.last("session.refuse"), want);
    }
}

/// The start succeeds although its client left: nobody was given the session's id, so it is
/// stopped, `disconnect`, bound or not.
#[tokio::test]
async fn a_session_started_for_a_client_that_left_is_stopped() {
    for bound in [true, false] {
        let f = fx(&format!("left-started-{bound}"));
        f.fake.live.lock().unwrap().push((info("s-new"), None));
        leave(&f, bound, None).await;
        eventually(|| !f.fake.disconnected.lock().unwrap().is_empty()).await;
        assert_eq!(*f.fake.disconnected.lock().unwrap(), ["s-new"]);
    }
}

/// A reply that cannot be written ends its session too. The client sent another request behind
/// its create, which hides its end from the start (the known limit).
#[tokio::test]
async fn a_session_whose_reply_cannot_be_written_is_stopped() {
    let f = fx("left-unanswered");
    f.fake.live.lock().unwrap().push((info("s-new"), None));
    let held = Arc::new(tokio::sync::Notify::new());
    *f.fake.held.lock().unwrap() = Some(Arc::clone(&held));
    let mut w = f.connect();
    w.send("sessions.create", params(false)).await;
    w.send("sessions.list", json!({})).await;
    let left = started(&f).await;
    let Wire { r, w, task, .. } = w;
    drop((r, w));
    held.notify_one();
    task.await.unwrap();
    assert_eq!(left.at(), None);
    eventually(|| !f.fake.disconnected.lock().unwrap().is_empty()).await;
    assert_eq!(*f.fake.disconnected.lock().unwrap(), ["s-new"]);
}

/// A create that is dropped, as a shutdown drops it, tells its start nothing: that session's end
/// is the shutdown's.
#[tokio::test]
async fn a_dropped_create_tells_its_start_nothing() {
    let f = fx("left-dropped");
    f.fake.until_left.store(true, SeqCst);
    let mut w = f.connect();
    w.send("sessions.create", params(true)).await;
    let left = started(&f).await;
    w.task.abort();
    assert!((&mut w.task).await.unwrap_err().is_cancelled());
    assert_eq!(left.at(), None);
    assert!(f.fake.disconnected.lock().unwrap().is_empty());
}

/// An engine on the card that never got ready names the card and its driver as a possible cause:
/// such an engine ends by itself when it cannot use the card. One on the processor does not.
#[test]
fn an_engine_on_the_card_that_never_got_ready_names_the_card() {
    let said = |kind| {
        let loss = crate::llm::engine::Loss::Gone;
        let id = "s-8".to_owned();
        StartError::Engine { id, kind, loss }.to_string()
    };
    let plain = "the model's engine did not get ready: the engine has ended";
    assert_eq!(said(EngineKind::Processor), plain);
    assert_eq!(
        said(EngineKind::Card),
        format!("{plain}; the graphics card or its driver may be the cause")
    );
}

/// Every failure after the session's id was minted names it to the control log; the client still
/// there is told `start-failed`.
#[tokio::test]
async fn a_start_that_failed_with_its_session_names_it() {
    let io = || std::io::Error::other("no room");
    let id = || "s-8".to_owned();
    let loss = crate::llm::engine::Loss::Deadline;
    for (n, e) in [
        StartError::Exited {
            id: id(),
            source: io(),
        },
        StartError::Socket {
            id: id(),
            source: io(),
        },
        StartError::Engine {
            id: id(),
            kind: EngineKind::Card,
            loss,
        },
        StartError::ModelSocket {
            id: id(),
            source: io(),
        },
        StartError::Output {
            id: id(),
            source: crate::session::taking::NotTaken::Twice,
        },
        StartError::Stopped { id: id() },
    ]
    .into_iter()
    .enumerate()
    {
        let detail = e.to_string();
        let f = fx(&format!("start-named-{n}"));
        *f.fake.start_err.lock().unwrap() = Some(e);
        let r = f.connect().call("sessions.create", params(false)).await;
        assert_eq!(reason(&r), "start-failed", "{detail}");
        assert_eq!(r["error"]["data"]["detail"], json!(detail));
        assert_eq!(f.events(), ["rpc.request", "session.refuse"]);
        assert_eq!(
            f.sink.last("session.refuse"),
            json!({"method": "sessions.create", "id": "s-8", "reason": "start-failed",
                   "detail": detail, "client": client()})
        );
    }
}
