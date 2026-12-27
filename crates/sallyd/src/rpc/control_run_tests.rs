//! A connection that created a session with a harness: what it is sent, what it is served
//! meanwhile, and what it is again after.

use sally_core::model::hash::Digest;
use sally_proto::Stream;

use super::drive::{TWO, driven};
use super::engine::{create, stored, with_harness};
use super::*;
use crate::hf::testkit::gguf;
use crate::sandbox::{HarnessEnd, HarnessExit};
use crate::session::StopReason;
use crate::session::run::Client;
use crate::tools::shell::Chunk;

/// The harness's end that `ended` tells of.
const DONE: HarnessEnd = HarnessEnd {
    reason: HarnessExit::Done,
    cut: false,
};

fn text(stream: Stream, text: &str) -> Chunk {
    Chunk {
        stream,
        text: text.to_owned(),
    }
}

/// A fixture whose starts list their session, and a model in its library.
fn fixture(tag: &str) -> (Fx, (Digest, Digest)) {
    let f = fx(tag);
    let m = stored(&f, &gguf("harness"));
    f.fake.live.lock().unwrap().push((info("s-new"), None));
    (f, m)
}

/// The session's side of the client of the last start.
fn session_side(f: &Fx) -> Client {
    let start = f.fake.models.lock().unwrap().pop().unwrap();
    start.harness.unwrap().client
}

/// A connection that has created a session with a harness, and the session's side.
async fn running(f: &Fx, m: &(Digest, Digest)) -> (Wire, Client) {
    let mut w = f.connect_storing();
    let p = with_harness(m, json!({"task": "t"}));
    let r = w.call("sessions.create", p).await;
    assert_eq!(r["result"]["id"], "s-new", "{r}");
    (w, session_side(f))
}

/// `client`'s session ended for `reason`, its harness as `harness`, with `answer` for its stops.
fn ends(client: Client, reason: StopReason, harness: HarnessEnd, answer: StopOutcome) {
    drop(client.output);
    let reply = client.end.ending(reason, harness).unwrap();
    reply.send(answer).unwrap();
}

/// The create's reply comes first, though the harness wrote and ended before it; then the text of
/// each stream, named as the harness's, and one end, last. The connection is then plain again.
#[tokio::test]
async fn a_harnesss_text_follows_the_creates_reply_and_its_end_the_text() {
    let (f, m) = fixture("run-order");
    let held = Arc::new(tokio::sync::Notify::new());
    *f.fake.held.lock().unwrap() = Some(Arc::clone(&held));
    let mut w = f.connect_storing();
    let p = with_harness(&m, json!({"task": "t"}));
    w.send("sessions.create", p).await;
    eventually(|| !f.fake.models.lock().unwrap().is_empty()).await;
    let client = session_side(&f);
    for (stream, t) in [(Stream::Stdout, "a\n"), (Stream::Stderr, "b")] {
        client.output.send(text(stream, t)).await.unwrap();
    }
    ends(client, StopReason::HarnessExit, DONE, StopOutcome::Stopped);
    held.notify_one();
    let r = w.frame().await.unwrap();
    assert_eq!(r["result"]["id"], "s-new", "{r}");
    let output = |stream: &str, text: &str| {
        json!({"jsonrpc": "2.0", "method": "session.output", "params":
            {"id": "s-new", "source": "harness", "stream": stream, "text": text}})
    };
    assert_eq!(w.frame().await, Some(output("stdout", "a\n")));
    assert_eq!(w.frame().await, Some(output("stderr", "b")));
    let end = json!({"jsonrpc": "2.0", "method": "session.ended", "params":
        {"id": "s-new", "reason": "harness-exit", "harness": "done", "closed": true,
         "output_cut": false}});
    assert_eq!(w.frame().await, Some(end));
    *f.fake.held.lock().unwrap() = None;
    let r = w.call("sessions.list", json!({})).await;
    assert_eq!(r["result"]["sessions"][0]["id"], "s-new", "{r}");
    // Another run on the same connection.
    let p = with_harness(&m, json!({"task": "t"}));
    let r = w.call("sessions.create", p).await;
    assert_eq!(r["result"]["id"], "s-new", "{r}");
}

/// A session that a stop could not end is told as not closed, and a harness whose output was cut
/// as that.
#[tokio::test]
async fn an_end_that_is_not_confirmed_is_told_as_that() {
    let (f, m) = fixture("run-unclosed");
    let (mut w, client) = running(&f, &m).await;
    let harness = HarnessEnd {
        reason: HarnessExit::Unknown,
        cut: true,
    };
    let answer = StopOutcome::Failed("a container".to_owned());
    ends(client, StopReason::ModelLost, harness, answer);
    let end = w.frame().await.unwrap();
    assert_eq!(
        end["params"],
        json!({"id": "s-new", "reason": "model-lost", "harness": "unknown", "closed": false,
            "output_cut": true})
    );
}

/// While the harness runs its connection is served the stop of its own session and nothing else,
/// not even that of another; each refusal is recorded, none has an effect, and the run goes on.
/// Control: the same stop of the other session from another connection.
#[tokio::test]
async fn a_connection_with_a_running_harness_may_only_stop_it() {
    let (f, m) = fixture("run-only-stop");
    f.fake.live.lock().unwrap().push((info("s-2"), None));
    let (mut w, client) = running(&f, &m).await;
    let digest = "a".repeat(64);
    let refused = [
        ("sessions.stop", json!({"id": "s-2"})),
        ("sessions.list", json!({})),
        ("sessions.create", create(&m, "any", "")),
        ("sessions.attach", json!({"id": "s-new", "argv": ["sh"]})),
        ("sessions.input", json!({"id": "s-new", "data": "x"})),
        ("sessions.chat", json!({"id": "s-new", "prompt": "x"})),
        ("sessions.drive", json!({"id": "s-2"})),
        ("approvals.watch", json!({})),
        ("approvals.list", json!({})),
        (
            "approvals.decide",
            json!({"id": "a-1", "decision": "approve", "digest": "ab"}),
        ),
        ("models.remove", json!({ "digest": digest })),
    ];
    for (method, params) in refused {
        let r = w.call(method, params).await;
        assert_eq!(reason(&r), "running", "{method}: {r}");
        assert_eq!(f.sink.last("session.refuse")["method"], method);
    }
    assert!(f.fake.stopped.lock().unwrap().is_empty());
    assert_eq!(f.fake.started.lock().unwrap().len(), 1);
    client
        .output
        .send(text(Stream::Stdout, "still"))
        .await
        .unwrap();
    assert_eq!(w.frame().await.unwrap()["params"]["text"], "still");
    let r = w.call("sessions.stop", json!({"id": "s-new"})).await;
    assert_eq!(r["result"]["id"], "s-new", "{r}");
    let r = f
        .connect()
        .call("sessions.stop", json!({"id": "s-2"}))
        .await;
    assert_eq!(r["result"]["id"], "s-2", "control: {r}");
    assert_eq!(*f.fake.stopped.lock().unwrap(), ["s-new", "s-2"]);
}

/// What a sandbox writes never shares a connection with a watch of an approver, nor with a driver:
/// a create with a harness on such a connection is refused before anything of it is looked at, also
/// one that would be refused for its manifest. Control: a create without the harness is started
/// there.
#[tokio::test]
async fn no_harness_is_started_from_a_watching_or_a_driving_connection() {
    let (f, m) = fixture("run-watching");
    let _seat = driven(&f, "s-driven", TWO);
    for (first, params, why) in [
        ("approvals.watch", json!({}), "harness-watching"),
        ("sessions.drive", json!({"id": "s-driven"}), "driver-seat"),
    ] {
        let mut w = f.connect_storing();
        let r = w.call(first, params).await;
        assert!(r.get("result").is_some(), "{r}");
        let whole = with_harness(&m, json!({"task": "t"}));
        let mut broken = whole.clone();
        broken["manifest"] = json!("no manifest");
        for p in [whole, broken] {
            let r = w.call("sessions.create", p).await;
            assert_eq!(reason(&r), why, "{r}");
        }
        assert!(f.fake.models.lock().unwrap().is_empty(), "{why}");
        let r = w.call("sessions.create", create(&m, "any", "")).await;
        assert_eq!(r["result"]["id"], "s-new", "control: {r}");
        f.fake.models.lock().unwrap().clear();
    }
}

/// A session whose supervisor is gone without a word has no end to tell: the connection closes, and
/// the session bound to it is stopped.
#[tokio::test]
async fn a_run_nobody_can_say_the_end_of_closes_its_connection() {
    let (f, m) = fixture("run-lost");
    let (w, client) = running(&f, &m).await;
    drop(client);
    w.ended().await;
    eventually(|| !f.fake.disconnected.lock().unwrap().is_empty()).await;
    assert_eq!(*f.fake.disconnected.lock().unwrap(), ["s-new"]);
}

/// A client that takes nothing for the time of one write is disconnected and its session stopped;
/// before that the session is left alone.
#[tokio::test]
async fn a_client_that_reads_nothing_is_left_and_its_session_stopped() {
    let (f, m) = fixture("run-unread");
    let (w, client) = running(&f, &m).await;
    // The model was hashed on a thread, whose time is the clock's.
    tokio::time::pause();
    let harness = tokio::spawn(async move {
        let most = "x".repeat(sally_proto::MAX_OUTPUT_CHUNK);
        while client
            .output
            .send(text(Stream::Stdout, &most))
            .await
            .is_ok()
        {}
    });
    let limit = crate::rpc::agent::WRITE_TIMEOUT;
    tokio::time::sleep(limit - Duration::from_secs(1)).await;
    assert!(!harness.is_finished());
    assert!(f.fake.disconnected.lock().unwrap().is_empty());
    eventually(|| !f.fake.disconnected.lock().unwrap().is_empty()).await;
    assert_eq!(*f.fake.disconnected.lock().unwrap(), ["s-new"]);
    harness.await.unwrap();
    drop(w);
}
