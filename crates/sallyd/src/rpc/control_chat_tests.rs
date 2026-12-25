//! `sessions.chat` over the control socket: the reply's text, then the call's reply; what a
//! chatting connection may ask; and each way a chat ends early.

use sally_proto::MAX_REPLY_CHUNK;
use tokio::sync::mpsc;

use super::line_mode::{attach, lined, until_reply};
use super::*;
use crate::llm::server::{Llm, StreamItem};
use crate::rpc::testkit::{Mode, event, llm_of};
use crate::tools::ops::Ops;

/// A session with a model, as the control socket sees it.
pub(super) struct Session {
    /// Its log.
    sink: Arc<Sink>,
    pub(super) model: Arc<FakeModel>,
    llm: Arc<Llm<Arc<FakeModel>>>,
    ops: Ops,
}

/// Adds live session `id` with a model and line mode.
pub(super) fn modelled(f: &Fx, id: &str) -> Session {
    let (_, _, ops) = lined(f, id, Mode::Deaf);
    let (sink, record) = recorder(id);
    let model = Arc::<FakeModel>::default();
    let llm = llm_of(&model, record.clone());
    let crash = crate::daemon::crash::CrashReporter::channel().0;
    let host = HostChat::build(Arc::clone(&llm), record, ops.clone(), crash);
    f.fake.chats.lock().unwrap().insert(id.to_owned(), host);
    Session {
        sink,
        model,
        llm,
        ops,
    }
}

pub(super) fn chat(id: &str) -> Value {
    json!({"id": id, "prompt": "a private question"})
}

/// The text of `notes`, each a `session.reply` of session `s-1`.
fn texts(notes: &[Value]) -> Vec<&str> {
    notes
        .iter()
        .map(|n| {
            assert_eq!(n["method"], "session.reply");
            assert_eq!(n["params"]["id"], "s-1");
            n["params"]["text"].as_str().unwrap()
        })
        .collect()
}

async fn send(tx: &mpsc::Sender<StreamItem>, items: impl IntoIterator<Item = StreamItem>) {
    for item in items {
        tx.send(item).await.unwrap();
    }
}

/// The text comes as notifications, escaped, then the reply with how it ended and the counts. The
/// control log has the request with the prompt's size, the session's log the chat; no entry has
/// the prompt or the reply.
#[tokio::test]
async fn a_chat_streams_its_text_then_replies() {
    let f = fx("chat-whole");
    let s = modelled(&f, "s-1");
    let tx = s.model.streams();
    let usage = json!({"choices": [], "usage": {"prompt_tokens": 9, "completion_tokens": 2}});
    let items = [
        event("hel\u{1b}", None),
        event("lo", Some("stop")),
        StreamItem::Event(usage),
        StreamItem::End,
    ];
    send(&tx, items).await;
    let mut w = f.connect();
    w.send("sessions.chat", chat("s-1")).await;
    let (notes, reply) = until_reply(&mut w, 1).await;
    assert_eq!(texts(&notes), ["hel\\x1b", "lo"]);
    assert_eq!(
        reply["result"],
        json!({"finish": "stop", "prompt_tokens": 9, "completion_tokens": 2})
    );
    assert_eq!(f.events(), ["rpc.request"]);
    assert_eq!(
        f.sink.last("rpc.request"),
        json!({"socket": "control", "method": "sessions.chat", "client": client(),
               "id": "s-1", "bytes": 18})
    );
    assert_eq!(s.sink.events(), ["llm.request", "llm.response"]);
    for row in f.rows().iter().chain(&s.sink.rows()) {
        assert!(!row.debug.contains("private question"), "{row:?}");
        assert!(!row.debug.contains("hel"), "{row:?}");
    }
    // The connection is served as before, another chat included.
    let r = w.call("sessions.list", json!({})).await;
    assert!(r.get("result").is_some(), "{r}");
    let tx = s.model.streams();
    send(&tx, [event("", Some("tool_calls")), StreamItem::End]).await;
    let r = w.call("sessions.chat", chat("s-1")).await;
    assert_eq!(r["result"], json!({"finish": "tool_calls"}));
}

/// While its chat runs a connection is served nothing else, each refusal an entry; the chat goes
/// on, and its reply comes under its own id.
#[tokio::test]
async fn a_chatting_connection_is_served_nothing_else() {
    let f = fx("chat-only");
    let s = modelled(&f, "s-1");
    let tx = s.model.streams();
    let mut w = f.connect();
    w.send("sessions.chat", chat("s-1")).await;
    s.model.asked(1).await;
    for (method, params, named) in [
        ("sessions.list", json!({}), None),
        ("approvals.watch", json!({}), None),
        ("sessions.chat", chat("s-1"), Some("s-1")),
        ("sessions.attach", attach("s-1", &["sh"]), Some("s-1")),
        (
            "sessions.input",
            json!({"id": "s-1", "data": "x"}),
            Some("s-1"),
        ),
        ("sessions.stop", json!({"id": "s-1"}), Some("s-1")),
        ("approvals.list", json!({}), None),
        (
            "approvals.decide",
            json!({"id": "a-1", "decision": "approve", "digest": "ab"}),
            None,
        ),
    ] {
        let r = w.call(method, params).await;
        assert_eq!(reason(&r), "chatting", "{method}: {r}");
        assert_eq!(
            f.sink.last("session.refuse"),
            json!({"method": method, "id": named, "reason": "chatting", "client": client()})
        );
    }
    send(&tx, [event("on", Some("length")), StreamItem::End]).await;
    let (notes, reply) = until_reply(&mut w, 1).await;
    assert_eq!(texts(&notes), ["on"]);
    assert_eq!(reply["result"], json!({"finish": "length"}));
    assert!(f.fake.stopped.lock().unwrap().is_empty());
    assert_eq!(s.sink.events(), ["llm.request", "llm.response"]);
}

/// A chat that may not start is refused with its reason, in the control log only, and the model is
/// asked nothing.
#[tokio::test]
async fn a_chat_that_may_not_start_is_refused() {
    let f = fx("chat-refused");
    let s = modelled(&f, "s-1");
    let (own, _, _) = lined(&f, "s-2", Mode::Deaf);
    let refused = |r: &Value, id: &str, why: &str| {
        assert_eq!(r["error"]["code"], json!(REFUSED));
        assert_eq!(reason(r), why);
        assert_eq!(
            f.sink.last("session.refuse"),
            json!({"method": "sessions.chat", "id": id, "reason": why, "client": client()})
        );
    };
    let mut w = f.connect();
    let r = w.call("sessions.chat", chat("s-9")).await;
    refused(&r, "s-9", "unknown-session");
    let r = w.call("sessions.chat", chat("s-2")).await;
    refused(&r, "s-2", "no-model");
    // Whether its model is served yet or not. One that stops says that first.
    f.fake
        .harnessed
        .lock()
        .unwrap()
        .extend(["s-1", "s-2", "s-3"].map(str::to_owned));
    for id in ["s-1", "s-2"] {
        let r = w.call("sessions.chat", chat(id)).await;
        refused(&r, id, "has-harness");
    }
    let (_, _, stopping) = lined(&f, "s-3", Mode::Deaf);
    stopping.close();
    let r = w.call("sessions.chat", chat("s-3")).await;
    refused(&r, "s-3", "session-stopping");
    f.fake.harnessed.lock().unwrap().clear();
    assert!(own.events().is_empty() && s.sink.events().is_empty());

    let mut watching = f.connect();
    watching.call("approvals.watch", json!({})).await;
    let r = watching.call("sessions.chat", chat("s-1")).await;
    refused(&r, "s-1", "chat-watching");
    let mut attached = f.connect();
    attached
        .send("sessions.attach", attach("s-2", &["sh"]))
        .await;
    let r = attached.call("sessions.chat", chat("s-1")).await;
    refused(&r, "s-1", "attached");

    // Another connection's chat of the session runs.
    let mut other = f.connect();
    other.send("sessions.chat", chat("s-1")).await;
    s.model.asked(1).await;
    let r = w.call("sessions.chat", chat("s-1")).await;
    refused(&r, "s-1", "chat-running");
    assert_eq!(s.sink.events(), ["llm.request"]);

    s.ops.close();
    let r = w.call("sessions.chat", chat("s-1")).await;
    refused(&r, "s-1", "session-stopping");
    assert_eq!(s.model.seen.lock().unwrap().len(), 1);
}

/// A reply that is cut is an error with the reason, after the text that came; the session's log
/// has the end, the control log nothing more.
#[tokio::test]
async fn a_cut_reply_is_an_error() {
    let f = fx("chat-cut");
    let s = modelled(&f, "s-1");
    let tx = s.model.streams();
    send(&tx, [event("part", None), StreamItem::Cut("model-lost")]).await;
    let mut w = f.connect();
    w.send("sessions.chat", chat("s-1")).await;
    let (notes, reply) = until_reply(&mut w, 1).await;
    assert_eq!(texts(&notes), ["part"]);
    assert_eq!(reply["error"]["code"], json!(REFUSED));
    assert_eq!(reason(&reply), "model-lost");
    assert!(reply.get("result").is_none());
    assert_eq!(f.events(), ["rpc.request"]);
    assert_eq!(s.sink.last("llm.response")["reason"], json!("model-lost"));
}

/// The stop of the model's server ends a chat for its client; before the model was asked, the
/// refusal is the control log's.
#[tokio::test]
async fn the_stop_of_the_session_ends_a_chat() {
    let f = fx("chat-stop");
    let s = modelled(&f, "s-1");
    let mut w = f.connect();
    w.send("sessions.chat", chat("s-1")).await;
    s.model.asked(1).await;
    Server::stop(&*s.llm);
    let (_, reply) = until_reply(&mut w, 1).await;
    assert_eq!(reason(&reply), "session-stop");
    assert_eq!(s.sink.events(), ["llm.request", "llm.response"]);
    assert_eq!(f.events(), ["rpc.request"]);
    let r = w.call("sessions.chat", chat("s-1")).await;
    assert_eq!(reason(&r), "session-stop");
    assert_eq!(f.events(), ["rpc.request", "rpc.request", "session.refuse"]);
    assert_eq!(s.sink.events().len(), 2);
}

/// A chat whose `llm.request` cannot be written asks nothing, and its connection is closed with no
/// reply.
#[tokio::test]
async fn an_unwritten_chat_entry_closes_with_no_reply() {
    let f = fx("chat-unwritten");
    let s = modelled(&f, "s-1");
    s.sink.set_failing(true);
    let mut w = f.connect();
    w.send("sessions.chat", chat("s-1")).await;
    w.ended().await;
    assert!(s.model.seen.lock().unwrap().is_empty());
}

/// A chat whose task panicked tells its client nothing: its connection is closed with no reply.
#[tokio::test]
async fn a_chat_that_panicked_closes_with_no_reply() {
    let f = fx("chat-panic");
    let s = modelled(&f, "s-1");
    let model = Arc::clone(&s.model);
    let poisoned = std::thread::spawn(move || {
        let _held = model.next.lock().unwrap();
        panic!("poisons the answer");
    });
    assert!(poisoned.join().is_err());
    let mut w = f.connect();
    w.send("sessions.chat", chat("s-1")).await;
    w.ended().await;
    assert_eq!(s.sink.events(), ["llm.request"]);
    assert_eq!(s.ops.in_flight(), 0);
}

/// A client that closes its side ends the chat, and its connection ends only once the chat's last
/// entry is written; `sallyd`'s stop does the same.
#[tokio::test]
async fn the_end_of_the_connection_ends_the_chat() {
    for stop in [false, true] {
        let f = fx(if stop { "chat-down" } else { "chat-left" });
        let s = modelled(&f, "s-1");
        let _tx = s.model.streams();
        let mut w = f.connect();
        w.send("sessions.chat", chat("s-1")).await;
        s.model.asked(1).await;
        if stop {
            Server::stop(&*f.control);
        } else {
            w.w.shutdown().await.unwrap();
        }
        let task = &mut w.task;
        tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
        assert_eq!(s.sink.events(), ["llm.request", "llm.response"]);
        assert_eq!(s.sink.last("llm.response")["peer_gone"], json!(true));
        assert_eq!(s.ops.in_flight(), 0);
    }
}

/// A connection's future that is dropped ends its chat too.
#[tokio::test]
async fn a_dropped_connection_ends_the_chat() {
    let f = fx("chat-dropped");
    let s = modelled(&f, "s-1");
    let mut w = f.connect();
    w.send("sessions.chat", chat("s-1")).await;
    s.model.asked(1).await;
    w.task.abort();
    tokio::time::timeout(WAIT, s.ops.idle()).await.unwrap();
    assert_eq!(s.sink.last("llm.response")["peer_gone"], json!(true));
}

/// A client that stops reading is a client that left, once a write has stalled for its bound.
#[tokio::test(start_paused = true)]
async fn a_client_that_stops_reading_ends_the_chat() {
    let f = fx("chat-stalled");
    let s = modelled(&f, "s-1");
    let tx = s.model.streams();
    let feed = tokio::spawn(async move {
        let text = "x".repeat(MAX_REPLY_CHUNK);
        while tx.send(event(&text, None)).await.is_ok() {}
    });
    // Room for one frame's start only.
    let (mut client, server) = tokio::io::duplex(1024);
    let task = tokio::spawn(Arc::clone(&f.control).serve_stream(server, PEER));
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": "sessions.chat", "params": chat("s-1")});
    let begun = tokio::time::Instant::now();
    client.write_all(&line(&req)).await.unwrap();
    let ended = tokio::time::timeout(WRITE_TIMEOUT * 2, task).await;
    ended.expect("the connection goes on").unwrap();
    assert!(begun.elapsed() >= WRITE_TIMEOUT);
    assert_eq!(s.sink.last("llm.response")["peer_gone"], json!(true));
    joined(feed).await;
    drop(client);
}
