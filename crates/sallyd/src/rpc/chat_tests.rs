//! The host's chats of one session: what is admitted, one at a time, and what a stop, a panic and
//! the end of one leave.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use sally_proto::MAX_PROMPT_BYTES;
use serde_json::json;

use super::*;
use crate::daemon::crash::CrashReceiver;
use crate::llm::server::StreamItem;
use crate::rpc::testkit::{FakeModel, Sink, WAIT, event, llm_of, recorder};

const CLIENT: Client = Client { uid: 1000, pid: 7 };

struct Fx {
    host: Arc<HostChat<Arc<FakeModel>>>,
    model: Arc<FakeModel>,
    sink: Arc<Sink>,
    ops: Ops,
    crashes: CrashReceiver,
}

/// A session's door for the host. The recorder it is built with is the session's own, not marked.
fn fx() -> Fx {
    let model = Arc::<FakeModel>::default();
    let (sink, record) = recorder("s-1");
    let (crash, crashes) = CrashReporter::channel();
    let ops = Ops::new();
    let llm = llm_of(&model, record.clone());
    Fx {
        host: HostChat::build(llm, record, ops.clone(), crash),
        model,
        sink,
        ops,
        crashes,
    }
}

/// The end of `run`, its text read meanwhile; `None` if its task panicked.
async fn end(mut run: Chatting) -> Option<HostEnd> {
    let all = async {
        while run.texts.recv().await.is_some() {}
        run.done.await.ok()
    };
    tokio::time::timeout(WAIT, all)
        .await
        .expect("the chat never ended")
}

#[test]
fn a_chat_is_admitted_with_a_prompt_within_its_bounds() {
    let admit = |id: &str, prompt: &str| {
        ChatCall::admit(ChatParams {
            id: id.into(),
            prompt: prompt.into(),
        })
    };
    let most = "x".repeat(MAX_PROMPT_BYTES);
    for prompt in ["x", "two\nlines", most.as_str()] {
        let c = admit("s-1", prompt).unwrap();
        assert_eq!((c.id.as_str(), c.prompt.as_str()), ("s-1", prompt));
    }
    // The bound is in bytes: this one has fewer characters than the most.
    let wide = "\u{e9}".repeat(MAX_PROMPT_BYTES / 2) + "x";
    let over = "x".repeat(MAX_PROMPT_BYTES + 1);
    for (id, prompt) in [
        ("s-1", ""),
        ("s-1", over.as_str()),
        ("s-1", wide.as_str()),
        ("s-1", "a\0b"),
        ("../s-1", "x"),
        ("", "x"),
    ] {
        let no = admit(id, prompt).unwrap_err();
        assert_eq!(no, NotAdmitted::InvalidParams, "{id:?}, {}", prompt.len());
    }
}

/// The door says what it is and shows nothing it holds.
#[tokio::test]
async fn the_doors_debug_form_is_its_name() {
    assert_eq!(format!("{:?}", fx().host), "HostChat { .. }");
}

/// RT-INF-10: a second chat is refused while one runs, and the place is free once the first one's
/// end was read. The chat is an operation of the session for as long. Control: in-test, first, the
/// first chat reaches the backend.
#[tokio::test]
async fn rt_inf_10_one_host_chat_at_a_time_each_an_operation_of_the_session() {
    let f = fx();
    let seen = f.sink.effects(&f.ops);
    let tx = f.model.streams();
    let run = f.host.start("hi".into(), CLIENT).unwrap();
    f.model.asked(1).await;
    assert_eq!((f.ops.in_flight(), f.ops.in_effect()), (1, 1));
    let no = f.host.start("again".into(), CLIENT).unwrap_err();
    assert_eq!((no, no.reason()), (NotChatting::Running, "chat-running"));
    tx.send(event("a", Some("stop"))).await.unwrap();
    tx.send(StreamItem::End).await.unwrap();
    assert!(matches!(end(run).await, Some(HostEnd::Whole(_))));
    assert_eq!(f.ops.in_flight(), 0);
    // While an entry of it is written it only waits, which holds no container.
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen.iter().all(|(_, effect)| *effect == 0), "{seen:?}");
    let next = f.host.start("again".into(), CLIENT);
    assert!(next.is_ok(), "{next:?}");
    f.model.asked(2).await;
}

/// The host's entries are the driver's, though the session's recorder is not marked so, and each
/// names the client.
#[tokio::test]
async fn the_entries_are_the_drivers() {
    let f = fx();
    let tx = f.model.streams();
    tx.send(event("a", Some("stop"))).await.unwrap();
    tx.send(StreamItem::End).await.unwrap();
    end(f.host.start("hi".into(), CLIENT).unwrap()).await;
    assert_eq!(f.sink.events(), ["llm.request", "llm.response"]);
    for row in f.sink.rows() {
        assert_eq!(row.args["driven"], json!(true));
        assert_eq!(row.args["client"], json!({"uid": 1000, "pid": 7}));
    }
    assert!(f.sink.rows()[0].debug.contains("Driver"));
}

/// Once the session's stop began no chat starts, and the refusal leaves the place free.
#[tokio::test]
async fn no_chat_starts_once_the_stop_began() {
    let f = fx();
    f.ops.close();
    for _ in 0..2 {
        let no = f.host.start("hi".into(), CLIENT).unwrap_err();
        assert_eq!(
            (no, no.reason()),
            (NotChatting::Stopping, "session-stopping")
        );
    }
    assert!(f.sink.events().is_empty());
}

/// A chat whose client let go of it ends with its entry, and is no operation any more; one let go
/// of before it began writes none.
#[tokio::test]
async fn a_chat_let_go_of_ends() {
    let f = fx();
    let run = f.host.start("hi".into(), CLIENT).unwrap();
    f.model.asked(1).await;
    drop(run);
    let idle = tokio::time::timeout(WAIT, f.ops.idle()).await;
    idle.expect("the chat still runs");
    assert_eq!(f.sink.events(), ["llm.request", "llm.response"]);
    assert_eq!(f.sink.last("llm.response")["peer_gone"], json!(true));
    drop(f.host.start("hi".into(), CLIENT).unwrap());
    let idle = tokio::time::timeout(WAIT, f.ops.idle()).await;
    idle.expect("the chat still runs");
    assert_eq!(f.sink.events().len(), 2);
    assert!(f.host.start("hi".into(), CLIENT).is_ok());
}

/// A panic in a chat is the session's crash; its client is told nothing, and the operation and
/// the place are let go.
#[tokio::test]
async fn a_panic_in_a_chat_is_reported() {
    let mut f = fx();
    let model = Arc::clone(&f.model);
    let poisoned = std::thread::spawn(move || {
        let _held = model.next.lock().unwrap();
        panic!("poisons the answer");
    });
    assert!(poisoned.join().is_err());
    let run = f.host.start("hi".into(), CLIENT).unwrap();
    assert_eq!(end(run).await, None);
    let crash = f.crashes.try_recv().expect("no crash was reported");
    assert_eq!(crash.task, "sessions.chat");
    assert_eq!(f.ops.in_flight(), 0);
    assert!(f.host.start("hi".into(), CLIENT).is_ok());
}
