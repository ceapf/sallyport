//! A chat from the host: the same request as over `llm.sock`, its entries marked, its text
//! escaped, and each way it can end.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use super::*;
use crate::approvals::Client;
use crate::llm::body;
use crate::llm::server::{BURST, BackendError, StreamItem};
use crate::rpc::listen::Server as _;
use crate::rpc::testkit::{FakeModel, Sink, WAIT, event, joined, llm_of, llm_with, recorder};

const CLIENT: Client = Client { uid: 1000, pid: 7 };

struct Fx {
    llm: Arc<Llm<Arc<FakeModel>>>,
    fake: Arc<FakeModel>,
    sink: Arc<Sink>,
    door: Door,
}

fn fx() -> Fx {
    let fake = Arc::<FakeModel>::default();
    let (sink, record) = recorder("sess-a");
    Fx {
        llm: llm_of(&fake, record.clone()),
        fake,
        sink,
        door: Door::host(record.driven(), CLIENT),
    }
}

impl Fx {
    /// The next chat is answered with a stream, which the sender feeds.
    fn streams(&self) -> mpsc::Sender<StreamItem> {
        self.fake.streams()
    }

    /// A chat with `prompt`, its text read into the answer as it comes.
    async fn chat(&self, prompt: &str) -> (HostEnd, Vec<String>) {
        let (out, mut texts) = mpsc::channel(1);
        let read = async {
            let mut all = Vec::new();
            while let Some(t) = texts.recv().await {
                all.push(t);
            }
            all
        };
        let asked = self.llm.host_chat(&self.door, prompt, out);
        tokio::time::timeout(WAIT, async { tokio::join!(asked, read) })
            .await
            .expect("the chat never ended")
    }

    /// Waits until the chat's second entry is written.
    async fn recorded(&self) {
        let written = async {
            while self.sink.events().len() < 2 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let written = tokio::time::timeout(WAIT, written).await;
        written.expect("no llm.response");
    }

    /// The chat in a task of its own, and what reads its text.
    fn begin(&self) -> (tokio::task::JoinHandle<HostEnd>, mpsc::Receiver<String>) {
        let (out, texts) = mpsc::channel(1);
        let (llm, door) = (Arc::clone(&self.llm), self.door.clone());
        let task = tokio::spawn(async move { llm.host_chat(&door, "hi", out).await });
        (task, texts)
    }
}

fn whole(finish: Finish) -> HostEnd {
    HostEnd::Whole(Chatted {
        finish,
        prompt_tokens: None,
        completion_tokens: None,
        reasoning_bytes: None,
    })
}

/// What the backend left out of a reply is in its entry, of a whole one, of a cut one, and of a
/// chat that ends before its reply begins; the host of a whole one is told. Control: a reply that
/// nothing was left out of has neither.
#[tokio::test]
async fn reasoning_that_was_left_out_is_told() {
    #[derive(Debug, PartialEq)]
    enum How {
        Whole,
        Cut,
        StoppedBefore,
        LeftBefore,
    }
    for (left, how) in [
        (0, How::Whole),
        (5, How::Whole),
        (5, How::Cut),
        (5, How::StoppedBefore),
        (5, How::LeftBefore),
    ] {
        let f = fx();
        let begun = matches!(how, How::Whole | How::Cut).then(|| f.streams());
        let (task, texts) = f.begin();
        f.fake.asked(1).await;
        f.fake.seen.lock().unwrap()[0].left_out.add(left);
        let told = (left > 0).then_some(5);
        let mut texts = Some(texts);
        match how {
            How::Whole => {
                let tx = begun.as_ref().unwrap();
                tx.send(event("", Some("length"))).await.unwrap();
                tx.send(StreamItem::End).await.unwrap();
            }
            How::Cut | How::StoppedBefore => f.llm.stop(),
            How::LeftBefore => drop(texts.take()),
        }
        let end = joined(task).await;
        let bytes = f.sink.last("llm.response").get("reasoning_bytes").cloned();
        assert_eq!(bytes, told.map(Value::from), "{how:?}");
        if let HostEnd::Whole(chatted) = &end {
            assert_eq!(chatted.reasoning_bytes, told);
        }
        assert_eq!(
            matches!(end, HostEnd::Whole(_)),
            how == How::Whole,
            "{end:?}"
        );
    }
}

/// RT-INF-10: the one user message goes through the body check: what the backend gets has the token
/// limit that only the check sets. Both entries say that the host drove it, and the client; the
/// request's names the method and is the driver's; and none holds the prompt or a status. Control:
/// in-test, the same search finds the prompt in what the backend got.
#[tokio::test]
async fn rt_inf_10_a_hosts_chat_is_checked_and_its_entries_are_marked() {
    let f = fx();
    let tx = f.streams();
    tx.send(event("hel", None)).await.unwrap();
    tx.send(event("lo", Some("stop"))).await.unwrap();
    let usage = json!({"choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": 2}});
    tx.send(StreamItem::Event(usage)).await.unwrap();
    tx.send(StreamItem::End).await.unwrap();
    let (end, texts) = f.chat("a private question").await;
    let counted = Chatted {
        finish: Finish::Stop,
        prompt_tokens: Some(3),
        completion_tokens: Some(2),
        reasoning_bytes: None,
    };
    assert_eq!(end, HostEnd::Whole(counted));
    assert_eq!(texts, ["hel", "lo"]);

    let seen = f.fake.seen.lock().unwrap();
    let [chat] = &seen[..] else {
        panic!("{seen:?}")
    };
    assert_eq!(
        (chat.stream, chat.max_tokens, chat.messages),
        (true, 4096, 1)
    );
    let message = json!([{"role": "user", "content": "a private question"}]);
    assert_eq!(chat.body["messages"], message);
    assert_eq!(chat.body["stream_options"], json!({"include_usage": true}));

    let held = |text: &str| text.contains("private question");
    assert!(held(&format!("{:?}", chat.body)), "control: {chat:?}");
    assert_eq!(f.sink.events(), ["llm.request", "llm.response"]);
    let rows = f.sink.rows();
    for r in &rows {
        assert_eq!(r.args["driven"], json!(true), "{r:?}");
        assert_eq!(r.args["client"], json!({"uid": 1000, "pid": 7}), "{r:?}");
        assert!(r.args.get("status").is_none(), "{r:?}");
        assert!(!held(&r.debug), "{r:?}");
    }
    assert_eq!(rows[0].args["method"], json!("sessions.chat"));
    assert!(rows[0].args.get("path").is_none());
    assert!(rows[0].debug.contains("Driver"), "{:?}", rows[0]);
    assert!(rows[1].debug.contains("Sallyd"), "{:?}", rows[1]);
    assert_eq!(rows[1].args["cut"], json!(false));
}

/// A character split over two pieces of the reply is escaped once, whole; a control character is
/// escaped; and a piece longer than the largest chunk is handed out in several.
#[tokio::test]
async fn the_text_is_escaped_across_pieces() {
    let f = fx();
    let tx = f.streams();
    tx.send(event("a\u{1b}[31m", None)).await.unwrap();
    // The same sequence, cut behind its first character.
    tx.send(event("b\u{1b}", None)).await.unwrap();
    tx.send(event("[31m", None)).await.unwrap();
    let long = "x".repeat(MAX_REPLY_CHUNK - 1) + "\u{20ac}y";
    tx.send(event(&long, Some("length"))).await.unwrap();
    tx.send(StreamItem::End).await.unwrap();
    let (end, texts) = f.chat("hi").await;
    assert_eq!(end, whole(Finish::Length));
    assert_eq!(texts.len(), 5, "{:?}", texts.last());
    assert_eq!(texts[0], "a\\x1b[31m");
    assert_eq!(texts[1..3].concat(), "b\\x1b[31m");
    assert_eq!(texts[3], "x".repeat(MAX_REPLY_CHUNK - 1));
    let mut e = StreamEscaper::default();
    assert_eq!(texts[4], e.push("\u{20ac}y".as_bytes()));
}

/// A stream that is cut is never whole, whatever came of it, and says why; nor is one that ends
/// without saying why.
#[tokio::test]
async fn a_cut_reply_is_not_whole() {
    for (last, why) in [
        (Some(StreamItem::Cut("engine-error")), "engine-error"),
        (None, BACKEND_ERROR),
        (Some(StreamItem::End), BACKEND_ERROR),
    ] {
        let f = fx();
        let tx = f.streams();
        tx.send(event("part", None)).await.unwrap();
        if let Some(last) = last {
            tx.send(last).await.unwrap();
        }
        drop(tx);
        let (end, texts) = f.chat("hi").await;
        assert_eq!(end, HostEnd::Cut(why));
        assert_eq!(texts, ["part"]);
    }
}

/// What came before a cut of the engine's still reaches a reader that is behind, before the
/// chat ends; once the server stops, that reader is waited for no longer, and the first reason
/// stays; and one that leaves with text to come is gone, whatever ended the stream.
#[tokio::test]
async fn the_text_before_a_cut_reaches_a_slow_reader() {
    enum Then {
        Reads,
        Stops,
        Leaves,
    }
    let cut = HostEnd::Cut("engine-error");
    for (then, told) in [
        (Then::Reads, &cut),
        (Then::Stops, &cut),
        (Then::Leaves, &HostEnd::Gone),
    ] {
        let f = fx();
        let tx = f.streams();
        for t in ["a", "b", "c"] {
            tx.send(event(t, None)).await.unwrap();
        }
        tx.send(StreamItem::Cut("engine-error")).await.unwrap();
        let (task, mut texts) = f.begin();
        f.recorded().await;
        assert_eq!(f.sink.last("llm.response")["events"], json!(3));
        assert!(!task.is_finished());
        match then {
            Then::Reads => {
                for t in ["a", "b", "c"] {
                    assert_eq!(texts.recv().await.unwrap(), t);
                }
            }
            Then::Stops => f.llm.stop(),
            Then::Leaves => drop(texts),
        }
        assert_eq!(joined(task).await, *told);
    }
}

/// A chat whose `llm.response` cannot be written tells its host nothing: not that the reply was
/// whole, and not why there is none. Control:
/// `rt_inf_10_a_hosts_chat_is_checked_and_its_entries_are_marked` and
/// `a_chat_without_a_reply_says_why`, the same chats with that entry written.
#[tokio::test]
async fn an_end_that_is_not_recorded_is_not_told() {
    for streaming in [false, true] {
        let f = fx();
        if streaming {
            let tx = f.streams();
            tx.send(event("a", Some("stop"))).await.unwrap();
            tx.send(StreamItem::End).await.unwrap();
        } else {
            *f.fake.next.lock().unwrap() = Some(Err(BackendError::Busy));
        }
        f.sink.fail_at.store(2, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(f.chat("hi").await.0, HostEnd::Unrecorded, "{streaming}");
        assert_eq!(f.sink.events(), ["llm.request"]);
    }
}

/// An engine that gives no reply is said for what it is, in the entry and to the host.
#[tokio::test]
async fn a_chat_without_a_reply_says_why() {
    for (answer, why) in [
        (Err(BackendError::Busy), "model-busy-wait"),
        (Err(BackendError::Status(500)), "engine-error"),
        (Err(BackendError::Lost), "model-lost"),
        (Ok(Reply::Whole(json!({}))), BACKEND_ERROR),
    ] {
        let f = fx();
        *f.fake.next.lock().unwrap() = Some(answer);
        let (end, texts) = f.chat("hi").await;
        assert_eq!(end, HostEnd::Cut(why));
        assert!(texts.is_empty());
        assert_eq!(f.sink.events(), ["llm.request", "llm.response"]);
        let entry = f.sink.last("llm.response");
        assert_eq!(entry["reason"], json!(why));
        assert_eq!(entry["driven"], json!(true));
    }
}

/// A reader that goes away ends the chat at once, before the engine's answer and while its
/// stream is silent; the entry says so.
#[tokio::test]
async fn a_reader_that_leaves_ends_the_chat() {
    for streaming in [false, true] {
        let f = fx();
        let tx = streaming.then(|| f.streams());
        let (task, mut texts) = f.begin();
        if let Some(tx) = &tx {
            tx.send(event("a", None)).await.unwrap();
            assert_eq!(texts.recv().await.unwrap(), "a");
        } else {
            f.fake.asked(1).await;
        }
        drop(texts);
        assert_eq!(joined(task).await, HostEnd::Gone);
        assert_eq!(f.sink.last("llm.response")["peer_gone"], json!(true));
    }
}

/// The stop cuts a chat that waits for the engine, one whose stream is silent, and one whose
/// reader takes nothing, each with one `llm.response`; a lost engine is the reason then.
#[tokio::test]
async fn the_stop_cuts_a_chat() {
    for lost in [false, true] {
        for texts_sent in [None, Some(0), Some(3)] {
            let f = fx();
            let tx = texts_sent.map(|_| f.streams());
            let (task, texts) = f.begin();
            for _ in 0..texts_sent.unwrap_or(0) {
                let e = event("a", None);
                tx.as_ref().unwrap().send(e).await.unwrap();
            }
            f.fake.asked(1).await;
            if lost {
                f.llm.engine_lost();
            }
            f.llm.stop();
            let why = if lost { "model-lost" } else { "session-stop" };
            assert_eq!(joined(task).await, HostEnd::Cut(why), "{texts_sent:?}");
            assert_eq!(f.sink.events(), ["llm.request", "llm.response"]);
            assert_eq!(f.sink.last("llm.response")["reason"], json!(why));
            drop(texts);
        }
    }
}

/// A whole reply whose last text nobody takes does not hold the stop up either.
#[tokio::test]
async fn the_stop_does_not_wait_for_the_last_text() {
    let f = fx();
    let tx = f.streams();
    for finish in [None, None, None, Some("stop")] {
        tx.send(event("a", finish)).await.unwrap();
    }
    tx.send(StreamItem::End).await.unwrap();
    let (task, texts) = f.begin();
    f.recorded().await;
    assert_eq!(f.sink.last("llm.response")["cut"], json!(false));
    assert!(!task.is_finished());
    f.llm.stop();
    assert_eq!(joined(task).await, HostEnd::Cut("session-stop"));
    drop(texts);
}

/// A stopped server is asked nothing and writes nothing; without its `llm.request` a chat goes
/// no further.
#[tokio::test]
async fn nothing_is_asked_after_the_stop_or_without_the_entry() {
    let f = fx();
    f.sink
        .fail_next
        .store(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(f.chat("hi").await.0, HostEnd::Unrecorded);
    f.llm.stop();
    assert_eq!(f.chat("hi").await.0, HostEnd::Refused("session-stop"));
    assert!(f.sink.events().is_empty());
    assert!(f.fake.seen.lock().unwrap().is_empty());
}

/// The workspace's end does not wait for a chat that only waits for its `llm.request`, so once
/// that is written, past the stop, the engine is not asked, also by a backend that would answer at
/// once. Control, in-test: with no stop the same chat is asked.
#[tokio::test]
async fn a_chat_held_at_its_entry_past_the_stop_is_not_asked() {
    for (stop, lost) in [(false, false), (true, false), (true, true)] {
        let f = fx();
        let held = f.sink.held();
        let (task, texts) = f.begin();
        let waits = async {
            while f.sink.waiting.load(SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let waits = tokio::time::timeout(WAIT, waits).await;
        waits.expect("no llm.request");
        if lost {
            f.llm.engine_lost();
        }
        if stop {
            f.llm.stop();
        }
        drop(held);
        if !stop {
            f.fake.asked(1).await;
            f.llm.stop();
        }
        let why = if lost { "model-lost" } else { "session-stop" };
        assert_eq!(joined(task).await, HostEnd::Cut(why));
        assert_eq!(f.fake.seen.lock().unwrap().is_empty(), stop, "{why}");
        assert_eq!(f.sink.events(), ["llm.request", "llm.response"]);
        drop(texts);
    }
}

/// RT-INF-10: a body the check refuses is one `llm.deny` with the marks, and is not asked; the next
/// chat is served. Control: in-test, first, a prompt it takes is asked.
#[tokio::test]
async fn rt_inf_10_a_hosts_refused_body_is_denied_and_marked() {
    let f = fx();
    let served = async |asked: usize| {
        let tx = f.streams();
        tx.send(event("", Some("tool_calls"))).await.unwrap();
        tx.send(StreamItem::End).await.unwrap();
        assert_eq!(f.chat("hi").await.0, whole(Finish::ToolCalls), "{asked}");
        assert_eq!(f.fake.seen.lock().unwrap().len(), asked);
    };
    served(1).await;

    let too_long = "x".repeat(body::MAX_BODY);
    let (end, _) = f.chat(&too_long).await;
    assert_eq!(end, HostEnd::Refused("body-too-large"));
    assert_eq!(f.sink.events(), ["llm.request", "llm.response", "llm.deny"]);
    let entry = f.sink.last("llm.deny");
    assert_eq!(entry["reason"], json!("body-too-large"));
    assert_eq!(entry["driven"], json!(true));
    assert_eq!(entry["client"], json!({"uid": 1000, "pid": 7}));
    assert_eq!(f.fake.seen.lock().unwrap().len(), 1);
    served(2).await;
}

/// A chat from the host is always streamed, so a server that serves whole replies only refuses it
/// by name, and asks nothing. Control: `a_refused_body_is_denied_and_marked`, whose last chat is
/// answered by a server that serves both.
#[tokio::test]
async fn a_hosts_chat_is_refused_where_no_stream_is_served() {
    let f = fx();
    let whole_only = Fx {
        llm: llm_with(&f.fake, f.door.record().clone(), false),
        ..f
    };
    let (end, texts) = whole_only.chat("hi").await;
    assert_eq!((end, texts.len()), (HostEnd::Refused("no-stream"), 0));
    assert_eq!(whole_only.sink.events(), ["llm.deny"]);
    let entry = whole_only.sink.last("llm.deny");
    assert_eq!(
        (&entry["reason"], &entry["field"]),
        (&json!("no-stream"), &json!("stream"))
    );
    assert!(whole_only.fake.seen.lock().unwrap().is_empty());
}

/// A refusal whose `llm.deny` cannot be written is not told. Control:
/// `rt_inf_10_a_hosts_refused_body_is_denied_and_marked`, the same body with the entry written.
#[tokio::test]
async fn a_refusal_that_is_not_recorded_is_not_told() {
    let f = fx();
    f.sink.set_failing(true);
    let too_long = "x".repeat(body::MAX_BODY);
    assert_eq!(f.chat(&too_long).await.0, HostEnd::Unrecorded);
    assert!(f.sink.events().is_empty());
    assert!(f.fake.seen.lock().unwrap().is_empty());
}

/// A reader that leaves while its chat waits for the session's rate ends it at once: nothing is
/// asked or recorded.
#[tokio::test(start_paused = true)]
async fn a_reader_that_leaves_in_the_wait_for_the_rate_asks_nothing() {
    let f = fx();
    for _ in 0..BURST {
        f.llm.throttle().await;
    }
    let (task, texts) = f.begin();
    let begun = tokio::time::Instant::now();
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    drop(texts);
    assert_eq!(joined(task).await, HostEnd::Gone);
    assert_eq!(begun.elapsed(), Duration::ZERO, "it waited for the rate");
    assert!(f.sink.events().is_empty());
    assert!(f.fake.seen.lock().unwrap().is_empty());
}

/// A chat takes a token of the session's one rate: once the burst is spent, the next one waits.
#[tokio::test(start_paused = true)]
async fn a_chat_takes_a_token_of_the_sessions_rate() {
    let f = fx();
    for _ in 0..BURST {
        f.llm.throttle().await;
    }
    *f.fake.next.lock().unwrap() = Some(Err(BackendError::Busy));
    let begun = tokio::time::Instant::now();
    assert_eq!(f.chat("hi").await.0, HostEnd::Cut("model-busy-wait"));
    assert!(begun.elapsed() >= Duration::from_millis(100));
}
