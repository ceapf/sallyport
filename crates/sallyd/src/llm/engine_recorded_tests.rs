#![allow(clippy::unwrap_used)]

use std::future::pending;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};
use tokio::sync::mpsc;

use super::super::body::{self, Chat};
use super::super::chat::Asked;
use super::super::engine::{DialError, Engine, Limits};
use super::super::engine_testkit::{answer, request, sized, whole};
use super::super::schema::SchemaLimits;
use super::super::server::{Backend, Llm, Settings};
use super::*;
use crate::daemon::crash::{CrashReceiver, CrashReporter};
use crate::recording::testkit::{Kept, kept};
use crate::rpc::record::Recorder;
use crate::rpc::testkit::recorder;
use crate::sandbox::limit_kit::{Site, bounded};

/// How long a wait that has to end may take.
const SOON: Duration = Duration::from_secs(10);

/// Gives each chat a line to the test's engine, or this refusal.
struct Door {
    conns: mpsc::UnboundedSender<DuplexStream>,
    refusal: Mutex<Option<DialError>>,
}

impl Dial for Door {
    type Stream = DuplexStream;

    async fn dial(&self) -> Result<DuplexStream, DialError> {
        if let Some(refusal) = self.refusal.lock().unwrap().take() {
            return Err(refusal);
        }
        let (engine, broker) = duplex(32 * 1024 * 1024);
        self.conns.send(engine).unwrap();
        Ok(broker)
    }
}

struct Rig {
    engine: Arc<Engine<Door>>,
    lost: mpsc::Receiver<Loss>,
    conns: mpsc::UnboundedReceiver<DuplexStream>,
    kept: Kept,
    _crashes: CrashReceiver,
}

async fn rig_with(name: &str, limits: Limits, refusal: Option<DialError>) -> Rig {
    let kept = kept(name).await;
    let (tx, conns) = mpsc::unbounded_channel();
    let door = Door {
        conns: tx,
        refusal: Mutex::new(refusal),
    };
    let (crash, crashes) = CrashReporter::channel();
    let recording = Some(kept.recording.clone());
    let (engine, lost) = Engine::begin_recorded(door, "m".to_owned(), limits, crash, recording);
    Rig {
        engine: Arc::new(engine),
        lost,
        conns,
        kept,
        _crashes: crashes,
    }
}

async fn rig(name: &str) -> Rig {
    rig_with(name, Limits::default(), None).await
}

fn chat_of(body: &[u8]) -> Chat {
    body::check(body, 9, SchemaLimits::default()).unwrap()
}

fn chat(text: &str) -> Chat {
    let v = json!({"messages": [{"role": "user", "content": text}]});
    chat_of(v.to_string().as_bytes())
}

/// What the entry of `chat` would say of its frames.
fn told(chat: &Chat) -> Option<Value> {
    chat.recorded.told()
}

type Asking = tokio::task::JoinHandle<Result<Reply, BackendError>>;

impl Rig {
    fn ask(&self, chat: &Chat) -> Asking {
        let (engine, chat) = (Arc::clone(&self.engine), chat.clone());
        tokio::spawn(async move { engine.complete(chat).await })
    }

    /// The engine's end of the next chat, with the request that it was sent.
    async fn asked(&mut self) -> (DuplexStream, String) {
        let mut conn = soon(self.conns.recv()).await.unwrap();
        let sent = request(&mut conn).await;
        (conn, sent.split_once("\r\n\r\n").unwrap().1.to_owned())
    }

    /// The file's frames as texts.
    fn texts(&self) -> Vec<(Kind, String)> {
        let frames = self.kept.frames().into_iter();
        frames
            .map(|(k, t)| (k, String::from_utf8(t).unwrap()))
            .collect()
    }

    async fn fault(&mut self) -> Option<RecordFault> {
        soon(self.kept.fault.recv()).await
    }
}

async fn soon<F: Future>(what: F) -> F::Output {
    tokio::time::timeout(SOON, what).await.unwrap()
}

/// The request is in the file when the engine has it, and its answer, as it came, before the asker
/// does: with what the reply leaves out. The chat's entry names both frames, and the chain.
#[tokio::test]
async fn both_frames_are_the_exact_bytes() {
    let mut r = rig("exact").await;
    let chat = chat("hi");
    let asking = r.ask(&chat);
    let (mut conn, sent) = r.asked().await;
    assert_eq!(r.texts(), [(Kind::Request, sent.clone())]);
    let mut raw = answer("ok", &json!({"extra": 1}));
    raw["choices"][0]["message"]["reasoning_content"] = "a thought".into();
    let raw = raw.to_string();
    conn.write_all(sized(&raw).as_bytes()).await.unwrap();
    let Reply::Whole(reply) = soon(asking).await.unwrap().unwrap() else {
        panic!("a stream")
    };
    assert_eq!(reply["choices"][0]["message"]["content"], "ok");
    assert!(!reply.to_string().contains("a thought"));
    assert_eq!(r.texts(), [(Kind::Request, sent), (Kind::Answer, raw)]);
    let chain = crate::approvals::action::hex(r.kept.chains()[1].link());
    let want = json!({"request": 0, "answer": 1, "chain": chain});
    assert_eq!(told(&chat), Some(want));
}

/// The `llm.response` of a recorded chat names that chat's frames. Control: that of a chat which
/// has none in the file does not, on the same server.
#[tokio::test]
async fn a_chats_entry_names_its_own_frames() {
    let mut r = rig("entry").await;
    let recorded = chat("hi");
    let asking = r.ask(&recorded);
    let (mut conn, _) = r.asked().await;
    conn.write_all(whole("ok").as_bytes()).await.unwrap();
    soon(asking).await.unwrap().unwrap();
    let frames = told(&recorded);
    assert!(frames.is_some());
    let (sink, record) = recorder("s-1");
    let server = super::super::chat::Door::socket(record);
    for (chat, frames) in [(&recorded, frames), (&chat("not recorded"), None)] {
        let entry = server.of(chat).response(Some(200), json!({}));
        assert!(server.append(entry).await);
        let said = sink.last("llm.response");
        assert_eq!(said.get("recorded").cloned(), frames, "{said}");
    }
}

/// The recording adds nothing and takes nothing away: the engine is sent the same bytes, head
/// included, and the asker gets the same reply, as with a backend that records nothing.
#[tokio::test]
async fn a_recorded_chat_is_sent_and_answered_as_one_that_is_not() {
    let mut raw = answer("ok", &json!({"extra": 1}));
    raw["choices"][0]["message"]["reasoning_content"] = "a thought".into();
    let raw = sized(&raw.to_string());
    let mut both = Vec::new();
    for recorded in [true, false] {
        let mut r = rig(if recorded { "with" } else { "without" }).await;
        if !recorded {
            let (conns, asked) = mpsc::unbounded_channel();
            let refusal = Mutex::new(None);
            let (crash, crashes) = CrashReporter::channel();
            let door = Door { conns, refusal };
            let (engine, lost) = Engine::begin(door, "m".to_owned(), Limits::default(), crash);
            (r.engine, r.conns) = (Arc::new(engine), asked);
            (r.lost, r._crashes) = (lost, crashes);
        }
        let asking = r.ask(&chat("hi"));
        let mut conn = soon(r.conns.recv()).await.unwrap();
        let sent = soon(request(&mut conn)).await;
        conn.write_all(raw.as_bytes()).await.unwrap();
        let Reply::Whole(reply) = soon(asking).await.unwrap().unwrap() else {
            panic!("a stream")
        };
        assert_eq!(r.texts().len(), if recorded { 2 } else { 0 }, "control");
        both.push((sent, reply.to_string()));
    }
    assert_eq!(both[0], both[1]);
}

/// The longest body that the check takes is sent and recorded, though it is longer once it is
/// written anew. It fails with a bound of 4 MiB on the frame.
#[tokio::test]
async fn the_longest_chat_is_recorded() {
    let mut r = rig("longest").await;
    let head = r#"{"messages":[{"role":"user","content":""#;
    let tail = r#""}]}"#;
    let text = "x".repeat(body::MAX_BODY - head.len() - tail.len());
    let body = format!("{head}{text}{tail}");
    assert_eq!(body.len(), body::MAX_BODY);
    let asking = r.ask(&chat_of(body.as_bytes()));
    let mut conn = soon(r.conns.recv()).await.unwrap();
    let frames = r.kept.frames();
    assert!(frames[0].1.len() > body::MAX_BODY);
    // Its head and a byte of its body are enough here: what is sent is `exact`'s to show.
    let mut some = [0; 4096];
    conn.read_exact(&mut some).await.unwrap();
    conn.write_all(whole("ok").as_bytes()).await.unwrap();
    soon(asking).await.unwrap().unwrap();
    assert_eq!(r.kept.frames().len(), 2);
}

/// A stream is refused before anything is asked, and no frame says that it was. Control: every
/// other test here.
#[tokio::test]
async fn a_stream_reaches_neither_the_engine_nor_the_file() {
    let mut r = rig("stream").await;
    let v = json!({"messages": [{"role": "user", "content": "hi"}], "stream": true});
    let chat = chat_of(v.to_string().as_bytes());
    let refused = soon(r.engine.complete(chat.clone())).await.unwrap_err();
    assert_eq!(refused, BackendError::Failed("stream-not-recorded"));
    assert!(r.conns.try_recv().is_err());
    assert_eq!((r.texts(), told(&chat)), (Vec::new(), None));
}

/// A request that is not in the file is not sent, and the session is told; so is an answer's,
/// which the asker does not get.
#[tokio::test]
async fn a_frame_that_cannot_be_written_stops_the_chat_there() {
    let mut r = rig("no-request").await;
    std::fs::remove_file(&r.kept.path).unwrap();
    let refused = soon(r.engine.complete(chat("hi"))).await.unwrap_err();
    assert_eq!(refused, BackendError::Failed("record-failed"));
    assert!(r.conns.try_recv().is_err());
    assert_eq!(r.fault().await, Some(RecordFault::Failed));

    let mut r = rig("no-answer").await;
    let asked = chat("hi");
    let asking = r.ask(&asked);
    let (mut conn, _) = r.asked().await;
    std::fs::remove_file(&r.kept.path).unwrap();
    conn.write_all(whole("ok").as_bytes()).await.unwrap();
    let refused = soon(asking).await.unwrap().unwrap_err();
    assert_eq!(refused, BackendError::Failed("record-failed"));
    assert_eq!(r.fault().await, Some(RecordFault::Failed));
    // Its request stands alone.
    let told = told(&asked).unwrap();
    assert_eq!((&told["request"], told.get("answer")), (&json!(0), None));
}

/// A chat whose answer might not fit is not sent.
#[tokio::test]
async fn a_full_recording_sends_no_chat() {
    let mut r = rig("full").await;
    let answer = Bytes::from(vec![b'x'; Kind::Answer.most()]);
    for _ in 0..3 {
        let written = r.kept.recording.frame(Kind::Answer, answer.clone());
        written.await.unwrap();
    }
    let refused = soon(r.engine.complete(chat("hi"))).await.unwrap_err();
    assert_eq!(refused, BackendError::Failed("record-full"));
    assert!(r.conns.try_recv().is_err());
    assert_eq!(r.fault().await, Some(RecordFault::Full));
}

/// Each way a chat ends without a whole answer is in the file by its name, before it is told.
#[tokio::test]
async fn a_chat_without_an_answer_has_its_end() {
    let status = "HTTP/1.1 500 no\r\nContent-Length: 0\r\n\r\n";
    let half = &whole("ok")[..60];
    for (name, sent, end, lost) in [
        ("status", status, "status 500", None),
        ("half", half, "early-end", Some(Loss::EarlyEnd)),
        ("noise", "noise\r\n\r\n", "malformed", Some(Loss::Malformed)),
    ] {
        let mut r = rig(name).await;
        let asked = chat("hi");
        let asking = r.ask(&asked);
        let (mut conn, _) = r.asked().await;
        conn.write_all(sent.as_bytes()).await.unwrap();
        drop(conn);
        soon(asking).await.unwrap().unwrap_err();
        assert_eq!(r.texts()[1], (Kind::End, end.to_owned()), "{name}");
        assert_eq!(told(&asked).unwrap()["answer"], 1, "{name}");
        assert_eq!(r.lost.try_recv().ok(), lost, "{name}");
    }
    for (name, refusal, end) in [
        ("gone", DialError::Gone, "unreachable"),
        ("refused", DialError::Refused, "unreachable"),
        ("broker", DialError::Broker, "broker"),
    ] {
        let r = rig_with(name, Limits::default(), Some(refusal)).await;
        soon(r.engine.complete(chat("hi"))).await.unwrap_err();
        assert_eq!(r.texts()[1], (Kind::End, end.to_owned()), "{name}");
    }
    let limits = Limits {
        total: Duration::from_millis(200),
        ..Limits::default()
    };
    let mut r = rig_with("late", limits, None).await;
    let asking = r.ask(&chat("hi"));
    let _conn = r.asked().await;
    soon(asking).await.unwrap().unwrap_err();
    assert_eq!(r.texts()[1], (Kind::End, "deadline".to_owned()));
}

/// An answer that came whole and is none of a chat's is recorded as it came, and then refused.
#[tokio::test]
async fn an_answer_that_is_none_is_recorded_as_it_came() {
    let mut r = rig("none").await;
    let asking = r.ask(&chat("hi"));
    let (mut conn, _) = r.asked().await;
    conn.write_all(sized("{}").as_bytes()).await.unwrap();
    let refused = soon(asking).await.unwrap().unwrap_err();
    assert_eq!(refused, BackendError::Lost);
    assert_eq!(r.texts()[1], (Kind::Answer, "{}".to_owned()));
}

/// The chat server over the rig's engine.
fn server(r: Rig) -> (Arc<Llm<Engine<Door>>>, RigLeft) {
    server_with(r, recorder("s-1").1)
}

/// [`server`] whose entries go to `record`.
fn server_with(r: Rig, record: Recorder) -> (Arc<Llm<Engine<Door>>>, RigLeft) {
    let engine = Arc::into_inner(r.engine).unwrap();
    let settings = Settings {
        model: "m".to_owned(),
        context: 9,
        schemas: SchemaLimits::default(),
        streams: false,
    };
    let server = Llm::new(engine, record, settings);
    let left = RigLeft {
        conns: r.conns,
        kept: r.kept,
        _crashes: r._crashes,
        _lost: r.lost,
    };
    (Arc::new(server), left)
}

/// What a test keeps of a [`Rig`] whose engine a server has.
struct RigLeft {
    conns: mpsc::UnboundedReceiver<DuplexStream>,
    kept: Kept,
    _crashes: CrashReceiver,
    _lost: mpsc::Receiver<Loss>,
}

/// A chat that is dropped, by its peer or by the server's stop, is given up at the engine at once;
/// whoever waits for it is answered once its end is in the file, by its name. A stop that comes
/// since the engine is lost is told as that, as the chat's entry tells it.
#[tokio::test]
async fn a_dropped_chat_is_answered_once_its_end_is_written() {
    for (name, stops, end) in [
        ("peer", false, "peer-gone"),
        ("stop", true, "stopped"),
        ("lost", true, "unreachable"),
    ] {
        let (server, mut r) = server(rig(name).await);
        let (leave, left) = oneshot::channel::<()>();
        let asked = chat("hi");
        let asking = tokio::spawn({
            let (server, asked) = (Arc::clone(&server), asked.clone());
            async move {
                let gone = async {
                    if left.await.is_err() {
                        pending::<()>().await;
                    }
                };
                server.ask(asked, gone).await
            }
        });
        let mut conn = soon(r.conns.recv()).await.unwrap();
        request(&mut conn).await;
        let held = r.kept.recording.hangs();
        if name == "lost" {
            server.engine_lost();
        }
        if stops {
            server.stop.send_replace(true);
        } else {
            leave.send(()).unwrap();
        }
        // The engine sees the end of its connection while the frame still waits.
        let mut rest = Vec::new();
        soon(conn.read_to_end(&mut rest)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!asking.is_finished(), "{name}");
        drop(held);
        let answered = soon(asking).await.unwrap();
        assert!(
            matches!(
                (&answered, stops),
                (Asked::Stopped, true) | (Asked::Gone, false)
            ),
            "{name}"
        );
        let frames = r.kept.frames();
        assert_eq!(frames[1], (Kind::End, end.as_bytes().to_vec()), "{name}");
        assert_eq!(told(&asked).unwrap()["answer"], 1, "{name}");
    }
}

/// A stop does not wait for a disk that hangs: a chat that it cuts is answered within the stop's
/// limit, while its end's frame still waits. That it waits for one that does not hang is held by
/// [`a_dropped_chat_is_answered_once_its_end_is_written`].
#[tokio::test]
async fn a_stop_waits_for_a_chats_end_no_longer_than_its_limit() {
    let site = Site::make("recorded-chat-hangs");
    let limited = recorder("s-1").1.ending_in(site.ending());
    let (server, mut r) = server_with(rig("hangs").await, limited);
    let asked = chat("hi");
    let asking = tokio::spawn({
        let (server, asked) = (Arc::clone(&server), asked.clone());
        async move { server.ask(asked, pending()).await }
    });
    let mut conn = soon(r.conns.recv()).await.unwrap();
    request(&mut conn).await;
    let _held = r.kept.recording.hangs();
    server.stop.send_replace(true);
    let answered = bounded(asking).await.unwrap();
    assert!(matches!(answered, Asked::Stopped));
    assert!(told(&asked).unwrap().get("answer").is_none());
}

/// A chat whose asker went while its request was being written is not sent, and has its end.
#[tokio::test]
async fn a_chat_left_before_it_was_sent_is_not_sent() {
    let mut r = rig("early").await;
    let held = r.kept.recording.hangs();
    let asked = chat("hi");
    let asking = r.ask(&asked);
    tokio::time::sleep(Duration::from_millis(50)).await;
    asking.abort();
    assert!(asking.await.unwrap_err().is_cancelled());
    drop(held);
    soon(asked.recorded.settled()).await;
    assert!(r.conns.try_recv().is_err());
    assert_eq!(r.texts()[1], (Kind::End, "peer-gone".to_owned()));
}

/// The next chat has the engine only once the one before is recorded, and each one's entry has its
/// own numbers, whenever it is written.
#[tokio::test]
async fn two_chats_do_not_share_their_numbers() {
    let mut r = rig("two").await;
    let (one, two) = (chat("one"), chat("two"));
    let first = r.ask(&one);
    let (mut conn, _) = r.asked().await;
    let second = r.ask(&two);
    conn.write_all(whole("1").as_bytes()).await.unwrap();
    soon(first).await.unwrap().unwrap();
    let (mut conn, _) = r.asked().await;
    conn.write_all(whole("2").as_bytes()).await.unwrap();
    soon(second).await.unwrap().unwrap();
    // Both entries are written now: the first one's is not changed by the second chat.
    let chains = r.kept.chains();
    for (chat, first) in [(&one, 0), (&two, 2)] {
        let chain = crate::approvals::action::hex(chains[first + 1].link());
        let want = json!({"request": first, "answer": first + 1, "chain": chain});
        assert_eq!(told(chat), Some(want));
    }
}

/// Each stop has its end.
#[test]
fn each_stop_has_its_end() {
    use BackendError::{Busy, Failed, Lost, Status};

    for (stopped, end) in [
        (Stopped::Lost(Loss::Gone), End::Unreachable),
        (Stopped::Lost(Loss::Connect), End::Unreachable),
        (Stopped::Lost(Loss::EarlyEnd), End::EarlyEnd),
        (Stopped::Lost(Loss::Malformed), End::Malformed),
        (Stopped::Lost(Loss::Deadline), End::Deadline),
        (Stopped::Chat(Status(503)), End::Status(503)),
        (Stopped::Chat(Busy), End::Broker),
        (Stopped::Chat(Failed("x")), End::Broker),
        (Stopped::Chat(Lost), End::Broker),
    ] {
        assert_eq!(end_of(&stopped), end);
    }
}
