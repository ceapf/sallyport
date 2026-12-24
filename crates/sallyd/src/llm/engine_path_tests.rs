//! RT-INF-08, in process: a harness on `llm.sock`, the server, the backend and a stand-in engine,
//! joined by real socket pairs. Each test first has one honest chat answered on the same path
//! (its control), and says what the harness received and what the log holds.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;

use super::*;
use crate::llm::body::MAX_NODES;
use crate::llm::schema::SchemaLimits;
use crate::llm::server::{Llm, Settings};
use crate::rpc::testkit::{Sink, recorder};

/// The session's token limit.
const CONTEXT: u64 = 4096;
const CHAT_HEAD: &str = "POST /v1/chat/completions HTTP/1.1\r\n";
const STREAMED: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
const DONE: &str = "data: [DONE]\n\n";

/// Connects to the stand-in, while it accepts.
struct Socket {
    accepts: Arc<AtomicBool>,
    conns: mpsc::UnboundedSender<UnixStream>,
}

impl Dial for Socket {
    type Stream = UnixStream;

    async fn dial(&self) -> Result<UnixStream, DialError> {
        if !self.accepts.load(Ordering::SeqCst) {
            return Err(DialError::NotNow);
        }
        let (engine, broker) = UnixStream::pair().unwrap();
        self.conns.send(engine).unwrap();
        Ok(broker)
    }
}

struct Path {
    llm: Arc<Llm<Engine<Socket>>>,
    sink: Arc<Sink>,
    lost: mpsc::Receiver<Loss>,
    accepts: Arc<AtomicBool>,
    conns: UnboundedReceiver<UnixStream>,
}

/// A path whose control has passed.
async fn path() -> Path {
    let (tx, conns) = mpsc::unbounded_channel();
    let accepts = Arc::new(AtomicBool::new(true));
    let socket = Socket {
        accepts: Arc::clone(&accepts),
        conns: tx,
    };
    let (engine, lost) = Engine::begin(socket, "m".to_owned(), Limits::default());
    let (sink, record) = recorder("sess-a");
    let settings = Settings {
        model: "m".to_owned(),
        context: CONTEXT,
        schemas: SchemaLimits::default(),
    };
    let mut path = Path {
        llm: Arc::new(Llm::new(engine, record, settings)),
        sink,
        lost,
        accepts,
        conns,
    };
    path.serves().await;
    path
}

/// A chat request as a harness sends it.
fn chat(extra: &Value) -> Vec<u8> {
    let mut body = json!({"model": "x", "messages": [{"role": "user", "content": "hi"}]});
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    let body = body.to_string();
    let length = body.len();
    format!("{CHAT_HEAD}Host: h\r\nContent-Length: {length}\r\n\r\n{body}").into_bytes()
}

/// Reads one request to its end.
async fn request(conn: &mut UnixStream) -> String {
    let mut got = String::new();
    loop {
        got.push(char::from(conn.read_u8().await.unwrap()));
        if let Some((head, body)) = got.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "));
            if body.len().to_string() == length.unwrap() {
                return got;
            }
        }
    }
}

impl Path {
    /// The harness's end of a new connection, with `raw` sent on it.
    async fn harness(&self, raw: &[u8]) -> UnixStream {
        let (mut harness, server) = UnixStream::pair().unwrap();
        tokio::spawn(Arc::clone(&self.llm).serve_stream(server));
        harness.write_all(raw).await.unwrap();
        harness
    }

    /// Sends a chat; the task gives all that the harness receives.
    async fn ask(&self, extra: &Value) -> JoinHandle<String> {
        let mut harness = self.harness(&chat(extra)).await;
        tokio::spawn(async move {
            let mut got = Vec::new();
            harness.read_to_end(&mut got).await.unwrap();
            String::from_utf8(got).unwrap()
        })
    }

    /// The next connection to the engine, and the request on it.
    async fn asked(&mut self) -> (UnixStream, String) {
        let mut conn = self.conns.recv().await.unwrap();
        let got = request(&mut conn).await;
        (conn, got)
    }

    /// One chat answered with `reply`: what the harness received, and its `llm.response`.
    async fn exchange(&mut self, stream: bool, reply: &[u8]) -> (String, Value) {
        let before = self.sink.events().len();
        let asked = self.ask(&json!({"stream": stream})).await;
        let (mut conn, _) = self.asked().await;
        let reply = reply.to_vec();
        // A reply that is refused is not read to its end.
        let engine = tokio::spawn(async move {
            let _ = conn.write_all(&reply).await;
            conn
        });
        let got = asked.await.unwrap();
        while self.sink.events().len() < before + 2 {
            sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(
            self.sink.events()[before..],
            ["llm.request", "llm.response"]
        );
        drop(engine);
        (got, self.sink.last("llm.response"))
    }

    async fn serves(&mut self) {
        let (got, entry) = self.exchange(false, whole("ok").as_bytes()).await;
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        assert_eq!(body(&got)["choices"][0]["message"]["content"], "ok");
        assert_eq!(entry["status"], 200);
        assert!(self.lost.try_recv().is_err(), "the engine is lost");
    }

    /// The engine is lost for `loss`; the next chat fails without reaching it.
    async fn is_lost(&mut self, loss: Loss) {
        assert_eq!(self.lost.try_recv(), Ok(loss));
        let got = self.ask(&json!({})).await.await.unwrap();
        assert!(got.starts_with("HTTP/1.1 502"), "{got}");
        assert!(self.conns.try_recv().is_err(), "the engine was asked again");
    }
}

fn body(got: &str) -> Value {
    serde_json::from_str(got.split_once("\r\n\r\n").unwrap().1).unwrap()
}

/// The broker's fixed 502, and nothing of the engine's.
fn is_the_fixed_502(got: &str) {
    assert!(got.starts_with("HTTP/1.1 502"), "{got}");
    let error = json!({"message": "backend-error", "type": "server_error",
        "code": "backend-error", "param": null});
    assert_eq!(body(got), json!({"error": error}));
}

fn lost_entry() -> Value {
    json!({"reason": "model-lost", "status": 502})
}

fn sized(body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}")
}

/// A whole answer that says `text`, with `extra` beside its choices.
fn answer(text: &str, extra: &Value) -> Value {
    let message = json!({"role": "assistant", "content": text});
    let choice = json!({"index": 0, "message": message, "finish_reason": "stop"});
    let mut v = json!({"choices": [choice]});
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

fn whole(text: &str) -> String {
    sized(&answer(text, &json!({})).to_string())
}

fn piece(s: &str) -> String {
    format!("{:x}\r\n{s}\r\n", s.len())
}

fn says(text: &str) -> String {
    let v = json!({"choices": [{"index": 0, "delta": {"content": text}}]});
    piece(&format!("data: {v}\n\n"))
}

fn stops() -> String {
    let v = json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]});
    piece(&format!("data: {v}\n\n")) + &piece(DONE)
}

/// A stream cut after `events` events: the harness has its 200 and no `[DONE]`.
fn is_cut(got: &str, entry: &Value, events: u64) {
    assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    assert!(!got.contains("[DONE]"), "{got}");
    assert_eq!(got.matches("data: ").count() as u64, events);
    assert_eq!(entry["events"], events);
    assert_eq!(entry["cut"], true);
    assert_eq!(entry["reason"], "model-lost");
}

/// The engine is sent the broker's own bytes: a fixed head, the token limit under one name, and
/// no member that is not on the list.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_the_engine_gets_the_brokers_own_request() {
    for (asked, limit) in [
        (json!({}), CONTEXT),
        (json!({"max_tokens": 7}), 7),
        (json!({"max_completion_tokens": 5}), 5),
        (json!({"n": 1, "user_agent": null}), 0),
    ] {
        let mut path = path().await;
        let harness = path.ask(&asked).await;
        if limit == 0 {
            // A member that is not on the list goes nowhere.
            assert!(harness.await.unwrap().starts_with("HTTP/1.1 400"));
            assert!(path.conns.try_recv().is_err());
            continue;
        }
        let (_, got) = path.asked().await;
        let body = format!(
            "{{\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\
             \"max_tokens\":{limit},\"stream\":false}}"
        );
        let head = "host: localhost\r\nconnection: close\r\ncontent-type: application/json\r\n";
        let length = body.len();
        let wanted = format!("{CHAT_HEAD}{head}content-length: {length}\r\n\r\n{body}");
        assert_eq!(got, wanted);
    }
}

/// Sends each request: it gets `status`, one `llm.deny`, and no connection to the engine.
async fn never_reach_the_engine(requests: Vec<(Vec<u8>, u16)>) {
    let mut path = path().await;
    for (raw, status) in requests {
        let before = path.sink.events().len();
        let mut harness = path.harness(&raw).await;
        let mut got = Vec::new();
        harness.read_to_end(&mut got).await.unwrap();
        let got = String::from_utf8(got).unwrap();
        assert!(got.starts_with(&format!("HTTP/1.1 {status}")), "{got}");
        assert_eq!(path.sink.events()[before..], ["llm.deny"]);
        assert!(path.conns.try_recv().is_err(), "the engine was asked");
    }
    path.serves().await;
}

/// RT-INF-03, the engine's half: a refused chat opens no connection to it.
#[tokio::test(start_paused = true)]
async fn rt_inf_03_a_refused_chat_never_reaches_the_engine() {
    let refused = [
        json!({"logit_bias": {"1": 100}}),
        json!({"max_tokens": 1_000_000_000}),
        json!({"max_tokens": CONTEXT + 1}),
        json!({"n": 100}),
    ];
    let mut requests: Vec<_> = refused.iter().map(|x| (chat(x), 400)).collect();
    let long = format!("{CHAT_HEAD}Content-Length: {}\r\n\r\n", 10 * 1024 * 1024);
    requests.push((long.into_bytes(), 413));
    never_reach_the_engine(requests).await;
}

/// RT-INF-05, the engine's half: the engine's other routes are not reached through `llm.sock`,
/// its readiness route, which the broker itself asks, included.
#[tokio::test(start_paused = true)]
async fn rt_inf_05_the_engines_other_routes_are_never_reached() {
    let targets = [
        "POST /v1/completions",
        "POST /models/load",
        "GET /props",
        "GET /slots",
        "POST /tokenize",
        "GET /health",
    ];
    let request = |t: &str| format!("{t} HTTP/1.1\r\nContent-Length: 2\r\n\r\n{{}}").into_bytes();
    let mut requests: Vec<_> = targets.iter().map(|t| (request(t), 404)).collect();
    let image = json!([{"role": "user", "content": [
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}
    ]}]);
    requests.push((chat(&json!({"messages": image})), 400));
    requests.push((chat(&json!({"n": 5})), 400));
    never_reach_the_engine(requests).await;
}

#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_head_past_its_bound_loses_the_engine() {
    let mut path = path().await;
    let fill = "a".repeat(MAX_HEAD);
    let reply = format!("HTTP/1.1 200 OK\r\nX: {fill}\r\nContent-Length: 0\r\n\r\n");
    let (got, entry) = path.exchange(false, reply.as_bytes()).await;
    is_the_fixed_502(&got);
    assert_eq!(entry, lost_entry());
    path.is_lost(Loss::Malformed).await;
}

/// A prompt past the context (400), a schema the engine does not know (500), a loading engine
/// (503): stand-in, as the bundled engine is said to answer.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_another_status_passes_none_of_the_engines_bytes() {
    for status in [400, 500, 503] {
        for stream in [false, true] {
            let mut path = path().await;
            let said = json!({"error": {"message": "from the engine"}}).to_string();
            let length = said.len();
            let reply = format!("HTTP/1.1 {status} X\r\nContent-Length: {length}\r\n\r\n{said}");
            let (got, entry) = path.exchange(stream, reply.as_bytes()).await;
            is_the_fixed_502(&got);
            let wanted = json!({"reason": "engine-error", "engine_status": status, "status": 502});
            assert_eq!(entry, wanted);
            // The session goes on.
            path.serves().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn rt_inf_08_an_event_past_its_bound_loses_the_engine() {
    let mut path = path().await;
    let long = says(&"x".repeat(engine_reply::MAX_EVENT));
    let reply = [STREAMED, &says("a"), &long, &stops()].concat();
    let (got, entry) = path.exchange(true, reply.as_bytes()).await;
    is_cut(&got, &entry, 1);
    path.is_lost(Loss::Malformed).await;
}

#[tokio::test(start_paused = true)]
async fn rt_inf_08_an_event_with_a_repeated_key_loses_the_engine() {
    let mut path = path().await;
    // In a member that is skipped.
    let bad = piece("data: {\"choices\":[],\"x\":{\"k\":1,\"k\":1}}\n\n");
    let reply = [STREAMED, &says("a"), &bad, &stops()].concat();
    let (got, entry) = path.exchange(true, reply.as_bytes()).await;
    is_cut(&got, &entry, 1);
    path.is_lost(Loss::Malformed).await;
}

#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_member_off_the_list_is_not_passed_on() {
    let mut path = path().await;
    let extra = json!({"model": "/models/model.gguf", "timings": {"secret-of-the-engine": 1}});
    let reply = sized(&answer("ok", &extra).to_string());
    let (got, _) = path.exchange(false, reply.as_bytes()).await;
    let wanted = answer("ok", &json!({"object": "chat.completion", "model": "m"}));
    assert_eq!(body(&got), wanted);
    let choice = json!({"index": 0, "delta": {"content": "ok", "reasoning_content": "hm"}});
    let mut event = extra;
    event["choices"] = json!([choice]);
    let event = piece(&format!("data: {event}\n\n"));
    let (got, entry) = path
        .exchange(true, [STREAMED, &event, &stops()].concat().as_bytes())
        .await;
    assert!(got.contains("[DONE]"), "{got}");
    assert_eq!(entry["cut"], false);
    for bytes in ["gguf", "secret-of-the-engine", "reasoning"] {
        assert!(!got.contains(bytes), "{got}");
    }
    path.serves().await;
}

/// A reply just under the cap with a long array of small values that is skipped: refused at the
/// count bound. One value under it is accepted, and the array is not passed on.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_long_skipped_array_is_refused_by_count() {
    let array = |n: usize| {
        let zeros = vec!["0"; n].join(",");
        let v = answer("ok", &json!({"x": 0})).to_string();
        sized(&v.replace("\"x\":0", &format!("\"x\":[{zeros}]")))
    };
    let mut path = path().await;
    // The rest of the answer has a few nodes of its own.
    let (got, _) = path.exchange(false, array(MAX_NODES - 32).as_bytes()).await;
    assert_eq!(
        body(&got),
        answer("ok", &json!({"object": "chat.completion", "model": "m"}))
    );
    let long = array(MAX_RESPONSE / 2 - 200);
    assert!(long.len() < MAX_RESPONSE);
    let (got, entry) = path.exchange(false, long.as_bytes()).await;
    is_the_fixed_502(&got);
    assert_eq!(entry, lost_entry());
    path.is_lost(Loss::Malformed).await;
}

#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_whole_reply_past_the_cap_loses_the_engine() {
    let mut path = path().await;
    let (got, entry) = path
        .exchange(false, whole(&"x".repeat(MAX_RESPONSE)).as_bytes())
        .await;
    is_the_fixed_502(&got);
    assert_eq!(entry, lost_entry());
    path.is_lost(Loss::Malformed).await;
}

#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_stream_past_the_cap_loses_the_engine() {
    let mut path = path().await;
    // Comments reach the harness never, and the cap all the same.
    let comment = piece(&format!(":{}\n", "x".repeat(64 * 1024)));
    let reply = [STREAMED, &says("a"), &comment.repeat(256), &stops()].concat();
    let (got, entry) = path.exchange(true, reply.as_bytes()).await;
    is_cut(&got, &entry, 1);
    path.is_lost(Loss::Malformed).await;
}

/// No first event, a gap, and a stream that never ends: each at its own limit.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_time_limit_passed_loses_the_engine() {
    // What comes first, whether events go on, and the limit in seconds.
    for (first, goes_on, limit) in [
        (STREAMED.to_owned(), false, 300),
        ([STREAMED, &says("a")].concat(), false, 120),
        ([STREAMED, &says("a")].concat(), true, 1800),
    ] {
        let mut path = path().await;
        let began = Instant::now();
        let asked = path.ask(&json!({"stream": true})).await;
        let (mut conn, _) = path.asked().await;
        conn.write_all(first.as_bytes()).await.unwrap();
        let engine = tokio::spawn(async move {
            while goes_on && conn.write_all(says("a").as_bytes()).await.is_ok() {
                sleep(Duration::from_secs(60)).await;
            }
            conn
        });
        let got = asked.await.unwrap();
        assert_eq!(began.elapsed().as_secs(), limit);
        if limit == 300 {
            is_the_fixed_502(&got);
        } else {
            assert!(got.starts_with("HTTP/1.1 200") && !got.contains("[DONE]"));
        }
        assert_eq!(path.sink.last("llm.response")["reason"], "model-lost");
        path.is_lost(Loss::Deadline).await;
        drop(engine);
    }
}

/// An engine that never accepts: the chat ends inside its limits.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_an_engine_that_never_accepts_ends_the_chat() {
    let mut path = path().await;
    path.accepts.store(false, Ordering::SeqCst);
    let began = Instant::now();
    let got = path.ask(&json!({})).await.await.unwrap();
    is_the_fixed_502(&got);
    assert_eq!(began.elapsed().as_secs(), 5);
    path.is_lost(Loss::Connect).await;
}

/// The engine is asked by one chat at a time, and both are answered.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_two_chats_take_turns() {
    let mut path = path().await;
    let first = path.ask(&json!({"stream": true})).await;
    let (mut conn, _) = path.asked().await;
    let second = path.ask(&json!({})).await;
    conn.write_all([STREAMED, &says("a")].concat().as_bytes())
        .await
        .unwrap();
    sleep(Duration::from_secs(60)).await;
    assert!(path.conns.try_recv().is_err(), "two chats at the engine");
    conn.write_all(stops().as_bytes()).await.unwrap();
    assert!(first.await.unwrap().contains("[DONE]"));
    let (mut conn, _) = path.asked().await;
    conn.write_all(whole("ok").as_bytes()).await.unwrap();
    assert!(second.await.unwrap().starts_with("HTTP/1.1 200"));
}

/// A harness that leaves in the middle of a reply, or while it waits for its turn: the engine's
/// connection closes within a second, the wait is left, and the next chat is served.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_harness_that_leaves_closes_its_engine_connection() {
    for stream in [false, true] {
        let mut path = path().await;
        let harness = path.harness(&chat(&json!({"stream": stream}))).await;
        let (mut conn, _) = path.asked().await;
        let begun = if stream { says("a") } else { String::new() };
        conn.write_all([STREAMED, &begun].concat().as_bytes())
            .await
            .unwrap();
        // One more waits for its turn, and leaves first.
        let waits = path.harness(&chat(&json!({}))).await;
        sleep(Duration::from_secs(10)).await;
        drop(waits);
        sleep(Duration::from_secs(10)).await;
        assert!(path.conns.try_recv().is_err());
        let gone = json!({"peer_gone": true, "status": null});
        assert_eq!(path.sink.last("llm.response"), gone);
        let left = Instant::now();
        drop(harness);
        let mut rest = Vec::new();
        conn.read_to_end(&mut rest).await.unwrap();
        assert!(left.elapsed() < Duration::from_secs(1));
        sleep(Duration::from_secs(1)).await;
        assert_eq!(path.sink.last("llm.response")["peer_gone"], true);
        assert!(path.conns.try_recv().is_err(), "a chat nobody waits for");
        path.serves().await;
    }
}
