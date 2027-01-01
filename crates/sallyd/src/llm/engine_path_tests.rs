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
use crate::llm::engine_reply::MAX_REPLY_NODES;
use crate::llm::engine_testkit::{
    DONE, STREAMED, answer, event, piece, request, says, sized, stops, whole,
};
use crate::llm::schema::SchemaLimits;
use crate::llm::server::{Llm, Settings};
use crate::rpc::testkit::{Sink, recorder};

/// The session's token limit.
const CONTEXT: u64 = 4096;
const CHAT_HEAD: &str = "POST /v1/chat/completions HTTP/1.1\r\n";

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
    let (crash, _) = CrashReporter::channel();
    let (engine, lost) = Engine::begin(socket, "m".to_owned(), Limits::default(), crash);
    let (sink, record) = recorder("sess-a");
    let settings = Settings {
        model: "m".to_owned(),
        context: CONTEXT,
        schemas: SchemaLimits::default(),
        streams: true,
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
        let entry = self.recorded(before).await;
        drop(engine);
        (got, entry)
    }

    /// The `llm.response` of the one chat asked since the log held `before` entries: a stream's
    /// is written after its connection has closed, so the harness's end may come first.
    async fn recorded(&self, before: usize) -> Value {
        let recorded = async {
            while self.sink.events().len() < before + 2 {
                sleep(Duration::from_millis(1)).await;
            }
        };
        let recorded = tokio::time::timeout(Duration::from_secs(60), recorded).await;
        assert!(recorded.is_ok(), "{:?}", self.sink.events());
        assert_eq!(
            self.sink.events()[before..],
            ["llm.request", "llm.response"]
        );
        self.sink.last("llm.response")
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
        assert!(self.lost.try_recv().is_err(), "a second loss was told");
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

/// The end of an honest stream.
fn ends() -> String {
    stops() + DONE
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
    // An honest answer but for its head: nothing else can refuse it.
    let fill = format!("200 OK\r\nX: {}\r\n", "a".repeat(MAX_HEAD));
    let reply = whole("ok").replacen("200 OK\r\n", &fill, 1);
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
    // Its line has no end, so that only the bound on what is held ends it before the gap does.
    let long = piece(&format!(
        "data: {}",
        "x".repeat(engine_reply::MAX_EVENT + 8)
    ));
    let reply = [STREAMED, &says("a"), &long].concat();
    let (got, entry) = path.exchange(true, reply.as_bytes()).await;
    is_cut(&got, &entry, 1);
    path.is_lost(Loss::Malformed).await;
}

#[tokio::test(start_paused = true)]
async fn rt_inf_08_an_event_with_a_repeated_key_loses_the_engine() {
    let mut path = path().await;
    // In a member that is skipped.
    let bad = piece("data: {\"choices\":[],\"x\":{\"k\":1,\"k\":1}}\n\n");
    let reply = [STREAMED, &says("a"), &bad, &ends()].concat();
    let (got, entry) = path.exchange(true, reply.as_bytes()).await;
    is_cut(&got, &entry, 1);
    path.is_lost(Loss::Malformed).await;
}

/// RT-INF-08: a 200 whose end is not marked by one `Content-Length` or by `chunked` alone, an
/// HTTP/1.0 reply and a 101 are each refused at the head: the harness gets the fixed 502, and the
/// engine is lost.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_reply_without_one_clear_end_loses_the_engine() {
    let body = answer("ok", &json!({})).to_string();
    let length = format!("Content-Length: {}\r\n", body.len());
    let chunked = "Transfer-Encoding: chunked\r\n";
    let in_chunks = format!("{}0\r\n\r\n", piece(&body));
    for (case, reply) in [
        ("no length", format!("HTTP/1.1 200 OK\r\n\r\n{body}")),
        (
            "two equal lengths",
            format!("HTTP/1.1 200 OK\r\n{length}{length}\r\n{body}"),
        ),
        (
            "a length and chunked",
            format!("HTTP/1.1 200 OK\r\n{length}{chunked}\r\n{in_chunks}"),
        ),
        ("HTTP/1.0", format!("HTTP/1.0 200 OK\r\n{length}\r\n{body}")),
        (
            "a 101",
            "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n".into(),
        ),
    ] {
        println!("{case}");
        let mut path = path().await;
        let (got, entry) = path.exchange(false, reply.as_bytes()).await;
        is_the_fixed_502(&got);
        assert_eq!(entry, lost_entry(), "{case}");
        path.is_lost(Loss::Malformed).await;
    }
}

/// RT-INF-08: an answer that is not the one a chat asks for loses the engine: a second choice and
/// an unknown finish reason, whole and streamed, and an event with a field other than `data`.
/// Whole, the harness gets the fixed 502; streamed, the one honest event before it and a cut.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_an_answer_of_another_shape_loses_the_engine() {
    let mut two = answer("ok", &json!({}));
    let mut second = two["choices"][0].clone();
    second["index"] = json!(1);
    two["choices"].as_array_mut().unwrap().push(second);
    let mut unknown = answer("ok", &json!({}));
    unknown["choices"][0]["finish_reason"] = json!("done");
    for (case, reply) in [("two choices", two), ("finish", unknown)] {
        println!("whole: {case}");
        let mut path = path().await;
        let reply = sized(&reply.to_string());
        let (got, entry) = path.exchange(false, reply.as_bytes()).await;
        is_the_fixed_502(&got);
        assert_eq!(entry, lost_entry(), "{case}");
        path.is_lost(Loss::Malformed).await;
    }

    let choice = |index: u8| json!({"index": index, "delta": {"content": "b"}});
    let one = json!({"choices": [choice(0)]});
    let two = json!({"choices": [choice(0), choice(1)]});
    for (case, bad) in [
        ("two choices", piece(&format!("data: {two}\n\n"))),
        ("finish", event(&json!({}), &json!("done"))),
        ("an id line", piece(&format!("id: 1\ndata: {one}\n\n"))),
    ] {
        println!("streamed: {case}");
        let mut path = path().await;
        let reply = [STREAMED, &says("a"), &bad, &ends()].concat();
        let (got, entry) = path.exchange(true, reply.as_bytes()).await;
        is_cut(&got, &entry, 1);
        path.is_lost(Loss::Malformed).await;
    }
}

/// RT-INF-08: a tool call that the request check would refuse when the harness sends it back (a
/// function named `a/b`) fails its chat alone, whole and streamed: none of the call reaches the
/// harness, `llm.response` says `bad-tool-call`, and the next chat is served.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_tool_call_the_request_check_refuses_fails_that_chat_alone() {
    let function = json!({"name": "a/b", "arguments": "{\"of-the-call\":1}"});
    let call = json!({"index": 0, "id": "c1", "type": "function", "function": function});
    let calls = json!({"tool_calls": [call]});
    let none_of_it = |got: &str| {
        for held in ["a/b", "of-the-call", "c1", "[DONE]"] {
            assert!(!got.contains(held), "{held}: {got}");
        }
    };

    let mut path = path().await;
    let mut said = answer("ok", &json!({}));
    said["choices"][0]["finish_reason"] = json!("tool_calls");
    said["choices"][0]["message"]["tool_calls"] = calls["tool_calls"].clone();
    let reply = sized(&said.to_string());
    let (got, entry) = path.exchange(false, reply.as_bytes()).await;
    is_the_fixed_502(&got);
    none_of_it(&got);
    assert_eq!(entry, json!({"reason": "bad-tool-call", "status": 502}));
    path.serves().await;

    let reply = [STREAMED, &says("a"), &event(&calls, &Value::Null), &ends()].concat();
    let (got, entry) = path.exchange(true, reply.as_bytes()).await;
    assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    none_of_it(&got);
    assert_eq!(got.matches("data: ").count(), 1, "{got}");
    let ended = [&entry["reason"], &entry["cut"], &entry["events"]];
    assert_eq!(ended, [&json!("bad-tool-call"), &json!(true), &json!(1)]);
    path.serves().await;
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
        .exchange(true, [STREAMED, &event, &ends()].concat().as_bytes())
        .await;
    assert!(got.contains("[DONE]"), "{got}");
    assert_eq!(entry["cut"], false);
    assert_eq!(entry["reasoning_bytes"], 2);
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
    let (got, _) = path
        .exchange(false, array(MAX_REPLY_NODES - 32).as_bytes())
        .await;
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
    // An honest answer under the cap, whose framing takes it past: only its raw bytes are too many.
    let text = "x".repeat(MAX_RESPONSE - 64 * 1024);
    let body = answer(&text, &json!({})).to_string();
    let chunks = body.as_bytes().chunks(1024);
    let chunks: String = chunks
        .map(|c| piece(std::str::from_utf8(c).unwrap()))
        .collect();
    let reply = [STREAMED, &chunks, "0\r\n\r\n"].concat();
    assert!(reply.len() > MAX_RESPONSE && body.len() < MAX_RESPONSE - 32 * 1024);
    let (got, entry) = path.exchange(false, reply.as_bytes()).await;
    is_the_fixed_502(&got);
    assert_eq!(entry, lost_entry());
    path.is_lost(Loss::Malformed).await;
}

#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_stream_past_the_cap_loses_the_engine() {
    let mut path = path().await;
    // Comments reach the harness never, and the cap all the same.
    let comment = piece(&format!(":{}\n", "x".repeat(64 * 1024)));
    let reply = [STREAMED, &says("a"), &comment.repeat(256), &ends()].concat();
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
        let before = path.sink.events().len();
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
        assert_eq!(path.recorded(before).await["reason"], "model-lost");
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
    conn.write_all(ends().as_bytes()).await.unwrap();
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
