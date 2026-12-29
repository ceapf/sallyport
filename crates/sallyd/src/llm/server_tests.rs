#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::rpc::testkit::{Sink, joined, mac, reach, recorder};

const CONTEXT: u64 = 4096;

/// A backend that answers at once and remembers what it was given.
#[derive(Default)]
struct Fake {
    calls: AtomicUsize,
    seen: Mutex<Vec<Chat>>,
    fail: Option<BackendError>,
    /// When not 0, a whole answer whose serialization is exactly this many bytes.
    whole_bytes: usize,
    /// Bytes of reasoning it leaves out of each reply.
    thinks: usize,
}

/// A chat completion whose serialization is `bytes` long (its content padded).
fn whole_of(bytes: usize) -> Value {
    let with = |content: String| {
        json!({"object": "chat.completion", "choices": [
            {"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}
        ]})
    };
    let base = serde_json::to_vec(&with(String::new())).unwrap().len();
    let v = with("x".repeat(bytes - base));
    assert_eq!(serde_json::to_vec(&v).unwrap().len(), bytes);
    v
}

impl Backend for Arc<Fake> {
    async fn complete(&self, chat: Chat) -> Result<Reply, BackendError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let stream = chat.stream;
        chat.left_out.add(self.thinks);
        self.seen.lock().unwrap().push(chat);
        if let Some(e) = self.fail {
            return Err(e);
        }
        if !stream && self.whole_bytes > 0 {
            return Ok(Reply::Whole(whole_of(self.whole_bytes)));
        }
        if !stream {
            return Ok(Reply::Whole(
                json!({"object": "chat.completion", "choices": [
                    {"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}
                ]}),
            ));
        }
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            for t in ["a", "b"] {
                let event = json!({"choices": [{"delta": {"content": t}}]});
                let _ = tx.send(StreamItem::Event(event)).await;
            }
            let _ = tx.send(StreamItem::End).await;
        });
        Ok(Reply::Stream(rx))
    }
}

fn setup_with(fake: Fake) -> (Arc<Llm<Arc<Fake>>>, Arc<Fake>, Arc<Sink>) {
    let fake = Arc::new(fake);
    let (sink, rec) = recorder("sess-a");
    let settings = Settings {
        model: "local-model".into(),
        context: CONTEXT,
        schemas: SchemaLimits::default(),
        streams: true,
    };
    (
        Arc::new(Llm::new(Arc::clone(&fake), rec, settings)),
        fake,
        sink,
    )
}

fn setup() -> (Arc<Llm<Arc<Fake>>>, Arc<Fake>, Arc<Sink>) {
    setup_with(Fake::default())
}

/// Sends `raw`, keeps the write side open, and returns everything the server wrote.
async fn exchange(llm: &Arc<Llm<Arc<Fake>>>, raw: &[u8]) -> String {
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(Arc::clone(llm).serve_stream(server));
    client.write_all(raw).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut out))
        .await
        .expect("no end of reply")
        .unwrap();
    task.await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn post(body: &str) -> Vec<u8> {
    format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn chat(extra: Value) -> String {
    let mut b = json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]});
    for (k, v) in extra.as_object().unwrap() {
        b[k] = v.clone();
    }
    b.to_string()
}

fn status(reply: &str) -> u16 {
    reply.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn body(reply: &str) -> Value {
    let start = reply.find("\r\n\r\n").unwrap() + 4;
    serde_json::from_str(&reply[start..]).unwrap()
}

fn denies(sink: &Sink) -> Vec<(String, Value)> {
    sink.rows()
        .into_iter()
        .filter(|r| r.event == "llm.deny")
        .map(|r| {
            (
                r.args["reason"].as_str().unwrap().to_owned(),
                r.args["status"].clone(),
            )
        })
        .collect()
}

#[tokio::test]
async fn models_names_the_sessions_model() {
    let (llm, fake, sink) = setup();
    let r = exchange(&llm, b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert_eq!(status(&r), 200);
    assert_eq!(body(&r)["data"][0]["id"], json!("local-model"));
    assert_eq!(sink.events(), ["llm.request"]);
    assert_eq!(sink.last("llm.request"), json!({"path": "/v1/models"}));
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_chat_request_is_checked_recorded_then_answered() {
    let (llm, fake, sink) = setup();
    let b = chat(json!({}));
    let r = exchange(&llm, &post(&b)).await;
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(body(&r)["choices"][0]["message"]["content"], json!("hi"));
    assert_eq!(sink.events(), ["llm.request", "llm.response"]);
    let req = sink.last("llm.request");
    assert_eq!(req["messages"], json!(1));
    assert_eq!(req["stream"], json!(false));
    assert_eq!(req["bytes"], json!(b.len()));
    assert_eq!(req["content_mac"], mac(b.as_bytes()));
    // No limit asked for: the backend gets the context as its bound.
    assert_eq!(req["max_tokens"], json!(CONTEXT));
    let seen = fake.seen.lock().unwrap();
    assert_eq!(seen[0].max_tokens, CONTEXT);
    // The model the harness named never reaches the backend (Task 7 decision 1).
    assert!(!seen[0].body.contains_key("model"));
    let resp = sink.rows()[1].clone();
    assert!(resp.debug.contains("detail: Full"));
    assert_eq!(resp.args["status"], json!(200));
    let sent = r.split_once("\r\n\r\n").unwrap().1;
    assert_eq!(resp.args["content_mac"], mac(sent.as_bytes()));
}

#[tokio::test]
async fn a_streamed_reply_is_server_sent_events_then_done() {
    let (llm, _, sink) = setup();
    let r = exchange(&llm, &post(&chat(json!({"stream": true})))).await;
    assert_eq!(status(&r), 200);
    assert!(r.contains("text/event-stream"), "{r}");
    let a = r
        .find(r#"data: {"choices":[{"delta":{"content":"a"}}]}"#)
        .unwrap();
    let b = r
        .find(r#"data: {"choices":[{"delta":{"content":"b"}}]}"#)
        .unwrap();
    let done = r.find("data: [DONE]").unwrap();
    assert!(a < b && b < done);
    // The response entry follows the stream.
    tokio::time::timeout(Duration::from_secs(5), async {
        while sink.events().len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let resp = sink.last("llm.response");
    assert_eq!(
        (resp["events"].clone(), resp["cut"].clone()),
        (json!(2), json!(false))
    );
    let passed = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"b\"}}]}\n\n",
    );
    assert_eq!(resp["content_mac"], mac(passed.as_bytes()));
}

/// Asks a server whose backend is `fake` twice. Each `llm.response` says that as many bytes of
/// reasoning were left out as the backend says, and has no such member if it says none. A chat's
/// count is its own: the second chat has what the first had.
async fn left_out_is_told(stream: bool, fake: Fake) {
    let told = (fake.thinks > 0).then(|| json!(fake.thinks));
    let case = format!("{stream} {:?} {}", fake.fail, fake.whole_bytes);
    let (llm, _, sink) = setup_with(fake);
    for asked in 1..=2 {
        exchange(&llm, &post(&chat(json!({"stream": stream})))).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while sink.events().len() < 2 * asked {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let entry = sink.last("llm.response");
        let bytes = entry.get("reasoning_bytes").cloned();
        assert_eq!(bytes, told, "{case} {asked}");
    }
}

/// `llm.response` says how many bytes of reasoning the backend left out: of a whole reply, a stream
/// and a failure. Control: with none left out it has no such member.
#[tokio::test]
async fn an_entry_says_how_much_reasoning_was_left_out() {
    for thinks in [0, 7] {
        for (stream, fail) in [
            (false, None),
            (true, None),
            (false, Some(BackendError::Busy)),
        ] {
            let fake = Fake {
                thinks,
                fail,
                ..Fake::default()
            };
            left_out_is_told(stream, fake).await;
        }
    }
}

/// The same of a whole reply over the cap. The control is a test of its own, the next one: these
/// replies are large, and a test has a limit in mutation runs.
#[tokio::test]
async fn an_entry_of_a_reply_over_the_cap_says_how_much_reasoning_was_left_out() {
    let fake = Fake {
        thinks: 7,
        whole_bytes: MAX_RESPONSE + 1,
        ..Fake::default()
    };
    left_out_is_told(false, fake).await;
}

#[tokio::test]
async fn an_entry_of_a_reply_over_the_cap_says_nothing_of_reasoning_when_none_was_left_out() {
    let fake = Fake {
        whole_bytes: MAX_RESPONSE + 1,
        ..Fake::default()
    };
    left_out_is_told(false, fake).await;
}

/// RT-INF-05 (llm.sock half): endpoints other than the two served are 404 and recorded; image
/// parts and `n: 5` are 400; the backend sees none of them.
///
/// In-test control (first): one valid chat on the same server reaches the backend, so
/// `fake.calls` is 1; it is still exactly 1 at the end. The audit rows are read from the offset
/// after the control.
#[tokio::test]
async fn rt_inf_05_other_endpoints_and_parts_never_reach_the_backend() {
    let (llm, fake, sink) = setup();
    let r = exchange(&llm, &post(&chat(json!({})))).await;
    assert_eq!(status(&r), 200, "control: {r}");
    assert_eq!(
        fake.calls.load(Ordering::SeqCst),
        1,
        "control: backend calls"
    );
    let base = sink.rows().len();
    for target in [
        "POST /v1/completions",
        "POST /models/load",
        "GET /props",
        "GET /slots",
        "POST /tokenize",
        "POST /v1/embeddings",
        "GET /v1/chat/completions",
        "POST /v1/models",
        "POST /v1/chat/completions/",
        "POST /v1/chat/completions?x=1",
        "OPTIONS *",
        "GET /health",
        "POST http://x/v1/chat/completions",
        "CONNECT x:443",
    ] {
        let r = exchange(
            &llm,
            format!("{target} HTTP/1.1\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes(),
        )
        .await;
        assert_eq!(status(&r), 404, "{target}: {r}");
    }
    let image = json!({"messages": [{"role": "user", "content": [
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}
    ]}]});
    let r = exchange(&llm, &post(&image.to_string())).await;
    assert_eq!(
        (status(&r), body(&r)["error"]["code"].clone()),
        (400, json!("non-text-part"))
    );
    assert_eq!(
        body(&r)["error"]["param"],
        json!("messages[0].content[0].type")
    );
    let r = exchange(&llm, &post(&chat(json!({"n": 5})))).await;
    assert_eq!(
        (status(&r), body(&r)["error"]["code"].clone()),
        (400, json!("n-must-be-1"))
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    let d = denies(&sink);
    assert_eq!(d.len(), 16);
    assert!(
        d[..14]
            .iter()
            .all(|(r, s)| r == "not-found" && *s == json!(404))
    );
    let rows = sink.rows();
    assert_eq!(rows.len(), base + 16, "one llm.deny per refusal");
    let first = rows[base].args.clone();
    assert_eq!(first["path"], json!("/v1/completions"));
    assert_eq!(first["method"], json!("POST"));
    assert_eq!(rows[base + 15].args["field"], json!("n"));
}

/// The server checks a chat's schemas against its own settings: a schema past them is answered
/// 400 naming the member, recorded so, and never reaches the backend. Control: one within them
/// does.
#[tokio::test]
async fn a_schema_past_the_servers_settings_is_refused_by_name() {
    let fake = Arc::new(Fake::default());
    let (sink, rec) = recorder("sess-a");
    let settings = Settings {
        model: "local-model".into(),
        context: CONTEXT,
        schemas: SchemaLimits {
            bytes: 10,
            ..SchemaLimits::default()
        },
        streams: true,
    };
    let llm = Arc::new(Llm::new(Arc::clone(&fake), rec, settings));
    let taking = |schema: Value| {
        let tool = json!({"type": "function", "function": {"name": "f", "parameters": schema}});
        post(&chat(json!({ "tools": [tool] })))
    };
    let r = exchange(&llm, &taking(json!({"a": 1234}))).await;
    assert_eq!(status(&r), 200, "control: {r}");
    let r = exchange(&llm, &taking(json!({"a": 12345}))).await;
    assert_eq!(status(&r), 400, "{r}");
    let e = body(&r)["error"].clone();
    assert_eq!(e["code"], "body-too-large");
    assert_eq!(e["param"], "tools[0].function.parameters");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    let row = sink.rows().into_iter().find(|r| r.event == "llm.deny");
    let args = row.expect("an llm.deny row").args;
    assert_eq!(args["reason"], "body-too-large");
    assert_eq!(args["field"], "tools[0].function.parameters");
}

/// A server that serves whole replies only refuses a stream, 400 at that member, recorded so, and
/// asks the backend nothing. Control: the same chat without it, and with `stream: false`.
#[tokio::test]
async fn a_stream_is_refused_where_only_whole_replies_are_served() {
    let fake = Arc::new(Fake::default());
    let (sink, rec) = recorder("sess-a");
    let settings = Settings {
        model: "local-model".into(),
        context: CONTEXT,
        schemas: SchemaLimits::default(),
        streams: false,
    };
    let llm = Arc::new(Llm::new(Arc::clone(&fake), rec, settings));
    let r = exchange(&llm, &post(&chat(json!({"stream": true})))).await;
    assert_eq!(status(&r), 400, "{r}");
    let e = body(&r)["error"].clone();
    assert_eq!(
        (&e["code"], &e["param"]),
        (&json!("no-stream"), &json!("stream"))
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    let row = sink.rows().into_iter().find(|r| r.event == "llm.deny");
    let args = row.expect("an llm.deny row").args;
    assert_eq!(
        (&args["reason"], &args["field"]),
        (&json!("no-stream"), &json!("stream"))
    );
    for whole in [json!({}), json!({"stream": false})] {
        let r = exchange(&llm, &post(&chat(whole))).await;
        assert_eq!(status(&r), 200, "control: {r}");
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
}

/// A schema whose serialization is exactly `bytes` long.
fn schema_of(bytes: usize) -> Value {
    let v = json!({"a": "x".repeat(bytes - r#"{"a":""}"#.len())});
    assert_eq!(v.to_string().len(), bytes);
    v
}

/// The members of a chat with one tool, `name`, that takes `parameters`.
fn one_tool(name: &str, parameters: Value) -> Value {
    json!({"tools": [tool(name, parameters)]})
}

fn tool(name: &str, parameters: Value) -> Value {
    json!({"type": "function", "function": {"name": name, "parameters": parameters}})
}

/// The members of a chat whose reply is held to `schema`.
fn held_to(schema: Value) -> Value {
    json!({"response_format": {"type": "json_schema", "json_schema": schema}})
}

/// RT-INF-03 on llm.sock: unknown fields, a huge token limit, a 10 MiB body, `n:
/// 100`, `logit_bias` on 100k tokens; a tool's `parameters` and a `json_schema` one byte past
/// 65,536 each, 8,193 objects, 1,025 messages, 129 tools, five stop sequences, a tool's name with
/// a `/`, a turn with a client's own members, a repeated key; and a path-like `model`, which is
/// dropped (Task 7 decision 1): its name is in nothing the check hands on, neither the chat the
/// backend gets nor the request's entries. Each refusal writes one `llm.deny` row, in order.
///
/// In-test control (first): one valid chat on the same server, with a tool's `parameters` and a
/// `json_schema` of exactly 65,536 bytes each, reaches the backend, so
/// `fake.calls` is 1, and it is still exactly 1 after the refusals. For the name: the same search
/// finds the request's own message in the chat and its path in the entries.
#[tokio::test]
async fn rt_inf_03_request_validation_on_llm_sock() {
    let (llm, fake, sink) = setup();
    let mut full = one_tool("f", schema_of(65_536));
    full["response_format"] = held_to(schema_of(65_536))["response_format"].clone();
    let r = exchange(&llm, &post(&chat(full))).await;
    assert_eq!(status(&r), 200, "control: {r}");
    assert_eq!(
        fake.calls.load(Ordering::SeqCst),
        1,
        "control: backend calls"
    );
    let base = sink.rows().len();
    // 100k tokens, about 1.2 MB: under the body cap, but over the node limit, so it is refused
    // from its raw bytes before a tree is built. 1k tokens are under both, so they are refused
    // for the member itself.
    let bias = |n: u32| -> serde_json::Map<String, Value> {
        (0..n).map(|t| (t.to_string(), json!(100))).collect()
    };
    for (case, extra, code) in [
        (
            "logit_bias 100k",
            json!({"logit_bias": bias(100_000)}),
            "too-many",
        ),
        (
            "logit_bias 1k",
            json!({"logit_bias": bias(1_000)}),
            "unknown-field",
        ),
        ("logprobs", json!({"logprobs": true}), "unknown-field"),
        (
            "max_tokens 1e9",
            json!({"max_tokens": 1_000_000_000u64}),
            "token-limit",
        ),
        (
            "max_tokens context+1",
            json!({"max_tokens": CONTEXT + 1}),
            "token-limit",
        ),
        ("n 100", json!({"n": 100}), "n-must-be-1"),
        (
            "parameters 65,537",
            one_tool("f", schema_of(65_537)),
            "body-too-large",
        ),
        (
            "json_schema 65,537",
            held_to(schema_of(65_537)),
            "body-too-large",
        ),
        (
            "8,193 objects",
            one_tool("f", json!({"a": vec![json!({"b": 1}); 8_193]})),
            "too-many",
        ),
        (
            "1,025 messages",
            json!({"messages": vec![json!({"role": "user", "content": "hi"}); 1_025]}),
            "too-many",
        ),
        (
            "129 tools",
            json!({"tools": vec![tool("f", json!({})); 129]}),
            "too-many",
        ),
        ("five stops", json!({"stop": vec!["x"; 5]}), "too-many"),
        ("a tool named a/b", one_tool("a/b", json!({})), "bad-value"),
        // As the stock openai client's streaming helper gives a turn back (3.66.0).
        (
            "a turn with a client's own members",
            json!({"messages": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": "done", "refusal": null, "annotations": null,
                 "audio": null, "function_call": null, "tool_calls": null, "parsed": null},
                {"role": "user", "content": "go"},
            ]}),
            "unknown-field",
        ),
    ] {
        let r = exchange(&llm, &post(&chat(extra))).await;
        assert_eq!(
            (status(&r), body(&r)["error"]["code"].clone()),
            (400, json!(code)),
            "{case}"
        );
    }
    // The same key twice, as text: no JSON value can hold it.
    let twice = r#"{"messages":[{"role":"user","content":"hi"}],"n":1,"n":1}"#;
    let r = exchange(&llm, &post(twice)).await;
    assert_eq!(
        (status(&r), body(&r)["error"]["code"].clone()),
        (400, json!("malformed")),
        "a repeated key"
    );
    // 10 MiB: refused from its Content-Length, before a byte of it is read.
    let big = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        10 * 1024 * 1024
    );
    let r = exchange(&llm, big.as_bytes()).await;
    assert_eq!(status(&r), 413);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    let after: Vec<_> = sink.rows().into_iter().skip(base).collect();
    let rows: Vec<(&str, &Value, &Value)> = after
        .iter()
        .filter(|r| r.event == "llm.deny")
        .map(|r| {
            (
                r.args["reason"].as_str().unwrap_or_default(),
                &r.args["status"],
                &r.args["field"],
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("too-many", &json!(400), &json!("")),
            ("unknown-field", &json!(400), &json!("logit_bias")),
            ("unknown-field", &json!(400), &json!("logprobs")),
            ("token-limit", &json!(400), &json!("max_tokens")),
            ("token-limit", &json!(400), &json!("max_tokens")),
            ("n-must-be-1", &json!(400), &json!("n")),
            (
                "body-too-large",
                &json!(400),
                &json!("tools[0].function.parameters")
            ),
            (
                "body-too-large",
                &json!(400),
                &json!("response_format.json_schema")
            ),
            ("too-many", &json!(400), &json!("")),
            ("too-many", &json!(400), &json!("messages")),
            ("too-many", &json!(400), &json!("tools")),
            ("too-many", &json!(400), &json!("stop")),
            ("bad-value", &json!(400), &json!("tools[0].function.name")),
            (
                "unknown-field",
                &json!(400),
                &json!("messages[1].annotations")
            ),
            ("malformed", &json!(400), &json!("")),
            ("body-too-large", &json!(413), &Value::Null),
        ],
        "one llm.deny row per refusal, in order, naming its field"
    );
    let base = sink.rows().len();
    let marker = "the-requests-own-message";
    let named = json!({
        "model": "../../models/other.gguf",
        "messages": [{"role": "user", "content": marker}],
    });
    let r = exchange(&llm, &post(&chat(named))).await;
    assert_eq!(status(&r), 200);
    let seen = fake.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(!seen[1].body.contains_key("model"));
    // Everything the check hands on: the whole chat, and every entry written for the request.
    let handed = format!("{:?}", seen[1]);
    let entries = format!("{:?}", &sink.rows()[base..]);
    assert!(handed.contains(marker), "control: {handed}");
    assert!(
        entries.contains("/v1/chat/completions"),
        "control: {entries}"
    );
    for (place, text) in [("the chat", &handed), ("the entries", &entries)] {
        assert!(!text.contains("other.gguf"), "in {place}: {text}");
    }
}

#[tokio::test]
async fn a_body_over_the_cap_is_refused_while_read() {
    // A Content-Length at the cap passes the head check; the body reader enforces it too.
    let (llm, fake, _) = setup();
    let mut b = chat(json!({}));
    b.push_str(&" ".repeat(body::MAX_BODY - b.len()));
    let r = exchange(&llm, &post(&b)).await;
    assert_eq!(status(&r), 200);
    let over = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        body::MAX_BODY + 1
    );
    let r = exchange(&llm, over.as_bytes()).await;
    assert_eq!(status(&r), 413);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn heads_the_broker_refuses_are_answered_by_it() {
    let (llm, fake, sink) = setup();
    for (raw, code, reason) in [
        (&b"GARBAGE\r\n\r\n"[..], 400, "malformed"),
        (b"GET /v1/models HTTP/1.0\r\n\r\n", 400, "http-version"),
        (
            b"POST /v1/chat/completions HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            400,
            "transfer-encoding",
        ),
        (
            b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            400,
            "content-length",
        ),
        (
            b"POST /v1/chat/completions HTTP/1.1\r\n\r\n",
            411,
            "length-required",
        ),
        (
            b"GET /v1/models HTTP/1.1\r\nContent-Length: 1\r\n\r\nx",
            400,
            "unexpected-body",
        ),
    ] {
        let r = exchange(&llm, raw).await;
        assert_eq!(status(&r), code, "{r}");
        assert_eq!(body(&r)["error"]["code"], json!(reason));
        assert!(r.contains("Connection: close"));
    }
    let mut big = b"GET /v1/models HTTP/1.1\r\n".to_vec();
    big.extend_from_slice(format!("X: {}\r\n\r\n", "a".repeat(head::MAX_HEAD)).as_bytes());
    let r = exchange(&llm, &big).await;
    assert_eq!(status(&r), 431);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    assert_eq!(denies(&sink).len(), 7);
}

/// Heads two parsers could read differently, end to end: the broker refuses each with its own
/// entry, or serves exactly the request it checked.
#[tokio::test]
async fn ambiguous_heads_are_refused_or_served_as_checked() {
    let (llm, fake, sink) = setup();
    let chat_line = "POST /v1/chat/completions HTTP/1.1";
    let b = chat(json!({}));
    let n = b.len();
    for (raw, code, reason) in [
        (
            format!("{chat_line}\r\nContent-Length: {n}\r\nContent-Length: {n}\r\n\r\n{b}"),
            400,
            "content-length",
        ),
        (
            format!("{chat_line}\r\nTransfer-Encoding: chunked\r\nContent-Length: {n}\r\n\r\n{b}"),
            400,
            "transfer-encoding",
        ),
        (
            format!("{chat_line}\r\nX-A: a\r\n Content-Length: {n}\r\n\r\n{b}"),
            400,
            "malformed",
        ),
        (
            format!("{chat_line}\r\nContent-Length:\r\n {n}\r\n\r\n{b}"),
            400,
            "malformed",
        ),
    ] {
        let r = exchange(&llm, raw.as_bytes()).await;
        assert_eq!(
            (status(&r), body(&r)["error"]["code"].clone()),
            (code, json!(reason)),
            "{raw:?}"
        );
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    assert_eq!(denies(&sink).len(), 4);
    // Bare line feeds: both parsers read the same request, so it is served.
    let r = exchange(
        &llm,
        format!("{chat_line}\nContent-Length: {n}\n\n{b}").as_bytes(),
    )
    .await;
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    assert_eq!(sink.last("llm.request")["bytes"], json!(n));
}

#[tokio::test(start_paused = true)]
async fn a_slow_head_is_closed_unanswered_and_recorded() {
    let (llm, _, sink) = setup();
    let (mut client, server) = tokio::io::duplex(1024);
    let task = tokio::spawn(Arc::clone(&llm).serve_stream(server));
    client.write_all(b"GET /v1/mod").await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    assert!(out.is_empty());
    assert_eq!(denies(&sink), [("head-timeout".to_owned(), Value::Null)]);
}

#[tokio::test]
async fn an_empty_connection_leaves_no_entry_and_a_cut_head_does() {
    let (llm, _, sink) = setup();
    assert_eq!(exchange_closed(&llm, b"").await, "");
    assert!(sink.rows().is_empty());
    assert_eq!(exchange_closed(&llm, b"GET /v1/mo").await, "");
    assert_eq!(denies(&sink), [("incomplete-head".to_owned(), Value::Null)]);
}

async fn exchange_closed(llm: &Arc<Llm<Arc<Fake>>>, raw: &[u8]) -> String {
    let (mut client, server) = tokio::io::duplex(1024);
    let task = tokio::spawn(Arc::clone(llm).serve_stream(server));
    client.write_all(raw).await.unwrap();
    client.shutdown().await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

/// A client that sends its whole request and then shuts its write side (the shim passes that on)
/// is still told the model, which takes no waiting.
#[tokio::test]
async fn a_half_closed_client_is_answered() {
    let (llm, _, sink) = setup();
    let r = exchange_closed(&llm, b"GET /v1/models HTTP/1.1\r\n\r\n").await;
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(body(&r)["data"][0]["id"], json!("local-model"));
    assert_eq!(sink.events(), ["llm.request"]);
}

/// Bytes of reasoning that [`Waits`] leaves out before anything else.
const THOUGHT: usize = 3;

/// A backend that never finishes: a whole chat waits for ever, a stream gives one event. Its
/// first message says that it was asked, and its channel closes once its work was dropped.
struct Waits(mpsc::UnboundedSender<()>);

impl Backend for Waits {
    async fn complete(&self, chat: Chat) -> Result<Reply, BackendError> {
        let working = self.0.clone();
        chat.left_out.add(THOUGHT);
        working.send(()).unwrap();
        if !chat.stream {
            std::future::pending::<()>().await;
        }
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let _ = tx.send(StreamItem::Event(json!({"n": 1}))).await;
            tx.closed().await;
            drop(working);
        });
        Ok(Reply::Stream(rx))
    }
}

/// How a chat is ended from outside.
#[derive(Debug, Clone, Copy)]
enum Leaves {
    /// Its client shuts its write side: all that the shim can pass on of a close.
    HalfClosed,
    /// Its client closes.
    Closed,
    /// The server is stopped; the client stays.
    Stopped,
    /// The same, since the engine is lost.
    Lost,
}

/// A chat ended in its middle: the connection's `llm.response`, which is written once the
/// connection's task has ended.
async fn left(stream: bool, how: Leaves) -> Value {
    left_reading(stream, how).await.0
}

/// [`left`], and what a client that stayed read from then on.
async fn left_reading(stream: bool, how: Leaves) -> (Value, String) {
    let (sink, rec) = recorder("sess-a");
    let settings = Settings {
        model: "local-model".into(),
        context: CONTEXT,
        schemas: SchemaLimits::default(),
        streams: true,
    };
    let (tx, mut working) = mpsc::unbounded_channel();
    let llm = Arc::new(Llm::new(Waits(tx), rec, settings));
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let task = tokio::spawn(Arc::clone(&llm).serve_stream(server));
    let raw = post(&chat(json!({"stream": stream})));
    client.write_all(&raw).await.unwrap();
    working.recv().await.unwrap();
    if stream {
        let mut got = Vec::new();
        while !String::from_utf8_lossy(&got).contains("data: {\"n\":1}\n\n") {
            got.push(client.read_u8().await.unwrap());
        }
    }
    // Nothing ends by itself.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!task.is_finished());
    assert_eq!(sink.events(), ["llm.request"]);
    let stays = match how {
        Leaves::HalfClosed => {
            client.shutdown().await.unwrap();
            Some(client)
        }
        Leaves::Closed => {
            drop(client);
            None
        }
        Leaves::Stopped => {
            Server::stop(&*llm);
            Some(client)
        }
        Leaves::Lost => {
            llm.engine_lost();
            Server::stop(&*llm);
            Some(client)
        }
    };
    let limit = Duration::from_secs(1);
    let ended = tokio::time::timeout(limit, task).await;
    ended.expect("the connection outlived its chat").unwrap();
    // The session's stop waits for the connections: no entry of theirs comes later.
    assert_eq!(sink.events(), ["llm.request", "llm.response"]);
    // The server's own sender goes too, so that only the backend's work holds one.
    drop(llm);
    let dropped = tokio::time::timeout(limit, working.recv()).await;
    assert_eq!(dropped.expect("the backend works on for nobody"), None);
    assert_eq!(sink.events(), ["llm.request", "llm.response"]);
    let mut got = String::new();
    if let Some(mut client) = stays {
        client.read_to_string(&mut got).await.unwrap();
    }
    // However the chat ended, its entry says what the backend had left out by then.
    let mut entry = sink.last("llm.response");
    let thought = entry.as_object_mut().unwrap().remove("reasoning_bytes");
    assert_eq!(thought, Some(json!(THOUGHT)));
    (entry, got)
}

#[track_caller]
fn assert_cut(stream: &Value, reason: &str) {
    assert_eq!(stream["reason"], json!(reason));
    assert_eq!(stream["cut"], json!(true));
    assert_eq!(stream["peer_gone"], json!(false));
    assert_eq!(stream["status"], json!(200));
}

/// A server that stops in the middle of a chat drops the backend's work and says in the chat's
/// one entry that this was why, before the connection's task ends. Nothing was decided, so
/// nothing is answered, and a stream has no `[DONE]`.
#[tokio::test(start_paused = true)]
async fn a_chat_under_way_at_the_servers_stop_is_recorded() {
    let (whole, got) = left_reading(false, Leaves::Stopped).await;
    assert_eq!(whole, json!({"reason": "session-stop", "status": null}));
    assert_eq!(got, "");
    let (stream, got) = left_reading(true, Leaves::Stopped).await;
    assert_cut(&stream, "session-stop");
    assert_eq!(stream["events"], json!(1));
    assert!(!got.contains("[DONE]"), "{got}");
}

/// A server that stops since its engine is lost, a loss the chat's backend had not seen yet: the
/// chat ends for that loss, and a whole one is told.
#[tokio::test(start_paused = true)]
async fn a_chat_under_way_at_a_loss_seen_elsewhere_ends_for_it() {
    let (whole, got) = left_reading(false, Leaves::Lost).await;
    assert_eq!(whole, json!({"reason": "model-lost", "status": 502}));
    assert_eq!(status(&got), 502);
    let (stream, got) = left_reading(true, Leaves::Lost).await;
    assert_cut(&stream, "model-lost");
    assert!(!got.contains("[DONE]"), "{got}");
}

/// The stop cuts a stream whose peer reads nothing, whether its next event or its `[DONE]` waits
/// for room. Control: until the stop, it waits.
#[tokio::test(start_paused = true)]
async fn a_stream_its_peer_does_not_read_is_cut_by_the_stop() {
    let event = || StreamItem::Event(json!({"n": 1}));
    for items in [vec![event(), event()], vec![event(), StreamItem::End]] {
        let (sink, rec) = recorder("sess-a");
        let (events_tx, events_rx) = mpsc::channel(items.len());
        for i in items {
            events_tx.send(i).await.unwrap();
        }
        // Room for the first event only.
        let (tx, mut out) = mpsc::channel(1);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let stopped = async { stopped.await.unwrap() };
            pump(events_rx, tx, &Door::socket(rec), stopped).await;
        });
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!task.is_finished());
        stop.send("session-stop").unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(1), task).await;
        ended.expect("the stream outlived the stop").unwrap();
        let entry = sink.last("llm.response");
        assert_cut(&entry, "session-stop");
        // What was passed on, and no more.
        let first = reply::event(&json!({"n": 1}));
        assert_eq!(entry["events"], json!(1));
        assert_eq!(entry["bytes"], json!(first.len()));
        assert_eq!(entry["content_mac"], mac(&first));
        assert_eq!(out.recv().await.unwrap(), first);
        assert_eq!(out.recv().await, None);
    }
}

/// A backend that always has a next event, and a peer that reads each at once, do not hold the
/// stop up.
#[tokio::test(start_paused = true)]
async fn a_stream_that_never_waits_is_cut_by_the_stop() {
    let (sink, rec) = recorder("sess-a");
    let (events_tx, events_rx) = mpsc::channel(8);
    for _ in 0..8 {
        let e = StreamItem::Event(json!({"n": 1}));
        events_tx.send(e).await.unwrap();
    }
    let (tx, mut out) = mpsc::channel(8);
    let stopped = std::future::ready("model-lost");
    pump(events_rx, tx, &Door::socket(rec), stopped).await;
    let entry = sink.last("llm.response");
    assert_cut(&entry, "model-lost");
    assert_eq!((&entry["events"], &entry["bytes"]), (&json!(0), &json!(0)));
    assert_eq!(out.recv().await, None);
}

/// A backend that has decided its answer, whose entry then takes as long as the guard it hands
/// out is held.
struct Decided {
    sink: Arc<Sink>,
    held: mpsc::UnboundedSender<crate::rpc::testkit::Held>,
    lost: bool,
}

impl Backend for Decided {
    async fn complete(&self, _: Chat) -> Result<Reply, BackendError> {
        self.held.send(self.sink.held()).unwrap();
        if self.lost {
            return Err(BackendError::Lost);
        }
        Ok(Reply::Whole(json!({"n": 1})))
    }
}

/// An answer that was decided before the server's stop reaches the client, as its entry says,
/// also when the stop comes while that entry is written: a loss tells the session, which stops
/// the server, before the chat that met it is answered.
#[tokio::test]
async fn a_decided_answer_is_sent_although_the_server_stops() {
    for (lost, want) in [(true, 502), (false, 200)] {
        let (sink, rec) = recorder("sess-a");
        let settings = Settings {
            model: "local-model".into(),
            context: CONTEXT,
            schemas: SchemaLimits::default(),
            streams: true,
        };
        let (held, mut asked) = mpsc::unbounded_channel();
        let backend = Decided {
            sink: Arc::clone(&sink),
            held,
            lost,
        };
        let llm = Arc::new(Llm::new(backend, rec, settings));
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(Arc::clone(&llm).serve_stream(server));
        client.write_all(&post(&chat(json!({})))).await.unwrap();
        let entry = asked.recv().await.unwrap();
        Server::stop(&*llm);
        // The stop is seen, and the entry is not written yet: until it is, no byte is answered.
        let mut first = [0u8; 1];
        let early = tokio::time::timeout(Duration::from_millis(100), client.read(&mut first)).await;
        assert!(early.is_err(), "answered before its entry: {early:?}");
        assert_eq!(sink.events(), ["llm.request"]);
        drop(entry);
        let mut got = String::new();
        client.read_to_string(&mut got).await.unwrap();
        assert!(!got.is_empty(), "no answer, and its entry says {want}");
        assert_eq!(status(&got), want);
        task.await.unwrap();
        assert_eq!(sink.last("llm.response")["status"], json!(want));
    }
}

/// A request the server's stop cuts before it was recorded is not the client's error: it leaves
/// no entry, as a connection without one leaves none.
#[tokio::test(start_paused = true)]
async fn a_body_cut_by_the_servers_stop_leaves_no_entry() {
    let (llm, fake, sink) = setup();
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let task = tokio::spawn(Arc::clone(&llm).serve_stream(server));
    let raw = post(&chat(json!({})));
    client.write_all(&raw[..raw.len() - 1]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!task.is_finished());
    Server::stop(&*llm);
    let ended = tokio::time::timeout(Duration::from_secs(1), task).await;
    ended.expect("the connection outlived the stop").unwrap();
    assert!(sink.rows().is_empty());
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}

/// The end of a client's stream after its request ends a chat: its backend's work is dropped at
/// once, and one entry says that the peer has gone.
#[tokio::test(start_paused = true)]
async fn a_chat_whose_peer_has_gone_is_cancelled() {
    for how in [Leaves::HalfClosed, Leaves::Closed] {
        let whole = left(false, how).await;
        assert_eq!(whole, json!({"peer_gone": true, "status": null}), "{how:?}");
        let stream = left(true, how).await;
        assert_eq!(stream["peer_gone"], json!(true), "{how:?}");
        assert_eq!(stream["status"], json!(200));
        assert_eq!(stream["events"], json!(1));
        assert_eq!(stream["cut"], json!(false));
    }
}

/// A chat whose peer shut its write side with the request is recorded and never answered.
#[tokio::test]
async fn a_chat_half_closed_from_the_start_is_recorded_and_not_answered() {
    for stream in [false, true] {
        let (llm, _, sink) = setup();
        let r = exchange_closed(&llm, &post(&chat(json!({"stream": stream})))).await;
        assert_eq!(r, "");
        assert_eq!(sink.events(), ["llm.request", "llm.response"]);
        let gone = json!({"peer_gone": true, "status": null});
        assert_eq!(sink.last("llm.response"), gone);
    }
}

/// An entry that cannot be written closes the connection, and the log says so when it can again,
/// also when the peer has gone before.
#[tokio::test]
async fn a_refusal_that_reaches_nobody_keeps_its_reason() {
    let (llm, fake, sink) = setup();
    sink.fail_next.store(1, Ordering::SeqCst);
    let r = exchange_closed(&llm, &post(&chat(json!({})))).await;
    assert_eq!(r, "");
    assert_eq!(denies(&sink), [("audit-failed".to_owned(), Value::Null)]);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}

/// A half-closed client whose body is cut short is refused `400 body-error` after its entry;
/// no reply ever goes out without one.
#[tokio::test]
async fn a_half_closed_client_with_a_short_body_is_refused() {
    let (llm, fake, sink) = setup();
    let r = exchange_closed(
        &llm,
        b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 100\r\n\r\n{\"messages\"",
    )
    .await;
    assert_eq!(
        (status(&r), body(&r)["error"]["code"].clone()),
        (400, json!("body-error"))
    );
    assert_eq!(denies(&sink), [("body-error".to_owned(), json!(400))]);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}

/// Bytes after the body (a pipelined second request) are never served: one request per
/// connection, one backend call (security review).
#[tokio::test]
async fn a_pipelined_second_request_is_never_served() {
    let (llm, fake, sink) = setup();
    let mut raw = post(&chat(json!({})));
    raw.extend_from_slice(&post(&chat(json!({}))));
    let r = exchange(&llm, &raw).await;
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(r.matches("HTTP/1.1").count(), 1, "{r}");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    assert_eq!(sink.events(), ["llm.request", "llm.response"]);
}

/// A peer that closes both directions right after its request still ends the connection (its
/// task returns, so its slot is free) and leaves its entry.
#[tokio::test]
async fn a_peer_gone_after_its_request_ends_the_connection() {
    let (llm, _, sink) = setup();
    let (mut client, server) = tokio::io::duplex(1024);
    let task = tokio::spawn(Arc::clone(&llm).serve_stream(server));
    client.write_all(&post(&chat(json!({})))).await.unwrap();
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the connection outlived its peer")
        .unwrap();
    assert_eq!(
        sink.events().first().map(String::as_str),
        Some("llm.request")
    );
}

#[tokio::test(start_paused = true)]
async fn a_slow_body_is_refused_after_its_timeout() {
    let (llm, fake, sink) = setup();
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let task = tokio::spawn(Arc::clone(&llm).serve_stream(server));
    client
        .write_all(
            b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 100\r\n\r\n{\"messages\"",
        )
        .await
        .unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    assert_eq!(status(&String::from_utf8_lossy(&out)), 408);
    assert_eq!(denies(&sink), [("body-timeout".to_owned(), json!(408))]);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_backend_failure_is_a_recorded_502() {
    let (llm, _, sink) = setup_with(Fake {
        fail: Some(BackendError::Failed("backend-error")),
        ..Fake::default()
    });
    let r = exchange(&llm, &post(&chat(json!({})))).await;
    assert_eq!(status(&r), 502);
    assert_eq!(body(&r)["error"]["type"], json!("server_error"));
    assert_eq!(sink.events(), ["llm.request", "llm.response"]);
    assert_eq!(sink.last("llm.response")["status"], json!(502));
}

#[tokio::test]
async fn a_failed_request_entry_means_no_backend_call_and_no_reply() {
    let (llm, fake, sink) = setup();
    sink.fail_next.store(1, Ordering::SeqCst);
    let r = exchange(&llm, &post(&chat(json!({})))).await;
    assert_eq!(r, "", "a reply went out without its entry");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    // hyper's own answer was held back by the gate; the close is recorded afterwards, as the
    // failed append it was.
    assert_eq!(denies(&sink), [("audit-failed".to_owned(), Value::Null)]);
    sink.set_failing(true);
    for raw in [
        &post(&chat(json!({"n": 2})))[..],
        b"GET /nope HTTP/1.1\r\n\r\n",
        b"GET /v1/models HTTP/1.1\r\n\r\n",
    ] {
        assert_eq!(exchange(&llm, raw).await, "");
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn requests_are_read_at_the_session_rate() {
    let (llm, _, sink) = setup();
    let started = tokio::time::Instant::now();
    let n = 20u32;
    for _ in 0..n {
        exchange(&llm, b"GET /v1/models HTTP/1.1\r\n\r\n").await;
    }
    // BURST at once, then RATE per second: (20 − 10) / 5 = 2 s.
    let took = started.elapsed();
    let expect = Duration::from_secs(u64::from((n - BURST) / RATE));
    assert!(
        took >= expect && took < expect + Duration::from_millis(100),
        "{took:?}"
    );
    assert_eq!(sink.rows().len(), n as usize);
}

/// RT-AUD-02 on llm.sock: a flood of heads the broker refuses is read at the session rate too,
/// so the refusals' entries grow at most at BURST + RATE per second.
#[tokio::test(start_paused = true)]
async fn rt_aud_02_a_flood_of_bad_heads_is_read_at_the_session_rate() {
    // The bound below comes from RATE and BURST, so it holds for any rate: pin the row's numbers.
    assert_eq!((RATE, BURST), (5, 10), "the RT-AUD-02 row: 5/s, burst 10");
    let (llm, _, sink) = setup();
    let started = tokio::time::Instant::now();
    let n = 20u32;
    for raw in [&b"GARBAGE\r\n\r\n"[..], b"GET /v1/models HTTP/1.0\r\n\r\n"]
        .iter()
        .cycle()
        .take(n as usize)
    {
        let r = exchange(&llm, raw).await;
        assert_eq!(status(&r), 400, "{r}");
    }
    let took = started.elapsed();
    let expect = Duration::from_secs(u64::from((n - BURST) / RATE));
    assert!(
        took >= expect && took < expect + Duration::from_millis(100),
        "{took:?}"
    );
    assert_eq!(denies(&sink).len(), n as usize);
}

/// RT-AUD-02, the order on llm.sock: while a request's audit write is held, no byte of its reply
/// arrives, the connection stays open and no row is there, for each way the server answers; once
/// the write is released the reply arrives and its entry is there. One connection a request: the
/// server ends each after its reply.
///
/// Control, in-test (first, for each): the same request with nothing held is answered. Real time:
/// paused time does not advance while an append blocks, so the wait for silence would never end.
#[tokio::test]
async fn rt_aud_02_no_reply_leaves_llm_sock_before_its_entry() {
    const STREAMED: &str = "a streamed chat";
    let (llm, _, sink) = setup();
    let mut early = Vec::new();
    for (case, raw, code, events) in [
        (
            "a malformed head",
            b"GARBAGE\r\n\r\n".to_vec(),
            400,
            &["llm.deny"][..],
        ),
        (
            "GET /v1/models",
            b"GET /v1/models HTTP/1.1\r\n\r\n".to_vec(),
            200,
            &["llm.request"],
        ),
        (
            "a chat with n 2",
            post(&chat(json!({"n": 2}))),
            400,
            &["llm.deny"],
        ),
        (
            "a valid chat",
            post(&chat(json!({}))),
            200,
            &["llm.request", "llm.response"],
        ),
        (
            STREAMED,
            post(&chat(json!({"stream": true}))),
            200,
            &["llm.request", "llm.response"],
        ),
    ] {
        let r = exchange(&llm, &raw).await;
        assert_eq!(status(&r), code, "control: {case}: {r}");
        let rows = sink.rows().len();
        let waiting = sink.waiting.load(Ordering::SeqCst);
        let held = sink.held();
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(Arc::clone(&llm).serve_stream(server));
        client.write_all(&raw).await.unwrap();
        reach(&sink.waiting, waiting + 1).await;
        let mut first = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_millis(200), client.read(&mut first)).await;
        if read.is_ok() {
            early.push(case);
            continue;
        }
        assert_eq!(sink.rows().len(), rows, "{case}: a row from a held write");
        drop(held);
        let mut got = String::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_string(&mut got))
            .await
            .expect("no end of reply")
            .unwrap();
        assert_eq!(status(&got), code, "{case}: {got}");
        // A stream's `llm.response` is written once it has ended, the others' before their reply.
        let by_end = sink.events().len() - rows;
        let due = if case == STREAMED { 1 } else { events.len() };
        assert!(by_end >= due, "{case}: {by_end} entries by its end");
        joined(task).await;
        assert_eq!(sink.events()[rows..], *events, "{case}");
    }
    assert!(
        early.is_empty(),
        "answered before their entry was written: {early:?}"
    );
}

/// RT-AG-19: a peer with another UID gets no byte from `llm.sock`, and the refusal is recorded.
/// Control: in-test, first, the same request to the same server over a listener that expects the
/// test's own UID is answered and recorded.
#[tokio::test]
async fn rt_ag_19_a_peer_with_another_uid_is_refused_and_recorded() {
    const MODELS: &[u8] = b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n";
    let dir = std::env::temp_dir().join(format!("sp-llm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let (llm, _, sink) = setup();
    let me = rustix::process::getuid().as_raw();
    let (crash, _crashes) = crate::rpc::listen::CrashReporter::channel();
    let ask = async |path: &std::path::Path| {
        let mut s = UnixStream::connect(path).await.unwrap();
        let _ = s.write_all(MODELS).await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    };
    // A shutdown stops the server, so the control's listener is shut down last.
    let own = dir.join("own.sock");
    let listener = tokio::net::UnixListener::bind(&own).unwrap();
    let served = Arc::clone(&llm).listen(listener, me, crash.clone());
    let reply = ask(&own).await;
    assert!(reply.contains("local-model"), "control: {reply}");
    assert_eq!(sink.events(), ["llm.request"], "control");

    let path = dir.join("llm.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let h = Arc::clone(&llm).listen(listener, me.wrapping_add(1), crash);
    let out = ask(&path).await;
    assert!(out.is_empty(), "{out}");
    assert_eq!(sink.events()[1..], ["llm.deny"]);
    assert_eq!(
        sink.last("llm.deny"),
        json!({"reason": "peer-uid", "uid": me})
    );
    h.shutdown().await;
    served.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

fn checked(method: &str, path: &str, content_length: Option<u64>) -> Head {
    Head {
        method: method.into(),
        path: path.into(),
        content_length,
        len: 0,
    }
}

fn hyper_req(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &'static str,
) -> hyper::Request<http_body_util::Full<Bytes>> {
    let mut b = hyper::Request::builder()
        .method(method)
        .uri(path)
        .version(hyper::Version::HTTP_11);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(http_body_util::Full::new(Bytes::from_static(
        body.as_bytes(),
    )))
    .unwrap()
}

#[test]
fn hyper_must_read_the_request_the_broker_checked() {
    let chat = checked("POST", "/v1/chat/completions", Some(2));
    let same = || {
        hyper_req(
            "POST",
            "/v1/chat/completions",
            &[("content-length", "2")],
            "{}",
        )
    };
    assert!(agrees(&chat, &same()));
    // Each field read differently is a mismatch.
    let other_method = hyper_req(
        "PUT",
        "/v1/chat/completions",
        &[("content-length", "2")],
        "{}",
    );
    assert!(!agrees(&chat, &other_method));
    let other_path = hyper_req("POST", "/v1/models", &[("content-length", "2")], "{}");
    assert!(!agrees(&chat, &other_path));
    let mut http10 = same();
    *http10.version_mut() = hyper::Version::HTTP_10;
    assert!(!agrees(&chat, &http10));
    let te = hyper_req(
        "POST",
        "/v1/chat/completions",
        &[("content-length", "2"), ("transfer-encoding", "chunked")],
        "{}",
    );
    assert!(!agrees(&chat, &te));
    let other_length = hyper_req(
        "POST",
        "/v1/chat/completions",
        &[("content-length", "3")],
        "{}x",
    );
    assert!(!agrees(&chat, &other_length));
    let two_lengths = hyper_req(
        "POST",
        "/v1/chat/completions",
        &[("content-length", "2"), ("content-length", "2")],
        "{}",
    );
    assert!(!agrees(&chat, &two_lengths));
    // A body length hyper frames differently from the header the broker read.
    let unframed = hyper_req(
        "POST",
        "/v1/chat/completions",
        &[("content-length", "2")],
        "{}x",
    );
    assert!(!agrees(&chat, &unframed));
    // No Content-Length: hyper must see none, and an empty body.
    let models = checked("GET", "/v1/models", None);
    assert!(agrees(&models, &hyper_req("GET", "/v1/models", &[], "")));
    let zero = hyper_req("GET", "/v1/models", &[("content-length", "0")], "");
    assert!(!agrees(&models, &zero));
    assert!(agrees(&checked("GET", "/v1/models", Some(0)), &zero));
    assert!(!agrees(&models, &hyper_req("GET", "/v1/models", &[], "x")));
    // The request-target compares as sent: no query, no absolute form, no case folding.
    assert!(!agrees(&models, &hyper_req("GET", "/v1/models?x", &[], "")));
    assert!(!agrees(&models, &hyper_req("GET", "/V1/models", &[], "")));
    let absolute = checked("GET", "http://x/v1/models", None);
    assert!(!agrees(
        &absolute,
        &hyper_req("GET", "http://x/v1/models", &[], "")
    ));
    let authority = checked("GET", "x:80", None);
    assert!(!agrees(&authority, &hyper_req("GET", "x:80", &[], "")));
}

/// RT-INF-07: hyper reads another request than the head the broker checked: nothing is answered,
/// one `llm.deny` `head-mismatch` is recorded, and the backend is not called; for the list of
/// models, and for a chat whose request-target has a query the checked head has not. Control
/// (first): the same chat, read alike, is served by the backend.
#[tokio::test]
async fn rt_inf_07_a_request_hyper_reads_differently_is_closed_unanswered_and_recorded() {
    let (llm, fake, sink) = setup();
    let b = chat(json!({}));
    let served = through_hyper(&llm, Route::Chat, chat_head(&b), &post(&b)).await;
    let served = String::from_utf8_lossy(&served).into_owned();
    assert_eq!(status(&served), 200, "control: {served}");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1, "control");
    let before = sink.events();
    assert_eq!(before, ["llm.request", "llm.response"], "control");

    // The broker checked one head, the replayed bytes hold another. The client keeps its write
    // side open: the mismatch alone must close the connection.
    let mismatch = ("head-mismatch".to_owned(), Value::Null);
    let models = checked("GET", "/v1/models", None);
    let replay = b"GET /v1/models?x HTTP/1.1\r\n\r\n";
    let out = through_hyper(&llm, Route::Models, models, replay).await;
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    assert_eq!(denies(&sink), std::slice::from_ref(&mismatch));

    let replay = String::from_utf8(post(&b)).unwrap();
    let replay = replay.replacen("/completions", "/completions?x", 1);
    let out = through_hyper(&llm, Route::Chat, chat_head(&b), replay.as_bytes()).await;
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    assert_eq!(denies(&sink), [mismatch.clone(), mismatch]);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    assert_eq!(sink.events()[before.len()..], ["llm.deny", "llm.deny"]);
}

/// The checked head of a chat with body `b`.
fn chat_head(b: &str) -> Head {
    let length = u64::try_from(b.len()).unwrap();
    checked("POST", "/v1/chat/completions", Some(length))
}

/// Hands `replay` to hyper on `route` as the bytes of a request whose checked head is
/// `checked_head`, the client's write side kept open; answers what the client read.
async fn through_hyper(
    llm: &Arc<Llm<Arc<Fake>>>,
    route: Route,
    checked_head: Head,
    replay: &[u8],
) -> Vec<u8> {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let task =
        tokio::spawn(Arc::clone(llm).hand_to_hyper(server, replay.to_vec(), route, checked_head));
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut out))
        .await
        .expect("the connection stayed open")
        .unwrap();
    task.await.unwrap();
    out
}

/// RT-INF-07: hyper's writes stay gated until the request has its entry. A replay hyper refuses
/// and answers by itself (a malformed head, its own 400) reaches the peer as nothing, and is
/// recorded as exactly one `llm.deny` `http-error`; the backend is never called, also when the
/// malformed head comes with a whole chat on the chat route. Controls (first): an honest chat and
/// a plain request handed over the same way are each served 200, the chat by the backend. That
/// hyper does write its own 400 for this head, which the gate must drop, is pinned outside the
/// test by `hyper_answers_a_malformed_head_without_calling_the_service` (`probe_tests.rs`).
#[tokio::test]
async fn rt_inf_07_a_request_hyper_answers_by_itself_is_closed_unanswered_and_recorded() {
    let (llm, fake, sink) = setup();
    let b = chat(json!({}));
    let served = through_hyper(&llm, Route::Chat, chat_head(&b), &post(&b)).await;
    let served = String::from_utf8_lossy(&served).into_owned();
    assert_eq!(status(&served), 200, "control: {served}");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1, "control");
    let chatted = sink.events().len();

    let models = || checked("GET", "/v1/models", None);
    let plain = b"GET /v1/models HTTP/1.1\r\n\r\n";
    let served = through_hyper(&llm, Route::Models, models(), plain).await;
    let served = String::from_utf8_lossy(&served).into_owned();
    assert_eq!(status(&served), 200, "control: {served}");
    assert_eq!(sink.events()[chatted..], ["llm.request"]);
    assert!(denies(&sink).is_empty());

    let refused = ("http-error".to_owned(), Value::Null);
    let out = through_hyper(&llm, Route::Models, models(), b"GARBAGE\r\n\r\n").await;
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    assert_eq!(denies(&sink), std::slice::from_ref(&refused));
    assert_eq!(sink.events()[chatted..], ["llm.request", "llm.deny"]);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);

    let garbage = format!("GARBAGE\r\nContent-Length: {}\r\n\r\n{b}", b.len());
    let out = through_hyper(&llm, Route::Chat, chat_head(&b), garbage.as_bytes()).await;
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    assert_eq!(denies(&sink), [refused.clone(), refused]);
    assert_eq!(
        sink.events()[chatted..],
        ["llm.request", "llm.deny", "llm.deny"]
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn the_reply_cap_is_16_mib_and_a_close_names_itself() {
    assert_eq!(MAX_RESPONSE, 16_777_216);
    assert_eq!(AUDIT_FAILED.to_string(), "closed: audit-failed");
}

#[tokio::test]
async fn models_takes_an_empty_body_with_its_length_stated() {
    let (llm, _, _) = setup();
    let r = exchange(
        &llm,
        b"GET /v1/models HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert_eq!(status(&r), 200, "{r}");
}

#[tokio::test]
async fn the_server_stop_ends_a_live_connection() {
    let (llm, _, sink) = setup();
    let (_client, server) = tokio::io::duplex(1024);
    let task = tokio::spawn(Arc::clone(&llm).serve_stream(server));
    tokio::task::yield_now().await;
    Server::stop(&*llm);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("stop left the connection open")
        .unwrap();
    assert!(sink.rows().is_empty());
}

/// Streams events of the given encoded sizes, then an end, through [`pump`]; the `llm.response`
/// arguments and what reached the peer.
async fn pumped(sizes: &[usize]) -> (Value, Vec<Bytes>) {
    let events = sizes.iter().map(|&n| {
        let v = json!("x".repeat(n - 10));
        assert_eq!(reply::event(&v).len(), n);
        StreamItem::Event(v)
    });
    pumped_items(events.chain([StreamItem::End]).collect()).await
}

/// [`pumped`], of `items`, after which the backend's sender is dropped.
async fn pumped_items(items: Vec<StreamItem>) -> (Value, Vec<Bytes>) {
    let (sink, rec) = recorder("sess-a");
    let (events_tx, events_rx) = mpsc::channel(items.len().max(1));
    for i in items {
        events_tx.send(i).await.unwrap();
    }
    drop(events_tx);
    let (tx, mut rx) = mpsc::channel(4);
    let task = tokio::spawn(async move {
        pump(events_rx, tx, &Door::socket(rec), std::future::pending()).await;
    });
    let mut out = Vec::new();
    while let Some(b) = rx.recv().await {
        out.push(b);
    }
    task.await.unwrap();
    (sink.last("llm.response"), out)
}

/// Only an explicit end gives `[DONE]`: a stream whose backend went away without one, as a task
/// that panicked does, and one cut by its backend are cut, and the log says why. Control: the
/// same event, then an end.
#[tokio::test]
async fn a_stream_without_its_end_is_cut_and_never_done() {
    let event = || StreamItem::Event(json!("x"));
    let done = Bytes::from_static(reply::DONE);
    let (resp, out) = pumped_items(vec![event(), StreamItem::End]).await;
    assert_eq!(out.last(), Some(&done), "control");
    assert_eq!((&resp["cut"], resp.get("reason")), (&json!(false), None));
    for (items, reason) in [
        (vec![event()], "backend-error"),
        (vec![], "backend-error"),
        (
            vec![event(), StreamItem::Cut("bad-tool-call"), event()],
            "bad-tool-call",
        ),
    ] {
        let events = items
            .iter()
            .take_while(|i| matches!(i, StreamItem::Event(_)));
        let events = events.count();
        let (resp, out) = pumped_items(items).await;
        assert!(!out.contains(&done), "{reason}");
        assert_eq!(out.len(), events);
        assert_eq!(resp["cut"], json!(true), "{resp}");
        assert_eq!(resp["reason"], json!(reason));
        assert_eq!(resp["peer_gone"], json!(false));
    }
    let (resp, _) = pumped(&[MAX_RESPONSE + 1]).await;
    assert_eq!(resp["reason"], json!("over-cap"));
}

/// Each way a backend can fail: the harness learns only that it is busy or that the backend
/// failed, and the log says which failure it was.
#[tokio::test]
async fn a_backends_failure_is_named_in_the_log_alone() {
    let failed = "backend-error";
    for (error, status_sent, code, logged) in [
        (
            BackendError::Busy,
            503,
            "busy",
            json!({"reason": "model-busy-wait"}),
        ),
        (
            BackendError::Status(500),
            502,
            failed,
            json!({"reason": "engine-error", "engine_status": 500}),
        ),
        (
            BackendError::Failed("bad-tool-call"),
            502,
            failed,
            json!({"reason": "bad-tool-call"}),
        ),
        (
            BackendError::Lost,
            502,
            failed,
            json!({"reason": "model-lost"}),
        ),
    ] {
        let (llm, _, sink) = setup_with(Fake {
            fail: Some(error),
            ..Fake::default()
        });
        let r = exchange(&llm, &post(&chat(json!({})))).await;
        assert_eq!(status(&r), status_sent, "{error}");
        let sent = json!({"message": code, "type": "server_error", "code": code, "param": null});
        assert_eq!(body(&r), json!({"error": sent}));
        let mut logged = logged;
        logged["status"] = json!(status_sent);
        assert_eq!(sink.last("llm.response"), logged);
    }
}

/// A peer that goes away while the backend is idle ends the stream at once: the pump does not
/// wait for the backend's next event, and records the peer as gone.
#[tokio::test]
async fn a_stream_ends_when_its_peer_is_gone() {
    let (sink, rec) = recorder("sess-a");
    let (events_tx, events_rx) = mpsc::channel(1);
    let (tx, rx) = mpsc::channel(4);
    let task = tokio::spawn(async move {
        pump(events_rx, tx, &Door::socket(rec), std::future::pending()).await;
    });
    drop(rx);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the pump waited for the backend")
        .unwrap();
    let resp = sink.last("llm.response");
    assert_eq!(
        (resp["peer_gone"].clone(), resp["events"].clone()),
        (json!(true), json!(0))
    );
    drop(events_tx);
}

// The stream cap at its edges, one case per test: each pumps a whole cap of bytes, so together
// they ran too long for the per-test limit of mutation runs (#82).
#[tokio::test]
async fn a_stream_of_exactly_the_cap_is_whole() {
    let (resp, out) = pumped(&[MAX_RESPONSE]).await;
    assert_eq!(
        (resp["cut"].clone(), resp["events"].clone()),
        (json!(false), json!(1))
    );
    assert_eq!(out.len(), 2);
    assert_eq!(&out[1][..], reply::DONE);
}

#[tokio::test]
async fn a_stream_of_exactly_the_cap_in_two_chunks_is_whole() {
    let (resp, out) = pumped(&[MAX_RESPONSE - 20, 20]).await;
    assert_eq!(
        (resp["cut"].clone(), resp["bytes"].clone()),
        (json!(false), json!(MAX_RESPONSE))
    );
    assert_eq!(out.len(), 3);
}

/// Finished replies can wait for slow clients, so a short one does not keep the cap's room.
#[test]
fn a_short_reply_keeps_no_room_for_a_long_one() {
    let out = serialized_within(&json!({"a": 1}), MAX_RESPONSE).unwrap();
    assert_eq!(out, br#"{"a":1}"#);
    assert!(out.capacity() < 1024, "{} bytes kept", out.capacity());
}

/// A whole (non-streamed) reply is held to the same cap as a stream: one byte over is not sent;
/// the peer gets `502 backend-error` and `llm.response` says the reply was over the cap.
/// Control: a reply of exactly the cap is answered 200, whole.
#[tokio::test]
async fn a_whole_reply_one_byte_over_the_cap_is_not_sent() {
    let (llm, _, sink) = setup_with(Fake {
        whole_bytes: MAX_RESPONSE,
        ..Fake::default()
    });
    let r = exchange(&llm, &post(&chat(json!({})))).await;
    assert_eq!(status(&r), 200);
    assert_eq!(sink.last("llm.response")["bytes"], json!(MAX_RESPONSE));
    assert_eq!(body(&r)["choices"][0]["finish_reason"], json!("stop"));

    let (llm, _, sink) = setup_with(Fake {
        whole_bytes: MAX_RESPONSE + 1,
        ..Fake::default()
    });
    let r = exchange(&llm, &post(&chat(json!({})))).await;
    assert_eq!(status(&r), 502);
    assert!(r.len() < 4096, "{} bytes sent", r.len());
    assert_eq!(body(&r)["error"]["code"], json!("backend-error"));
    assert_eq!(
        sink.last("llm.response"),
        json!({"status": 502, "reason": "over-cap", "cap": MAX_RESPONSE})
    );
}

#[tokio::test]
async fn a_stream_one_byte_over_the_cap_is_cut() {
    let (resp, out) = pumped(&[MAX_RESPONSE + 1]).await;
    assert_eq!(
        (resp["cut"].clone(), resp["events"].clone()),
        (json!(true), json!(0))
    );
    assert!(out.is_empty(), "a cut stream ends without [DONE]");
}

#[tokio::test]
async fn a_stream_one_byte_over_the_cap_in_two_chunks_is_cut_after_the_first() {
    let (resp, out) = pumped(&[MAX_RESPONSE - 20, 21]).await;
    assert_eq!(
        (resp["cut"].clone(), resp["bytes"].clone()),
        (json!(true), json!(MAX_RESPONSE - 20))
    );
    assert_eq!(out.len(), 1);
}

/// An `llm.deny`'s method, path and field are masked whole before
/// their cut at 64: a form at the start and straddling the cut, with a quote, a backslash and a
/// non-printable byte. Control: the builder escaping them itself (the old one) leaves the
/// escaped spelling, which the writer cannot match.
#[test]
fn a_denied_requests_method_path_and_field_are_masked_before_their_cut() {
    use sally_core::audit::Redactor;
    let value = "q\"u\\o\x01te-secret-0123456789";
    let union = Redactor::new([("Y", value)]);
    // A run of the value, raw or in the style's `\xNN` spelling.
    let spelt = sally_core::text::hex_counted(value.as_bytes(), usize::MAX);
    let run = |text: &str| {
        value
            .as_bytes()
            .windows(8)
            .chain(spelt.as_bytes().windows(8))
            .filter_map(|w| std::str::from_utf8(w).ok())
            .any(|w| text.contains(w))
    };
    for t in [value.to_owned(), format!("{}{value}", "a".repeat(64 - 10))] {
        let e = NewEntry::new(Actor::Sallyd, "llm.deny");
        let v = deny_entry(e, "bad-request", Some(400), Some((&t, &t)), Some(&t)).resolved(&union);
        for key in ["method", "path", "field"] {
            let shown = v[key].as_str().expect("the text is logged");
            // Straddling, the cut may fall inside the placeholder itself.
            assert!(shown.contains("[REDACTED:"), "{key}: {shown}");
            assert!(!run(shown), "{key}: {shown}");
        }
    }
}

/// A secret's value that needs neither a JSON escape nor a `\xNN`: a run of it is its only
/// spelling in a refused key and in the entry.
const KEYED: &str = "te-secret-0123456789abcdef";

/// A member's name of `bytes` bytes that holds [`KEYED`] throughout, once across the cut at
/// `LOGGED_BYTES`.
fn key_of(bytes: usize) -> String {
    let mut key = "a".repeat(crate::rpc::record::LOGGED_BYTES - 10);
    while key.len() + KEYED.len() <= bytes {
        key.push_str(KEYED);
    }
    key.push_str(&"z".repeat(bytes - key.len()));
    key
}

/// The real body check's refusal of `body`.
fn refusal_of(body: &str) -> body::Refusal {
    body::check(body.as_bytes(), 4096, SchemaLimits::default())
        .expect_err("an unknown key is refused")
}

fn no_run_of_keyed(text: &str) {
    for w in KEYED.as_bytes().windows(8) {
        let w = std::str::from_utf8(w).expect("ASCII");
        assert!(!text.contains(w), "{w:?} in {text}");
    }
}

/// The longest path of a refused member that `llm.deny` holds: an unknown key of exactly
/// [`MAX_LOGGED_FIELD`] bytes, named by the real body check and declared by the real builder.
/// Forms throughout and one across the cut at 64 are masked before the cut.
/// Control: masking after the cut leaves the straddling form's head.
#[test]
fn a_refused_key_at_the_logged_cap_is_masked_before_its_cut() {
    use sally_core::audit::{MAX_ARGS_BYTES, Redactor};
    let value = KEYED;
    let union = Redactor::new([("Y", value)]);
    let key = key_of(MAX_LOGGED_FIELD);
    let r = refusal_of(&format!("{{\"{key}\":0}}"));
    // The field is the whole key.
    assert!(
        r.field == key,
        "the field is not the whole key: {} bytes",
        r.field.len()
    );
    assert_eq!(r.field.len(), 65_536);
    let e = NewEntry::new(Actor::Sallyd, "llm.deny");
    let v = deny_entry(e, r.reason.as_str(), Some(400), None, Some(&r.field)).resolved(&union);
    let shown = v["field"].as_str().expect("the field is logged");
    // The cut may fall inside the placeholder itself.
    assert!(shown.contains("[REDACTED:"), "{shown}");
    no_run_of_keyed(shown);
    assert!(v.get("field_withheld").is_none(), "{v}");
    assert!(v.to_string().len() <= MAX_ARGS_BYTES);
    crate::written::assert_stored_as_resolved(
        || {
            let e = NewEntry::new(Actor::Sallyd, "llm.deny");
            deny_entry(e, r.reason.as_str(), Some(400), None, Some(&r.field))
        },
        || Redactor::new([("Y", value)]),
    );
}

/// A refused member's path over [`MAX_LOGGED_FIELD`] never reaches the writer, whole or in part:
/// the stored entry has its raw length as `field_withheld`, no `field`, and still its reason and
/// status. One byte over; a key that fills the largest body; and a nested key at the cap, which
/// only the path in front of it takes over.
#[test]
fn a_refused_key_over_the_logged_cap_leaves_only_its_length() {
    use sally_core::audit::Redactor;
    let top = |bytes: usize| format!("{{\"{}\":0}}", key_of(bytes));
    let around = top(100).len() - 100;
    let full = body::MAX_BODY - around;
    assert_eq!(top(full).len(), body::MAX_BODY);
    let nested = format!(
        "{{\"messages\":[{{\"role\":\"user\",\"content\":\"hi\",\"{}\":0}}]}}",
        key_of(MAX_LOGGED_FIELD)
    );
    for (body, withheld) in [
        (top(MAX_LOGGED_FIELD + 1), MAX_LOGGED_FIELD + 1),
        (top(full), full),
        (nested, "messages[0].".len() + MAX_LOGGED_FIELD),
    ] {
        let r = refusal_of(&body);
        assert_eq!(
            (r.reason.as_str(), r.field.len()),
            ("unknown-field", withheld)
        );
        let e = NewEntry::new(Actor::Sallyd, "llm.deny");
        let e = deny_entry(e, r.reason.as_str(), Some(400), None, Some(&r.field));
        let line = crate::written::written_with(e, Redactor::new([("Y", KEYED)]));
        assert_eq!(
            line["args"],
            json!({"reason": "unknown-field", "status": 400, "field_withheld": withheld})
        );
        no_run_of_keyed(&line.to_string());
    }
}

/// The client is told the whole path of the member it sent, also when the entry withholds it.
#[tokio::test]
async fn the_reply_names_a_withheld_field_whole() {
    let (llm, _, sink) = setup_with(Fake::default());
    let key = key_of(MAX_LOGGED_FIELD + 1);
    let r = exchange(&llm, &post(&format!("{{\"{key}\":0}}"))).await;
    assert_eq!(status(&r), 400);
    assert!(
        body(&r)["error"]["param"] == json!(key),
        "not the whole key"
    );
    assert_eq!(
        sink.last("llm.deny"),
        json!({"reason": "unknown-field", "status": 400, "field_withheld": key.len()})
    );
}
