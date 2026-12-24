//! What the tests of the engine's side share: a stand-in engine's reading and its answers.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt};

/// The head of a streamed answer.
pub(super) const STREAMED: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
/// The engine's own mark that its stream is whole, as a chunk.
pub(super) const DONE: &str = "e\r\ndata: [DONE]\n\n\r\n";

/// Reads one request off the engine's end: its head, and the body its `Content-Length` says.
pub(super) async fn request<S: AsyncRead + Unpin>(engine: &mut S) -> String {
    let mut got = String::new();
    while let Ok(b) = engine.read_u8().await {
        got.push(char::from(b));
        if let Some((head, body)) = got.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "));
            if body.len() == length.map_or(0, |n| n.parse().unwrap()) {
                break;
            }
        }
    }
    got
}

/// A 200 with this body, framed by its length.
pub(super) fn sized(body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}")
}

/// A whole answer that says `text`, with `extra` beside its choices.
pub(super) fn answer(text: &str, extra: &Value) -> Value {
    let message = json!({"role": "assistant", "content": text});
    let choice = json!({"index": 0, "message": message, "finish_reason": "stop"});
    let mut v = json!({"choices": [choice]});
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

/// An honest whole reply that says `text`.
pub(super) fn whole(text: &str) -> String {
    sized(&answer(text, &json!({})).to_string())
}

/// `s` as one chunk of a chunked body.
pub(super) fn piece(s: &str) -> String {
    format!("{:x}\r\n{s}\r\n", s.len())
}

/// An event with this delta and finish reason.
pub(super) fn event(delta: &Value, finish: &Value) -> String {
    let v = json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
    piece(&format!("data: {v}\n\n"))
}

/// An event that says `text`.
pub(super) fn says(text: &str) -> String {
    event(&json!({"content": text}), &Value::Null)
}

/// The event with the finish reason.
pub(super) fn stops() -> String {
    event(&json!({}), &json!("stop"))
}
