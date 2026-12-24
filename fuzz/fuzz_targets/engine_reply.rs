//! Fuzz target: arbitrary bytes → the reader of an inference engine's reply, as one whole reply
//! and, line by line, as the events of a stream (CONTRIBUTING.md: every parser of untrusted bytes
//! has one).
//!
//! Invariants: never panics; what is written holds only the members named for the harness, with
//! the broker's own `object` and `model`; a whole reply's message is one the request check takes
//! back; a stream begins at most 128 tool calls, each delta placed in one of them, and gives no
//! choice after its finish reason.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sallyd::llm::body::{self, MAX_BODY, MAX_TOOLS};
use sallyd::llm::engine_reply::{Chunks, Event, whole};
use sallyd::llm::schema::SchemaLimits;
use serde_json::{Value, json};

const MODEL: &str = "m";
const TOP: [&str; 6] = ["id", "object", "created", "model", "choices", "usage"];

/// Asserts that `v` holds only members of `allowed`.
fn only(v: &Value, allowed: &[&str]) {
    let o = v.as_object().expect("an object");
    assert!(o.keys().all(|k| allowed.contains(&k.as_str())), "member off the list");
    assert!(o.values().all(|v| !v.is_null() || allowed.contains(&"finish_reason")), "a null");
}

/// Asserts the members of an answer, and gives its choices.
fn choices<'a>(v: &'a Value, object: &str, inner: &str) -> &'a [Value] {
    only(v, &TOP);
    assert_eq!(v["object"], object);
    assert_eq!(v["model"], MODEL);
    let choices = v["choices"].as_array().expect("a list");
    assert!(choices.len() <= 1, "more than one choice");
    for c in choices {
        only(c, &["index", inner, "finish_reason"]);
        only(&c[inner], &["role", "content", "tool_calls"]);
    }
    choices
}

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = whole(data, MODEL) {
        let [choice] = choices(&v, "chat.completion", "message") else {
            panic!("a whole reply has one choice");
        };
        let chat = json!({"messages": [choice["message"]]}).to_string();
        // Escapes may grow a text past the largest body.
        let back = body::check(chat.as_bytes(), 1, SchemaLimits::default());
        assert!(back.is_ok() || chat.len() > MAX_BODY, "a message that cannot come back");
    }
    let mut chunks = Chunks::begin(MODEL.to_owned());
    for event in data.split(|b| *b == b'\n') {
        let finished = chunks.finished();
        match chunks.read(event) {
            Ok(Event::Chunk(v)) => {
                for c in choices(&v, "chat.completion.chunk", "delta") {
                    assert!(!finished, "a choice after the finish reason");
                    for call in c["delta"]["tool_calls"].as_array().into_iter().flatten() {
                        let index = call["index"].as_u64().expect("an index");
                        assert!(index < MAX_TOOLS as u64, "too many calls");
                    }
                }
            }
            Ok(Event::Nothing | Event::Error) => {}
            Err(_) => break,
        }
    }
});
