//! Fuzz target: arbitrary bytes → `llm.sock`'s request-head parser and chat-body checker
//! (Task 7 decision 6; CONTRIBUTING.md: every parser of untrusted bytes has one).
//!
//! Invariants: never panics; a complete head lies within the first 8 KiB; an accepted body is
//! within 4 MiB, has 1 to 1024 messages, a token limit within the context, and no `model`
//! member; every top-level member forwarded is on the allowlist; every schema it carries is an
//! object within the size bounds, alone and with the others; and an engine request can be built
//! from it.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sallyd::llm::body::{self, MAX_BODY, MAX_MESSAGES};
use sallyd::llm::head::{self, MAX_HEAD, Parsed};
use sallyd::llm::request::EngineRequest;
use sallyd::llm::schema::SchemaLimits;

const CONTEXT: u64 = 8192;
const TOP: [&str; 16] = [
    "messages",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "temperature",
    "top_p",
    "max_tokens",
    "max_completion_tokens",
    "stop",
    "seed",
    "stream",
    "stream_options",
    "response_format",
    "presence_penalty",
    "frequency_penalty",
    "n",
];

fuzz_target!(|data: &[u8]| {
    if let Parsed::Complete(h) = head::parse(data) {
        assert!(h.len <= MAX_HEAD && h.len <= data.len(), "head length out of range");
    }
    if let Ok(c) = body::check(data, CONTEXT, SchemaLimits::default()) {
        assert!(data.len() <= MAX_BODY, "oversize body accepted");
        assert!((1..=MAX_MESSAGES).contains(&c.messages), "message count out of range");
        assert!((1..=CONTEXT).contains(&c.max_tokens), "token limit out of range");
        assert!(!c.body.contains_key("model"), "model forwarded");
        assert!(c.body.keys().all(|k| TOP.contains(&k.as_str())), "member off the allowlist");
        let limits = SchemaLimits::default();
        let tools = c.body.get("tools").and_then(|t| t.as_array());
        let parameters = tools.into_iter().flatten().filter_map(|t| t.pointer("/function/parameters"));
        let format = c.body.get("response_format").and_then(|f| f.get("json_schema"));
        let mut total = 0;
        for schema in parameters.chain(format) {
            assert!(schema.is_object(), "a schema that is no object accepted");
            let bytes = schema.to_string().len();
            assert!(bytes <= limits.bytes, "oversize schema accepted");
            total += bytes;
        }
        assert!(total <= limits.total, "oversize schemas accepted together");
        assert!(EngineRequest::from_chat(c).is_ok(), "an accepted chat fits no engine request");
    }
});
