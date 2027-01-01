#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;

use serde_json::json;

use super::*;
use crate::llm::body::{LeftOut, TOP, check};
use crate::llm::schema::SchemaLimits;
use crate::recording::Recorded;

const CONTEXT: u64 = 8192;

/// Members of a chat the engine is sent, in the order they are written.
const SENT: [&str; 14] = [
    "messages",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "temperature",
    "top_p",
    "max_tokens",
    "stop",
    "seed",
    "stream",
    "stream_options",
    "response_format",
    "presence_penalty",
    "frequency_penalty",
];
/// Members the check accepts and the engine is not sent.
const NOT_SENT: [&str; 3] = ["model", "n", "max_completion_tokens"];

/// The bytes the engine is sent for `body`, which must pass the check.
fn sent(body: &Value) -> String {
    let bytes = serde_json::to_vec(body).unwrap();
    let chat = check(&bytes, CONTEXT, SchemaLimits::default()).unwrap();
    serde_json::to_string(&EngineRequest::from_chat(chat).unwrap()).unwrap()
}

fn with(key: &str, v: Value) -> Value {
    let mut b = json!({"messages": [{"role": "user", "content": "hi"}]});
    b[key] = v;
    b
}

/// A value the check accepts for each member of the allowlist.
fn accepted(member: &str) -> Value {
    match member {
        "model" => json!("m"),
        "messages" => json!([{"role": "user", "content": "hi"}]),
        "tools" => json!([{"type": "function", "function": {"name": "f"}}]),
        "tool_choice" => json!("auto"),
        "parallel_tool_calls" | "stream" => json!(true),
        "temperature" | "top_p" | "presence_penalty" | "frequency_penalty" => json!(0.5),
        "max_tokens" | "max_completion_tokens" => json!(5),
        "stop" => json!("s"),
        "seed" => json!(7),
        "stream_options" => json!({"include_usage": true}),
        "response_format" => json!({"type": "text"}),
        "n" => json!(1),
        other => panic!("{other}: a new member of the allowlist; name it as sent or not sent"),
    }
}

/// Every member the check accepts is named as sent or not sent, and is treated so.
#[test]
fn every_allowlisted_member_is_sent_or_named_as_not_sent() {
    let named: BTreeSet<&str> = SENT.into_iter().chain(NOT_SENT).collect();
    assert_eq!(named, TOP.into_iter().collect::<BTreeSet<_>>());
    assert_eq!(named.len(), SENT.len() + NOT_SENT.len(), "named twice");
    for member in TOP {
        let out: Value = serde_json::from_str(&sent(&with(member, accepted(member)))).unwrap();
        assert_eq!(
            out.get(member).is_some(),
            SENT.contains(&member),
            "{member}: {out}"
        );
        if SENT.contains(&member) {
            assert_eq!(out[member], accepted(member), "{member}");
        }
    }
}

/// A full request, byte for byte: the members' order, a `null` content left out, and numbers as
/// JSON numbers.
#[test]
fn a_full_request_is_written_byte_for_byte() {
    let body = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "s"},
            {"role": "developer", "content": [{"type": "text", "text": "d"}]},
            {"role": "user", "content": "\u{1}é\"", "name": "alice"},
            {"role": "assistant", "content": null, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "fs_read", "arguments": "{}"}}
            ]},
            {"role": "tool", "tool_call_id": "c1", "content": "out"}
        ],
        "tools": [{"type": "function", "function": {
            "name": "fs_read", "description": "d", "parameters": {"type": "object"}, "strict": true
        }}],
        "tool_choice": {"type": "function", "function": {"name": "fs_read"}},
        "parallel_tool_calls": false,
        "temperature": 0.7,
        "top_p": 1,
        "max_tokens": 100,
        "stop": ["a", "b"],
        "seed": -3,
        "stream": true,
        "stream_options": {"include_usage": true},
        "response_format": {"type": "json_schema", "json_schema": {"name": "x"}},
        "presence_penalty": -2,
        "frequency_penalty": 2,
        "n": 1
    });
    let want = concat!(
        r#"{"messages":[{"role":"system","content":"s"},"#,
        r#"{"role":"developer","content":[{"type":"text","text":"d"}]},"#,
        r#"{"role":"user","content":"\u0001é\"","name":"alice"},"#,
        r#"{"role":"assistant","tool_calls":[{"id":"c1","type":"function","#,
        r#""function":{"name":"fs_read","arguments":"{}"}}]},"#,
        r#"{"role":"tool","content":"out","tool_call_id":"c1"}],"#,
        r#""tools":[{"type":"function","function":{"name":"fs_read","description":"d","#,
        r#""parameters":{"type":"object"},"strict":true}}],"#,
        r#""tool_choice":{"type":"function","function":{"name":"fs_read"}},"#,
        r#""parallel_tool_calls":false,"temperature":0.7,"top_p":1.0,"max_tokens":100,"#,
        r#""stop":["a","b"],"seed":-3,"stream":true,"stream_options":{"include_usage":true},"#,
        r#""response_format":{"type":"json_schema","json_schema":{"name":"x"}},"#,
        r#""presence_penalty":-2.0,"frequency_penalty":2.0}"#,
    );
    assert_eq!(sent(&body), want);
}

/// The token limit is always the check's: either member's value, or the session's context when
/// neither is there; `stream` is always written out.
#[test]
fn the_token_limit_and_stream_are_always_written() {
    let tail = |max: u64, stream: bool| {
        format!(
            r#"{{"messages":[{{"role":"user","content":"hi"}}],"max_tokens":{max},"stream":{stream}}}"#
        )
    };
    assert_eq!(
        sent(&with("max_completion_tokens", json!(5))),
        tail(5, false)
    );
    assert_eq!(sent(&with("max_tokens", json!(6))), tail(6, false));
    assert_eq!(sent(&with("n", json!(1))), tail(CONTEXT, false));
    assert_eq!(sent(&with("stream", json!(true))), tail(CONTEXT, true));
}

/// Each form the check accepts for a member with several is written as it came.
#[test]
fn every_accepted_form_is_written_as_it_came() {
    for (member, forms) in [
        (
            "tool_choice",
            vec![json!("none"), json!("auto"), json!("required")],
        ),
        ("stop", vec![json!("x"), json!([]), json!(["x"])]),
        ("stream_options", vec![json!({})]),
        (
            "response_format",
            vec![json!({"type": "text"}), json!({"type": "json_object"})],
        ),
    ] {
        for form in forms {
            let out: Value = serde_json::from_str(&sent(&with(member, form.clone()))).unwrap();
            assert_eq!(out[member], form, "{member}");
        }
    }
}

/// A chat as the check would hand it over, its two bounds apart from its body.
fn chat(body: Value, stream: bool, max_tokens: u64) -> Chat {
    let Value::Object(body) = body else {
        panic!("{body} is no object")
    };
    Chat {
        body,
        stream,
        max_tokens,
        messages: 1,
        left_out: LeftOut::default(),
        recorded: Recorded::default(),
    }
}

/// The token limit and `stream` are the chat's own fields, whatever its body says or leaves out.
#[test]
fn the_token_limit_and_stream_come_from_the_check_not_the_body() {
    let silent = json!({"messages": [{"role": "user", "content": "hi"}]});
    let mut other = silent.clone();
    other["max_tokens"] = json!(77);
    other["stream"] = json!(false);
    for body in [silent, other] {
        let request = EngineRequest::from_chat(chat(body, true, 9)).unwrap();
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            r#"{"messages":[{"role":"user","content":"hi"}],"max_tokens":9,"stream":true}"#
        );
    }
}

/// A member the check let through that no field names is refused, at the top and in every object
/// inside, never passed on or dropped. Control: each chat without the added member is built.
#[test]
fn an_unnamed_member_is_refused() {
    let message = |m: Value| json!({"messages": [m]});
    let call = json!({"id": "c", "type": "function", "function": {"name": "f", "arguments": "{}"}});
    let calls = message(json!({"role": "assistant", "tool_calls": [call]}));
    let named = json!({"type": "function", "function": {"name": "f"}});
    let schema = json!({"type": "json_schema", "json_schema": {"name": "x"}});
    // Each body, and the object in it (a JSON pointer) that gains a member.
    let cases = [
        (message(json!({"role": "user", "content": "hi"})), ""),
        (
            message(json!({"role": "user", "content": "hi"})),
            "/messages/0",
        ),
        (
            message(json!({"role": "user", "content": [{"type": "text", "text": "t"}]})),
            "/messages/0/content/0",
        ),
        (calls.clone(), "/messages/0/tool_calls/0"),
        (calls, "/messages/0/tool_calls/0/function"),
        (with("tools", json!([named])), "/tools/0"),
        (with("tools", json!([named])), "/tools/0/function"),
        (with("tool_choice", named.clone()), "/tool_choice"),
        (with("tool_choice", named), "/tool_choice/function"),
        (with("stream_options", json!({})), "/stream_options"),
        (
            with("response_format", json!({"type": "text"})),
            "/response_format",
        ),
        (with("response_format", schema), "/response_format"),
    ];
    for (body, at) in cases {
        let built = EngineRequest::from_chat(chat(body.clone(), false, 1));
        assert!(built.is_ok(), "control {at}: {body}");
        let mut more = body;
        more.pointer_mut(at).unwrap()["extra"] = json!("e");
        let what = more.to_string();
        assert_eq!(
            EngineRequest::from_chat(chat(more, false, 1)),
            Err(Unnamed),
            "{at}: {what}"
        );
    }
}

/// A content that is neither text nor a list of parts is refused, not dropped.
#[test]
fn a_content_of_another_type_is_refused() {
    for content in [json!(5), json!({"type": "text", "text": "t"}), json!(["t"])] {
        let body = json!({"messages": [{"role": "user", "content": content}]});
        let what = body.to_string();
        assert_eq!(
            EngineRequest::from_chat(chat(body, false, 1)),
            Err(Unnamed),
            "{what}"
        );
    }
}
