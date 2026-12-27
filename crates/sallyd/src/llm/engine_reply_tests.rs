#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use proptest::prelude::*;

use super::*;
use crate::llm::body;
use crate::llm::schema::SchemaLimits;

const MODEL: &str = "m-1";

/// The whole reply `bytes`, whose reasoning nobody counts.
fn whole(bytes: &[u8], model: &str) -> Result<Value, Fault> {
    super::whole(bytes, model, &LeftOut::default())
}

fn whole_of(v: &Value) -> Result<Value, Fault> {
    whole(&serde_json::to_vec(v).unwrap(), MODEL)
}

/// The bytes of a model's reasoning are counted, in a whole reply and over the events of a stream,
/// also beside text and in an event with nothing for the harness. A reply without any has none.
#[test]
fn reasoning_that_is_left_out_is_counted() {
    let left = LeftOut::default();
    let message = json!({"content": "hi", "reasoning_content": "h\u{e9}"});
    let bytes = serde_json::to_vec(&reply(&message, &json!("stop"))).unwrap();
    super::whole(&bytes, MODEL, &left).unwrap();
    assert_eq!(left.bytes(), Some(3));

    let left = LeftOut::default();
    let mut chunks = Chunks::begin(MODEL.to_owned()).counting(left.clone());
    let mut counts = Vec::new();
    for d in [
        json!({"role": "assistant", "content": null, "reasoning_content": null}),
        json!({"reasoning_content": "hm"}),
        json!({"content": "hi", "reasoning_content": "hmm"}),
        json!({"content": "hi"}),
    ] {
        chunks
            .read(&serde_json::to_vec(&delta(&d)).unwrap())
            .unwrap();
        counts.push(left.bytes());
    }
    assert_eq!(counts, [None, Some(2), Some(5), Some(5)]);
}

/// So are those of a reply and of an event that are refused for their tool calls.
#[test]
fn the_reasoning_of_a_refused_reply_is_counted() {
    let calls = vec![call("c1", "f"); MAX_TOOLS + 1];
    let refused = json!({"content": null, "reasoning_content": "hmm", "tool_calls": calls});

    let left = LeftOut::default();
    let bytes = serde_json::to_vec(&reply(&refused, &json!("tool_calls"))).unwrap();
    let whole = super::whole(&bytes, MODEL, &left);
    assert_eq!((whole, left.bytes()), (Err(Fault::BadToolCall), Some(3)));

    let left = LeftOut::default();
    let mut chunks = Chunks::begin(MODEL.to_owned()).counting(left.clone());
    let event = chunks.read(&serde_json::to_vec(&delta(&refused)).unwrap());
    assert!(matches!(event, Err(Fault::BadToolCall)));
    assert_eq!(left.bytes(), Some(3));
}

/// A whole reply with this message and finish reason.
fn reply(message: &Value, finish: &Value) -> Value {
    json!({"choices": [{"index": 0, "message": message, "finish_reason": finish}]})
}

fn call(id: &str, name: &str) -> Value {
    json!({"id": id, "type": "function", "function": {"name": name, "arguments": "{}"}})
}

/// An event with this delta.
fn delta(d: &Value) -> Value {
    json!({"choices": [{"index": 0, "delta": d, "finish_reason": null}]})
}

/// `events` read in order as one stream, up to the first fault.
fn stream(events: &[Value]) -> Result<Vec<Event>, Fault> {
    let mut chunks = Chunks::begin(MODEL.to_owned());
    let mut read = |v: &Value| chunks.read(&serde_json::to_vec(v).unwrap());
    events.iter().map(&mut read).collect()
}

/// The one choice of a chunk.
fn sent(e: &Event) -> &Value {
    let Event::Chunk(v) = e else { panic!("{e:?}") };
    &v["choices"][0]
}

/// The members named are passed on, with the broker's own `object` and `model`; the engine's
/// other members are not, and neither is the reasoning of a thinking model.
#[test]
fn a_whole_reply_holds_only_what_is_named() {
    let engine = json!({
        "id": "chatcmpl-1", "object": "engine", "created": 7, "model": "/models/secret.gguf",
        "system_fingerprint": "b1", "timings": {"prompt_ms": 1.5, "deep": [1, {"a": null}]},
        "choices": [{
            "index": 0, "logprobs": null, "finish_reason": "stop",
            "message": {"role": "assistant", "content": "hi", "reasoning_content": "hm",
                        "refusal": null},
        }],
        "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3,
                  "prompt_tokens_details": {"cached_tokens": 0}},
    });
    let expected = json!({
        "id": "chatcmpl-1", "object": "chat.completion", "created": 7, "model": MODEL,
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": "hi"}}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3},
    });
    assert_eq!(whole_of(&engine), Ok(expected));
}

/// A `null` counts as absent, for a member at any level, and is never written.
#[test]
fn a_null_member_is_left_out() {
    let message = json!({"role": null, "content": null, "tool_calls": null});
    let mut engine = reply(&message, &json!("length"));
    for k in ["id", "created", "usage", "error"] {
        engine[k] = Value::Null;
    }
    let expected = json!({
        "object": "chat.completion", "model": MODEL,
        "choices": [{"index": 0, "finish_reason": "length", "message": {"role": "assistant"}}],
    });
    assert_eq!(whole_of(&engine), Ok(expected));
    let usage = json!({"choices": [], "usage": {"prompt_tokens": null}});
    assert_eq!(stream(&[usage]), Ok(vec![Event::Nothing]));
}

/// The parser's own error for what is no object says what was expected.
#[test]
fn what_is_no_object_is_named_by_the_parser() {
    let e = serde_json::from_str::<Answer>("[]").unwrap_err();
    let want = "invalid type: sequence, expected an object without repeated keys";
    assert!(e.to_string().starts_with(want), "{e}");
}

/// Each named member of another shape is malformed, and so is a reply without what a complete
/// one has.
#[test]
fn a_reply_of_another_shape_is_malformed() {
    let good = || {
        let mut m = json!({"role": "assistant", "content": "x", "reasoning_content": "hm"});
        m["tool_calls"] = json!([call("c", "f")]);
        let mut v = reply(&m, &json!("tool_calls"));
        v["id"] = json!("i");
        v
    };
    assert!(whole_of(&good()).is_ok(), "control");
    let long = "i".repeat(257);
    for (at, bad) in [
        ("/id", json!(1)),
        ("/id", json!("")),
        ("/id", json!(long)),
        ("/choices", Value::Null),
        ("/choices", json!([])),
        ("/choices", json!({})),
        ("/choices", json!([null])),
        ("/choices/0/index", json!(1)),
        ("/choices/0/index", json!(-1)),
        ("/choices/0/finish_reason", Value::Null),
        ("/choices/0/finish_reason", json!("content_filter")),
        ("/choices/0/finish_reason", json!({"stop": null})),
        ("/choices/0/message", Value::Null),
        ("/choices/0/message", json!([])),
        ("/choices/0/message/role", json!("user")),
        ("/choices/0/message/content", json!(["x"])),
        ("/choices/0/message/content", json!({"text": "x"})),
        ("/choices/0/message/reasoning_content", json!(["x"])),
        ("/choices/0/message/reasoning_content", json!({})),
        ("/choices/0/message/reasoning_content", json!(3)),
        ("/choices/0/message/tool_calls", json!({})),
        ("/choices/0/message/tool_calls/0/type", json!("custom")),
        ("/choices/0/message/tool_calls/0/id", json!(3)),
        ("/choices/0/message/tool_calls/0/function/name", json!([])),
        (
            "/choices/0/message/tool_calls/0/function/arguments",
            json!({}),
        ),
        (
            "/choices/0/message/tool_calls/0/function/arguments",
            Value::Null,
        ),
    ] {
        let mut v = good();
        *v.pointer_mut(at).unwrap() = bad.clone();
        assert_eq!(whole_of(&v), Err(Fault::Malformed), "{at}: {bad}");
    }
    let thinks = delta(&json!({"content": "x", "reasoning_content": ["x"]}));
    assert_eq!(stream(&[thinks]), Err(Fault::Malformed), "an event");
    let mut two = good();
    let first = two["choices"][0].clone();
    two["choices"].as_array_mut().unwrap().push(first);
    assert_eq!(whole_of(&two), Err(Fault::Malformed), "two choices");
    for (key, bad) in [
        ("created", json!(1.5)),
        ("usage", json!([])),
        ("usage", json!({"total_tokens": "3"})),
        ("error", json!({})),
        ("error", json!("x")),
    ] {
        let mut v = good();
        v[key] = bad.clone();
        assert_eq!(whole_of(&v), Err(Fault::Malformed), "{key}: {bad}");
    }
    let mut both = good();
    both["choices"][0]["delta"] = json!({});
    assert_eq!(whole_of(&both), Err(Fault::Malformed), "a delta beside it");
    for bad in [&b"[]"[..], b"3", b"", b"{", b"{} {}", b"null"] {
        assert_eq!(whole(bad, MODEL), Err(Fault::Malformed), "{bad:?}");
    }
}

/// What is not named is still held to the strict rules, at any depth: a repeated key and bad
/// UTF-8 are refused in it, as a repeat of a named or an unnamed key beside it is.
#[test]
fn a_skipped_member_is_held_to_the_strict_rules() {
    let with = |extra: &[u8]| {
        let head = &br#"{"choices":[{"message":{"content":"x"},"finish_reason":"stop"}]"#[..];
        let text = [head, b",", extra, b"}"].concat();
        (whole(&text, MODEL).map(|_| ()), {
            let head = &br#"{"choices":[{"delta":{"content":"x"}}]"#[..];
            let text = [head, b",", extra, b"}"].concat();
            Chunks::begin(MODEL.to_owned()).read(&text).map(|_| ())
        })
    };
    let ok = (Ok(()), Ok(()));
    let bad = (Err(Fault::Malformed), Err(Fault::Malformed));
    assert_eq!(with(br#""x":{"a":[{"b":1}]}"#), ok, "control");
    for extra in [
        &br#""x":1,"x":1"#[..],
        br#""choices":[]"#,
        br#""x":{"a":1,"a":2}"#,
        br#""x":[{"y":{"a":1,"a":2}}]"#,
        b"\"x\":\"\xff\"",
        b"\"x\":{\"\xff\":1}",
        br#""x":[1,]"#,
    ] {
        assert_eq!(with(extra), bad, "{}", String::from_utf8_lossy(extra));
    }
    // The same inside each named object.
    for text in [
        r#"{"choices":[{"finish_reason":"stop","x":1,"x":2,"message":{}}]}"#,
        r#"{"choices":[{"finish_reason":"stop","message":{"x":1,"x":2}}]}"#,
        r#"{"choices":[{"finish_reason":"stop","message":{"content":"a","content":"b"}}]}"#,
        r#"{"choices":[{"finish_reason":"stop","message":{"reasoning_content":"a","reasoning_content":"b"}}]}"#,
        r#"{"choices":[{"finish_reason":"stop","message":{}}],"usage":{"x":1,"x":2}}"#,
    ] {
        assert_eq!(
            whole(text.as_bytes(), MODEL),
            Err(Fault::Malformed),
            "{text}"
        );
    }
}

/// The text of `v`, followed by spaces up to `len` bytes.
fn padded(v: &Value, len: usize) -> Vec<u8> {
    let mut text = serde_json::to_vec(v).unwrap();
    text.resize(len, b' ');
    text
}

/// Each bound at its edge is accepted and one past it refused, for a whole reply and an event.
#[test]
fn every_bound_holds_at_its_edge() {
    type Read = fn(&[u8]) -> bool;
    let as_whole: Read = |b| whole(b, MODEL).is_ok();
    let as_event: Read = |b| Chunks::begin(String::new()).read(b).is_ok();
    let message = reply(&json!({"content": "x"}), &json!("stop"));
    let event = delta(&json!({"content": "x"}));
    for (what, read, v, cap) in [
        ("whole", as_whole, message, 16 * 1024 * 1024),
        ("event", as_event, event, 1024 * 1024),
    ] {
        assert!(read(&padded(&v, cap)), "{what}: {cap} bytes");
        assert!(!read(&padded(&v, cap + 1)), "{what}: past {cap} bytes");
        let holding = |x: &str| {
            let text = serde_json::to_string(&v).unwrap();
            format!("{{\"x\":{x},{}", &text[1..])
        };
        let base = json::count(holding("0").as_bytes());
        // The object around it is one level.
        let deep = |n: usize| holding(&format!("{}{}", "[".repeat(n), "]".repeat(n)));
        assert!(read(deep(63).as_bytes()), "{what}: 64 levels");
        assert!(!read(deep(64).as_bytes()), "{what}: 65 levels");
        // `n` numbers in an array: its bracket and n - 1 commas, so n nodes.
        let long = |n: usize| holding(&format!("[{}0]", "0,".repeat(n - 1)));
        let room = 65_536 - base.nodes;
        assert!(read(long(room).as_bytes()), "{what}: 65536 nodes");
        assert!(!read(long(room + 1).as_bytes()), "{what}: 65537 nodes");
        let many = |n: usize| holding(&format!("[{}{{}}]", "{},".repeat(n - 1)));
        let room = 8_192 - base.objects;
        assert!(read(many(room).as_bytes()), "{what}: 8192 objects");
        assert!(!read(many(room + 1).as_bytes()), "{what}: 8193 objects");
    }
}

/// A tool call the request check would refuse fails the chat and not the engine, whole and
/// streamed: its id, its name and the number of calls, each at its edge and one past it.
#[test]
fn a_call_that_could_not_come_back_is_a_bad_tool_call() {
    let (id, name) = ("i".repeat(256), "n".repeat(64));
    let past = [
        (format!("{id}i"), name.clone()),
        (String::new(), name.clone()),
        (id.clone(), format!("{name}n")),
        (id.clone(), String::new()),
        (id.clone(), "a b".to_owned()),
        (id.clone(), "é".to_owned()),
    ];
    let as_whole = |calls: Vec<Value>| {
        whole_of(&reply(&json!({"tool_calls": calls}), &json!("tool_calls"))).map(|_| ())
    };
    let as_stream = |calls: Vec<Value>| {
        let events = calls.into_iter().enumerate().map(|(i, mut c)| {
            c["index"] = json!(i);
            delta(&json!({"tool_calls": [c]}))
        });
        stream(&events.collect::<Vec<_>>()).map(|_| ())
    };
    let bad = Err(Fault::BadToolCall);
    assert_eq!(as_whole(vec![call(&id, &name)]), Ok(()));
    assert_eq!(as_stream(vec![call(&id, &name)]), Ok(()));
    for (id, name) in &past {
        assert_eq!(as_whole(vec![call(id, name)]), bad, "{id:?} {name:?}");
        assert_eq!(as_stream(vec![call(id, name)]), bad, "{id:?} {name:?}");
    }
    assert_eq!(as_whole(vec![call("i", "n"); 128]), Ok(()));
    assert_eq!(as_stream(vec![call("i", "n"); 128]), Ok(()));
    assert_eq!(as_whole(vec![call("i", "n"); 129]), bad);
    assert_eq!(as_stream(vec![call("i", "n"); 129]), bad);
    // Deltas of one call are cheap for the engine and are written out larger: one event holds no
    // more of them than a chat has calls.
    let in_one_event = |n: usize| {
        let mut opened = call("i", "n");
        opened["index"] = json!(0);
        let more = vec![json!({"index": 0}); n];
        let events = [vec![opened], more].map(|c| delta(&json!({"tool_calls": c})));
        stream(&events).map(|_| ())
    };
    assert_eq!(in_one_event(128), Ok(()));
    assert_eq!(in_one_event(129), bad);
    for member in ["id", "function"] {
        let mut c = call("i", "n");
        c.as_object_mut().unwrap().remove(member);
        assert_eq!(as_stream(vec![c]), bad, "no {member}");
    }
}

/// A stream's chunks hold only what is named; one left with nothing in it is not sent, however
/// much reasoning it held.
#[test]
fn a_streams_chunks_hold_only_what_is_named() {
    let last = json!({"id": "c1", "created": 7, "object": "x", "model": "/secret", "choices": [],
        "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3}});
    let finish = json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]});
    let events = stream(&[
        delta(&json!({"role": "assistant", "content": null})),
        delta(&json!({"reasoning_content": "hm"})),
        delta(&json!({"content": "hi", "reasoning_content": "hm"})),
        finish,
        last,
    ])
    .unwrap();
    let chunk = |choices: Value| json!({"object": "chat.completion.chunk", "model": MODEL, "choices": choices});
    let one = |d: Value, f: Value| chunk(json!([{"index": 0, "delta": d, "finish_reason": f}]));
    let mut usage = chunk(json!([]));
    usage["id"] = json!("c1");
    usage["created"] = json!(7);
    usage["usage"] = json!({"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3});
    let expected = [
        Event::Chunk(one(json!({"role": "assistant"}), Value::Null)),
        Event::Nothing,
        Event::Chunk(one(json!({"content": "hi"}), Value::Null)),
        Event::Chunk(one(json!({}), json!("stop"))),
        Event::Chunk(usage),
    ];
    assert_eq!(events, expected);
}

/// Usage beside a choice with nothing in it is sent alone.
#[test]
fn usage_is_sent_without_an_empty_choice() {
    let mut v = delta(&json!({}));
    v["usage"] = json!({"total_tokens": 3});
    let Event::Chunk(c) = &stream(&[v]).unwrap()[0] else {
        panic!("not sent")
    };
    assert_eq!(c["choices"], json!([]));
    assert_eq!(c["usage"], json!({"total_tokens": 3}));
    let empty = json!({"choices": []});
    assert_eq!(stream(&[empty]), Ok(vec![Event::Nothing]));
}

/// The finish reason ends the choices: `finished` says so, and a choice after it is malformed.
#[test]
fn no_choice_follows_the_finish_reason() {
    let mut chunks = Chunks::begin(MODEL.to_owned());
    let mut read = |v: Value| {
        let r = chunks.read(&serde_json::to_vec(&v).unwrap());
        (r.is_ok(), chunks.finished())
    };
    assert_eq!(read(delta(&json!({"content": "x"}))), (true, false));
    let end = json!({"choices": [{"delta": {}, "finish_reason": "length"}]});
    assert_eq!(read(end), (true, true));
    assert_eq!(read(json!({"choices": []})), (true, true));
    assert_eq!(read(delta(&json!({"content": "x"}))), (false, true));
}

/// An event that holds `error` alone, an object, is the engine giving this chat up; any other
/// event with one is malformed.
#[test]
fn an_error_event_is_an_object_alone() {
    let error = json!({"error": {"code": 500, "message": "secret", "type": "server_error"}});
    let alone = stream(std::slice::from_ref(&error));
    assert_eq!(alone, Ok(vec![Event::Error]));
    let after = [delta(&json!({"content": "x"})), error.clone()];
    assert_eq!(stream(&after).unwrap()[1], Event::Error);
    let mut named = error.clone();
    named["choices"] = json!([]);
    let mut unnamed = error;
    unnamed["x"] = json!(1);
    let twice = br#"{"error":{"a":1,"a":2}}"#;
    for bad in [
        named,
        unnamed,
        json!({"error": "x"}),
        json!({"error": []}),
        json!({"error": null}),
    ] {
        let r = stream(std::slice::from_ref(&bad));
        assert_eq!(r, Err(Fault::Malformed), "{bad}");
    }
    let r = Chunks::begin(String::new()).read(twice);
    assert_eq!(r, Err(Fault::Malformed));
}

/// A call's first delta is complete whatever the engine left out of its arguments, a later one
/// carries only more of them, and calls begin in order.
#[test]
fn a_streamed_call_is_opened_once_and_in_order() {
    let calls = |c: Value| delta(&json!({"tool_calls": [c]}));
    let open = |i: u64| calls(json!({"index": i, "id": "a", "function": {"name": "f"}}));
    let more =
        |i: u64| calls(json!({"index": i, "id": "", "function": {"name": "", "arguments": "{}"}}));
    let events = stream(&[open(0), more(0), open(1), more(0), more(1)]).unwrap();
    let opened = json!([{"index": 0, "id": "a", "type": "function",
                         "function": {"name": "f", "arguments": ""}}]);
    assert_eq!(sent(&events[0])["delta"]["tool_calls"], opened);
    let continued = json!([{"index": 0, "function": {"arguments": "{}"}}]);
    assert_eq!(sent(&events[1])["delta"]["tool_calls"], continued);
    assert_eq!(
        sent(&events[4])["delta"]["tool_calls"][0]["index"],
        json!(1)
    );

    assert_eq!(stream(&[open(1)]), Err(Fault::Malformed), "a gap");
    let unplaced = calls(call("a", "f"));
    assert_eq!(stream(&[unplaced]), Err(Fault::Malformed), "no index");
    let typed = calls(json!({"index": 0, "type": "custom"}));
    assert_eq!(stream(&[open(0), typed]), Err(Fault::Malformed), "a type");
    // What a client would join to the first one's.
    for again in [
        json!({"index": 0, "id": "b"}),
        json!({"index": 0, "function": {"name": "g"}}),
    ] {
        let r = stream(&[open(0), calls(again)]);
        assert_eq!(r, Err(Fault::BadToolCall));
    }
}

/// The assistant message a client puts together from a stream's chunks.
fn assembled(events: &[Event]) -> Value {
    let mut out = json!({"role": "assistant"});
    let join = |to: &mut Value, more: &Value| {
        if let Some(s) = more.as_str() {
            *to = json!(format!("{}{s}", to.as_str().unwrap_or_default()));
        }
    };
    for e in events.iter().filter(|e| matches!(e, Event::Chunk(_))) {
        let d = &sent(e)["delta"];
        join(&mut out["content"], &d["content"]);
        for c in d["tool_calls"].as_array().into_iter().flatten() {
            let i = usize::try_from(c["index"].as_u64().unwrap()).unwrap();
            if out["tool_calls"].is_null() {
                out["tool_calls"] = json!([]);
            }
            let calls = out["tool_calls"].as_array_mut().unwrap();
            if i == calls.len() {
                calls.push(json!({"type": c["type"], "function": {}}));
            }
            join(&mut calls[i]["id"], &c["id"]);
            for k in ["name", "arguments"] {
                join(&mut calls[i]["function"][k], &c["function"][k]);
            }
        }
    }
    out
}

/// Whether the request check takes `message` back.
fn taken_back(message: &Value) -> bool {
    let chat = json!({"messages": [{"role": "user", "content": "x"}, message]});
    let bytes = serde_json::to_vec(&chat).unwrap();
    body::check(&bytes, 100, SchemaLimits::default()).is_ok()
}

/// Ids and names on both sides of what the check takes.
fn some_call() -> impl Strategy<Value = Value> {
    let id = prop_oneof![4 => "[a-z]{1,9}", 1 => ".{0,3}", 1 => Just("i".repeat(257))];
    let name = prop_oneof![4 => "[A-Za-z0-9_-]{1,64}", 1 => ".{0,3}", 1 => "[a-z]{65}"];
    (id, name, ".{0,9}").prop_map(|(id, name, arguments)| {
        json!({"id": id, "type": "function", "function": {"name": name, "arguments": arguments}})
    })
}

proptest! {
    /// Whatever the model put into its calls, what the harness is sent can be sent back.
    #[test]
    fn a_reply_sent_can_be_sent_back(
        content in proptest::option::of(".{0,20}"),
        calls in proptest::collection::vec(some_call(), 0..4),
    ) {
        let message = json!({"content": content, "tool_calls": calls});
        if let Ok(v) = whole_of(&reply(&message, &json!("stop"))) {
            prop_assert!(taken_back(&v["choices"][0]["message"]), "{v}");
        }
        let mut events = vec![delta(&json!({"content": content}))];
        for (i, c) in calls.iter().enumerate() {
            let mut first = c.clone();
            first["index"] = json!(i);
            let args = first["function"]["arguments"].take();
            events.push(delta(&json!({"tool_calls": [first]})));
            let more = json!({"index": i, "function": {"arguments": args}});
            events.push(delta(&json!({"tool_calls": [more]})));
        }
        if let Ok(events) = stream(&events) {
            let message = assembled(&events);
            prop_assert!(taken_back(&message), "{message}");
        }
    }
}

/// Control of the property above: the check does refuse a call past the rules.
#[test]
fn the_request_check_refuses_a_bad_call() {
    let with = |c: Value| json!({"role": "assistant", "tool_calls": [c]});
    assert!(taken_back(&with(call("i", "n"))));
    assert!(!taken_back(&with(call("i", "a b"))));
    assert!(!taken_back(&with(call("", "n"))));
}
