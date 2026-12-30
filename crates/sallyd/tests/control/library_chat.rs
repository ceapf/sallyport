//! `sessions.chat` in a session with a model of the library, over the real registry, the engine the
//! stand-in: the same request as a harness's reaches the engine, its entries say who asked, and a
//! stop or a lost engine ends it with one `llm.response` before `session.stop`.

use sallyd::sandbox::UNLOAD_EVENT;

use super::library_model::{engines, params, stored};
use super::*;
use common::model::{TRAINED, gguf};
use common::served::{ask, assert_status, assert_story, until as until_done, until_ended, within};

const PROMPT: &str = "Say hello.";

/// How long a chat's last entry is held back: long enough for a stop that did not wait for it to
/// end the engine, and well within the stop's own bound on that wait (`STOP_DRAIN`).
const HELD: Duration = Duration::from_secs(2);

/// A session on the stand-in engine in `mode`, created over `w`, whose create did not bind it: its
/// id.
async fn served(c: &Cx, w: &mut Wire, name: &str) -> String {
    let model = stored(c, w, &gguf(name)).await;
    let r = w.call("sessions.create", params(&model, false, "1h")).await;
    r["result"]["id"].as_str().expect("created").to_owned()
}

/// Sends the chat, and answers its first piece of text.
async fn chat(w: &mut Wire, id: &str) -> Value {
    w.call("sessions.chat", json!({"id": id, "prompt": PROMPT}))
        .await
}

/// The rest of the chat that began with the frame `first`: its text, and the call's reply.
async fn rest(w: &mut Wire, first: Value) -> (String, Value) {
    let mut text = String::new();
    let mut frame = first;
    while frame.get("id").is_none() {
        assert_eq!(frame["method"], "session.reply");
        text.push_str(frame["params"]["text"].as_str().unwrap());
        frame = w.frame().await;
    }
    (text, frame)
}

/// The arguments of the entries `event`, oldest first.
fn all(c: &Cx, event: &str) -> Vec<Value> {
    let all = c.x.events.all().into_iter();
    all.filter(|(e, _)| e == event).map(|(_, a)| a).collect()
}

/// The host's chat and the same body on `llm.sock` reach the engine as the same request: one hash
/// and one token limit in `llm.request`. The host's three marks are on its entries alone.
#[test]
fn a_host_chats_with_the_sessions_model() {
    rt().block_on(async {
        let c = engines("valid");
        let mut w = c.connect();
        let id = served(&c, &mut w, "host-chat").await;
        let s = c.reg.list()[0].clone();

        let first = chat(&mut w, &id).await;
        let (text, reply) = rest(&mut w, first).await;
        assert_eq!(text, "hellohellohello");
        assert_eq!(reply["result"], json!({"finish": "stop"}), "{reply}");

        let same = json!({
            "messages": [{"role": "user", "content": PROMPT}],
            "stream": true,
            "stream_options": {"include_usage": true},
        });
        let got = ask(&c.x, &s, &same).await;
        assert_status(&got, "200");
        assert!(got.contains("[DONE]"), "{got}");

        // A stream's entry follows its last bytes.
        let both = || all(&c, "llm.response").len() == 2;
        until_done(&c.x, "the harness's llm.response", both).await;
        let asked = all(&c, "llm.request");
        let [host, harness] = &asked[..] else {
            panic!("{asked:?}")
        };
        // One session, one key: equal bodies have equal values.
        assert_eq!(host["content_mac"].as_str().map(str::len), Some(64));
        for member in ["content_mac", "bytes", "messages", "stream", "max_tokens"] {
            assert_eq!(host[member], harness[member], "{member}");
        }
        assert_eq!(host["max_tokens"], json!(TRAINED));
        assert_eq!(host["method"], "sessions.chat");
        assert_eq!(harness["path"], "/v1/chat/completions");
        let ended = all(&c, "llm.response");
        for (entries, driven) in [([host, &ended[0]], true), ([harness, &ended[1]], false)] {
            for e in entries {
                let client = json!({"uid": PEER.uid, "pid": PEER.pid});
                assert_eq!(e.get("driven").is_some(), driven, "{e}");
                assert_eq!(e.get("client"), driven.then_some(&client), "{e}");
            }
        }
        let listed = w.call("sessions.list", json!({})).await;
        assert_eq!(listed["result"]["sessions"][0]["model"]["driven"], false);

        let r = w.call("sessions.stop", json!({"id": id})).await;
        assert!(r.get("error").is_none(), "{r}");
        let chats = ["llm.response", "llm.response"];
        assert_story(&c.x, &chats, &["stopped"], "request");
        c.x.assert_no_crash();
    });
}

/// The bytes a model thinks are told and never passed on: to the host with the end of its chat,
/// and in the entry of the host's chat and of a harness's whole reply whose small token limit went
/// into them.
#[test]
fn the_reasoning_left_out_of_a_chat_is_told_by_its_bytes() {
    /// The stand-in's `hm ` for each token it thinks, 100 of them unless the limit is smaller.
    const TOKEN: u64 = 3;
    rt().block_on(async {
        let c = engines("thinks");
        let mut w = c.connect();
        let id = served(&c, &mut w, "host-thinks").await;
        let s = c.reg.list()[0].clone();

        let first = chat(&mut w, &id).await;
        let (text, reply) = rest(&mut w, first).await;
        assert_eq!(text, "hello");
        let told = json!({"finish": "stop", "reasoning_bytes": 100 * TOKEN});
        assert_eq!(reply["result"], told, "{reply}");

        let messages = json!([{"role": "user", "content": PROMPT}]);
        let small = json!({"messages": messages, "max_tokens": 16});
        let got = ask(&c.x, &s, &small).await;
        assert_status(&got, "200");
        assert!(!got.contains("hm"), "{got}");
        let both = || all(&c, "llm.response").len() == 2;
        until_done(&c.x, "the harness's llm.response", both).await;
        let ended = all(&c, "llm.response");
        let bytes: Vec<_> = ended
            .iter()
            .map(|e| e["reasoning_bytes"].as_u64())
            .collect();
        assert_eq!(bytes, [Some(100 * TOKEN), Some(16 * TOKEN)]);

        let r = w.call("sessions.stop", json!({"id": id})).await;
        assert!(r.get("error").is_none(), "{r}");
        c.x.assert_no_crash();
    });
}

/// RT-INF-10: the model of a session created with a harness is the harness's alone: a chat from the
/// host is refused `has-harness`, once while the session starts and once while its harness runs, and
/// nothing is asked of the engine. The request and `session.start` say that a harness was asked
/// for, and it runs. Control: in-test, first, the same create without `harness` is chatted with.
#[test]
fn rt_inf_10_a_session_with_a_harness_is_refused_the_hosts_chat() {
    rt().block_on(async {
        let c = engines("valid");
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("harness")).await;
        let r = w.call("sessions.create", params(&model, false, "1h")).await;
        let id = r["result"]["id"].as_str().expect("created").to_owned();
        assert!(!exists(&format!("sp-h-{id}")), "control");
        let first = chat(&mut w, &id).await;
        let (text, _) = rest(&mut w, first).await;
        assert_eq!(text, "hellohellohello", "control");
        w.call("sessions.stop", json!({"id": id})).await;
        assert_eq!(all(&c, "llm.request").len(), 1, "control");

        let mut p = params(&model, true, "1h");
        p["harness"] = json!({"task": TASK_TEXT});
        let held = c.x.events.held(&["infer.load"]);
        let mut creating = Box::pin(w.call("sessions.create", p));
        tokio::select! {
            r = &mut creating => panic!("{r}"),
            () = c.x.events.until_parked("infer.load", 1) => {}
        }
        let id = c.reg.list()[0].id.clone();
        let mut other = c.connect();
        let r = chat(&mut other, &id).await;
        assert_eq!(r["error"]["data"]["reason"], "has-harness", "{r}");
        drop(held);
        let r = creating.await;
        assert_eq!(r["result"]["id"], json!(id), "{r}");
        assert!(exists(&format!("sp-h-{id}")));
        let r = chat(&mut other, &id).await;
        assert_eq!(r["error"]["data"]["reason"], "has-harness", "{r}");
        assert_eq!(all(&c, "llm.request").len(), 1);

        let asked = all(&c, "rpc.request").into_iter();
        let creates: Vec<Value> = asked
            .filter(|a| a["method"] == "sessions.create")
            .map(|a| a["harness"].clone())
            .collect();
        assert_eq!(creates, [json!(null), json!(true)]);
        let began = all(&c, "session.start").into_iter();
        let began: Vec<Value> = began.map(|a| a["harness"].clone()).collect();
        assert_eq!(began, [json!(null), json!(true)]);
        let r = other.call("sessions.stop", json!({"id": id})).await;
        assert!(r.get("error").is_none(), "{r}");
        assert!(!c.x.listed());
        c.x.assert_no_crash();
    });
}

/// The longest task there may be, each of its characters six bytes in JSON, starts its harness,
/// whose container's first process has all of it: no bound on the way (the request's frame,
/// podman's environment, its `inspect`, the config's check) is below it. The create's two entries
/// have its size, and `session.start` its value under the session's key; no entry and no line of
/// the launcher's or the registry's oplog has a character of it or its plain hash (RT-SEC-07).
/// Control: in-test, the text searched holds the lines of the session's start and of its stop, and
/// one that the test writes to the launcher's log.
#[test]
fn a_create_with_the_longest_task_starts_its_harness() {
    rt().block_on(async {
        let c = engines("valid");
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("longest")).await;
        let text = "\u{1}".repeat(sally_proto::MAX_TASK_BYTES);
        assert_eq!(json!(text).to_string().len(), 6 * text.len() + 2);
        let mut p = params(&model, true, "1h");
        p["harness"] = json!({"task": text});
        let r = w.call("sessions.create", p).await;
        let id = r["result"]["id"].as_str().expect("created").to_owned();
        let read = "tr '\\0' '\\n' </proc/1/environ | sed -n 's/^SALLY_TASK=//p' | \
                    tr -d '\\n' | sha256sum";
        let (code, out) = within(&format!("sp-h-{id}"), read).await;
        let sha = common::sha256_of(&text);
        assert_eq!((code, out.split(' ').next()), (0, Some(&*sha)));
        for (event, keyed) in [("rpc.request", None), ("session.start", Some(64))] {
            let said = all(&c, event).into_iter().find(|a| a["harness"] == true);
            let said = said.expect(event);
            assert_eq!(said["task_bytes"], json!(text.len()), "{event}");
            assert_eq!(said["task_mac"].as_str().map(str::len), keyed, "{event}");
        }
        w.call("sessions.stop", json!({"id": id})).await;
        for (event, args) in c.x.events.all() {
            let said = args.to_string();
            assert!(!said.contains("\\u0001") && !said.contains(&sha), "{event}");
        }
        // The launcher's log, then the registry's, which holds the session's own lines. The last
        // of them is written after the stop is answered.
        let stopped = || c.log.text().contains("session stopped");
        until_done(&c.x, "control: the stop's line", stopped).await;
        // A create and stop that go well leave the launcher's log empty: a line of its own shows
        // that it is searched too.
        c.x.oplog.info("test", "a line of the control", &[]);
        let log = c.x.oplog_text() + &c.log.text();
        for held in ["session started", "a line of the control"] {
            assert!(log.contains(held), "control: {held}: {log}");
        }
        for told in ["\u{1}", "\\u0001", "\\u{1}", "\\x01", &sha] {
            assert!(!log.contains(told), "{told:?}: {log}");
        }
        assert!(!c.x.listed());
    });
}

/// A stop from another connection cuts a chat whose engine is silent, whose client is told so, and
/// the chat's one `llm.response` stands before `session.stop`. Meanwhile a second chat of the
/// session is refused.
#[test]
fn a_stop_ends_a_hosts_chat() {
    rt().block_on(async {
        let c = engines("silent");
        let mut w = c.connect();
        let id = served(&c, &mut w, "host-stop").await;
        let first = chat(&mut w, &id).await;
        assert_eq!(first["params"]["text"], "hello", "{first}");
        let mut other = c.connect();
        let r = chat(&mut other, &id).await;
        assert_eq!(r["error"]["data"]["reason"], "chat-running", "{r}");
        // With the chat's last entry held back, the stop waits for it: the engine still runs.
        let held = c.x.events.held(&["llm.response"]);
        let mut stop = Box::pin(other.call("sessions.stop", json!({"id": id})));
        let early = tokio::time::timeout(HELD, &mut stop).await;
        assert!(early.is_err(), "the stop did not wait: {early:?}");
        c.x.events.until_parked("llm.response", 1).await;
        let ends = [all(&c, UNLOAD_EVENT), all(&c, "session.stop")];
        assert!(ends.iter().all(Vec::is_empty), "{ends:?}");
        drop(held);
        let r = stop.await;
        assert!(r.get("error").is_none(), "{r}");
        let (_, reply) = rest(&mut w, first).await;
        assert_eq!(reply["error"]["data"]["reason"], "session-stop", "{reply}");
        let chats = ["llm.response session-stop"];
        assert_story(&c.x, &chats, &["stopped"], "request");
        c.x.assert_no_crash();
    });
}

/// RT-INF-10: a client that leaves its chat while the engine is silent frees the engine for the next
/// chat of the same session. It leaves once it has all that the engine says: with text still to
/// come, the next piece that nobody takes would end the chat. Control: in-test, the chat runs until
/// its client leaves, with no `llm.response`.
#[test]
fn rt_inf_10_a_client_that_leaves_its_chat_frees_the_engine() {
    rt().block_on(async {
        let c = engines("silent");
        let mut w = c.connect();
        let id = served(&c, &mut w, "host-left").await;
        let mut other = c.connect();
        let mut frame = chat(&mut other, &id).await;
        let mut text = String::new();
        loop {
            text.push_str(frame["params"]["text"].as_str().expect("control: text"));
            if text.len() >= "hellohellohello".len() {
                break;
            }
            frame = other.frame().await;
        }
        assert_eq!(text, "hellohellohello", "control");
        let ends = all(&c, "llm.response");
        assert_eq!(ends, Vec::<Value>::new(), "control: the chat runs");
        drop(other);
        let ended = || all(&c, "llm.response").len() == 1;
        until_done(&c.x, "the chat's end", ended).await;
        assert_eq!(all(&c, "llm.response")[0]["peer_gone"], true);
        let next = chat(&mut w, &id).await;
        assert_eq!(next["params"]["text"], "hello", "{next}");
        let mut last = c.connect();
        let r = last.call("sessions.stop", json!({"id": id})).await;
        assert!(r.get("error").is_none(), "{r}");
        c.x.assert_no_crash();
    });
}

/// An engine that ends in the middle of the host's chat: the client is told `model-lost`, never
/// that the reply is whole, and the session ends for it after the chat's one entry.
#[test]
fn a_lost_engine_ends_a_hosts_chat() {
    rt().block_on(async {
        let c = engines("exit");
        let mut w = c.connect();
        let id = served(&c, &mut w, "host-lost").await;
        let first = chat(&mut w, &id).await;
        let (text, reply) = rest(&mut w, first).await;
        assert!(text.starts_with("hello"), "{text}");
        assert_eq!(reply["error"]["data"]["reason"], "model-lost", "{reply}");
        until_ended(&c.x, &c.reg).await;
        let chats = ["llm.response model-lost"];
        assert_story(&c.x, &chats, &["exited", "killed"], "model-lost");
        c.x.assert_no_crash();
    });
}
