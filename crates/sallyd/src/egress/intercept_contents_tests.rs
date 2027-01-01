//! RT-SEC-07, the contents of a session: what it read, wrote, ran, sent or said is in its audit
//! entries only as a size and a value under the session's key. The calls go through the production
//! gate and tools, the chats through the model's server and the turn through the driver, all into
//! a real audit writer; the fetch goes through the rig's proxy, whose own entries go to the rig's
//! sink and are searched the same way. `session.start` is the one the registry writes, with a
//! harness's task. The entries made before a session has its key (the create's `rpc.request` has a
//! task's size alone, `rpc/control_engine_tests.rs`), and those of its harness's requests
//! (`rpc.request`), are not made here.

use sally_core::manifest::AuditLevel;
use serde_json::Map;
use sha2::Digest as _;

use super::*;
use crate::approvals::action::{Action, ContentKey, hex};
use crate::approvals::queue::Decision;
use crate::approvals::queue::tests::decide;
use crate::llm::server::Reply;
use crate::rpc::drive::{Driver, Stepped};
use crate::rpc::record::Recorder;
use crate::rpc::testkit::{FakeModel, event, llm_of};
use crate::sandbox::{AuditSink, SharedAudit, Task};
use crate::session::accepted::started;
use crate::tools::ops::Ops;
use crate::tools::tests::{Fx, ME, fx, opts_all_modes};

/// A short secret that Sallyport was never told of, so no redactor masks it.
const PIN: &str = "4821";

const WRITTEN: &str = "door: front\npin: 4821\n";
const REFUSED: &str = "door: back\npin: 4821\n";
const FILE: &str = "a long preamble nobody could guess, then pin=4821 and more";
const PIECE: &str = "pin=4821";
const STDOUT: &str = "the pin is 4821\n";
const STDERR: &str = "warning: pin 4821 is weak\n";
const SENT: &str = "{\"pin\":4821}";
const ANSWERED: &str = "pin 4821 accepted";
const NOTE: &str = "the user told me the pin, 4821";
const SAID: &str = "Your pin is 4821.";
const TASK: &str = "open the front door, the pin is 4821";

/// What a reader of the log works out from a guess of a content.
fn plain(content: &[u8]) -> String {
    hex(&sha2::Sha256::digest(content))
}

/// Runs `name` with `args` on a task and answers its prompt, the `n`th, with `d`.
async fn asked(f: &Arc<Fx>, n: usize, name: &'static str, args: Value, d: Decision) -> String {
    let task = {
        let f = Arc::clone(f);
        tokio::spawn(async move { f.text(name, args).await })
    };
    let p = f.until_shown(n).await;
    decide(&f.desk, &p.id, d, ME).await.unwrap();
    bounded(name, task).await.unwrap()
}

/// Puts `body` to the server of `model` as the harness does; returns once the server is done with
/// the connection, so its last entry is written.
async fn chat(model: &Arc<FakeModel>, rec: &Recorder, body: &str) -> String {
    let (mut client, server) = duplex(1 << 16);
    let task = tokio::spawn(llm_of(model, rec.clone()).serve_stream(server));
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    client.write_all(head.as_bytes()).await.unwrap();
    client.write_all(body.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    bounded("the chat's reply", client.read_to_end(&mut out))
        .await
        .unwrap();
    bounded("the chat's server", task).await.unwrap();
    String::from_utf8(out).unwrap()
}

/// Every string of `v` that holds 64 hexadecimal digits in a row, with the key it stands under.
fn digests(key: &str, v: &Value, out: &mut Vec<(String, String)>) {
    match v {
        Value::String(s) => {
            let run = s
                .split(|c: char| !c.is_ascii_hexdigit())
                .any(|r| r.len() >= 64);
            if run {
                out.push((key.to_owned(), s.clone()));
            }
        }
        Value::Array(a) => a.iter().for_each(|x| digests(key, x, out)),
        Value::Object(o) => o.iter().for_each(|(k, x)| digests(k, x, out)),
        _ => {}
    }
}

/// RT-SEC-07 (#505): no entry of these calls, chats and turns lets a reader of the log confirm a
/// guess of a content that is known but for a short secret: an approved write, a refused one, a
/// piece of a file, a listing, a command's output, a fetch's body and answer, the agent's note, a
/// whole and a streamed chat, a driven turn, and the task of the session's harness. The SHA-256 of
/// each content, guessed right, is nowhere in the entries, the proxy's included, and the only
/// digests in their args are `action_mac` and the exact value of one of these contents under the
/// session's key.
///
/// Control, in-test: that value of each content is in the log, so every guess was right and only
/// the key is missing.
#[tokio::test]
async fn rt_sec_07_no_entry_of_a_session_confirms_a_guess_of_a_content() {
    let dir = crate::egress::scratch::scratch_in_memory("contents");
    let log = dir.join("audit");
    let writer =
        sally_core::audit::AuditWriter::open(&log, Box::new(sally_core::audit::SystemClock));
    let audit = Arc::new(SharedAudit::over(writer.unwrap()));
    let rec = Recorder::of_session(
        audit as Arc<dyn AuditSink>,
        "s-tools".to_owned(),
        ContentKey::fresh().unwrap(),
        AuditLevel::Full,
    );
    let task = Task::parse(TASK).unwrap();
    let (model, kept) = (json!({"kind": "library"}), json!({"kind": "none"}));
    let begun = started(&rec, "m", "sp-1", &model, &kept, Some(&task));
    assert!(rec.append(begun).await);
    let r = rig(super::Opts {
        handler: Arc::new(|_| {
            Some(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{ANSWERED}",
                ANSWERED.len()
            ))
        }),
        limits: wide(),
        ..super::Opts::default()
    });
    let mut o = opts_all_modes(STDOUT.as_bytes(), STDERR.as_bytes());
    o.fetch = Some(crate::tools::FetchParts {
        connector: Arc::new(connector(&r, false)),
        max_request: 1 << 20,
        max_response: 1 << 20,
    });
    o.record = Some(rec.clone());
    let f = Arc::new(fx("contents", o));
    let b64 = |s: &str| {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(s)
    };

    let write = |name: &str, s: &str| json!({"path": format!("/workspace/notes/{name}.md"), "content_b64": b64(s)});
    let out = asked(&f, 1, "fs_write", write("a", WRITTEN), Decision::Approve).await;
    assert!(!out.starts_with("denied"), "{out}");
    let out = asked(&f, 2, "fs_write", write("b", REFUSED), Decision::Deny).await;
    assert_eq!(out, "denied: denied");
    std::fs::write(f.dir("/workspace/ro").join("t"), FILE).unwrap();
    let at = FILE.find(PIECE).unwrap();
    let piece = json!({"path": "/workspace/ro/t", "offset": at, "len": PIECE.len()});
    let out: Value = serde_json::from_str(&f.text("fs_read", piece).await).unwrap();
    assert_eq!(out["content"], PIECE);
    std::fs::write(f.dir("/workspace/rw").join(format!("pin-{PIN}")), "").unwrap();
    // The reply is the listing that was hashed.
    let listing = f.text("fs_list", json!({"path": "/workspace/rw"})).await;
    assert!(listing.contains("pin-4821"), "{listing}");
    let out = f.text("shell", json!({"cmd": ["show-pin"]})).await;
    assert!(out.contains("the pin is"), "{out}");
    let post =
        json!({"url": format!("https://{HOST}/pin"), "method": "POST", "body_b64": b64(SENT)});
    let out: Value =
        serde_json::from_str(&asked(&f, 3, "fetch", post, Decision::Approve).await).unwrap();
    assert_eq!(out["body"], ANSWERED);
    let remove = Action::Shell {
        argv: vec!["rm".to_owned(), "x".to_owned()],
        cwd: "/workspace/rw".to_owned(),
    };
    let task = {
        let f = Arc::clone(&f);
        tokio::spawn(async move { f.ask(remove, NOTE).await })
    };
    let p = f.until_shown(4).await;
    decide(&f.desk, &p.id, Decision::Deny, ME).await.unwrap();
    assert!(!bounded("the note's call", task).await.unwrap());

    let model = Arc::new(FakeModel::default());
    let says = |stream: bool| {
        json!({"messages": [{"role": "user", "content": SAID}], "stream": stream}).to_string()
    };
    let whole = json!({"object": "chat.completion", "choices": [
        {"index": 0, "message": {"role": "assistant", "content": SAID}, "finish_reason": "stop"}
    ]});
    *model.next.lock().unwrap() = Some(Ok(Reply::Whole(whole.clone())));
    let out = chat(&model, &rec, &says(false)).await;
    assert!(out.ends_with(&whole.to_string()), "{out}");
    let events = model.streams();
    events.send(event(SAID, Some("stop"))).await.unwrap();
    events
        .send(crate::llm::server::StreamItem::End)
        .await
        .unwrap();
    let out = chat(&model, &rec, &says(true)).await;
    assert!(out.contains("[DONE]"), "{out}");
    let streamed = format!(
        "data: {}\n\n",
        json!({"choices": [{"index": 0, "delta": {"content": SAID}, "finish_reason": "stop"}]})
    );
    assert!(out.contains(&streamed), "{out}");

    let turns = vec![crate::llm::scripted::Turn::Content(SAID.to_owned())];
    let call: crate::rpc::drive::CallFn = Box::new(|_, _: Map<String, Value>| unreachable!());
    let driver = Driver::build(turns, call, rec.clone().driven(), Ops::new());
    let step = driver.claim().unwrap().step().await;
    assert!(matches!(step, Stepped::Step(_)));

    let mut text = String::new();
    for e in std::fs::read_dir(&log).unwrap() {
        text.push_str(&std::fs::read_to_string(e.unwrap().path()).unwrap());
    }
    let mut entries: Vec<(String, Value)> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|e| (e["event"].to_string(), e["args"].clone()))
        .collect();
    let closed = || r.sink.events().contains(&"egress.close".to_owned());
    until("the proxy's last entry", closed).await;
    for (event, args) in r.sink.rows() {
        text.push_str(&args.to_string());
        entries.push((event, args));
    }
    // Nor does the log hold the text itself, which both chats' answers did, as seen above.
    assert!(!text.contains(SAID), "a chat's text is in an entry");
    let contents = [
        ("an approved write", WRITTEN.to_owned()),
        ("a refused write", REFUSED.to_owned()),
        ("a piece of a file", PIECE.to_owned()),
        ("a listing", listing),
        ("a command's output", STDOUT.to_owned()),
        ("a command's errors", STDERR.to_owned()),
        ("a fetch's body", SENT.to_owned()),
        ("a fetch's answer", ANSWERED.to_owned()),
        ("the agent's note", NOTE.to_owned()),
        ("a whole chat", says(false)),
        ("its answer", whole.to_string()),
        ("a streamed chat", says(true)),
        ("its events", streamed),
        ("a driven turn", SAID.to_owned()),
        ("a harness's task", TASK.to_owned()),
    ];
    let mut confirmed = Vec::new();
    for (what, content) in &contents {
        if text.contains(&plain(content.as_bytes())) {
            confirmed.push(*what);
        }
    }
    let keyed = contents.each_ref().map(|(what, content)| {
        let mut s = rec.signing().unwrap();
        s.update(content.as_bytes());
        (*what, s.finish().as_str().to_owned())
    });
    let mut unkeyed = Vec::new();
    for (event, args) in &entries {
        let mut found = Vec::new();
        digests("args", args, &mut found);
        for (key, value) in found {
            let named = match key.as_str() {
                "action_mac" => value.len() == 64,
                "content_mac" | "note_mac" | "task_mac" => keyed.iter().any(|(_, k)| *k == value),
                _ => false,
            };
            if !named {
                unkeyed.push(format!("{event} {key}: {value}"));
            }
        }
    }
    assert!(
        confirmed.is_empty() && unkeyed.is_empty(),
        "a guess is confirmed of {confirmed:?}; not a content's keyed value: {unkeyed:#?}"
    );
    for (what, k) in &keyed {
        assert!(text.contains(k), "control: {what} was not guessed right");
    }
}
