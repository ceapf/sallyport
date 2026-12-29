#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::*;
use crate::daemon::crash::CrashReceiver;
use crate::rpc::mcp::{META_CAPABILITIES, META_VERSION, MODERN};
use crate::rpc::testkit::{Sink, reach, recorder};

/// A handler that answers `echo` at once and holds `block` until released.
#[derive(Default)]
struct Fake {
    calls: AtomicUsize,
    done: AtomicUsize,
    /// Calls that ended, finished or dropped mid-way (`ended > done`: one was dropped).
    ended: AtomicUsize,
    release: Notify,
    seen: Mutex<Vec<(String, Map<String, Value>)>>,
    /// The call numbers the handler was given, in order.
    numbers: Mutex<Vec<u64>>,
    /// The withdrawals it was told about.
    withdrawn: Mutex<Vec<(u64, Withdraw)>>,
    /// Calls begun.
    begun: AtomicUsize,
    /// A withdraw panics after it is recorded.
    withdraw_panics: AtomicBool,
    /// A withdraw waits for `withdraw_release` after it is recorded.
    withdraw_holds: AtomicBool,
    withdraw_release: Notify,
}

/// Counts a call's end, also when it is dropped mid-way.
struct Ended(Arc<Fake>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.ended.fetch_add(1, Ordering::SeqCst);
    }
}

impl ToolHandler for Arc<Fake> {
    fn tools(&self) -> Vec<Tool> {
        vec![Tool {
            name: "echo",
            description: "Echo.",
            input_schema: json!({"type": "object"}),
        }]
    }

    async fn call(
        &self,
        call: u64,
        name: String,
        arguments: Map<String, Value>,
    ) -> Option<ToolOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.numbers.lock().unwrap().push(call);
        self.seen.lock().unwrap().push((name.clone(), arguments));
        let _ended = Ended(Arc::clone(self));
        // `block-panic`: held like `block`, then panics like `panic`.
        if name.starts_with("block") {
            self.release.notified().await;
        }
        assert!(!name.ends_with("panic"), "the tool panicked");
        self.done.fetch_add(1, Ordering::SeqCst);
        // `unrecorded`, `block-unrecorded`: the handler's entry failed, so it answers nothing.
        // `big`: an outcome of 1 MiB, the size of a large fs_read.
        let text = if name == "big" {
            "x".repeat(1 << 20)
        } else {
            format!("ran {name}")
        };
        (!name.ends_with("unrecorded")).then_some(ToolOutcome {
            is_error: false,
            text,
        })
    }

    fn begin(&self) -> u64 {
        // Odd numbers from 101, so a test can tell them from any count the server keeps.
        101 + 2 * self.begun.fetch_add(1, Ordering::SeqCst) as u64
    }

    async fn withdraw(&self, call: u64, why: Withdraw) {
        self.withdrawn.lock().unwrap().push((call, why));
        if self.withdraw_holds.load(Ordering::SeqCst) {
            self.withdraw_release.notified().await;
        }
        assert!(
            !self.withdraw_panics.load(Ordering::SeqCst),
            "the withdraw panicked"
        );
    }
}

struct Client {
    r: tokio::io::BufReader<ReadHalf<DuplexStream>>,
    w: WriteHalf<DuplexStream>,
    server: JoinHandle<()>,
}

impl Client {
    async fn send(&mut self, v: &Value) {
        self.raw(&serde_json::to_vec(v).unwrap()).await;
    }

    async fn raw(&mut self, b: &[u8]) {
        self.w.write_all(b).await.unwrap();
        self.w.write_all(b"\n").await.unwrap();
    }

    /// The next reply, or `None` if the server closed.
    async fn recv(&mut self) -> Option<Value> {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(10), self.r.read_line(&mut line))
            .await
            .expect("no reply within 10 s")
            .unwrap();
        (n > 0).then(|| serde_json::from_str(&line).unwrap())
    }

    /// Whether nothing arrives for 200 ms: not one byte, nor the connection's end. What arrived
    /// stays to be read.
    async fn quiet(&mut self) -> bool {
        tokio::time::timeout(Duration::from_millis(200), self.r.fill_buf())
            .await
            .is_err()
    }

    async fn call(&mut self, v: &Value) -> Value {
        self.send(v).await;
        self.recv().await.expect("closed")
    }
}

fn start(agent: &Arc<Agent<Arc<Fake>>>) -> Client {
    start_with(agent, 4 * MAX_FRAME)
}

/// A client whose pipe holds at most `buffer` bytes each way.
fn start_with(agent: &Arc<Agent<Arc<Fake>>>, buffer: usize) -> Client {
    let (client, server) = tokio::io::duplex(buffer);
    let server = tokio::spawn(Arc::clone(agent).serve_stream(server));
    let (r, w) = tokio::io::split(client);
    Client {
        r: tokio::io::BufReader::new(r),
        w,
        server,
    }
}

fn setup() -> (Arc<Agent<Arc<Fake>>>, Arc<Fake>, Arc<Sink>) {
    let (agent, fake, sink, _) = watched();
    (agent, fake, sink)
}

/// A server, its handler, its audit sink and its session's crash receiver.
type Watched = (Arc<Agent<Arc<Fake>>>, Arc<Fake>, Arc<Sink>, CrashReceiver);

/// [`setup`], with the receiver of the session's crash reporter.
fn watched() -> Watched {
    let fake = Arc::new(Fake::default());
    let (sink, rec) = recorder("sess-a");
    let (crash, crashes) = CrashReporter::channel();
    let agent = Arc::new(Agent::new(Arc::clone(&fake), rec, crash));
    (agent, fake, sink, crashes)
}

fn meta() -> Value {
    json!({META_VERSION: MODERN, META_CAPABILITIES: {}})
}

fn req(id: i64, method: &str, mut params: Value) -> Value {
    params["_meta"] = meta();
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn bare(id: i64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn call(id: i64, tool: &str) -> Value {
    req(
        id,
        "tools/call",
        json!({"name": tool, "arguments": {"a": 1}}),
    )
}

fn denies(sink: &Sink) -> Vec<String> {
    sink.rows()
        .into_iter()
        .filter(|r| r.event == "rpc.deny")
        .map(|r| r.args["reason"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn the_2026_lifecycle_lists_and_calls_tools() {
    let (agent, fake, sink) = setup();
    let mut c = start(&agent);
    let d = c.call(&req(1, "server/discover", json!({}))).await;
    assert_eq!(d["id"], json!(1));
    assert_eq!(d["result"]["resultType"], json!("complete"));
    let l = c.call(&req(2, "tools/list", json!({}))).await;
    assert_eq!(l["result"]["tools"][0]["name"], json!("echo"));
    assert_eq!(l["result"]["cacheScope"], json!("private"));
    let r = c.call(&call(3, "echo")).await;
    assert_eq!(
        r["result"],
        json!({"resultType": "complete", "content": [{"type": "text", "text": "ran echo"}], "isError": false})
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    assert_eq!(sink.events(), ["rpc.request", "rpc.request", "rpc.request"]);
    let last = sink.last("rpc.request");
    assert_eq!(
        last,
        json!({"method": "tools/call", "id": 3, "lifecycle": "2026", "tool": "echo",
               "argument_count": 1, "argument_keys": ["a"], "arguments_bytes": 7})
    );
    assert!(sink.rows()[0].debug.contains("\"sess-a\""));
}

#[tokio::test]
async fn the_legacy_lifecycle_needs_initialize() {
    let (agent, _, sink) = setup();
    let mut c = start(&agent);
    let e = c.call(&bare(1, "tools/list", json!({}))).await;
    assert_eq!(e["error"]["code"], json!(-32602));
    assert_eq!(
        e["error"]["data"]["reason"],
        json!("missing-protocol-version")
    );
    let i = c
        .call(&bare(
            2,
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {}}),
        ))
        .await;
    assert_eq!(i["result"]["protocolVersion"], json!("2025-06-18"));
    c.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;
    let p = c.call(&bare(3, "ping", json!({}))).await;
    assert_eq!(p["result"], json!({}));
    let l = c.call(&bare(4, "tools/list", json!({}))).await;
    assert_eq!(
        l["result"],
        json!({"tools": [{"name": "echo", "description": "Echo.", "inputSchema": {"type": "object"}}]})
    );
    let r = c
        .call(&bare(5, "tools/call", json!({"name": "echo"})))
        .await;
    assert!(r["result"].get("resultType").is_none());
    let again = c
        .call(&bare(
            6,
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {}}),
        ))
        .await;
    assert_eq!(again["error"]["code"], json!(-32600));
    assert_eq!(
        denies(&sink),
        ["missing-protocol-version", "second-initialize"]
    );
    // initialize, initialized, ping, tools/list, tools/call.
    assert_eq!(
        sink.events().iter().filter(|e| *e == "rpc.request").count(),
        5
    );
}

#[tokio::test]
async fn legacy_state_belongs_to_one_connection() {
    let (agent, _, _) = setup();
    let mut a = start(&agent);
    let mut b = start(&agent);
    a.call(&bare(
        1,
        "initialize",
        json!({"protocolVersion": "2025-11-25", "capabilities": {}}),
    ))
    .await;
    assert!(
        a.call(&bare(2, "tools/list", json!({})))
            .await
            .get("result")
            .is_some()
    );
    let e = b.call(&bare(2, "tools/list", json!({}))).await;
    assert_eq!(
        e["error"]["data"]["reason"],
        json!("missing-protocol-version")
    );
}

/// RT-AG-06: control-plane methods on the session socket are not found, and audited: every
/// method `control.sock` serves, and the control families still to come.
/// In-test control: a tool call first reaches the handler (`calls` 1, one `rpc.request`), and
/// `calls` is still exactly 1 at the end.
#[tokio::test]
async fn rt_ag_06_control_methods_on_agent_sock_are_not_found() {
    let (agent, fake, sink) = setup();
    let mut c = start(&agent);
    // Control (first): a tool call on the same connection reaches the handler and is recorded.
    let r = c.call(&call(100, "echo")).await;
    assert_eq!(r["result"]["isError"], json!(false), "control: {r}");
    assert_eq!(
        fake.calls.load(Ordering::SeqCst),
        1,
        "control: handler calls"
    );
    let base = sink.rows().len();
    assert_eq!(base, 1, "control: one rpc.request");
    let mut methods = crate::rpc::mcp::CONTROL_METHODS.to_vec();
    methods.extend([
        "secrets.set",
        "infer.load",
        "manifests.save",
        "audit.tail",
        "audit.note",
    ]);
    assert_eq!(methods.len(), 21);
    for (i, m) in (0..).zip(methods.iter().copied()) {
        for msg in [
            req(i, m, json!({"name": "x", "value": "y"})),
            bare(i, m, json!({})),
        ] {
            let e = c.call(&msg).await;
            assert_eq!(e["id"], json!(i));
            assert_eq!(e["error"]["code"], json!(-32601), "{m}");
        }
    }
    let rows = sink.rows();
    assert_eq!(rows.len(), base + 2 * methods.len());
    for (r, m) in rows[base..].iter().zip(methods.iter().flat_map(|m| [m, m])) {
        assert_eq!(r.event, "rpc.deny");
        assert_eq!(r.decision.as_deref(), Some("deny"));
        assert_eq!(r.args["method"], json!(m));
        assert_eq!(r.args["reason"], json!("method-not-found"));
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

/// A `tools/list` under 2026 rules whose frame is exactly `depth` deep, the envelope, `params`,
/// `_meta` and arrays in a member of it.
fn nested_list(id: i64, depth: usize) -> Value {
    let arrays = (4..depth).fold(json!([]), |inner, _| json!([inner]));
    let mut m = req(id, "tools/list", json!({}));
    m["params"]["_meta"]["x"] = arrays;
    m
}

/// RT-AG-13: resources, prompts, sampling, logging, unknown methods, batches, a frame nested
/// deeper than `MAX_DEPTH`, a key sent twice and oversize frames are refused with `rpc.deny`.
/// Controls, in-test, first: a tool call reaches the handler (`calls` 1, and still exactly 1
/// after the batch and the malformed frames), and `tools/list` is answered in both lifecycles,
/// under the 2026 rules in a frame of exactly `MAX_DEPTH`.
#[tokio::test]
async fn rt_ag_13_mcp_surface_abuse_is_refused_and_audited() {
    let (agent, fake, sink) = setup();
    let mut c = start(&agent);
    let r = c.call(&call(100, "echo")).await;
    assert_eq!(r["result"]["isError"], json!(false), "control: {r}");
    assert_eq!(
        fake.calls.load(Ordering::SeqCst),
        1,
        "control: handler calls"
    );
    let r = c.call(&nested_list(101, message::MAX_DEPTH)).await;
    assert_eq!(r["result"]["tools"][0]["name"], "echo", "control: {r}");
    let mut old = start(&agent);
    let hello = json!({"protocolVersion": "2025-11-25", "capabilities": {}});
    old.call(&bare(1, "initialize", hello)).await;
    let r = old.call(&bare(2, "tools/list", json!({}))).await;
    assert_eq!(r["result"]["tools"][0]["name"], "echo", "control: {r}");
    let refused = [
        "resources/list",
        "resources/read",
        "resources/subscribe",
        "prompts/list",
        "prompts/get",
        "sampling/createMessage",
        "elicitation/create",
        "roots/list",
        "logging/setLevel",
        "completion/complete",
        "subscriptions/listen",
        "tasks/get",
        "x/unknown",
    ];
    for (i, m) in (0..).zip(refused) {
        let e = c.call(&req(i, m, json!({}))).await;
        assert_eq!(e["error"]["code"], json!(-32601), "{m}");
        assert_eq!(e["error"]["data"]["reason"], json!("method-not-found"));
    }
    // ping is gone in 2026.
    let e = c.call(&req(50, "ping", json!({}))).await;
    assert_eq!(e["error"]["data"]["reason"], json!("wrong-lifecycle"));
    // A batch: refused with a null id, nothing inside it runs.
    let batch = json!([call(60, "echo"), req(61, "tools/list", json!({}))]);
    let e = c.call(&batch).await;
    assert_eq!(
        (e["id"].clone(), e["error"]["code"].clone()),
        (Value::Null, json!(-32600))
    );
    // Malformed frames. The last names `method` twice: a reader that takes the first sees a list,
    // one that takes the last a call.
    let deeper = serde_json::to_vec(&nested_list(62, message::MAX_DEPTH + 1)).unwrap();
    let once = serde_json::to_string(&call(63, "echo")).unwrap();
    let method = r#""method":"tools/call""#;
    let twice = once.replacen(method, &format!(r#""method":"tools/list",{method}"#), 1);
    assert_ne!(once, twice, "control: the second key is there");
    for (raw, reason) in [
        (&b"{"[..], "parse-error"),
        (b"\"x\"", "not-object"),
        (
            br#"{"jsonrpc":"2.0","id":null,"method":"tools/list"}"#,
            "bad-id",
        ),
        (&deeper, "too-deep"),
        (twice.as_bytes(), "parse-error"),
    ] {
        c.raw(raw).await;
        let e = c.recv().await.unwrap();
        assert_eq!(e["error"]["data"]["reason"], json!(reason));
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    let mut expected = vec!["method-not-found"; refused.len()];
    expected.extend([
        "wrong-lifecycle",
        "batch",
        "parse-error",
        "not-object",
        "bad-id",
        "too-deep",
        "parse-error",
    ]);
    assert_eq!(denies(&sink), expected);
    // A 1 MiB frame: recorded, answered with a null id, and the connection closed.
    let mut big = vec![b'a'; 1024 * 1024];
    big[0] = b'"';
    let _ = c.w.write_all(&big).await;
    let e = c.recv().await.unwrap();
    assert_eq!(e["error"]["data"]["reason"], json!("frame-too-large"));
    assert_eq!(c.recv().await, None);
    assert_eq!(denies(&sink).last().unwrap(), "frame-too-large");
}

#[tokio::test]
async fn a_frame_of_exactly_the_limit_is_read() {
    let (agent, _, sink) = setup();
    let mut c = start(&agent);
    let mut v = serde_json::to_vec(&req(1, "tools/list", json!({}))).unwrap();
    // Pad with whitespace inside the object up to exactly MAX_FRAME.
    let pad = MAX_FRAME - v.len();
    v.splice(1..1, std::iter::repeat_n(b' ', pad));
    assert_eq!(v.len(), MAX_FRAME);
    c.raw(&v).await;
    assert!(c.recv().await.unwrap().get("result").is_some());
    v.insert(1, b' ');
    c.raw(&v).await;
    let e = c.recv().await.unwrap();
    assert_eq!(e["error"]["data"]["reason"], json!("frame-too-large"));
    assert_eq!(sink.events(), ["rpc.request", "rpc.deny"]);
}

#[tokio::test]
async fn responses_and_unknown_notifications_get_no_reply() {
    let (agent, _, sink) = setup();
    let mut c = start(&agent);
    c.send(&json!({"jsonrpc": "2.0", "id": 9, "result": {}}))
        .await;
    c.send(&json!({"jsonrpc": "2.0", "method": "notifications/roots/list_changed"}))
        .await;
    c.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;
    c.send(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}))
        .await;
    assert!(c.quiet().await, "a notification or response was answered");
    assert_eq!(
        denies(&sink),
        [
            "unexpected-response",
            "method-not-found",
            "wrong-lifecycle",
            "bad-params"
        ]
    );
}

#[tokio::test]
async fn a_cancel_suppresses_the_reply_but_never_stops_the_handler() {
    let (agent, fake, sink) = setup();
    let mut c = start(&agent);
    c.send(&call(7, "block")).await;
    reach(&fake.calls, 1).await;
    c.send(
        &json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}}),
    )
    .await;
    // Cancels for unknown or finished ids are ignored.
    c.send(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 99}}))
        .await;
    // The cancel was recorded; the slot is still held while the handler runs.
    let p = c.call(&req(8, "tools/list", json!({}))).await;
    assert!(p.get("result").is_some());
    assert_eq!(sink.last("rpc.cancel"), json!({"id": 7}));
    assert_eq!(
        sink.events().iter().filter(|e| *e == "rpc.cancel").count(),
        1
    );
    assert_eq!(agent.in_flight.available_permits(), MAX_IN_FLIGHT - 1);
    assert_eq!(fake.done.load(Ordering::SeqCst), 0);
    // The handler was told, by the broker's call number, after the entry (#54).
    assert_eq!(
        fake.withdrawn.lock().unwrap().as_slice(),
        [(101, Withdraw::Cancel)]
    );
    fake.release.notify_one();
    // The handler ran to its end; its reply never comes; the slot comes back only now.
    reach(&fake.done, 1).await;
    assert!(c.quiet().await, "a cancelled call was answered");
    assert_eq!(agent.in_flight.available_permits(), MAX_IN_FLIGHT);
    // The id is free again.
    let r = c.call(&call(7, "echo")).await;
    assert_eq!(r["id"], json!(7));
}

/// A call that ends while its `rpc.cancel` entry is being written is answered, and the cancel
/// that comes too late leaves nothing on the connection: the id's next call is taken and answered,
/// and every slot is back.
#[tokio::test]
async fn a_call_that_ends_while_its_cancel_is_recorded_leaves_nothing_behind() {
    let (agent, fake, sink) = setup();
    let mut c = start(&agent);
    c.send(&call(7, "block")).await;
    reach(&fake.calls, 1).await;
    let held = sink.held();
    c.send(
        &json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}}),
    )
    .await;
    // The cancel has found its call and waits for its entry; now the call ends.
    reach(&sink.waiting, 1).await;
    fake.release.notify_one();
    let r = c.recv().await.expect("closed");
    assert_eq!(r["id"], json!(7));
    assert_eq!(r["result"]["content"][0]["text"], json!("ran block"));
    assert_eq!(sink.last("rpc.cancel"), Value::Null, "the entry is held");
    drop(held);
    let r = c.call(&call(7, "echo")).await;
    assert_eq!(r["id"], json!(7));
    assert_eq!(r["result"]["content"][0]["text"], json!("ran echo"));
    assert_eq!(sink.last("rpc.cancel"), json!({"id": 7}));
    // Told once, by the number of the call that has ended.
    assert_eq!(
        fake.withdrawn.lock().unwrap().as_slice(),
        [(101, Withdraw::Cancel)]
    );
    assert_eq!(denies(&sink), Vec::<String>::new());
    assert_eq!(agent.in_flight.available_permits(), MAX_IN_FLIGHT);
}

#[tokio::test]
async fn a_closed_connection_still_lets_its_calls_finish() {
    let (agent, fake, _) = setup();
    let mut c = start(&agent);
    c.send(&call(1, "block")).await;
    reach(&fake.calls, 1).await;
    c.w.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !c.server.is_finished(),
        "the connection ended before its call"
    );
    // Its prompt, if any, is withdrawn: nobody is left to receive the result.
    assert_eq!(
        fake.withdrawn.lock().unwrap().as_slice(),
        [(101, Withdraw::Closed)]
    );
    fake.release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), c.server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fake.done.load(Ordering::SeqCst), 1);
}

/// A normal close still writes what is queued: a peer that stops sending while a call runs
/// gets that call's reply, and then the end of the stream (only teardown cuts the writer).
#[tokio::test]
async fn a_peer_that_stops_sending_still_gets_the_reply_of_a_running_call() {
    let (agent, fake, _) = setup();
    let mut c = start(&agent);
    c.send(&call(1, "block")).await;
    reach(&fake.calls, 1).await;
    c.w.shutdown().await.unwrap();
    fake.release.notify_one();
    let reply = c.recv().await.expect("closed before the reply");
    assert_eq!(reply["id"], json!(1));
    assert_eq!(reply["result"]["content"][0]["text"], json!("ran block"));
    assert_eq!(c.recv().await, None, "more than one reply");
    tokio::time::timeout(Duration::from_secs(5), c.server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_closed_connection_withdraws_only_its_unfinished_calls() {
    let (agent, fake, _) = setup();
    let mut c = start(&agent);
    let _ = c.call(&call(1, "echo")).await;
    c.w.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), c.server)
        .await
        .unwrap()
        .unwrap();
    assert!(fake.withdrawn.lock().unwrap().is_empty());
    // A second cancel of the same call is not passed on twice.
    let mut c = start(&agent);
    c.send(&call(2, "block")).await;
    reach(&fake.calls, 2).await;
    let cancel =
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}});
    c.send(&cancel).await;
    c.send(&cancel).await;
    let _ = c.call(&req(3, "tools/list", json!({}))).await;
    assert_eq!(
        fake.withdrawn.lock().unwrap().as_slice(),
        [(103, Withdraw::Cancel)]
    );
    fake.release.notify_one();
}

#[tokio::test]
async fn each_call_begins_once_and_runs_under_the_number_it_was_given() {
    let (agent, fake, _) = setup();
    let mut a = start(&agent);
    let mut b = start(&agent);
    // The same JSON-RPC id on two connections is two calls with two numbers.
    let _ = a.call(&call(1, "echo")).await;
    let _ = b.call(&call(1, "echo")).await;
    let _ = a.call(&call(1, "echo")).await;
    assert_eq!(fake.numbers.lock().unwrap().as_slice(), [101, 103, 105]);
    // A refused call (a reused in-flight id) never begins.
    a.send(&call(9, "block")).await;
    reach(&fake.calls, 4).await;
    let dup = a.call(&call(9, "echo")).await;
    assert_eq!(dup["error"]["code"], json!(INVALID_REQUEST));
    assert_eq!(fake.begun.load(Ordering::SeqCst), 4);
    fake.release.notify_one();
}

/// Its connection ends without a byte, so a client that waits for the reply learns that none
/// comes, and nothing says why. The slot is free, and another connection is served.
#[tokio::test]
async fn a_call_whose_handler_could_not_write_an_entry_gets_no_reply() {
    let (agent, fake, _) = setup();
    let mut other = start(&agent);
    let mut c = start(&agent);
    c.send(&call(1, "unrecorded")).await;
    assert_eq!(c.recv().await, None, "an unrecorded call was answered");
    assert_eq!(fake.done.load(Ordering::SeqCst), 1);
    tokio::time::timeout(Duration::from_secs(5), c.server)
        .await
        .expect("the connection did not end")
        .unwrap();
    assert_eq!(agent.in_flight.available_permits(), MAX_IN_FLIGHT);
    let r = other.call(&call(2, "echo")).await;
    assert_eq!(r["id"], json!(2));
}

/// The end of a connection with an unrecorded call cuts no running call short: one in flight runs
/// to its end and is answered before the stream ends. No frame is handled after it.
#[tokio::test]
async fn an_unrecorded_call_ends_its_connection_after_the_replies_of_the_others() {
    let (agent, fake, _) = setup();
    let mut c = start(&agent);
    c.send(&call(1, "block")).await;
    reach(&fake.calls, 1).await;
    c.send(&call(2, "unrecorded")).await;
    // The close has begun: the prompt the held call may wait on is withdrawn, and only its.
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while fake.withdrawn.lock().unwrap().is_empty() {
        assert!(std::time::Instant::now() < end, "the close never began");
        tokio::task::yield_now().await;
    }
    assert_eq!(
        fake.withdrawn.lock().unwrap().as_slice(),
        [(101, Withdraw::Closed)]
    );
    c.send(&call(3, "echo")).await;
    assert!(c.quiet().await, "a reply before the held call ended");
    fake.release.notify_one();
    let r = c.recv().await.expect("closed before the reply");
    assert_eq!(r["id"], json!(1));
    assert_eq!(r["result"]["content"][0]["text"], json!("ran block"));
    assert_eq!(c.recv().await, None, "more than one reply");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    assert_eq!(agent.in_flight.available_permits(), MAX_IN_FLIGHT);
}

/// A cancel suppresses a call's reply, not what an unrecorded call does to its connection. A
/// cancelled call whose entries were written leaves it open.
#[tokio::test]
async fn a_cancelled_call_ends_its_connection_only_when_it_was_not_recorded() {
    let (agent, fake, _) = setup();
    let mut c = start(&agent);
    for (ended, id, name) in [(1, 1, "block"), (2, 3, "block-unrecorded")] {
        c.send(&call(id, name)).await;
        c.send(
            &json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                       "params": {"requestId": id}}),
        )
        .await;
        // Answered once the cancel has been handled, and with the call before it over.
        let r = c.call(&req(id + 1, "tools/list", json!({}))).await;
        assert_eq!(r["id"], json!(id + 1));
        fake.release.notify_one();
        reach(&fake.done, ended).await;
    }
    assert_eq!(c.recv().await, None, "a cancelled call was answered");
}

#[tokio::test]
async fn a_reused_in_flight_id_is_refused() {
    let (agent, fake, sink) = setup();
    let mut c = start(&agent);
    c.send(&call(5, "block")).await;
    let e = c.call(&call(5, "echo")).await;
    assert_eq!(
        (e["id"].clone(), e["error"]["code"].clone()),
        (json!(5), json!(-32600))
    );
    let e = c.call(&req(5, "tools/list", json!({}))).await;
    assert_eq!(e["error"]["data"]["reason"], json!("duplicate-id"));
    assert_eq!(denies(&sink), ["duplicate-id", "duplicate-id"]);
    fake.release.notify_one();
    assert_eq!(c.recv().await.unwrap()["id"], json!(5));
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn in_flight_calls_are_capped_per_session() {
    let (agent, fake, sink) = setup();
    let mut a = start(&agent);
    let mut b = start(&agent);
    for i in 0..MAX_IN_FLIGHT as i64 / 2 {
        a.send(&call(i, "block")).await;
        b.send(&call(i, "block")).await;
    }
    reach(&fake.calls, MAX_IN_FLIGHT).await;
    // The 17th, on either connection, is refused before it is dispatched.
    let e = b.call(&call(100, "echo")).await;
    assert_eq!(e["error"]["code"], json!(SERVER_LIMIT));
    assert_eq!(e["error"]["data"]["reason"], json!("too-many-in-flight"));
    assert_eq!(fake.calls.load(Ordering::SeqCst), MAX_IN_FLIGHT);
    assert_eq!(denies(&sink), ["too-many-in-flight"]);
    // One returns, on whichever connection sent it; its slot is freed once its reply is
    // queued, so one more call may run once the reply is in.
    fake.release.notify_one();
    let reply = tokio::select! {
        r = a.recv() => r,
        r = b.recv() => r,
    };
    let reply = reply.expect("the finished call was not answered");
    assert_eq!(reply["result"]["content"][0]["text"], json!("ran block"));
    assert_eq!(fake.done.load(Ordering::SeqCst), 1);
    let r = a.call(&call(200, "echo")).await;
    assert_eq!(r["result"]["content"][0]["text"], json!("ran echo"));
    for _ in 0..MAX_IN_FLIGHT {
        fake.release.notify_one();
    }
}

/// Less than one reply fits in this pipe, so a reply the peer does not read stays with the
/// server.
const TIGHT: usize = 64;

/// Sends `n` `tool` calls on `w`, ids `0..n`, from a task of its own (the pipe is too small
/// to hold them); stops at the first failed write.
fn flood(mut w: WriteHalf<DuplexStream>, tool: &'static str, n: i64) -> JoinHandle<()> {
    tokio::spawn(async move {
        for i in 0..n {
            let mut f = serde_json::to_vec(&call(i, tool)).unwrap();
            f.push(b'\n');
            if w.write_all(&f).await.is_err() {
                return;
            }
        }
    })
}

/// RT-AG-17.
///
/// A call keeps its slot until its reply has left the broker, so a peer that reads nothing
/// holds at most MAX_IN_FLIGHT replies there, on one connection or many: the next call, on
/// any connection of the session, is refused (and recorded). Observed past the time the
/// rate would let all 100 frames in (the reader stops sooner: once the outbox is full, it
/// waits to queue a refusal) and before WRITE_TIMEOUT closes the connection; past it, the
/// slots of every queued and waiting reply are free again.
#[tokio::test(start_paused = true)]
async fn rt_ag_17_a_peer_that_reads_nothing_holds_at_most_max_in_flight_replies() {
    let (agent, fake, sink) = setup();
    let Client { mut r, w, server } = start_with(&agent, TIGHT);
    let n = 100;
    let sender = flood(w, "big", n);
    let all_read = Duration::from_secs((n as u64 - u64::from(BURST)) / u64::from(RATE));
    tokio::time::sleep(all_read + Duration::from_secs(1)).await;
    assert!(all_read + Duration::from_secs(1) < WRITE_TIMEOUT);
    assert_eq!(
        fake.calls.load(Ordering::SeqCst),
        MAX_IN_FLIGHT,
        "calls admitted while the peer reads nothing"
    );
    let mut other = start(&agent);
    // The flood has already recorded refusals with the same reason: count this one's own.
    let before = denies(&sink).len();
    let e = other.call(&call(1, "echo")).await;
    assert_eq!(e["error"]["data"]["reason"], json!("too-many-in-flight"));
    assert_eq!(
        denies(&sink).last().map(String::as_str),
        Some("too-many-in-flight")
    );
    assert_eq!(
        denies(&sink).len(),
        before + 1,
        "the refusal on the second connection wrote its own rpc.deny"
    );
    // Past WRITE_TIMEOUT the writer gives up and the connection closes.
    tokio::time::sleep(WRITE_TIMEOUT).await;
    let mut rest = Vec::new();
    // Bounded: a writer that never gave up would hang the test here instead of failing it.
    let read = tokio::time::timeout(WRITE_TIMEOUT, r.read_to_end(&mut rest)).await;
    assert!(read.is_ok(), "the connection never closed");
    server.await.unwrap();
    sender.abort();
    assert_eq!(agent.in_flight.available_permits(), MAX_IN_FLIGHT);
    let mut again = start(&agent);
    for i in 0..MAX_IN_FLIGHT as i64 {
        again.send(&call(i, "block")).await;
    }
    reach(&fake.calls, 2 * MAX_IN_FLIGHT).await;
    assert_eq!(
        fake.calls.load(Ordering::SeqCst),
        2 * MAX_IN_FLIGHT,
        "control: once the slots are free, every call on a new connection reaches the handler"
    );
    for _ in 0..MAX_IN_FLIGHT {
        fake.release.notify_one();
    }
    for _ in 0..MAX_IN_FLIGHT {
        assert_eq!(
            again.recv().await.unwrap()["result"]["content"][0]["text"],
            json!("ran block"),
            "control: each call on the new connection gets its reply"
        );
    }
}

/// RT-AG-17: over the session's real listener at most [`MAX_CONNECTIONS`] connections are served
/// at once. The ninth connects (the kernel queues it) and sends its call, which nobody reads: no
/// byte comes back and the handler is not called, though one of the eight has another call
/// answered meanwhile, until one of them closes. Control: in-test, first, the eight, all kept
/// open, each have a call answered.
#[tokio::test]
async fn rt_ag_17_a_ninth_connection_waits_until_one_ends() {
    assert_eq!(MAX_CONNECTIONS, 8);
    let dir = std::env::temp_dir().join(format!("sp-agent-ninth-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (agent, fake, _) = setup();
    let h = Arc::clone(&agent).listen(listener, rustix::process::getuid().as_raw());
    let asked = async || {
        let mut s = tokio::io::BufReader::new(UnixStream::connect(&path).await.unwrap());
        s.write_all(&framed(&call(1, "echo"))).await.unwrap();
        s
    };
    let answered = async |s: &mut tokio::io::BufReader<UnixStream>| {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), s.read_line(&mut line))
            .await
            .expect("no reply within 10 s")
            .unwrap();
        let r: Value = serde_json::from_str(&line).unwrap();
        r["result"]["content"][0]["text"] == "ran echo"
    };
    let mut open = Vec::new();
    for n in 1..=MAX_CONNECTIONS {
        let mut s = asked().await;
        assert!(answered(&mut s).await, "control: connection {n}");
        open.push(s);
    }
    let mut ninth = asked().await;
    let early = tokio::time::timeout(Duration::from_millis(200), ninth.fill_buf()).await;
    assert!(early.is_err(), "the ninth connection was served: {early:?}");
    let served = &mut open[0];
    served.write_all(&framed(&call(2, "echo"))).await.unwrap();
    assert!(
        answered(served).await,
        "control: the eight are still served"
    );
    let early = tokio::time::timeout(Duration::from_millis(200), ninth.fill_buf()).await;
    assert!(early.is_err(), "served after a call of another: {early:?}");
    let calls = fake.calls.load(Ordering::SeqCst);
    assert_eq!(calls, MAX_CONNECTIONS + 1, "the ninth's call was run");
    drop(open.pop());
    assert!(answered(&mut ninth).await);
    assert_eq!(fake.calls.load(Ordering::SeqCst), MAX_CONNECTIONS + 2);
    drop((open, ninth));
    h.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same pipe with a peer that reads one reply a second: every id gets exactly one reply,
/// its result or a recorded too-many-in-flight refusal; the connection stays open and every
/// slot is free at the end.
#[tokio::test(start_paused = true)]
async fn a_slow_reader_gets_one_reply_to_every_call() {
    let (agent, fake, sink) = setup();
    let Client { mut r, w, server } = start_with(&agent, TIGHT);
    let n = 100;
    let sender = flood(w, "echo", n);
    let (mut ids, mut refused) = (Vec::new(), 0);
    let (mut first_refused, mut last_ran) = (None, None);
    for _ in 0..n {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut line = String::new();
        // Bounded: on the paused clock a missing reply would otherwise hang, not fail.
        let n = tokio::time::timeout(Duration::from_secs(60), r.read_line(&mut line))
            .await
            .expect("no reply")
            .unwrap();
        assert!(n > 0, "the server closed");
        let v: Value = serde_json::from_str(&line).unwrap();
        let id = v["id"].as_i64().unwrap();
        if v["error"]["data"]["reason"] == json!("too-many-in-flight") {
            refused += 1;
            first_refused = Some(first_refused.map_or(id, |f: i64| f.min(id)));
        } else {
            assert_eq!(v["result"]["content"][0]["text"], json!("ran echo"), "{v}");
            last_ran = last_ran.max(Some(id));
        }
        ids.push(id);
    }
    // Slots come back as replies are read: a call sent after the first refusal still ran.
    let (first_refused, last_ran) = (first_refused.unwrap(), last_ran.unwrap());
    assert!(
        last_ran > first_refused,
        "no slot came back: last call run {last_ran}, first refused {first_refused}"
    );
    ids.sort_unstable();
    assert_eq!(ids, (0..n).collect::<Vec<_>>());
    assert_eq!(fake.calls.load(Ordering::SeqCst), n as usize - refused);
    assert_eq!(denies(&sink).len(), refused);
    // The client's end of the stream closes the connection; then every slot is free.
    sender.await.unwrap();
    drop(r);
    server.await.unwrap();
    assert_eq!(agent.in_flight.available_permits(), MAX_IN_FLIGHT);
}

#[tokio::test]
async fn a_failed_append_means_no_dispatch_and_no_reply() {
    let (agent, fake, sink) = setup();
    let mut c = start(&agent);
    sink.set_failing(true);
    c.send(&call(1, "echo")).await;
    assert_eq!(
        c.recv().await,
        None,
        "the connection must close without a reply"
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    for msg in [
        req(1, "tools/list", json!({})),
        req(2, "secrets.set", json!({})),
    ] {
        let mut c = start(&agent);
        c.send(&msg).await;
        assert_eq!(c.recv().await, None, "{msg}");
    }
    // A refused frame with a failed append closes without the error reply too.
    let mut c = start(&agent);
    c.raw(b"{").await;
    assert_eq!(c.recv().await, None);
}

/// RT-AUD-02 (rewritten): a flood of denied requests is slowed, not dropped: the
/// server reads at most BURST frames at once and RATE per second after, so the audit log of one
/// session grows by at most that, and every refusal has an entry of its own. That the entry comes
/// before the reply is `rt_aud_02_no_reply_leaves_agent_sock_before_its_entry`'s.
#[tokio::test(start_paused = true)]
async fn rt_aud_02_a_request_flood_is_read_at_the_session_rate() {
    // The bounds below come from RATE and BURST, so they hold for any rate: pin the row's numbers.
    assert_eq!((RATE, BURST), (20, 40), "the RT-AUD-02 row: 20/s, burst 40");
    let (agent, _, sink) = setup();
    let mut c = start(&agent);
    let started = tokio::time::Instant::now();
    let n = 100;
    for i in 0..n {
        c.send(&req(i, "audit.note", json!({"text": "x".repeat(4096)})))
            .await;
    }
    for i in 0..n {
        let e = c.recv().await.unwrap();
        assert_eq!(e["id"], json!(i));
        let elapsed = started.elapsed().as_secs_f64();
        let bound = f64::from(BURST) + f64::from(RATE) * elapsed;
        assert!(
            (sink.rows().len() as f64) <= bound + 1e-9,
            "audit grew past the bound"
        );
    }
    // (n − BURST) frames at RATE per second.
    let expect = Duration::from_secs((n as u64 - u64::from(BURST)) / u64::from(RATE));
    let took = started.elapsed();
    assert!(
        took >= expect && took < expect + Duration::from_millis(100),
        "{took:?}"
    );
    assert_eq!(
        denies(&sink).len(),
        n as usize,
        "every refusal has its own entry"
    );
}

/// RT-AUD-02, the order on agent.sock: while a request's audit write is held, no byte of its
/// reply arrives, the connection stays open and no row is there, for each way the server answers;
/// once the write is released the reply arrives and its entry is there.
///
/// Control, in-test (first, for each): the same frame with nothing held is answered on the same
/// connection. Real time: paused time does not advance while an append blocks, so the wait for
/// silence would never end.
#[tokio::test]
async fn rt_aud_02_no_reply_leaves_agent_sock_before_its_entry() {
    let (agent, _, sink) = setup();
    let frame = |v: &Value| serde_json::to_vec(v).unwrap();
    let note = req(1, "audit.note", json!({"text": "x"}));
    let list = req(2, "tools/list", json!({}));
    let mut early = Vec::new();
    for (case, raw, id, event) in [
        ("a malformed frame", b"{".to_vec(), Value::Null, "rpc.deny"),
        ("audit.note", frame(&note), json!(1), "rpc.deny"),
        ("tools/list", frame(&list), json!(2), "rpc.request"),
        (
            "tools/call",
            frame(&call(3, "echo")),
            json!(3),
            "rpc.request",
        ),
    ] {
        let mut c = start(&agent);
        c.raw(&raw).await;
        let r = c.recv().await.expect("control: closed");
        assert_eq!(r["id"], id, "control: {case}: {r}");
        let rows = sink.rows().len();
        let waiting = sink.waiting.load(Ordering::SeqCst);
        let held = sink.held();
        c.raw(&raw).await;
        reach(&sink.waiting, waiting + 1).await;
        if !c.quiet().await {
            early.push(case);
            continue;
        }
        assert_eq!(sink.rows().len(), rows, "{case}: a row from a held write");
        drop(held);
        let r = c.recv().await.expect("closed");
        assert_eq!(r["id"], id, "{case}: {r}");
        assert_eq!(sink.events()[rows..], [event], "{case}");
    }
    assert!(
        early.is_empty(),
        "answered before their entry was written: {early:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_rate_is_shared_by_a_sessions_connections() {
    let (agent, _, _) = setup();
    let mut a = start(&agent);
    let mut b = start(&agent);
    let started = tokio::time::Instant::now();
    for i in 0..i64::from(BURST) {
        a.send(&req(i, "tools/list", json!({}))).await;
        a.recv().await.unwrap();
    }
    assert_eq!(started.elapsed(), Duration::ZERO);
    // The burst is spent: the other connection waits too.
    b.call(&req(1, "tools/list", json!({}))).await;
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(1) / RATE, "{waited:?}");
}

/// RT-AG-08 (foreign-id clause): each session's server serves only that session. A
/// request on A's socket naming B's session id, in params, `_meta` or an extra member, reaches
/// only A's handler, and every entry carries A's id. Nothing here routes by session id, so the
/// controls this pins are the envelope's member check (message 3), `tools/call`'s parameter
/// check (message 2) and the recorder's session stamping. Only A exists here, so what B's
/// handler saw and which entries carry B's id are asserted where B is live: the same requests
/// through the session registry, `tests/session.rs`.
#[tokio::test]
async fn rt_ag_08_a_foreign_session_id_reaches_only_its_own_session() {
    let (sink, rec_a) = recorder("sess-a");
    let fa = Arc::new(Fake::default());
    let crash = CrashReporter::channel().0;
    let a = Arc::new(Agent::new(Arc::clone(&fa), rec_a, crash));
    let mut c = start(&a);
    let mut m = meta();
    m["session"] = json!("sess-b");
    m["io.modelcontextprotocol/sessionId"] = json!("sess-b");
    let msgs = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"_meta": m, "name": "echo", "arguments": {"session": "sess-b"}}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"_meta": meta(), "name": "echo", "session": "sess-b"}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "session": "sess-b",
               "params": {"_meta": meta(), "name": "echo"}}),
    ];
    for msg in &msgs {
        c.call(msg).await;
    }
    assert_eq!(
        fa.calls.load(Ordering::SeqCst),
        1,
        "only the first is a valid call"
    );
    let rows = sink.rows();
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .all(|r| r.debug.contains("session: Some(\"sess-a\")"))
    );
}

#[tokio::test]
async fn the_server_stop_ends_a_live_connection() {
    let (agent, _, _) = setup();
    let c = start(&agent);
    tokio::task::yield_now().await;
    Server::stop(&*agent);
    tokio::time::timeout(Duration::from_secs(5), c.server)
        .await
        .expect("stop left the connection open")
        .unwrap();
}

#[tokio::test]
async fn stop_ends_the_connection() {
    let (agent, _, _) = setup();
    let mut c = start(&agent);
    c.call(&req(1, "tools/list", json!({}))).await;
    agent.stop.send_replace(true);
    assert_eq!(c.recv().await, None);
}

/// RT-AG-19: a peer with another UID gets no byte from `agent.sock`, its call reaches no handler,
/// and the refusal is recorded. Control: in-test, first, the same call to the same server over a
/// listener that expects the test's own UID is answered and recorded.
#[tokio::test]
async fn rt_ag_19_a_peer_with_another_uid_is_refused_and_recorded() {
    let dir = std::env::temp_dir().join(format!("sp-agent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let (agent, fake, sink) = setup();
    let me = rustix::process::getuid().as_raw();
    // A shutdown stops the server, so the control's listener is shut down last.
    let own = dir.join("own.sock");
    let listener = tokio::net::UnixListener::bind(&own).unwrap();
    let served = Arc::clone(&agent).listen(listener, me);
    let mut s = tokio::io::BufReader::new(UnixStream::connect(&own).await.unwrap());
    s.write_all(&framed(&call(1, "echo"))).await.unwrap();
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(5), s.read_line(&mut line)).await;
    read.expect("control: no reply").unwrap();
    assert!(line.contains("ran echo"), "control: {line}");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1, "control");
    assert_eq!(sink.events(), ["rpc.request"], "control");
    drop(s);

    let path = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let h = Arc::clone(&agent).listen(listener, me.wrapping_add(1));
    let mut s = UnixStream::connect(&path).await.unwrap();
    let _ = s.write_all(&framed(&call(1, "echo"))).await;
    let mut buf = Vec::new();
    let n = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read_to_end(&mut s, &mut buf),
    )
    .await
    .unwrap()
    .unwrap_or(0);
    assert_eq!(n, 0, "a refused peer got bytes back");
    // Bytes read before a reset are kept there, though the read as a whole is an error.
    assert!(buf.is_empty(), "a refused peer got bytes back: {buf:?}");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    assert_eq!(sink.events()[1..], ["rpc.deny"]);
    assert_eq!(
        sink.last("rpc.deny"),
        json!({"reason": "peer-uid", "uid": me})
    );
    h.shutdown().await;
    served.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The request entry names the tool and the arguments' shape, never their
/// values, so a large body neither lands in the log nor hides the tool behind the writer's
/// truncation.
#[tokio::test]
async fn a_large_call_is_recorded_without_its_values() {
    let (agent, fake, sink) = setup();
    let mut c = start(&agent);
    let secret_ish = "v".repeat(8 * 1024);
    let r = c
        .call(&req(
            1,
            "tools/call",
            json!({"name": "echo", "arguments": {"path": "a.md", "content_b64": secret_ish}}),
        ))
        .await;
    assert!(r.get("result").is_some(), "{r}");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    let args = sink.last("rpc.request");
    assert_eq!(args["tool"], json!("echo"));
    assert_eq!(args["argument_count"], json!(2));
    assert_eq!(args["argument_keys"], json!(["content_b64", "path"]));
    assert!(args["arguments_bytes"].as_u64().unwrap() > 8 * 1024);
    assert!(!args.to_string().contains("vvvv"), "a value was logged");
}

/// The worst case: keys, id and tool name made of bytes that escape to
/// `\xNN` each, and more keys than are named. The entry stays under the writer's cap with room
/// for redaction to lengthen it, so the tool name is never truncated away.
#[tokio::test]
async fn the_worst_case_call_entry_stays_under_the_writer_cap() {
    let (agent, _, sink) = setup();
    let mut c = start(&agent);
    // The longer lifecycle name.
    c.call(&bare(
        0,
        "initialize",
        json!({"protocolVersion": "2025-11-25", "capabilities": {}}),
    ))
    .await;
    // Each named key: 64 shown bytes that escape to `\xNN`, then filler for the longest
    // `…(+N)` tails one frame allows (two of six digits, the rest of five and four). They sort
    // first; the unnamed extra keys sort after them.
    let shown = "\u{1}".repeat(crate::rpc::record::LOGGED_BYTES);
    let mut arguments = Map::new();
    for (i, filler) in [
        100_000, 100_000, 10_000, 10_000, 10_000, 10_000, 10_000, 1_000,
    ]
    .into_iter()
    .enumerate()
    {
        let tag = char::from(b'a' + u8::try_from(i).unwrap());
        arguments.insert(format!("{shown}{tag}{}", "f".repeat(filler)), json!(1));
    }
    for i in 0..4 {
        arguments.insert(format!("z{i}"), json!(1));
    }
    let id = "\u{1}".repeat(crate::rpc::message::MAX_ID_BYTES);
    let name = "\u{1}".repeat(crate::rpc::mcp::MAX_TOOL_NAME);
    let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                     "params": {"name": name, "arguments": arguments}});
    assert!(serde_json::to_vec(&msg).unwrap().len() < MAX_FRAME);
    let r = c.call(&msg).await;
    assert!(r.get("result").is_some(), "{r}");
    let args = sink.last("rpc.request");
    assert_eq!(args["argument_keys"].as_array().unwrap().len(), LOGGED_KEYS);
    assert_eq!(args["argument_count"], json!(LOGGED_KEYS + 4));
    assert_eq!(args["lifecycle"], json!("legacy"));
    assert!(args["tool"].as_str().unwrap().starts_with("\\x01"));
    assert!(
        args["argument_keys"][0]
            .as_str()
            .unwrap()
            .ends_with("…(+100001)")
    );
    let size = serde_json::to_vec(&args).unwrap().len();
    assert!(
        size <= sally_core::audit::MAX_ARGS_BYTES - 512,
        "{size} bytes"
    );
}

/// The worst case with a form of a live session's secret in every named key
/// (straddling the 64-byte cut) and in the tool name: each is masked whole before its cut and
/// escape, and the entry stays under the writer's cap.
#[test]
fn the_worst_case_call_entry_with_a_form_in_every_key_is_masked_and_bounded() {
    let value = "q\"u\\o\x01te-secret-value-0123456789";
    let r = sally_core::audit::Redactor::new([("Y", value)]);
    let lead = "\u{1}".repeat(40);
    let mut arguments = Map::new();
    for (i, filler) in [
        100_000, 100_000, 10_000, 10_000, 10_000, 10_000, 10_000, 1_000,
    ]
    .into_iter()
    .enumerate()
    {
        let tag = char::from(b'a' + u8::try_from(i).unwrap());
        arguments.insert(
            format!("{lead}{value}{tag}{}", "f".repeat(filler)),
            json!(1),
        );
    }
    for i in 0..4 {
        arguments.insert(format!("z{i}"), json!(1));
    }
    let id = Id::Str("\u{1}".repeat(crate::rpc::message::MAX_ID_BYTES));
    let name = format!(
        "{value}{}",
        "\u{1}".repeat(crate::rpc::mcp::MAX_TOOL_NAME - value.len())
    );
    let e = NewEntry::new(Actor::Harness, "rpc.request");
    let args = call_entry(e, &id, Era::Modern, &name, &arguments).resolved(&r);
    let spelt = sally_core::text::hex_capped(value.as_bytes(), usize::MAX).0;
    let keys = args["argument_keys"].as_array().unwrap();
    assert_eq!(keys.len(), LOGGED_KEYS);
    let tool = args["tool"].as_str().unwrap();
    for shown in keys.iter().map(|k| k.as_str().unwrap()).chain([tool]) {
        assert!(shown.contains("[REDACTED:Y]"), "{shown}");
        for w in value
            .as_bytes()
            .windows(8)
            .chain(spelt.as_bytes().windows(8))
        {
            let w = std::str::from_utf8(w).unwrap();
            assert!(!shown.contains(w), "{w:?} in {shown:?}");
        }
    }
    let size = serde_json::to_vec(&args).unwrap().len();
    assert!(
        size <= sally_core::audit::MAX_ARGS_BYTES - 512,
        "{size} bytes"
    );
    crate::written::assert_stored_as_resolved(
        || {
            let e = NewEntry::new(Actor::Harness, "rpc.request");
            call_entry(e, &id, Era::Modern, &name, &arguments)
        },
        || sally_core::audit::Redactor::new([("Y", value)]),
    );
}

/// The largest `rpc.deny`: a string id whose bytes each escape to `\xNN`, with a form of a live
/// session's secret across the 64-byte cut, and a method holding the form. Both are masked whole
/// before their cut and escape, and a real writer stores the entry as resolved, not fitted. At
/// the largest id and method the parser lets through, and at a whole frame each: the entry's
/// size is held by the builder's own cut, not by the parser's bounds.
#[test]
fn the_largest_deny_entry_is_masked_and_stored_as_resolved() {
    use crate::rpc::message::{MAX_ID_BYTES, MAX_METHOD_BYTES};
    let value = "q\"u\\o\x01te-secret-value-0123456789";
    let r = sally_core::audit::Redactor::new([("Y", value)]);
    let spelt = sally_core::text::hex_capped(value.as_bytes(), usize::MAX).0;
    let lead = "\u{1}".repeat(40);
    for (id_bytes, method_bytes) in [(MAX_ID_BYTES, MAX_METHOD_BYTES), (MAX_FRAME, MAX_FRAME)] {
        let filled = |head: &str, bytes: usize| {
            format!(
                "{head}{value}{}",
                "\u{1}".repeat(bytes - head.len() - value.len())
            )
        };
        let id = Id::Str(filled(&lead, id_bytes));
        let method = filled("", method_bytes);
        let entry = || {
            let e = NewEntry::new(Actor::Sallyd, "rpc.deny");
            deny_entry(e, Some(&id), Some(&method), "method-not-found")
        };
        let args = entry().resolved(&r);
        assert_eq!(args["reason"], json!("method-not-found"));
        for key in ["id", "method"] {
            let shown = args[key].as_str().expect("a text");
            assert!(shown.contains("[REDACTED:Y]"), "{key}: {shown}");
            // Declared in its style: a control byte is shown escaped, never raw.
            assert!(shown.contains("\\x01"), "{key}: {shown:?}");
            assert!(!shown.contains('\u{1}'), "{key}: {shown:?}");
            for w in value
                .as_bytes()
                .windows(8)
                .chain(spelt.as_bytes().windows(8))
            {
                let w = std::str::from_utf8(w).unwrap();
                assert!(!shown.contains(w), "{key}: {w:?} in {shown:?}");
            }
        }
        crate::written::assert_stored_as_resolved(entry, || {
            sally_core::audit::Redactor::new([("Y", value)])
        });
    }
}

/// Session teardown drops in-flight calls. A dropped handle aborts a
/// blocked call at once and frees its slot; an orderly shutdown waits STOP_GRACE first.
#[tokio::test(start_paused = true)]
async fn session_teardown_drops_in_flight_calls() {
    let dir = std::env::temp_dir().join(format!("sp-agent-down-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let me = rustix::process::getuid().as_raw();
    for orderly in [false, true] {
        let path = dir.join(format!("agent-{orderly}.sock"));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (agent, fake, _) = setup();
        let h = Arc::clone(&agent).listen(listener, me);
        let mut s = UnixStream::connect(&path).await.unwrap();
        let mut msg = serde_json::to_vec(&call(1, "block")).unwrap();
        msg.push(b'\n');
        s.write_all(&msg).await.unwrap();
        reach(&fake.calls, 1).await;
        assert_eq!(agent.in_flight.available_permits(), MAX_IN_FLIGHT - 1);
        if orderly {
            let down = tokio::spawn(h.shutdown());
            tokio::time::sleep(listen::STOP_GRACE - Duration::from_millis(100)).await;
            assert_eq!(
                fake.ended.load(Ordering::SeqCst),
                0,
                "dropped before the grace"
            );
            down.await.unwrap();
        } else {
            drop(h);
            tokio::task::yield_now().await;
        }
        // The abort is synchronous for the task tree, but give it a turn to unwind.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(fake.ended.load(Ordering::SeqCst), 1, "orderly: {orderly}");
        assert_eq!(fake.done.load(Ordering::SeqCst), 0, "orderly: {orderly}");
        assert_eq!(agent.in_flight.available_permits(), MAX_IN_FLIGHT);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Session teardown ends a connection's writer as well as its calls: with two answered calls
/// whose 1 MiB replies a peer has not read (one stalled in its write, one queued), a dropped
/// handle, or an orderly shutdown past STOP_GRACE, frees both slots at once, well before
/// WRITE_TIMEOUT, and the peer then reads to the end of the stream without a complete
/// second reply: nothing more was written after teardown.
#[tokio::test(start_paused = true)]
async fn session_teardown_ends_the_writer_and_drops_queued_replies() {
    let dir = std::env::temp_dir().join(format!("sp-agent-writer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let me = rustix::process::getuid().as_raw();
    for orderly in [false, true] {
        let path = dir.join(format!("agent-{orderly}.sock"));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (agent, fake, _) = setup();
        let h = Arc::clone(&agent).listen(listener, me);
        let mut s = UnixStream::connect(&path).await.unwrap();
        for i in 1..=2 {
            let mut msg = serde_json::to_vec(&call(i, "big")).unwrap();
            msg.push(b'\n');
            s.write_all(&msg).await.unwrap();
        }
        reach(&fake.done, 2).await;
        let stalled = tokio::time::Instant::now();
        // A reply larger than the socket's buffer: the first write stalls, the second waits.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            agent.in_flight.available_permits(),
            MAX_IN_FLIGHT - 2,
            "orderly: {orderly}: both replies hold their slots before teardown"
        );
        if orderly {
            h.shutdown().await;
        } else {
            drop(h);
        }
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(stalled.elapsed() < WRITE_TIMEOUT, "orderly: {orderly}");
        assert_eq!(
            agent.in_flight.available_permits(),
            MAX_IN_FLIGHT,
            "orderly: {orderly}: teardown left a writer holding slots"
        );
        let mut got = Vec::new();
        tokio::time::timeout(WRITE_TIMEOUT, s.read_to_end(&mut got))
            .await
            .expect("orderly: no end of stream after teardown")
            .unwrap();
        assert!(stalled.elapsed() < WRITE_TIMEOUT, "orderly: {orderly}");
        let lines = got.iter().filter(|&&b| b == b'\n').count();
        assert!(
            lines < 2,
            "orderly: {orderly}: {lines} replies written after teardown"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn replies_are_single_lines() {
    let l = success(&Id::Str("a\nb".into()), json!({"t": "x\ny"}));
    assert_eq!(l.iter().filter(|&&b| b == b'\n').count(), 1);
    assert_eq!(l.last(), Some(&b'\n'));
    let f = failure(None, error_object(-32700, "parse-error"));
    assert_eq!(
        serde_json::from_slice::<Value>(&f).unwrap(),
        json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "Parse error", "data": {"reason": "parse-error"}}})
    );
}

#[test]
fn error_messages_follow_their_codes() {
    for (code, m) in [
        (-32700, "Parse error"),
        (-32600, "Invalid Request"),
        (-32601, "Method not found"),
        (-32602, "Invalid params"),
        (-32603, "Internal error"),
        (-32000, "Server error"),
    ] {
        assert_eq!(error_object(code, "r")["message"], json!(m));
    }
}

/// An argument key holding a form of a live session's secret (at byte 0,
/// straddling the 64-byte cut, with a quote, a backslash and a non-printable byte) is masked
/// whole before it is cut and escaped. Control: the keys escaped and cut in the builder.
#[test]
fn argument_keys_holding_a_form_are_masked_before_their_cut() {
    let value = "q\"u\\o\x01te-secret-value-0123456789";
    let r = sally_core::audit::Redactor::new([("Y", value)]);
    let straddle = format!("{}{value}", "k".repeat(50));
    let mut arguments = Map::new();
    for k in [value.to_owned(), straddle, "plain".to_owned()] {
        arguments.insert(k, json!(1));
    }
    let e = NewEntry::new(Actor::Harness, "rpc.request");
    let v = call_entry(e, &Id::Num(1), Era::Modern, "t", &arguments).resolved(&r);
    let keys = v["argument_keys"].as_array().unwrap();
    assert_eq!(keys.len(), 3, "every key is logged");
    let spelt = sally_core::text::hex_capped(value.as_bytes(), usize::MAX).0;
    for k in keys {
        let k = k.as_str().unwrap();
        for w in value
            .as_bytes()
            .windows(8)
            .chain(spelt.as_bytes().windows(8))
        {
            let w = std::str::from_utf8(w).unwrap();
            assert!(!k.contains(w), "{w:?} in {k:?}");
        }
    }
    assert!(keys.contains(&json!("[REDACTED:Y]")), "{keys:?}");
    assert!(keys.contains(&json!("plain")), "{keys:?}");
}

#[test]
fn logged_ids_are_escaped() {
    let logged = |id: &Id| {
        let e = with_id(NewEntry::new(Actor::Sallyd, "rpc.cancel"), json!({}), id);
        e.resolved(&sally_core::audit::Redactor::default())["id"].clone()
    };
    assert_eq!(logged(&Id::Num(-3)), json!(-3));
    assert_eq!(logged(&Id::Str("a\u{1b}".into())), json!("a\\x1b"));
}

fn driven_setup() -> (Arc<Agent<Arc<Fake>>>, Arc<Fake>, Arc<Sink>) {
    let (agent, fake, sink, _) = driven_watched();
    (agent, fake, sink)
}

/// [`driven_setup`], with the receiver of the session's crash reporter.
fn driven_watched() -> Watched {
    let fake = Arc::new(Fake::default());
    let (sink, rec) = recorder("sess-a");
    let (crash, crashes) = CrashReporter::channel();
    let agent = Agent::new(Arc::clone(&fake), rec.driven(), crash);
    (Arc::new(agent), fake, sink, crashes)
}

fn args() -> Map<String, Value> {
    let mut a = Map::new();
    a.insert("a".into(), json!(1));
    a
}

#[tokio::test]
async fn a_driven_call_takes_the_agents_path_and_is_the_drivers_entry() {
    let (agent, fake, sink) = driven_setup();
    let out = agent.drive_call("echo".into(), args()).await;
    assert_eq!(
        out,
        Driven::Done(ToolOutcome {
            is_error: false,
            text: "ran echo".into()
        })
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    let rows = sink.rows();
    let row = rows.iter().find(|r| r.event == "rpc.request").unwrap();
    assert!(row.debug.contains("actor: Driver"), "{}", row.debug);
    assert_eq!(row.args["tool"], "echo");
    assert_eq!(row.args["argument_keys"], json!(["a"]));
    assert!(!rows.iter().any(|r| r.debug.contains("actor: Harness")));
}

#[tokio::test]
async fn a_driven_call_the_classifier_refuses_never_reaches_the_handler() {
    let (agent, fake, sink) = driven_setup();
    for name in [String::new(), "x".repeat(10_000)] {
        assert_eq!(
            agent.drive_call(name, Map::new()).await,
            Driven::Denied("bad-params")
        );
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    assert_eq!(denies(&sink), ["bad-params", "bad-params"]);
}

#[tokio::test]
async fn a_driven_call_whose_entry_fails_does_not_run() {
    let (agent, fake, sink) = driven_setup();
    sink.set_failing(true);
    assert_eq!(
        agent.drive_call("echo".into(), args()).await,
        Driven::Unrecorded
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_handler_that_could_not_record_ends_the_driven_call_unrecorded() {
    let (agent, _, _) = driven_setup();
    assert_eq!(
        agent.drive_call("unrecorded".into(), Map::new()).await,
        Driven::Unrecorded
    );
}

#[tokio::test]
async fn a_dropped_driven_call_runs_to_its_end_and_its_prompt_is_withdrawn() {
    let (agent, fake, _) = driven_setup();
    let step = tokio::spawn({
        let agent = Arc::clone(&agent);
        async move { agent.drive_call("block".into(), Map::new()).await }
    });
    reach(&fake.calls, 1).await;
    step.abort();
    let _ = step.await;
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while fake.withdrawn.lock().unwrap().is_empty() {
        assert!(std::time::Instant::now() < end, "never withdrawn");
        tokio::task::yield_now().await;
    }
    assert_eq!(*fake.withdrawn.lock().unwrap(), [(101, Withdraw::Closed)]);
    // The call itself was not dropped: it still runs to its end once released.
    fake.release.notify_one();
    reach(&fake.done, 1).await;
    assert_eq!(fake.ended.load(Ordering::SeqCst), 1);
}

/// The next crash report, within 5 s.
async fn crashed(crashes: &mut CrashReceiver) -> crate::daemon::crash::Crash {
    tokio::time::timeout(Duration::from_secs(5), crashes.recv())
        .await
        .expect("no crash reported within 5 s")
        .expect("the reporter is gone")
}

/// A harness call whose task panics is reported as `agent.call` at once, with no further frame
/// sent; its id and slot are released, and the connection stays open and answers. Closing it
/// then withdraws nothing for the panicked call.
#[tokio::test]
async fn a_panicked_call_is_reported_at_once_and_releases_its_id_and_slot() {
    let (agent, fake, _, mut crashes) = watched();
    let mut c = start(&agent);
    c.send(&call(1, "panic")).await;
    let crash = crashed(&mut crashes).await;
    assert_eq!(crash.task, "agent.call");
    assert!(
        crash.payload.contains("the tool panicked"),
        "{}",
        crash.payload
    );
    // The same id is accepted again (not `duplicate-id`) and answered.
    let r = c.call(&call(1, "echo")).await;
    assert_eq!(r["result"]["content"][0]["text"], json!("ran echo"), "{r}");
    let l = c.call(&req(2, "tools/list", json!({}))).await;
    assert_eq!(l["result"]["tools"][0]["name"], json!("echo"));
    // Every slot came back: MAX_IN_FLIGHT calls run at once again.
    for i in 0..MAX_IN_FLIGHT as i64 {
        c.send(&call(10 + i, "block")).await;
    }
    reach(&fake.calls, 2 + MAX_IN_FLIGHT).await;
    for _ in 0..MAX_IN_FLIGHT {
        fake.release.notify_one();
    }
    for _ in 0..MAX_IN_FLIGHT {
        assert_eq!(
            c.recv().await.unwrap()["result"]["content"][0]["text"],
            json!("ran block")
        );
    }
    let Client { r, w, server } = c;
    drop((r, w));
    server.await.unwrap();
    assert!(
        fake.withdrawn.lock().unwrap().is_empty(),
        "the panicked call was withdrawn"
    );
    assert!(crashes.try_recv().is_err(), "one panic, one report");
}

/// Served through the session's listener: a call that panics in the handler (where the real
/// handler prepares and gates the call) is reported as `agent.call` within 5 s while its
/// connection is still open, and the connection goes on answering. One panic, one report.
#[tokio::test]
async fn a_panicking_call_through_the_listener_is_reported_while_its_connection_is_open() {
    let dir = std::env::temp_dir().join(format!("sp-agent-panic-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (agent, _, _, mut crashes) = watched();
    let h = Arc::clone(&agent).listen(listener, rustix::process::getuid().as_raw());
    let (r, mut w) = UnixStream::connect(&path).await.unwrap().into_split();
    w.write_all(&framed(&call(1, "panic"))).await.unwrap();
    let crash = crashed(&mut crashes).await;
    assert_eq!(crash.task, "agent.call");
    assert!(
        crash.payload.contains("the tool panicked"),
        "{}",
        crash.payload
    );
    // The panicked call gets no reply; the next request on the same stream is answered.
    w.write_all(&framed(&req(2, "tools/list", json!({}))))
        .await
        .unwrap();
    let mut line = String::new();
    let mut r = tokio::io::BufReader::new(r);
    tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut line))
        .await
        .expect("no reply within 5 s")
        .unwrap();
    let l: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(l["id"], json!(2), "{l}");
    assert_eq!(l["result"]["tools"][0]["name"], json!("echo"));
    assert!(crashes.try_recv().is_err(), "one panic, one report");
    drop((r, w));
    h.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A call that panics after its connection closed is reported from the close loop, which
/// joins the connection's calls.
#[tokio::test]
async fn a_call_that_panics_after_its_connection_closed_is_still_reported() {
    let (agent, fake, _, mut crashes) = watched();
    let mut c = start(&agent);
    c.send(&call(1, "block-panic")).await;
    reach(&fake.calls, 1).await;
    let Client { r, w, server } = c;
    drop((r, w));
    // The close withdraws the open call's prompt, then waits for the call.
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while fake.withdrawn.lock().unwrap().is_empty() {
        assert!(std::time::Instant::now() < end, "never withdrawn");
        tokio::task::yield_now().await;
    }
    fake.release.notify_one();
    let crash = crashed(&mut crashes).await;
    assert_eq!(crash.task, "agent.call");
    server.await.unwrap();
}

/// A call's id is released when it returns, before its reply is written: while the first
/// reply's write is stalled on a peer that has not read it, a call reusing the id is admitted
/// and gets its own reply, and both arrive. (The first reply is in the writer here, not
/// queued behind others: the claim is about the id's release, not the outbox.)
#[tokio::test(start_paused = true)]
async fn an_id_reused_while_its_first_reply_waits_gets_its_own_reply() {
    let (agent, fake, _) = setup();
    let Client {
        mut r,
        mut w,
        server,
    } = start_with(&agent, TIGHT);
    for tool in ["big", "echo"] {
        let mut f = serde_json::to_vec(&call(1, tool)).unwrap();
        f.push(b'\n');
        w.write_all(&f).await.unwrap();
        reach(&fake.done, if tool == "big" { 1 } else { 2 }).await;
    }
    let mut texts = Vec::new();
    for _ in 0..2 {
        let mut line = String::new();
        // Bounded: on the paused clock a missing reply would otherwise hang, not fail.
        tokio::time::timeout(Duration::from_secs(60), r.read_line(&mut line))
            .await
            .expect("no reply")
            .unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], json!(1));
        texts.push(v["result"]["content"][0]["text"].as_str().unwrap().len());
    }
    assert_eq!(texts, [1 << 20, "ran echo".len()]);
    drop((r, w));
    server.await.unwrap();
}

/// A driven call whose handler panics is reported as `agent.call`, answers unrecorded, frees
/// its slot and withdraws nothing.
#[tokio::test]
async fn a_driven_call_that_panics_is_reported_and_answers_unrecorded() {
    let (agent, fake, _, mut crashes) = driven_watched();
    assert_eq!(
        agent.drive_call("panic".into(), Map::new()).await,
        Driven::Unrecorded
    );
    let crash = crashed(&mut crashes).await;
    assert_eq!(crash.task, "agent.call");
    // The reporter lets the slot go after the report and before the answer.
    assert_eq!(agent.in_flight.available_permits(), MAX_IN_FLIGHT);
    // A caller that got its answer withdraws nothing: without the disarm after the answer,
    // the guard's drop would withdraw the call's prompt here (shown failing that way).
    tokio::task::yield_now().await;
    assert!(fake.withdrawn.lock().unwrap().is_empty());
}

/// A driven call its caller dropped still runs, and a panic in it is still reported.
#[tokio::test]
async fn a_dropped_driven_call_that_then_panics_is_still_reported() {
    let (agent, fake, _, mut crashes) = driven_watched();
    let step = tokio::spawn({
        let agent = Arc::clone(&agent);
        async move { agent.drive_call("block-panic".into(), Map::new()).await }
    });
    reach(&fake.calls, 1).await;
    step.abort();
    let _ = step.await;
    fake.release.notify_one();
    let crash = crashed(&mut crashes).await;
    assert_eq!(crash.task, "agent.call");
}

/// The withdraw of a driven call whose caller went away runs on the session's reporter: a panic
/// in it is reported as `agent.call`. Control:
/// `a_dropped_driven_call_runs_to_its_end_and_its_prompt_is_withdrawn` (the same withdraw).
#[tokio::test]
async fn a_panic_in_a_dropped_driven_calls_withdraw_is_reported() {
    let (agent, fake, _, mut crashes) = driven_watched();
    fake.withdraw_panics.store(true, Ordering::SeqCst);
    let step = tokio::spawn({
        let agent = Arc::clone(&agent);
        async move { agent.drive_call("block".into(), Map::new()).await }
    });
    reach(&fake.calls, 1).await;
    step.abort();
    let _ = step.await;
    let crash = crashed(&mut crashes).await;
    assert_eq!(crash.task, "agent.call");
    assert_eq!(crash.payload, "the withdraw panicked");
    fake.release.notify_one();
    reach(&fake.done, 1).await;
}

/// A call that panics while its closed connection waits in the close's withdraw loop (a stop's
/// grace), the connection then aborted with the listener before it reaps its calls, is still
/// reported as `agent.call`. Control: `a_panicked_call_is_reported_at_once_and_releases_its_id_and_slot`
/// (a call's panic on an open connection).
#[tokio::test]
async fn a_call_that_panics_during_the_close_is_reported_though_the_connection_is_aborted() {
    let (agent, fake, _, mut crashes) = watched();
    fake.withdraw_holds.store(true, Ordering::SeqCst);
    let mut c = start(&agent);
    c.send(&call(1, "block-panic")).await;
    reach(&fake.calls, 1).await;
    c.w.shutdown().await.unwrap();
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while fake.withdrawn.lock().unwrap().is_empty() {
        assert!(std::time::Instant::now() < end, "the close never withdrew");
        tokio::task::yield_now().await;
    }
    fake.release.notify_one();
    reach(&fake.ended, 1).await;
    c.server.abort();
    let _ = (&mut c.server).await;
    let crash = crashed(&mut crashes).await;
    assert_eq!(crash.task, "agent.call");
    assert_eq!(crash.payload, "the tool panicked");
}

/// A stream whose reads come from a pipe and whose every write panics.
struct PanicOnWrite(DuplexStream);

impl tokio::io::AsyncRead for PanicOnWrite {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PanicOnWrite {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        panic!("the write panicked")
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// A connection's writer runs on the session's reporter: a panic in it is reported as
/// `agent.sock`, the connection's own name. Control: `a_dropped_driven_call_that_then_panics_is_still_reported`
/// and the call leg above (the same receiver sees the panics it is sent).
#[tokio::test]
async fn a_panic_in_a_connections_writer_is_reported() {
    let (agent, _, _, mut crashes) = watched();
    let (client, server) = tokio::io::duplex(4 * MAX_FRAME);
    let serving = tokio::spawn(Arc::clone(&agent).serve_stream(PanicOnWrite(server)));
    let (_r, mut w) = tokio::io::split(client);
    w.write_all(&framed(&call(1, "echo"))).await.unwrap();
    let crash = crashed(&mut crashes).await;
    assert_eq!(crash.task, "agent.sock");
    assert_eq!(crash.payload, "the write panicked");
    w.shutdown().await.unwrap();
    // The connection task ends too: tokio's split halves share a lock the writer's panic
    // poisoned, so its next read panics (a listener reports that one as `agent.sock` as well).
    let _ = tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .expect("the connection never ended");
}

/// The real frame loop over a connection the test owns: the stream's far end and the outbox's
/// receiver, so a test reads `conn.tasks` once the loop ends.
fn owned_conn() -> (Conn, mpsc::Receiver<Out>, DuplexStream, DuplexStream) {
    let (out, rx) = mpsc::channel(OUTBOX);
    let (near, far) = tokio::io::duplex(4 * MAX_FRAME);
    (Conn::new(out), rx, near, far)
}

/// A frame of `v` with its newline.
fn framed(v: &Value) -> Vec<u8> {
    let mut f = serde_json::to_vec(v).unwrap();
    f.push(b'\n');
    f
}

/// The next reply's JSON from the outbox, within 10 s.
async fn next_reply(rx: &mut mpsc::Receiver<Out>) -> Value {
    let out = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("no reply within 10 s")
        .expect("the outbox closed");
    serde_json::from_slice(&out.line).unwrap()
}

/// Finished calls are reaped as they end: after 100 answered calls and the end of the stream,
/// the connection holds no task.
#[tokio::test(start_paused = true)]
async fn answered_calls_leave_no_task_behind() {
    let (agent, _, _) = setup();
    let (mut conn, mut rx, near, mut far) = owned_conn();
    let peer = async move {
        for i in 0..100 {
            far.write_all(&framed(&call(i, "echo"))).await.unwrap();
            assert_eq!(next_reply(&mut rx).await["id"], json!(i));
        }
        drop(far);
    };
    tokio::join!(agent.frames(near, &mut conn), peer);
    assert_eq!(conn.tasks.len(), 0);
}

/// RT-AG-17.
///
/// Finished calls are removed while the connection is still open: after 1,000 calls, each
/// answered before the next is sent, the open connection holds at most [`MAX_IN_FLIGHT`] call
/// tasks. (The last call may have ended without being reaped yet, so this is not zero.)
#[tokio::test(start_paused = true)]
async fn rt_ag_17_an_open_connection_holds_at_most_the_cap_after_a_thousand_calls() {
    let (agent, _, _) = setup();
    let (mut conn, mut rx, near, mut far) = owned_conn();
    let peer = async {
        for i in 0..1000 {
            far.write_all(&framed(&call(i, "echo"))).await.unwrap();
            assert_eq!(next_reply(&mut rx).await["id"], json!(i));
        }
    };
    tokio::select! {
        () = agent.frames(near, &mut conn) => panic!("the read loop ended"),
        () = peer => {}
    }
    let held = conn.tasks.len();
    assert!(
        held <= MAX_IN_FLIGHT,
        "the open connection holds {held} tasks"
    );
    drop(far);
}

/// Only calls still running stay: k blocked calls, then the end of the stream, leave k tasks.
#[tokio::test]
async fn only_running_calls_stay_in_the_task_set() {
    let (agent, fake, _) = setup();
    let (mut conn, _rx, near, mut far) = owned_conn();
    let k = 3;
    let peer = async {
        far.write_all(&framed(&call(0, "echo"))).await.unwrap();
        for i in 1..=k {
            far.write_all(&framed(&call(i, "block"))).await.unwrap();
        }
        reach(&fake.calls, 1 + k as usize).await;
        reach(&fake.done, 1).await;
        drop(far);
    };
    tokio::join!(agent.frames(near, &mut conn), peer);
    assert_eq!(conn.tasks.len(), k as usize);
    for _ in 0..k {
        fake.release.notify_one();
    }
}

/// A reap never costs a frame: half a frame is read, a call ends and is reaped, and the rest of
/// the frame then completes the request, which is answered.
#[tokio::test]
async fn a_reap_mid_frame_loses_no_byte() {
    let (agent, fake, _) = setup();
    let (mut conn, mut rx, near, mut far) = owned_conn();
    let peer = async move {
        far.write_all(&framed(&call(1, "block"))).await.unwrap();
        reach(&fake.calls, 1).await;
        let f = framed(&req(2, "tools/list", json!({})));
        let (head, tail) = f.split_at(f.len() / 2);
        far.write_all(head).await.unwrap();
        tokio::task::yield_now().await;
        fake.release.notify_one();
        assert_eq!(next_reply(&mut rx).await["id"], json!(1));
        // Give the loop turns to reap the ended call while the frame is still half read.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(rx.try_recv().is_err(), "the half frame was answered");
        far.write_all(tail).await.unwrap();
        let l = next_reply(&mut rx).await;
        assert_eq!(l["id"], json!(2));
        assert_eq!(l["result"]["tools"][0]["name"], json!("echo"));
        drop(far);
    };
    tokio::join!(agent.frames(near, &mut conn), peer);
    assert_eq!(conn.tasks.len(), 0);
}

/// A frame already read and waiting for its rate token survives a reap and is answered once.
#[tokio::test(start_paused = true)]
async fn a_frame_waiting_for_its_token_survives_a_reap() {
    let (agent, fake, _) = setup();
    let (mut conn, mut rx, near, mut far) = owned_conn();
    let rate = &agent.rate;
    let peer = async move {
        far.write_all(&framed(&call(0, "block"))).await.unwrap();
        reach(&fake.calls, 1).await;
        // Spend the rest of the burst.
        for i in 1..i64::from(BURST) {
            far.write_all(&framed(&req(i, "tools/list", json!({}))))
                .await
                .unwrap();
            assert_eq!(next_reply(&mut rx).await["id"], json!(i));
        }
        far.write_all(&framed(&req(999, "tools/list", json!({}))))
            .await
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        // At the reap, frame 999 is unanswered and no token is free (an empty bucket's take
        // takes nothing): it is waiting for its token.
        assert!(rx.try_recv().is_err(), "999 was answered before the reap");
        assert!(
            lock(rate).take().is_err(),
            "a token was free: 999 was not waiting"
        );
        fake.release.notify_one();
        let mut ids = vec![
            next_reply(&mut rx).await["id"].clone(),
            next_reply(&mut rx).await["id"].clone(),
        ];
        ids.sort_by_key(|v| v.as_i64());
        assert_eq!(ids, [json!(0), json!(999)]);
        let again = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        assert!(again.is_err(), "a frame was answered twice");
        drop(far);
    };
    tokio::join!(agent.frames(near, &mut conn), peer);
}
