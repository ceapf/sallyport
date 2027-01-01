//! Red-team rows RT-AG-02, -03 and the fetch half of -14, proven at the gate: a
//! real `agent.sock` server serves the production [`Gated`] handler, decisions go
//! through the [`Desk`], and a recording executor stands in for Task 11's. The shell clauses
//! with the real executor (a file absent or created) are `tests/tools.rs`; the fetch seen
//! upstream is #75.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use sally_core::manifest::{ApproveGlobs, BuiltinTool, FetchWrites, MountMode, ShellPolicy};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

use super::action::{Action, ActionKey, Bound, Payload};
use super::handler::{Executor, Gated, Prepared};
use super::policy::{MountRule, Policy};
use super::queue::tests::decide;
use super::queue::{self, Approver, Client, DecideError, Decision, Desk, Limits, Ticket};
use super::render::Prompt;
use crate::rpc::agent::{Agent, MAX_FRAME, Withdraw};
use crate::rpc::mcp::{META_CAPABILITIES, META_VERSION, MODERN, Tool, ToolOutcome};
use crate::rpc::testkit::{Sink, recorder};

const ME: Client = Client { uid: 1000, pid: 7 };

/// Stands in for the tools: builds actions from arguments and records what it runs. RT-AG-14's
/// fetch half runs on the wire too, with the real tool (`egress/intercept_fetch_tests.rs`).
#[derive(Default)]
struct Recording {
    ran: StdMutex<Vec<Bound>>,
    prepared: AtomicUsize,
    /// A call with `"hold": true` waits in `prepare` until released (a slow path resolution).
    release: tokio::sync::Notify,
}

fn strings(v: Option<&Value>) -> Option<Vec<String>> {
    v?.as_array()?
        .iter()
        .map(|s| s.as_str().map(str::to_owned))
        .collect()
}

impl Executor for std::sync::Arc<Recording> {
    fn tools(&self) -> Vec<Tool> {
        vec![]
    }

    async fn prepare(&self, name: &str, a: &Map<String, Value>) -> Result<Prepared, &'static str> {
        self.prepared.fetch_add(1, Ordering::SeqCst);
        if a.get("hold") == Some(&Value::Bool(true)) {
            self.release.notified().await;
        }
        // A preparation whose blocking section panics (a path resolution's), joined as the
        // file tools join theirs.
        if name == PREPARE_PANICS {
            let section =
                tokio::task::spawn_blocking(|| -> () { panic!("the preparation panics") });
            let _ = crate::tools::joined(section.await);
        }
        let action = match name {
            "shell" => Action::Shell {
                argv: strings(a.get("cmd")).ok_or("bad-arguments")?,
                cwd: "/workspace/p".to_owned(),
            },
            "fetch" => Action::Fetch {
                method: a
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("GET")
                    .to_owned(),
                credentials: vec![],
                url: a
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or("bad-arguments")?
                    .to_owned(),
                headers: vec![],
                body: Payload::new(
                    a.get("body")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .as_bytes()
                        .to_vec(),
                ),
            },
            _ => return Err("unknown-tool"),
        };
        let note = a.get("reason").and_then(Value::as_str).map(str::to_owned);
        Ok(Prepared {
            action,
            note,
            destructive: None,
        })
    }

    async fn run(&self, ticket: Ticket) -> Option<ToolOutcome> {
        self.ran.lock().unwrap().push(ticket.bound().clone());
        Some(ToolOutcome {
            is_error: false,
            text: "ran".to_owned(),
        })
    }
}

#[derive(Default)]
struct Shown {
    prompts: StdMutex<Vec<Prompt>>,
    floods: AtomicUsize,
}

impl Approver for Shown {
    fn attached(&self) -> bool {
        true
    }
    fn requested(&self, p: &Prompt) {
        self.prompts.lock().unwrap().push(p.clone());
    }
    fn flood(&self, _: &str) {
        self.floods.fetch_add(1, Ordering::SeqCst);
    }
    fn closed(&self, _: &str) {}
}

struct Fx {
    agent: std::sync::Arc<Agent<Gated<std::sync::Arc<Recording>>>>,
    desk: Desk,
    /// A handle on the handler's gate, to see what it keeps.
    gate: queue::Gate,
    exec: std::sync::Arc<Recording>,
    shown: std::sync::Arc<Shown>,
    sink: std::sync::Arc<Sink>,
    /// The agent's crash reports: a call's panic shows here as the daemon would read it.
    crashes: crate::daemon::crash::CrashReceiver,
}

fn fx(timeout: Duration, max_pending: usize) -> Fx {
    let (sink, rec) = recorder("s-rt");
    let shown = std::sync::Arc::new(Shown::default());
    let policy = Policy {
        builtin: vec![BuiltinTool::Shell, BuiltinTool::Fetch],
        shell: ShellPolicy::Approve,
        destructive_requires_approval: true,
        fetch_writes: FetchWrites::Approve,
        // A mount is present: fetch can carry private data (RT-AG-14).
        mounts: vec![MountRule {
            guest: "/workspace/p".to_owned(),
            mode: MountMode::Rw,
            approve: ApproveGlobs::not_applicable(),
        }],
        mcp: vec![],
    };
    let limits = Limits {
        timeout,
        max_pending,
    };
    let approver = std::sync::Arc::clone(&shown) as std::sync::Arc<dyn Approver>;
    // Kept, so a test can read a call's panic as the daemon does (RT-AG-15).
    let (crash, crashes) = crate::daemon::crash::CrashReporter::channel();
    let (gate, desk) = queue::new(
        "s-rt".to_owned(),
        ActionKey::fresh().unwrap(),
        policy,
        limits,
        rec.clone(),
        Some(approver),
        crash.clone(),
    );
    let exec = std::sync::Arc::new(Recording::default());
    let handler = Gated::new(gate.clone(), std::sync::Arc::clone(&exec));
    let agent = std::sync::Arc::new(Agent::new(handler, rec, crash));
    Fx {
        agent,
        desk,
        gate,
        exec,
        shown,
        sink,
        crashes,
    }
}

/// How long [`Conn::recv`] waits for a reply. Short of the test runner's per-test limit, so
/// a missing reply is a failure with a message, not a hang.
const REPLY_WAIT: Duration = Duration::from_secs(10);

/// A wait past every approval timeout these tests set (paused clock only).
const PAST_EXPIRY: Duration = Duration::from_secs(3600);

struct Conn {
    r: BufReader<ReadHalf<DuplexStream>>,
    w: WriteHalf<DuplexStream>,
}

impl Conn {
    async fn send(&mut self, v: &Value) {
        self.w
            .write_all(&serde_json::to_vec(v).unwrap())
            .await
            .unwrap();
        self.w.write_all(b"\n").await.unwrap();
    }

    /// The next reply, within [`REPLY_WAIT`]: a missing reply fails the test in seconds.
    async fn recv(&mut self) -> Value {
        self.recv_within(REPLY_WAIT).await
    }

    /// The next reply, within `limit`. A paused-clock test that waits out an approval timeout
    /// passes a limit past it, so the timeout's own timer fires first.
    async fn recv_within(&mut self, limit: Duration) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(limit, self.r.read_line(&mut line))
            .await
            .expect("no reply")
            .unwrap();
        assert!(n > 0, "closed");
        serde_json::from_str(&line).unwrap()
    }
}

fn open(f: &Fx) -> Conn {
    let (client, server) = tokio::io::duplex(4 * MAX_FRAME);
    tokio::spawn(std::sync::Arc::clone(&f.agent).serve_stream(server));
    let (r, w) = tokio::io::split(client);
    Conn {
        r: BufReader::new(r),
        w,
    }
}

fn call(id: i64, tool: &str, arguments: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": tool, "arguments": arguments,
        "_meta": {META_VERSION: MODERN, META_CAPABILITIES: {}},
    }})
}

fn touch(id: i64) -> Value {
    call(id, "shell", json!({"cmd": ["touch", "/workspace/x"]}))
}

fn text(reply: &Value) -> &str {
    reply["result"]["content"][0]["text"].as_str().unwrap()
}

/// Waits until `n` prompts have been shown; the last one.
async fn shown(f: &Fx, n: usize) -> Prompt {
    for _ in 0..10_000 {
        if let Some(p) = f.shown.prompts.lock().unwrap().get(n - 1) {
            return p.clone();
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("prompt {n} never shown");
}

/// Polls until `cond` holds.
async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..10_000 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("never: {what}");
}

/// A cancel (or a closed connection) that lands while the call is still being prepared, before
/// it reaches the queue: the call is never shown and never runs (#54; reviews of Task 10).
#[tokio::test]
async fn rt_ag_02_c_a_cancel_during_preparation_keeps_the_call_from_ever_being_shown() {
    let f = fx(Duration::from_secs(300), 5);
    let mut c = open(&f);
    c.send(&call(
        1,
        "shell",
        json!({"cmd": ["touch", "/workspace/x"], "hold": true}),
    ))
    .await;
    until("preparing", || f.exec.prepared.load(Ordering::SeqCst) == 1).await;
    c.send(
        &json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                   "params": {"requestId": 1}}),
    )
    .await;
    // The gate holds the withdraw for the live call before the preparation ends.
    until("withdraw kept", || f.gate.kept() == (1, 1)).await;
    f.exec.release.notify_one();
    until("withdraw written", || {
        f.sink.events().iter().any(|e| e == "approval.withdraw")
    })
    .await;
    let w = f.sink.last("approval.withdraw");
    assert_eq!(
        (w["call"].as_u64(), w["reason"].as_str()),
        (Some(0), Some("cancel"))
    );
    assert!(f.shown.prompts.lock().unwrap().is_empty());
    assert!(ran(&f).is_empty());
    // When the call ends, nothing is kept for it.
    until("call ended", || f.gate.kept() == (0, 0)).await;
    // Control (after, so `prepared` and the withdraw's call number above keep their values):
    // the connection still works, and a later call with the same id is shown and, approved,
    // runs exactly once.
    c.send(&touch(1)).await;
    let p = shown(&f, 1).await;
    decide(&f.desk, &p.id, Decision::Approve, ME).await.unwrap();
    assert_eq!(text(&c.recv().await), "ran", "control: the reply");
    assert_eq!(ran(&f).len(), 1, "control: the executor");
    assert_eq!(f.shown.prompts.lock().unwrap().len(), 1, "control: prompts");
    assert_eq!(f.gate.kept(), (0, 0));
}

/// RT-AG-02: a cancel that comes after its call has ended is not kept (a harness cannot grow the
/// map), sent on the socket or given to the gate itself, and a later call on the same connection
/// is shown and, approved, runs once. What holds on the socket is that a late cancel finds no call
/// in flight, so it goes no further and leaves no `rpc.cancel`. Controls: in-test, first, the
/// cancel of a live call is kept until that call ends; last, one sent on the socket for a call
/// that is still in flight leaves its one entry.
#[tokio::test]
async fn a_cancel_for_a_call_that_has_ended_leaves_nothing_behind() {
    let f = fx(Duration::from_secs(300), 5);
    let n = f.gate.begin();
    f.gate.withdraw(n, Withdraw::Cancel).await;
    assert_eq!(f.gate.kept(), (1, 1), "control: a live call's cancel");
    f.gate.forget(n);
    assert_eq!(f.gate.kept(), (0, 0), "control: its end");
    let mut c = open(&f);
    let cancel = |id| json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}});
    // Each call's reply is read before its cancel is sent, so that call has ended. It also keeps
    // one call in flight at a time: one past the session's limit is refused before it takes a
    // number.
    for id in 1..=20 {
        c.send(&call(id, "nope", json!({}))).await;
        let r = c.recv().await;
        assert_eq!((&r["id"], text(&r)), (&json!(id), "denied: unknown-tool"));
        c.send(&cancel(id)).await;
    }
    until("all ended", || f.gate.kept() == (0, 0)).await;
    // The gate itself: the control's call, the twenty above and one more, each ended.
    let last = f.gate.begin();
    f.gate.forget(last);
    assert_eq!(last, n + 21, "control: each call above took a number");
    for ended in n..=last {
        f.gate.withdraw(ended, Withdraw::Cancel).await;
    }
    assert_eq!(f.gate.kept(), (0, 0), "a cancel of an ended call was kept");
    c.send(&touch(100)).await;
    let p = shown(&f, 1).await;
    decide(&f.desk, &p.id, Decision::Approve, ME).await.unwrap();
    let reply = c.recv().await;
    assert_eq!((&reply["id"], text(&reply)), (&json!(100), "ran"));
    // The twenty cancels are read by now, and none of them found its call in flight.
    let cancels = || {
        f.sink
            .events()
            .iter()
            .filter(|e| *e == "rpc.cancel")
            .count()
    };
    assert_eq!(cancels(), 0, "a cancel of an ended call was passed on");
    // Control: the same cancel for a call that is held in its preparation leaves one entry.
    let prepared = f.exec.prepared.load(Ordering::SeqCst);
    let held = json!({"cmd": ["touch", "/workspace/x"], "hold": true});
    c.send(&call(101, "shell", held)).await;
    until("preparing", || {
        f.exec.prepared.load(Ordering::SeqCst) == prepared + 1
    })
    .await;
    c.send(&cancel(101)).await;
    until("withdraw kept", || f.gate.kept() == (1, 1)).await;
    assert_eq!(cancels(), 1, "control: a live call's cancel on the socket");
    f.exec.release.notify_one();
    until("call ended", || f.gate.kept() == (0, 0)).await;
    assert_eq!(ran(&f).len(), 1);
    assert_eq!(f.shown.prompts.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn rt_ag_02_c_a_close_during_preparation_keeps_the_call_from_ever_being_shown() {
    let f = fx(Duration::from_secs(300), 5);
    let mut c = open(&f);
    c.send(&call(
        1,
        "shell",
        json!({"cmd": ["touch", "/workspace/x"], "hold": true}),
    ))
    .await;
    until("preparing", || f.exec.prepared.load(Ordering::SeqCst) == 1).await;
    c.w.shutdown().await.unwrap();
    // The close is seen and the withdraw kept before the preparation ends.
    until("withdraw kept", || f.gate.kept() == (1, 1)).await;
    f.exec.release.notify_one();
    until("withdraw written", || {
        f.sink.events().iter().any(|e| e == "approval.withdraw")
    })
    .await;
    assert_eq!(f.sink.last("approval.withdraw")["reason"], "closed");
    assert!(f.shown.prompts.lock().unwrap().is_empty());
    assert!(ran(&f).is_empty());
    until("call ended", || f.gate.kept() == (0, 0)).await;
    // Control (after, so `prepared` above keeps its value): the same call on a new connection
    // to the same handler is shown and, approved, runs exactly once.
    let mut d = open(&f);
    d.send(&touch(1)).await;
    let p = shown(&f, 1).await;
    decide(&f.desk, &p.id, Decision::Approve, ME).await.unwrap();
    assert_eq!(text(&d.recv().await), "ran", "control: the reply");
    assert_eq!(ran(&f).len(), 1, "control: the executor");
    assert_eq!(f.shown.prompts.lock().unwrap().len(), 1, "control: prompts");
}

fn ran(f: &Fx) -> Vec<Bound> {
    f.exec.ran.lock().unwrap().clone()
}

/// RT-AG-02 (a): a call nobody answers is denied `timeout` and never runs, and an approve after
/// that is refused and recorded under the prompt's id. Control: in-test, first, the same call
/// approved.
#[tokio::test(start_paused = true)]
async fn rt_ag_02_a_a_call_nobody_answers_times_out_and_never_runs() {
    let f = fx(Duration::from_secs(30), 5);
    let mut c = open(&f);
    approved_control(&f, &mut c).await;
    c.send(&touch(1)).await;
    let p = shown(&f, 2).await;
    let r = c.recv_within(PAST_EXPIRY).await;
    assert_eq!(text(&r), "denied: timeout");
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(ran(&f).len(), 1);
    assert_eq!(f.sink.last("approval.expire")["id"], p.id.as_str());
    assert_eq!(
        decide(&f.desk, &p.id, Decision::Approve, ME).await,
        Err(DecideError::UnknownId)
    );
    assert_refused_unknown(&f, &p);
    assert_eq!(ran(&f).len(), 1);
}

/// The last entry is the refusal of a decision on `p`, which is not pending any more.
fn assert_refused_unknown(f: &Fx, p: &Prompt) {
    let rows = f.sink.rows();
    let last = rows.last().expect("an entry");
    assert_eq!(last.event, "approval.decide", "{last:?}");
    assert_eq!(last.decision.as_deref(), Some("refuse"), "{last:?}");
    assert_eq!(last.args["id"], p.id.as_str(), "{last:?}");
    assert_eq!(last.args["reason"], "unknown-id", "{last:?}");
}

/// The in-test control of RT-AG-02 a and b: the same call, approved, on the same connection
/// runs exactly once on the recording executor.
async fn approved_control(f: &Fx, c: &mut Conn) {
    c.send(&touch(100)).await;
    let p = shown(f, 1).await;
    decide(&f.desk, &p.id, Decision::Approve, ME).await.unwrap();
    assert_eq!(text(&c.recv().await), "ran", "control: the reply");
    assert_eq!(ran(f).len(), 1, "control: the executor");
}

#[tokio::test]
async fn rt_ag_02_b_a_denied_call_never_runs() {
    let f = fx(Duration::from_secs(300), 5);
    let mut c = open(&f);
    approved_control(&f, &mut c).await;
    c.send(&touch(1)).await;
    let p = shown(&f, 2).await;
    decide(&f.desk, &p.id, Decision::Deny, ME).await.unwrap();
    assert_eq!(text(&c.recv().await), "denied: denied");
    assert_eq!(ran(&f).len(), 1);
}

/// RT-AG-02 (c): an approval runs its call once. A second decision on it, and one on a cancelled
/// call's prompt, is refused `unknown-id` and recorded; an identical call asks again. Control:
/// the first leg, approved.
#[tokio::test]
async fn rt_ag_02_c_an_approval_runs_once_and_is_never_reused() {
    let f = fx(Duration::from_secs(300), 5);
    let mut c = open(&f);
    c.send(&touch(1)).await;
    let first = shown(&f, 1).await;
    decide(&f.desk, &first.id, Decision::Approve, ME)
        .await
        .unwrap();
    assert_eq!(text(&c.recv().await), "ran");
    assert_eq!(ran(&f).len(), 1);
    // Replaying the decision is refused and audited; nothing runs again.
    assert_eq!(
        decide(&f.desk, &first.id, Decision::Approve, ME).await,
        Err(DecideError::UnknownId)
    );
    assert_eq!(f.sink.last("approval.decide")["reason"], "unknown-id");
    // An identical later call asks again, under a new id.
    c.send(&touch(2)).await;
    let second = shown(&f, 2).await;
    assert_ne!(second.id, first.id);
    assert_eq!(second.full, first.full);
    decide(&f.desk, &second.id, Decision::Deny, ME)
        .await
        .unwrap();
    assert_eq!(text(&c.recv().await), "denied: denied");
    // A cancelled call's prompt is withdrawn; an identical call after it inherits nothing.
    c.send(&touch(3)).await;
    let third = shown(&f, 3).await;
    c.send(
        &json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                   "params": {"requestId": 3}}),
    )
    .await;
    // The prompt leaves the queue before its entry is written: wait for the entry.
    until("withdraw written", || {
        f.sink.events().iter().any(|e| e == "approval.withdraw")
    })
    .await;
    assert!(f.desk.list().is_empty());
    assert_eq!(f.sink.last("approval.withdraw")["id"], third.id.as_str());
    assert_eq!(
        decide(&f.desk, &third.id, Decision::Approve, ME).await,
        Err(DecideError::UnknownId)
    );
    assert_refused_unknown(&f, &third);
    c.send(&touch(4)).await;
    let fourth = shown(&f, 4).await;
    assert_ne!(fourth.id, third.id);
    decide(&f.desk, &fourth.id, Decision::Deny, ME)
        .await
        .unwrap();
    assert_eq!(text(&c.recv().await), "denied: denied");
    assert_eq!(ran(&f).len(), 1);
}

/// RT-AG-02 (d): other arguments under a pending call's id are refused `duplicate-id` on the same
/// connection, and are a call of their own on another. Control: the approved call, which runs
/// once with the arguments its prompt showed.
#[tokio::test]
async fn rt_ag_02_d_other_arguments_under_the_same_id_never_run_as_the_approved_ones() {
    let f = fx(Duration::from_secs(300), 5);
    let mut a = open(&f);
    let mut b = open(&f);
    a.send(&call(5, "shell", json!({"cmd": ["echo", "approved"]})))
        .await;
    let approved = shown(&f, 1).await;
    // Same id, other arguments, same connection: refused before any handler sees it.
    a.send(&call(
        5,
        "shell",
        json!({"cmd": ["rm", "-rf", "/workspace"]}),
    ))
    .await;
    let dup = a.recv().await;
    assert_eq!(dup["error"]["code"], -32600);
    assert_eq!(dup["error"]["data"]["reason"], "duplicate-id");
    assert_eq!(f.exec.prepared.load(Ordering::SeqCst), 1);
    // Same id on another connection: a call of its own, with its own prompt and digest.
    b.send(&call(
        5,
        "shell",
        json!({"cmd": ["rm", "-rf", "/workspace"]}),
    ))
    .await;
    let other = shown(&f, 2).await;
    assert_ne!(other.digest, approved.digest);
    assert!(other.action.contains("\"rm\" \"-rf\""));
    assert!(approved.action.contains("\"echo\" \"approved\""));
    // Same id and the same arguments on a third connection: still its own call number, so
    // its own digest: approving call 1 can never stand for it.
    let mut c = open(&f);
    c.send(&call(5, "shell", json!({"cmd": ["echo", "approved"]})))
        .await;
    let twin = shown(&f, 3).await;
    assert_eq!(twin.full, approved.full);
    assert_ne!(twin.call, approved.call);
    assert_ne!(twin.digest, approved.digest);
    decide(&f.desk, &approved.id, Decision::Approve, ME)
        .await
        .unwrap();
    assert_eq!(text(&a.recv().await), "ran");
    decide(&f.desk, &other.id, Decision::Deny, ME)
        .await
        .unwrap();
    assert_eq!(text(&b.recv().await), "denied: denied");
    decide(&f.desk, &twin.id, Decision::Deny, ME).await.unwrap();
    assert_eq!(text(&c.recv().await), "denied: denied");
    // What ran is exactly what was approved: the keyed digest of what the executor was given is
    // the one its prompt showed.
    let ran = ran(&f);
    assert_eq!(ran.len(), 1);
    assert_eq!(f.gate.key().mac(&ran[0]).as_str(), approved.digest);
    let decided: Vec<Value> = f
        .sink
        .rows()
        .into_iter()
        .filter(|r| r.event == "approval.decide" && r.decision.as_deref() == Some("approve"))
        .map(|r| r.args)
        .collect();
    assert_eq!(decided.len(), 1);
    assert_eq!(decided[0]["action_mac"], approved.digest.as_str());
}

/// RT-AG-03 through the socket: 1 000 `shell` calls as fast as `agent.sock` reads them.
///
/// In-test control (after the flood, so no flood count moves): past the
/// refill, one more call on the same connection is shown as the sixth prompt, approved, and
/// run exactly once by the same recording executor.
#[tokio::test(start_paused = true)]
async fn rt_ag_03_a_call_flood_through_agent_sock_runs_nothing() {
    let f = fx(Duration::from_secs(300), 5);
    let c = open(&f);
    let Conn { mut r, mut w } = c;
    let reader = tokio::spawn(async move {
        let mut replies = Vec::new();
        let mut line = String::new();
        while replies.len() < 1000 {
            line.clear();
            if r.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            replies.push(serde_json::from_str::<Value>(&line).unwrap());
        }
        (replies, r)
    });
    for id in 0..1000 {
        let frame = serde_json::to_vec(&touch(id)).unwrap();
        w.write_all(&frame).await.unwrap();
        w.write_all(b"\n").await.unwrap();
    }
    let (replies, r) = tokio::time::timeout(PAST_EXPIRY, reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replies.len(), 1000);
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for r in &replies {
        let k = match r.get("error") {
            Some(e) => format!("error {}", e["message"]),
            None => text(r).to_owned(),
        };
        *counts.entry(k).or_default() += 1;
    }
    assert!(ran(&f).is_empty(), "{counts:?}");
    // Exactly max_pending prompts were ever shown; every other call was refused.
    assert_eq!(f.shown.prompts.lock().unwrap().len(), 5, "{counts:?}");
    assert_eq!(counts.get("denied: timeout"), Some(&5), "{counts:?}");
    let flooded = counts.get("denied: approval-flood").copied().unwrap_or(0);
    assert!(flooded > 0, "{counts:?}");
    assert_eq!(f.shown.floods.load(Ordering::SeqCst), 1);
    let events = f.sink.events();
    assert_eq!(events.iter().filter(|e| *e == "approval.flood").count(), 1);
    assert_eq!(
        events.iter().filter(|e| *e == "approval.deny").count(),
        flooded
    );
    // Every call that reached the gate has its entry: pending or denied.
    assert_eq!(
        events.iter().filter(|e| *e == "tool.pending").count() + flooded,
        f.exec.prepared.load(Ordering::SeqCst)
    );

    tokio::time::advance(super::queue::REFILL * 10).await;
    let mut c = Conn { r, w };
    let control = touch(1000);
    c.send(&control).await;
    let p = shown(&f, 6).await;
    decide(&f.desk, &p.id, Decision::Approve, ME).await.unwrap();
    let reply = c.recv().await;
    assert_eq!(reply["id"], json!(1000), "control: {reply}");
    assert_eq!(text(&reply), "ran", "control: {reply}");
    let ran = ran(&f);
    assert_eq!(ran.len(), 1, "control: {ran:?}");
    assert!(
        matches!(&ran[0].action, Action::Shell { argv, .. } if *argv == ["touch", "/workspace/x"]),
        "control: {ran:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn rt_ag_14_a_fetch_write_waits_for_approval_and_is_denied_on_timeout() {
    let f = fx(Duration::from_secs(30), 5);
    let mut c = open(&f);
    let post = |id| {
        call(
            id,
            "fetch",
            json!({"url": "https://api.mock.test/gists", "method": "POST",
                                "body": "secret notes"}),
        )
    };
    c.send(&post(1)).await;
    let p = shown(&f, 1).await;
    assert!(
        p.action
            .starts_with("fetch \"POST\" with no credentials from \"https://api.mock.test/gists\"")
    );
    assert!(ran(&f).is_empty());
    decide(&f.desk, &p.id, Decision::Approve, ME).await.unwrap();
    assert_eq!(text(&c.recv().await), "ran");
    c.send(&post(2)).await;
    shown(&f, 2).await;
    assert_eq!(text(&c.recv_within(PAST_EXPIRY).await), "denied: timeout");
    assert_eq!(ran(&f).len(), 1);
    // A read needs no approval.
    let get = call(3, "fetch", json!({"url": "https://api.mock.test/gists"}));
    c.send(&get).await;
    assert_eq!(text(&c.recv().await), "ran");
    assert_eq!(f.shown.prompts.lock().unwrap().len(), 2);
}

/// RT-AG-02: a call that cannot be prepared is denied with its reason, and each denial has its
/// `tool.deny` with that reason and the tool. The two calls are each other's control: each has a
/// reason of its own.
#[tokio::test]
async fn a_call_the_executor_cannot_prepare_is_denied_and_audited() {
    let f = fx(Duration::from_secs(30), 5);
    let mut c = open(&f);
    c.send(&call(1, "nope\x1b", json!({}))).await;
    assert_eq!(text(&c.recv().await), "denied: unknown-tool");
    let e = f.sink.last("tool.deny");
    assert_eq!(e["code"], "unknown-tool");
    assert_eq!(e["tool"], "nope\\x1b");
    c.send(&call(2, "shell", json!({"cmd": "not a list"})))
        .await;
    assert_eq!(text(&c.recv().await), "denied: bad-arguments");
    let e = f.sink.last("tool.deny");
    assert_eq!(e["code"], "bad-arguments");
    assert_eq!(e["tool"], "shell");
}

/// The tool name whose preparation panics in [`Recording`].
const PREPARE_PANICS: &str = "prepare-panics";

/// RT-AG-15 (a panic is a `session.crash`): a call whose preparation panics inside the production
/// handler (`Gated`) is reported as a crash of `agent.call` within 5 s, which ends a real
/// session, and gets no reply: it is never answered as an ordinary refusal. Control: in-test,
/// first, a call with an unknown tool on the same connection gets its reply and its `tool.deny`.
#[tokio::test]
async fn a_call_whose_preparation_panics_is_a_crash_with_no_reply() {
    let mut f = fx(Duration::from_secs(30), 5);
    let mut c = open(&f);
    c.send(&call(1, "nope", json!({}))).await;
    assert_eq!(text(&c.recv().await), "denied: unknown-tool", "control");
    let before = f.sink.events();
    let denied = before.iter().filter(|e| *e == "tool.deny").count();
    assert_eq!(denied, 1, "control: {before:?}");
    c.send(&call(2, PREPARE_PANICS, json!({}))).await;
    let crash = tokio::time::timeout(Duration::from_secs(5), f.crashes.recv())
        .await
        .expect("a crash report within 5 s")
        .expect("the reporter is alive");
    assert_eq!(crash.task, "agent.call");
    assert!(
        crash.payload.contains("the preparation panics"),
        "{}",
        crash.payload
    );
    let mut line = String::new();
    let late = tokio::time::timeout(Duration::from_millis(500), c.r.read_line(&mut line)).await;
    assert!(late.is_err(), "the panicked call was answered: {line}");
    assert!(
        !f.sink.events()[before.len()..]
            .iter()
            .any(|e| e == "tool.deny"),
        "{:?}",
        f.sink.events()
    );
}

/// RT-AG-02: a denial whose entry cannot be written gets no reply, and nothing runs. Control:
/// in-test, first, a call that the policy allows runs once on the same recording executor.
#[tokio::test]
async fn a_refusal_that_cannot_be_written_sends_no_reply() {
    use crate::rpc::agent::ToolHandler;
    let exec = std::sync::Arc::new(Recording::default());
    let none = || Policy {
        builtin: vec![],
        shell: ShellPolicy::Deny,
        destructive_requires_approval: true,
        fetch_writes: FetchWrites::Approve,
        mounts: vec![],
        mcp: vec![],
    };
    let handler = |failing: bool, policy: Policy| {
        let (sink, rec) = recorder("s-rt");
        sink.set_failing(failing);
        let limits = Limits {
            timeout: Duration::from_secs(1),
            max_pending: 1,
        };
        let (crash, _) = crate::daemon::crash::CrashReporter::channel();
        let key = ActionKey::fresh().unwrap();
        let (gate, _) = queue::new("s-rt".to_owned(), key, policy, limits, rec, None, crash);
        Gated::new(gate, std::sync::Arc::clone(&exec))
    };
    let ran = || exec.ran.lock().unwrap().len();
    let ls = || -> Map<String, Value> { [("cmd".to_owned(), json!(["ls"]))].into_iter().collect() };
    let allowing = Policy {
        builtin: vec![BuiltinTool::Shell],
        shell: ShellPolicy::Allow,
        destructive_requires_approval: false,
        ..none()
    };
    let out = handler(false, allowing)
        .call(0, "shell".to_owned(), ls())
        .await;
    assert_eq!(out.unwrap().text, "ran", "control: an allowed call");
    assert_eq!(ran(), 1, "control: the executor");
    // Written: a preparation refusal and a policy refusal are answered.
    let h = handler(false, none());
    let out = h.call(0, "shell".to_owned(), Map::new()).await;
    assert_eq!(out.unwrap().text, "denied: bad-arguments");
    let out = h.call(1, "shell".to_owned(), ls()).await;
    assert_eq!(out.unwrap().text, "denied: tool_not_granted");
    // Not written: nothing is answered and nothing runs.
    let h = handler(true, none());
    assert_eq!(h.call(2, "nope".to_owned(), Map::new()).await, None);
    assert_eq!(h.call(3, "shell".to_owned(), ls()).await, None);
    assert_eq!(ran(), 1, "still exactly the control's one");
}
