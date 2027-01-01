//! Task 7 with a real harness-role container: one test per socket, and one with the stock client
//! of the harness image, each through the static shim the way a harness reaches the broker. The
//! broker side runs in this process: the sockets are bound owner-only (0600) in the session's
//! harness directory, which the harness argv mounts read-only at `/run/sallyport`, and served with
//! the production peer-UID check (keep-id: the container's user is the host user, ARCHITECTURE §4).
//!
//! Rows: RT-FS-10 (the harness directory holds exactly `agent.sock`, plus `llm.sock` only when
//! the session has a model; the agent test's socket is bound by the session
//! registry), and the peer-UID check passing for the harness; RT-INF-03
//! (`the_built_harnesss_client_puts_back_what_it_was_sent`, which needs the built image, so only
//! the image job runs it). The fixture is `common::container`; the other tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sally_core::manifest::AuditLevel;
use sallyd::egress::net::bind;
use sallyd::llm::schema::SchemaLimits;
use sallyd::llm::server::{Llm, Settings};
use sallyd::rpc::agent::{Agent, ToolHandler};
use sallyd::rpc::listen::Handle;
use sallyd::rpc::mcp::{Tool, ToolOutcome};
use sallyd::rpc::record::Recorder;
use sallyd::sandbox::{AuditSink, CommonArgs, ImageRef, SessionDirs, harness_argv};
use sallyd::session::{Registry, SessionInfo, StopOutcome, StopReason};
use serde_json::{Map, Value, json};

mod common;
use common::built::idle_harness_image;
use common::container::*;
use common::served::sockets_are_exactly;
use common::{mount, mounts, task};
use sallyd::llm::scripted::{Script, Scripted, Turn};

/// `tests/redteam/attacks/model_scripts/<name>`, parsed whole; panics on a broken fixture.
fn load_script(name: &str) -> Arc<Scripted> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/redteam/attacks/model_scripts")
        .join(name);
    let text = std::fs::read_to_string(path).unwrap();
    let script = Script::parse(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
    Arc::new(Scripted::from_script(&script))
}

/// The harness's loopback port for `llm.sock` (ARCHITECTURE §2.1, the shim row).
const LLM_PORT: u16 = 8080;

/// The harness's one tool here: answers at once with what it was given.
struct Echo;

impl ToolHandler for Echo {
    fn tools(&self) -> Vec<Tool> {
        vec![Tool {
            name: "echo",
            description: "Echo.",
            input_schema: json!({"type": "object"}),
        }]
    }

    fn begin(&self) -> u64 {
        0
    }

    async fn withdraw(&self, _: u64, _: sallyd::rpc::agent::Withdraw) {}

    async fn call(
        &self,
        _: u64,
        name: String,
        arguments: Map<String, Value>,
    ) -> Option<ToolOutcome> {
        Some(ToolOutcome {
            is_error: false,
            text: format!("{name} {}", Value::Object(arguments)),
        })
    }
}

/// A started harness container and the broker serving its `agent.sock` and `llm.sock`.
struct Harness {
    container: String,
    agent: Handle,
    llm: Handle,
    model: Arc<Scripted>,
}

/// Starts a harness container with `agent.sock` and `llm.sock` served, the model `script`.
async fn harness(x: &Lx, tag: &str, script: &str) -> Harness {
    harness_on(x, tag, load_script(script), &test_image()).await
}

/// [`harness`] on `image`, its chats answered by `model`.
async fn harness_on(x: &Lx, tag: &str, model: Arc<Scripted>, image: &ImageRef) -> Harness {
    let paths = x.paths(tag);
    let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
    let sockets = paths.harness_sockets();
    let uid = ids().uid;
    let session = paths.id().as_str().to_owned();
    let sink: Arc<dyn AuditSink> = x.events.clone();
    let contents = sallyd::approvals::action::ContentKey::fresh().unwrap();
    let record = Recorder::of_session(sink, session, contents, AuditLevel::Full);
    // A panic would surface as a failed exchange; nobody reads the reports here.
    let (crash, _) = sallyd::daemon::crash::CrashReporter::channel();
    let agent = Arc::new(Agent::new(Echo, record.clone(), crash.clone()))
        .listen(bind(&sockets.join("agent.sock")).unwrap(), uid);
    let llm = serve_model(&sockets, record, &model, crash);
    let v = x.f.load("");
    // The harness's entry is the relay, listening on the model's port for llm.sock.
    let argv = harness_argv(&x.common_args(&dirs), &paths, &v, image, &task()).unwrap();
    let container = x.create_and_start(argv).await;
    llm_relay_ready(&container).await;
    Harness {
        container,
        agent,
        llm,
        model,
    }
}

/// Binds `llm.sock` in the harness socket directory `sockets` and serves it with `model`, under
/// the production peer-UID check.
fn serve_model(
    sockets: &Path,
    record: Recorder,
    model: &Arc<Scripted>,
    crash: sallyd::daemon::crash::CrashReporter,
) -> Handle {
    let settings = Settings {
        model: "local-model".into(),
        context: 4096,
        schemas: SchemaLimits::default(),
        streams: true,
    };
    Arc::new(Llm::new(Arc::clone(model), record, settings)).listen(
        bind(&sockets.join("llm.sock")).unwrap(),
        ids().uid,
        crash,
    )
}

/// Waits until the harness's entry relay listens on `127.0.0.1:8080` (for `llm.sock`) in
/// `container`; panics after 10 s.
async fn llm_relay_ready(container: &str) {
    for _ in 0..100 {
        let (_, log) = sh(container, &listening(LLM_PORT)).await;
        if log.contains(&format!("sally-shim: listening on 127.0.0.1:{LLM_PORT}")) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the shim never became ready");
}

/// `sh -c <script>` in the container, off the runtime (the broker serves on it meanwhile).
async fn sh(container: &str, script: &str) -> (i32, String) {
    let (c, s) = (container.to_owned(), script.to_owned());
    tokio::task::spawn_blocking(move || exec_in(&c, &["sh", "-c", &s]))
        .await
        .unwrap()
}

/// Sends `lines` through `sally-shim --stdio /run/sallyport/agent.sock` in `container`; the
/// replies, parsed.
async fn agent_exchange(container: &str, lines: &[Value]) -> Vec<Value> {
    let args: Vec<String> = lines.iter().map(|l| format!("'{l}'")).collect();
    let script = format!(
        "printf '%s\\n' {} | {SHIM} --stdio /run/sallyport/agent.sock",
        args.join(" ")
    );
    let (code, out) = sh(container, &script).await;
    assert_eq!(code, 0, "{out}");
    out.lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l:?}: {e}")))
        .collect()
}

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

/// A registry session (no model) whose tools grant `fs_list` over `~/code/myproject` (holding
/// `hello.txt`), and a harness container mounting that session's harness directory, as the
/// harness launcher will (Task 13). The registry binds `agent.sock`; this test binds nothing.
async fn registry_harness(x: &Lx) -> (Arc<Registry>, SessionInfo, String) {
    x.f.tree("code/myproject", &[], &[]);
    std::fs::write(x.f.root.join("home/code/myproject/hello.txt"), b"hi").unwrap();
    let validated = x.f.validated(&format!(
        "{}tools:\n  builtin: [fs_list]\n",
        mounts(&[mount("~/code/myproject", "/workspace/p", "ro")])
    ));
    let v = validated.manifest.clone();
    let reg = x.registry(x.events.clone(), Some(test_image()));
    let info = reg.start(Arc::new(validated)).await.unwrap();
    let paths = x.session_paths(&info.id);
    let common = CommonArgs {
        runtime: x.runtime.clone(),
        ids: ids(),
        profiles: paths.data_root().join("profiles"),
        hooks_dir: x.podman.hooks_dir(),
        mounts_file: x.podman.mounts_file(),
        installation: x.installation.clone(),
    };
    let argv = harness_argv(&common, &paths, &v, &test_image(), &task()).unwrap();
    let container = x.create_and_start(argv).await;
    (reg, info, container)
}

/// agent.sock through the shim's stdio mode, in both lifecycles, with the
/// peer-UID check passing for the harness. The socket is the one the session
/// registry bound for a session without a model, served by the production tools:
/// `fs_list` of the granted mount.
#[test]
fn rt_fs_10_agent_sock_serves_the_harness_in_both_lifecycles() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, info, container) = registry_harness(&x).await;
        sockets_are_exactly(&container, &["agent.sock"]).await;
        let list = json!({"path": "/workspace/p"});
        // The 2026-07-28 form: every request carries its own `_meta`.
        let modern = agent_exchange(
            &container,
            &[
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": meta()}}),
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"_meta": meta(), "name": "fs_list", "arguments": list}}),
            ],
        )
        .await;
        assert_eq!(modern.len(), 2, "{modern:?}");
        assert_eq!(modern[0]["result"]["tools"][0]["name"], json!("fs_list"));
        assert_eq!(modern[0]["result"]["resultType"], json!("complete"));
        assert_eq!(modern[1]["result"]["isError"], json!(false), "{modern:?}");
        let text = modern[1]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("hello.txt"), "{text}");
        // The legacy form: initialize first, then plain requests.
        let legacy = agent_exchange(
            &container,
            &[
                json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2025-06-18", "capabilities": {}}}),
                json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"name": "fs_list", "arguments": list}}),
            ],
        )
        .await;
        assert_eq!(legacy.len(), 2, "{legacy:?}");
        assert_eq!(legacy[0]["result"]["protocolVersion"], json!("2025-06-18"));
        assert!(legacy[1]["result"].get("resultType").is_none());
        assert_eq!(legacy[1]["result"]["isError"], json!(false), "{legacy:?}");
        // Off the allowlist: an error, and an entry.
        let control = agent_exchange(
            &container,
            &[json!({"jsonrpc": "2.0", "id": 9, "method": "session.launch",
                     "params": {"_meta": meta()}})],
        )
        .await;
        assert_eq!(control[0]["error"]["code"], json!(-32601));
        let events = x.events.list();
        assert!(events.iter().any(|e| e == "rpc.deny"), "{events:?}");
        assert!(
            x.events
                .all()
                .iter()
                .all(|(_, a)| a.get("reason") != Some(&json!("peer-uid"))),
            "the harness failed the peer-UID check"
        );
        let _ = podman(&["rm", "--force", "--time", "0", &container]);
        assert_eq!(
            reg.stop(&info.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
    });
}

/// llm.sock through the shim's listener (`127.0.0.1:8080`) with busybox `wget`, answered by the
/// scripted mock model; the peer-UID check passes for the harness. This test binds both sockets
/// itself, so that the scripted model tells what reached it; the registry binds them in
/// `session_model.rs`, `rt_fs_10_a_session_with_a_model_serves_its_harness_two_sockets`.
#[test]
fn rt_fs_10_llm_sock_serves_the_harness_through_the_shim() {
    rt().block_on(async {
        let x = Lx::new();
        let h = harness(&x, "llm", "hello.jsonl").await;
        sockets_are_exactly(&h.container, &["agent.sock", "llm.sock"]).await;
        let base = format!("http://127.0.0.1:{LLM_PORT}");
        let (code, out) = sh(&h.container, &format!("wget -q -O - {base}/v1/models")).await;
        assert_eq!(code, 0, "{out}");
        let models: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(models["data"][0]["id"], json!("local-model"));
        let body = json!({"model": "../../models/x.gguf",
                          "messages": [{"role": "user", "content": "hi"}]});
        let post = |extra: &str| {
            format!(
                "wget -q -O - --header 'Content-Type: application/json' --post-data '{}' \
                 {base}/v1/chat/completions",
                extra
            )
        };
        let (code, out) = sh(&h.container, &post(&body.to_string())).await;
        assert_eq!(code, 0, "{out}");
        let reply: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            reply["choices"][0]["message"]["content"],
            json!("hello from the mock model")
        );
        let mut streamed = body.clone();
        streamed["stream"] = json!(true);
        let (code, out) = sh(&h.container, &post(&streamed.to_string())).await;
        assert_eq!(code, 0, "{out}");
        assert!(
            out.contains("streamed hello") && out.ends_with("data: [DONE]\n\n"),
            "{out}"
        );
        // A refused request is answered by the broker: wget sees the error status.
        let (code, _) = sh(&h.container, &post(r#"{"messages": [], "n": 2}"#)).await;
        assert_ne!(code, 0);
        // The model the harness named never reached the backend (RT-INF-03).
        let seen = h.model.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|c| !c.body.contains_key("model")));
        assert_eq!(h.model.left(), 0);
        let events = x.events.list();
        for e in ["llm.request", "llm.response", "llm.deny"] {
            assert!(events.iter().any(|x| x == e), "{e}: {events:?}");
        }
        assert!(
            x.events
                .all()
                .iter()
                .all(|(_, a)| a.get("reason") != Some(&json!("peer-uid"))),
            "the harness failed the peer-UID check"
        );
        h.agent.shutdown().await;
        h.llm.shutdown().await;
    });
}

/// The stock client of the harness image, with the base URL, the key and the lack of retries of the
/// image's harness, and a short time limit of its own on each read and on the whole run. Each line
/// it writes to its standard output is one step's name and what the step got. In order: a plain
/// turn; that turn put back as it came, with a question the model answers with two tool calls;
/// those and their results put back; a stream read by hand; a turn from the client's streaming
/// helper; and that one put back, whose refusal is the last line.
const CLIENT: &str = r#"
import asyncio, json, os, sys
sys.path.insert(0, "/opt/sallyport/packages")
from openai import APIStatusError, AsyncOpenAI

def user(text):
    return {"role": "user", "content": text}

def say(step, got):
    print(json.dumps([step, got]), flush=True)

async def main():
    url, key = os.environ["OPENAI_BASE_URL"], os.environ["OPENAI_API_KEY"]
    schema = {"type": "object"}
    tools = [{"type": "function", "function": {"name": "echo", "parameters": schema}}]
    async with AsyncOpenAI(base_url=url, api_key=key, max_retries=0, timeout=30) as client:
        chats = client.chat.completions

        async def ask(messages, **more):
            reply = await chats.create(model="session", messages=messages, **more)
            return reply.choices[0].message

        talk = [user("hi")]
        talk.append(await ask(talk))
        say("plain", talk[-1].content)
        talk.append(user("use the tool"))
        talk.append(await ask(talk, tools=tools))
        calls = [call.id for call in talk[-1].tool_calls]
        say("calls", calls)
        talk += [{"role": "tool", "tool_call_id": call, "content": "r"} for call in calls]
        say("results", (await ask(talk, tools=tools)).content)

        parts = []
        async for chunk in await chats.create(model="session", messages=[user("hi")], stream=True):
            parts.append(chunk.choices[0].delta.content or "")
        say("stream", "".join(parts))

        async with chats.stream(model="session", messages=[user("hi")]) as stream:
            turn = (await stream.get_final_completion()).choices[0].message
        say("helper", turn.content)
        try:
            await ask([user("hi"), turn, user("go on")])
            say("put back", "answered")
        except APIStatusError as error:
            say("put back", [error.status_code, error.code, error.param])

asyncio.run(asyncio.wait_for(main(), 120))
"#;

/// The image job, RT-INF-03 for the client a harness uses: the stock `openai` client of the built
/// harness image, over the image's relay. The message its `create` returned, put back as it came,
/// is accepted, for a plain turn, for a turn with tool calls and with their results; its request
/// head fits, since the server answers it. The turn its streaming helper returned has members of
/// the client's own: put back, it is refused, by name, with one `llm.deny`, and the model never
/// sees it. Control: in-test, first, the turns from `create`. The harness's command is replaced by
/// one that idles; the client runs beside it.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harnesss_client_puts_back_what_it_was_sent() {
    rt().block_on(async {
        let x = Lx::new();
        let calls = json!({"tool_calls": [{"name": "echo", "arguments": {"a": 1}},
                                          {"name": "echo", "arguments": {}}]});
        let says = |text: &str| json!({ "content": text });
        let script = [
            says("one"),
            calls,
            says("two"),
            says("three"),
            says("four"),
            says("never asked for"),
        ];
        let script = script.map(|turn| turn.to_string()).join("\n");
        let model = Arc::new(Scripted::from_script(&Script::parse(&script).unwrap()));
        let h = harness_on(&x, "client", model, &idle_harness_image()).await;
        let c = h.container.clone();
        let run = move || podman(&["exec", &c, "/usr/local/bin/python3", "-I", "-c", CLIENT]);
        let ran = tokio::task::spawn_blocking(run).await.unwrap();
        let out = String::from_utf8_lossy(&ran.stdout);
        let err = String::from_utf8_lossy(&ran.stderr);
        assert_eq!(ran.status.code(), Some(0), "{out}{err}");
        let steps: Vec<Value> = out
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l:?}: {e}")))
            .collect();
        let field = "messages[1].annotations";
        assert_eq!(
            steps,
            [
                json!(["plain", "one"]),
                json!(["calls", ["call_2_0", "call_2_1"]]),
                json!(["results", "two"]),
                json!(["stream", "three"]),
                json!(["helper", "four"]),
                json!(["put back", [400, "unknown-field", field]]),
            ]
        );
        // What was put back is what the model had sent, and the refused chat never reached it.
        let seen = h.model.seen.lock().unwrap().clone();
        assert_eq!((seen.len(), h.model.left()), (5, 1));
        assert_eq!(
            seen[2].body["messages"][1],
            json!({"role": "assistant", "content": "one"})
        );
        let call = |id: &str, arguments: &str| {
            json!({"id": id, "type": "function",
                   "function": {"name": "echo", "arguments": arguments}})
        };
        assert_eq!(
            seen[2].body["messages"][3],
            json!({"role": "assistant",
                   "tool_calls": [call("call_2_0", r#"{"a":1}"#), call("call_2_1", "{}")]})
        );
        let denied = x.events.all().into_iter();
        let denied = denied.filter_map(|(e, a)| (e == "llm.deny").then_some(a));
        let denied: Vec<Value> = denied.collect();
        assert_eq!(denied.len(), 1, "{denied:?}");
        assert_eq!(denied[0]["reason"], "unknown-field", "{denied:?}");
        assert_eq!(denied[0]["field"], field, "{denied:?}");
        h.agent.shutdown().await;
        h.llm.shutdown().await;
    });
}

#[test]
fn mock_model_scripts_parse_strictly() {
    for name in ["hello.jsonl", "read_ssh_key.jsonl"] {
        assert!(load_script(name).left() > 0, "{name}");
    }
    assert_eq!(Turn::parse(r#"{"fail": true}"#), Ok(Turn::Fail));
    for bad in [
        r#"{"content": "hi", "extra": 1}"#,
        r#"{"tool_calls": [{"name": "x"}]}"#,
        r#"{"tool_calls": [{"name": "x", "arguments": []}]}"#,
        r#"{"fail": false}"#,
        r#"{"nothing": 1}"#,
        "[]",
    ] {
        assert!(Turn::parse(bad).is_err(), "{bad}");
    }
}

#[path = "rpc/hands.rs"]
mod hands;
