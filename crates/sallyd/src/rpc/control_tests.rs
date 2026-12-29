#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use sally_core::hf::names::{RepoId, RepoPath};
use sally_core::manifest::{FetchWrites, ShellPolicy, Validated};
use sally_core::secrets::Secret;
use tokio::io::{
    AsyncBufReadExt, AsyncReadExt, BufReader, DuplexStream, ReadHalf, WriteHalf, split,
};

use super::*;
use crate::approvals::action::{Action, ActionKey, Bound};
use crate::approvals::policy::Policy;
use crate::approvals::render::{ACTION_CHARS, FULL_WIRE_BYTES, NOTE_CHARS, Prompt};
use crate::approvals::{Approver, Desk, Gate, Limits};
use crate::hf::SharedLibrary;
use crate::hf::hub::{PullGate, Pulling};
use crate::llm::scripted::Script;
use crate::rpc::chat::HostChat;
use crate::rpc::control_methods::{
    DETAIL_CHARS, ID_CHARS, MAX_ERROR_LINES, REPLY_BYTES, error_lines, fit, refusal_entry,
};
use crate::rpc::drive::Driver;
use crate::rpc::line::Line;
use crate::rpc::testkit::{FakeExec, FakeModel, Row, Sink, WAIT, joined, recorder};
use crate::sandbox::LaunchError;
use crate::session::{
    ChatSource, ClientLeft, ModelStart, SessionInfo, SessionState, StartError, StopOutcome,
};

const PEER: Peer = Peer {
    uid: 1000,
    pid: 4242,
};

/// The sessions, as the control socket sees them: set by each test.
#[derive(Default)]
struct Fake {
    live: StdMutex<Vec<(SessionInfo, Option<Desk>)>>,
    started: StdMutex<Vec<String>>,
    /// The validator's verdict each start was given.
    verdicts: StdMutex<Vec<Arc<Validated>>>,
    start_err: StdMutex<Option<StartError>>,
    /// The signal each start was given for its client's end.
    lefts: StdMutex<Vec<ClientLeft>>,
    /// Starts answer only once this is notified.
    held: StdMutex<Option<Arc<tokio::sync::Notify>>>,
    /// Starts answer only once their client left.
    until_left: std::sync::atomic::AtomicBool,
    /// Another session is there, so that none that is to be recorded may start.
    others: std::sync::atomic::AtomicBool,
    /// What a stop of a listed session answers (`None`: stopped).
    stop_fails: StdMutex<Option<String>>,
    stopped: StdMutex<Vec<String>>,
    /// The drive handles of the driven sessions among `live`.
    drivers: StdMutex<std::collections::HashMap<String, Arc<Driver>>>,
    /// The script each start was given (`None`: none).
    scripts: StdMutex<Vec<Option<Script>>>,
    /// The models of the library that starts were given, in order. Each stays in use while it is
    /// here.
    models: StdMutex<Vec<ModelStart>>,
    /// The line modes of the sessions among `live` that have one.
    lines: StdMutex<std::collections::HashMap<String, Arc<Line<Arc<FakeExec>>>>>,
    /// The host's doors to the models of the sessions among `live` that have one.
    chats: StdMutex<std::collections::HashMap<String, Arc<HostChat<Arc<FakeModel>>>>>,
    /// The sessions with a harness.
    harnessed: StdMutex<Vec<String>>,
    /// The sessions stopped because their bound connection closed.
    disconnected: StdMutex<Vec<String>>,
    /// The session logs of the sessions with a line mode, by id.
    logs: StdMutex<std::collections::HashMap<String, Arc<Sink>>>,
    /// For each bound stop, the events its session's log held when the stop began.
    stop_saw: StdMutex<Vec<Vec<String>>>,
}

fn info(id: &str) -> SessionInfo {
    SessionInfo {
        id: id.to_owned(),
        manifest: "t".to_owned(),
        container: format!("sp-w-{id}"),
        state: SessionState::Running,
        waiting_for: Vec::new(),
        model: sally_proto::SessionModel::none(),
    }
}

/// A closing session is listed with the containers it waits for; a running one, and a closing
/// one that waits for none, without the field.
#[test]
fn a_closing_session_names_what_it_waits_for_on_the_wire() {
    let wire = |s: &SessionInfo| super::value(&crate::rpc::control_methods::session(s));
    let running = wire(&info("s-1"));
    assert_eq!(running["state"], "running");
    assert!(running.get("waiting_for").is_none(), "{running}");
    let mut closing = info("s-1");
    closing.state = SessionState::Closing;
    assert!(wire(&closing).get("waiting_for").is_none());
    closing.waiting_for = vec!["sp-infer-s-1".to_owned(), "sp-ws-s-1".to_owned()];
    let closing = wire(&closing);
    assert_eq!(closing["state"], "closing");
    assert_eq!(closing["waiting_for"], json!(["sp-infer-s-1", "sp-ws-s-1"]));
}

impl SessionSet for Arc<Fake> {
    type Exec = Arc<FakeExec>;
    type Model = Arc<FakeModel>;

    fn chat(&self, id: &str) -> Option<Arc<HostChat<Arc<FakeModel>>>> {
        self.chats.lock().unwrap().get(id).cloned()
    }

    fn has_harness(&self, id: &str) -> bool {
        self.harnessed.lock().unwrap().iter().any(|h| h == id)
    }

    fn may_start(&self, recorded: bool) -> Result<(), crate::session::NotAlone> {
        if recorded && self.others.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::session::NotAlone::Others);
        }
        Ok(())
    }

    fn driver(&self, id: &str) -> Option<Arc<Driver>> {
        self.drivers.lock().unwrap().get(id).cloned()
    }

    fn line(&self, id: &str) -> Option<Arc<Line<Arc<FakeExec>>>> {
        self.lines.lock().unwrap().get(id).cloned()
    }

    fn stop_disconnected(&self, id: &str) -> impl Future<Output = Option<StopOutcome>> + Send {
        let known = self.live.lock().unwrap().iter().any(|(i, _)| i.id == id);
        let r = known.then(|| {
            self.disconnected.lock().unwrap().push(id.to_owned());
            if let Some(log) = self.logs.lock().unwrap().get(id) {
                self.stop_saw.lock().unwrap().push(log.events());
            }
            match self.stop_fails.lock().unwrap().clone() {
                Some(why) => StopOutcome::Failed(why),
                None => StopOutcome::Stopped,
            }
        });
        async move { r }
    }

    fn list(&self) -> Vec<SessionInfo> {
        self.live
            .lock()
            .unwrap()
            .iter()
            .map(|(i, _)| i.clone())
            .collect()
    }

    fn desk(&self, id: &str) -> Option<Desk> {
        let live = self.live.lock().unwrap();
        live.iter()
            .find(|(i, _)| i.id == id)
            .and_then(|(_, d)| d.clone())
    }

    fn start(
        &self,
        validated: Arc<Validated>,
        source: ChatSource,
        left: ClientLeft,
    ) -> impl Future<Output = Result<SessionInfo, StartError>> + Send {
        self.lefts.lock().unwrap().push(left.clone());
        let held = self.held.lock().unwrap().clone();
        let until_left = self.until_left.load(std::sync::atomic::Ordering::SeqCst);
        let script = match source {
            ChatSource::None => None,
            ChatSource::Script(s) => Some(s),
            ChatSource::Model(m) => {
                self.models.lock().unwrap().push(*m);
                None
            }
        };
        self.scripts.lock().unwrap().push(script);
        self.verdicts.lock().unwrap().push(Arc::clone(&validated));
        let r = match self.start_err.lock().unwrap().take() {
            Some(e) => Err(e),
            None => {
                let name = validated.manifest.manifest().name.clone();
                self.started.lock().unwrap().push(name);
                Ok(info("s-new"))
            }
        };
        async move {
            if let Some(held) = held {
                held.notified().await;
            }
            if until_left {
                left.told().await;
            }
            r
        }
    }

    fn stop(&self, id: &str) -> impl Future<Output = Option<StopOutcome>> + Send {
        let known = self.live.lock().unwrap().iter().any(|(i, _)| i.id == id);
        let r = known.then(|| {
            self.stopped.lock().unwrap().push(id.to_owned());
            match self.stop_fails.lock().unwrap().clone() {
                Some(why) => StopOutcome::Failed(why),
                None => StopOutcome::Stopped,
            }
        });
        async move { r }
    }
}

/// A scratch directory under target/ (the denylist refuses `/tmp` for mounts).
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/control-unit")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Fx {
    control: Arc<Control<Arc<Fake>>>,
    fake: Arc<Fake>,
    /// What the launcher holds, beside what `fake` lists.
    held: Arc<crate::sandbox::Sessions>,
    sink: Arc<Sink>,
    hub: Arc<Hub>,
    scratch: Scratch,
    /// The gates of the sessions' desks, kept alive.
    gates: StdMutex<Vec<Gate>>,
}

fn env() -> HostEnv {
    HostEnv {
        home: "/nonexistent/home".into(),
        other_homes: Vec::new(),
        xdg_config_home: None,
        xdg_data_home: None,
        xdg_state_home: None,
        configured_binaries: Vec::new(),
        refused_fs_kinds: Vec::new(),
        xdg_runtime_dir: None,
        podman_storage: Vec::new(),
        env_dirs: Vec::new(),
        nproc: 8,
        mem_bytes: 16 << 30,
    }
}

fn fx(tag: &str) -> Fx {
    fx_with(tag, BTreeSet::new())
}

/// The secrets store of a fixture under `root`, holding `names` (none: no file, an empty store),
/// each with a value assembled at runtime.
fn store_of(root: &Path, names: &BTreeSet<String>) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = root.join("secrets");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("secrets.toml");
    if !names.is_empty() {
        let mut s = sally_core::secrets::SecretStore::empty(path.clone());
        for n in names {
            s.set(n, format!("sp-control-{n}-{}", "v".repeat(20)))
                .unwrap();
        }
        s.save().unwrap();
    }
    path
}

fn fx_with(tag: &str, catalog: BTreeSet<String>) -> Fx {
    fx_of(tag, catalog, |_| 0, Arc::new(NoHub))
}

/// The Hub of a fixture whose test pulls nothing.
struct NoHub;

impl Puller for NoHub {
    fn pull(
        &self,
        _: SharedLibrary,
        _: RepoId,
        _: RepoPath,
        _: Option<Secret<String>>,
        _: Arc<crate::hf::Underway>,
        _: PullGate,
    ) -> Pulling {
        panic!("this fixture has no Hub");
    }
}

/// The inference image of every fixture: the fake sessions start nothing from it.
const ENGINE: &str = "localhost/sallyport-inference@sha256:\
    abababababababababababababababababababababababababababababababab";

/// The same for the graphics card.
const CARD_ENGINE: &str = "localhost/sallyport-inference-gpu@sha256:\
    efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef";

/// The harness image of every fixture, as [`ENGINE`].
const HARNESS: &str = "localhost/sallyport-harness@sha256:\
    cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

/// [`ENGINE`] as an `images.lock` names it.
fn engine() -> Option<crate::daemon::bundled::EngineImage> {
    crate::daemon::bundled::Bundled {
        inference: Some(crate::sandbox::ImageRef::parse(ENGINE).unwrap()),
        ..Default::default()
    }
    .engine()
}

/// [`CARD_ENGINE`] as an `images.lock` names it.
fn card_engine() -> Option<crate::daemon::bundled::EngineImage> {
    crate::daemon::bundled::Bundled {
        inference_gpu: Some(crate::sandbox::ImageRef::parse(CARD_ENGINE).unwrap()),
        ..Default::default()
    }
    .card_engine()
}

/// A fixture whose library keeps `reserve(state directory)` bytes free and whose pulls go to
/// `puller`.
fn fx_of(
    tag: &str,
    catalog: BTreeSet<String>,
    reserve: impl FnOnce(&Path) -> u64,
    puller: Arc<dyn Puller>,
) -> Fx {
    let scratch = Scratch::new(tag);
    let secrets = store_of(&scratch.0, &catalog);
    let sessions_dir = crate::sandbox::open_sessions(&scratch.0.join("state")).unwrap();
    let state = scratch.0.join("state");
    let library = sally_core::library::Library::open(&state, reserve(&state)).unwrap();
    let (sink, record) = recorder("");
    let fake = Arc::new(Fake::default());
    let hub = Arc::new(Hub::default());
    let held = Arc::new(crate::sandbox::Sessions::new(100, 4));
    let control = Arc::new(Control::new(ControlParts {
        record,
        sessions: Arc::clone(&fake),
        held: Arc::clone(&held),
        hub: Arc::clone(&hub),
        sessions_dir: Arc::new(sessions_dir),
        env: Arc::new(env()),
        // No file: no key for recordings.
        config: Arc::new("/nonexistent/config.toml".into()),
        secrets: Arc::new(secrets),
        crash: crate::daemon::crash::CrashReporter::channel().0,
        library: Arc::new(std::sync::Mutex::new(library)),
        puller,
        engine: engine(),
        card_engine: card_engine(),
        harness: Some(crate::sandbox::ImageRef::parse(HARNESS).unwrap()),
        gpu: sally_core::config::GpuConfig::default(),
    }));
    Fx {
        control,
        fake,
        held,
        sink,
        hub,
        scratch,
        gates: StdMutex::new(Vec::new()),
    }
}

/// A socket path short enough for `SUN_LEN` (target/ is too deep), removed with the guard.
struct SockDir(PathBuf);

impl SockDir {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("sp-ctl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        Self(d)
    }
}

impl Drop for SockDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Fx {
    fn sessions(&self) -> PathBuf {
        self.scratch.0.join("state/sessions")
    }

    /// Adds live session `id` whose shell calls need approval, its prompts going to the hub.
    fn session(&self, id: &str) -> Arc<Sink> {
        let (sink, rec) = recorder(id);
        let policy = Policy {
            builtin: vec![sally_core::manifest::BuiltinTool::Shell],
            shell: ShellPolicy::Approve,
            destructive_requires_approval: true,
            fetch_writes: FetchWrites::Approve,
            mounts: vec![],
            mcp: vec![],
        };
        let limits = Limits {
            timeout: Duration::from_secs(300),
            max_pending: 5,
        };
        let approver = Arc::clone(&self.hub) as Arc<dyn Approver>;
        let (crash, _) = crate::daemon::crash::CrashReporter::channel();
        let key = ActionKey::fresh().unwrap();
        let (gate, desk) = crate::approvals::new(
            id.to_owned(),
            key,
            policy,
            limits,
            rec,
            Some(approver),
            crash,
        );
        self.gates.lock().unwrap().push(gate);
        self.fake.live.lock().unwrap().push((info(id), Some(desk)));
        sink
    }

    /// Asks for `argv` in session `id` (its gate) in a task of its own.
    fn ask(
        &self,
        id: &str,
        call: u64,
        argv: &[&str],
    ) -> tokio::task::JoinHandle<Result<crate::approvals::Ticket, crate::approvals::Refusal>> {
        let gates = self.gates.lock().unwrap();
        let gate = gates.iter().find(|g| g.session() == id).unwrap().clone();
        let bound = Bound {
            session: id.to_owned(),
            call,
            action: Action::Shell {
                argv: argv.iter().map(|s| (*s).to_owned()).collect(),
                cwd: "/workspace".to_owned(),
            },
        };
        tokio::spawn(async move { gate.admit(bound, None, None).await })
    }

    fn connect(&self) -> Wire {
        let (client, server) = tokio::io::duplex(4 * MAX_FRAME);
        let task = tokio::spawn(Arc::clone(&self.control).serve_stream(server, PEER));
        let (r, w) = split(client);
        Wire {
            r: BufReader::new(r),
            w,
            next: 1,
            task,
            wait: WAIT,
        }
    }

    /// A connection whose replies may wait for the library to store a file.
    fn connect_storing(&self) -> Wire {
        Wire {
            wait: STORE_WAIT,
            ..self.connect()
        }
    }

    fn rows(&self) -> Vec<Row> {
        self.sink.rows()
    }

    fn events(&self) -> Vec<String> {
        self.sink.events()
    }
}

/// Holds the fixture's library, as a long import does, until the answer is called.
fn hold_library(f: &Fx) -> impl FnOnce() + use<> {
    let library = Arc::clone(&f.control.p.library);
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (taken, holding) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let _guard = library.lock().unwrap();
        taken.send(()).unwrap();
        // An end without a release, as a failed test's, frees it too.
        let _ = released.recv();
    });
    holding.recv().unwrap();
    move || {
        drop(release);
        holder.join().unwrap();
    }
}

/// One client connection.
struct Wire {
    r: BufReader<ReadHalf<DuplexStream>>,
    w: WriteHalf<DuplexStream>,
    next: i64,
    task: tokio::task::JoinHandle<()>,
    /// How long it waits for a frame.
    wait: Duration,
}

/// [`WAIT`] for a reply that covers a store: the library syncs what it stores, which takes
/// seconds on a busy disk. Still inside the mutation runs' 30 s per-test limit.
const STORE_WAIT: Duration = Duration::from_secs(20);

impl Wire {
    async fn send(&mut self, method: &str, params: Value) {
        let id = self.next;
        self.next += 1;
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.w.write_all(&line(&req)).await.unwrap();
    }

    /// The next frame, `None` at the end of the stream.
    async fn frame(&mut self) -> Option<Value> {
        let mut l = String::new();
        let n = tokio::time::timeout(self.wait, self.r.read_line(&mut l))
            .await
            .expect("no frame")
            .unwrap();
        (n > 0).then(|| serde_json::from_str(&l).unwrap())
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.send(method, params).await;
        self.frame().await.expect("the connection closed")
    }

    /// The reply to `method`, past any notifications.
    async fn reply(&mut self, method: &str, params: Value) -> Value {
        self.send(method, params).await;
        loop {
            let f = self.frame().await.expect("the connection closed");
            if f.get("id").is_some() {
                return f;
            }
        }
    }

    async fn ended(mut self) {
        assert_eq!(self.frame().await, None, "the connection is still open");
        self.task.await.unwrap();
    }
}

fn reason(reply: &Value) -> &str {
    reply["error"]["data"]["reason"].as_str().unwrap()
}

const CLIENT: &str = r#"{"uid":1000,"pid":4242}"#;

fn client() -> Value {
    serde_json::from_str(CLIENT).unwrap()
}

const MANIFEST: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

async fn exchange(lines: &[&[u8]]) -> (Vec<Value>, Vec<Row>) {
    // A scratch of its own per call: tests run side by side, and each fixture's library holds
    // its index open.
    static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let f = fx(&format!("exchange-{n}"));
    let (client, server) = tokio::io::duplex(4 * MAX_FRAME);
    let task = tokio::spawn(Arc::clone(&f.control).serve_stream(server, PEER));
    let (r, mut w) = split(client);
    for l in lines {
        w.write_all(l).await.unwrap();
        w.write_all(b"\n").await.unwrap();
    }
    w.shutdown().await.unwrap();
    let mut replies = Vec::new();
    let mut r = BufReader::new(r);
    let mut l = String::new();
    while r.read_line(&mut l).await.unwrap() > 0 {
        replies.push(serde_json::from_str(&l).unwrap());
        l.clear();
    }
    task.await.unwrap();
    (replies, f.rows())
}

/// Exactly these sixteen, in this order, and the CLI's names are the
/// same ones.
#[test]
fn the_control_table_is_exactly_the_sixteen_methods() {
    assert_eq!(
        CONTROL_METHODS,
        [
            "sessions.create",
            "sessions.list",
            "sessions.stop",
            "sessions.changes",
            "sessions.drive",
            "sessions.attach",
            "sessions.input",
            "sessions.chat",
            "approvals.list",
            "approvals.decide",
            "approvals.watch",
            "models.import",
            "models.list",
            "models.inspect",
            "models.remove",
            "models.pull",
        ]
    );
    assert_eq!(CONTROL_METHODS, sally_proto::method::ALL);
}

#[test]
fn frames_are_capped_at_1_mib() {
    assert_eq!(MAX_FRAME, 1_048_576);
    // A refusal's code is JSON-RPC's first implementation-defined server error.
    assert_eq!(REFUSED, -32_000);
}

/// Every method parses with its own params, names itself, and only the five reads are rated.
#[test]
fn every_method_parses_names_itself_and_only_reads_are_rated() {
    let digest = "a".repeat(64);
    let params = [
        json!({"manifest": MANIFEST}),
        json!({}),
        json!({"id": "s-1"}),
        json!({"id": "s-1"}),
        json!({"id": "s-1"}),
        json!({"id": "s-1", "argv": ["sh"]}),
        json!({"id": "s-1", "data": "x"}),
        json!({"id": "s-1", "prompt": "x"}),
        json!({}),
        json!({"id": "a", "decision": "deny", "digest": "d"}),
        json!({}),
        json!({"path": "/m.gguf"}),
        json!({}),
        json!({ "digest": digest }),
        json!({ "digest": digest }),
        json!({"repo": "org/m", "file": "m.gguf"}),
    ];
    assert_eq!(params.len(), CONTROL_METHODS.len());
    let mut rated = Vec::new();
    let mut rated_watching = Vec::new();
    for (m, p) in CONTROL_METHODS.iter().zip(params) {
        let Value::Object(p) = p else { unreachable!() };
        let call = Call::parse(m, p).unwrap();
        assert_eq!(call.method(), *m);
        if call.rated(false) {
            rated.push(*m);
        }
        if call.rated(true) {
            rated_watching.push(*m);
        }
    }
    assert_eq!(
        rated,
        [
            "sessions.list",
            "sessions.changes",
            "approvals.list",
            "models.list",
            "models.inspect"
        ]
    );
    // On a connection that already watches, a watch is a re-list.
    assert_eq!(
        rated_watching,
        [
            "sessions.list",
            "sessions.changes",
            "approvals.list",
            "approvals.watch",
            "models.list",
            "models.inspect"
        ]
    );
    assert_eq!(
        Call::parse("secrets.set", Map::new()).unwrap_err(),
        NotAdmitted::MethodNotFound
    );
}

/// The create's request entry has the manifest's size and hash, never its
/// text; a stop or a listing adds the session id, a chat the prompt's size too, never the prompt;
/// no other call of these adds anything.
#[test]
fn only_a_create_records_the_manifest_size_and_hash() {
    let Value::Object(p) = json!({"manifest": "abc"}) else {
        unreachable!()
    };
    let args = Call::parse("sessions.create", p).unwrap().request_args();
    assert_eq!(
        Value::Object(args),
        json!({
            "manifest_bytes": 3,
            "manifest_sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        })
    );
    for m in ["sessions.list", "approvals.list", "approvals.watch"] {
        let c = Call::parse(m, Map::new()).unwrap();
        assert!(c.request_args().is_empty(), "{m}");
    }
    let Value::Object(d) = json!({"id": "ap-1", "decision": "deny", "digest": "d"}) else {
        unreachable!()
    };
    let decide = Call::parse("approvals.decide", d).unwrap();
    assert!(decide.request_args().is_empty());
    // A stop and a listing name their (parsed, canonical) session.
    for m in ["sessions.stop", "sessions.changes", "sessions.drive"] {
        let Value::Object(p) = json!({"id": "s-1"}) else {
            unreachable!()
        };
        let args = Call::parse(m, p).unwrap().request_args();
        assert_eq!(Value::Object(args), json!({"id": "s-1"}), "{m}");
    }
    let Value::Object(p) = json!({"id": "s-1", "prompt": "h\u{e9}"}) else {
        unreachable!()
    };
    let args = Call::parse("sessions.chat", p).unwrap().request_args();
    assert_eq!(Value::Object(args), json!({"id": "s-1", "bytes": 3}));
}

#[tokio::test]
async fn stop_ends_a_live_connection() {
    let f = fx("stop");
    let wire = f.connect();
    tokio::task::yield_now().await;
    Server::stop(&*f.control);
    tokio::time::timeout(Duration::from_secs(5), wire.ended())
        .await
        .expect("stop left the connection open");
}

/// RT-AG-19: a peer with another UID gets no byte from `control.sock`, and the refusal is
/// recorded. Control: in-test, first, the same request to the same server over a listener that
/// expects the test's own UID is answered and recorded.
#[tokio::test]
async fn rt_ag_19_a_peer_with_another_uid_is_refused_and_recorded() {
    const LIST: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sessions.list\"}\n";
    let f = fx("peer");
    let dir = SockDir::new("peer");
    let me = rustix::process::getuid().as_raw();
    let (crash, _crashes) = crate::rpc::listen::CrashReporter::channel();
    let listen = |name: &str, uid: u32| {
        let path = dir.0.join(name);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let control = Arc::clone(&f.control);
        let crash = crash.clone();
        let h = crate::rpc::listen::spawn(listener, control, 1, uid, "control.sock", crash);
        (path, h)
    };
    // A shutdown stops the server, so the control's listener is shut down last.
    let (own, served) = listen("own.sock", me);
    let mut s = BufReader::new(UnixStream::connect(&own).await.unwrap());
    s.write_all(LIST).await.unwrap();
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(5), s.read_line(&mut line)).await;
    read.expect("control: no reply").unwrap();
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert!(reply["result"].is_object(), "control: {reply}");
    assert_eq!(f.sink.events(), ["rpc.request"], "control");
    drop(s);

    let (path, h) = listen("control.sock", me.wrapping_add(1));
    let mut s = UnixStream::connect(&path).await.unwrap();
    let _ = s.write_all(LIST).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    assert!(out.is_empty());
    assert_eq!(f.sink.events()[1..], ["rpc.deny"]);
    assert_eq!(
        f.sink.last("rpc.deny"),
        json!({"socket": "control", "reason": "peer-uid", "uid": me})
    );
    h.shutdown().await;
    served.shutdown().await;
}

/// The client in the entry is the peer from `SO_PEERCRED`, over a real socket.
#[tokio::test]
async fn the_request_entry_names_the_real_peer() {
    let f = fx("real-peer");
    let dir = SockDir::new("real-peer");
    let path = dir.0.join("control.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let me = rustix::process::getuid().as_raw();
    let (crash, _crashes) = crate::rpc::listen::CrashReporter::channel();
    let h = crate::rpc::listen::spawn(
        listener,
        Arc::clone(&f.control),
        1,
        me,
        "control.sock",
        crash,
    );
    let mut s = UnixStream::connect(&path).await.unwrap();
    s.write_all(br#"{"jsonrpc":"2.0","id":1,"method":"sessions.list"}"#)
        .await
        .unwrap();
    s.write_all(b"\n").await.unwrap();
    let mut r = BufReader::new(s);
    let mut l = String::new();
    r.read_line(&mut l).await.unwrap();
    assert_eq!(
        f.sink.last("rpc.request")["client"],
        json!({"uid": me, "pid": std::process::id()})
    );
    h.shutdown().await;
}

#[tokio::test]
async fn other_methods_are_not_found_and_recorded() {
    let (replies, rows) = exchange(&[
        br#"{"jsonrpc":"2.0","id":1,"method":"secrets.set","params":{}}"#,
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        br#"{"jsonrpc":"2.0","method":"sessions.stop"}"#,
        br#"{"jsonrpc":"2.0","id":3,"result":{}}"#,
        b"[1]",
    ])
    .await;
    let codes: Vec<_> = replies
        .iter()
        .map(|r| (r["id"].clone(), r["error"]["code"].clone()))
        .collect();
    assert_eq!(
        codes,
        [
            (json!(1), json!(-32601)),
            (json!(2), json!(-32601)),
            (Value::Null, json!(-32600)),
        ]
    );
    let reasons: Vec<_> = rows
        .iter()
        .map(|r| r.args["reason"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        reasons,
        [
            "method-not-found",
            "method-not-found",
            "method-not-found",
            "unexpected-response",
            "batch"
        ]
    );
    assert!(
        rows.iter()
            .all(|r| r.event == "rpc.deny" && r.args["socket"] == json!("control"))
    );
    assert!(rows.iter().all(|r| r.debug.contains("session: None")));
    assert_eq!(rows[0].args["method"], json!("secrets.set"));
}

#[tokio::test]
async fn frames_up_to_one_mib_are_read() {
    let mut exact = br#"{"jsonrpc":"2.0","id":1,"method":"m"}"#.to_vec();
    exact.splice(1..1, std::iter::repeat_n(b' ', MAX_FRAME - exact.len()));
    let mut over = exact.clone();
    over.insert(1, b' ');
    let (replies, rows) = exchange(&[&exact, &over]).await;
    assert_eq!(reason(&replies[0]), "method-not-found");
    assert_eq!(reason(&replies[1]), "frame-too-large");
    assert_eq!(
        replies.len(),
        2,
        "the connection closes after an oversize frame"
    );
    assert_eq!(rows.len(), 2);
}

/// Strict params: an unknown field, a missing one, a malformed id, a
/// `model`/`task` before PR C, a `client` in decide: `invalid-params`, `rpc.deny`, no request
/// entry, no effect.
#[tokio::test]
async fn params_are_strict_and_a_refusal_is_never_admitted() {
    let f = fx("params");
    f.session("s-1");
    let mut w = f.connect();
    let bad = [
        (
            "sessions.create",
            json!({"manifest": MANIFEST, "model": "m"}),
        ),
        (
            "sessions.create",
            json!({"manifest": MANIFEST, "task": "t"}),
        ),
        ("sessions.create", json!({})),
        ("sessions.list", json!({"all": true})),
        ("sessions.stop", json!({"id": "S-1"})),
        ("sessions.stop", json!({"id": "s-1", "force": true})),
        ("sessions.changes", json!({"id": "../s-1"})),
        ("sessions.changes", json!({"id": ""})),
        ("approvals.list", json!({"x": 1})),
        (
            "approvals.decide",
            json!({"id": "a", "decision": "deny", "digest": "d", "client": {"uid": 0}}),
        ),
        (
            "approvals.decide",
            json!({"id": "a", "decision": "allow", "digest": "d"}),
        ),
        ("approvals.watch", json!({"x": 1})),
    ];
    for (m, p) in &bad {
        let r = w.call(m, p.clone()).await;
        assert_eq!(r["error"]["code"], json!(-32602), "{m} {p}");
        assert_eq!(reason(&r), "invalid-params");
    }
    let rows = f.rows();
    assert_eq!(rows.len(), bad.len());
    for (row, (m, _)) in rows.iter().zip(&bad) {
        assert_eq!(row.event, "rpc.deny");
        assert_eq!(
            row.args,
            json!({"socket": "control", "reason": "invalid-params", "method": m})
        );
    }
    assert!(f.fake.started.lock().unwrap().is_empty());
    assert!(f.fake.stopped.lock().unwrap().is_empty());
    assert_eq!(f.hub.count(), 0, "a refused watch attaches nothing");
}

#[tokio::test]
async fn sessions_list_records_the_request_then_lists() {
    let f = fx("list");
    f.session("s-2");
    f.session("s-1");
    let mut w = f.connect();
    let r = w.call("sessions.list", json!({})).await;
    assert_eq!(
        r["result"]["sessions"][1],
        json!({"id": "s-1", "manifest": "t", "container": "sp-w-s-1", "state": "running",
               "model": {"kind": "none", "driven": false}})
    );
    let rows = f.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event, "rpc.request");
    assert_eq!(rows[0].decision, None);
    assert_eq!(
        rows[0].args,
        json!({"socket": "control", "method": "sessions.list", "client": client()})
    );
    assert!(rows[0].debug.contains("session: None"));
}

/// Beside the sessions it lists, the reply counts those that the launcher holds, by itself: one
/// that is starting is not listed yet.
#[tokio::test]
async fn sessions_list_says_how_many_the_launcher_holds() {
    let f = fx("list-held");
    let mut w = f.connect();
    let r = w.call("sessions.list", json!({})).await;
    assert_eq!(r["result"], json!({"sessions": [], "held": 0}), "{r}");
    f.held.reserve("s-9", Vec::new(), 1).unwrap();
    let r = w.call("sessions.list", json!({})).await;
    assert_eq!(r["result"], json!({"sessions": [], "held": 1}), "{r}");
}

/// A request entry that cannot be written: no effect, no reply, the connection closes.
#[tokio::test]
async fn an_unwritten_request_entry_closes_with_no_effect() {
    let f = fx("unwritten");
    f.sink.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut w = f.connect();
    w.send("sessions.create", json!({"manifest": MANIFEST}))
        .await;
    w.ended().await;
    assert!(f.fake.started.lock().unwrap().is_empty());
}

/// A rejected manifest is exactly [rpc.request, manifest.refuse]; nothing starts;
/// the client is told every error.
#[tokio::test]
async fn an_invalid_manifest_is_refused_and_nothing_starts() {
    let f = fx("invalid");
    let mut w = f.connect();
    let text = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\nbogus: 1\n";
    let r = w.call("sessions.create", json!({"manifest": text})).await;
    assert_eq!(r["error"]["code"], json!(REFUSED));
    assert_eq!(reason(&r), "manifest-invalid");
    let errors = r["error"]["data"]["errors"].as_array().unwrap();
    assert!(!errors.is_empty());
    assert!(errors[0].as_str().unwrap().contains("bogus"), "{errors:?}");
    assert_eq!(f.events(), ["rpc.request", "manifest.refuse"]);
    let rows = f.rows();
    assert_eq!(rows[0].args["manifest_bytes"], json!(text.len()));
    assert!(rows[0].args.get("manifest").is_none());
    assert_eq!(rows[1].decision.as_deref(), Some("refuse"));
    assert!(rows[1].debug.contains("Sallyd"));
    assert!(
        rows[1].args["error"].as_str().unwrap().contains("bogus"),
        "{:?}",
        rows[1].args
    );
    assert!(f.fake.started.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_valid_manifest_starts_a_session() {
    let f = fx("valid");
    let mut w = f.connect();
    let r = w
        .call("sessions.create", json!({"manifest": MANIFEST}))
        .await;
    assert_eq!(r["result"]["id"], json!("s-new"));
    assert_eq!(r["result"]["state"], json!("running"));
    assert_eq!(*f.fake.started.lock().unwrap(), ["t"]);
    assert_eq!(f.events(), ["rpc.request"]);
}

/// `sessions.create` hands the session set the validator's whole verdict, so
/// the acknowledged risk and the warning reach the launch, which records them. Control: the same
/// manifest whose shell commands need approval acknowledges nothing and warns of nothing.
#[tokio::test]
async fn a_create_hands_the_launch_its_acknowledged_risks_and_warnings() {
    let risky = format!(
        "{MANIFEST}tools:\n  builtin: [shell]\n  shell: allow\n  \
         destructive_requires_approval: false\n  acknowledge_unapproved: [shell]\n"
    );
    let quiet = format!("{MANIFEST}tools:\n  builtin: [shell]\n  shell: approve\n");
    let f = fx("verdict");
    for text in [&risky, &quiet] {
        let r = f
            .connect()
            .call("sessions.create", json!({"manifest": text}))
            .await;
        assert_eq!(r["result"]["id"], json!("s-new"), "{r}");
    }
    let got = f.fake.verdicts.lock().unwrap().clone();
    assert_eq!(
        got[0].manifest.acknowledged_risks(),
        ["tools.acknowledge_unapproved: shell"]
    );
    let warned: Vec<(String, &str)> = got[0]
        .warnings
        .iter()
        .map(|w| (w.code.to_string(), w.path.as_str()))
        .collect();
    assert_eq!(warned, [("risky".to_owned(), "tools.shell")]);
    assert!(got[1].manifest.acknowledged_risks().is_empty());
    assert!(got[1].warnings.is_empty(), "{:?}", got[1].warnings);
}

/// A manifest granting `X_KEY` on `api.example.com`.
fn granting() -> String {
    format!(
        "{MANIFEST}network:\n  mode: proxy\n  allow:\n    - {{host: api.example.com, ports: [443]}}\nsecrets:\n  - {{name: X_KEY, inject: {{host: api.example.com, header: X-Key, format: \"{{value}}\"}}}}\n"
    )
}

/// Writes text that is not a store over fixture `f`'s store file (0600, so only its parse fails).
fn corrupt(f: &Fx) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = f.scratch.0.join("secrets/secrets.toml");
    std::fs::write(&path, "X_KEY = \"sp-store-file-text\"\nnot a store\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

/// A grant passes validation only when the store names it, and the store is
/// read afresh for each `sessions.create` (no cached copy): a name stored after a refusal lets
/// the next create through.
#[tokio::test]
async fn a_secret_grant_needs_the_name_in_the_store() {
    let text = granting();
    let f = fx("secret-none");
    let r = f
        .connect()
        .call("sessions.create", json!({"manifest": text}))
        .await;
    assert_eq!(reason(&r), "manifest-invalid");
    assert_eq!(f.events(), ["rpc.request", "manifest.refuse"]);
    store_of(&f.scratch.0, &std::iter::once("X_KEY".to_owned()).collect());
    let r = f
        .connect()
        .call("sessions.create", json!({"manifest": text}))
        .await;
    assert_eq!(r["result"]["id"], json!("s-new"), "stored since: {r}");
}

/// A store that cannot be read refuses a manifest naming a secret as a store
/// fault (`session.refuse`, `secret-store`), whose detail names the file and never its text; a
/// manifest naming no secret never opens the store and is still valid.
#[tokio::test]
async fn an_unreadable_store_refuses_a_grant_and_is_not_opened_without_one() {
    let f = fx("secret-corrupt");
    corrupt(&f);
    let r = f
        .connect()
        .call("sessions.create", json!({"manifest": granting()}))
        .await;
    assert_eq!(reason(&r), "secret-store", "{r}");
    let detail = r["error"]["data"]["detail"].as_str().unwrap();
    assert!(detail.contains("secrets.toml"), "{detail}");
    assert!(!detail.contains("sp-store-file-text"), "{detail}");
    assert_eq!(f.events(), ["rpc.request", "session.refuse"]);
    let r = f
        .connect()
        .call("sessions.create", json!({"manifest": MANIFEST}))
        .await;
    assert_eq!(r["result"]["id"], json!("s-new"), "no secret named: {r}");
}

/// The fixture's catalog lets a named grant through (the allow side of the tests above).
#[tokio::test]
async fn a_secret_grant_needs_the_name_in_the_catalog() {
    let text = granting();
    let f = fx_with(
        "secret-named",
        std::iter::once("X_KEY".to_owned()).collect(),
    );
    let r = f
        .connect()
        .call("sessions.create", json!({"manifest": text}))
        .await;
    assert_eq!(r["result"]["id"], json!("s-new"), "{r}");
}

/// A launch refusal is told with the launcher's reason and the very detail
/// it audited; the launcher's entry is the only refusal entry.
#[tokio::test]
async fn a_launch_refusal_tells_the_launchers_reason_and_detail() {
    for (e, code) in [
        (LaunchError::NoDefaultImage, "no-default-image"),
        (LaunchError::ImageMissing("img\n".into()), "digest-mismatch"),
    ] {
        let detail = e.detail();
        let f = fx("launch");
        *f.fake.start_err.lock().unwrap() = Some(StartError::Launch(e));
        let r = f
            .connect()
            .call("sessions.create", json!({"manifest": MANIFEST}))
            .await;
        assert_eq!(reason(&r), code);
        assert_eq!(
            r["error"]["data"]["detail"],
            json!(sally_core::text::escape_capped(
                detail.as_bytes(),
                DETAIL_CHARS
            ))
        );
        assert_eq!(f.events(), ["rpc.request"]);
    }
}

/// Any other start failure gets its own `session.refuse`.
#[tokio::test]
async fn another_start_failure_is_refused_and_recorded() {
    let over = crate::sandbox::budget::admit_memory(2, 1 << 30, 1 << 30).unwrap_err();
    let stuck = crate::sandbox::threads::stuck("old");
    for (e, code) in [
        (StartError::ShuttingDown, "shutting-down"),
        (StartError::HostMemory(over), "host-memory"),
        (StartError::StuckThreads(stuck), "stuck-threads"),
        (
            StartError::Id(std::io::Error::other("no entropy")),
            "start-failed",
        ),
        (
            StartError::Key(std::io::Error::other("no entropy")),
            "start-failed",
        ),
    ] {
        let detail = e.to_string();
        let f = fx("start-failed");
        *f.fake.start_err.lock().unwrap() = Some(e);
        let r = f
            .connect()
            .call("sessions.create", json!({"manifest": MANIFEST}))
            .await;
        assert_eq!(reason(&r), code);
        assert_eq!(r["error"]["data"]["detail"], json!(detail));
        assert_eq!(f.events(), ["rpc.request", "session.refuse"]);
        assert_eq!(
            f.sink.last("session.refuse"),
            json!({"method": "sessions.create", "reason": code, "detail": detail, "client": client()})
        );
    }
}

/// A start whose entry could not be appended, or whose append's task failed (here a record of
/// what the validation accepted), had minted its session: the `session.refuse` names that
/// session and the entry, so the session's log ends in a refusal. Unwritten, there is no reply.
#[tokio::test]
async fn a_start_whose_entry_failed_is_refused_naming_its_session() {
    let audit = || StartError::Audit {
        id: "s-5".to_owned(),
        event: "manifest.warn".to_owned(),
        source: sally_core::audit::AuditError::InvalidEntry("x"),
    };
    let join = || StartError::Join {
        id: "s-6".to_owned(),
        event: "manifest.warn".to_owned(),
        text: crate::daemon::crash::JOIN_PANICKED,
    };
    for (failed, id, starts) in [
        (
            &audit as &dyn Fn() -> StartError,
            "s-5",
            "audit: manifest.warn: ",
        ),
        (&join, "s-6", "audit task: manifest.warn: "),
    ] {
        let f = fx("entry-failed");
        *f.fake.start_err.lock().unwrap() = Some(failed());
        let r = f
            .connect()
            .call("sessions.create", json!({"manifest": MANIFEST}))
            .await;
        let detail = failed().to_string();
        assert!(detail.starts_with(starts), "{detail}");
        assert_eq!(reason(&r), "start-failed");
        assert_eq!(r["error"]["data"]["detail"], json!(detail));
        assert_eq!(f.events(), ["rpc.request", "session.refuse"]);
        assert_eq!(
            f.sink.last("session.refuse"),
            json!({"method": "sessions.create", "id": id, "reason": "start-failed",
                   "detail": detail, "client": client()})
        );
        let f = fx("entry-failed-unwritten");
        *f.fake.start_err.lock().unwrap() = Some(failed());
        f.sink
            .fail_from
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let mut w = f.connect();
        w.send("sessions.create", json!({"manifest": MANIFEST}))
            .await;
        w.ended().await;
        assert_eq!(f.events(), ["rpc.request"], "{id}");
    }
}

#[tokio::test]
async fn sessions_stop_stops_a_known_session_and_refuses_an_unknown_one() {
    let f = fx("stop-method");
    f.session("s-1");
    let mut w = f.connect();
    let r = w.call("sessions.stop", json!({"id": "s-1"})).await;
    assert_eq!(r["result"], json!({"id": "s-1"}));
    assert_eq!(*f.fake.stopped.lock().unwrap(), ["s-1"]);
    let r = w.call("sessions.stop", json!({"id": "s-9"})).await;
    assert_eq!(reason(&r), "unknown-session");
    assert_eq!(f.events(), ["rpc.request", "rpc.request", "session.refuse"]);
    assert_eq!(
        f.sink.last("session.refuse"),
        json!({"method": "sessions.stop", "id": "s-9", "reason": "unknown-session", "client": client()})
    );
    *f.fake.stop_fails.lock().unwrap() = Some("container\x1b[2J stuck".to_owned());
    let r = w.call("sessions.stop", json!({"id": "s-1"})).await;
    assert_eq!(reason(&r), "stop-failed");
    let detail = "container\\x1b[2J stuck";
    assert_eq!(r["error"]["data"]["detail"], json!(detail));
    // The failure has its own entry before the reply; the request names the id.
    let rows = f.rows();
    let tail: Vec<_> = rows.iter().rev().take(2).rev().collect();
    assert_eq!(tail[0].event, "rpc.request");
    assert_eq!(tail[0].args["id"], json!("s-1"));
    assert_eq!(tail[1].event, "session.refuse");
    assert_eq!(
        tail[1].args,
        json!({"method": "sessions.stop", "id": "s-1", "reason": "stop-failed",
               "detail": detail, "client": client()})
    );
}

/// A stop failure whose entry cannot be written gets no reply.
#[tokio::test]
async fn an_unwritten_stop_failure_closes_with_no_reply() {
    let f = fx("stop-unwritten");
    f.session("s-1");
    *f.fake.stop_fails.lock().unwrap() = Some("stuck".to_owned());
    f.sink
        .fail_from
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let mut w = f.connect();
    w.send("sessions.stop", json!({"id": "s-1"})).await;
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request"]);
}

fn lost() -> StartError {
    StartError::Launch(LaunchError::Lost(
        crate::sandbox::SessionId::parse("s-7").unwrap(),
    ))
}

/// A launch whose task ended without a result has no launcher entry, so the
/// control socket writes its own `session.refuse`, naming the session, before the reply.
#[tokio::test]
async fn a_lost_launch_is_refused_with_its_own_entry() {
    let f = fx("lost");
    *f.fake.start_err.lock().unwrap() = Some(lost());
    let mut w = f.connect();
    let r = w
        .call("sessions.create", json!({"manifest": MANIFEST}))
        .await;
    let detail = "the launch task ended without a result";
    assert_eq!(reason(&r), "launch-lost");
    assert_eq!(r["error"]["code"], json!(REFUSED));
    assert_eq!(r["error"]["data"]["detail"], json!(detail));
    assert_eq!(f.events(), ["rpc.request", "session.refuse"]);
    assert_eq!(
        f.sink.last("session.refuse"),
        json!({"method": "sessions.create", "id": "s-7", "reason": "launch-lost",
               "detail": detail, "client": client()})
    );
    let r = w.call("sessions.list", json!({})).await;
    assert!(r["result"]["sessions"].is_array(), "the connection stays");
    // Its entry unwritten: no reply.
    let f = fx("lost-unwritten");
    *f.fake.start_err.lock().unwrap() = Some(lost());
    f.sink
        .fail_from
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let mut w = f.connect();
    w.send("sessions.create", json!({"manifest": MANIFEST}))
        .await;
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request"]);
}

/// Any other launch error keeps the launcher's entry and gets no second one.
#[tokio::test]
async fn an_internal_launch_error_has_only_the_launchers_entry() {
    let f = fx("internal");
    *f.fake.start_err.lock().unwrap() = Some(StartError::Launch(LaunchError::Internal(
        "task\npanicked".into(),
    )));
    let r = f
        .connect()
        .call("sessions.create", json!({"manifest": MANIFEST}))
        .await;
    assert_eq!(reason(&r), "internal");
    assert_eq!(
        r["error"]["data"]["detail"],
        json!("internal: task\\x0apanicked")
    );
    assert_eq!(f.events(), ["rpc.request"]);
}

/// A launch refusal whose own entry failed gets no reply; one whose
/// `sandbox.refuse` was written but whose launch failed on the log is told `audit`.
#[tokio::test]
async fn a_launch_refusal_that_was_not_audited_closes_with_no_reply() {
    let failed = || LaunchError::Audit(sally_core::audit::AuditError::InvalidEntry("x"));
    let f = fx("unaudited");
    *f.fake.start_err.lock().unwrap() = Some(StartError::Launch(LaunchError::Unaudited {
        original: Box::new(LaunchError::NoDefaultImage),
        audit: Box::new(failed()),
    }));
    let mut w = f.connect();
    w.send("sessions.create", json!({"manifest": MANIFEST}))
        .await;
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request"]);
    let f = fx("audit");
    *f.fake.start_err.lock().unwrap() = Some(StartError::Launch(failed()));
    let r = f
        .connect()
        .call("sessions.create", json!({"manifest": MANIFEST}))
        .await;
    assert_eq!(reason(&r), "audit");
}

fn mkdirs(p: &Path) {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .unwrap();
}

/// Paths escaped at the source, live or stopped (the listing needs no
/// session in the registry); an unknown session and a bad stage are refused and recorded.
#[tokio::test]
async fn sessions_changes_lists_escaped_paths_and_refuses_what_it_cannot_list() {
    use std::os::unix::ffi::OsStrExt as _;
    let f = fx("changes");
    let upper = f.sessions().join("s-1/stage/0/upper");
    mkdirs(&upper);
    std::fs::write(upper.join("new.txt"), b"x").unwrap();
    let hostile = std::ffi::OsStr::from_bytes(b"a\n\x1b[2J\xff");
    std::fs::write(upper.join(hostile), b"x").unwrap();
    mkdirs(&f.sessions().join("s-2/stage/01"));
    let mut w = f.connect();
    let r = w.call("sessions.changes", json!({"id": "s-1"})).await;
    assert_eq!(
        r["result"],
        json!({
            "changes": [
                {"mount": 0, "kind": "written", "path": "a\\x0a\\x1b[2J\\xff"},
                {"mount": 0, "kind": "written", "path": "new.txt"},
            ],
            "complete": true,
            "total": 2,
        })
    );
    let r = w.call("sessions.changes", json!({"id": "s-9"})).await;
    assert_eq!(reason(&r), "unknown-session");
    let r = w.call("sessions.changes", json!({"id": "s-2"})).await;
    assert_eq!(reason(&r), "listing-failed");
    let detail = r["error"]["data"]["detail"].as_str().unwrap().to_owned();
    assert!(detail.contains("01"), "{detail}");
    assert_eq!(
        f.events(),
        [
            "rpc.request",
            "rpc.request",
            "session.refuse",
            "rpc.request",
            "session.refuse"
        ]
    );
    let rows = f.rows();
    assert_eq!(
        rows[2].args,
        json!({"method": "sessions.changes", "id": "s-9", "reason": "unknown-session", "client": client()})
    );
    assert_eq!(
        rows[4].args,
        json!({
            "method": "sessions.changes", "id": "s-2", "reason": "listing-failed",
            "error": detail, "client": client(),
        })
    );
}

#[test]
fn fit_keeps_a_prefix_within_the_budget_and_counts_everything() {
    // `"ab"` is 4 bytes, plus 1 for its separator.
    let items = ["ab", "cd", "e", "fg"];
    assert_eq!(fit(items, 10), (vec!["ab", "cd"], false, 4));
    assert_eq!(fit(items, 9), (vec!["ab"], false, 4));
    assert_eq!(fit(["ab", "cd"], 10), (vec!["ab", "cd"], true, 2));
    // "e" alone would still fit after "cd" is cut; it is not kept.
    assert_eq!(
        fit(["ab", "cd", "e"], 9),
        (vec!["ab"], false, 3),
        "never past a cut"
    );
    assert_eq!(fit(Vec::<&str>::new(), 0), (vec![], true, 0));
}

#[test]
fn a_rejected_manifest_tells_at_most_32_errors_each_capped() {
    let mut lines: Vec<String> = (0..MAX_ERROR_LINES + 2).map(|i| format!("e{i}")).collect();
    lines[0] = format!("x\n{}", "y".repeat(2 * DETAIL_CHARS));
    let out = error_lines(&lines);
    assert_eq!(out.len(), MAX_ERROR_LINES + 1);
    assert_eq!(
        out[0],
        sally_core::text::escape_capped(lines[0].as_bytes(), DETAIL_CHARS)
    );
    assert_eq!(
        out[MAX_ERROR_LINES - 1],
        format!("e{}", MAX_ERROR_LINES - 1)
    );
    assert_eq!(out[MAX_ERROR_LINES], "... 2 more");
    assert_eq!(
        error_lines(&lines[..MAX_ERROR_LINES]).len(),
        MAX_ERROR_LINES
    );
    assert_eq!(MAX_ERROR_LINES, 32);
    assert_eq!(DETAIL_CHARS, 1024);
}

fn raw_prompt(action: String, full: String, truncated: bool) -> Prompt {
    Prompt {
        id: "p".repeat(64),
        session: "s".repeat(64),
        call: u64::MAX,
        tool: "\"".repeat(64),
        action,
        truncated,
        full,
        digest: "d".repeat(64),
        note: Some("\"".repeat(NOTE_CHARS)),
        risk_tags: vec!["destructive"],
    }
}

/// `n` characters with no run of one character longer than 16, so a prompt's run mark
/// (RT-AG-04) does not shorten a filler that must fill the reply budget.
fn unrun(n: usize) -> String {
    "ab".chars().cycle().take(n).collect()
}

#[test]
fn a_prompt_carries_its_full_text_only_when_cut_and_it_fits_the_wire() {
    let whole = prompt(&raw_prompt("a".into(), "a".into(), false));
    assert_eq!((whole.full, whole.full_unavailable), (None, false));
    assert_eq!(whole.action, "a");
    let fits = prompt(&raw_prompt("a".into(), "b".repeat(FULL_WIRE_BYTES), true));
    assert_eq!(fits.full.as_deref().map(str::len), Some(FULL_WIRE_BYTES));
    assert!(!fits.full_unavailable);
    let over = prompt(&raw_prompt(
        "a".into(),
        "b".repeat(FULL_WIRE_BYTES + 1),
        true,
    ));
    assert_eq!((over.full, over.full_unavailable), (None, true));
}

/// The largest prompt (every character one JSON doubles) fits the reply budget,
/// and a full reply or a notification of it fits the client's frame cap.
#[test]
fn the_largest_prompt_fits_the_budget_and_the_budget_fits_a_frame() {
    let worst = raw_prompt(
        "\\".repeat(ACTION_CHARS),
        "\\".repeat(FULL_WIRE_BYTES),
        true,
    );
    let wire = prompt(&worst);
    assert!(wire.full.is_some());
    let one = serde_json::to_vec(&wire).unwrap().len() + 1;
    assert!(one > 2 * FULL_WIRE_BYTES, "the worst case doubles: {one}");
    assert!(one <= REPLY_BYTES, "{one} > {REPLY_BYTES}");
    let reply = success(
        &Id::Str("i".repeat(256)),
        json!({"prompts": [wire], "complete": false, "total": usize::MAX}),
    );
    // The envelope around a budget-full list.
    let envelope = reply.len() - (one - 1);
    assert!(REPLY_BYTES + envelope < MAX_FRAME, "{envelope}");
    assert!(notify(&Note::Requested(Arc::new(worst))).len() < MAX_FRAME);
    assert_eq!(REPLY_BYTES, 786_432);
}

/// Waits for the next notification, skipping nothing.
async fn note(w: &mut Wire) -> Value {
    let n = w.frame().await.expect("the connection closed");
    assert!(n.get("id").is_none(), "a reply, not a notification: {n}");
    n
}

/// Watch attaches then lists; a prompt is notified, listed elsewhere, and
/// approved with the digest shown; its close is notified.
#[tokio::test]
async fn a_watcher_hears_a_prompt_and_approves_it() {
    let f = fx("watch");
    let desk_sink = f.session("s-1");
    let mut w = f.connect();
    let r = w.call("approvals.watch", json!({})).await;
    assert_eq!(
        r["result"],
        json!({"prompts": [], "complete": true, "total": 0})
    );
    assert_eq!(f.hub.count(), 1);
    let asked = f.ask("s-1", 1, &["rm", "-rf", "x"]);
    let n = note(&mut w).await;
    assert_eq!(n["method"], json!("approval.requested"));
    let p = n["params"].clone();
    assert_eq!(p["session"], json!("s-1"));
    assert!(
        p["action"]
            .as_str()
            .unwrap()
            .contains(r#"run ["rm" "-rf" "x"]"#),
        "{p}"
    );
    let listed = f.connect().call("approvals.list", json!({})).await;
    assert_eq!(listed["result"]["prompts"][0], p);
    assert_eq!(listed["result"]["total"], json!(1));
    let id = p["id"].as_str().unwrap();
    let r = w
        .call(
            "approvals.decide",
            json!({"id": id, "decision": "approve", "digest": p["digest"]}),
        )
        .await;
    // The close may come before the reply.
    let (reply, closed) = if r.get("id").is_some() {
        (r, note(&mut w).await)
    } else {
        (w.frame().await.unwrap(), r)
    };
    assert_eq!(reply["result"], json!({}));
    assert_eq!(
        closed,
        json!({"jsonrpc": "2.0", "method": "approval.closed", "params": {"id": id}})
    );
    assert!(joined(asked).await.is_ok());
    let decided = desk_sink
        .rows()
        .into_iter()
        .rfind(|r| r.event == "approval.decide")
        .unwrap();
    assert_eq!(decided.decision.as_deref(), Some("approve"));
    assert_eq!(decided.args["client"], client());
    assert_eq!(
        f.events(),
        ["rpc.request", "rpc.request", "rpc.request"],
        "the control socket writes requests only; the desk writes the decision"
    );
}

/// An id no live desk holds is refused by the control socket itself; a refusal by
/// the desk (a digest that is not the prompt's) is the desk's entry only.
#[tokio::test]
async fn decide_refuses_an_unknown_id_and_leaves_desk_refusals_to_the_desk() {
    let f = fx("decide");
    let desk_sink = f.session("s-1");
    let mut w = f.connect();
    w.call("approvals.watch", json!({})).await;
    let long = format!("x\n{}", "y".repeat(2 * ID_CHARS));
    let r = w
        .call(
            "approvals.decide",
            json!({"id": long, "decision": "deny", "digest": "d"}),
        )
        .await;
    assert_eq!(reason(&r), "unknown-id");
    assert_eq!(
        f.events(),
        ["rpc.request", "rpc.request", "approval.decide"]
    );
    let row = f.rows().pop().unwrap();
    assert_eq!(row.decision.as_deref(), Some("refuse"));
    assert!(row.debug.contains("User"));
    assert_eq!(
        row.args,
        json!({
            "id": sally_core::text::escape_capped(long.as_bytes(), ID_CHARS),
            "reason": "unknown-id", "client": client(),
        })
    );
    let _asked = f.ask("s-1", 1, &["ls"]);
    let p = note(&mut w).await["params"].clone();
    let r = w
        .call(
            "approvals.decide",
            json!({"id": p["id"], "decision": "approve", "digest": "0".repeat(64)}),
        )
        .await;
    assert_eq!(reason(&r), "digest-mismatch");
    assert_eq!(f.events().len(), 4, "only the request: {:?}", f.events());
    assert_eq!(
        desk_sink.last("approval.decide")["reason"],
        json!("digest-mismatch")
    );
}

/// RT-AG-20 over the control socket: an approve of a cut prompt is held to what its client says
/// it showed. Without `full_shown`, or with another digest, it is refused with its reason, the
/// desk records that with the prompt's id and the client, and the prompt stays. Control:
/// in-test, first, a cut prompt approved there with its digest and `full_shown` gets its ticket.
#[tokio::test]
async fn rt_ag_20_an_approve_over_the_control_socket_is_held_to_what_the_client_showed() {
    let f = fx("held-to-shown");
    let desk_sink = f.session("s-1");
    // One connection watches and another decides: no note comes between a request and its reply.
    let (mut watcher, mut w) = (f.connect(), f.connect());
    watcher.call("approvals.watch", json!({})).await;
    let long = unrun(crate::approvals::render::ACTION_CHARS);
    let approve = |p: &Value, digest: &Value, full_shown: Option<bool>| {
        let mut d = json!({"id": p["id"], "decision": "approve", "digest": digest});
        if let Some(shown) = full_shown {
            d["full_shown"] = json!(shown);
        }
        d
    };

    let asked = f.ask("s-1", 1, &["echo", &long]);
    let p = note(&mut watcher).await["params"].clone();
    assert_eq!(p["truncated"], json!(true), "control: a cut prompt: {p}");
    let d = approve(&p, &p["digest"], Some(true));
    let r = w.call("approvals.decide", d).await;
    assert_eq!(r["result"], json!({}), "control: {r}");
    assert!(joined(asked).await.is_ok(), "control: the ticket");
    let decided = desk_sink.last("approval.decide");
    assert_eq!(decided["full_shown"], json!(true), "control: {decided}");
    note(&mut watcher).await;

    let asked = f.ask("s-1", 2, &["echo", &long]);
    let p = note(&mut watcher).await["params"].clone();
    let other = json!("0".repeat(64));
    for (d, why) in [
        (approve(&p, &p["digest"], None), "full-text-not-shown"),
        (approve(&p, &other, Some(true)), "digest-mismatch"),
    ] {
        let r = w.call("approvals.decide", d).await;
        assert_eq!(reason(&r), why);
        let listed = w.call("approvals.list", json!({})).await;
        assert_eq!(listed["result"]["prompts"][0]["id"], p["id"], "{why}");
        let row = desk_sink
            .rows()
            .into_iter()
            .rfind(|r| r.event == "approval.decide")
            .unwrap();
        assert_eq!(row.decision.as_deref(), Some("refuse"), "{why}");
        assert_eq!(
            row.args,
            json!({"id": p["id"], "reason": why, "client": client()})
        );
    }
    let deny = json!({"id": p["id"], "decision": "deny", "digest": p["digest"]});
    let r = w.call("approvals.decide", deny).await;
    assert_eq!(r["result"], json!({}), "{r}");
    assert!(joined(asked).await.is_err());
}

/// A decision the desk could not write is told `audit-failed` (the
/// maintainer's Task 11 rule): nothing was approved, the asker is told so, the connection stays.
#[tokio::test]
async fn an_unwritten_decision_is_told_audit_failed_and_nothing_runs() {
    let f = fx("unrecorded");
    let desk_sink = f.session("s-1");
    let mut w = f.connect();
    w.call("approvals.watch", json!({})).await;
    let asked = f.ask("s-1", 1, &["ls"]);
    let p = note(&mut w).await["params"].clone();
    desk_sink.set_failing(true);
    let params = json!({"id": p["id"], "decision": "approve", "digest": p["digest"]});
    let r = w.reply("approvals.decide", params).await;
    assert_eq!(reason(&r), "audit-failed");
    assert_eq!(
        joined(asked).await,
        Err(crate::approvals::Refusal::Unrecorded)
    );
    let r = w.reply("sessions.list", json!({})).await;
    assert!(
        r["result"]["sessions"].is_array(),
        "the connection stays: {r}"
    );
}

/// A watch on a connection that already watches draws on the read rate; a
/// first watch never waits for it.
#[tokio::test(start_paused = true)]
async fn a_repeated_watch_is_rated_and_a_first_one_is_not() {
    let f = fx("watch-rate");
    let mut w = f.connect();
    let t0 = tokio::time::Instant::now();
    for _ in 0..READ_BURST {
        w.call("sessions.list", json!({})).await;
    }
    assert_eq!(t0.elapsed(), Duration::ZERO);
    w.call("approvals.watch", json!({})).await;
    assert_eq!(t0.elapsed(), Duration::ZERO, "a first watch does not wait");
    w.call("approvals.watch", json!({})).await;
    assert_eq!(t0.elapsed(), Duration::from_millis(50), "a second one does");
    assert_eq!(f.hub.count(), 1);
    // The second watch took a token: the next read waits a full interval more.
    let t1 = tokio::time::Instant::now();
    w.call("sessions.list", json!({})).await;
    assert_eq!(t1.elapsed(), Duration::from_millis(50));
}

/// A second watch on a connection lists again and keeps its one watcher; the
/// watcher leaves with the connection.
#[tokio::test]
async fn one_watcher_per_connection_gone_with_it() {
    let f = fx("rewatch");
    f.session("s-1");
    let mut w = f.connect();
    w.call("approvals.watch", json!({})).await;
    let _asked = f.ask("s-1", 1, &["ls"]);
    note(&mut w).await;
    let again = w.call("approvals.watch", json!({})).await;
    assert_eq!(again["result"]["total"], json!(1));
    assert_eq!(f.hub.count(), 1);
    w.w.shutdown().await.unwrap();
    w.task.await.unwrap();
    assert_eq!(f.hub.count(), 0);
    assert!(!f.hub.attached());
}

/// A watcher the hub dropped as too slow has its connection closed.
#[tokio::test]
async fn a_dropped_watcher_closes_its_connection() {
    let f = fx("slow");
    f.session("s-1");
    let mut w = f.connect();
    w.call("approvals.watch", json!({})).await;
    // One more than the watcher's queue holds, told before the connection's task runs again.
    for i in 0..=crate::approvals::hub::WATCH_QUEUE {
        Approver::closed(&*f.hub, &format!("p{i}"));
    }
    assert_eq!(f.hub.count(), 0, "the hub dropped the watcher");
    let mut seen = 0;
    while let Some(n) = w.frame().await {
        assert_eq!(n["method"], json!("approval.closed"));
        seen += 1;
    }
    assert_eq!(seen, crate::approvals::hub::WATCH_QUEUE);
    w.task.await.unwrap();
}

/// A prompt list is held to the reply budget, a prefix, with the total.
#[tokio::test]
async fn a_prompt_list_over_the_budget_is_cut_and_says_so() {
    let f = fx("budget");
    for s in ["s-1", "s-2", "s-3", "s-4"] {
        f.session(s);
    }
    let mut w = f.connect();
    w.call("approvals.watch", json!({})).await;
    // Each prompt about 200 KiB on the wire (its full text): three fit 768 KiB, the fourth
    // does not.
    let big = unrun(200 * 1024);
    let mut asks = Vec::new();
    for (i, s) in ["s-1", "s-2", "s-3", "s-4"].iter().enumerate() {
        asks.push(f.ask(s, i as u64, &["echo", &big]));
        note(&mut w).await;
    }
    let r = f.connect().call("approvals.list", json!({})).await;
    let res = &r["result"];
    assert_eq!(res["complete"], json!(false));
    assert_eq!(res["total"], json!(4));
    let sessions: Vec<_> = res["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["session"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(sessions, ["s-1", "s-2", "s-3"]);
    assert!(res["prompts"][0]["full"].is_string());
}

/// After the oldest prompt is answered, a cut list still shows the oldest of
/// the rest, never the newest in its place.
#[tokio::test]
async fn a_cut_list_keeps_the_oldest_after_a_take() {
    let f = fx("oldest");
    f.session("s-1");
    let mut w = f.connect();
    w.call("approvals.watch", json!({})).await;
    let big = unrun(200 * 1024);
    let mut ids = Vec::new();
    let mut asks = Vec::new();
    // Five prompts of about 200 KiB: after one is answered, three of the four fit the budget.
    for call in 1..=5 {
        asks.push(f.ask("s-1", call, &["echo", &big]));
        ids.push(note(&mut w).await["params"]["id"].clone());
    }
    let mut other = f.connect();
    let r = other
        .call(
            "approvals.decide",
            json!({"id": ids[0], "decision": "deny", "digest": ""}),
        )
        .await;
    assert_eq!(r["result"], json!({}));
    let r = other.call("approvals.list", json!({})).await;
    let res = &r["result"];
    assert_eq!(
        (&res["complete"], &res["total"]),
        (&json!(false), &json!(4))
    );
    let listed: Vec<_> = res["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].clone())
        .collect();
    assert_eq!(listed, ids[1..4]);
}

/// 40 reads at once, then one per 50 ms; the wait ends with `sallyd`.
#[tokio::test(start_paused = true)]
async fn reads_are_rated_daemon_wide() {
    assert_eq!((READ_RATE, READ_BURST), (20, 40));
    let f = fx("rate");
    let mut w = f.connect();
    let t0 = tokio::time::Instant::now();
    for _ in 0..40 {
        w.call("sessions.list", json!({})).await;
    }
    assert_eq!(t0.elapsed(), Duration::ZERO);
    // A create does not draw on the rate.
    w.call("sessions.create", json!({"manifest": MANIFEST}))
        .await;
    assert_eq!(t0.elapsed(), Duration::ZERO);
    // Another connection shares it.
    let mut other = f.connect();
    other.call("approvals.list", json!({})).await;
    assert_eq!(t0.elapsed(), Duration::from_millis(50));
    let rows = f.rows().len();
    // Waiting: no entry yet; stopping ends the connection.
    other.send("sessions.changes", json!({"id": "s-1"})).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        f.rows().len(),
        rows,
        "the wait comes before the request entry"
    );
    Server::stop(&*f.control);
    other.ended().await;
    assert_eq!(f.rows().len(), rows);
}

/// Waits (bounded) until `f` holds.
async fn eventually(f: impl Fn() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never happened");
}

/// A stop's or a listing's failure can name what a sandbox wrote, so its
/// `session.refuse` text is declared raw: a form of a live session's secret (with a quote, a
/// backslash and a non-printable byte, and straddling the cut) is masked before the escape and
/// the cut; with no form the text is `escape_capped`'s. Control: the text escaped and capped
/// before it is declared (the old builders).
#[test]
fn a_refusals_failure_text_is_masked_before_its_escape_and_cut() {
    use sally_core::audit::{NewEntry, Redactor};
    use sally_core::text::escape_capped;
    let value = "q\"u\\o\x01te-secret-value-0123456789";
    let r = Redactor::new([("Y", value)]);
    let shown = |raw: &str, r: &Redactor| {
        let e = NewEntry::new(Actor::Sallyd, "session.refuse");
        let v = refusal_entry(e, json!({"reason": "stop-failed"}), "detail", raw).resolved(r);
        assert_eq!(v["reason"], json!("stop-failed"));
        v["detail"]
            .as_str()
            .expect("the detail is logged")
            .to_owned()
    };
    let plain = "container\x1b[2J stuck\"\\".repeat(200);
    assert_eq!(
        shown(&plain, &r),
        escape_capped(plain.as_bytes(), DETAIL_CHARS)
    );
    let spelt = escape_capped(value.as_bytes(), usize::MAX);
    for at in [0, DETAIL_CHARS - 20, DETAIL_CHARS - 12] {
        let raw = format!("{}{value} tail", "x".repeat(at));
        let got = shown(&raw, &r);
        assert!(got.contains("[REDACTED:Y]"), "{got}");
        for w in value
            .as_bytes()
            .windows(8)
            .chain(spelt.as_bytes().windows(8))
        {
            let w = std::str::from_utf8(w).unwrap();
            assert!(!got.contains(w), "{w:?} in {got:?}");
        }
    }
}

/// A file name's longest length in bytes on Linux.
const NAME_MAX: usize = 255;
/// The largest raw failure text declared in `REFUSAL_STYLE`, as its doc states it:
/// one `stage/` name escaped four characters a byte, plus room for the fixed text, the
/// errno text and the numbers.
const REFUSAL_RAW_MAX: usize = 4 * NAME_MAX + 256;

/// The numbers `REFUSAL_STYLE`'s doc quotes are the real ones. 1276 is the
/// bound; a name of `NAME_MAX` bytes is the longest the host takes; an id is at most 64 bytes.
#[test]
fn the_refusal_bound_ties_to_name_max_and_the_id_grammar() {
    assert_eq!(REFUSAL_RAW_MAX, 1276);
    let s = Scratch::new("name-max");
    let byte = "\x01";
    std::fs::create_dir(s.0.join(byte.repeat(NAME_MAX))).unwrap();
    let over = std::fs::create_dir(s.0.join(byte.repeat(NAME_MAX + 1))).unwrap_err();
    assert_eq!(
        over.raw_os_error(),
        Some(rustix::io::Errno::NAMETOOLONG.raw_os_error())
    );
    assert!(crate::sandbox::SessionId::parse(&"a".repeat(64)).is_ok());
    assert!(crate::sandbox::SessionId::parse(&"a".repeat(65)).is_err());
}

/// Every stop-failed text, at its largest (a 64-byte id, the largest
/// count, the three containers a session can wait for), is under the bound. The supervisor's are
/// its own function's; `registry.rs`'s `unanswered` text is pinned by copy (and by its own test):
/// a copy cannot see a changed or new text there, so such a change restates this list (and the
/// bound).
#[test]
fn every_stop_failed_text_is_under_the_refusal_bound() {
    use crate::sandbox::{Role, role_containers};
    use crate::session::stop_failed_text;
    let sid = "a".repeat(64);
    let [probe_h, harness] = role_containers(Role::Harness, &sid);
    let [probe, instance] = role_containers(Role::Inference, &sid);
    let names = [probe_h, harness, probe, instance, format!("sp-ws-{sid}")];
    for why in [
        stop_failed_text(usize::MAX, &sid, &names),
        stop_failed_text(0, &sid, &names),
        stop_failed_text(0, &sid, &[]),
        format!("the supervisor of session {sid} ended"),
    ] {
        assert!(why.len() < REFUSAL_RAW_MAX, "{why}");
        assert!(why.contains(&sid), "{why}");
    }
}

/// The longest listing error is a `stage/` name of `NAME_MAX` bytes, each
/// escaped as four characters; a real listing over one is under the bound.
#[test]
fn the_longest_listing_error_is_under_the_refusal_bound() {
    use crate::sandbox::SessionId;
    use rustix::fd::AsFd as _;
    let s = Scratch::new("listing-bound");
    let sessions = crate::sandbox::open_sessions(&s.0.join("state")).unwrap();
    let name = "\x01".repeat(NAME_MAX);
    mkdirs(&s.0.join("state/sessions/s-1/stage").join(&name));
    let id = SessionId::parse("s-1").unwrap();
    let e = crate::sandbox::session_changes(sessions.as_fd(), &id).unwrap_err();
    let why = e.to_string();
    assert!(why.contains(&"\\x01".repeat(NAME_MAX)), "{why}");
    assert!(why.len() < REFUSAL_RAW_MAX, "{} bytes", why.len());
}

/// A failure text at the bound, a live session's form across the
/// cut at `DETAIL_CHARS` and then to the end, is masked before its escape and cut: the
/// placeholder shows, no 8 bytes of the value or its escaped spelling do, and the entry fits
/// the args cap. Control: masking after the cut leaves the straddling form's head.
#[test]
fn a_refusal_text_at_its_bound_is_masked_before_its_cut() {
    use sally_core::audit::{MAX_ARGS_BYTES, NewEntry, Redactor};
    use sally_core::text::escape_capped;
    let value = "q\"u\\o\x01te-secret-value-0123456789";
    let union = Redactor::new([("Y", value)]);
    let mut raw = "x".repeat(DETAIL_CHARS - 20);
    while raw.len() + value.len() <= REFUSAL_RAW_MAX {
        raw.push_str(value);
    }
    raw.push_str(&"z".repeat(REFUSAL_RAW_MAX - raw.len()));
    assert_eq!(raw.len(), REFUSAL_RAW_MAX);
    let e = NewEntry::new(Actor::Sallyd, "session.refuse");
    let v = refusal_entry(e, json!({"reason": "listing-failed"}), "error", &raw).resolved(&union);
    let got = v["error"].as_str().expect("the error is logged");
    // The cut may fall inside the placeholder itself.
    assert!(got.contains("[REDACTED:"), "{got}");
    let spelt = escape_capped(value.as_bytes(), usize::MAX);
    for w in value
        .as_bytes()
        .windows(8)
        .chain(spelt.as_bytes().windows(8))
    {
        let w = std::str::from_utf8(w).unwrap();
        assert!(!got.contains(w), "{w:?} in {got:?}");
    }
    assert!(v.to_string().len() <= MAX_ARGS_BYTES);
    crate::written::assert_stored_as_resolved(
        || {
            let e = NewEntry::new(Actor::Sallyd, "session.refuse");
            refusal_entry(e, json!({"reason": "listing-failed"}), "error", &raw)
        },
        || Redactor::new([("Y", value)]),
    );
}

/// The connection is read through the reader that wipes what was taken: a create can bring the key
/// of a recording. No test can look into a buffer of the running server, so this one looks at the
/// source.
#[test]
fn the_connection_is_read_through_the_wiping_reader() {
    let source = include_str!("control.rs");
    let readers = source.matches("let mut reader = ").count();
    assert_eq!(readers, 1);
    assert!(source.contains("let mut reader = Wiping::over(r);"));
    assert!(!source.contains("BufReader"), "another reader");
}

#[path = "control_chat_tests.rs"]
mod chat;

#[path = "control_create_tests.rs"]
mod create;

#[path = "control_drive_tests.rs"]
mod drive;

#[path = "control_engine_tests.rs"]
mod engine;

#[path = "control_line_tests.rs"]
mod line_mode;

#[path = "control_models_tests.rs"]
mod models;

#[path = "control_pull_tests.rs"]
mod pull;

#[path = "control_run_tests.rs"]
mod run;
