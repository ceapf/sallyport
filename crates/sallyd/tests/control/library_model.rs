//! `sessions.create` with a model of the library, over the real registry and library. The engine is
//! the stand-in, whose mode `never` is an engine that is never ready.
//!
//! The door to the engine: a model that fails a check of the hand-off is refused before any
//! container is made, with one entry that names the check. A start that nobody waits for any
//! more: its client leaves, it is stopped by id, its time runs out or `sallyd` stops, at each
//! point of the start.

use std::os::unix::fs::PermissionsExt as _;
use std::time::Instant;

use sally_core::library::{Entry, Library};
use sally_core::model::hash::{Digest, Hasher};
use sallyd::session::SessionInfo;

use super::*;
use common::model::{TRAINED, gguf, gguf_of};
use common::served::{assert_answers, assert_story, until as until_done};

/// Bytes of a model whose hash takes long enough for a client to leave during it.
const LARGE: usize = 64 << 20;
/// The bound on a start's end, from the event that ends it until every container is gone.
const ENDS: Duration = Duration::from_secs(60);
/// How long a test gives the connection's task to see its end before a held entry goes on.
const SEEN: Duration = Duration::from_millis(300);

/// A fixture whose engines run in `mode`.
pub(super) fn engines(mode: &str) -> Cx {
    cx_with(Some(as_engine(engine_image(mode))), |_| {})
}

/// The blob of the model `hex`.
fn blob(c: &Cx, hex: &str) -> std::path::PathBuf {
    c.x.f.root.join(DATA).join("library/blobs/sha256").join(hex)
}

/// Imports `bytes` over control socket `w`, and answers the create's `model` for it, with the
/// templates' digest that `models.inspect` shows.
pub(super) async fn stored(c: &Cx, w: &mut Wire, bytes: &[u8]) -> Value {
    let path = c.x.f.root.join("import.gguf");
    std::fs::write(&path, bytes).unwrap();
    let r = w.call("models.import", json!({"path": path})).await;
    std::fs::remove_file(&path).unwrap();
    let digest = r["result"]["digest"].as_str().expect("imported").to_owned();
    let r = w.call("models.inspect", json!({"digest": digest})).await;
    let templates = r["result"]["templates_sha256"].clone();
    json!({"kind": "library", "digest": digest, "templates": templates})
}

/// The params of a create with `model`, bound to its connection or not, its `runtime.timeout`
/// as given.
pub(super) fn params(model: &Value, bound: bool, timeout: &str) -> Value {
    let manifest = format!("{HEADER}runtime:\n  timeout: {timeout}\n");
    let mut p = json!({"manifest": manifest, "model": model});
    if bound {
        p["lifetime"] = json!("connection");
    }
    p
}

/// The entries `event` so far.
fn count(c: &Cx, event: &str) -> usize {
    c.x.events.list().iter().filter(|e| *e == event).count()
}

/// The one session, once its engine runs and was asked whether it is ready.
async fn waited_for(c: &Cx) -> SessionInfo {
    until_done(&c.x, "the instance", || {
        count(c, "sandbox.launch") == 2 && c.reg.list().len() == 1
    })
    .await;
    let s = c.reg.list()[0].clone();
    let instance = format!("sp-infer-{}", s.id);
    let asked = || exec_in(&instance, &["test", "-e", "/tmp/asked"]).0 == 0;
    until_done(&c.x, "the engine", asked).await;
    s
}

/// Half-closes `w`, which then closes with no reply within [`ENDS`].
async fn leaves(w: Wire) {
    let Wire { mut r, mut w, .. } = w;
    w.shutdown().await.unwrap();
    let mut reply = String::new();
    let read = tokio::time::timeout(ENDS, r.read_line(&mut reply));
    assert_eq!(read.await.expect("still open").unwrap(), 0, "{reply}");
}

/// Everything of the session is gone, at most [`ENDS`] after `event`; its log ends with
/// `session.closed`, for `reason`, after the one committed sequence of a start whose engine was
/// waited for.
fn assert_ended(c: &Cx, event: Instant, reason: &str) {
    assert!(event.elapsed() < ENDS, "after {:?}", event.elapsed());
    assert!(c.reg.list().is_empty() && !c.x.listed());
    let story: Vec<String> = {
        let mut all = c.x.events.list();
        all.retain(|e| !e.starts_with("rpc.") && !e.starts_with("model."));
        // `session.timeout` has its own place, before the stop.
        all.retain(|e| e != "session.timeout" && e != "session.refuse");
        all
    };
    let whole = [
        "sandbox.launch",
        "session.start",
        "infer.load",
        "sandbox.launch",
        "infer.unload",
        "session.stop",
        "sandbox.stop",
        "sandbox.stop",
        "session.closed",
    ];
    assert_eq!(story, whole);
    for event in ["session.stop", "session.closed"] {
        assert_eq!(c.x.events.args(event).unwrap()["reason"], reason, "{event}");
    }
    assert_eq!(
        c.x.events.args("infer.unload").unwrap()["reason"],
        "stopped"
    );
}

/// The next session with `model` is served, by the same `sallyd`: the slot and the model are free.
async fn assert_the_next_is_served(c: &Cx, model: &Value) {
    let engine = Some(as_engine(engine_image("valid")));
    let next = control(&c.x, &c.reg, &c.hub, &c.library, engine);
    let mut w = connected(&next).0;
    let r = w.call("sessions.create", params(model, true, "1h")).await;
    assert!(r.get("error").is_none(), "the next: {r}");
    let s = c.reg.list()[0].clone();
    assert_answers(&c.x, &s).await;
    let r = w.call("sessions.stop", json!({"id": s.id})).await;
    assert!(r.get("error").is_none(), "{r}");
    c.x.assert_no_crash();
}

/// A connection to `control`, and the task that serves it.
fn connected(control: &Arc<Control<Arc<Registry>>>) -> (Wire, tokio::task::JoinHandle<()>) {
    let (client, server) = tokio::io::duplex(4 << 20);
    let serving = tokio::spawn(Arc::clone(control).serve_stream(server, PEER));
    let (r, w) = split(client);
    let r = BufReader::new(r);
    (Wire { r, w, next: 1 }, serving)
}

/// A create with a model is answered once its engine is ready: the reply, the list and
/// `session.start` name the model and its context, which is the model's own, below the
/// manifest's; `infer.load` and `session.start` name the same limits. Its chats are answered.
/// Without `lifetime` it outlives its connection, with it, it does not. While it runs its model
/// cannot be removed.
#[test]
fn a_model_of_the_library_is_served_from_a_create() {
    rt().block_on(async {
        let c = engines("valid");
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("served")).await;
        let mut other = c.connect();
        let r = other
            .call("sessions.create", params(&model, false, "1h"))
            .await;
        let shown = json!({"kind": "library", "driven": false, "sha256": model["digest"],
                           "context": TRAINED});
        assert_eq!(r["result"]["model"], shown, "{r}");
        drop(other);
        tokio::time::sleep(SEEN).await;
        let listed = w.call("sessions.list", json!({})).await;
        assert_eq!(listed["result"]["sessions"], json!([r["result"]]));

        let load = c.x.events.args("infer.load").unwrap();
        let start = c.x.events.args("session.start").unwrap()["model"].clone();
        assert_eq!(load["digest"], model["digest"]);
        assert_eq!(load["templates"], model["templates"]);
        // The fixture's host has 8 processors.
        assert_eq!(
            (&load["context"], &load["cpus"]),
            (&json!(TRAINED), &json!(7))
        );
        for member in ["context", "cpus", "memory"] {
            assert_eq!(start[member], load[member], "{member}");
        }
        assert!(load["memory"].as_u64().unwrap() > 1 << 30, "{load}");

        let s = c.reg.list()[0].clone();
        assert_answers(&c.x, &s).await;
        let digest = json!({"digest": model["digest"]});
        let r = w.call("models.remove", digest.clone()).await;
        assert_eq!(r["error"]["data"]["reason"], "model_in_use", "{r}");
        let refused = c.x.events.args("model.refuse").unwrap();
        assert_eq!(refused["method"], "models.remove");
        let r = w.call("sessions.stop", json!({"id": s.id})).await;
        assert!(r.get("error").is_none(), "{r}");
        assert_story(&c.x, &["llm.response"], &["stopped"], "request");

        let mut bound = c.connect();
        let r = bound
            .call("sessions.create", params(&model, true, "1h"))
            .await;
        assert!(r.get("error").is_none(), "{r}");
        drop(bound);
        until_done(&c.x, "the bound session's end", || c.reg.list().is_empty()).await;
        let r = w.call("models.remove", digest).await;
        assert!(r.get("error").is_none(), "{r}");
        c.x.assert_no_crash();
    });
}

/// Puts a model under `data` that the library lists and today's parser refuses, as an older
/// `sallyd` with other rules would have left it: its digest. The library's own import cannot
/// make one, so a good model of the same size is imported and its digest replaced in the closed
/// index, which holds it as plain text.
fn plant_refused(data: &Path) -> String {
    let good = gguf("planted");
    let mut bad = good.clone();
    // The version, which the parser no longer knows.
    bad[4..8].copy_from_slice(&9_u32.to_le_bytes());
    let mut h = Hasher::default();
    h.update(&bad);
    let bad_hex = h.finish().as_hex().to_owned();
    std::fs::create_dir_all(data).unwrap();
    std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o700)).unwrap();
    let source = data.join("planted.gguf");
    std::fs::write(&source, &good).unwrap();
    let mut lib = Library::open(data, 0).unwrap();
    let good: Digest = {
        let entry = lib.import_file(&source, None, |_: &Entry| true).unwrap();
        entry.digest().clone()
    };
    drop(lib);
    std::fs::remove_file(&source).unwrap();
    let blobs = data.join("library/blobs/sha256");
    std::fs::remove_file(blobs.join(good.as_hex())).unwrap();
    std::fs::write(blobs.join(&bad_hex), &bad).unwrap();
    let read_only = std::fs::Permissions::from_mode(0o444);
    std::fs::set_permissions(blobs.join(&bad_hex), read_only).unwrap();
    let index = data.join("library/library.db");
    let mut db = std::fs::read(&index).unwrap();
    let (from, to) = (good.as_hex().as_bytes(), bad_hex.as_bytes());
    let mut replaced = 0;
    for at in 0..=db.len() - from.len() {
        if db[at..].starts_with(from) {
            db[at..at + to.len()].copy_from_slice(to);
            replaced += 1;
        }
    }
    assert!(replaced > 0, "the index does not hold the digest as text");
    std::fs::write(&index, db).unwrap();
    bad_hex
}

/// SI-6 at the door: a model that was changed in its place at the same size with its mode put
/// back, one with a second link, one the library no longer lists, one whose templates are not
/// those shown, and one that today's parser refuses. Each create is refused before `podman
/// create`: no container, no session entry, and one `model.refuse` that names the check.
/// Control: in-test, last, the untouched model answers.
#[test]
fn rt_mdl_12_a_model_that_fails_a_check_never_reaches_an_engine() {
    rt().block_on(async {
        let mut planted = String::new();
        let image = Some(as_engine(engine_image("valid")));
        let c = cx_with(image, |data| planted = plant_refused(data));
        let mut w = c.connect();
        let good = stored(&c, &mut w, &gguf("untouched")).await;

        let changed = stored(&c, &mut w, &gguf("changed")).await;
        let path = blob(&c, changed["digest"].as_str().unwrap());
        let mode = |m| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        mode(0o644);
        std::fs::write(&path, &bytes).unwrap();
        mode(0o444);

        let linked = stored(&c, &mut w, &gguf("linked")).await;
        let second = c.x.f.root.join("second-name");
        std::fs::hard_link(blob(&c, linked["digest"].as_str().unwrap()), second).unwrap();

        let unlisted = stored(&c, &mut w, &gguf("unlisted")).await;
        let r = w
            .call("models.remove", json!({"digest": unlisted["digest"]}))
            .await;
        assert!(r.get("error").is_none(), "{r}");

        let mut templates = good.clone();
        templates["templates"] = json!("0".repeat(64));
        let mut refused_today = good.clone();
        refused_today["digest"] = json!(planted);

        for (model, why) in [
            (&changed, "blob_hash_mismatch"),
            (&linked, "blob_linked"),
            (&unlisted, "not_found"),
            (&templates, "templates_mismatch"),
            (&refused_today, "bad_version"),
        ] {
            let before = c.x.events.list().len();
            let r = w.call("sessions.create", params(model, true, "1h")).await;
            assert_eq!(r["error"]["data"]["reason"], why, "{r}");
            let all = c.x.events.list();
            assert_eq!(all[before..], ["rpc.request", "model.refuse"], "{why}");
            let refused = c.x.events.all().pop().unwrap().1;
            assert_eq!(
                refused,
                json!({"method": "sessions.create", "reason": why, "digest": model["digest"],
                       "client": {"uid": PEER.uid, "pid": PEER.pid}})
            );
            assert!(!c.x.listed(), "{why}: a container was made");
        }

        let r = w.call("sessions.create", params(&good, true, "1h")).await;
        assert!(r.get("error").is_none(), "control: {r}");
        assert!(c.x.listed(), "control: its containers are listed");
        let s = c.reg.list()[0].clone();
        assert_answers(&c.x, &s).await;
        let r = w.call("sessions.stop", json!({"id": s.id})).await;
        assert!(r.get("error").is_none(), "{r}");
        c.x.assert_no_crash();
    });
}

/// The client leaves while its engine is waited for, its session bound to it or not: the session
/// ends `disconnect`, everything is gone, and the next model session is served. Control:
/// [`a_model_of_the_library_is_served_from_a_create`].
#[test]
fn a_client_that_leaves_while_its_engine_is_waited_for_ends_its_session() {
    rt().block_on(async {
        for bound in [true, false] {
            let c = engines("never");
            let mut w = c.connect();
            let model = stored(&c, &mut w, &gguf("left")).await;
            w.send("sessions.create", params(&model, bound, "1h")).await;
            waited_for(&c).await;
            let left = Instant::now();
            leaves(w).await;
            assert_ended(&c, left, "disconnect");
            assert_eq!(count(&c, "session.refuse"), 0);
            assert_the_next_is_served(&c, &model).await;
        }
    });
}

/// A stop by id from a second connection reaches a start whose engine is waited for: the session
/// ends `request`, its own client is told, and the next model session is served.
#[test]
fn a_start_with_a_model_is_stopped_from_another_connection() {
    rt().block_on(async {
        let c = engines("never");
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("stopped")).await;
        w.send("sessions.create", params(&model, false, "1h")).await;
        let s = waited_for(&c).await;
        let asked = Instant::now();
        let r = c.connect().call("sessions.stop", json!({"id": s.id})).await;
        assert_eq!(r["result"], json!({"id": s.id}), "{r}");
        let r = w.frame().await;
        assert_eq!(r["error"]["data"]["reason"], "start-failed", "{r}");
        assert_ended(&c, asked, "request");
        assert_eq!(c.x.events.args("session.refuse").unwrap()["id"], s.id);
        assert_the_next_is_served(&c, &model).await;
    });
}

/// `runtime.timeout` ends a start whose engine is waited for: `timeout`, its client is told, and
/// the next model session is served.
#[test]
fn a_start_with_a_model_ends_when_its_time_runs_out() {
    rt().block_on(async {
        let c = engines("never");
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("late")).await;
        let began = Instant::now();
        w.send("sessions.create", params(&model, false, "1m")).await;
        let r = w.frame().await;
        let ran_out = began + Duration::from_secs(60);
        assert!(Instant::now() >= ran_out, "ended early: {r}");
        assert_eq!(r["error"]["data"]["reason"], "start-failed", "{r}");
        assert_eq!(count(&c, "session.timeout"), 1);
        assert_ended(&c, ran_out, "timeout");
        assert_the_next_is_served(&c, &model).await;
    });
}

/// `sallyd` stops while an engine is waited for, in the daemon's own order: the create is dropped
/// first, as the control listener drops it after its grace, then the registry shuts down. The
/// session ends `shutdown`.
#[test]
fn a_shutdown_ends_a_start_whose_engine_is_waited_for() {
    rt().block_on(async {
        let c = engines("never");
        let (mut w, serving) = connected(&c.control);
        let model = stored(&c, &mut w, &gguf("shutdown")).await;
        w.send("sessions.create", params(&model, true, "1h")).await;
        waited_for(&c).await;
        let stopping = Instant::now();
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
        let left = tokio::time::timeout(ENDS, c.reg.shutdown()).await;
        assert_eq!(left.expect("still stopping"), Vec::<String>::new());
        assert_ended(&c, stopping, "shutdown");
        c.x.assert_no_crash();
    });
}

/// The client leaves, or `sallyd` stops, while the workspace launches: no engine is loaded for
/// it, and `session.closed` says which it was.
#[test]
fn a_start_that_ends_at_the_workspaces_launch_loads_no_engine() {
    rt().block_on(async {
        for shutdown in [false, true] {
            let c = engines("never");
            let (mut w, serving) = connected(&c.control);
            let model = stored(&c, &mut w, &gguf("launching")).await;
            let held = c.x.events.held(&["sandbox.launch"]);
            w.send("sessions.create", params(&model, true, "1h")).await;
            c.x.events.until_parked("sandbox.launch", 1).await;
            let event = Instant::now();
            if shutdown {
                serving.abort();
                assert!(serving.await.unwrap_err().is_cancelled());
                let stopping = tokio::spawn({
                    let reg = Arc::clone(&c.reg);
                    async move { reg.shutdown().await }
                });
                tokio::time::sleep(SEEN).await;
                drop(held);
                let left = tokio::time::timeout(ENDS, stopping).await;
                assert_eq!(left.expect("still stopping").unwrap(), Vec::<String>::new());
            } else {
                let left = tokio::spawn(leaves(w));
                tokio::time::sleep(SEEN).await;
                drop(held);
                left.await.unwrap();
            }
            assert!(event.elapsed() < ENDS);
            let mut all = c.x.events.list();
            all.retain(|e| !e.starts_with("rpc.") && !e.starts_with("model."));
            assert_eq!(all, ["sandbox.launch", "sandbox.stop", "session.closed"]);
            let reason = if shutdown { "shutdown" } else { "disconnect" };
            let closed = c.x.events.args("session.closed").unwrap();
            assert_eq!(closed["reason"], reason);
            assert!(c.reg.list().is_empty() && !c.x.listed());
        }
    });
}

/// The client leaves while its model is hashed: no session entry and no container, one refusal
/// that says why, and the model can be removed.
#[test]
fn a_client_that_leaves_during_the_hash_starts_no_session() {
    rt().block_on(async {
        let c = engines("never");
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf_of("hashed", LARGE / 4)).await;
        let digest = Digest::parse(model["digest"].as_str().unwrap()).unwrap();
        let before = c.x.events.list().len();
        w.send("sessions.create", params(&model, false, "1h")).await;
        // In use: the hash runs. The gate refuses, so the model stays.
        let in_use = || {
            let e = c.library.lock().unwrap().remove(&digest, |_: &Entry| false);
            e.unwrap_err().code() == "model_in_use"
        };
        // Asked every millisecond: the hash ends by itself soon.
        let asked = Instant::now();
        while !in_use() {
            assert!(asked.elapsed() < ENDS, "never hashed");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        leaves(w).await;
        let all = c.x.events.list();
        assert_eq!(all[before..], ["rpc.request", "session.refuse"]);
        let refused = c.x.events.args("session.refuse").unwrap();
        assert_eq!(refused["reason"], "start-failed");
        assert_eq!(refused["cause"], "disconnect");
        assert!(!c.x.listed() && c.reg.list().is_empty());
        let r = c
            .connect()
            .call("models.remove", json!({"digest": model["digest"]}))
            .await;
        assert!(r.get("error").is_none(), "{r}");
    });
}
