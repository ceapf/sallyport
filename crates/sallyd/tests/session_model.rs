//! A session whose harness is served a model (`Registry::start_with_model`), end to end in
//! containers: the instance runs the stand-in engine (`crates/sally-shim/examples`), and the
//! test is the harness, on the session's `llm.sock`. What a loading, a failing and a lost engine
//! do to the start, the chat and the session, and the entries of each (RT-INF-04, and
//! RT-INF-08's container legs).
//!
//! What the engine answers is the stand-in's: the bundled engine is not run here. A leg whose
//! answer is the engine's own ("stand-in" in its test) has its body in `common::served`, which
//! `tests/engine_rows.rs` runs with the bundled engine (but for the engine's folder, whose test
//! needs a shell in the image). The same from a `sessions.create` is
//! `tests/control/library_model.rs`. The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sally_core::manifest::Cpus;
use sally_core::model::fit::EngineSize;
use sallyd::llm::engine::Limits;
use sallyd::sandbox::card::CardError;
use sallyd::sandbox::{EngineKind, ImageRef, LaunchError, UNLOAD_EVENT};
use sallyd::session::{
    ChatSource, ClientLeft, HarnessStart, ModelStart, Registry, SessionInfo, StartError,
    StopOutcome, StopReason,
};
use serde_json::{Value, json};

mod common;
use common::built::client_image;
use common::container::*;
use common::served::*;

/// Above what the stand-in's `grow` mode takes (256 MiB).
const ROOMY: u64 = 1024 * 1024 * 1024;
/// Below it.
const TIGHT: u64 = 64 * 1024 * 1024;
/// The shortest `runtime.timeout` a manifest can set.
const TIMEOUT: Duration = Duration::from_secs(60);
/// One acknowledged risk, which a session's start records before its launch.
const RISKY_SHELL: &str = "tools:\n  builtin: [shell]\n  shell: allow\n  \
                           destructive_requires_approval: false\n  acknowledge_unapproved: [shell]\n";

/// A model start on the stand-in engine in `mode`.
fn model(x: &Lx, mode: &str) -> ModelStart {
    ModelStart {
        model: x.model(),
        image: as_engine(engine_image(mode)),
        kind: EngineKind::Processor,
        size: EngineSize {
            context: CONTEXT,
            memory: ROOMY,
        },
        cpus: Cpus::from_millis(1000),
        limits: Limits::default(),
        harness: None,
        recording: None,
    }
}

/// Stops session `s` at a request.
async fn stop(reg: &Arc<Registry>, s: &SessionInfo) {
    let stopped = reg.stop(&s.id, StopReason::Request).await;
    assert_eq!(stopped, Some(StopOutcome::Stopped));
}

/// A streamed chat that the engine leaves in its middle: the harness has a part of it, and no
/// `[DONE]`.
async fn assert_cut(x: &Lx, s: &SessionInfo) {
    let got = ask(x, s, &chat("hi", true)).await;
    assert_status(&got, "200");
    assert!(got.contains("hello") && !got.contains("[DONE]"), "{got}");
}

/// The containers of session `s` are gone, and another session is served a model: the slot is
/// free and the registry is alive.
async fn assert_the_next_is_served(x: &Lx, reg: &Arc<Registry>, s: &SessionInfo) {
    assert!(!exists(&format!("sp-infer-{}", s.id)));
    assert!(!exists(&s.container));
    let next = start(x, reg, model(x, "valid")).await.unwrap();
    assert_answers(x, &next).await;
    stop(reg, &next).await;
    x.assert_no_crash();
}

/// RT-INF-04, an engine that exits in the middle of a stream: the harness gets a cut stream, the
/// engine's end is written once with its own reason, before `session.stop` `model-lost`, both
/// containers go, and the next session is served a model. Control: in-test, first, a whole chat
/// answered by the same engine, whose session runs on.
#[test]
fn rt_inf_04_an_engine_that_exits_mid_stream_ends_its_session_model_lost() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "exit")).await.unwrap();
        assert_answers(&x, &s).await;
        assert_eq!(reg.list().len(), 1);
        assert_cut(&x, &s).await;
        until_ended(&x, &reg).await;
        let chats = ["llm.response", "llm.response model-lost"];
        assert_story(&x, &chats, &["exited", "killed"], "model-lost");
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// RT-INF-04, an engine killed at its memory limit in the middle of a stream: as one that
/// exits, with the reason `oom`, or `killed` when no reading before its cgroup went counted the
/// kill (PROBE_NOTES, "An inference instance's end"). Control: in-test, first, the same engine
/// takes the same memory under a limit above it, and its stream is whole.
#[test]
fn rt_inf_04_an_engine_killed_at_its_memory_limit_ends_its_session_model_lost() {
    rt().block_on(async {
        let control = Lx::new();
        let reg = registry(&control);
        let s = start(&control, &reg, model(&control, "grow"))
            .await
            .unwrap();
        let got = ask(&control, &s, &chat("hi", true)).await;
        assert!(got.contains("[DONE]"), "{got}");
        stop(&reg, &s).await;
        assert_story(&control, &["llm.response"], &["stopped"], "request");

        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "grow");
        m.size.memory = TIGHT;
        let s = start(&x, &reg, m).await.unwrap();
        assert_cut(&x, &s).await;
        until_ended(&x, &reg).await;
        let chats = ["llm.response model-lost"];
        assert_story(&x, &chats, &["oom", "killed"], "model-lost");
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// RT-INF-09, a session whose containers' memory limits together pass 75% of the host's memory:
/// refused before anything of it is made, no container and no entry, though its workspace and its
/// engine are each within the share, and though its manifest has a risk to record. The smaller
/// workspace and the engine alone are exactly at
/// it: the harness's 1 GiB, always counted, is what passes it. Control: in-test, first, on the
/// same fixture and registry, the same engine limit beside a workspace smaller by that 1 GiB is
/// served: its containers are listed, and its entries, the risk's among them, are recorded.
#[test]
fn rt_inf_09_a_model_past_the_hosts_share_is_refused_with_nothing_made() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let half = HOST_MEMORY.bytes() / 2;
        let begin = |workspace: &str| {
            let mut m = model(&x, "valid");
            m.size.memory = half;
            let manifest = format!("runtime:\n  memory: {workspace}\n{RISKY_SHELL}");
            let v = x.f.validated(&manifest);
            let reg = Arc::clone(&reg);
            async move { reg.start_with_model(Arc::new(v), m).await }
        };
        let s = begin("3GiB").await.unwrap();
        assert!(x.listed(), "control: its containers are listed");
        assert_answers(&x, &s).await;
        let entries = x.events.list();
        for made in [
            "manifest.acknowledged_risk",
            "sandbox.launch",
            "session.start",
        ] {
            assert!(
                entries.iter().any(|e| e == made),
                "control: {made}: {entries:?}"
            );
        }
        stop(&reg, &s).await;
        assert!(!x.listed(), "control: nothing is left of it");
        let before = x.events.list();
        assert_eq!(before.last().unwrap(), "session.closed", "control");

        for workspace in ["12GiB", "4GiB"] {
            let e = begin(workspace).await.unwrap_err();
            assert!(matches!(e, StartError::HostMemory(_)), "{workspace}: {e}");
            assert!(!x.listed(), "{workspace}: a container was made");
            assert_eq!(x.events.list(), before, "{workspace}: an entry was written");
            assert!(reg.list().is_empty());
        }
    });
}

/// RT-INF-02, with an engine that serves (stand-in): `/run/sallyport` in its container holds
/// `infer.sock` alone. Control: in-test, first, the same `ls` shows a second file while there is one.
#[test]
fn rt_inf_02_the_engines_folder_holds_only_its_socket() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "valid")).await.unwrap();
        assert_answers(&x, &s).await;
        let ls = "ls -A /run/sallyport";
        let with_a_second = format!("echo s > /run/sallyport/second && {ls}");
        let (code, out) = inside(&s, &with_a_second).await;
        let names: Vec<&str> = out.split_whitespace().collect();
        // Both are listed; that nothing else is, is the assertion after this one.
        let both = ["infer.sock", "second"].iter().all(|n| names.contains(n));
        assert!(code == 0 && both, "control: {code} {names:?}");
        let (code, out) = inside(&s, &format!("rm /run/sallyport/second && {ls}")).await;
        assert_eq!((code, out.trim()), (0, "infer.sock"));
        stop(&reg, &s).await;
    });
}

/// RT-AG-16, an engine's backstop is its own session's: the instance that a session starts has
/// the `--timeout` of that session's manifest and no fixed one, as its workspace has, and its
/// harness. Control: in-test, a session with another `runtime.timeout` gives its containers another.
#[test]
fn rt_ag_16_an_instance_has_its_own_sessions_backstop() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        for (timeout, backstop) in [("7m", "1109"), ("31m", "2549")] {
            let v = x.f.validated(&format!("runtime:\n  timeout: {timeout}\n"));
            let mut m = model(&x, "valid");
            m.harness = Some(HarnessStart::of(common::task()).0);
            let s = reg.start_with_model(Arc::new(v), m).await.unwrap();
            let [engine, harness] = ["infer", "h"].map(|role| format!("sp-{role}-{}", s.id));
            for name in [engine, harness, s.container.clone()] {
                let inspect = ["inspect", "--format", "{{.Config.Timeout}}", &name];
                let got = x.hermetic(&inspect.map(str::to_owned)).await;
                assert_eq!(got.trim(), backstop, "{timeout}: {name}");
            }
            stop(&reg, &s).await;
        }
    });
}

/// `script` run by a shell inside the instance of session `s`: beside the engine, in its cgroup
/// and under its seccomp profile. Its exit code and output.
async fn inside(s: &SessionInfo, script: &str) -> (i32, String) {
    let (c, script) = (format!("sp-infer-{}", s.id), script.to_owned());
    let run = move || exec_in(&c, &["sh", "-c", &script]);
    tokio::task::spawn_blocking(run).await.unwrap()
}

/// RT-INF-09, a process bomb in the engine's container: it stops at the role's 64 processes, the
/// kernel refusing the rest; the host still forks, `sallyd` ends the session as ever, and the
/// next one is served a model. Control: in-test, first, a few processes in the same container
/// all start and end, and none is refused.
#[test]
fn rt_inf_09_a_process_bomb_in_the_engines_container_stops_at_its_limit() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "valid")).await.unwrap();
        let cg = instance_cgroup(&x, &s).await;
        assert_eq!(cg.number("pids.max"), MAX_TASKS);
        let few = "for i in 1 2 3 4 5; do sleep 1 & done; wait; echo ended";
        let (code, out) = inside(&s, few).await;
        assert_eq!((code, out.trim()), (0, "ended"));
        assert_eq!(cg.counter("pids.events", "max"), 0, "control: refused");

        let bomb = "(b() { b | b & }; b) >/dev/null 2>&1 & echo started";
        let (code, out) = inside(&s, bomb).await;
        assert_eq!((code, out.trim()), (0, "started"));
        let deadline = Instant::now() + BOUND;
        while cg.counter("pids.events", "max") == 0 {
            assert!(Instant::now() < deadline, "no process was refused");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let peak = cg.number("pids.peak");
        assert!(peak <= MAX_TASKS, "{peak}");
        let host = std::process::Command::new("true").status().unwrap();
        assert!(host.success(), "the host still forks");
        stop(&reg, &s).await;
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// RT-INF-09, a CPU spin in the engine's container: four busy loops together get the instance's
/// one CPU and no more, throttled by the kernel. Control: in-test, first, the same loops in an
/// instance launched with four CPUs use more than one.
#[test]
fn rt_inf_09_a_cpu_spin_in_the_engines_container_stays_in_its_limit() {
    const SPIN: &str = "for i in 1 2 3 4; do (while :; do :; done) >/dev/null 2>&1 & done";
    /// One CPU, and what a quota per 100 ms lets a window of [`SPAN`] show above it.
    const ONE: f64 = 1.1;
    const SPAN: Duration = Duration::from_secs(3);
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "valid");
        m.cpus = Cpus::from_millis(4000);
        let s = start(&x, &reg, m).await.unwrap();
        assert_eq!(inside(&s, SPIN).await.0, 0);
        let cg = instance_cgroup(&x, &s).await;
        let deadline = Instant::now() + BOUND;
        // A busy host gives the loops their CPUs late, never more than the limit.
        while cg.cpus_over(SPAN / 3).await <= ONE {
            assert!(Instant::now() < deadline, "control: never above one CPU");
        }
        stop(&reg, &s).await;

        let s = start(&x, &reg, model(&x, "valid")).await.unwrap();
        assert_eq!(inside(&s, SPIN).await.0, 0);
        let cg = instance_cgroup(&x, &s).await;
        let deadline = Instant::now() + BOUND;
        while cg.counter("cpu.stat", "nr_throttled") == 0 {
            assert!(Instant::now() < deadline, "never throttled");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let used = cg.cpus_over(SPAN).await;
        assert!(used <= ONE, "{used} CPUs");
        stop(&reg, &s).await;
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// RT-INF-04, an engine that ends while no chat is with it: its session does not run on without
/// a model, and another session is then served one. Control: in-test, first, a chat it answers.
#[test]
fn rt_inf_04_an_engine_that_ends_between_chats_ends_its_session_model_lost() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "valid")).await.unwrap();
        is_lost_between_chats(&x, &reg, &s).await;
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// An engine's end is seen, and ends its session, while the log hangs at the entry of a limit it
/// reached before: that session's workspace is not kept by the log. Control, in-test: both
/// containers run when the entry is seen waiting, and it is held until the workspace is gone.
#[test]
fn an_engines_end_is_seen_while_the_entry_of_a_limit_waits() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "valid")).await.unwrap();
        let held = x.events.held(&["session.resource_limit"]);
        ends_with_its_limits_entry_held(&x, &s).await;
        let end = Instant::now() + Duration::from_secs(30);
        while exists(&s.container) {
            assert!(Instant::now() < end, "the log keeps the workspace");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(x.events.args("session.resource_limit"), None, "control");
        drop(held);
        until_ended(&x, &reg).await;
        let all = x.events.list();
        let at = |event: &str| all.iter().position(|e| e == event);
        let limit = at("session.resource_limit").expect("the limit's entry");
        assert!(Some(limit) < at(UNLOAD_EVENT), "{all:?}");
        assert_eq!(all.last().unwrap(), "session.closed");
    });
}

/// `s`'s sandbox reaches its process limit, whose entry the caller holds, and then its engine is
/// killed.
async fn ends_with_its_limits_entry_held(x: &Lx, s: &SessionInfo) {
    let engine = format!("sp-infer-{}", s.id);
    // One process past the limit for each that the shell may still start.
    let many = "for i in $(seq 80); do sleep 60 & done >/dev/null 2>&1";
    let _ = inside(s, many).await;
    x.events.until_parked("session.resource_limit", 1).await;
    assert!(exists(&engine) && exists(&s.container), "control: both run");
    let killed = podman(&["kill", &engine]);
    assert!(killed.status.success(), "{killed:?}");
}

/// The entry of a limit that the log refuses once the engine has ended is an oplog line like any
/// other: the observer that asked for it still hears of it while it writes the engine's end.
/// Control, in-test: that end waits behind the entry when the log refuses it.
#[test]
fn a_limits_entry_refused_after_the_engines_end_is_named_in_the_oplog() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "valid")).await.unwrap();
        let held = x.events.held(&["session.resource_limit"]);
        ends_with_its_limits_entry_held(&x, &s).await;
        let end = Instant::now() + Duration::from_secs(20);
        while x.launcher.entries_waiting(&s.id) < 2 {
            assert!(Instant::now() < end, "control: the engine's end waits too");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        x.events.fail(&["session.resource_limit"]);
        drop(held);
        until_ended(&x, &reg).await;
        assert_eq!(x.events.args("session.resource_limit"), None, "refused");
        let text = x.oplog_text();
        let named = |l: &&str| {
            l.contains("audit entry not written") && l.contains("session.resource_limit")
        };
        assert_eq!(text.lines().filter(named).count(), 1, "{text}");
    });
}

/// RT-INF-08, a loading engine in a container (stand-in: it answers 503 for a while and then
/// 200). The start waits for it, and the first chat is answered. The listing names the model by
/// its digest, with its context; `session.start` has the engine's limits too, and the digest of the
/// chat templates that `infer.load` has. Nothing says that there is a harness.
#[test]
fn rt_inf_08_a_start_waits_for_a_loading_engine() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let m = model(&x, "loading");
        let digest = m.model.entry().digest().as_hex().to_owned();
        let shown =
            json!({"kind": "library", "driven": false, "sha256": digest, "context": CONTEXT});
        let mut recorded = shown.clone();
        recorded["templates"] = json!(m.model.templates_digest().as_hex());
        recorded["cpus"] = json!(1);
        recorded["memory"] = json!(ROOMY);
        let began = Instant::now();
        let s = start(&x, &reg, m).await.unwrap();
        // Four 503s with a pause of 250 ms after each.
        assert!(began.elapsed() >= Duration::from_secs(1));
        let begun = x.events.args("session.start").unwrap();
        assert_eq!(begun["model"], recorded);
        assert!(begun.get("harness").is_none(), "{begun}");
        let loaded = x.events.args("infer.load").unwrap();
        assert_eq!(loaded["templates"], recorded["templates"]);
        assert_eq!(json!(reg.list()[0].model), shown);
        answers_whole_and_streamed(&x, &s).await;
        stop(&reg, &s).await;
        assert_story(&x, &["llm.response"; 2], &["stopped"], "request");
        // An engine that only loads is no refusal (RT-INF-06's control).
        assert_eq!(refused(&x), Vec::<Value>::new());
    });
}

/// The arguments of every `infer.refuse` entry, oldest first.
fn refused(x: &Lx) -> Vec<Value> {
    let all = x.events.all().into_iter();
    all.filter(|(e, _)| e == "infer.refuse")
        .map(|(_, args)| args)
        .collect()
}

/// RT-INF-06 (a) and (b), through the engine's client: an engine that puts a link and then a file
/// at its socket's name before it listens is not connected to, and each check that refused is one
/// `infer.refuse` entry that names it, however often the start asks. Control: in-test, the same
/// engine is reached once it listens there, and its chat is answered; and
/// `rt_inf_08_a_start_waits_for_a_loading_engine`, a start that waits with no such entry.
#[test]
fn rt_inf_06_a_refused_socket_is_an_entry_that_names_the_check() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "planted")).await.unwrap();
        assert_answers(&x, &s).await;
        stop(&reg, &s).await;
        let named = |check: &str| json!({"role": "inference", "check": check});
        assert_eq!(refused(&x), [named("link"), named("type")]);
        assert_story(&x, &["llm.response"], &["stopped"], "request");
        x.assert_no_crash();
    });
}

/// RT-INF-06 with RT-AUD-03: a session stopped while the entry of a refused socket is being
/// written, by an attempt the stop gave up, waits for that entry although both containers are
/// gone, and `session.closed` is still its last. Control: in-test, the stop ends once the entry
/// is let through.
#[test]
fn rt_inf_06_a_stop_waits_for_the_entry_of_a_refused_socket() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let held = x.events.held(&["infer.refuse"]);
        let begun = tokio::spawn({
            let (reg, m) = (Arc::clone(&reg), model(&x, "linked"));
            let validated = Arc::new(x.f.validated(""));
            async move { reg.start_with_model(validated, m).await }
        });
        let count = |event: &str| x.events.list().iter().filter(|e| *e == event).count();
        until(&x, "the instance", || count("sandbox.launch") == 2).await;
        x.events.until_parked("infer.refuse", 1).await;
        let id = reg.list()[0].id.clone();
        let left = [format!("sp-infer-{id}"), format!("sp-ws-{id}")];
        assert!(left.iter().all(|c| exists(c)), "control: {left:?}");
        let mut stop = tokio::spawn({
            let (reg, id) = (Arc::clone(&reg), id.clone());
            async move { reg.stop(&id, StopReason::Request).await }
        });
        // Gone, not only stopping: what is left of the stop then takes no time of its own.
        until(&x, "both ends", || !left.iter().any(|c| exists(c))).await;
        assert_eq!(count("sandbox.stop"), 2);
        let early = tokio::time::timeout(Duration::from_secs(1), &mut stop).await;
        assert!(early.is_err(), "the stop did not wait for the entry");
        assert_eq!((count("session.closed"), reg.list().len()), (0, 1));
        assert_eq!(refused(&x), Vec::<Value>::new());
        drop(held);
        assert_eq!(stop.await.unwrap(), Some(StopOutcome::Stopped));
        let e = begun.await.unwrap().unwrap_err();
        assert!(matches!(e, StartError::Stopped { .. }), "{e}");
        assert_eq!(refused(&x), [json!({"role": "inference", "check": "link"})]);
        assert_eq!(x.events.list().last().unwrap(), "session.closed");
        x.assert_no_crash();
    });
}

/// RT-INF-08, an engine that is never ready: the start fails at its limit, 10 s here, and within
/// [`BOUND`] after it. The limit is well above what the two launches take by themselves (2.3 s
/// measured), so a start that did not wait would come too early. The engine's end
/// says `deadline`, and the session ends `start-failed`, before the caller is answered. Control:
/// `rt_inf_08_a_start_waits_for_a_loading_engine`, on the same path.
#[test]
fn rt_inf_08_an_engine_that_is_never_ready_fails_the_start() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "never");
        let limit = Duration::from_secs(10);
        m.limits.ready = limit;
        let began = Instant::now();
        let e = start(&x, &reg, m).await.unwrap_err();
        let took = began.elapsed();
        assert!(matches!(e, StartError::Engine { .. }), "{e}");
        assert!(took >= limit && took < limit + BOUND, "{took:?}");
        assert!(reg.list().is_empty(), "ended before the answer");
        assert_story(&x, &[], &["deadline"], "start-failed");
        let next = start(&x, &reg, model(&x, "valid")).await.unwrap();
        assert_answers(&x, &next).await;
        stop(&reg, &next).await;
    });
}

/// A podman whose `create` of a container whose name begins with `prefix` fails after the real
/// one made it (`<at>/made` says that it did). Otherwise the real one.
fn failing_podman(at: &Path, real: &Path, prefix: &str) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nv=; skip=\nfor a; do\n\
             if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
             done\n\
             case \"$v $*\" in create*\" {prefix}\"*)\n\
             '{real}' \"$@\" || exit $?\n\
             : > '{at}/made'\n\
             exit 125 ;;\n\
             esac\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// A start with a model whose workspace, whose instance and whose wait for the engine fail in
/// turn: the log of each is one sequence, whole, with no entry of a chat, and `session.closed` is
/// the last of a session that began. Nothing of the session is left.
#[test]
fn a_start_that_fails_at_each_step_has_one_sequence_of_entries() {
    // Refused by the launcher: no session began, so none is closed.
    const WORKSPACE: &[&str] = &["sandbox.launch", "sandbox.refuse"];
    const INSTANCE: &[&str] = &[
        "sandbox.launch",
        "session.start",
        "infer.load",
        "sandbox.launch",
        "sandbox.refuse",
        "session.stop",
        "sandbox.stop",
        "session.closed",
    ];
    const READY: &[&str] = &[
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
    rt().block_on(async {
        for (step, prefix, whole) in [
            ("workspace", "sp-ws-", WORKSPACE),
            ("instance", "sp-infer-", INSTANCE),
            ("readiness", "sp-none-", READY),
        ] {
            let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("session-model-{step}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let _cleanup = RemoveOnDrop(dir.clone());
            let x = Lx::with_podman(|real| failing_podman(&dir, real, prefix));
            let reg = registry(&x);
            let mut m = model(&x, "never");
            m.limits.ready = Duration::from_secs(2);
            let e = start(&x, &reg, m).await.unwrap_err();
            let created = dir.join("made").exists();
            if step == "readiness" {
                assert!(matches!(e, StartError::Engine { .. }) && !created, "{e}");
            } else {
                assert!(matches!(e, StartError::Launch(_)) && created, "{step}: {e}");
                let refused = x.events.args("sandbox.refuse").unwrap();
                assert_eq!(refused["reason"], "podman", "{step}");
                assert_eq!(refused["cleanup"], "removed", "{step}");
            }
            assert!(reg.list().is_empty() && !x.listed(), "{step}");
            assert_eq!(x.events.list(), whole, "{step}");
            for event in ["session.stop", "session.closed"] {
                if let Some(args) = x.events.args(event) {
                    assert_eq!(args["reason"], "start-failed", "{step}: {event}");
                }
            }
            x.assert_no_crash();
        }
    });
}

/// A start for the graphics card has its engine launched there and nowhere else: the launcher is
/// told that this host has none, so it refuses the launch, no model is loaded, and the session
/// ends. Control: the same model and image for the processor are served by the next session.
#[test]
fn a_start_for_the_card_is_launched_there_or_not_at_all() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "valid");
        m.kind = EngineKind::Card;
        let e = start(&x, &reg, m).await.unwrap_err();
        assert!(
            matches!(
                &e,
                StartError::Launch(LaunchError::Card(CardError::Unsupported(_)))
            ),
            "{e:?}"
        );
        assert!(reg.list().is_empty() && !x.listed());
        assert_eq!(
            x.events.list(),
            [
                "sandbox.launch",
                "session.start",
                "sandbox.refuse",
                "session.stop",
                "sandbox.stop",
                "session.closed",
            ]
        );
        let refused = x.events.args("sandbox.refuse").unwrap();
        assert_eq!(refused["reason"], "gpu-unsupported", "{refused}");
        assert_eq!(
            x.events.args("session.stop").unwrap()["reason"],
            "start-failed"
        );
        let next = start(&x, &reg, model(&x, "valid")).await.unwrap();
        assert_answers(&x, &next).await;
        stop(&reg, &next).await;
        x.assert_no_crash();
    });
}

/// RT-AG-09, a session whose engine is still waited for: `runtime.timeout` ends it as it ends any
/// other session, long before the wait's own limit (300 s), and the start is told once the
/// session is gone. Control: `rt_inf_08_an_engine_that_is_never_ready_fails_the_start`, the same
/// engine at the wait's limit, which ends `deadline` and `start-failed`.
#[test]
fn rt_ag_09_a_session_past_its_timeout_is_stopped_while_its_engine_is_waited_for() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let manifest = "runtime:\n  memory: 1GiB\n  timeout: 1m\n";
        let validated = Arc::new(x.f.validated(manifest));
        // Before the clock: it may build the engine's image, or wait for another test that does.
        let never = model(&x, "never");
        let began = Instant::now();
        let started = reg.start_with_model(validated, never).await;
        let took = began.elapsed();
        let e = started.unwrap_err();
        assert!(matches!(e, StartError::Stopped { .. }), "{e}");
        assert!(
            took >= TIMEOUT && took < TIMEOUT * 2,
            "ended after {took:?}"
        );
        assert!(reg.list().is_empty(), "ended before the answer");
        let all = x.events.all();
        let at = |event: &str| {
            let found = all.iter().enumerate().filter(|(_, (e, _))| e == event);
            let found: Vec<usize> = found.map(|(i, _)| i).collect();
            assert_eq!(found.len(), 1, "{event}: {all:#?}");
            found[0]
        };
        let timeout = at("session.timeout");
        assert_eq!(all[timeout].1["timeout_secs"], TIMEOUT.as_secs());
        assert!(timeout < at(UNLOAD_EVENT), "{all:#?}");
        assert_story(&x, &[], &["stopped"], "timeout");
        let next = start(&x, &reg, model(&x, "valid")).await.unwrap();
        assert_answers(&x, &next).await;
        stop(&reg, &next).await;
    });
}

/// RT-INF-08, a stop reaches a start whose engine is still waited for: the session ends for the
/// stop's own reason, and the start is told within [`BOUND`] of the stop, where the wait's own
/// limit is 300 s. So does a shutdown, which does not wait for the start.
#[test]
fn rt_inf_08_a_session_is_stopped_while_its_engine_is_waited_for() {
    rt().block_on(async {
        for reason in [StopReason::Request, StopReason::Shutdown] {
            let x = Lx::new();
            let reg = registry(&x);
            let begun = tokio::spawn({
                let (reg, m) = (Arc::clone(&reg), model(&x, "never"));
                let validated = Arc::new(x.f.validated(""));
                async move { reg.start_with_model(validated, m).await }
            });
            // The engine runs, and is asked.
            until(&x, "the instance", || {
                let all = x.events.all();
                let launch = all.iter().filter(|(e, _)| e == "sandbox.launch");
                launch.count() == 2 && !reg.list().is_empty()
            })
            .await;
            let id = reg.list()[0].id.clone();
            let asked = ["test", "-e", "/tmp/asked"];
            let instance = format!("sp-infer-{id}");
            until(&x, "the engine", || exec_in(&instance, &asked).0 == 0).await;
            let asked_to_stop = Instant::now();
            if reason == StopReason::Shutdown {
                assert_eq!(reg.shutdown().await, Vec::<String>::new());
            } else {
                let stopped = reg.stop(&id, reason).await;
                assert_eq!(stopped, Some(StopOutcome::Stopped));
            }
            let e = begun.await.unwrap().unwrap_err();
            let took = asked_to_stop.elapsed();
            assert!(
                matches!(&e, StartError::Stopped { id: named } if *named == id),
                "{e}"
            );
            assert!(took < BOUND, "{reason:?}: {took:?}");
            assert_story(&x, &[], &["stopped"], reason.as_str());
        }
    });
}

/// A start on `reg` with an engine that is never ready, and its client's signal.
fn begin_watched(
    x: &Lx,
    reg: &Arc<Registry>,
) -> (
    ClientLeft,
    tokio::task::JoinHandle<Result<SessionInfo, StartError>>,
) {
    let left = ClientLeft::default();
    let source = ChatSource::Model(Box::new(model(x, "never")));
    let validated = Arc::new(x.f.validated(""));
    let (reg, told) = (Arc::clone(reg), left.clone());
    let begun = tokio::spawn(async move { reg.start_watched(validated, source, told).await });
    (left, begun)
}

/// A client that leaves while the engine is waited for ends the session, `disconnect`, long
/// before the wait's limit, and the start is told once it is gone. The next session is served.
#[test]
fn a_client_that_leaves_ends_a_session_whose_engine_is_waited_for() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let (left, begun) = begin_watched(&x, &reg);
        let launched = || {
            let all = x.events.list();
            all.iter().filter(|e| *e == "sandbox.launch").count() == 2 && !reg.list().is_empty()
        };
        until(&x, "the instance", launched).await;
        let id = reg.list()[0].id.clone();
        let asked = ["test", "-e", "/tmp/asked"];
        let instance = format!("sp-infer-{id}");
        until(&x, "the engine", || exec_in(&instance, &asked).0 == 0).await;
        left.tell();
        let e = begun.await.unwrap().unwrap_err();
        assert!(
            matches!(&e, StartError::Left { id: named, stop: StopOutcome::Stopped } if *named == id),
            "{e:?}"
        );
        assert!(reg.list().is_empty() && !x.listed(), "gone at the answer");
        assert_story(&x, &[], &["stopped"], "disconnect");
        let next = start(&x, &reg, model(&x, "valid")).await.unwrap();
        assert_answers(&x, &next).await;
        stop(&reg, &next).await;
    });
}

/// A client that leaves while the instance launches: the launch is not cut, the start is answered
/// once it and the session's stop have both ended, and nothing of the instance is left. The
/// session's stop waits for the launch by itself; that the start waits for it too is not shown.
#[test]
fn a_client_that_leaves_during_the_engines_launch_leaves_no_instance() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let held = x.events.held(&["infer.load"]);
        let (left, mut begun) = begin_watched(&x, &reg);
        x.events.until_parked("infer.load", 1).await;
        left.tell();
        let early = tokio::time::timeout(Duration::from_secs(1), &mut begun).await;
        assert!(early.is_err(), "answered while the instance launched");
        drop(held);
        let e = begun.await.unwrap().unwrap_err();
        assert!(
            matches!(
                e,
                StartError::Left {
                    stop: StopOutcome::Stopped,
                    ..
                }
            ),
            "{e:?}"
        );
        assert!(reg.list().is_empty() && !x.listed(), "gone at the answer");
        for event in ["session.stop", "session.closed"] {
            assert_eq!(x.events.args(event).unwrap()["reason"], "disconnect");
        }
        assert_eq!(x.events.list().last().unwrap(), "session.closed");
        let next = start(&x, &reg, model(&x, "valid")).await.unwrap();
        assert_answers(&x, &next).await;
        stop(&reg, &next).await;
    });
}

/// A client that leaves while `session.start` is written, after the workspace's launch: the
/// session ends, `disconnect`, and no engine is launched for it.
#[test]
fn a_client_that_leaves_before_the_engines_launch_gets_none() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let held = x.events.held(&["session.start"]);
        let (left, begun) = begin_watched(&x, &reg);
        x.events.until_parked("session.start", 1).await;
        left.tell();
        drop(held);
        let e = begun.await.unwrap().unwrap_err();
        assert!(matches!(e, StartError::Left { .. }), "{e:?}");
        assert_eq!(
            x.events.list(),
            [
                "sandbox.launch",
                "session.start",
                "session.stop",
                "sandbox.stop",
                "session.closed"
            ]
        );
        for event in ["session.stop", "session.closed"] {
            assert_eq!(x.events.args(event).unwrap()["reason"], "disconnect");
        }
        assert!(!x.listed());
    });
}

/// RT-INF-08, an engine that closes its connection in the middle of a stream and runs on: the
/// harness gets a cut stream, the engine's own end is waited for and does not come, and the
/// session ends `model-lost` with the engine's end `malformed`. Control: in-test, first, a whole
/// chat answered by the same engine, whose session runs on.
#[test]
fn rt_inf_08_an_engine_that_cuts_its_stream_and_runs_on_is_lost() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "early")).await.unwrap();
        assert_answers(&x, &s).await;
        assert_eq!(reg.list().len(), 1);
        assert_cut(&x, &s).await;
        until_ended(&x, &reg).await;
        let chats = ["llm.response", "llm.response model-lost"];
        assert_story(&x, &chats, &["malformed"], "model-lost");
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// RT-INF-08, an engine that works for ever on what a tool's schema holds (stand-in: what such a
/// schema costs it): the chat's total limit passes, the session ends `model-lost` with the
/// engine's end `deadline`, and the next session is served a model. Control: in-test, first, a
/// chat without that schema is answered.
#[test]
fn rt_inf_08_an_engine_that_spins_is_lost_at_the_total_limit() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "spin");
        let total = Duration::from_secs(3);
        m.limits.total = total;
        let s = start(&x, &reg, m).await.unwrap();
        assert_answers(&x, &s).await;
        let got = ends_a_costly_chat(&x, &s, total).await;
        assert_status(&got, "502");
        until_ended(&x, &reg).await;
        let chats = ["llm.response", "llm.response model-lost"];
        assert_story(&x, &chats, &["deadline"], "model-lost");
        assert_the_next_is_served(&x, &reg, &s).await;
    });
}

/// RT-INF-08, an engine that refuses a chat with a status of its own (stand-in: a prompt past
/// the context is a 400, a schema it does not know a 500): the harness gets the broker's fixed
/// 502 and none of the engine's bytes, and the session runs on. Control: the engine answers its
/// readiness route with 200, so the start succeeds.
#[test]
fn rt_inf_08_a_chat_the_engine_refuses_leaves_the_session_running() {
    rt().block_on(async {
        let past: fn(bool) -> Value = past_the_context;
        for (status, body) in [(400, past), (500, unknown_schema)] {
            let x = Lx::new();
            let reg = registry(&x);
            let m = model(&x, &status.to_string());
            let s = start(&x, &reg, m).await.unwrap();
            refuses(&x, &s, body, status).await;
            stop(&reg, &s).await;
            let refused = ["llm.response engine-error"; 2];
            assert_story(&x, &refused, &["stopped"], "request");
        }
    });
}

/// RT-INF-08, a harness that leaves in the middle of a reply, through the real relay in its own
/// container: the relay can only pass the close on as a half-close, and the chat ends all the
/// same. The stand-in serves one connection at a time and says nothing more, so no failed write
/// tells of the close: its connection ends within 1 s of the client's end, on the kernel's clock,
/// and it answers the next chat. Control: in-test, the connection was open until the client was
/// ended.
#[test]
fn rt_inf_08_a_harness_that_leaves_through_the_relay_frees_the_engine() {
    leaves_through_the_relay(test_image());
}

/// The image job: the same leg with the harness on the built image, the clients added and the
/// harness's command replaced by one that idles. The engine is the stand-in: the built one would
/// need a model to load (#482).
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harness_that_leaves_frees_the_engine() {
    leaves_through_the_relay(client_image("harness"));
}

/// RT-INF-08's assertions on a harness on `image` that leaves.
fn leaves_through_the_relay(image: ImageRef) {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "silent");
        // Far past the harness's leaving: were that not seen, the engine would be lost here.
        m.limits.gap = Duration::from_secs(20);
        let s = start(&x, &reg, m).await.unwrap();
        let next = Duration::from_secs(10);
        let (leaves, proof) = (Leaves::OnTime, Proof::Text);
        let (began, left) =
            is_freed_by_a_harness_that_leaves(&x, &s, image, leaves, next, proof).await;
        let ended = ["cat", "/tmp/ended"];
        let (code, ended) = exec_in(&format!("sp-infer-{}", s.id), &ended);
        assert_eq!(code, 0, "{ended}");
        let ended = uptime(&ended);
        println!("the engine's connection ended {:.2} s after", ended - left);
        assert!(ended - left < 1.0, "began {began}, left {left}: {ended}");
        // Less the clock's steps.
        let stayed = f64::from(STAYS) - 0.02;
        assert!(
            ended - began >= stayed,
            "began {began}, left {left}: {ended}"
        );
        stop(&reg, &s).await;
    });
}

/// RT-FS-10, a session with a model as the registry serves it: its harness finds exactly
/// `agent.sock` and `llm.sock`, each the user's own at 0600, and has a chat answered through the
/// relay's `127.0.0.1:8080`. Control: a session without a model has `agent.sock` alone
/// (`rpc.rs`, `rt_fs_10_agent_sock_serves_the_harness_in_both_lifecycles`).
#[test]
fn rt_fs_10_a_session_with_a_model_serves_its_harness_two_sockets() {
    has_two_sockets(test_image());
}

/// The image job: the same with the harness on the built image, the clients added and the harness's
/// command replaced by one that idles.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harness_has_a_chat_on_its_two_sockets() {
    has_two_sockets(client_image("harness"));
}

/// RT-FS-10's assertions on the harness, on `image`, of a session with a model.
fn has_two_sockets(image: ImageRef) {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let m = model(&x, "valid");
        let digest = m.model.entry().digest().as_hex().to_owned();
        let s = start(&x, &reg, m).await.unwrap();
        let h = harness(&x, &s, image).await;
        sockets_are_exactly(h.name(), &["agent.sock", "llm.sock"]).await;
        let models = "wget -q -O - http://127.0.0.1:8080/v1/models";
        let (code, out) = within(h.name(), models).await;
        assert_eq!(code, 0, "{out}");
        let models: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(models["data"][0]["id"], json!(digest));
        let (code, out) = within(h.name(), &wget_chat(&chat("hi", false))).await;
        assert_eq!(code, 0, "{out}");
        assert!(out.contains(r#""content":"hello""#), "{out}");
        x.launcher.stop_role(h).await.unwrap();
        stop(&reg, &s).await;
    });
}

/// What `tests/engine_rows.rs` asks of the bundled engine, asked of the stand-in, so that these
/// two bodies are run by CI: a limit of one token ends a chat with `length`, and an instance's
/// processes are counted at their peak.
#[test]
fn the_token_limit_and_the_process_count_are_read() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "valid")).await.unwrap();
        stops_at_the_token_limit(&x, &s).await;
        stays_below_its_process_limit(&x, &s, Proof::Text).await;
        stop(&reg, &s).await;
    });
}

/// The bodies that `tests/engine_rows.rs` runs with a model that thinks, asked of a stand-in that
/// does (`thinks`). A small limit goes into its thoughts: its reply has no text and counts its
/// tokens. With room for more, its text comes, whole and streamed.
#[test]
fn a_model_that_thinks_is_known_by_its_tokens() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let mut m = model(&x, "thinks");
        m.size.context = WIDE;
        let s = start(&x, &reg, m).await.unwrap();
        let mut short = chat("Say hello.", false);
        short["max_tokens"] = json!(SHORT);
        let reply = whole(&ask(&x, &s, &short).await);
        assert!(!Proof::Text.holds(&reply, SHORT), "{reply}");
        assert!(Proof::Tokens.holds(&reply, SHORT), "{reply}");
        assert_eq!(reply["choices"][0]["finish_reason"], "length", "{reply}");
        short["stream"] = json!(true);
        let got = ask(&x, &s, &short).await;
        assert!(!Proof::Text.holds_streamed(&got), "{got}");
        stays_below_its_process_limit(&x, &s, Proof::Tokens).await;
        answers_both_ways(&x, &s, Proof::Text, ROOM_TO_THINK).await;
        stop(&reg, &s).await;
    });
}

/// The same for a harness that leaves while the model thinks, once it has the stream's first event,
/// as `tests/engine_rows.rs` has it: the next chat is answered long before that stream would have
/// ended, which takes 10 s. By hand, with the broker reading on when nobody takes the stream any
/// more, it is not.
#[test]
fn a_harness_that_leaves_a_model_that_thinks_frees_the_engine() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry(&x);
        let s = start(&x, &reg, model(&x, "thinks")).await.unwrap();
        let next = Duration::from_secs(3);
        let (leaves, proof) = (Leaves::Begun, Proof::Tokens);
        let _ = is_freed_by_a_harness_that_leaves(&x, &s, test_image(), leaves, next, proof).await;
        stop(&reg, &s).await;
    });
}

/// What counts as an answer by its tokens: an end by itself or at the limit, and from one token
/// to the limit. No token, one too many, no count and another end do not.
#[test]
fn an_answer_has_from_one_token_to_its_limit() {
    let reply = |finish: &str, usage: Value| {
        let message = json!({"role": "assistant", "content": ""});
        json!({"choices": [{"index": 0, "message": message, "finish_reason": finish}],
               "usage": usage})
    };
    let made = |n: u32| json!({"completion_tokens": n});
    for (finish, usage, holds) in [
        ("length", made(SHORT), true),
        ("stop", made(1), true),
        ("length", made(0), false),
        ("length", made(SHORT + 1), false),
        ("length", json!({"total_tokens": 9}), false),
        ("length", Value::Null, false),
        ("tool_calls", made(1), false),
    ] {
        let reply = reply(finish, usage);
        assert_eq!(Proof::Tokens.holds(&reply, SHORT), holds, "{reply}");
        assert!(!Proof::Text.holds(&reply, SHORT), "{reply}");
    }
}
