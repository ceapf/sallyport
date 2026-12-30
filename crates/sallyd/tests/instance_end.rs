//! An inference instance's engine end (#132): its cgroup observer records memory and pids
//! events as they change, while the engine runs on, and its end is one `infer.unload` entry with a reason from the closed
//! list, written once. A stop writes `stopped` before `sandbox.stop`; an engine that ends on its
//! own is `oom` when a reading before its cgroup went counted a memory kill, else `exited` when
//! read after its end, else `killed` (`unload.rs` holds the rule and its unit tests; PROBE_NOTES
//! how often the read is in time). The stand-in engines are test images whose `llama-server`
//! ends by itself.
//!
//! The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use sally_core::manifest::ByteSize;
use sallyd::sandbox::{ImageRef, InferenceRequest, UNLOAD_EVENT};
use serde_json::Value;

mod common;
use common::container::*;

/// The memory limit of the instance whose engine is killed at it.
const MEMORY: u64 = 64 << 20;

/// How long a test waits for an engine that ends by itself to be recorded.
const END_WAIT: Duration = Duration::from_secs(60);

/// A test image whose `llama-server` waits `secs` (past the launch's start checks), then runs
/// `then`.
fn engine_image(secs: u32, then: &str) -> ImageRef {
    let bin = "/usr/local/bin/llama-server";
    image_with(&format!(
        "RUN echo '#!/bin/sh' > {bin} && echo 'sleep {secs}' >> {bin} && echo \"{then}\" >> {bin}\n"
    ))
}

/// A string that doubles until the kernel kills its process at the memory limit.
const MEMORY_BOMB: &str = r#"exec awk 'BEGIN { s = \"x\"; while (1) s = s s }'"#;

/// The same string in a child of the engine, which runs on after the child is killed.
const CHILD_BOMB: &str = r#"awk 'BEGIN { s = \"x\"; while (1) s = s s }'; exec sleep 600"#;

/// The same child, but the engine exits by itself several readings of its counters later (one a
/// second).
const CHILD_BOMB_THEN_EXIT: &str =
    r#"awk 'BEGIN { s = \"x\"; while (1) s = s s }'; sleep 5; exit 0"#;

/// The entries since `from` whose event is `event`.
fn entries(x: &Lx, from: usize, event: &str) -> Vec<Value> {
    x.events
        .all()
        .into_iter()
        .skip(from)
        .filter(|(e, _)| e == event)
        .map(|(_, a)| a)
        .collect()
}

/// There is an entry after `from`, and each one names session `id`.
#[track_caller]
fn assert_named(x: &Lx, from: usize, id: &str) {
    let after: Vec<String> = x.events.debug().into_iter().skip(from).collect();
    assert!(!after.is_empty());
    let session = format!("session: Some({id:?})");
    for e in &after {
        assert!(e.contains(&session), "{e}");
    }
}

/// Waits until an entry of `event` that `wanted` accepts is written after `from`, at most
/// [`END_WAIT`].
async fn written(x: &Lx, from: usize, event: &str, wanted: impl Fn(&Value) -> bool) -> Value {
    let began = Instant::now();
    loop {
        if let Some(a) = entries(x, from, event).into_iter().find(&wanted) {
            return a;
        }
        assert!(began.elapsed() < END_WAIT, "no such {event} entry");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// An instance request on `image`, for the session `tag` made live for it.
fn request(x: &Lx, tag: &str, image: ImageRef) -> InferenceRequest {
    x.live_session(tag);
    let mut req = x.inference(x.model(), tag);
    req.image = as_engine(image);
    req
}

/// A stop of a running engine writes `infer.unload` `stopped`, naming the session, before
/// `sandbox.stop`, and nothing else.
#[test]
fn a_stop_writes_one_unload_stopped_before_sandbox_stop() {
    rt().block_on(async {
        let x = Lx::new();
        x.live_session("i-unload");
        let i = x
            .launcher
            .launch_inference(x.inference(x.model(), "i-unload"))
            .await
            .unwrap();
        let id = i.id().to_owned();
        let from = x.events.all().len();
        x.launcher.stop_role(i).await.unwrap();
        // The observer ends with the handle; a second end written late (a lost write-once, or
        // an observer left running) would show within this wait.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let after: Vec<(String, Value)> = x.events.all().into_iter().skip(from).collect();
        let events: Vec<&str> = after.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(events, [UNLOAD_EVENT, "sandbox.stop"], "{after:?}");
        let unload = &after[0].1;
        assert_eq!(unload["reason"], "stopped");
        assert_eq!(unload["role"], "inference");
        assert_named(&x, from, &id);
    });
}

/// A memory kill in an engine that runs on is recorded when it happens, not at the end: a
/// child of the engine is killed at the instance's limit, and the `session.resource_limit`
/// entry (role `inference`, the session named) is there before any stop, with no engine end.
/// The stop then writes `stopped`: an earlier kill of a child is not the engine's end.
#[test]
fn a_memory_kill_in_a_running_engine_is_recorded_before_any_stop() {
    rt().block_on(async {
        let x = Lx::new();
        let image = engine_image(5, CHILD_BOMB);
        let mut req = request(&x, "i-limit", image);
        req.memory = ByteSize::from_bytes(MEMORY);
        let i = x.launcher.launch_inference(req).await.unwrap();
        let id = i.id().to_owned();
        let from = x.events.all().len();
        let limit = written(&x, from, "session.resource_limit", |a| {
            a["reason"] == "oom-kill"
        })
        .await;
        assert_eq!(limit["role"], "inference", "{limit}");
        assert_named(&x, from, &id);
        // Two more readings: the engine is still running, so no end is written.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(entries(&x, from, UNLOAD_EVENT), Vec::<Value>::new());
        x.launcher.stop_role(i).await.unwrap();
        let ends = entries(&x, from, UNLOAD_EVENT);
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!(ends[0]["reason"], "stopped", "{ends:?}");
    });
}

/// An engine killed at its memory limit ends `oom` when a reading before its cgroup went
/// counted the kill, else `killed`, and nothing else; an `oom` end follows the observer's
/// `session.resource_limit` `oom-kill` entry (role `inference`, the session named). The stop
/// that follows writes no second end. Prints the reason: PROBE_NOTES counts it over runs.
#[test]
fn an_engine_killed_at_its_memory_limit_ends_once_oom_or_killed() {
    rt().block_on(async {
        let x = Lx::new();
        let image = engine_image(5, MEMORY_BOMB);
        let mut req = request(&x, "i-oom", image);
        req.memory = ByteSize::from_bytes(MEMORY);
        let i = x.launcher.launch_inference(req).await.unwrap();
        let id = i.id().to_owned();
        let from = x.events.all().len();
        let unload = written(&x, from, UNLOAD_EVENT, |_| true).await;
        let reason = unload["reason"].as_str().unwrap().to_owned();
        println!("instance end probe: reason={reason}");
        assert!(["oom", "killed"].contains(&reason.as_str()), "{unload}");
        assert_named(&x, from, &id);
        if reason == "oom" {
            let limits = entries(&x, from, "session.resource_limit");
            let oom = limits
                .iter()
                .find(|a| a["reason"] == "oom-kill")
                .unwrap_or_else(|| panic!("{limits:?}"));
            assert_eq!(oom["role"], "inference", "{oom}");
        }
        x.launcher.stop_role(i).await.unwrap();
        assert_eq!(entries(&x, from, UNLOAD_EVENT).len(), 1);
        assert_eq!(entries(&x, from, "sandbox.stop").len(), 1);
    });
}

/// RT-INF-04: a memory kill that was read while the engine ran on is the reason of its own end,
/// though it then exits by itself: `session.resource_limit` `oom-kill`, then one `infer.unload`
/// `oom`. Unlike the leg above it no reading races the end here, so `killed` is no answer. Control:
/// in-test, first, the same engine under the same limit without the kill is never `oom`.
#[test]
fn rt_inf_04_a_memory_kill_before_the_engines_end_is_its_reason() {
    rt().block_on(async {
        let x = Lx::new();
        for (tag, then, killed) in [
            ("i-no-kill", "sleep 5; exit 0", false),
            ("i-kill", CHILD_BOMB_THEN_EXIT, true),
        ] {
            let mut req = request(&x, tag, engine_image(5, then));
            req.memory = ByteSize::from_bytes(MEMORY);
            let i = x.launcher.launch_inference(req).await.unwrap();
            let id = i.id().to_owned();
            let from = x.events.all().len();
            let unload = written(&x, from, UNLOAD_EVENT, |_| true).await;
            let reason = unload["reason"].as_str().unwrap();
            assert_named(&x, from, &id);
            let told: Vec<(String, Value)> = x.events.all().into_iter().skip(from).collect();
            let of = |event: &str| told.iter().position(|(e, _)| e == event);
            let kill = told
                .iter()
                .position(|(e, a)| e == "session.resource_limit" && a["reason"] == "oom-kill");
            if killed {
                assert_eq!(reason, "oom", "{told:?}");
                assert!(kill.is_some() && kill < of(UNLOAD_EVENT), "{told:?}");
            } else {
                assert!(["exited", "killed"].contains(&reason), "control: {told:?}");
                assert_eq!(kill, None, "control: {told:?}");
            }
            x.launcher.stop_role(i).await.unwrap();
            assert_eq!(entries(&x, from, UNLOAD_EVENT).len(), 1);
        }
    });
}

/// An engine that exits by itself ends `exited` when its counters were read after its end,
/// before its cgroup went, else `killed`, once; never `oom`, never `stopped`.
#[test]
fn an_engine_that_exits_by_itself_ends_once_exited_or_killed() {
    rt().block_on(async {
        let x = Lx::new();
        let image = engine_image(5, "exit 0");
        let i = x
            .launcher
            .launch_inference(request(&x, "i-exit", image))
            .await
            .unwrap();
        let from = x.events.all().len();
        let unload = written(&x, from, UNLOAD_EVENT, |_| true).await;
        let reason = unload["reason"].as_str().unwrap();
        println!("instance end probe (exit): reason={reason}");
        assert!(["exited", "killed"].contains(&reason), "{unload}");
        x.launcher.stop_role(i).await.unwrap();
        assert_eq!(entries(&x, from, UNLOAD_EVENT).len(), 1);
    });
}
