#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use sally_core::audit::{AuditWriter, MAX_ARGS_BYTES, Redactor, SystemClock, verify};
use sally_core::manifest::AuditLevel;

use super::*;
use crate::daemon::crash::{Crash, MAX_HELD, crash_entry};
use crate::egress::scratch::scratch;
use crate::sandbox::commands::OUTPUT_CAP;
use crate::sandbox::launch::{
    Directories, LaunchError, Made, Subject, abandoned_entry, refusal, stop_failed_entry,
};
use crate::sandbox::orphans::{Orphan, removal_failed_entry};
use crate::sandbox::types::Role;
use crate::sandbox::types::SessionId;

/// Every builder that declares a text, with `text` in each declared place: the entry, the args
/// the daemon chose (exact), and the declared keys.
fn builders(text: &str) -> Vec<(NewEntry, Value, &'static [&'static str])> {
    let s = Subject(SessionId::parse("s-1").unwrap());
    let t = || text.to_owned();
    let stage = json!({"role": "workspace", "resource": "stage_size", "reason": "unmeasurable",
        "limit": 1_073_741_824_u64, "measured": null, "area": "upper 3"});
    let orphan = Orphan {
        container: "a".repeat(64),
        name: "sp-ws-s-1".into(),
        id: "s-1".into(),
    };
    let made = Made {
        probe: Some("sp-probe-ws-s-1".into()),
        container: Some("sp-ws-s-1".into()),
    };
    let crash = Crash {
        task: "agent.sock",
        payload: t(),
    };
    let podman_failed = LaunchError::Command {
        verb: "start",
        msg: t(),
    };
    let lost = LaunchError::Lost(SessionId::parse("s-1").unwrap());
    vec![
        (
            refusal(&s, Role::Workspace, &podman_failed, None, t()),
            json!({"role": "workspace", "reason": "podman"}),
            &["detail", "cleanup"],
        ),
        (
            refusal(&s, Role::Workspace, &lost, Some(t()), t()),
            json!({"role": "workspace", "reason": "launch-lost"}),
            &["detail", "cleanup"],
        ),
        (
            stop_failed_entry(&s, Role::Workspace, "sp-ws-s-1", 3, t()),
            json!({"role": "workspace", "container": "sp-ws-s-1", "attempts": 3}),
            &["detail"],
        ),
        (
            abandoned_entry(&s, Role::Workspace, &made, 10, Directories::Kept, t()),
            json!({"role": "workspace", "container": "sp-ws-s-1", "probe": "sp-probe-ws-s-1",
                "attempts": 10, "directories": "kept"}),
            &["detail"],
        ),
        (
            resource_limit_entry("s-1", stage.clone(), Some(text)),
            stage,
            &["detail"],
        ),
        (
            kill_failed_entry("s-1", "sp-ws-s-1", t()),
            json!({"container": "sp-ws-s-1"}),
            &["detail"],
        ),
        (
            removal_failed_entry(&orphan, "start", t()),
            json!({"container": "sp-ws-s-1", "id": "a".repeat(64), "sweep": "start"}),
            &["detail"],
        ),
        (
            crash_entry(
                NewEntry::new(Actor::Sallyd, "session.crash").session("s-1"),
                &crash,
            ),
            json!({"task": "agent.sock", "reason": "panic"}),
            &["payload"],
        ),
    ]
}

/// RT-AUD-05: every builder that declares a text, its text over the cap (5,000 bytes), just
/// under the style's cut (4,090) and the largest text it holds, all control bytes (six JSON
/// bytes each), written through one real writer: each stored entry keeps every arg the daemon
/// chose, by value; each declared text is a string; `fitted` names the whole args; the log
/// verifies. In-test control: each entry's unfitted args are over the cap, so without the fit
/// it would be the truncation marker.
#[test]
fn rt_aud_05_an_entry_keeps_the_daemons_args_whatever_its_declared_text() {
    assert_eq!((OUTPUT_CAP, MAX_HELD), (64 * 1024, 64 * 1024));
    let dir = scratch("audit-fit", "rt-aud-05");
    let mut w = AuditWriter::open(&dir, Box::new(SystemClock)).unwrap();
    let texts = [
        "d".repeat(5_000),
        "d".repeat(4_090),
        "\u{1}".repeat(OUTPUT_CAP),
    ];
    let mut want = Vec::new();
    for text in &texts {
        for (entry, args, declared) in builders(text) {
            let whole = entry.resolved(&Redactor::default());
            let over = serde_json::to_string(&whole).unwrap().len() > MAX_ARGS_BYTES;
            // Control: the largest held text puts every builder's entry over the cap.
            assert!(
                over || text.len() < OUTPUT_CAP,
                "control: {}",
                entry.event()
            );
            want.push((
                entry.event().to_owned(),
                args,
                declared,
                text.len(),
                over,
                whole,
            ));
            w.append(entry, AuditLevel::Full).unwrap();
        }
    }
    drop(w);
    verify(&dir).unwrap();
    let mut lines = Vec::new();
    for e in std::fs::read_dir(&*dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "jsonl") {
            let text = std::fs::read_to_string(&p).unwrap();
            lines.extend(
                text.lines()
                    .map(|l| serde_json::from_str::<Value>(l).unwrap()),
            );
        }
    }
    assert_eq!(lines.len(), want.len());
    for (line, (event, args, declared, n, over, whole)) in lines.iter().zip(&want) {
        let stored = &line["args"];
        assert_eq!(line["event"], event.as_str());
        let at = format!("{event} at {n}: {stored}");
        let size = serde_json::to_string(stored).unwrap().len();
        assert!(size <= MAX_ARGS_BYTES, "{size} bytes: {at}");
        for (k, v) in args.as_object().unwrap() {
            assert_eq!(stored.get(k), Some(v), "{at}");
        }
        for k in *declared {
            assert!(stored[k].is_string(), "{k}: {at}");
        }
        if *over {
            let whole = serde_json::to_string(whole).unwrap();
            assert_eq!(stored["fitted"]["bytes"], whole.len(), "{at}");
            let sha = {
                use sha2::Digest;
                crate::approvals::action::hex(&sha2::Sha256::digest(whole.as_bytes()))
            };
            assert_eq!(stored["fitted"]["sha256"], sha.as_str(), "{at}");
        } else {
            assert_eq!(stored, whole, "under the cap, stored as resolved: {at}");
        }
    }
}

#[test]
fn a_role_limit_names_the_session_the_role_and_the_counter() {
    use crate::sandbox::cgroup::Resource;
    let s = Subject(SessionId::parse("s-1").unwrap());
    for (role, name) in [(Role::Inference, "inference"), (Role::Harness, "harness")] {
        let e = role_limit_entry(&s, role, Resource::Memory, 2);
        assert_eq!(e.event(), "session.resource_limit");
        assert_eq!(e.decision_value(), Some("deny"));
        assert!(format!("{e:?}").contains("session: Some(\"s-1\")"), "{e:?}");
        assert_eq!(
            e.resolved(&Redactor::default()),
            json!({"role": name, "resource": "memory", "reason": "oom-kill", "count": 2})
        );
        let p = role_limit_entry(&s, role, Resource::Pids, 7);
        assert_eq!(
            p.resolved(&Redactor::default()),
            json!({"role": name, "resource": "pids", "reason": "pids-max", "count": 7})
        );
    }
}

#[test]
fn a_harness_exit_names_the_session_the_role_and_the_reason() {
    use crate::sandbox::harness_exit::HarnessExit;
    let s = Subject(SessionId::parse("s-1").unwrap());
    let e = harness_exit_entry(&s, HarnessExit::Oom, None);
    assert_eq!(e.event(), "harness.exit");
    assert_eq!(e.decision_value(), None);
    assert!(format!("{e:?}").contains("session: Some(\"s-1\")"), "{e:?}");
    assert_eq!(
        e.resolved(&Redactor::default()),
        json!({"role": "harness", "reason": "oom"})
    );
}

/// The bytes of both streams, also when there were none; `output_cut` only when it is so.
#[test]
fn a_harness_exit_counts_the_output_that_was_read() {
    use crate::sandbox::harness_exit::HarnessExit;
    use crate::sandbox::harness_output::OutputRead;
    let s = Subject(SessionId::parse("s-1").unwrap());
    let args = |read| {
        let e = harness_exit_entry(&s, HarnessExit::Done, Some(read));
        e.resolved(&Redactor::default())
    };
    let none = json!({"role": "harness", "reason": "done", "stdout_bytes": 0, "stderr_bytes": 0});
    assert_eq!(args(OutputRead::default()), none);
    let some = OutputRead {
        stdout: 7,
        stderr: 8,
        cut: true,
        report: None,
    };
    let want = json!({"role": "harness", "reason": "done", "stdout_bytes": 7, "stderr_bytes": 8,
                      "output_cut": true});
    assert_eq!(args(some), want);
}

#[test]
fn a_refused_socket_names_the_session_the_role_and_the_check() {
    let s = Subject(SessionId::parse("s-1").unwrap());
    let e = socket_refused_entry(&s, Check::Owner);
    assert_eq!(e.event(), "infer.refuse");
    assert_eq!(e.decision_value(), Some("deny"));
    assert!(format!("{e:?}").contains("session: Some(\"s-1\")"), "{e:?}");
    assert_eq!(
        e.resolved(&Redactor::default()),
        json!({"role": "inference", "check": "owner"})
    );
}

#[test]
fn an_unload_names_the_session_the_role_and_the_reason() {
    use crate::sandbox::unload::UnloadReason;
    let s = Subject(SessionId::parse("s-1").unwrap());
    for r in UnloadReason::ALL {
        let e = unload_entry(&s, r);
        assert_eq!(e.event(), "infer.unload");
        assert_eq!(e.decision_value(), None);
        assert!(format!("{e:?}").contains("session: Some(\"s-1\")"), "{e:?}");
        assert_eq!(
            e.resolved(&Redactor::default()),
            json!({"role": "inference", "reason": r.as_str()})
        );
    }
}
