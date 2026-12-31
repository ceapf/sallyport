//! Each refusal's reason, event and text, and the checks that decide one.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use serde_json::json;

use super::*;
use crate::daemon::crash::JOIN_PANICKED;

/// A failed command's stderr is its error text whole (trimmed) up to the
/// bound, and withheld whole past it: no byte of it, never a cut that a mask could miss.
#[test]
fn stderr_is_whole_up_to_the_bound_and_withheld_past_it() {
    let max = 24;
    assert_eq!(
        stderr_text(b"  no such container\n", max),
        "no such container"
    );
    let at = "z".repeat(max);
    assert_eq!(stderr_text(at.as_bytes(), max), at);
    let over = "z".repeat(max + 1);
    let withheld = stderr_text(over.as_bytes(), max);
    assert_eq!(withheld, "stderr withheld: over 24 bytes");
    assert!(!withheld.contains('z'));
    assert_eq!(stderr_text(&[0xff, b'a'], max), "\u{fffd}a");
}

/// #173: a successful command's stdout is parsed, so it is kept
/// whole and untrimmed up to the bound and refused past it, with a constant text that holds
/// no byte of it.
#[test]
fn stdout_is_whole_up_to_the_bound_and_refused_past_it() {
    let max = 24;
    assert_eq!(stdout_text("ps", b" a\n", max).unwrap(), " a\n");
    let at = "z".repeat(max);
    assert_eq!(stdout_text("ps", at.as_bytes(), max).unwrap(), at);
    let over = "z".repeat(max + 1);
    match stdout_text("ps", over.as_bytes(), max) {
        Err(e @ LaunchError::Command { verb: "ps", .. }) => {
            let text = e.to_string();
            assert_eq!(text, "podman ps: stdout refused: over 24 bytes");
            assert!(!text.contains('z'));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(stdout_text("ps", &[0xff, b'a'], max).unwrap(), "\u{fffd}a");
}

fn sid() -> SessionId {
    SessionId::parse("s-1").unwrap()
}

/// A launch task that ends without sending is `Lost`, naming its session; a
/// sent result passes through unchanged.
#[tokio::test]
async fn a_launch_that_sent_nothing_is_lost_and_names_its_session() {
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<u8, LaunchError>>();
    drop(tx);
    match received(rx, sid()).await {
        Err(LaunchError::Lost(s)) => assert_eq!(s.as_str(), "s-1"),
        other => panic!("{other:?}"),
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    tx.send(Ok(7u8)).unwrap();
    assert_eq!(received(rx, sid()).await.unwrap(), 7);
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<u8, LaunchError>>();
    tx.send(Err(LaunchError::NoDefaultImage)).unwrap();
    assert!(matches!(
        received(rx, sid()).await,
        Err(LaunchError::NoDefaultImage)
    ));
}

#[test]
fn a_config_mismatch_has_its_own_event_and_reason() {
    let e = LaunchError::ConfigMismatch(crate::sandbox::oci::Mismatch::new(
        "process.capabilities.bounding",
        "not empty",
    ));
    assert_eq!(e.event(), "sandbox.config_mismatch");
    assert_eq!(e.reason(), "config-mismatch");
    assert_eq!(
        e.detail(),
        "sandbox.config_mismatch: process.capabilities.bounding: not empty"
    );
    let m = LaunchError::MountMismatch(crate::sandbox::inside::Mismatch {
        guest: "/w".into(),
        why: "moved".into(),
    });
    assert_eq!(m.event(), "sandbox.mount_mismatch");
    assert_eq!(LaunchError::NoDefaultImage.event(), "sandbox.refuse");
}

/// A link found by the mount-link probe, a config file found there and a failed probe step
/// are three refusals, none a mount mismatch; each names only the guest path or the step.
#[test]
fn what_the_mount_link_probe_finds_and_its_own_failure_have_their_own_reasons() {
    let link = LaunchError::MountLink(Refused {
        dest: "/workspace/b/c".into(),
        why: "not reached without a link".into(),
    });
    assert_eq!(link.event(), "sandbox.refuse");
    assert_eq!(link.reason(), "mount-link");
    assert_eq!(
        link.to_string(),
        "image link at a mount destination: /workspace/b/c: not reached without a link"
    );
    let config = LaunchError::EngineConfig(Refused {
        dest: "/etc/x.ini".into(),
        why: "the image holds it".into(),
    });
    assert_eq!(config.event(), "sandbox.refuse");
    assert_eq!(config.reason(), "engine-config");
    assert_eq!(
        config.to_string(),
        "the engine's image may hold nothing at this path: /etc/x.ini: the image holds it"
    );
    let probe = LaunchError::Probe {
        step: "init",
        msg: "podman init: exit 125".into(),
    };
    assert_eq!(probe.event(), "sandbox.refuse");
    assert_eq!(probe.reason(), "probe");
    assert_eq!(
        probe.to_string(),
        "mount-link probe init: podman init: exit 125"
    );
}

#[test]
fn only_running_as_the_checked_pid_counts() {
    assert!(running_as("true 42\n", 42).is_ok());
    for bad in ["false 0", "true 43", "true 42 x", "", "TRUE 42"] {
        let e = running_as(bad, 42).unwrap_err();
        assert!(matches!(e, LaunchError::NotRunning(_)), "{bad:?}");
        assert_eq!(e.reason(), "not-running");
        assert!(e.to_string().contains("expected running as pid 42"), "{e}");
    }
}

/// A harness with no image to run names the harness field, with the
/// workspace's reason.
#[test]
fn a_missing_harness_image_names_its_field() {
    let e = LaunchError::NoHarnessImage;
    assert_eq!(e.reason(), "no-default-image");
    assert_eq!(e.event(), "sandbox.refuse");
    assert_eq!(
        e.to_string(),
        "harness.image: no bundled harness image is installed; the manifest must name a \
         digest-pinned image"
    );
}

/// A harness or instance outside a live session, or without its
/// directories, is `no-session`; a second harness is `overlap`; an instance while the model
/// slot is held is `model-busy`, naming the container; a changed pin has its own reason.
#[test]
fn role_refusals_have_their_own_reasons() {
    let not_live = LaunchError::from(HarnessClaimError::NotLive("s".into()));
    assert_eq!(not_live.reason(), "no-session");
    assert_eq!(not_live.event(), "sandbox.refuse");
    let claimed = LaunchError::from(HarnessClaimError::Claimed("s".into()));
    assert_eq!(claimed.reason(), "overlap");
    assert_eq!(claimed.detail(), "session s already has a harness (sp-h-s)");
    let not_live = LaunchError::from(InstanceClaimError::NotLive("s".into()));
    assert_eq!(not_live.reason(), "no-session");
    assert_eq!(not_live.event(), "sandbox.refuse");
    let busy = LaunchError::from(InstanceClaimError::Busy("s".into()));
    assert_eq!(busy.reason(), "model-busy");
    assert_eq!(busy.event(), "sandbox.refuse");
    assert!(busy.detail().contains("sp-infer-s"), "{busy}");
    let dirs = LaunchError::NoSession(DirError {
        path: "/d".into(),
        msg: "gone".into(),
        reused: false,
    });
    assert_eq!(dirs.reason(), "no-session");
    assert_eq!(dirs.detail(), "session directory: /d: gone");
    let pin = LaunchError::from(PinError {
        path: "/p".into(),
        msg: "moved".into(),
    });
    assert_eq!(pin.reason(), "mount-changed");
    assert_eq!(pin.event(), "sandbox.refuse");
    assert_eq!(pin.detail(), "pinned path: /p: moved");
}

/// A card that cannot be used refuses the launch with the card's own reason and text. A container
/// whose root cannot be opened is a mount mismatch, as for every other thing pinned in it.
#[test]
fn a_card_that_cannot_be_used_refuses_with_its_own_reason() {
    let text = || "why".to_owned();
    for (e, event, reason) in [
        (
            CardError::Unsupported(text()),
            "sandbox.refuse",
            "gpu-unsupported",
        ),
        (CardError::Driver(text()), "sandbox.refuse", "gpu-driver"),
        (CardError::Memory(text()), "sandbox.refuse", "gpu-driver"),
        (
            CardError::Late(Duration::from_secs(3)),
            "sandbox.refuse",
            "gpu-driver",
        ),
        (CardError::Unended, "sandbox.refuse", "gpu-driver"),
        (
            CardError::Container(text()),
            "sandbox.mount_mismatch",
            "mount-mismatch",
        ),
    ] {
        let said = e.to_string();
        let e = LaunchError::from(e);
        assert_eq!((e.event(), e.reason()), (event, reason));
        assert_eq!(e.detail(), said);
    }
}

/// An engine on the card that is not running after its start names the card as a possible cause,
/// since it ends by itself when it cannot use it. The processor's text, and every other error's,
/// stay as they are.
#[test]
fn an_engine_on_the_card_that_ended_at_once_names_the_card() {
    let ended = || LaunchError::NotRunning("state \"false 0\"".into());
    let told = |e, kind| {
        let e = naming_the_card(e, kind);
        (e.reason(), e.to_string())
    };
    let plain = "the container is not running after start: state \"false 0\"";
    assert_eq!(
        told(ended(), EngineKind::Processor),
        ("not-running", plain.to_owned())
    );
    assert_eq!(
        told(ended(), EngineKind::Card),
        (
            "not-running",
            format!("{plain}; the graphics card or its driver may be the cause")
        )
    );
    let other = LaunchError::Internal("x".into());
    assert_eq!(
        told(other, EngineKind::Card),
        ("internal", "internal: x".to_owned())
    );
}

/// The commit in `images.lock` and the one in the image's label `sallyport.engine-commit` are
/// each held to the model checks' own: another, a missing or a malformed one is
/// `engine-mismatch`, and the text says which of the two is at fault and how, and what to
/// run. A malformed label is not shown.
#[test]
fn an_engine_of_another_commit_is_refused_naming_the_lock_or_the_label() {
    let lock = |commit: &str| {
        let text = format!("engine_commit={commit}\n");
        let lock = crate::daemon::bundled::parse_lock(text.as_bytes()).unwrap();
        lock.engine_commit.unwrap()
    };
    assert!(known_engine(Some(&lock(ENGINE_COMMIT))).is_ok());
    let other = "0".repeat(40);
    let steps = ": run `make images`, then `make images-install`, then restart sallyd";
    for (bundled, named) in [(Some(lock(&other)), other.as_str()), (None, "missing")] {
        let e = known_engine(bundled.as_ref()).unwrap_err();
        assert_eq!(e.reason(), "engine-mismatch");
        assert_eq!(e.event(), "sandbox.refuse");
        let want = format!("engine_commit is {named}, and");
        assert!(e.detail().contains(&want), "{e}");
        assert!(e.detail().contains(ENGINE_COMMIT), "{e}");
        assert!(e.detail().ends_with(steps), "{e}");
    }
    let labelled = |label: &str| {
        let config = json!({"Labels": {"other": "x", "sallyport.engine-commit": label}});
        labelled_engine(&ImageConfig::parse(config.to_string().as_bytes()).unwrap())
    };
    let says = |what: &str| {
        format!(
            "the inference image's label sallyport.engine-commit is {what}, and this \
             sallyd's model checks are for engine commit {ENGINE_COMMIT}{steps}"
        )
    };
    assert!(labelled(ENGINE_COMMIT).is_ok());
    let fault = |r: Result<(), LaunchError>| {
        let e = r.unwrap_err();
        assert_eq!(e.reason(), "engine-mismatch");
        assert_eq!(e.event(), "sandbox.refuse");
        let text = e.detail();
        let LaunchError::EngineMismatch(f) = e else {
            panic!("{e:?}")
        };
        (f, text)
    };
    let (f, text) = fault(labelled(&other));
    assert_eq!(f, EngineFault::LabelOther(lock(&other)));
    assert_eq!(text, says(&other));
    for bad in [
        String::new(),
        "1".repeat(39),
        "1".repeat(41),
        ENGINE_COMMIT.to_uppercase(),
        format!("g{}", "1".repeat(39)),
        format!("{ENGINE_COMMIT}\n"),
    ] {
        let (f, text) = fault(labelled(&bad));
        assert_eq!(f, EngineFault::LabelMalformed, "{bad:?}");
        assert_eq!(text, says("not 40 lowercase hex digits"));
    }
    for none in [
        &b"{}"[..],
        br#"{"Labels":null}"#,
        br#"{"Labels":{"a":"b"}}"#,
    ] {
        let (f, text) = fault(labelled_engine(&ImageConfig::parse(none).unwrap()));
        assert_eq!(f, EngineFault::LabelMissing);
        assert_eq!(text, says("missing"));
    }
}

/// The card's image says `card` in its label `sallyport.engine-kind`, and the processor's has no
/// such label: each is `engine-mismatch` in the other's launch, and so is any other text. The
/// refusal says what to run and does not show the label.
#[test]
fn an_image_of_the_other_kind_of_engine_is_refused() {
    let config = |labels: serde_json::Value| {
        ImageConfig::parse(json!({"Labels": labels}).to_string().as_bytes()).unwrap()
    };
    let kind = |text: &str| config(json!({"a": "b", "sallyport.engine-kind": text}));
    let none = [
        config(serde_json::Value::Null),
        config(json!({"a": "card"})),
        ImageConfig::default(),
    ];
    assert_eq!(labelled_kind(&kind("card"), EngineKind::Card), Ok(()));
    for c in &none {
        assert_eq!(labelled_kind(c, EngineKind::Processor), Ok(()));
        assert_eq!(
            labelled_kind(c, EngineKind::Card),
            Err(KindFault::NotTheCards)
        );
    }
    for text in ["card", "", "processor", "Card", "card\n", "\u{1b}[31m"] {
        assert_eq!(
            labelled_kind(&kind(text), EngineKind::Processor),
            Err(KindFault::NotTheProcessors),
            "{text:?}"
        );
        if text != "card" {
            assert_eq!(
                labelled_kind(&kind(text), EngineKind::Card),
                Err(KindFault::NotTheCards),
                "{text:?}"
            );
        }
    }
    let steps = "`, then `make images-install`, then restart sallyd";
    for (fault, run) in [
        (KindFault::NotTheProcessors, "make images"),
        (KindFault::NotTheCards, "make images-gpu"),
    ] {
        let e = LaunchError::from(fault);
        assert_eq!(e.reason(), "engine-mismatch");
        assert_eq!(e.event(), "sandbox.refuse");
        let text = e.detail();
        assert!(text.contains("label sallyport.engine-kind"), "{text}");
        assert!(text.ends_with(&format!(": run `{run}{steps}")), "{text}");
    }
}

/// RT-FS-16: a mount point beneath a mount is its own reason, not a changed mount.
#[test]
fn a_mount_point_beneath_a_mount_is_mount_beneath() {
    let e = LaunchError::from(ScanError::MountBeneath {
        mount: 0,
        rel: "nested".into(),
    });
    assert_eq!(e.reason(), "mount-beneath");
    assert_eq!(e.event(), "sandbox.refuse");
    assert!(e.detail().contains("\"nested\" is where"), "{}", e.detail());
}

/// RT-SUP-06: a storage root outside its directory refuses every launch with its own
/// reason, naming the root and the directory.
#[test]
fn a_storage_root_outside_is_storage_root() {
    let e = LaunchError::StorageRoot(crate::sandbox::storage::Outside {
        root: "graph",
        path: "/srv/store".into(),
        resolved: None,
        within: "/h/share".into(),
        var: "XDG_DATA_HOME",
    });
    assert_eq!(e.reason(), "storage-root");
    assert_eq!(e.event(), "sandbox.refuse");
    assert_eq!(
        e.detail(),
        "storage: podman's graph root /srv/store is not inside /h/share (XDG_DATA_HOME); \
         move it there"
    );
}

/// RT-FS-27: a host whose core dumps go to a socket refuses every launch with its own reason,
/// naming the setting and what to do.
#[test]
fn a_core_pattern_with_a_socket_is_core_pattern() {
    let e = LaunchError::CorePattern(StartError::CoreSocket);
    assert_eq!(e.reason(), "core-pattern");
    assert_eq!(e.event(), "sandbox.refuse");
    assert_eq!(
        e.detail(),
        "host: /proc/sys/kernel/core_pattern begins with @: the kernel gives a sandbox's memory \
         to that socket when a program in it crashes, whatever its core limit; set another \
         core_pattern"
    );
}

#[test]
fn a_lost_launch_is_launch_lost_with_a_fixed_detail() {
    let e = LaunchError::Lost(sid());
    assert_eq!(e.reason(), "launch-lost");
    assert_eq!(e.detail(), "the launch task ended without a result");
}

/// A launch task that panicked is refused `internal` with a fixed detail,
/// never tokio's text (the panic message escaped, before the writer's mask).
#[tokio::test]
async fn a_panicked_launch_task_is_internal_with_a_fixed_detail() {
    let h = tokio::task::spawn_blocking(|| panic!("sp-q\"uote-vvvvvvvvvvvv"));
    let e = join_err(h.await.unwrap_err());
    assert_eq!(e.reason(), "internal");
    assert_eq!(e.detail(), format!("internal: {JOIN_PANICKED}"));
    assert_eq!(e.to_string(), format!("internal: {JOIN_PANICKED}"));
}

/// A launch whose cgroup event files cannot be opened is refused
/// `cgroup-events`, and the detail names the step that failed.
#[test]
fn unopenable_cgroup_events_refuse_naming_the_step() {
    let e = LaunchError::CgroupEvents("memory.events: No such file or directory".into());
    assert_eq!(e.reason(), "cgroup-events");
    assert_eq!(
        e.detail(),
        "cgroup events: memory.events: No such file or directory"
    );
}
