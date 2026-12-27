//! Unit tests of the launch module's pure helpers and refusal reasons (moved from `launch.rs`).
#![allow(clippy::unwrap_used)]

use std::path::Path;

use super::*;

#[test]
fn audit_text_is_capped_at_a_character_boundary() {
    assert_eq!(capped("short"), "short");
    let long = "é".repeat(AUDIT_TEXT_CAP);
    let c = capped(&long);
    assert!(c.len() <= AUDIT_TEXT_CAP + "…".len());
    assert!(c.ends_with('…'));
}

/// The session directories made before their blocking section ends are the failed launch's to
/// remove however it ends: with a value, with an error or by a panic. Only those it names.
#[tokio::test]
async fn the_directories_made_before_a_panic_are_recorded() {
    fn step(end: u8) -> impl FnOnce(&MadeDirs) -> Result<u8, DirError> + Send + 'static {
        move |made| {
            made.add(Path::new("/run/s"));
            match end {
                0 => Ok(7),
                1 => Err(DirError {
                    path: "/data/s".into(),
                    msg: "full".into(),
                    reused: false,
                }),
                _ => panic!("after the first directory"),
            }
        }
    }
    let run = [PathBuf::from("/run/s")];
    let mut p = Progress::default();
    assert_eq!(recorded(&mut p, step(0)).await.unwrap(), 7);
    assert_eq!(p.dirs, run);
    let mut p = Progress::default();
    let e = recorded(&mut p, step(1)).await.unwrap_err();
    assert!(matches!(e, LaunchError::Dirs(_)), "{e}");
    assert_eq!(p.dirs, run);
    let mut p = Progress::default();
    let e = recorded(&mut p, step(2)).await.unwrap_err();
    assert!(matches!(e, LaunchError::Internal(_)), "{e}");
    assert_eq!(p.dirs, run, "a panic keeps what was made");
}

/// A declared detail keeps `capped`'s format, and a form of a live
/// session's secret straddling the cut is masked whole before it. Control: the detail
/// capped before it is declared (the old builders).
#[test]
fn a_declared_detail_is_masked_before_its_cut_in_the_capped_format() {
    let value = "q\"u\\o\x01te-secret-value-0123456789";
    let r = sally_core::audit::Redactor::new([("Y", value)]);
    let detail = |raw: &str, r: &sally_core::audit::Redactor| {
        NewEntry::new(Actor::Sallyd, "sandbox.stop_failed")
            .text("detail", raw, DETAIL_STYLE)
            .resolved(r)["detail"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    for raw in ["short".to_owned(), "é".repeat(AUDIT_TEXT_CAP)] {
        assert_eq!(detail(&raw, &r), capped(&raw));
    }
    // At the stated max: a command's stderr held whole up to
    // OUTPUT_CAP, forms throughout.
    let cap = crate::sandbox::commands::OUTPUT_CAP;
    assert_eq!(cap, 64 * 1024, "the size DETAIL_STYLE's doc quotes");
    assert!(cap >= AUDIT_TEXT_CAP);
    let largest = value.repeat(cap / value.len());
    let text = format!(
        "exit status: 125: {}",
        error::stderr_text(largest.as_bytes(), cap)
    );
    let shown = detail(&text, &r);
    assert!(shown.contains("[REDACTED:Y]"), "{}", &shown[..60]);
    assert!(shown.len() <= AUDIT_TEXT_CAP + "…".len());
    for w in value.as_bytes().windows(8) {
        assert!(!shown.contains(std::str::from_utf8(w).unwrap()));
    }
    // Past it, a long secret repeated, its last copy straddling OUTPUT_CAP: masking
    // shrinks the text, so a cut at OUTPUT_CAP would leave a partial copy inside the
    // audit cut. Withheld whole, nothing of it is shown. Control: the old cut.
    let long = format!("long-secret-{}", "k0123456789".repeat(90));
    let rl = sally_core::audit::Redactor::new([("L", long.as_str())]);
    let over = long.repeat(cap / long.len() + 1);
    let text = format!(
        "exit status: 125: {}",
        error::stderr_text(over.as_bytes(), cap)
    );
    let shown = detail(&text, &rl);
    assert!(shown.starts_with("exit status: 125: "), "{shown}");
    for w in long.as_bytes().windows(8) {
        let w = std::str::from_utf8(w).unwrap();
        assert!(!shown.contains(w), "{w:?} in {shown}");
    }
    let straddle = format!("{}{value}", "x".repeat(AUDIT_TEXT_CAP - 20));
    let shown = detail(&straddle, &r);
    assert!(
        shown.ends_with("[REDACTED:Y]"),
        "{}",
        &shown[shown.len() - 40..]
    );
    for w in value.as_bytes().windows(8) {
        assert!(!shown.contains(std::str::from_utf8(w).unwrap()));
    }
}

/// An entry with a long declared detail keeps its other args through the real writer: the
/// detail is cut to fit, never the whole args replaced by the truncation marker. A detail
/// over the style's cut and one just under it.
#[test]
fn a_long_detail_keeps_the_entrys_args_through_the_writer() {
    for n in [5_000, 4_090] {
        let e = NewEntry::new(Actor::Sallyd, "sandbox.stop_failed")
            .args(serde_json::json!({ "container": "c" }))
            .text("detail", "d".repeat(n), DETAIL_STYLE);
        let line = crate::written::written(e);
        assert_eq!(line["args"]["container"], "c", "{n}: {line}");
        assert!(line["args"]["detail"].is_string(), "{n}: {line}");
    }
}

/// A launch task that panicked with a live form in its message (quote,
/// backslash, non-printable) is refused with the fixed detail; no run of the form. Control:
/// tokio's text (the old `join_err`) escapes the message before the writer's mask.
#[tokio::test]
async fn a_panicked_launch_tasks_detail_holds_no_byte_of_its_message() {
    let value = "q\"u\\o\x01te-secret-value-0123456789";
    let r = sally_core::audit::Redactor::new([("Y", value)]);
    let h = tokio::task::spawn_blocking(move || panic!("scan of {value} failed"));
    let e = join_err(h.await.unwrap_err());
    let v = NewEntry::new(Actor::Sallyd, "sandbox.refuse")
        .text("detail", e.to_string(), DETAIL_STYLE)
        .resolved(&r);
    let shown = v["detail"].as_str().expect("the detail is logged");
    assert_eq!(
        shown,
        format!("internal: {}", crate::daemon::crash::JOIN_PANICKED)
    );
    for w in value.as_bytes().windows(8) {
        let w = std::str::from_utf8(w).unwrap();
        assert!(!shown.contains(w), "{w:?} in {shown}");
    }
}

/// #48: a session over the descriptor budget is refused `fd-budget`, the
/// message naming needed, free and limit; an overlap keeps its own reason.
#[test]
fn an_fd_budget_refusal_has_its_own_reason() {
    use crate::sandbox::budget::FdRefusal;
    use crate::sandbox::overlap::ReserveError;
    let e = LaunchError::from(ReserveError::FdBudget(FdRefusal {
        needed: 256,
        free: 100,
        limit: 512,
    }));
    assert_eq!(e.reason(), "fd-budget");
    let msg = e.to_string();
    assert!(
        msg.contains("256") && msg.contains("100") && msg.contains("512"),
        "{msg}"
    );
    let dup = LaunchError::from(ReserveError::Duplicate("a".into()));
    assert_eq!(dup.reason(), "overlap");
}

/// A session past the daemon's live-session limit is refused `session-limit`, the message
/// naming both numbers and the way out. TODO(#203): a container test of the audit entry and
/// that nothing is created, for this reason and `fd-budget`.
#[test]
fn rt_ag_18_a_session_limit_refusal_has_its_own_reason() {
    use crate::sandbox::budget::SessionLimit;
    use crate::sandbox::overlap::ReserveError;
    let e = LaunchError::from(ReserveError::SessionLimit(SessionLimit {
        live: 64,
        limit: 64,
    }));
    assert_eq!(e.reason(), "session-limit");
    assert_eq!(e.event(), "sandbox.refuse");
    assert_eq!(
        e.to_string(),
        "64 sessions are live, the daemon's limit is 64 (stop a session)"
    );
}

/// A session refused for the threads that ended sessions left behind has a reason of its own.
#[test]
fn a_refusal_for_stuck_threads_has_its_own_reason() {
    use crate::sandbox::overlap::{InstanceClaimError, ReserveError};
    use crate::sandbox::threads::StuckThreads;
    let left = StuckThreads { left: 8 };
    for e in [
        LaunchError::from(ReserveError::StuckThreads(left.clone())),
        LaunchError::from(InstanceClaimError::StuckThreads(left)),
    ] {
        assert_eq!(e.reason(), "stuck-threads");
        assert_eq!(e.event(), "sandbox.refuse");
    }
}

/// No manifest image and no bundled default.
#[test]
fn a_missing_default_image_has_its_own_reason() {
    let e = LaunchError::NoDefaultImage;
    assert_eq!(e.reason(), "no-default-image");
    assert_eq!(
        e.to_string(),
        "runtime.image: no bundled workspace image is installed; the manifest must name a \
         digest-pinned image"
    );
}

#[test]
fn a_listener_failure_has_its_own_reason() {
    let e = LaunchError::Egress(EgressError::Listener(std::io::ErrorKind::AddrInUse.into()));
    assert_eq!(e.reason(), "egress-listener");
    assert!(e.to_string().starts_with("network: net.sock: "), "{e}");
}

/// Task 9a-3: each refusal of a session's credentials names its cause; a malformed `{basic}`
/// grant is a `secret-grant` like any other (Task 9b).
#[test]
fn a_missing_secret_and_an_unreadable_store_have_their_own_reasons() {
    use crate::egress::inject::CredentialsError;
    use sally_core::secrets::SecretsError;
    let missing = LaunchError::Egress(CredentialsError::Missing("GH".into()).into());
    assert_eq!(missing.reason(), "secret-missing");
    assert_eq!(
        missing.to_string(),
        "network: secret GH: not in the secrets store"
    );
    let store = LaunchError::Egress(EgressError::Store(SecretsError::TooLarge));
    assert_eq!(store.reason(), "secret-store");
    assert!(
        store.to_string().starts_with("network: secrets store: "),
        "{store}"
    );
    // A collective refusal, so its own reason and no secret named.
    let filler = LaunchError::Egress(CredentialsError::NoFiller.into());
    assert_eq!(filler.reason(), "secret-filler");
    assert_eq!(
        filler.to_string(),
        "network: no redaction filler: every candidate occurs in a secret form"
    );
    for other in [
        CredentialsError::Format("GH".into()),
        CredentialsError::Header("GH".into()),
        CredentialsError::Duplicate {
            host: "a.mock.test".into(),
            header: "authorization".into(),
        },
        CredentialsError::TooLong(crate::egress::redact::TooLong("GH".into())),
    ] {
        assert_eq!(LaunchError::Egress(other.into()).reason(), "secret-grant");
    }
    let unmatched = LaunchError::Egress(crate::egress::ca::CaError::Unmatched.into());
    assert_eq!(unmatched.reason(), "session-ca");
}

#[test]
fn missing_trust_roots_and_a_failed_session_ca_have_their_own_reasons() {
    use crate::egress::ca::CaError;
    use crate::egress::roots::RootsError;
    let roots = LaunchError::Egress(RootsError::NotFound("/x".into()).into());
    assert_eq!(roots.reason(), "trust-roots");
    assert!(
        roots.to_string().starts_with("network: trust roots: "),
        "{roots}"
    );
    let ca = LaunchError::Egress(CaError::NoHosts.into());
    assert_eq!(ca.reason(), "session-ca");
    let files = LaunchError::Egress(EgressError::Files(std::io::ErrorKind::AlreadyExists.into()));
    assert_eq!(files.reason(), "session-ca");
    assert!(
        files.to_string().starts_with("network: CA files: "),
        "{files}"
    );
}
