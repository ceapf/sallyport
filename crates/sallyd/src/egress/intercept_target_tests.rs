//! The text the sandbox chose in intercepted tunnels' audit entries, on the rig
//! in `intercept_rig.rs`: a form of the grant (`T0`, [`value`]`(0)`) in a request-target or as
//! the method is masked in the whole text before the 256-byte cut and the escape, in every entry
//! that carries it. The rig's sink has no redactor of its own, so what it records is what the
//! arguments hold.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use sally_core::audit::{Actor, NewEntry};

use super::*;
use crate::egress::authority::LOGGED_TARGET_BYTES;
use crate::egress::redact::Redaction;

/// A target of more than 300 bytes holding the grant's value across the 256-byte cut.
fn straddling() -> String {
    let at = LOGGED_TARGET_BYTES - value(0).len() / 2;
    format!("/{}{}/{}", "p".repeat(at - 1), value(0), "q".repeat(60))
}

/// [`straddling`] as the entries must carry it: masked, then cut.
fn masked() -> String {
    let t = straddling().replace(&value(0), "[REDACTED:T0]");
    t[..LOGGED_TARGET_BYTES].to_owned()
}

/// Whether any 8-character run of the grant's value occurs in `text`.
fn holds_a_run(text: &str) -> bool {
    let v = value(0);
    v.as_bytes()
        .windows(8)
        .any(|w| text.contains(std::str::from_utf8(w).unwrap()))
}

/// `event`'s target is [`masked`], its length the raw one, and it was cut.
fn assert_masked(r: &Rig, event: &str) {
    let args = r.sink.args(event);
    let raw = straddling();
    assert!(raw.len() > 300);
    assert_eq!(args["target"], json!(masked()), "{event}: {args}");
    assert_eq!(args["target_bytes"], json!(raw.len()), "{event}");
    assert_eq!(args["target_cut"], json!(true), "{event}");
    assert!(!holds_a_run(&args.to_string()), "{event}: {args}");
}

fn ok_rig() -> Rig {
    rig(Opts {
        handler: Arc::new(|_| Some("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into())),
        limits: Limits {
            max_request: 4096,
            max_response: 4096,
            ..Opts::default().limits
        },
        ..Opts::default()
    })
}

#[tokio::test]
async fn a_form_across_the_cut_is_masked_in_the_request_and_response_entries() {
    let r = ok_rig();
    let out = r.talk(&get(&straddling(), "")).await;
    assert!(out.starts_with("HTTP/1.1 200 "), "{out}");
    assert_masked(&r, "egress.request");
    assert_masked(&r, "egress.response");
    assert_eq!(r.sink.args("egress.response")["end"], json!("complete"));
}

#[tokio::test]
async fn a_form_across_the_cut_is_masked_in_a_deny_inside_the_tunnel() {
    let r = ok_rig();
    let raw = get(
        &straddling(),
        "Connection: Upgrade\r\nUpgrade: websocket\r\n",
    );
    let out = r.talk(&raw).await;
    assert!(out.starts_with("HTTP/1.1 403 "), "{out}");
    assert_eq!(
        r.sink.args("egress.deny")["reason"],
        json!("upgrade-refused")
    );
    assert_masked(&r, "egress.deny");
}

#[tokio::test]
async fn a_form_across_the_cut_is_masked_in_a_limit_inside_the_tunnel() {
    let r = rig(Opts::default());
    let raw = format!(
        "POST {} HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 17\r\n\r\n{}",
        straddling(),
        "q".repeat(17)
    );
    let out = r.talk(&raw).await;
    assert!(out.starts_with("HTTP/1.1 413 "), "{out}");
    assert_eq!(
        r.sink.args("egress.limit")["reason"],
        json!("request-too-large")
    );
    assert_masked(&r, "egress.limit");
}

/// A path check: the entry of a body the client dropped, written from a
/// detached task, carries the same masked target. Its control is `with_target`'s call in
/// `intercept_report.rs`, the one builder it shares with the complete case.
#[tokio::test]
async fn a_form_across_the_cut_is_masked_in_a_dropped_responses_entry() {
    let r = rig(Opts {
        // The redacting stream holds back one byte less than the longest form: the padding
        // lets `first` out before the pauses.
        handler: Arc::new(|_| {
            let (pad, pauses) = ("z".repeat(6 * value(0).len()), PAUSE.repeat(30));
            Some(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\nfirst{pad}{pauses}rest"
            ))
        }),
        limits: Limits {
            max_request: 4096,
            max_response: 4096,
            ..Opts::default().limits
        },
        ..Opts::default()
    });
    let (head, tls, task) = r.open(443).await;
    let mut tls = tls.unwrap_or_else(|| panic!("not opened: {head}"));
    tls.write_all(get(&straddling(), "").as_bytes())
        .await
        .unwrap();
    let mut got = Vec::new();
    bounded("reading the first part", async {
        let mut buf = [0u8; 512];
        while !String::from_utf8_lossy(&got).contains("first") {
            let n = tls.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed early");
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await;
    drop(tls);
    join(task).await;
    bounded("the dropped body's entry", async {
        while !r.sink.events().iter().any(|e| e == "egress.response") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(r.sink.args("egress.response")["end"], json!("dropped"));
    assert_masked(&r, "egress.response");
}

/// The entry that a cut connection's end asks for is waited for too. The accept task waits at a
/// slow log with the count of the connections over the rate, so no tunnel is told to stop, and one
/// with a response still open is cut when the grace has passed: the entry of that response is
/// written when the stop ends. (The tunnel's own `egress.close` is never asked for.)
#[tokio::test]
async fn a_stop_waits_for_the_entry_of_a_response_it_cut() {
    use crate::egress::net::{SHED_INTERVAL, STOP_GRACE, serve};
    let r = rig(Opts {
        handler: Arc::new(|_: &str| {
            let pauses = PAUSE.repeat(30);
            Some(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\nfirst{}{pauses}rest",
                "z".repeat(6 * value(0).len())
            ))
        }),
        limits: Limits {
            max_response: 4096,
            idle: Duration::from_secs(60),
            admission_rate: 1,
            admission_burst: 1,
            ..Opts::default().limits
        },
        ..Opts::default()
    });
    let sock = std::env::temp_dir().join(format!("sp-open-{}.sock", std::process::id()));
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let crash = crate::daemon::crash::CrashReporter::channel().0;
    let handle = serve(listener, Arc::clone(&r.proxy), &crash);
    let c = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let (head, tls) = bounded("the tunnel", r.tunnel(c, &format!("{HOST}:443"))).await;
    let mut tls = tls.unwrap_or_else(|| panic!("not opened: {head}"));
    tls.write_all(get("/open", "").as_bytes()).await.unwrap();
    let mut got = Vec::new();
    bounded("reading the first part", async {
        let mut buf = [0u8; 512];
        while !String::from_utf8_lossy(&got).contains("first") {
            let n = tls.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed early");
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await;
    let held = r.sink.hold.lock().await;
    // One connection over the rate: it is closed unread, and its count is owed.
    let mut shed = tokio::net::UnixStream::connect(&sock).await.unwrap();
    bounded("the close over the rate", shed.read(&mut [0u8; 1]))
        .await
        .unwrap();
    // From here on time passes only by hand.
    tokio::time::pause();
    let run = |time: Duration| async move {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(time + Duration::from_millis(1)).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    };
    run(SHED_INTERVAL).await;
    let stopping = tokio::spawn(handle.shutdown());
    run(STOP_GRACE).await;
    assert!(!stopping.is_finished(), "the stop went on without them");
    tokio::time::resume();
    drop(held);
    assert_eq!(bounded("the stop", stopping).await.unwrap().entries, 0);
    let events = r.sink.events();
    let after = &events[events.len() - 2..];
    assert_eq!(after, ["egress.shed", "egress.response"], "{events:?}");
    assert_eq!(r.sink.args("egress.response")["end"], json!("dropped"));
    std::fs::remove_file(&sock).unwrap();
}

/// An extension method is the sandbox's text too: one across the cut is masked before it is
/// cut. Token characters only, as a method must be.
#[tokio::test]
async fn a_form_across_the_cut_of_an_extension_method_is_masked() {
    let r = ok_rig();
    let pad = "M".repeat(LOGGED_TARGET_BYTES - value(0).len() / 2);
    let method = format!("{pad}{}{}", value(0), "N".repeat(60));
    assert!(method.len() > 300);
    let raw = format!("{method} /m HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    let out = r.talk(&raw).await;
    assert!(out.starts_with("HTTP/1.1 200 "), "{out}");
    let args = r.sink.args("egress.request");
    let masked = method.replace(&value(0), "[REDACTED:T0]");
    assert_eq!(
        args["method"],
        json!(masked[..LOGGED_TARGET_BYTES]),
        "{args}"
    );
    assert!(!holds_a_run(&args.to_string()), "{args}");
}

/// The grant's value across the 256-byte cut with `fill` around it, `MAX_HEAD` bytes in all: more
/// than a request-target or a method can be, since a request head has at most `MAX_REQUEST_HEAD`.
fn filled(fill: &str) -> String {
    let before = LOGGED_TARGET_BYTES - value(0).len() / 2;
    let after = MAX_HEAD - before - value(0).len();
    format!("{}{}{}", fill.repeat(before), value(0), fill.repeat(after))
}

/// A host of 253 bytes, the longest a name can be, and the session's own patterns.
fn longest_host() -> (Authority, Redaction) {
    let label = "h".repeat(63);
    let host = [&label[..], &label, &label, &label[..61]].join(".");
    assert_eq!(host.len(), 253);
    let secret = sally_core::secrets::Secret::new(value(0));
    let forms = sally_core::audit::SessionForms::build([("T0", &secret, vec![])]);
    let a = crate::egress::authority::parse(&format!("{host}:65535")).unwrap();
    (a, Redaction::of(forms).unwrap())
}

/// Each of `keys` in `entry()` is masked, and a real writer stores the entry as resolved, not
/// fitted.
fn assert_masked_and_stored(entry: impl Fn() -> NewEntry, keys: &[&str]) {
    let none = sally_core::audit::Redactor::default;
    let args = entry().resolved(&none());
    for key in keys {
        let shown = args[key].as_str().unwrap();
        assert!(shown.contains("[REDACTED:"), "{key}: {shown}");
        assert!(!holds_a_run(shown), "{key}: {shown}");
    }
    crate::written::assert_stored_as_resolved(entry, none);
}

/// The largest `egress.request`: a request-target of `"`, each of which escapes to `\x22`, and
/// an extension method, each as long as a whole head.
#[test]
fn the_largest_intercepted_request_is_masked_and_stored_as_resolved() {
    let (a, own) = longest_host();
    let target = filled("\"");
    let method = hyper::http::Method::from_bytes(filled("M").as_bytes()).unwrap();
    let injected = ["secret:T0".to_owned()];
    let entry = || {
        let e = NewEntry::new(Actor::Harness, "egress.request");
        request_entry(e, &a, &method, &target, &injected, &own)
    };
    assert_masked_and_stored(entry, &["target", "method"]);
}

/// The largest refusal inside a tunnel: the same request-target.
#[test]
fn the_largest_refusal_inside_a_tunnel_is_masked_and_stored_as_resolved() {
    let (a, own) = longest_host();
    let target = filled("\"");
    let entry = || {
        let e = NewEntry::new(Actor::Sallyd, "egress.limit");
        let part = Some("body");
        inside_entry(e, &a, Reason::ResponseTooLarge, &target, part, &own)
    };
    assert_masked_and_stored(entry, &["target"]);
}

/// A method shorter than the cut is masked whole.
#[tokio::test]
async fn a_form_as_the_method_is_masked() {
    let r = ok_rig();
    let raw = format!("{} /m HTTP/1.1\r\nHost: {HOST}\r\n\r\n", value(0));
    let out = r.talk(&raw).await;
    assert!(out.starts_with("HTTP/1.1 200 "), "{out}");
    let args = r.sink.args("egress.request");
    assert_eq!(args["method"], json!("[REDACTED:T0]"), "{args}");
    assert_eq!(args["target"], json!("/m"));
    assert!(!holds_a_run(&args.to_string()), "{args}");
}
