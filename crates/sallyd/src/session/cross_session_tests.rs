//! RT-SEC-15 (#162, #161): session X sends a
//! live session Y's secret in text the sandbox chooses, and no form of it reaches either log.
//!
//! Y's forms are registered through [`Redactors::for_logs`] with a real [`AuditWriter`] and an
//! [`Oplog`] to a buffer, as `serve` wires them. X's entries come from the production builders:
//! - a proxy target (`egress.request` with grants; a refused target without) at its start and
//!   straddling 256;
//! - a proxy method at its start and straddling 256 (only a value that is an HTTP token);
//! - a fetch URL, method and header value at their start, and a header value and a shell
//!   argument straddling `AUDIT_ACTION_CHARS`. All go through the approval's action text, which
//!   one builder makes for all six events that carry it (`tool.pending`, `approval.decide`,
//!   `approval.deny`, `tool.deny`, `tool.run`, `tool.read`); this test writes `tool.pending`;
//! - an extension method and string id (`rpc.deny`), and a `tools/call` argument key and tool
//!   name (`rpc.request`), at their start and straddling 64.
//!
//! One entry is built by hand: a wildcard CONNECT host in plain `egress.allow` args. It
//! proves that the writer's whole-args pass masks an undeclared plain arg. `egress::server_tests`
//! drives the proxy's own allow and close builders.
//!
//! Each value is plain, or holds a quote, a backslash and a non-printable byte. The oplog's
//! values straddle its 4096 cap. X runs once without grants and once with its own grant (its
//! own patterns carried).
//!
//! Control: the same entries in a writer the redactors never reach (the union pass removed)
//! keep a run of Y's secret in every case. Checked by hand once: the writer masking after it
//! styles a declared text (sally-core `declared.rs`) also fails this test.

use std::time::Duration;

use sally_core::manifest::{BuiltinTool, FetchWrites, ShellPolicy};
use serde_json::Map;
use sha2::Digest as _;

use super::*;
use crate::approvals::action::{Action, ActionKey, Bound, ContentKey, Payload, hex};
use crate::approvals::policy::Policy;
use crate::approvals::queue::tests::{Fake, decide};
use crate::approvals::queue::{AUDIT_ACTION_CHARS, Fields};
use crate::approvals::{self, Approver, Client, Decision, Executor as _, Limits};
use crate::daemon::crash::CrashReporter;
use crate::egress::authority;
use crate::egress::redact::Redaction;
use crate::rpc::agent::{call_entry, deny_entry};
use crate::rpc::mcp::Era;
use crate::rpc::message::Id;
use crate::rpc::record::Recorder;
use crate::sandbox::UserIds;
use crate::tools::ops::Ops;
use crate::tools::shell::{Captured, Output, Runner, Status};
use crate::tools::{Parts, Tools};

/// Y's secrets: plain, with a quote, a backslash and a non-printable byte, and a DNS-safe
/// lower-case label (the only form that can stand in a host).
const Y_PLAIN: &str = "sp-y-plain-vvvvvvvvvvvvvvvvvvvv";
const Y_ODD: &str = "q\"u\\o\x01te-sp-y-odd-wwwwwwwwwwww";
/// Y's DNS-safe value: letters and digits only, assembled at run time.
fn y_host() -> String {
    format!("yhost{}", "h".repeat(20))
}
const X_OWN: &str = "sp-x-own-xxxxxxxxxxxxxxxxxxxx";
/// Y's value holding X's own value whole, with 10 bytes before it and 15 after.
const Y_HOLDS_X: &str = "sp-y-wrap-sp-x-own-xxxxxxxxxxxxxxxxxxxx-sp-y-wrap-tail";
/// Y's value whose first 9 bytes repeat as its last 9: sent as two overlapping occurrences.
const Y_SELF: &str = "sp-y-self-zzzzzzzz-sp-y-self";
/// Y's DNS-safe value holding X's own value, 8 bytes on each side: a label under 64 bytes.
fn y_pair_host() -> String {
    format!("yhostwrp{X_OWN}hhhhhhhh")
}

fn y_forms() -> Arc<SessionForms> {
    let s = |v: &str| Secret::new(v.to_owned());
    let (p, o, h) = (s(Y_PLAIN), s(Y_ODD), s(&y_host()));
    let (w, f, ph) = (s(Y_HOLDS_X), s(Y_SELF), s(&y_pair_host()));
    SessionForms::build([
        ("Y_PLAIN", &p, vec![]),
        ("Y_ODD", &o, vec![]),
        ("Y_HOST", &h, vec![]),
        ("Y_HOLDS_X", &w, vec![]),
        ("Y_SELF", &f, vec![]),
        ("Y_PAIR_HOST", &ph, vec![]),
    ])
}

/// Each of Y's values X's sandbox sends, as it sends it: the self-overlapping value as two
/// occurrences sharing its repeated 9 bytes.
fn sent() -> [(&'static str, String); 4] {
    [
        (Y_PLAIN, Y_PLAIN.to_owned()),
        (Y_ODD, Y_ODD.to_owned()),
        (Y_HOLDS_X, Y_HOLDS_X.to_owned()),
        (Y_SELF, format!("{Y_SELF}{}", &Y_SELF[9..])),
    ]
}

/// `v` at the start of the text, and placed so it straddles a cut at `cut` bytes of `lead`.
fn placed(v: &str, lead: usize, cut: usize) -> [String; 2] {
    [
        format!("{v}/tail"),
        format!("{}{v}/tail", "a".repeat(cut - lead - 10)),
    ]
}

/// Every entry X's builders write with `v` in each sandbox-chosen place; `own` is X's own
/// patterns.
fn entries(v: &str, own: Option<&Redaction>) -> Vec<NewEntry> {
    let x = |event: &str| NewEntry::new(Actor::Harness, event).session("x");
    let mut out = Vec::new();
    // A proxy target and method across 256: `egress.request` for X with grants (the
    // intercepting builder), a refused target for X without.
    let a = authority::parse("h.test:443").unwrap();
    for t in placed(v, "/".len(), 256) {
        let target = format!("/{t}");
        out.push(match own {
            Some(r) => {
                let m = hyper::http::Method::from_bytes(b"EXT").unwrap();
                crate::egress::server::request_entry(x("egress.request"), &a, &m, &target, &[], r)
            }
            None => {
                authority::with_target(x("egress.deny"), serde_json::Value::Null, &target, None)
            }
        });
    }
    if let Some(r) = own {
        // A method is a token: only a value without a quote or a backslash can be one.
        // At the start, and straddling the method's cut at 256.
        for m in [format!("M{v}"), format!("M{}{v}", "A".repeat(256 - 1 - 10))] {
            if let Ok(m) = hyper::http::Method::from_bytes(m.as_bytes()) {
                out.push(crate::egress::server::request_entry(
                    x("egress.request"),
                    &a,
                    &m,
                    "/",
                    &[],
                    r,
                ));
            }
        }
    }
    // A fetch URL, method and header value at their start, a header value and a shell argument
    // across AUDIT_ACTION_CHARS.
    let fetch = Action::Fetch {
        method: format!("M{v}"),
        credentials: vec![],
        url: format!("https://h.test/?q={v}"),
        headers: vec![("x-k".to_owned(), format!("Bearer {v}"))],
        body: Payload::new(Vec::new()),
    };
    let lead =
        "fetch \"GET\" with no credentials from \"https://h.test/\" headers [\"x-k\": \"".len();
    let header = placed(v, lead, AUDIT_ACTION_CHARS).map(|s| Action::Fetch {
        method: "GET".to_owned(),
        credentials: vec![],
        url: "https://h.test/".to_owned(),
        headers: vec![("x-k".to_owned(), s)],
        body: Payload::new(Vec::new()),
    });
    let lead = "run [\"".len();
    let long = placed(v, lead, AUDIT_ACTION_CHARS).map(|s| Action::Shell {
        argv: vec![s],
        cwd: "/workspace".to_owned(),
    });
    for action in std::iter::once(fetch).chain(header).chain(long) {
        let b = Bound {
            session: "x".to_owned(),
            call: 1,
            action,
        };
        let mac = ActionKey::fresh().unwrap().mac(&b);
        let (_, rec) = crate::rpc::testkit::recorder("x");
        out.push(Fields::of(&rec, &b, &mac).on(x("tool.pending")));
    }
    // An extension method, a tools/call argument key and a tool name, across 64.
    for t in placed(v, 0, 64) {
        out.push(deny_entry(
            x("rpc.deny"),
            Some(&Id::Str(t.clone())),
            Some(&t),
            "method-not-found",
        ));
        let mut args = Map::new();
        args.insert(t.clone(), serde_json::json!(1));
        out.push(call_entry(
            x("rpc.request"),
            &Id::Num(1),
            Era::Modern,
            &t,
            &args,
        ));
    }
    out
}

/// A wildcard CONNECT host's `egress.allow`, built by hand here: the parsed,
/// lower-cased host in plain args, undeclared. It proves the real writer's whole-args pass
/// under the union masks a plain arg; `egress::server_tests`'s RT-SEC-15 case
/// drives the proxy's own `egress.allow` and `egress.close` builders.
fn allow_entry(host: &str) -> NewEntry {
    let a = authority::parse(&format!("{host}.mock.test:443")).unwrap();
    NewEntry::new(Actor::Sallyd, "egress.allow")
        .session("x")
        .args(json!({"host": a.host, "port": a.port}))
}

fn shared(dir: &Path) -> Arc<SharedAudit> {
    Arc::new(SharedAudit::over(
        AuditWriter::open(dir, Box::new(SystemClock)).unwrap(),
    ))
}

/// Every spelling a log could hold of each form of `v`: raw, `\"`-escaped, `\xNN`, and the
/// text format's escape.
fn spellings(v: &str) -> Vec<String> {
    let mut out = Vec::new();
    // The value as encoders write it in a URL (three sets of characters kept, a space as `%20` or
    // `+`, both cases of the digits) and in a JSON string, computed here.
    let each = |f: &dyn Fn(char) -> String| v.chars().map(f).collect::<String>();
    let mut forms: Vec<String> = sally_core::audit::secret_forms(v)
        .iter()
        .map(|f| f.expose().clone())
        .collect();
    for keep in ["", "/", "!'()*"] {
        for (space, upper) in [("%20", true), ("%20", false), ("+", true), ("+", false)] {
            forms.push(each(&|c| match c {
                ' ' => space.to_owned(),
                c if c.is_ascii_alphanumeric() || "-._~".contains(c) || keep.contains(c) => {
                    c.to_string()
                }
                c if upper => format!("%{:02X}", u32::from(c)),
                c => format!("%{:02x}", u32::from(c)),
            }));
        }
    }
    forms.push(each(&|c| match c {
        '"' | '\\' => format!("\\{c}"),
        c if c.is_ascii_control() => format!("\\u{:04x}", u32::from(c)),
        c => c.to_string(),
    }));
    for f in &forms {
        out.push(f.to_owned());
        out.push(sally_core::text::escape_backslash_quoted(f.as_bytes()));
        out.push(sally_core::text::hex_capped(f.as_bytes(), usize::MAX).0);
        out.push(sally_core::text::escape(f.as_bytes()));
        out.push(sally_core::text::escape_quoted_capped(
            f.as_bytes(),
            usize::MAX,
        ));
    }
    out
}

/// The first 8-byte run of any spelling of `v` in `text`.
fn run_of(text: &str, v: &str) -> Option<String> {
    spellings(v).iter().find_map(|s| {
        s.as_bytes()
            .windows(8)
            .filter_map(|w| std::str::from_utf8(w).ok())
            .find(|w| text.contains(w))
            .map(str::to_owned)
    })
}

/// RT-SEC-07 (#268): the entries of an approved call whose argument holds a live secret do not
/// let a reader of the log confirm a guess of that secret. Everything else the action's digest
/// covers is in the same entries, so the digest a reader computes from a right guess is in none
/// of them; the four entries of the call and its prompt carry one keyed value instead.
///
/// Control, in-test: that value is the reader's own digest under the session's key, so the guess
/// was of the very action that ran, and only the key is missing.
#[tokio::test]
async fn rt_sec_07_no_entry_of_an_approved_call_confirms_a_guess_of_its_secret() {
    struct Ran;
    impl Runner for Ran {
        async fn run(&self, _: &[String], _: &str) -> Output {
            Output {
                status: Status::Exited(0),
                stdout: Captured::default(),
                stderr: Captured::default(),
            }
        }
    }
    let dir = crate::egress::scratch::scratch_in_memory("guess");
    let audit = shared(&dir.join("audit"));
    let oplog = Oplog::new(Lines::default());
    let redactors = Redactors::for_logs(&audit, &oplog);
    redactors.register("x", forms("X_OWN", X_OWN));
    let sink = Arc::clone(&audit) as Arc<dyn AuditSink>;
    let contents = ContentKey::fresh().unwrap();
    let rec = Recorder::of_session(sink, "x".to_owned(), contents, AuditLevel::Full);
    let (crash, _crashes) = CrashReporter::channel();
    let policy = Policy {
        builtin: vec![BuiltinTool::Shell],
        shell: ShellPolicy::Approve,
        destructive_requires_approval: true,
        fetch_writes: FetchWrites::Approve,
        mounts: vec![],
        mcp: vec![],
    };
    let limits = Limits {
        timeout: Duration::from_secs(30),
        max_pending: 1,
    };
    let approver = Arc::new(Fake::default());
    let (gate, desk) = approvals::new(
        "x".to_owned(),
        ActionKey::fresh().unwrap(),
        policy,
        limits,
        rec.clone(),
        Some(Arc::clone(&approver) as Arc<dyn Approver>),
        crash.clone(),
    );
    let tools = Tools::new(Parts {
        builtin: vec![BuiltinTool::Shell],
        mounts: vec![],
        record: rec,
        exec_gate: Arc::new(tokio::sync::Mutex::new(())),
        ops: Ops::new(),
        crash,
        ids: UserIds { uid: 1, gid: 1 },
        shell: Ran,
        fetch: None,
    });
    let bound = Bound {
        session: "x".to_owned(),
        call: gate.begin(),
        action: Action::Shell {
            argv: vec!["login".to_owned(), X_OWN.to_owned()],
            cwd: "/".to_owned(),
        },
    };
    // What a reader of the log computes who guessed the masked argument.
    let guess = {
        let whole = json!({
            "session": "x", "call": bound.call, "action": bound.action.canonical(),
        });
        hex(&sha2::Sha256::digest(whole.to_string().as_bytes()))
    };
    let asker = gate.clone();
    let asked = tokio::spawn(async move { asker.admit(bound, None, Some(false)).await });
    let prompt = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(p) = desk.list().first() {
                return Arc::clone(p);
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a prompt");
    let me = Client { uid: 1, pid: 1 };
    decide(&desk, &prompt.id, Decision::Approve, me)
        .await
        .unwrap();
    let ticket = asked.await.unwrap().unwrap();
    assert!(!tools.run(ticket).await.expect("an answer").is_error);

    let log = all_text(&dir.join("audit"));
    let entries: Vec<serde_json::Value> = log
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .filter(|e: &serde_json::Value| e["session"] == "x")
        .collect();
    let events: Vec<&str> = entries.iter().filter_map(|e| e["event"].as_str()).collect();
    assert_eq!(
        events,
        ["tool.pending", "approval.decide", "tool.run", "tool.result"]
    );
    assert!(log.contains("[REDACTED:X_OWN]"), "the argument was logged");
    assert!(!log.contains(&guess), "a guess is confirmed by {log}");
    for e in &entries {
        assert_eq!(e["args"]["action_mac"], prompt.digest.as_str(), "{e}");
    }
    let keyed = gate.key().over_guess(&guess);
    assert_eq!(
        keyed.as_str(),
        prompt.digest,
        "control: the guess was right"
    );
}

#[test]
fn rt_sec_15_no_form_of_a_live_sessions_secret_reaches_a_log_from_another_session() {
    // In memory: the two logs sync about 590 times, which on a slow disk took over 15 seconds.
    let dir = crate::egress::scratch::scratch_in_memory("cross");
    let audit = shared(&dir.join("audit"));
    let control = shared(&dir.join("control"));
    let lines = Lines::default();
    let oplog = Oplog::new(lines.clone());
    let raw_lines_out = Lines::default();
    let raw_oplog = Oplog::new(raw_lines_out.clone());
    let redactors = Redactors::for_logs(&audit, &oplog);
    redactors.register("y", y_forms());
    assert!(Y_HOLDS_X.contains(X_OWN) && y_pair_host().contains(X_OWN));
    assert!(y_pair_host().len() < 64 && Y_SELF.starts_with(&Y_SELF[Y_SELF.len() - 9..]));
    let x_own = Arc::new(Redaction::of(forms("X_OWN", X_OWN)).unwrap());
    redactors.register("x", forms("X_OWN", X_OWN));
    for own in [None, Some(&x_own)] {
        // With its own grant, X's entries go through its session sink, as the launcher wires
        // it; without, straight to the writer.
        let sink = |inner: &Arc<SharedAudit>| -> Arc<dyn AuditSink> {
            let inner = Arc::clone(inner) as Arc<dyn AuditSink>;
            match own {
                Some(r) => Arc::new(SessionRedacted::over(inner, Arc::clone(r))),
                None => inner,
            }
        };
        let (to_audit, to_control) = (sink(&audit), sink(&control));
        for (_, v) in sent() {
            for e in entries(&v, own.map(|r| &**r)) {
                to_audit.append(e.clone(), AuditLevel::Full).unwrap();
                to_control.append(e, AuditLevel::Full).unwrap();
            }
            // An oplog value, raw as every caller passes it, across the oplog's 4096 cap.
            for t in placed(&v, 0, 4096) {
                oplog.info("test", "x text", &[("session", "x"), ("detail", &t)]);
                raw_oplog.info("test", "x text", &[("session", "x"), ("detail", &t)]);
            }
        }
        for host in [y_host(), y_pair_host()] {
            to_audit
                .append(allow_entry(&host), AuditLevel::Full)
                .unwrap();
            to_control
                .append(allow_entry(&host), AuditLevel::Full)
                .unwrap();
        }
    }
    assert!(oplog.flush(std::time::Duration::from_secs(10)));
    assert!(raw_oplog.flush(std::time::Duration::from_secs(10)));
    let raw_text = raw_lines_out.text();
    let raw_op: Vec<&str> = raw_text.lines().filter(|l| l.contains("x text")).collect();
    assert_eq!(raw_op.len(), 16, "{raw_text}");
    for l in &raw_op {
        assert!(
            sent().iter().any(|(v, _)| run_of(l, v).is_some()),
            "control: no run of Y's secret in the unredacted oplog line ending {:?}",
            &l[l.len().saturating_sub(80)..]
        );
    }
    let logged = format!("{}{}", all_text(&dir.join("audit")), lines.text());
    let (host, pair) = (y_host(), y_pair_host());
    let every = [Y_PLAIN, Y_ODD, &host, Y_HOLDS_X, Y_SELF, &pair];
    for v in every {
        assert_eq!(run_of(&logged, v), None, "a run of {v:?} in the logs");
    }
    // Presence in each log on its own, and on every audit line of session x (each held a run
    // of Y's secret in the control below): the text was masked, not dropped.
    let audit_text = all_text(&dir.join("audit"));
    let op_text = lines.text();
    let missing = |text: &str, names: &[&str]| -> Vec<String> {
        let shown = |n: &str| text.contains(&format!("[REDACTED:{n}]"));
        let absent = names.iter().filter(|n| !shown(n));
        absent.map(|n| (*n).to_owned()).collect()
    };
    let in_both = ["Y_PLAIN", "Y_ODD", "Y_HOLDS_X", "Y_SELF"];
    let hosts = ["Y_HOST", "Y_PAIR_HOST"];
    let absent = missing(&audit_text, &[&in_both[..], &hosts[..]].concat());
    assert!(absent.is_empty(), "not in the audit log: {absent:?}");
    // No host value is sent to the operational log.
    let absent = missing(&op_text, &in_both);
    assert!(absent.is_empty(), "not in the operational log: {absent:?}");
    // Every line of the control's 16 is there, masked, not dropped.
    let op_lines: Vec<&str> = op_text.lines().filter(|l| l.contains("x text")).collect();
    assert_eq!(op_lines.len(), 16, "{op_text}");
    for l in &op_lines {
        assert!(l.contains("[REDACTED"), "no placeholder in {l}");
    }
    let x_lines: Vec<&str> = audit_text.lines().filter(|l| l.contains("\"x\"")).collect();
    // Every entry session x's two passes write (the `entries` of each sent value, and the two
    // `egress.allow`, per pass), counted: a builder that adds or drops an entry changes it.
    assert_eq!(x_lines.len(), 98, "{audit_text}");
    for l in &x_lines {
        assert!(l.contains("[REDACTED"), "no placeholder in {l}");
    }
    // Control: without the writer's union pass, every entry keeps a run of Y's secret.
    let raw = all_text(&dir.join("control"));
    let raw_lines: Vec<&str> = raw.lines().filter(|l| l.contains("\"x\"")).collect();
    assert_eq!(raw_lines.len(), 98, "{raw}");
    for l in &raw_lines {
        let leaked = every.iter().any(|v| run_of(l, v).is_some());
        assert!(leaked, "control: no run of Y's secret in {l}");
    }
}
