//! The connection that creates a session with a harness, over the real registry and the real entry,
//! the engine the stand-in: it is sent what the harness writes, then how the session ended, once,
//! whichever way it did.

use super::library_model::{engines, params, stored};
use super::line::{HOSTILE, HOSTILE_ESCAPED, HOSTILE_RAW_LEN, Served, joined, printable};
use super::*;
use common::model::gguf;
use common::served::{obeying, until_ended, within};
use sally_proto::MAX_OUTPUT_CHUNK;
use sallyd::rpc::agent::WRITE_TIMEOUT;
use sallyd::rpc::attach::OUTPUT_QUEUE;
use std::time::Instant;

/// A harness's task that does nothing.
const IDLE: &str = "exec sleep 600";

/// Bytes that a connection holds whose client may be slower than its harness: about what a socket's
/// buffers do.
const HOLDS: usize = 64 * 1024;

/// A session of a harness that does `task`, created over the connection it answers with its id;
/// the session's time is `timeout`.
async fn running(c: &Cx, task: &str, timeout: &str) -> (Wire, String) {
    running_on(c.connect(), c, task, timeout).await
}

/// [`running`], over the connection `w`.
async fn running_on(mut w: Wire, c: &Cx, task: &str, timeout: &str) -> (Wire, String) {
    let model = stored(c, &mut w, &gguf("run")).await;
    let mut p = params(&model, true, timeout);
    let image = format!("harness:\n  image: {}\n", obeying().as_str());
    p["manifest"] = json!(format!("{}{image}", p["manifest"].as_str().unwrap()));
    p["harness"] = json!({"task": task});
    let r = w.call("sessions.create", p).await;
    let id = r["result"]["id"].as_str();
    let id = id.unwrap_or_else(|| panic!("{r}")).to_owned();
    (w, id)
}

/// `task` once `/tmp/go` is there ([`goes`]): a launch is refused whose harness is gone at its
/// first look.
fn told(task: &str) -> String {
    format!("until [ -e /tmp/go ]; do sleep 0.1; done; {task}")
}

/// Tells the harness of session `id` to go on. It may take its container away before the command's
/// status is read.
async fn goes(id: &str) {
    let (code, said) = within(&format!("sp-h-{id}"), "touch /tmp/go").await;
    if code != 0 {
        eprintln!("{code} {said}");
    }
}

/// The harness's output on `w` up to its session's end, and that end, less the session `id` that
/// all of it names.
pub(super) async fn until_end(w: &mut Wire, id: &str) -> (Vec<Value>, Value) {
    let mut notes = Vec::new();
    loop {
        let mut f = w.frame().await;
        assert_eq!(f["params"]["id"], id, "{f}");
        match f["method"].as_str() {
            Some("session.output") => {
                assert_eq!(f["params"]["source"], "harness", "{f}");
                notes.push(f["params"].take());
            }
            Some("session.ended") => {
                let mut end = f["params"].take();
                end.as_object_mut().unwrap().remove("id");
                return (notes, end);
            }
            _ => panic!("{f}"),
        }
    }
}

/// `end` is that of a session that closed, for `reason`, its harness's for `harness`, as its log
/// says too; nothing is left, and the connection it came on is served anything again.
async fn assert_told(c: &Cx, w: &mut Wire, end: &Value, reason: &str, harness: &str) {
    let want = json!({"reason": reason, "harness": harness, "closed": true, "output_cut": false});
    assert_eq!(*end, want);
    let all = c.x.events.all();
    let said = |event: &str| {
        let mut found = all.iter().filter(|(e, _)| e == event);
        let (Some((_, args)), None) = (found.next(), found.next()) else {
            panic!("not one {event}: {all:#?}");
        };
        args["reason"].clone()
    };
    assert_eq!(said("session.stop"), reason);
    assert_eq!(said("session.closed"), reason);
    assert_eq!(said("harness.exit"), harness);
    assert!(!c.x.listed() && c.reg.list().is_empty());
    // Its own reply is the next frame: the end was told once.
    let r = w.call("sessions.list", json!({})).await;
    assert_eq!(r["result"], json!({"sessions": [], "held": 0}), "{r}");
    c.x.assert_no_crash();
}

/// RT-CLI-01, the harness's half: every terminal control a harness prints reaches the client as
/// printable text, on both streams, and a line shaped like one of its entry's own arrives as the
/// harness's output like any other. The defence: `sallyd`'s per-stream `StreamEscaper`
/// (`session/output.rs`). Control: in-test, the same bytes, kept in the container by the same
/// `printf`, fail the probe that every text passes.
#[test]
fn rt_cli_01_a_harnesss_output_reaches_its_client_escaped() {
    const LIKE_THE_ENTRYS: &str = "sally-shim: the harness ended by signal 9\n";
    rt().block_on(async {
        let c = engines("valid");
        let printed = format!(
            "printf '{HOSTILE}' >/tmp/raw; until [ -e /tmp/go ]; do sleep 0.1; done; \
             printf '{HOSTILE}'; printf '{HOSTILE}' >&2; printf '{LIKE_THE_ENTRYS}' >&2"
        );
        let (mut w, id) = running(&c, &printed, "1h").await;
        let read = "until [ -s /tmp/raw ]; do sleep 0.1; done; wc -c </tmp/raw; cat /tmp/raw";
        let (code, raw) = within(&format!("sp-h-{id}"), read).await;
        let (bytes, raw) = raw.split_once('\n').unwrap();
        assert_eq!((code, bytes.trim().parse()), (0, Ok(HOSTILE_RAW_LEN)));
        assert!(!printable(raw.as_bytes()), "control: {raw:?}");
        goes(&id).await;
        let (notes, end) = until_end(&mut w, &id).await;
        assert_eq!(joined(&notes, "stdout"), HOSTILE_ESCAPED);
        let err = format!("{HOSTILE_ESCAPED}{LIKE_THE_ENTRYS}");
        assert_eq!(joined(&notes, "stderr"), err);
        for n in &notes {
            let text = n["text"].as_str().unwrap();
            assert!(printable(text.as_bytes()), "{text:?}");
        }
        assert_told(&c, &mut w, &end, "harness-exit", "done").await;
    });
}

/// The id of the one session of `reg`, and what its harness kept in `/tmp/raw`, its length on a
/// line of its own first; then that harness is told to go on ([`told`]). Not before `log`, the
/// registry's operational log, says that the session has started: it is listed while its harness
/// is still being launched, and one that goes on then may be gone at the launch's first look.
/// Blocking.
fn kept_then_goes(reg: &Registry, log: &Lines) -> (String, String) {
    let read = "[ -s /tmp/raw ] && wc -c </tmp/raw && cat /tmp/raw";
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        assert!(
            Instant::now() < end,
            "no started harness that kept its bytes"
        );
        let started = log.text().contains("\"session started\"");
        if let Some(s) = reg.list().first().filter(|_| started) {
            let harness = format!("sp-h-{}", s.id);
            let (code, kept) = exec_in(&harness, &["sh", "-c", read]);
            if code == 0 {
                // It may take its container away before the command's status is read.
                let _ = exec_in(&harness, &["touch", "/tmp/go"]);
                return (s.id.clone(), kept);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// RT-CLI-01, the CLI's half for a harness: `sally run` over a real `control.sock`, off a terminal
/// and with the value that `sally manifest summary --model` gave for the same manifest and model,
/// prints on standard output exactly the escaped text of what its harness wrote there, on standard
/// error, last, exactly that text and then its own closing lines, and exits 0. The defence:
/// `sallyd`'s per-stream `StreamEscaper` (`session/output.rs`); without it on either stream the
/// CLI's clean-check escapes differently, says that text was not clean and exits 1. Control, first,
/// in-test: the same bytes, kept in the container by the same `printf`, fail the probe that the
/// standard output passes.
#[test]
fn rt_cli_01_sally_run_prints_what_its_harness_wrote_escaped() {
    let c = engines("valid");
    let model = rt().block_on(async { stored(&c, &mut c.connect(), &gguf("run")).await });
    let model = model["digest"].as_str().unwrap();
    // The session's time bounds a harness that nobody tells to go on.
    let manifest = c.x.f.root.join("cli01.yaml");
    let image = obeying();
    let text = format!(
        "{HEADER}runtime:\n  timeout: 5m\nharness:\n  image: {}\n",
        image.as_str()
    );
    std::fs::write(&manifest, text).unwrap();
    let (store, config) = (c.x.f.root.join("no-store"), c.x.f.root.join("no-config"));
    let files = sally_cli::local::Files {
        store: &store,
        config: &config,
    };
    let served = Served::start(&c, "cli01-run");
    let connect = || sally_cli::client::Client::connect(&served.path);

    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut o = sally_cli::commands::Out {
        out: &mut out,
        err: &mut err,
    };
    let code = sally_cli::agent::summary(connect, &manifest, model, files, &mut o);
    let (shown, err) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8_lossy(&err),
    );
    assert_eq!(code, 0, "{shown}{err}");
    let accept = shown.split_whitespace().last().unwrap();

    let print = format!("printf '{HOSTILE}'; printf '{HOSTILE}' >&2");
    let task = format!("printf '{HOSTILE}' >/tmp/raw; {}", told(&print));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (code, (id, kept)) = std::thread::scope(|s| {
        let kept = s.spawn(|| kept_then_goes(&c.reg, &c.log));
        let ask = sally_cli::agent::Ask {
            manifest: &manifest,
            model: Some(model),
            accept: Some(accept),
            task: sally_cli::given::Given::Typed(&task),
            files,
            keys: &|| unreachable!("nothing is recorded here"),
            terminal: None,
            sizes: sally_cli::streams::Sizes::default(),
        };
        let mut o = sally_cli::commands::Out {
            out: &mut out,
            err: &mut err,
        };
        let code = sally_cli::agent::run(connect, ask, &mut o);
        let kept = kept.join();
        (
            code,
            kept.unwrap_or_else(|_| panic!("{code}: {}", String::from_utf8_lossy(&err))),
        )
    });
    let (bytes, raw) = kept.split_once('\n').unwrap();
    assert_eq!(bytes.trim().parse(), Ok(HOSTILE_RAW_LEN), "control");
    assert!(!printable(raw.as_bytes()), "control: {raw:?}");

    assert!(printable(&out), "{out:?}");
    assert!(printable(&err), "{err:?}");
    let (out, err) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    );
    assert_eq!((code, out.as_str()), (0, HOSTILE_ESCAPED), "{err}");
    let last = format!(
        "\n{HOSTILE_ESCAPED}sally: the harness reported that it is done (session {id})\n\
         sally: no staged changes\n"
    );
    assert!(err.ends_with(&last), "{err}");
    served.stop();
    let all = c.x.events.all();
    let stops: Vec<_> = all.iter().filter(|(e, _)| e == "session.stop").collect();
    assert_eq!(stops.len(), 1, "{all:#?}");
    assert_eq!(stops[0].1["reason"], "harness-exit");
    assert!(!c.x.listed() && c.reg.list().is_empty());
    c.x.assert_no_crash();
}

/// The arguments of the session's `harness.exit`, once it is written.
async fn exit_entry(c: &Cx) -> Value {
    for _ in 0..600 {
        let all = c.x.events.all();
        if let Some((_, args)) = all.iter().find(|(e, _)| e == "harness.exit") {
            return args.clone();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no harness.exit in a minute");
}

/// What a harness prints just before it ends comes whole and is counted whole, although its client
/// reads none of it until the harness's end is in the log, and the connection, the queue and the
/// two chunks on their way hold less than all of it, so that some waits in the kernel; the
/// session's end comes after it. It is written in large pieces: of small ones the kernel holds
/// less (PROBE_NOTES), and a harness that cannot write runs on.
#[test]
fn a_slow_client_gets_all_of_the_last_words_and_then_the_end() {
    const LAST: usize = 200 * 1024;
    const LITTLE: usize = 16 * 1024;
    const { assert!(LITTLE + (OUTPUT_QUEUE + 2) * MAX_OUTPUT_CHUNK < LAST) };
    rt().block_on(async {
        let c = engines("valid");
        let made = format!("head -c {LAST} /dev/zero | tr '\\0' x >/tmp/last");
        let task = format!("{made}; {}", told("cat /tmp/last"));
        let w = c.connect_holding(LITTLE);
        let (mut w, id) = running_on(w, &c, &task, "1h").await;
        let begun = Instant::now();
        goes(&id).await;
        let exit = exit_entry(&c).await;
        assert_eq!(exit["stdout_bytes"], LAST, "{exit}");
        let slow = begun.elapsed();
        assert!(slow < WRITE_TIMEOUT, "too slow a machine: {slow:?}");
        let (notes, end) = until_end(&mut w, &id).await;
        assert_eq!(joined(&notes, "stdout"), "x".repeat(LAST));
        assert_told(&c, &mut w, &end, "harness-exit", "done").await;
    });
}

/// A session that runs out of time tells its client so.
#[test]
fn a_harness_out_of_time_is_told_as_that() {
    rt().block_on(async {
        let c = engines("valid");
        let (mut w, id) = running(&c, &format!("echo up; {IDLE}"), "1m").await;
        let (notes, end) = until_end(&mut w, &id).await;
        assert_eq!(joined(&notes, "stdout"), "up\n");
        assert_told(&c, &mut w, &end, "timeout", "stopped").await;
    });
}

/// A session whose engine is lost tells its client so.
#[test]
fn a_harness_whose_engine_is_lost_is_told_as_that() {
    rt().block_on(async {
        let c = engines("valid");
        let (mut w, id) = running(&c, IDLE, "1h").await;
        let killed = podman(&["kill", &format!("sp-infer-{id}")]);
        assert!(killed.status.success(), "{killed:?}");
        let (notes, end) = until_end(&mut w, &id).await;
        assert!(notes.is_empty(), "{notes:?}");
        assert_told(&c, &mut w, &end, "model-lost", "stopped").await;
    });
}

/// A stop from another connection is told to the one that created the session, and so is one it
/// asked for itself, after the reply to it.
#[test]
fn a_stopped_harness_is_told_as_that_whoever_asked() {
    rt().block_on(async {
        for own in [false, true] {
            let c = engines("valid");
            let (mut w, id) = running(&c, IDLE, "1h").await;
            let stop = json!({"id": id});
            let r = if own {
                w.call("sessions.stop", stop.clone()).await
            } else {
                c.connect().call("sessions.stop", stop.clone()).await
            };
            assert_eq!(r["result"], stop, "{r}");
            let (notes, end) = until_end(&mut w, &id).await;
            assert!(notes.is_empty(), "{notes:?}");
            assert_told(&c, &mut w, &end, "request", "stopped").await;
        }
    });
}

/// `closed` in the session's end is what a stop asked for as the session began to end is answered,
/// not whether `session.closed` is in the log. Refused by the log, that entry is a line of the
/// operations log and the client is told closed; a `sandbox.stop` that stays refused keeps the
/// session, and the client is told, once, that it is not closed.
#[test]
fn a_session_is_told_closed_as_a_stop_of_it_is_answered() {
    rt().block_on(async {
        let c = engines("valid");
        c.x.events.fail(&["session.closed"]);
        let (mut w, id) = running(&c, IDLE, "1h").await;
        let stop = json!({"id": id});
        let r = c.connect().call("sessions.stop", stop.clone()).await;
        assert_eq!(r["result"], stop, "{r}");
        let (_, end) = until_end(&mut w, &id).await;
        let mut want = json!({
            "reason": "request", "harness": "stopped", "closed": true, "output_cut": false
        });
        assert_eq!(end, want);
        assert_eq!(c.x.events.args("session.closed"), None);
        let logged = c.x.oplog_text();
        let refused = |l: &&str| l.contains("session.closed") && l.contains(&id);
        assert_eq!(logged.lines().filter(refused).count(), 1, "{logged}");
        assert!(!c.x.listed() && c.reg.list().is_empty());

        let c = engines("valid");
        let (mut w, id) = running(&c, IDLE, "1h").await;
        c.x.events.fail(&["sandbox.stop"]);
        let r = c.connect().call("sessions.stop", json!({"id": id})).await;
        assert_eq!(r["error"]["data"]["reason"], "stop-failed", "{r}");
        let (_, end) = until_end(&mut w, &id).await;
        want["closed"] = json!(false);
        assert_eq!(end, want);
        let r = w.call("sessions.list", json!({})).await;
        let listed = &r["result"]["sessions"][0];
        assert_eq!(listed["id"], id, "{r}");
        assert_eq!(listed["state"], "closing", "{r}");
        assert_eq!(c.x.events.args("session.closed"), None);

        c.x.events.fail(&[]);
        until_ended(&c.x, &c.reg).await;
        let closed = c.x.events.args("session.closed").unwrap();
        assert_eq!(closed["reason"], "request");
        assert!(!c.x.listed());
        // Its own reply is the next frame: the end was told once.
        let r = w.call("sessions.list", json!({})).await;
        assert_eq!(r["result"], json!({"sessions": [], "held": 0}), "{r}");
        c.x.assert_no_crash();
    });
}

/// RT-AG-09: a client that takes nothing of a harness that prints without end is disconnected once
/// a write to it has waited its time, and its session is stopped. Control: in-test, the session
/// goes on for as long as its client reads, which is past the time after which one that reads
/// nothing is gone.
#[test]
fn rt_ag_09_a_client_that_stops_reading_ends_its_harness() {
    /// How long the client reads: the connection is full in less than the time beyond the write's.
    const READS: Duration = WRITE_TIMEOUT.saturating_add(Duration::from_secs(4));
    rt().block_on(async {
        let c = engines("valid");
        // Five bytes in JSON for each.
        let task = "exec yes \"$(printf '\\001\\001\\001\\001\\001\\001\\001\\001')\"";
        let w = c.connect_holding(HOLDS);
        let (mut w, id) = running_on(w, &c, task, "1h").await;
        let began = std::time::Instant::now();
        while began.elapsed() < READS {
            assert_eq!(w.frame().await["method"], "session.output");
        }
        assert_eq!(c.reg.list().len(), 1, "control");
        until_ended(&c.x, &c.reg).await;
        let all = c.x.events.all();
        let (_, stop) = all.iter().find(|(e, _)| e == "session.stop").unwrap();
        assert_eq!(stop["reason"], "disconnect");
        assert!(!c.x.listed(), "{id}");
        c.x.assert_no_crash();
    });
}
