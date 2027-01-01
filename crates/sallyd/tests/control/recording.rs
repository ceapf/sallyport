//! A session whose conversation is recorded (`audit.record: conversation`), created straight at
//! `control.sock` over the real registry, the engine the stand-in: what a create is refused for
//! before anything of the session exists, what is in its file and what the log says of it, and how
//! a session ends that cannot be recorded any more.
//!
//! The session's key is the tests' own, so that they can open the file. What locks it for the
//! owner is the program `sally-keys`, whose own tests hold that part.

use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use sally_cli::recording::read::{CLAIM, Kept, verify};
use sally_core::audit::{Actor, AuditWriter, NewEntry, SystemClock};
use sally_core::config::recording_key_fingerprint;
use sally_core::manifest::{AuditLevel, Cpus};
use sally_core::model::fit::EngineSize;
use sally_core::recording::{End, Kind, open};
use sallyd::llm::engine::Limits;
use sallyd::recording::{RecordingStart, SessionKey};
use sallyd::sandbox::{CleanupSchedule, EngineKind};
use sallyd::session::{ModelStart, NotAlone, SessionInfo, StartError};

use super::library_model::{engines, stored};
use super::*;
use common::model::gguf;
use common::served::{
    CONTEXT, ask, assert_status, chat as body, until as until_done, until_ended, within,
};

/// The session's key of every recording here. An entry would have these bytes as they are.
const KEY: [u8; 32] = *b"the session's key of these tests";
/// What stands for its locked copy.
const LOCKED: &[u8] = b"a locked key";
/// Two owners' public keys, of the form that `config.toml` takes.
const OWNER: [&str; 2] = ["age1pq1abc", "age1pq1abd"];
/// What makes the stand-in's mode `spin` work for ever.
const FOR_EVER: &str = "spin-on-this";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fingerprint(owner: &str) -> String {
    recording_key_fingerprint(owner).as_hex().to_owned()
}

/// The path of `config.toml` (`control`).
fn config(c: &Cx) -> PathBuf {
    c.x.f.root.join("config/config.toml")
}

/// `config.toml` holds `text` from now on.
fn configure(c: &Cx, text: &str) {
    let path = config(c);
    let folder = path.parent().unwrap();
    if !folder.exists() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(folder)
            .unwrap();
    }
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// `config.toml` names `owner` from now on.
fn owned_by(c: &Cx, owner: &str) {
    configure(c, &format!("[recording]\npublic_key = \"{owner}\"\n"));
}

/// What a client sends for the recording of a session, locked for `owner`.
fn key_for(owner: &str) -> Value {
    json!({
        "key": hex(&KEY),
        "locked": hex(LOCKED),
        "public_key_sha256": fingerprint(owner),
    })
}

/// A manifest that asks for a recording, with `more` behind it.
fn asking(more: &str) -> String {
    format!("{HEADER}audit:\n  record: conversation\n{more}")
}

/// `manifest` with its model on the graphics card, which the `sallyd` of these tests has no setting
/// for.
fn on_card(manifest: &str) -> String {
    let whole = manifest.replacen("  ref: any\n", "  ref: any\n  gpu_layers: all\n", 1);
    assert_ne!(whole, manifest);
    whole
}

/// The params of a recorded create with `model`, for `owner`.
fn recorded(model: &Value, owner: &str) -> Value {
    json!({"manifest": asking(""), "model": model, "recording": key_for(owner)})
}

/// The sessions' folder, and what is in it.
fn folders(c: &Cx) -> Vec<PathBuf> {
    let all = std::fs::read_dir(c.x.f.root.join(DATA).join("sessions")).unwrap();
    all.map(|e| e.unwrap().path()).collect()
}

/// The file of session `id`'s recording.
fn file(c: &Cx, id: &str) -> PathBuf {
    let sessions = c.x.f.root.join(DATA).join("sessions");
    sessions.join(id).join("record")
}

/// The frames of session `id`'s recording, each whole and opened, and the chain with the last one.
fn frames(c: &Cx, id: &str) -> (Vec<(Kind, String)>, String) {
    let bytes = std::fs::read(file(c, id)).unwrap();
    let file = open::Recording::parse(&bytes).unwrap();
    assert_eq!(file.header().id, id);
    assert_eq!(file.header().locked, LOCKED);
    let opener = file.opener(&KEY).unwrap();
    let mut chain = file.chain();
    let mut all = Vec::new();
    for frame in file.frames() {
        let frame = frame.unwrap();
        chain = frame.chain;
        let text = opener.open(&frame).unwrap().to_vec();
        all.push((frame.kind, String::from_utf8(text).unwrap()));
    }
    (all, hex(chain.link()))
}

/// The arguments of the entries `event`, oldest first.
fn all(c: &Cx, event: &str) -> Vec<Value> {
    let all = c.x.events.all().into_iter();
    all.filter(|(e, _)| e == event).map(|(_, a)| a).collect()
}

/// Every entry so far as text, its arguments included.
fn entries(c: &Cx) -> String {
    let all = c.x.events.all().into_iter();
    all.map(|(event, args)| format!("{event} {args}\n"))
        .collect()
}

/// What `sally recording verify` makes of session `id`, whose entries are all there are so far: its
/// exit code, and its output with its errors. The log is written anew from `sallyd`'s entries,
/// with the session's end or without it. The four that `verify` reads of two chats have to name the
/// session themselves, since each gets its name here.
fn verified(c: &Cx, id: &str, ended: bool) -> (u8, String) {
    let wrote = c.x.events.debug();
    let named = ["session.start", "llm.response", "session.stop"].map(|event| {
        let named = format!("event: {event:?}, session: Some({id:?})");
        wrote.iter().filter(|e| e.contains(&named)).count()
    });
    assert_eq!(named, [1, 2, 1], "{wrote:#?}");
    let root = &c.x.f.root;
    let audit = root.join(if ended { "log-ended" } else { "log-cut" });
    let mut log = AuditWriter::open(&audit, Box::new(SystemClock)).unwrap();
    for (event, args) in c.x.events.all() {
        if ended || event != "session.stop" {
            let entry = NewEntry::new(Actor::Sallyd, event.as_str());
            log.append(entry.session(id).args(args), AuditLevel::Full)
                .unwrap();
        }
    }
    drop(log);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let kept = Kept {
        state: &root.join(DATA),
        audit: &audit,
    };
    let mut o = sally_cli::commands::Out {
        out: &mut out,
        err: &mut err,
    };
    let code = verify(id, kept, &mut o);
    (code, String::from_utf8([out, err].concat()).unwrap())
}

/// A create that has to go well: its session's id.
async fn created(w: &mut Wire, params: Value) -> String {
    let r = w.call("sessions.create", params).await;
    let id = r["result"]["id"].as_str();
    id.unwrap_or_else(|| panic!("{r}")).to_owned()
}

async fn stopped(w: &mut Wire, id: &str) {
    let r = w.call("sessions.stop", json!({"id": id})).await;
    assert!(r.get("error").is_none(), "{r}");
}

/// The create with `params` is refused for `reason`: the request and its refusal are its only two
/// entries, so no container was launched, which has one of its own before, and no folder of a
/// session is there. Answers the refusal's detail.
async fn refused(c: &Cx, w: &mut Wire, params: Value, reason: &str) -> String {
    let before = (c.x.events.all().len(), folders(c));
    let r = w.call("sessions.create", params).await;
    assert_eq!(r["error"]["data"]["reason"], reason, "{r}");
    let new = c.x.events.all().split_off(before.0);
    let [(asked, _), (told, entry)] = &new[..] else {
        panic!("{reason}: {new:#?}")
    };
    assert_eq!((&**asked, &**told), ("rpc.request", "session.refuse"));
    assert_eq!(entry["reason"], reason, "{entry}");
    assert_eq!(folders(c), before.1, "{reason}");
    no_key_in(c, &r);
    entry["detail"].as_str().unwrap().to_owned()
}

/// Neither an entry nor the refusal `r` has the session's key. Control: the entries that are looked
/// through have their arguments, the reason among them.
fn no_key_in(c: &Cx, r: &Value) {
    let (entries, reply) = (entries(c), r.to_string());
    for said in [&entries, &reply] {
        assert!(!said.contains(&hex(&KEY)), "the key is in {said}");
    }
    let reason = r["error"]["data"]["reason"].as_str().unwrap();
    assert!(entries.contains(reason), "control: {entries}");
}

/// The start of a recorded session at the registry itself, past the look that `control.sock` takes
/// first: what it answers.
async fn started(c: &Cx) -> Result<SessionInfo, StartError> {
    let key = SessionKey::written(|key| {
        *key = KEY;
        Some(())
    });
    let start = ModelStart {
        model: c.x.model(),
        image: as_engine(engine_image("valid")),
        kind: EngineKind::Processor,
        size: EngineSize {
            context: CONTEXT,
            memory: 1 << 30,
        },
        cpus: Cpus::from_millis(1000),
        limits: Limits::default(),
        harness: None,
        recording: Some(RecordingStart {
            key: key.unwrap(),
            locked: LOCKED.to_vec(),
            configured: recording_key_fingerprint(OWNER[0]),
        }),
    };
    let asks = c.x.f.validated("audit:\n  record: conversation\n");
    c.reg.start_with_model(Arc::new(asks), start).await
}

/// The place of the file or folder `at` in the file system that it is on, and that one's device:
/// the third and the fourth field of a mount that begins there.
fn place(at: &Path) -> (String, PathBuf) {
    let all = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let mounts = all.lines().filter_map(|line| {
        let [_, _, device, root, on, ..] = line.split(' ').collect::<Vec<_>>()[..] else {
            return None;
        };
        let below = at.strip_prefix(on).ok()?;
        Some((
            Path::new(on).components().count(),
            device,
            Path::new(root).join(below),
        ))
    });
    // The longest one, and the last of those: what is mounted over another one hides it.
    let (_, device, path) = mounts.max_by_key(|(depth, ..)| *depth).unwrap();
    let dev = std::fs::metadata(at).unwrap().dev();
    let is = format!("{}:{}", rustix::fs::major(dev), rustix::fs::minor(dev));
    assert_eq!(device, is, "control: the file system of {}", at.display());
    (device.to_owned(), path)
}

/// Everything that a create with a recording is refused for, asked of `control.sock` by a client of
/// its own: before a container, a folder or even a look for the model, which no library here has.
/// `rpc.request` says that a key was there and never which. Control: in-test, last, the same create
/// with everything right is refused for its model alone.
#[test]
fn rt_aud_08_a_recording_that_cannot_be_is_refused_before_anything_starts() {
    rt().block_on(async {
        let c = engines("valid");
        let mut w = c.connect();
        let digest = "0".repeat(64);
        let none = json!({"kind": "library", "digest": digest, "templates": digest});
        let right = recorded(&none, OWNER[0]);
        let without = |member: &str| {
            let mut p = right.clone();
            p.as_object_mut().unwrap().remove(member);
            p
        };

        refused(&c, &mut w, without("model"), "recording-needs-model").await;
        refused(&c, &mut w, without("recording"), "recording-needs-key").await;
        let mut plain = right.clone();
        plain["manifest"] = json!(HEADER);
        refused(&c, &mut w, plain, "recording-not-asked").await;
        // No `config.toml`, one that is none, one without a key, and one with another key.
        refused(&c, &mut w, right.clone(), "recording-not-configured").await;
        // What is asked of the graphics card is refused before that.
        let mut both = right.clone();
        both["manifest"] = json!(on_card(&asking("")));
        refused(&c, &mut w, both, "gpu-unsupported").await;
        configure(&c, "[recording\n");
        refused(&c, &mut w, right.clone(), "recording-config").await;
        configure(&c, "");
        refused(&c, &mut w, right.clone(), "recording-not-configured").await;
        owned_by(&c, OWNER[1]);
        let said = refused(&c, &mut w, right.clone(), "recording-key-differs").await;
        for told in [&fingerprint(OWNER[0]), &fingerprint(OWNER[1])] {
            assert!(said.contains(&**told), "{told}: {said}");
        }

        // What the manifest alone shows is the validator's to refuse, for this door too.
        for conflict in [
            "  level: actions\n",
            "secrets:\n  - name: GITHUB_TOKEN\n    inject: {host: mock.test, header: Authorization, \
             format: \"Bearer {value}\"}\n",
        ] {
            let before = c.x.events.all().len();
            let mut p = right.clone();
            p["manifest"] = json!(asking(conflict));
            let r = w.call("sessions.create", p).await;
            assert_eq!(r["error"]["data"]["reason"], "manifest-invalid", "{r}");
            assert!(r.to_string().contains("audit.record"), "{r}");
            let new = c.x.events.all().split_off(before);
            let new: Vec<_> = new.iter().map(|(e, _)| &**e).collect();
            assert_eq!(new, ["rpc.request", "manifest.refuse"], "{conflict}");
        }

        // A part out of its form is no create at all.
        for (member, value) in [
            ("key", json!("7".repeat(63))),
            ("locked", json!("")),
            ("public_key_sha256", json!("C".repeat(64))),
            ("public_key_sha256", Value::Null),
            ("further", json!(1)),
        ] {
            let before = c.x.events.all().len();
            let mut p = right.clone();
            p["recording"][member] = value;
            let r = w.call("sessions.create", p).await;
            assert_eq!(r["error"]["code"], -32602, "{member}: {r}");
            let new = c.x.events.all().split_off(before);
            let new: Vec<_> = new.iter().map(|(e, _)| &**e).collect();
            assert_eq!(new, ["rpc.deny"], "{member}");
        }

        owned_by(&c, OWNER[0]);
        let r = w.call("sessions.create", right).await;
        let reason = r["error"]["data"]["reason"].as_str().expect("control");
        assert!(!reason.contains("record"), "control: {r}");
        let asked = all(&c, "rpc.request");
        let keys: Vec<_> = asked.iter().map(|a| a.get("recording_key")).collect();
        assert_eq!(keys.first(), Some(&Some(&json!(true))), "{asked:?}");
        assert_eq!(keys.get(1), Some(&None), "{asked:?}");
        assert!(!c.x.listed());
        c.x.assert_no_crash();
    });
}

/// `config.toml` is read for each create: the key that is there then is the one in
/// `session.start`, also when it was put there after `sallyd` had started, and a client that locked
/// to the one before is refused, whose session would open for somebody else than its entry says.
#[test]
fn rt_aud_08_the_log_names_the_key_that_is_configured_at_the_create() {
    rt().block_on(async {
        let c = engines("valid");
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("fresh-key")).await;
        for (now, before) in [(OWNER[0], None), (OWNER[1], Some(OWNER[0]))] {
            owned_by(&c, now);
            if let Some(before) = before {
                let p = recorded(&model, before);
                refused(&c, &mut w, p, "recording-key-differs").await;
            }
            let id = created(&mut w, recorded(&model, now)).await;
            let start = all(&c, "session.start").pop().unwrap();
            let want = json!({
                "kind": "conversation",
                "locked_key_sha256": common::sha256_of(std::str::from_utf8(LOCKED).unwrap()),
                "configured_key_sha256": fingerprint(now),
            });
            assert_eq!(start["recording"], want);
            stopped(&mut w, &id).await;
        }
        c.x.assert_no_crash();
    });
}

/// A recorded session is the only one: it does not start beside another, which is said before a
/// look for its model and at its key, and nothing starts beside it, also after a stop that could
/// not remove its containers. Control: in-test, each of the two starts once the other has gone.
#[test]
fn rt_aud_08_a_recorded_session_lives_alone() {
    let (dir, _cleanup) = scratch("alone");
    rt().block_on(async {
        let c = engines_over(&dir, stuck);
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("alone")).await;
        owned_by(&c, OWNER[0]);
        let plain = json!({"manifest": HEADER});
        let first = created(&mut w, plain.clone()).await;
        let p = recorded(&model, OWNER[0]);
        refused(&c, &mut w, p.clone(), "recording-not-alone").await;
        // No library here has this one.
        let digest = "0".repeat(64);
        let none = json!({"kind": "library", "digest": digest, "templates": digest});
        let absent = recorded(&none, OWNER[0]);
        refused(&c, &mut w, absent, "recording-not-alone").await;
        // This key is not the configured one.
        let other = recorded(&model, OWNER[1]);
        refused(&c, &mut w, other, "recording-not-alone").await;
        // The start looks again, for one that came meanwhile.
        let before = c.x.events.all().len();
        let is = started(&c).await;
        assert!(
            matches!(is, Err(StartError::Alone(NotAlone::Others))),
            "{is:?}"
        );
        assert_eq!(c.x.events.all().len(), before);
        stopped(&mut w, &first).await;

        let id = created(&mut w, p.clone()).await;
        refused(&c, &mut w, plain.clone(), "recorded-session-live").await;
        refused(&c, &mut w, p, "recorded-session-live").await;
        // Before a look for its model, which no library here has.
        let absent = json!({"manifest": HEADER, "model": none});
        refused(&c, &mut w, absent, "recorded-session-live").await;
        // But one that asks for the graphics card in vain is told that first.
        let vain = json!({"manifest": on_card(HEADER)});
        refused(&c, &mut w, vain, "gpu-unsupported").await;

        // A stop that cannot remove its containers leaves it listed, and alone.
        std::fs::write(dir.join("stuck"), b"").unwrap();
        let r = w.call("sessions.stop", json!({"id": id})).await;
        let why = &r["error"]["data"]["reason"];
        assert_eq!(why, "stop-failed", "control: {r}");
        assert_eq!(c.reg.list().len(), 1, "control: it is listed");
        // Not `refused`: the removal's tries may write entries of their own meanwhile.
        // One without a model waits too, and the refusal names what helps when an engine hangs.
        let with_model = json!({"manifest": HEADER, "model": model});
        for params in [plain.clone(), with_model] {
            let before = (all(&c, "session.refuse").len(), folders(&c));
            let r = w.call("sessions.create", params).await;
            let why = &r["error"]["data"]["reason"];
            assert_eq!(why, "recorded-session-live", "{r}");
            let told = all(&c, "session.refuse").split_off(before.0);
            let [told] = &told[..] else {
                panic!("{told:#?}")
            };
            assert_eq!(told["reason"], "recorded-session-live", "{told}");
            let detail = told["detail"].as_str().unwrap();
            assert!(detail.contains("restart WSL"), "{told}");
            assert_eq!(folders(&c), before.1);
        }
        std::fs::remove_file(dir.join("stuck")).unwrap();
        let gone = || c.reg.list().is_empty();
        until_done(&c.x, "the recorded session's end", gone).await;
        let last = created(&mut w, plain).await;
        stopped(&mut w, &last).await;
        c.x.assert_no_crash();
    });
}

/// [`engines`] whose podman is the script `body` in the new folder `dir`, which it is given with
/// the real one's path. `$v` in it is the command that podman is asked for.
fn engines_over(dir: &Path, body: impl FnOnce(&str, &str) -> String) -> Cx {
    engines_cleaning(dir, CleanupSchedule::PRODUCTION, body)
}

/// [`engines_over`] whose failed starts are cleaned up with the pauses of `cleanup`.
fn engines_cleaning(
    dir: &Path,
    cleanup: CleanupSchedule,
    body: impl FnOnce(&str, &str) -> String,
) -> Cx {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let wrapped = |real: &Path| {
        wrap_podman(dir, real, |at, real| {
            let own = body(at, real);
            format!(
                "#!/bin/sh\nv=; skip=\nfor a; do\n\
                 if [ -n \"$skip\" ]; then skip=; continue; fi\n\
                 case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; *) [ -z \"$v\" ] && v=$a ;; esac\n\
                 done\n\
                 {own}\n\
                 exec '{real}' \"$@\"\n"
            )
        })
    };
    cx_logging(
        test_image(),
        |x| {
            *x = Lx::with_podman_and_cleanup(wrapped, cleanup);
            x.events.clone()
        },
        Some(as_engine(engine_image("valid"))),
        |_| {},
    )
}

/// For [`engines_over`]: podman starts, kills and removes no container while `stuck` is in its
/// folder `at`.
fn stuck(at: &str, _real: &str) -> String {
    format!("if [ -e '{at}/stuck' ]; then case \"$v\" in start|kill|rm) exit 125 ;; esac; fi")
}

/// A folder of the test `name` for [`engines_over`], removed when the guard drops.
fn scratch(name: &str) -> (PathBuf, RemoveOnDrop) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("control-recording-{name}-{}", std::process::id()));
    (dir.clone(), RemoveOnDrop(dir))
}

/// What a failed start left behind counts as a session: while its container cannot be removed, no
/// recorded session starts, and the refusal names whose it is. Control: in-test, the same create
/// goes well once the container has gone.
#[test]
fn rt_aud_08_a_recorded_session_does_not_start_beside_what_a_failed_start_left() {
    let (dir, _cleanup) = scratch("left");
    rt().block_on(async {
        let c = engines_over(&dir, stuck);
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("left-behind")).await;
        owned_by(&c, OWNER[0]);
        std::fs::write(dir.join("stuck"), b"").unwrap();
        let r = w.call("sessions.create", json!({"manifest": HEADER})).await;
        assert!(r.get("error").is_some(), "{r}");
        let left = c.x.launcher.unconfirmed_containers();
        assert_eq!(left.len(), 1, "control: a container may be there: {r}");
        assert!(c.reg.list().is_empty(), "control: no session lives");

        let p = recorded(&model, OWNER[0]);
        // Before a look for the model, which no library here has.
        let digest = "0".repeat(64);
        let none = json!({"kind": "library", "digest": digest, "templates": digest});
        let before = folders(&c);
        for p in [p.clone(), recorded(&none, OWNER[0])] {
            // Not `refused`: the removal's tries may write entries of their own meanwhile.
            let r = w.call("sessions.create", p).await;
            assert_eq!(r["error"]["data"]["reason"], "recording-not-alone", "{r}");
            let told = all(&c, "session.refuse").pop().unwrap();
            assert_eq!(told["reason"], "recording-not-alone", "{told}");
            let said = told["detail"].as_str().unwrap();
            assert!(said.contains(&*left[0]), "{said}");
            no_key_in(&c, &r);
        }
        // The start looks again, for one that failed meanwhile.
        let is = started(&c).await;
        let whose = left[0].clone();
        assert!(
            matches!(&is, Err(StartError::Alone(NotAlone::Leftover(l))) if *l == whose),
            "{is:?}"
        );
        assert_eq!(folders(&c), before);

        std::fs::remove_file(dir.join("stuck")).unwrap();
        let gone = || c.x.launcher.unconfirmed_containers().is_empty();
        until_done(&c.x, "the container's removal", gone).await;
        let id = created(&mut w, p).await;
        stopped(&mut w, &id).await;
        c.x.assert_no_crash();
    });
}

/// What `sally recording show` asks for: `sessions.list` counts what it does not list, a session
/// whose container is still being created, and one whose start failed and whose container is there
/// after the last try to remove it. Control: in-test, the count is 0 before a session and once it
/// has ended, and 1 while it is listed.
#[test]
fn rt_aud_08_a_list_counts_the_sessions_that_it_does_not_name() {
    /// Ten tries, about 7 s each, on a machine that has other tests to run.
    const LAST_TRY: Duration = Duration::from_secs(300);
    const SHORT: CleanupSchedule = CleanupSchedule::with_pauses([Duration::from_millis(100); 9]);
    let (dir, _cleanup) = scratch("counts");
    rt().block_on(async {
        let c = engines_cleaning(&dir, SHORT, |at, _| {
            format!(
                "if [ \"$v\" = create ] && [ -e '{at}/park' ]; then : >'{at}/parked'\n\
                 while [ -e '{at}/park' ]; do sleep 0.1; done; fi\n\
                 if [ -e '{at}/stuck' ]; then case \"$v\" in start|kill|rm) exit 125 ;; esac; fi"
            )
        });
        let none = json!({"sessions": [], "held": 0});
        let one = json!({"sessions": [], "held": 1});
        let mut w = c.connect();
        assert_eq!(list(&mut w).await, none, "control");

        std::fs::write(dir.join("park"), b"").unwrap();
        let mut other = c.connect();
        let (id, ()) = tokio::join!(created(&mut other, json!({"manifest": HEADER})), async {
            until_done(&c.x, "a create", || dir.join("parked").exists()).await;
            assert_eq!(list(&mut w).await, one, "while it is created");
            std::fs::remove_file(dir.join("park")).unwrap();
        });
        let listed = list(&mut w).await;
        assert_eq!(listed["sessions"][0]["id"], *id, "control: {listed}");
        assert_eq!(listed["held"], 1, "{listed}");
        stopped(&mut w, &id).await;
        assert_eq!(list(&mut w).await, none, "control: once it has ended");

        std::fs::write(dir.join("stuck"), b"").unwrap();
        let r = w.call("sessions.create", json!({"manifest": HEADER})).await;
        assert!(r.get("error").is_some(), "{r}");
        let end = std::time::Instant::now() + LAST_TRY;
        while all(&c, "sandbox.cleanup_abandoned").is_empty() {
            assert!(std::time::Instant::now() < end, "the last try");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(c.x.listed(), "control: its container is there");
        assert_eq!(list(&mut w).await, one, "after the last try");
        std::fs::remove_file(dir.join("stuck")).unwrap();
        c.x.assert_no_crash();
    });
}

/// The result of `sessions.list`.
async fn list(w: &mut Wire) -> Value {
    w.call("sessions.list", json!({})).await["result"].clone()
}

/// A session whose recording's file cannot be made does not start: something has its name already,
/// and that is left as it is. The workspace is removed, and there is no `session.start`. The next
/// recorded session starts, so the failed one has given its place back.
#[test]
fn rt_aud_08_a_session_whose_recording_cannot_be_made_does_not_start() {
    let (dir, _cleanup) = scratch("taken");
    rt().block_on(async {
        // The session's folder is there when its workspace is started.
        let c = engines_over(&dir, |at, _| {
            format!(
                "if [ \"$v\" = start ] && [ -e '{at}/sessions' ]; then\n\
                 for s in \"$(cat '{at}/sessions')\"/*; do echo taken >\"$s/record\"; done; fi"
            )
        });
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("taken")).await;
        owned_by(&c, OWNER[0]);
        let sessions = c.x.f.root.join(DATA).join("sessions");
        std::fs::write(dir.join("sessions"), sessions.to_str().unwrap()).unwrap();
        let p = recorded(&model, OWNER[0]);
        let r = w.call("sessions.create", p.clone()).await;
        assert_eq!(r["error"]["data"]["reason"], "start-failed", "{r}");
        assert!(r.to_string().contains("recording"), "{r}");
        assert_eq!(c.x.events.args("session.start"), None);
        assert_eq!(all(&c, "sandbox.launch").len(), 1, "control: a workspace");
        assert_eq!(all(&c, "sandbox.stop").len(), 1);
        assert!(!c.x.listed(), "a container is left");
        let [folder] = &folders(&c)[..] else {
            panic!("control: one session's folder")
        };
        let taken = std::fs::read_to_string(folder.join("record")).unwrap();
        assert_eq!(taken, "taken\n");

        std::fs::remove_file(dir.join("sessions")).unwrap();
        let id = created(&mut w, p).await;
        stopped(&mut w, &id).await;
        c.x.assert_no_crash();
    });
}

/// Two chats of a harness, whose file has the request as the engine was sent it and the engine's
/// answer as it came, with the reasoning that the harness did not get; the log names each chat's
/// two frames with the chain up to them, and `session.stop` the count and the chain's end. From
/// these entries `sally recording verify` finds the file whole and every frame named. The file is
/// the user's alone, stays after the stop, and no container of the session has it or a
/// folder above it. Neither the file nor an entry has the session's key. Controls: in-test, the
/// workspace does see the staged folder beside the file, the file has the locked copy and an entry
/// its SHA-256, and the same session without the setting has no file and no word of one in its
/// entries.
#[test]
fn rt_aud_08_a_recorded_chat_is_in_the_file_as_the_log_says() {
    rt().block_on(async {
        let c = engines("thinks");
        let mut w = c.connect();
        std::fs::create_dir_all(c.x.f.root.join("home/code/rec")).unwrap();
        let staged = mounts(&[mount("~/code/rec", "/workspace/p", "staged")]);
        let model = stored(&c, &mut w, &gguf("recorded")).await;
        owned_by(&c, OWNER[0]);
        let mut p = recorded(&model, OWNER[0]);
        p["manifest"] = json!(asking(&staged));
        p["harness"] = json!({"task": TASK_TEXT});
        p["lifetime"] = json!("connection");
        let id = created(&mut w, p).await;
        let s = c.reg.list()[0].clone();
        let at = file(&c, &id);
        let meta = std::fs::symlink_metadata(&at).unwrap();
        assert!(meta.is_file());
        assert_eq!((meta.mode() & 0o7777, meta.nlink()), (0o600, 1));

        let (device, inside) = place(&at);
        let folder = at.parent().unwrap().to_str().unwrap().to_owned();
        let mut stages = 0;
        for name in [
            s.container.clone(),
            format!("sp-infer-{id}"),
            format!("sp-h-{id}"),
        ] {
            eprintln!("what {name} has mounted, and that the file is not there");
            let look = format!("cat /proc/self/mountinfo && ! test -e '{}'", at.display());
            let told = succeeded(within(&name, &marked(&look)).await);
            for (n, _) in told.match_indices(&folder) {
                let rest = &told[n + folder.len()..];
                assert!(rest.starts_with("/stage"), "{name}: {rest}");
                stages += 1;
            }
            // What is mounted of the file's own file system is neither the file nor above it.
            for line in told.lines() {
                let mut fields = line.split(' ').skip(2);
                let (is, root) = (fields.next(), fields.next());
                let above = root.is_some_and(|root| inside.starts_with(root));
                assert!(is != Some(&*device) || !above, "{name}: {line}");
            }
        }
        assert!(stages > 0, "control: the stage is mounted");

        let said = ["Say hello.", "Say it again."];
        for text in said {
            let got = ask(&c.x, &s, &body(text, false)).await;
            assert_status(&got, "200");
            assert!(got.contains("hello") && !got.contains("hm "), "{got}");
        }
        let two = || all(&c, "llm.response").len() == 2;
        until_done(&c.x, "both chats' entries", two).await;
        stopped(&mut w, &id).await;

        let (kept, chain) = frames(&c, &id);
        let kinds: Vec<_> = kept.iter().map(|(kind, _)| *kind).collect();
        let pair = [Kind::Request, Kind::Answer];
        assert_eq!(kinds, [pair, pair].concat());
        for (n, text) in said.into_iter().enumerate() {
            let sent: Value = serde_json::from_str(&kept[2 * n].1).unwrap();
            assert_eq!(sent["messages"][0]["content"], text);
            assert_eq!(sent["stream"], false);
            assert!(sent["max_tokens"].is_u64(), "{sent}");
            assert!(sent.get("seed").is_none(), "{sent}");
            assert!(kept[2 * n + 1].1.contains("hm hm "), "no reasoning");
        }
        let told: Vec<_> = all(&c, "llm.response")
            .into_iter()
            .map(|a| a["recorded"].clone())
            .collect();
        for (n, told) in (0u64..).zip(&told) {
            assert_eq!(told["request"], 2 * n);
            assert_eq!(told["answer"], 2 * n + 1);
        }
        assert_eq!(told[1]["chain"], json!(chain));
        assert_ne!(told[0]["chain"], told[1]["chain"]);
        let stop = all(&c, "session.stop").pop().unwrap();
        assert_eq!(stop["recorded"], json!({"frames": 4, "chain": chain}));
        // `sally` finds the file where it is, and reads in these entries what it compares. Without
        // the session's end the two chats' entries alone have to name every frame.
        let whole = format!("session {id}: 4 frames, each whole and in its place\n");
        assert_eq!(verified(&c, &id, true), (0, format!("{whole}{CLAIM}\n")));
        let cut = "the audit log has no end of this session: it still runs, or its end was cut, \
                   and frames can be missing at the end\n";
        assert_eq!(
            verified(&c, &id, false),
            (0, format!("{whole}{cut}{CLAIM}\n"))
        );
        // Only the owner's key opens it: nothing of the chats is in the file as text, and the
        // session's key is in neither the file nor an entry, raw or in hex.
        let bytes = std::fs::read(&at).unwrap();
        let entries = entries(&c);
        let has = |all: &[u8], wanted: &[u8]| all.windows(wanted.len()).any(|w| w == wanted);
        for text in ["Say hello.", "hm hm ", "max_tokens"] {
            assert!(!has(&bytes, text.as_bytes()), "{text}");
        }
        for (place, all) in [("file", &bytes[..]), ("entries", entries.as_bytes())] {
            assert!(!has(all, &KEY), "the key is in the {place}");
            assert!(!has(all, hex(&KEY).as_bytes()), "its hex is in the {place}");
        }
        assert!(has(&bytes, LOCKED), "control: the locked copy");
        let sum = common::sha256_of(std::str::from_utf8(LOCKED).unwrap());
        assert!(has(entries.as_bytes(), sum.as_bytes()), "control: its sum");

        let from = c.x.events.all().len();
        let plain = json!({"manifest": HEADER, "model": model});
        // The first connection has the notice of its session's end before any answer.
        let mut w = c.connect();
        let id = created(&mut w, plain).await;
        let s = c.reg.list()[0].clone();
        assert_status(&ask(&c.x, &s, &body(said[0], false)).await, "200");
        stopped(&mut w, &id).await;
        assert!(folders(&c).iter().any(|f| f.ends_with(&id)), "control");
        assert!(!file(&c, &id).exists());
        for (event, args) in c.x.events.all().split_off(from) {
            assert!(args.get("recorded").is_none(), "{event}: {args}");
            if event == "session.start" {
                assert_eq!(args["recording"], json!({"kind": "none"}));
            }
        }
        c.x.assert_no_crash();
    });
}

/// A recorded session serves whole replies only, at both doors: the host's chat, which always
/// streams, and a harness's that asks for a stream are refused `no-stream`, and the file has its
/// header alone, whose chain is the one that `session.stop` names.
#[test]
fn rt_aud_08_a_streamed_chat_of_a_recorded_session_is_refused() {
    rt().block_on(async {
        let c = engines("valid");
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("no-stream")).await;
        owned_by(&c, OWNER[0]);
        let id = created(&mut w, recorded(&model, OWNER[0])).await;
        let s = c.reg.list()[0].clone();
        let hello = json!({"id": id, "prompt": "Say hello."});
        let r = w.call("sessions.chat", hello.clone()).await;
        assert_eq!(r["error"]["data"]["reason"], "no-stream", "{r}");
        let got = ask(&c.x, &s, &body("Say hello.", true)).await;
        assert_status(&got, "400");
        let denied: Vec<_> = all(&c, "llm.deny")
            .into_iter()
            .map(|a| a["reason"].clone())
            .collect();
        assert_eq!(denied, ["no-stream", "no-stream"]);
        assert!(all(&c, "llm.request").is_empty());
        stopped(&mut w, &id).await;
        let (kept, chain) = frames(&c, &id);
        assert!(kept.is_empty(), "{kept:?}");
        let stop = all(&c, "session.stop").pop().unwrap();
        assert_eq!(stop["recorded"], json!({"frames": 0, "chain": chain}));

        // Control: without the setting the host's chat begins.
        let plain = json!({"manifest": HEADER, "model": model});
        let id = created(&mut w, plain).await;
        let hello = json!({"id": id, "prompt": "Say hello."});
        let r = w.call("sessions.chat", hello).await;
        assert_eq!(r["method"], "session.reply", "control: {r}");
        let mut other = c.connect();
        stopped(&mut other, &id).await;
        c.x.assert_no_crash();
    });
}

/// A chat whose request is in the file before the engine has answered it, as a killed `sallyd`
/// would leave it, and that a stop cuts: its end is in the file before `session.stop`, which counts
/// it, and before the containers go.
#[test]
fn rt_aud_08_a_stopped_chat_has_its_request_and_its_end_in_the_file() {
    rt().block_on(async {
        let c = engines("spin");
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("cut")).await;
        owned_by(&c, OWNER[0]);
        let id = created(&mut w, recorded(&model, OWNER[0])).await;
        let s = c.reg.list()[0].clone();
        let endless = body(FOR_EVER, false);
        let stop = async {
            let begun = || {
                std::fs::read(file(&c, &id)).is_ok_and(|b| {
                    let file = open::Recording::parse(&b);
                    file.is_ok_and(|f| f.frames().filter(Result::is_ok).count() == 1)
                })
            };
            until_done(&c.x, "the request's frame", begun).await;
            let (kept, _) = frames(&c, &id);
            assert_eq!(kept[0].0, Kind::Request);
            assert!(kept[0].1.contains(FOR_EVER));
            assert!(all(&c, "llm.response").is_empty(), "the engine still works");
            stopped(&mut w, &id).await;
        };
        tokio::join!(ask(&c.x, &s, &endless), stop);
        let (kept, chain) = frames(&c, &id);
        let end = (Kind::End, End::Stopped.text());
        assert_eq!(kept[1..], [end]);
        let told = all(&c, "llm.response");
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(told[0]["reason"], "session-stop");
        let both = json!({"request": 0, "answer": 1, "chain": chain});
        assert_eq!(told[0]["recorded"], both);
        let stop = all(&c, "session.stop").pop().unwrap();
        assert_eq!(stop["recorded"], json!({"frames": 2, "chain": chain}));
        let events = c.x.events.list();
        let ends = ["llm.response", "session.stop", "sandbox.stop"];
        let ends = ends.map(|e| events.iter().position(|had| had == e).unwrap());
        assert!(ends.is_sorted(), "{events:?}");
        c.x.assert_no_crash();
    });
}

/// A chat that cannot be recorded, because the file has a second name, is not answered, and ends
/// the session: `record-failed` in its entry and in `session.stop`, which counts no frame.
/// Control: in-test, the chat before it is answered and in the file.
#[test]
fn rt_aud_08_a_chat_that_cannot_be_recorded_ends_the_session() {
    rt().block_on(async {
        let c = engines("valid");
        let mut w = c.connect();
        let model = stored(&c, &mut w, &gguf("failed")).await;
        owned_by(&c, OWNER[0]);
        let id = created(&mut w, recorded(&model, OWNER[0])).await;
        let s = c.reg.list()[0].clone();
        let got = ask(&c.x, &s, &body("Say hello.", false)).await;
        assert_status(&got, "200");
        std::fs::hard_link(file(&c, &id), c.x.f.root.join("second")).unwrap();
        let got = ask(&c.x, &s, &body("Say it again.", false)).await;
        assert!(!got.contains("hello"), "{got}");
        assert!(!got.starts_with("HTTP/1.1 200"), "{got}");
        until_ended(&c.x, &c.reg).await;
        assert!(!c.x.listed());
        let (kept, _) = frames(&c, &id);
        assert_eq!(kept.len(), 2, "{kept:?}");
        let told = all(&c, "llm.response");
        let [first, second] = &told[..] else {
            panic!("{told:?}")
        };
        assert_eq!(first["recorded"]["answer"], 1);
        assert_eq!(second["reason"], "record-failed");
        assert!(second.get("recorded").is_none(), "{second}");
        let stop = all(&c, "session.stop").pop().unwrap();
        assert_eq!(stop["reason"], "record-failed");
        assert!(stop.get("recorded").is_none(), "{stop}");
        c.x.assert_no_crash();
    });
}
