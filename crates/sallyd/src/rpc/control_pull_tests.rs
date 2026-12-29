//! `models.pull` against a mock Hub: `model.pull` before the first lookup, `model.import` before
//! the row, one `model.refuse` for every other end, one pull at a time, and the pull's end with
//! its connection or with `sallyd`.
//!
//! Over the 800-line guideline on purpose: every end of a pull is looked at with the same mock Hubs
//! and the same few looks at the library, kept in one place.

use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{OnceLock, Weak};

use sally_core::library::{Entry, LibraryError};

use super::*;
use crate::hf::testkit::{Hub as MockHub, STALL, found, gguf, gguf_of, list_json, reply, sha};
use crate::hf::{PullError, Underway};

/// The bytes a pull gathers before it writes them to the partial.
const BATCH: usize = 1 << 20;

/// A fixture whose pulls go to `hub`, with nothing held in reserve.
fn on(tag: &str, hub: &MockHub) -> Fx {
    fx_of(tag, BTreeSet::new(), |_| 0, hub.puller())
}

/// The request for `file` of the one repository the tests name.
fn ask(file: &str) -> Value {
    json!({ "repo": "org/m", "file": file })
}

/// A Hub whose repository holds `files` and answers each whole.
fn serving(files: Vec<(&'static str, Vec<u8>)>) -> MockHub {
    let list = {
        let listed: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, b.as_slice())).collect();
        list_json(&listed)
    };
    MockHub::new(move |seen, _| {
        if seen.path.starts_with("/api/") {
            return reply("200 OK", &[], &list);
        }
        files
            .iter()
            .find(|(n, _)| seen.path.ends_with(&format!("/{n}")))
            .map_or_else(
                || reply("404 Not Found", &[], b""),
                |(_, b)| reply("200 OK", &[], b),
            )
    })
}

/// A Hub that sends the first [`BATCH`] bytes of `bytes` (`m.gguf`) and then nothing, so that the
/// partial holds exactly those; a request that goes on from there gets the rest.
fn stalling(bytes: Vec<u8>) -> MockHub {
    let list = list_json(&[("m.gguf", &bytes)]);
    MockHub::new(move |seen, _| {
        if seen.path.starts_with("/api/") {
            return reply("200 OK", &[], &list);
        }
        let Some(from) = seen.range.as_deref().and_then(first_byte) else {
            let mut out = reply("200 OK", &[], &bytes);
            out.truncate(out.len() - (bytes.len() - BATCH));
            out.extend_from_slice(STALL);
            return out;
        };
        let total = bytes.len();
        let range = format!("Content-Range: bytes {from}-{}/{total}", total - 1);
        reply("206 Partial Content", &[&range], &bytes[from..])
    })
}

/// The first byte a `Range` header asks for, unless that is the file's first.
fn first_byte(range: &str) -> Option<usize> {
    let from = range.strip_prefix("bytes=")?.strip_suffix('-')?;
    from.parse().ok().filter(|n| *n > 0)
}

/// The names under the fixture's library directory `rel`, sorted.
fn names(f: &Fx, rel: &str) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(f.scratch.0.join("state/library").join(rel))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    out.sort();
    out
}

fn blobs(f: &Fx) -> Vec<String> {
    names(f, "blobs/sha256")
}

fn listed(f: &Fx) -> usize {
    f.control.p.library.lock().unwrap().list().unwrap().len()
}

/// Waits until `cond` holds.
async fn until(what: &str, cond: impl Fn() -> bool) {
    let all = async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(STORE_WAIT, all).await.expect(what);
}

/// Waits until the pull that ended has given its place back. Its last entry comes before that, so
/// a next pull asked for right after the entry can still be refused.
async fn place_is_free(f: &Fx) {
    until("the place stayed taken", || {
        f.control.pulls.available_permits() == MAX_PULLS
    })
    .await;
}

/// Bytes of `sha`'s partial (0: none).
fn partial(f: &Fx, hex: &str) -> u64 {
    let path = f
        .scratch
        .0
        .join(format!("state/library/downloads/{hex}.part"));
    std::fs::metadata(path).map_or(0, |m| m.len())
}

/// `model.pull`, naming repository and file, is in the log before the first request (and so
/// before the first connection), `model.import` before the row, and list then answers the row.
#[tokio::test]
async fn a_pull_is_its_entry_before_the_hub_and_the_row() {
    let bytes = gguf("pull");
    let list = list_json(&[("q/m.gguf", &bytes)]);
    let sink: Arc<OnceLock<Arc<Sink>>> = Arc::default();
    let saw: Arc<StdMutex<Vec<Vec<String>>>> = Arc::default();
    let (at, seen_by, body) = (Arc::clone(&sink), Arc::clone(&saw), bytes.clone());
    let hub = MockHub::new(move |seen, _| {
        seen_by.lock().unwrap().push(at.get().unwrap().events());
        let body = if seen.path.starts_with("/api/") {
            &list
        } else {
            &body
        };
        reply("200 OK", &[], body)
    });
    let f = on("pull", &hub);
    assert!(sink.set(Arc::clone(&f.sink)).is_ok());
    let mut w = f.connect_storing();
    let r = w.call("models.pull", ask("q/m.gguf")).await;
    let hex = sha(&bytes).as_hex().to_owned();
    assert_eq!(r["result"]["digest"], json!(hex), "{r}");
    assert_eq!(r["result"]["source_name"], json!("m.gguf"));
    assert_eq!(
        *saw.lock().unwrap(),
        [["rpc.request", "model.pull"], ["rpc.request", "model.pull"]],
        "a request before its entry, or an import before the file"
    );
    assert_eq!(f.events(), ["rpc.request", "model.pull", "model.import"]);
    for event in ["rpc.request", "model.pull", "model.import"] {
        let e = f.sink.last(event);
        assert_eq!(e["repository"], json!("org/m"), "{event}");
        assert_eq!(e["file"], json!("q/m.gguf"), "{event}");
        assert_eq!(e["client"], client(), "{event}");
    }
    assert_eq!(f.sink.last("model.import")["digest"], json!(hex));
    let all = w.call("models.list", json!({})).await;
    assert_eq!(all["result"]["models"], json!([r["result"]]));
    assert_eq!(blobs(&f), [hex]);
    // The default branch, then the file at the listed commit; no token.
    let paths: Vec<String> = hub.seen().iter().map(|s| s.path.clone()).collect();
    assert_eq!(paths[0], "/api/models/org/m/revision/main?blobs=true");
    assert!(hub.seen().iter().all(|s| s.auth.is_none()));
}

/// A pull that fails after its `model.import` is written, before the row, is a `model.refuse`
/// naming the digest that entry names: here the blob directory takes no new file. No row and no
/// blob are left. Control: the same pull is stored once the directory takes it.
#[tokio::test]
async fn rt_mdl_13_a_pull_that_fails_past_its_entry_is_refused_naming_its_digest() {
    use std::os::unix::fs::PermissionsExt as _;
    let bytes = gguf("pull-late");
    let hex = json!(sha(&bytes).as_hex());
    let hub = serving(vec![("m.gguf", bytes)]);
    let f = on("pull-late", &hub);
    let root = rustix::process::geteuid().is_root();
    assert!(!root, "the mode of a folder stops anyone but root");
    let dir = f.scratch.0.join("state/library/blobs/sha256");
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    let mut w = f.connect_storing();
    let r = w.call("models.pull", ask("m.gguf")).await;
    mode(0o700);
    assert_eq!(reason(&r), "io_error", "{r}");
    let events = ["rpc.request", "model.pull", "model.import", "model.refuse"];
    assert_eq!(f.events(), events);
    assert_eq!(f.sink.last("model.import")["digest"], hex);
    let refuse = f.sink.last("model.refuse");
    assert_eq!(refuse["digest"], hex);
    assert_eq!(refuse["reason"], json!("io_error"));
    assert!(blobs(&f).is_empty());
    assert_eq!(listed(&f), 0);
    assert!(names(&f, "downloads").is_empty());
    let r = w.call("models.pull", ask("m.gguf")).await;
    assert_eq!(r["result"]["digest"], hex, "control: {r}");
}

/// Without its `model.pull` a pull looks nothing up; without its `model.import` it stores
/// nothing and keeps the partial. Either way: no reply, the connection closes, and no
/// `model.refuse` (a failed entry is not a refusal). Control: the same pull with both entries
/// written asks the Hub and is stored.
#[tokio::test]
async fn rt_mdl_13_a_pull_whose_entry_fails_goes_no_further() {
    // The request's entry is the first append.
    for (failing, before) in [(2, 0), (3, 1)] {
        let bytes = gguf("entry");
        let hex = json!(sha(&bytes).as_hex());
        let hub = serving(vec![("m.gguf", bytes)]);
        let f = on(&format!("pull-entry-{failing}"), &hub);
        f.sink.fail_at.store(failing, SeqCst);
        let mut w = f.connect_storing();
        w.send("models.pull", ask("m.gguf")).await;
        w.ended().await;
        assert_eq!(f.events(), ["rpc.request", "model.pull"][..=before]);
        assert_eq!(hub.lookups().is_empty(), failing == 2, "{failing}");
        assert!(blobs(&f).is_empty(), "{failing}");
        assert_eq!(listed(&f), 0, "{failing}");
        assert_eq!(names(&f, "downloads").len(), before, "{failing}");
        let r = f.connect_storing().call("models.pull", ask("m.gguf")).await;
        assert_eq!(r["result"]["digest"], hex, "control, {failing}: {r}");
        assert_eq!((blobs(&f).len(), listed(&f)), (1, 1), "{failing}");
    }
}

/// A digest the library holds already is answered from it: the list is the only request, and
/// nothing changes, so no `model.import` follows `model.pull`.
#[tokio::test]
async fn a_pull_of_a_stored_digest_asks_only_for_the_list() {
    let hub = serving(vec![("m.gguf", gguf("twice"))]);
    let f = on("pull-again", &hub);
    let mut w = f.connect_storing();
    let first = w.call("models.pull", ask("m.gguf")).await;
    assert!(first.get("result").is_some(), "{first}");
    let (asked, before) = (hub.seen().len(), f.events().len());
    let again = w.call("models.pull", ask("m.gguf")).await;
    assert_eq!(again["result"], first["result"], "{again}");
    let paths: Vec<String> = hub.seen()[asked..].iter().map(|s| s.path.clone()).collect();
    assert_eq!(paths, ["/api/models/org/m/revision/main?blobs=true"]);
    assert_eq!(f.events()[before..], ["rpc.request", "model.pull"]);
    assert_eq!(listed(&f), 1);
}

/// The log of one pull that is stored and one that is refused after its `model.pull`.
const STORED_THEN_REFUSED: [&str; 6] = [
    "rpc.request",
    "model.pull",
    "model.import",
    "rpc.request",
    "model.pull",
    "model.refuse",
];

/// A file whose bytes are not the ones the Hub lists is refused `hash_mismatch` with one
/// `model.refuse` naming the digest it has; no row, no blob, and the partial is deleted. The
/// control, a file of the same repository that is what the list says, is stored by the same call.
#[tokio::test]
async fn rt_mdl_04_a_pull_of_other_bytes_than_listed_is_refused() {
    let (good, want, got) = (gguf("good"), gguf("want"), gguf("evil"));
    let list = list_json(&[("good.gguf", &good), ("m.gguf", &want)]);
    let (a, b) = (good.clone(), got.clone());
    let hub = MockHub::new(move |seen, _| {
        let body = match seen.path.rsplit('/').next() {
            Some("good.gguf") => &a,
            Some("m.gguf") => &b,
            _ => &list,
        };
        reply("200 OK", &[], body)
    });
    let f = on("pull-hash", &hub);
    let mut w = f.connect_storing();
    let ok = w.call("models.pull", ask("good.gguf")).await;
    assert_eq!(ok["result"]["digest"], json!(sha(&good).as_hex()), "{ok}");

    let r = w.call("models.pull", ask("m.gguf")).await;
    assert_eq!(reason(&r), "hash_mismatch", "{r}");
    assert_eq!(f.events(), STORED_THEN_REFUSED);
    let refuse = f.sink.last("model.refuse");
    assert_eq!(refuse["reason"], json!("hash_mismatch"));
    assert_eq!(refuse["detail"], r["error"]["data"]["detail"]);
    let detail = refuse["detail"].as_str().unwrap();
    assert!(detail.contains(sha(&want).as_hex()), "{detail}");
    assert_eq!(refuse["method"], json!("models.pull"));
    assert_eq!(refuse["digest"], json!(sha(&got).as_hex()));
    assert_eq!(refuse["repository"], json!("org/m"));
    assert_eq!(refuse["file"], json!("m.gguf"));
    let row = f.rows().into_iter().next_back().unwrap();
    assert_eq!(row.decision.as_deref(), Some("refuse"));
    assert_eq!(blobs(&f), [sha(&good).as_hex().to_owned()]);
    assert_eq!(listed(&f), 1);
    assert!(names(&f, "downloads").is_empty());
}

/// A file the Hub lists as larger than the room above the library's reserve is refused
/// `insufficient_disk` before it is asked for: the list is the only request, and nothing is
/// created. The control, a small file of the same repository, fits and is stored.
#[tokio::test]
async fn rt_mdl_09_a_pull_larger_than_the_free_space_is_refused_before_it_starts() {
    // The file is half of what is free, or the largest the client takes, and the reserve leaves
    // half of the file: refused for the reserve, not for the disk, however large it is. On both
    // sides at least half of the file's size is left for whatever else writes or deletes
    // meanwhile.
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let disk = std::fs::File::open(target).unwrap();
    let free = crate::sandbox::disk::space(&disk).unwrap().free;
    let huge_size = (free / 2).min(sally_core::hf::MAX_FILE_SIZE);
    let room = huge_size / 2;
    let small = gguf("small");
    let one = String::from_utf8(list_json(&[("small.gguf", &small)])).unwrap();
    let huge = format!(
        r#"{{"rfilename":"huge.gguf","size":{n},"lfs":{{"sha256":"{h}","size":{n}}}}},"#,
        n = huge_size,
        h = sha(b"huge").as_hex()
    );
    let list = one.replace("\"siblings\":[", &format!("\"siblings\":[{huge}"));
    let body = small.clone();
    let hub = MockHub::new(move |seen, _| {
        let body = if seen.path.starts_with("/api/") {
            list.as_bytes()
        } else {
            &body
        };
        reply("200 OK", &[], body)
    });
    let f = fx_of("pull-disk", BTreeSet::new(), |_| free - room, hub.puller());
    let mut w = f.connect_storing();
    let ok = w.call("models.pull", ask("small.gguf")).await;
    assert_eq!(ok["result"]["digest"], json!(sha(&small).as_hex()), "{ok}");
    let before = hub.seen().len();

    let r = w.call("models.pull", ask("huge.gguf")).await;
    assert_eq!(reason(&r), "insufficient_disk", "{r}");
    assert_eq!(f.events(), STORED_THEN_REFUSED);
    assert_eq!(
        f.sink.last("model.refuse")["reason"],
        json!("insufficient_disk")
    );
    let after: Vec<String> = hub.seen()[before..]
        .iter()
        .map(|s| s.path.clone())
        .collect();
    assert_eq!(after, ["/api/models/org/m/revision/main?blobs=true"]);
    assert!(names(&f, "downloads").is_empty());
    assert_eq!(listed(&f), 1);
}

/// A pull whose client goes away after the first body bytes ends: its connection closes, its
/// `model.pull` is followed by one `model.refuse` `stopped` with repository and file, and the
/// partial stays. The same call then goes on from there and stores the file.
#[tokio::test]
async fn a_pull_whose_connection_closes_is_stopped_and_goes_on_later() {
    let bytes = gguf_of("stop", 2 * BATCH / 4);
    let hex = sha(&bytes).as_hex().to_owned();
    let hub = stalling(bytes);
    let f = on("pull-stop", &hub);
    let mut w = f.connect_storing();
    w.send("models.pull", ask("m.gguf")).await;
    until("no body bytes", || partial(&f, &hex) == BATCH as u64).await;
    assert_eq!(f.events(), ["rpc.request", "model.pull"]);
    drop(w);
    until("the pull went on", || {
        f.events().last().map(String::as_str) == Some("model.refuse")
    })
    .await;
    assert_eq!(f.events(), ["rpc.request", "model.pull", "model.refuse"]);
    let refuse = f.sink.last("model.refuse");
    assert_eq!(refuse["reason"], json!("stopped"));
    assert_eq!(refuse["repository"], json!("org/m"));
    assert_eq!(refuse["file"], json!("m.gguf"));
    assert_eq!(refuse["digest"], Value::Null);
    until("the Hub's connection stayed", || hub.closed() == 1).await;
    assert_eq!(partial(&f, &hex), BATCH as u64);
    assert_eq!(listed(&f), 0);

    place_is_free(&f).await;
    let mut w = f.connect_storing();
    let r = w.call("models.pull", ask("m.gguf")).await;
    assert_eq!(r["result"]["digest"], json!(hex), "{r}");
    let last = hub.seen().last().unwrap().range.clone();
    assert_eq!(last, Some(format!("bytes={BATCH}-")));
    assert!(names(&f, "downloads").is_empty());
}

/// Anything a client sends while its pull runs ends the pull like a close does: `stopped`, no
/// reply to either call, and the frame behind the pull is not served.
#[tokio::test]
async fn a_frame_behind_a_pull_ends_it() {
    let bytes = gguf_of("behind", 2 * BATCH / 4);
    let hex = sha(&bytes).as_hex().to_owned();
    let hub = stalling(bytes);
    let f = on("pull-behind", &hub);
    let mut w = f.connect_storing();
    w.send("models.pull", ask("m.gguf")).await;
    until("no body bytes", || partial(&f, &hex) == BATCH as u64).await;
    w.send("models.list", json!({})).await;
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request", "model.pull", "model.refuse"]);
    assert_eq!(f.sink.last("model.refuse")["reason"], json!("stopped"));
    assert_eq!(partial(&f, &hex), BATCH as u64);
}

/// `sallyd`'s stop ends a pull the same way, and the connection ends only once the entry is
/// written.
#[tokio::test]
async fn a_stopping_daemon_ends_the_pull_and_waits_for_its_entry() {
    let bytes = gguf_of("daemon", 2 * BATCH / 4);
    let hex = sha(&bytes).as_hex().to_owned();
    let hub = stalling(bytes);
    let f = on("pull-daemon", &hub);
    let mut w = f.connect_storing();
    w.send("models.pull", ask("m.gguf")).await;
    until("no body bytes", || partial(&f, &hex) == BATCH as u64).await;
    f.control.stop();
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request", "model.pull", "model.refuse"]);
    assert_eq!(f.sink.last("model.refuse")["reason"], json!("stopped"));
    assert_eq!(partial(&f, &hex), BATCH as u64);
}

/// A second pull while one runs is refused `pull-busy`, on any connection, and never reaches the
/// Hub; the place is free again once the first has ended.
#[tokio::test]
async fn one_pull_runs_at_a_time() {
    let bytes = gguf_of("busy", 2 * BATCH / 4);
    let hex = sha(&bytes).as_hex().to_owned();
    let hub = stalling(bytes);
    let f = on("pull-busy", &hub);
    let mut first = f.connect_storing();
    first.send("models.pull", ask("m.gguf")).await;
    until("no body bytes", || partial(&f, &hex) == BATCH as u64).await;
    let asked = hub.seen().len();
    let mut second = f.connect_storing();
    let r = second.call("models.pull", ask("m.gguf")).await;
    assert_eq!(reason(&r), "pull-busy", "{r}");
    let refuse = f.sink.last("model.refuse");
    assert_eq!(refuse["reason"], json!("pull-busy"));
    assert_eq!(refuse["file"], json!("m.gguf"));
    let pulls = |f: &Fx| f.events().iter().filter(|e| *e == "model.pull").count();
    assert_eq!(pulls(&f), 1);
    assert_eq!(hub.seen().len(), asked);
    drop(first);
    until("the first went on", || {
        f.sink.last("model.refuse")["reason"] == json!("stopped")
    })
    .await;
    place_is_free(&f).await;
    let r = second.call("models.pull", ask("m.gguf")).await;
    assert_eq!(r["result"]["digest"], json!(hex), "{r}");
    assert_eq!(pulls(&f), 2);
}

/// A client leaves while its pull waits for the library, which another call holds. The pull is
/// not waited for, but its thread is still there, so its place is kept: the next pull is refused,
/// and however many are asked for, one thread waits. What is counted is the handles to the
/// library, of which each such thread has one. The place is free once the library is.
#[tokio::test]
async fn a_pull_stopped_while_the_library_is_held_keeps_its_place() {
    let hub = serving(vec![("m.gguf", gguf("held"))]);
    let f = on("pull-held", &hub);
    let library = Arc::clone(&f.control.p.library);
    let handles = || Arc::strong_count(&library);
    let none = handles();
    let release = hold_library(&f);
    let refused = || f.events().iter().filter(|e| *e == "model.refuse").count();
    for (n, why) in ["stopped", "pull-busy", "pull-busy"]
        .into_iter()
        .enumerate()
    {
        let mut w = f.connect_storing();
        w.send("models.pull", ask("m.gguf")).await;
        if n == 0 {
            // The holder's, the pull's own, and its thread's.
            until("no thread waits", || handles() == none + 3).await;
        }
        drop(w);
        until("the pull is waited for", || refused() == n + 1).await;
        assert_eq!(f.sink.last("model.refuse")["reason"], json!(why), "{n}");
        // The holder's and the one thread's.
        until("not one thread waits", || handles() == none + 2).await;
    }
    release();
    place_is_free(&f).await;
    let mut w = f.connect_storing();
    let r = w.call("models.pull", ask("m.gguf")).await;
    assert!(r["result"]["digest"].is_string(), "{r}");
}

/// A repository or file name Sallyport does not pull is a `model.refuse` with its reason, the
/// names escaped, before `model.pull` and before anything is looked up.
#[tokio::test]
async fn a_name_that_is_not_pulled_is_refused_before_the_hub() {
    let hub = serving(vec![("m.gguf", gguf("names"))]);
    let f = on("pull-names", &hub);
    let mut w = f.connect_storing();
    for (repo, file, code) in [
        ("m", "m.gguf", "hf_repo_invalid"),
        ("org/m", "m.bin", "hf_path_invalid"),
        ("org/m", "../m.gguf", "hf_path_invalid"),
        ("org/m", "a\u{1b}[2J.gguf", "hf_path_invalid"),
    ] {
        let r = w
            .call("models.pull", json!({ "repo": repo, "file": file }))
            .await;
        assert_eq!(reason(&r), code, "{repo} {file}");
        let refuse = f.sink.last("model.refuse");
        assert_eq!(refuse["reason"], json!(code));
        assert_eq!(refuse["repository"], json!(repo));
        assert!(!refuse["file"].as_str().unwrap().contains('\u{1b}'));
    }
    assert!(!f.events().iter().any(|e| e == "model.pull"));
    assert!(hub.lookups().is_empty());
    // The control: a name it does pull.
    let r = w.call("models.pull", ask("m.gguf")).await;
    assert!(r.get("result").is_some(), "{r}");
}

/// The value [`store_of`] stores under `name`.
fn stored(name: &str) -> String {
    format!("sp-control-{name}-{}", "v".repeat(20))
}

/// A fixture over `hub` whose secrets store holds `names`.
fn storing(tag: &str, hub: &MockHub, names: &[&str]) -> Fx {
    let names = names.iter().map(|n| (*n).to_owned()).collect();
    fx_of(tag, names, |_| 0, hub.puller())
}

/// The request for `file` with the token.
fn ask_with_token(file: &str) -> Value {
    json!({ "repo": "org/m", "file": file, "use_token": true })
}

/// The `Authorization` headers the Hub saw from its request `from` on.
fn auths(hub: &MockHub, from: usize) -> Vec<Option<String>> {
    hub.seen()[from..].iter().map(|s| s.auth.clone()).collect()
}

/// A Hub that sends every request for a file on, first to another path of the API host, then to
/// the CDN, which answers `files`.
fn sending_on(files: Vec<(&'static str, Vec<u8>)>) -> MockHub {
    let list = {
        let listed: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, b.as_slice())).collect();
        list_json(&listed)
    };
    MockHub::new(move |seen, _| {
        if seen.path.starts_with("/api/") {
            return reply("200 OK", &[], &list);
        }
        let (name, bytes) = files
            .iter()
            .find(|(n, _)| seen.path.ends_with(&format!("/{n}")))
            .expect("a file of the list");
        if seen.host != "huggingface.co" {
            return reply("200 OK", &[], bytes);
        }
        if seen.path.starts_with("/moved/") {
            return found(&format!("https://cdn-lfs.hf.co/{name}"));
        }
        found(&format!("/moved/{name}"))
    })
}

/// With `HF_TOKEN` stored, a pull that does not ask for it sends no `Authorization` on any hop:
/// the list, the file, a redirect on the API host and one to the CDN. The control first: the same
/// store and Hub, asked with `use_token`, carries it on every hop to the API host and not to the
/// CDN. Both entries say which it was, and the value is in no entry and no reply.
#[tokio::test]
async fn rt_mdl_11_a_pull_that_does_not_ask_carries_no_token() {
    let hub = sending_on(vec![("a.gguf", gguf("asks")), ("b.gguf", gguf("does not"))]);
    let f = storing("pull-token", &hub, &["HF_TOKEN"]);
    let mut w = f.connect_storing();
    let value = stored("HF_TOKEN");
    let asked = w.call("models.pull", ask_with_token("a.gguf")).await;
    assert!(asked.get("result").is_some(), "control: {asked}");
    let bearer = Some(format!("Bearer {value}"));
    let api = [bearer.clone(), bearer.clone(), bearer];
    assert_eq!(auths(&hub, 0)[..3], api, "control: the API host's hops");
    assert_eq!(auths(&hub, 3), [None], "control: the CDN's");
    for event in ["rpc.request", "model.pull"] {
        assert_eq!(f.sink.last(event)["token"], json!(true), "{event}");
    }

    let from = hub.seen().len();
    let plain = w.call("models.pull", ask("b.gguf")).await;
    assert!(plain.get("result").is_some(), "{plain}");
    assert_eq!(auths(&hub, from), [None, None, None, None]);
    for event in ["rpc.request", "model.pull"] {
        assert_eq!(f.sink.last(event)["token"], json!(false), "{event}");
    }
    // Every row, whole: the first pull's rows are not the last of their events.
    let rows = f.rows();
    assert_eq!(rows.len(), 6, "{rows:?}");
    for row in &rows {
        assert!(!row.args.to_string().contains(&value), "{}", row.event);
        assert!(!format!("{row:?}").contains(&value), "{}", row.event);
    }
    assert!(!format!("{asked}{plain}").contains(&value));
}

/// A pull that asks for the token when the store does not hold `HF_TOKEN` (empty, or holding
/// other secrets only) is refused `secret-missing` before `model.pull`, and nothing is looked
/// up; a token stored after that is used by the next pull.
#[tokio::test]
async fn a_token_that_is_not_stored_refuses_the_pull_that_asks() {
    for (tag, others) in [("none", vec![]), ("other", vec!["GITHUB_TOKEN"])] {
        let hub = serving(vec![("m.gguf", gguf(tag))]);
        let f = storing(&format!("pull-token-{tag}"), &hub, &others);
        let mut w = f.connect_storing();
        let r = w.call("models.pull", ask_with_token("m.gguf")).await;
        assert_eq!(reason(&r), "secret-missing", "{tag}: {r}");
        assert_eq!(
            r["error"]["data"]["detail"],
            json!(r#""HF_TOKEN" is not in the secrets store (sally secrets set "HF_TOKEN")"#)
        );
        assert_eq!(f.events(), ["rpc.request", "model.refuse"], "{tag}");
        let refuse = f.sink.last("model.refuse");
        assert_eq!(refuse["reason"], json!("secret-missing"));
        assert_eq!(refuse["repository"], json!("org/m"));
        assert_eq!(refuse["file"], json!("m.gguf"));
        assert!(hub.lookups().is_empty() && hub.seen().is_empty(), "{tag}");

        store_of(
            &f.scratch.0,
            &std::iter::once("HF_TOKEN".to_owned()).collect(),
        );
        let r = w.call("models.pull", ask_with_token("m.gguf")).await;
        assert!(r.get("result").is_some(), "stored since: {r}");
        let bearer = Some(format!("Bearer {}", stored("HF_TOKEN")));
        assert_eq!(auths(&hub, 0), [bearer.clone(), bearer]);
    }
}

/// A store that cannot be read (malformed; readable by others) refuses a pull that asks for the
/// token `secret-store`, before `model.pull`, with a detail that names the file and never its
/// text, and nothing is looked up. A pull that does not ask never opens it and is stored.
#[tokio::test]
async fn an_unreadable_store_refuses_only_a_pull_that_asks() {
    use std::os::unix::fs::PermissionsExt as _;
    for loose in [false, true] {
        let hub = serving(vec![("m.gguf", gguf("store"))]);
        let f = storing(&format!("pull-store-{loose}"), &hub, &["HF_TOKEN"]);
        if loose {
            let path = f.scratch.0.join("secrets/secrets.toml");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        } else {
            corrupt(&f);
        }
        let mut w = f.connect_storing();
        let r = w.call("models.pull", ask_with_token("m.gguf")).await;
        assert_eq!(reason(&r), "secret-store", "{r}");
        let detail = r["error"]["data"]["detail"].as_str().unwrap();
        assert!(detail.contains("secrets.toml"), "{detail}");
        assert!(!detail.contains("sp-"), "{detail}");
        assert_eq!(f.events(), ["rpc.request", "model.refuse"]);
        assert_eq!(f.sink.last("model.refuse")["file"], json!("m.gguf"));
        assert!(hub.lookups().is_empty() && hub.seen().is_empty());

        let r = w.call("models.pull", ask("m.gguf")).await;
        assert!(r.get("result").is_some(), "no token asked for: {r}");
    }
}

/// The pull says that its file is whole after the last request and before the gate is asked: from
/// there on it is not dropped.
#[tokio::test]
async fn a_pull_is_whole_between_its_last_request_and_its_gate() {
    let underway = Arc::<Underway>::default();
    let at_request: Arc<StdMutex<Vec<bool>>> = Arc::default();
    let bytes = gguf("whole");
    let list = list_json(&[("m.gguf", &bytes)]);
    let (seen_by, asked) = (Arc::clone(&at_request), Arc::clone(&underway));
    let hub = MockHub::new(move |seen, _| {
        seen_by.lock().unwrap().push(asked.is_whole());
        let body = if seen.path.starts_with("/api/") {
            &list
        } else {
            &bytes
        };
        reply("200 OK", &[], body)
    });
    let f = on("pull-whole", &hub);
    let at_gate = Arc::new(StdMutex::new(None));
    let (told, asked) = (Arc::clone(&at_gate), Arc::clone(&underway));
    let gate: PullGate = Box::new(move |_| {
        *told.lock().unwrap() = Some(asked.is_whole());
        true
    });
    let repo = RepoId::parse("org/m").unwrap();
    let file = RepoPath::parse("m.gguf").unwrap();
    let lib = Arc::clone(&f.control.p.library);
    let pulled = hub
        .puller()
        .pull(lib, repo, file, None, underway, gate)
        .await;
    assert!(pulled.is_ok(), "{pulled:?}");
    assert_eq!(*at_request.lock().unwrap(), [false, false]);
    assert_eq!(*at_gate.lock().unwrap(), Some(true));
}

/// A Hub that only hands out its gate and what it shares with its holder, and answers once `go`
/// is set.
#[derive(Default)]
struct HeldGate {
    gate: StdMutex<Option<PullGate>>,
    underway: StdMutex<Weak<Underway>>,
    go: Arc<AtomicBool>,
    /// What it answers.
    answer: Arc<StdMutex<Option<Result<Entry, PullError>>>>,
}

impl HeldGate {
    /// The file is whole from now on: its final check runs.
    fn file_is_whole(&self) {
        let underway = self.underway.lock().unwrap().upgrade();
        underway.expect("the pull has ended").set_whole();
    }

    /// Ends the pull with `r`.
    fn end(&self, r: Result<Entry, PullError>) {
        *self.answer.lock().unwrap() = Some(r);
        self.go.store(true, SeqCst);
    }
}

impl Puller for Arc<HeldGate> {
    fn pull(
        &self,
        _: SharedLibrary,
        _: RepoId,
        _: RepoPath,
        _: Option<Secret<String>>,
        underway: Arc<Underway>,
        gate: PullGate,
    ) -> Pulling {
        *self.underway.lock().unwrap() = Arc::downgrade(&underway);
        *self.gate.lock().unwrap() = Some(gate);
        let (go, answer) = (Arc::clone(&self.go), Arc::clone(&self.answer));
        Box::pin(async move {
            let _underway = underway;
            while !go.load(SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            answer.lock().unwrap().take().unwrap()
        })
    }
}

/// A fixture over a [`HeldGate`], and a call whose gate it holds.
async fn held(tag: &str) -> (Fx, Arc<HeldGate>, Wire, PullGate) {
    let hub = Arc::new(HeldGate::default());
    let f = fx_of(tag, BTreeSet::new(), |_| 0, Arc::new(Arc::clone(&hub)));
    let mut w = f.connect_storing();
    w.send("models.pull", ask("m.gguf")).await;
    until("no pull", || hub.gate.lock().unwrap().is_some()).await;
    let gate = hub.gate.lock().unwrap().take().unwrap();
    (f, hub, w, gate)
}

/// Stores a model through `gate`, as a promote does, on a blocking thread.
async fn store(f: &Fx, gate: PullGate) -> Result<Entry, LibraryError> {
    let src = f.scratch.0.join("m.gguf");
    std::fs::write(&src, gguf("held")).unwrap();
    let lib = Arc::clone(&f.control.p.library);
    tokio::task::spawn_blocking(move || lib.lock().unwrap().import_file(&src, None, gate))
        .await
        .unwrap()
}

/// A pull stopped after its gate was asked runs to its end: the row stands, and no
/// `model.refuse` follows it.
#[tokio::test]
async fn a_stop_after_the_gate_refuses_nothing() {
    let (f, hub, w, gate) = held("pull-gate-first").await;
    let entry = store(&f, gate).await.unwrap();
    f.control.stop();
    // The connection waits for the pull's end.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!w.task.is_finished(), "a pull past its gate was cut");
    hub.end(Ok(entry));
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request", "model.pull", "model.import"]);
    assert_eq!(listed(&f), 1);
}

/// A pull stopped while its whole file is checked is refused for what the check finds, not as
/// `stopped` (a mismatch deletes the partial, so the same call would not go on from it), and its
/// place stays taken until then.
#[tokio::test]
async fn a_stop_during_the_final_check_waits_for_its_verdict() {
    let (f, hub, w, _gate) = held("pull-check").await;
    hub.file_is_whole();
    drop(w);
    // Long enough for the stop to be seen.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(f.events(), ["rpc.request", "model.pull"], "ended early");
    let r = f.connect().call("models.pull", ask("other.gguf")).await;
    assert_eq!(reason(&r), "pull-busy", "{r}");
    let (expected, actual) = (sha(b"listed"), sha(b"sent"));
    let hex = actual.as_hex().to_owned();
    hub.end(Err(LibraryError::HashMismatch { expected, actual }.into()));
    let refused = || f.sink.last("model.refuse")["reason"].clone();
    until("no verdict", || refused() == json!("hash_mismatch")).await;
    assert_eq!(f.sink.last("model.refuse")["digest"], json!(hex));
    let events = f.events();
    assert_eq!(events.len(), 5, "one refusal of each call: {events:?}");
    place_is_free(&f).await;
}

/// A pull stopped while its whole file is checked stores nothing when the check passes: its gate
/// refuses, and the end is `stopped`.
#[tokio::test]
async fn a_stop_during_a_check_that_passes_is_stopped() {
    let (f, hub, w, gate) = held("pull-check-passes").await;
    hub.file_is_whole();
    f.control.stop();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!w.task.is_finished(), "a check was cut");
    let err = store(&f, gate).await.unwrap_err();
    assert!(matches!(err, LibraryError::NotRecorded(_)), "{err}");
    hub.end(Err(err.into()));
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request", "model.pull", "model.refuse"]);
    assert_eq!(f.sink.last("model.refuse")["reason"], json!("stopped"));
    assert_eq!(listed(&f), 0);
}

/// A pull whose `model.import` could not be written, and is stopped after that, closes with no
/// `model.refuse`: a failed entry is not a stop.
#[tokio::test]
async fn a_stop_after_a_failed_entry_is_no_refusal() {
    let (f, hub, w, gate) = held("pull-entry-stop").await;
    hub.file_is_whole();
    // The request's entry and `model.pull` are the first two appends.
    f.sink.fail_at.store(3, SeqCst);
    let err = store(&f, gate).await.unwrap_err();
    f.control.stop();
    tokio::time::sleep(Duration::from_millis(50)).await;
    hub.end(Err(err.into()));
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request", "model.pull"]);
}

/// A gate asked after the stop refuses the promote: no `model.import`, no row, no blob.
#[tokio::test]
async fn a_gate_after_the_stop_stores_nothing() {
    let (f, _hub, w, gate) = held("pull-stop-first").await;
    f.control.stop();
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request", "model.pull", "model.refuse"]);
    let err = store(&f, gate).await.unwrap_err();
    assert!(matches!(err, LibraryError::NotRecorded(_)), "{err}");
    assert_eq!(f.events(), ["rpc.request", "model.pull", "model.refuse"]);
    assert_eq!(listed(&f), 0);
    assert!(blobs(&f).is_empty());
}

/// Sets its flag when it is dropped, and takes its time: an entry whose append begins before
/// that finds the flag unset.
struct SlowEnd(Arc<AtomicBool>);

impl Drop for SlowEnd {
    fn drop(&mut self) {
        std::thread::sleep(Duration::from_millis(50));
        self.0.store(true, SeqCst);
    }
}

/// Aborts its task when it is dropped, as the client's guard on a connection's task does.
struct Aborts(tokio::task::JoinHandle<()>);

impl Drop for Aborts {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A Hub whose pull holds one connection's task open and never ends; the flag is set once that
/// task has ended.
#[derive(Default)]
struct Connected(Arc<AtomicBool>);

impl Puller for Connected {
    fn pull(
        &self,
        _: SharedLibrary,
        _: RepoId,
        _: RepoPath,
        _: Option<Secret<String>>,
        _: Arc<Underway>,
        _: PullGate,
    ) -> Pulling {
        let end = SlowEnd(Arc::clone(&self.0));
        Box::pin(async move {
            let _conn = Aborts(tokio::spawn(async move {
                let _end = end;
                std::future::pending().await
            }));
            std::future::pending().await
        })
    }
}

/// When the entry that says a pull ended is written, its connections have ended.
#[tokio::test]
async fn a_stopped_pulls_connections_end_before_its_entry() {
    let ended = Arc::new(AtomicBool::new(false));
    let hub = Arc::new(Connected(Arc::clone(&ended)));
    let f = fx_of("pull-conn", BTreeSet::new(), |_| 0, hub);
    let at_refusal = Arc::new(StdMutex::new(None));
    let told = Arc::clone(&at_refusal);
    *f.sink.on_append.lock().unwrap() = Some(Box::new(move |event| {
        if event == "model.refuse" {
            *told.lock().unwrap() = Some(ended.load(SeqCst));
        }
    }));
    let mut w = f.connect_storing();
    w.send("models.pull", ask("m.gguf")).await;
    until("no pull", || f.events().len() == 2).await;
    f.control.stop();
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request", "model.pull", "model.refuse"]);
    assert_eq!(*at_refusal.lock().unwrap(), Some(true));
}

/// A pull whose task panics answers nothing: the connection closes, and the place is free.
#[tokio::test]
async fn a_pull_that_panics_closes_its_connection() {
    let f = fx("pull-panic");
    for _ in 0..2 {
        let mut w = f.connect_storing();
        w.send("models.pull", ask("m.gguf")).await;
        w.ended().await;
    }
    assert!(!f.events().iter().any(|e| e == "model.refuse"));
}
