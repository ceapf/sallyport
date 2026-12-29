//! The library's control methods: `models.import`, `models.list`, `models.inspect`,
//! `models.remove`. Each change is its entry first (`model.import`, `model.remove`); an entry
//! that cannot be written changes nothing and closes the connection; every refusal is a
//! `model.refuse` with its reason, and none follows a row.

use std::sync::atomic::Ordering::SeqCst;

use super::*;
use crate::hf::testkit::{gguf, gguf_with, sha};

/// Writes `bytes` to `<scratch>/src/<name>` and returns its absolute path as text.
fn source(f: &Fx, name: &str, bytes: &[u8]) -> String {
    let dir = f.scratch.0.join("src");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::canonicalize(path)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

fn blobs(f: &Fx) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(f.scratch.0.join("state/library/blobs/sha256"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    out.sort();
    out
}

fn quarantine(f: &Fx) -> usize {
    std::fs::read_dir(f.scratch.0.join("state/library/quarantine"))
        .unwrap()
        .count()
}

/// A valid file imports: the reply is its row, the log is the request then `model.import`
/// naming the digest, and list answers the row.
#[tokio::test]
async fn an_import_is_its_entry_then_the_row_list_answers() {
    let f = fx("models-import");
    let bytes = gguf("import");
    let path = source(&f, "m.gguf", &bytes);
    let mut w = f.connect_storing();
    let r = w.call("models.import", json!({ "path": path })).await;
    let hex = sha(&bytes).as_hex().to_owned();
    assert_eq!(r["result"]["digest"], json!(hex), "{r}");
    assert_eq!(r["result"]["size"], json!(bytes.len()));
    assert_eq!(r["result"]["format"], json!("gguf"));
    assert_eq!(r["result"]["source_name"], json!("m.gguf"));
    assert_eq!(f.events(), ["rpc.request", "model.import"]);
    let entry = f.sink.last("model.import");
    assert_eq!(entry["digest"], json!(hex));
    assert_eq!(entry["source_name"], json!("m.gguf"));
    assert_eq!(entry["client"], client());
    let req = f.sink.last("rpc.request");
    assert_eq!(req["path"], json!(path));
    let list = w.call("models.list", json!({})).await;
    assert_eq!(list["result"]["models"], json!([r["result"]]));
    assert_eq!(blobs(&f), [hex]);
}

/// With the audit sink refusing the `model.import` append (and only that one), an import leaves
/// no row, no blob and no quarantine entry, and the connection closes with no reply and no
/// `model.refuse`: a failed entry is not a refusal. Control: the same import with its entry
/// written is stored.
#[tokio::test]
async fn rt_mdl_13_an_import_whose_entry_fails_stores_nothing() {
    let f = fx("models-import-fail");
    let bytes = gguf("import-fail");
    let path = source(&f, "m.gguf", &bytes);
    // The request entry is the first append, `model.import` the second.
    f.sink.fail_at.store(2, SeqCst);
    let mut w = f.connect_storing();
    w.send("models.import", json!({ "path": path })).await;
    w.ended().await;
    assert_eq!(f.events(), ["rpc.request"]);
    assert!(blobs(&f).is_empty());
    assert_eq!(quarantine(&f), 0);
    assert!(
        f.control
            .p
            .library
            .lock()
            .unwrap()
            .list()
            .unwrap()
            .is_empty()
    );
    let mut w = f.connect_storing();
    let r = w.call("models.import", json!({ "path": path })).await;
    let hex = sha(&bytes).as_hex().to_owned();
    assert_eq!(r["result"]["digest"], json!(hex), "control: {r}");
    assert_eq!(blobs(&f), [hex]);
}

/// An import that fails after its entry is written, before the row, is a `model.refuse` naming
/// the digest that entry names: here the blob directory takes no new file. No row, no blob and
/// no quarantine entry are left. Control: the same file imports once the directory takes it.
#[tokio::test]
async fn rt_mdl_13_an_import_that_fails_past_its_entry_is_refused_naming_its_digest() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = fx("models-import-late");
    let bytes = gguf("import-late");
    let path = source(&f, "m.gguf", &bytes);
    let hex = json!(sha(&bytes).as_hex());
    let root = rustix::process::geteuid().is_root();
    assert!(!root, "the mode of a folder stops anyone but root");
    let dir = f.scratch.0.join("state/library/blobs/sha256");
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    let mut w = f.connect_storing();
    let r = w.call("models.import", json!({ "path": path })).await;
    mode(0o700);
    assert_eq!(reason(&r), "io_error", "{r}");
    assert_eq!(f.events(), ["rpc.request", "model.import", "model.refuse"]);
    assert_eq!(f.sink.last("model.import")["digest"], hex);
    assert_eq!(f.sink.last("model.refuse")["digest"], hex);
    assert!(blobs(&f).is_empty());
    assert_eq!(quarantine(&f), 0);
    let list = w.call("models.list", json!({})).await;
    assert_eq!(list["result"]["models"], json!([]));
    let r = w.call("models.import", json!({ "path": path })).await;
    assert_eq!(r["result"]["digest"], hex, "control: {r}");
}

/// A listed digest whose blob in place fails its checks is refused `blob_mismatch` with no
/// `model.import`: that entry would name a change that cannot happen. Control: the first
/// import of the same bytes writes one.
#[tokio::test]
async fn an_import_over_a_spoiled_blob_is_refused_with_no_import_entry() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = fx("models-import-spoiled");
    let bytes = gguf("spoiled");
    let path = source(&f, "m.gguf", &bytes);
    let mut w = f.connect_storing();
    let first = w.call("models.import", json!({ "path": path })).await;
    let hex = first["result"]["digest"].as_str().unwrap().to_owned();
    assert_eq!(f.events(), ["rpc.request", "model.import"], "control");
    let blob = f.scratch.0.join("state/library/blobs/sha256").join(&hex);
    std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o644)).unwrap();
    let r = w.call("models.import", json!({ "path": path })).await;
    assert_eq!(reason(&r), "blob_mismatch", "{r}");
    assert_eq!(f.events()[2..], ["rpc.request", "model.refuse"]);
    assert_eq!(f.sink.last("model.refuse")["digest"], json!(hex));
}

/// More rows than a reply holds: the answer is the first of them within the reply's bound, and
/// says that it is cut and how many there are. Control: rows that fit are all there. The cut is
/// tested on the function the method answers with; the method itself on none and one row.
#[tokio::test]
async fn a_list_too_long_for_one_reply_is_cut_and_says_so() {
    use crate::rpc::control_models::models;
    let row = |i: usize| sally_proto::Model {
        digest: format!("{i:064x}"),
        size: 1,
        format: "gguf".to_owned(),
        source_name: "n".repeat(255),
        imported_at: "2026-12-08T18:00:00Z".to_owned(),
    };
    let wire = |m: &sally_proto::Models| serde_json::to_vec(m).unwrap().len();
    let few = models((0..10).map(row));
    assert_eq!((few.models.len(), few.complete, few.total), (10, true, 10));
    let count = 4_000;
    let whole = few
        .models
        .iter()
        .map(|m| serde_json::to_vec(m).unwrap().len());
    assert!(whole.sum::<usize>() / 10 * count > sally_proto::MAX_FRAME);
    let cut = models((0..count).map(row));
    assert_eq!((cut.complete, cut.total), (false, count));
    assert!(cut.models.len() > 1_000, "{}", cut.models.len());
    assert!(cut.models.iter().enumerate().all(|(i, m)| *m == row(i)));
    assert!(wire(&cut) < REPLY_BYTES + 100, "{}", wire(&cut));

    let f = fx("models-list-count");
    let mut w = f.connect_storing();
    let none = w.call("models.list", json!({})).await;
    let want = json!({ "models": [], "complete": true, "total": 0 });
    assert_eq!(none["result"], want);
    let path = source(&f, "m.gguf", &gguf("list-count"));
    let row = w.call("models.import", json!({ "path": path })).await;
    let one = w.call("models.list", json!({})).await;
    let want = json!({ "models": [row["result"]], "complete": true, "total": 1 });
    assert_eq!(one["result"], want);
}

/// Importing bytes the library lists already answers the listed row and writes no entry but
/// the request's: nothing changes, so no `model.import`, and no `model.refuse` exists for a
/// digest that list returns.
#[tokio::test]
async fn a_second_import_of_listed_bytes_answers_the_row_and_refuses_nothing() {
    let f = fx("models-import-again");
    let bytes = gguf("again");
    let mut w = f.connect_storing();
    let first = w
        .call(
            "models.import",
            json!({ "path": source(&f, "one.gguf", &bytes) }),
        )
        .await;
    let again = w
        .call(
            "models.import",
            json!({ "path": source(&f, "two.gguf", &bytes) }),
        )
        .await;
    assert_eq!(again["result"], first["result"], "{again}");
    assert_eq!(
        f.events(),
        ["rpc.request", "model.import", "rpc.request"],
        "one entry for the one change"
    );
}

/// RT-MDL-01, the control call's half: a refused import is `model.refuse` with the library's
/// reason and no row: a pickle by name, a wrong expected digest (naming the digest it has). The
/// control, a valid file through the same call, imported first.
#[tokio::test]
async fn rt_mdl_01_a_refused_import_is_a_model_refuse_with_its_reason() {
    let f = fx("models-import-refuse");
    let mut w = f.connect_storing();
    let good = gguf("refuse-control");
    let ok = w
        .call(
            "models.import",
            json!({ "path": source(&f, "ok.gguf", &good) }),
        )
        .await;
    assert!(ok.get("result").is_some(), "{ok}");
    let pickle = source(&f, "m.bin", b"\x80\x02}q\x00.");
    let r = w.call("models.import", json!({ "path": pickle })).await;
    assert_eq!(reason(&r), "format_not_allowed");
    let refuse = f.sink.last("model.refuse");
    assert_eq!(refuse["reason"], json!("format_not_allowed"));
    assert_eq!(refuse["method"], json!("models.import"));
    assert_eq!(refuse["digest"], Value::Null);
    let other = gguf("refuse-other");
    let want = sha(b"not these bytes").as_hex().to_owned();
    let p = source(&f, "other.gguf", &other);
    let r = w
        .call("models.import", json!({ "path": p, "sha256": want }))
        .await;
    assert_eq!(reason(&r), "hash_mismatch");
    // The detail is the library's own text, escaped.
    let detail = r["error"]["data"]["detail"].as_str().unwrap();
    assert!(
        detail.contains(&want) && detail.contains(sha(&other).as_hex()),
        "{detail}"
    );
    let refuse = f.sink.last("model.refuse");
    assert_eq!(refuse["digest"], json!(sha(&other).as_hex()));
    assert_eq!(blobs(&f), [sha(&good).as_hex().to_owned()]);
    let rows = f.rows();
    let refusals = rows.iter().filter(|r| r.event == "model.refuse").count();
    assert_eq!(refusals, 2);
    assert!(
        rows.iter()
            .filter(|r| r.event == "model.refuse")
            .all(|r| r.decision.as_deref() == Some("refuse"))
    );
}

/// A remove is `model.remove` then the row and the blob go; list no longer answers it.
#[tokio::test]
async fn a_remove_is_its_entry_then_the_row_and_blob_go() {
    let f = fx("models-remove");
    let bytes = gguf("remove");
    let mut w = f.connect_storing();
    w.call(
        "models.import",
        json!({ "path": source(&f, "m.gguf", &bytes) }),
    )
    .await;
    let hex = sha(&bytes).as_hex().to_owned();
    let r = w.call("models.remove", json!({ "digest": hex })).await;
    assert_eq!(r["result"]["digest"], json!(hex), "{r}");
    assert_eq!(f.sink.last("model.remove")["digest"], json!(hex));
    let list = w.call("models.list", json!({})).await;
    assert_eq!(list["result"]["models"], json!([]));
    assert!(blobs(&f).is_empty());
}

/// With the audit sink refusing the `model.remove` append (and only that one), a remove leaves
/// the row and the blob, and the connection closes with no reply and no `model.refuse`. Control:
/// the same remove with its entry written takes both.
#[tokio::test]
async fn rt_mdl_13_a_remove_whose_entry_fails_leaves_row_and_blob() {
    let f = fx("models-remove-fail");
    let bytes = gguf("remove-fail");
    let mut w = f.connect_storing();
    w.call(
        "models.import",
        json!({ "path": source(&f, "m.gguf", &bytes) }),
    )
    .await;
    // Every append so far was written; the request entry comes next, then `model.remove`.
    let recorded = f.rows().len();
    f.sink.fail_at.store(recorded + 2, SeqCst);
    let hex = sha(&bytes).as_hex().to_owned();
    w.send("models.remove", json!({ "digest": hex })).await;
    w.ended().await;
    assert_eq!(f.events().last().map(String::as_str), Some("rpc.request"));
    assert_eq!(blobs(&f), std::slice::from_ref(&hex));
    let listed = || f.control.p.library.lock().unwrap().list().unwrap().len();
    assert_eq!(listed(), 1);
    let mut w = f.connect_storing();
    let r = w.call("models.remove", json!({ "digest": hex })).await;
    assert_eq!(r["result"]["digest"], json!(hex), "control: {r}");
    assert_eq!((blobs(&f).len(), listed()), (0, 0));
}

/// While an engine holds a model (a hand-off alive), remove is `model.refuse` `model_in_use`
/// naming it, with no `model.remove`, and row and blob stay; once the hand-off is gone it
/// removes.
#[tokio::test]
async fn rt_mdl_13_a_model_in_use_is_refused_until_its_hand_off_is_gone() {
    let f = fx("models-in-use");
    let bytes = gguf("in-use");
    let mut w = f.connect_storing();
    w.call(
        "models.import",
        json!({ "path": source(&f, "m.gguf", &bytes) }),
    )
    .await;
    let digest = sha(&bytes);
    let hex = digest.as_hex().to_owned();
    let held = f
        .control
        .p
        .library
        .lock()
        .unwrap()
        .hand_off(&digest, None)
        .unwrap();
    let r = w.call("models.remove", json!({ "digest": hex })).await;
    assert_eq!(reason(&r), "model_in_use", "{r}");
    let refuse = f.sink.last("model.refuse");
    assert_eq!(refuse["method"], json!("models.remove"));
    assert_eq!(refuse["digest"], json!(hex));
    assert!(!f.events().iter().any(|e| e == "model.remove"));
    assert_eq!(blobs(&f), std::slice::from_ref(&hex));
    drop(held);
    let r = w.call("models.remove", json!({ "digest": hex })).await;
    assert_eq!(r["result"]["digest"], json!(hex), "{r}");
    assert!(blobs(&f).is_empty());
}

/// A digest the library does not list: inspect and remove are each `model.refuse`
/// `not_found` naming it.
#[tokio::test]
async fn an_unknown_digest_is_refused_not_found() {
    let f = fx("models-unknown");
    let hex = sha(b"absent").as_hex().to_owned();
    let mut w = f.connect_storing();
    for m in ["models.inspect", "models.remove"] {
        let r = w.call(m, json!({ "digest": hex })).await;
        assert_eq!(reason(&r), "not_found", "{m}");
        let refuse = f.sink.last("model.refuse");
        assert_eq!(refuse["method"], json!(m));
        assert_eq!(refuse["digest"], json!(hex));
    }
    assert!(!f.events().iter().any(|e| e == "model.remove"));
}

/// Inspect answers the row, every template (none here) and their digest.
#[tokio::test]
async fn inspect_answers_the_row_and_its_templates() {
    let f = fx("models-inspect");
    let bytes = gguf("inspect");
    let mut w = f.connect_storing();
    let imported = w
        .call(
            "models.import",
            json!({ "path": source(&f, "m.gguf", &bytes) }),
        )
        .await;
    let hex = sha(&bytes).as_hex().to_owned();
    let r = w.call("models.inspect", json!({ "digest": hex })).await;
    assert_eq!(r["result"]["model"], imported["result"], "{r}");
    assert_eq!(r["result"]["templates"], json!([]));
    assert_eq!(
        r["result"]["templates_sha256"],
        json!(sha(b"").as_hex()),
        "no template: the digest of no input"
    );
}

/// The most templates the parser accepts, each at its longest and of a character the wire writes
/// in six bytes: whole, they would pass the client's frame cap several times over. The reply
/// keeps to its bound, counted as the wire writes it. Every key and digest is in it, and the
/// texts it has no room for are `null`; those it has are whole. Control: with one of them short,
/// that one is sent though a longer one before it was not.
#[tokio::test]
async fn inspect_leaves_out_the_texts_that_do_not_fit_and_keeps_every_key_and_digest() {
    use sally_core::model::gguf::{MAX_STRING_BYTES, MAX_TEMPLATES, TEMPLATE_KEY};
    let f = fx("models-inspect-large");
    let mut w = f.connect();
    let long = |i: u64| {
        let mut t = format!("{i:02}");
        t.extend(std::iter::repeat_n('\u{1}', MAX_STRING_BYTES as usize - 2));
        t
    };
    let mut keys: Vec<(String, String)> = (0..MAX_TEMPLATES)
        .map(|i| (format!("{TEMPLATE_KEY}.t{i:02}"), long(i)))
        .collect();
    keys.last_mut().unwrap().1 = "short".to_owned();
    let wire = |v: &Value| serde_json::to_vec(v).unwrap().len();
    let whole: usize = keys.iter().map(|(_, text)| wire(&json!(text))).sum();
    assert!(whole > sally_proto::MAX_FRAME, "{whole}");
    let bytes = gguf_with("large", &keys);
    let path = source(&f, "m.gguf", &bytes);
    let r = w.call("models.import", json!({ "path": path })).await;
    assert!(r.get("result").is_some(), "{r}");
    let hex = sha(&bytes).as_hex().to_owned();
    let r = w.call("models.inspect", json!({ "digest": hex })).await;
    let size = wire(&r["result"]);
    assert!(size <= REPLY_BYTES, "{size}");
    assert!(wire(&r) < sally_proto::MAX_FRAME);
    let shown = r["result"]["templates"].as_array().unwrap();
    assert_eq!(shown.len(), keys.len());
    assert_eq!(shown[0]["text"], json!(keys[0].1), "the first text, whole");
    let mut sent = 0;
    for (t, (key, text)) in shown.iter().zip(&keys) {
        assert_eq!(t["key"], json!(key));
        assert_eq!(t["sha256"], json!(sha(text.as_bytes()).as_hex()));
        assert!(t["text"] == json!(text) || t["text"].is_null(), "{key}");
        sent += usize::from(!t["text"].is_null());
    }
    assert!(sent > 1 && sent < keys.len(), "{sent} sent");
    assert_eq!(shown.last().unwrap()["text"], json!("short"));
    assert!(shown[shown.len() - 2]["text"].is_null());
}

/// A library whose lock a panic poisoned is refused `library_unavailable`, one `model.refuse`
/// with its own detail, and the connection stays open for the next call.
#[tokio::test]
async fn a_poisoned_library_is_refused_unavailable() {
    let f = fx("models-poisoned");
    let lib = Arc::clone(&f.control.p.library);
    let poisoned = std::thread::spawn(move || {
        let _held = lib.lock().unwrap();
        panic!("poison the library's lock");
    })
    .join();
    assert!(poisoned.is_err());
    let mut w = f.connect_storing();
    let r = w.call("models.list", json!({})).await;
    assert_eq!(reason(&r), "library_unavailable");
    assert_eq!(
        r["error"]["data"]["detail"],
        json!("the model library could not be reached")
    );
    let refuse = f.sink.last("model.refuse");
    assert_eq!(refuse["reason"], json!("library_unavailable"));
    assert_eq!(f.events(), ["rpc.request", "model.refuse"]);
    let again = w.call("sessions.list", json!({})).await;
    assert!(again.get("result").is_some(), "{again}");
}

/// A digest that is not 64 lowercase hex digits, a relative path, an unknown field, or a token
/// typed where a pull says whether it asks for one is invalid params: the library is never asked,
/// and no entry has what was typed.
#[tokio::test]
async fn library_params_are_checked_before_the_library() {
    let f = fx("models-params");
    let mut w = f.connect_storing();
    for (m, p) in [
        ("models.inspect", json!({ "digest": "A".repeat(64) })),
        ("models.remove", json!({ "digest": "ab" })),
        ("models.import", json!({ "path": "m.gguf" })),
        ("models.import", json!({ "path": "/m.gguf", "sha256": "x" })),
        ("models.list", json!({ "x": 1 })),
        (
            "models.pull",
            json!({ "repo": "o/m", "file": "m.gguf", "use_token": "typed-here" }),
        ),
        ("models.pull", json!({ "repo": "o/m" })),
    ] {
        let r = w.call(m, p).await;
        assert_eq!(r["error"]["code"], json!(-32602), "{m}: {r}");
        assert_eq!(reason(&r), "invalid-params", "{m}: {r}");
        assert!(!r.to_string().contains("typed-here"), "{r}");
    }
    assert!(!f.events().iter().any(|e| e.starts_with("model.")));
    assert!(!format!("{:?}", f.rows()).contains("typed-here"));
}
