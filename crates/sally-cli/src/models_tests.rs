#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};

use super::*;
use crate::testkit::{Fake, daemon};
use crate::{EXIT_OK, EXIT_REFUSED};

fn digest() -> String {
    "ab".repeat(32)
}

fn model(source_name: &str) -> Value {
    json!({
        "digest": digest(), "size": 42, "format": "gguf", "source_name": source_name,
        "imported_at": "2026-12-08T18:00:00Z",
    })
}

/// Runs `f` against the fake's socket: its code, stdout and stderr.
fn run(fake: &Fake, f: impl FnOnce(&mut Client, &mut Out<'_>) -> u8) -> (u8, String, String) {
    let mut c = Client::connect(&fake.path).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = {
        let mut o = Out {
            out: &mut out,
            err: &mut err,
        };
        f(&mut c, &mut o)
    };
    drop(c);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// An import sends the file's absolute path and the digest asked for, and prints the model.
#[test]
fn import_sends_the_absolute_path_and_prints_the_model() {
    let mut fake = daemon("m-import", vec![Ok(model("m.gguf"))]);
    let (code, out, err) = run(&fake, |c, o| {
        import(c, Path::new("rel/m.gguf"), Some(&digest()), o)
    });
    assert_eq!(code, EXIT_OK, "{err}");
    assert_eq!(
        out,
        format!(
            "{}  42 bytes  gguf  m.gguf  2026-12-08T18:00:00Z\n",
            digest()
        )
    );
    let req = fake.requests();
    assert_eq!(req[0]["method"], json!("models.import"));
    let cwd = std::env::current_dir().unwrap();
    let want = cwd.join("rel/m.gguf");
    assert_eq!(req[0]["params"]["path"], json!(want.to_str().unwrap()));
    assert_eq!(req[0]["params"]["sha256"], json!(digest()));
}

/// A pull says that it may take minutes and how to stop it before it is asked for, sends exactly
/// the repository and the file, and prints the model; a refusal prints its reason after the note.
#[test]
fn pull_says_what_to_expect_then_sends_the_two_names() {
    let note = format!("{PULL_NOTE}\n");
    for word in ["minutes", "Ctrl-C", "goes on from there"] {
        assert!(note.contains(word), "{note}");
    }
    let mut fake = daemon("m-pull", vec![Ok(model("m.gguf"))]);
    let (code, out, err) = run(&fake, |c, o| pull(c, "org/m", "q/m.gguf", o));
    assert_eq!(code, EXIT_OK, "{err}");
    assert_eq!(err, note);
    assert!(out.starts_with(&digest()), "{out}");
    let req = fake.requests();
    assert_eq!(req[0]["method"], json!("models.pull"));
    let want = json!({"repo": "org/m", "file": "q/m.gguf"});
    assert_eq!(req[0]["params"], want);

    let refused = json!({"code": -32000, "message": "refused",
                         "data": {"reason": "pull-busy", "detail": "another pull is running"}});
    let fake = daemon("m-pull-no", vec![Err(refused)]);
    let (code, out, err) = run(&fake, |c, o| pull(c, "org/m", "m.gguf", o));
    assert_eq!(code, EXIT_REFUSED);
    assert!(out.is_empty());
    let why = "sally: refused: pull-busy: another pull is running\n";
    assert_eq!(err, format!("{note}{why}"));
}

/// List prints one line per model; a name that fails the clean-check is shown escaped and makes
/// the exit refused.
#[test]
fn list_prints_each_model_and_a_dirty_name_is_refused() {
    let mut fake = daemon(
        "m-list",
        vec![Ok(
            json!({"models": [model("a.gguf"), model("b\u{1b}[2J.gguf")]}),
        )],
    );
    let (code, out, _) = run(&fake, list);
    assert_eq!(code, EXIT_REFUSED);
    assert_eq!(out.lines().count(), 2);
    assert!(out.starts_with(&digest()), "{out}");
    assert!(!out.contains('\u{1b}'), "{out}");
    assert_eq!(fake.requests()[0]["params"], json!({}));
}

/// Inspect prints the model, each template's key and digest then its text, and the digest over
/// them all; it sends only the digest.
#[test]
fn inspect_prints_every_template_and_the_digest_over_them() {
    let t = |key: &str, text: &str| json!({"key": key, "text": text, "sha256": "cd".repeat(32)});
    let mut fake = daemon(
        "m-inspect",
        vec![Ok(json!({
            "model": model("m.gguf"),
            "templates": [t("tokenizer.chat_template", "{{ x }}"),
                          t("tokenizer.chat_template.tool_use", "line one\nline two")],
            "templates_sha256": "ef".repeat(32),
        }))],
    );
    let (code, out, err) = run(&fake, |c, o| inspect(c, &digest(), o));
    assert_eq!(code, EXIT_OK, "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 7, "{out}");
    assert_eq!(
        lines[1],
        format!(
            "template tokenizer.chat_template  sha256 {}",
            "cd".repeat(32)
        )
    );
    assert_eq!(lines[2], "{{ x }}");
    assert!(lines[3].starts_with("template tokenizer.chat_template.tool_use"));
    assert_eq!(&lines[4..6], ["line one", "line two"]);
    assert_eq!(lines[6], format!("templates sha256 {}", "ef".repeat(32)));
    assert_eq!(fake.requests()[0]["params"], json!({"digest": digest()}));
}

/// A template whose text the reply left out is named with its digest and a line that says so,
/// and the exit is refused: something was not shown. The error stream says how many, apart from
/// the texts, which a file's author chose.
#[test]
fn inspect_names_a_text_it_did_not_get_and_is_refused() {
    let t = |key: &str, text: Value| json!({"key": key, "text": text, "sha256": "cd".repeat(32)});
    let fake = daemon(
        "m-inspect-cut",
        vec![Ok(json!({
            "model": model("m.gguf"),
            "templates": [t("tokenizer.chat_template", Value::Null),
                          t("tokenizer.chat_template.tool_use", json!("shown"))],
            "templates_sha256": "ef".repeat(32),
        }))],
    );
    let (code, out, err) = run(&fake, |c, o| inspect(c, &digest(), o));
    assert_eq!(code, EXIT_REFUSED, "{err}");
    assert_eq!(
        err,
        "sally: 1 of 2 templates not shown: too long for one reply\n"
    );
    let lines: Vec<&str> = out.lines().skip(1).collect();
    let sha = "cd".repeat(32);
    assert_eq!(
        lines,
        [
            format!("template tokenizer.chat_template  sha256 {sha}"),
            "(text not shown: too long for one reply)".to_owned(),
            format!("template tokenizer.chat_template.tool_use  sha256 {sha}"),
            "shown".to_owned(),
            format!("templates sha256 {}", "ef".repeat(32)),
        ]
    );
}

/// rm prints what was removed; a refusal prints its reason and exits refused.
#[test]
fn rm_prints_the_removed_digest_and_a_refusal_its_reason() {
    let mut fake = daemon("m-rm", vec![Ok(model("m.gguf"))]);
    let (code, out, _) = run(&fake, |c, o| rm(c, &digest(), o));
    assert_eq!(code, EXIT_OK);
    assert_eq!(out, format!("removed {}\n", digest()));
    assert_eq!(fake.requests()[0]["method"], json!("models.remove"));
    let refused = json!({"code": -32000, "message": "refused",
                         "data": {"reason": "not_found", "detail": "no such model"}});
    let fake = daemon("m-rm-no", vec![Err(refused)]);
    let (code, out, err) = run(&fake, |c, o| rm(c, &digest(), o));
    assert_eq!(code, EXIT_REFUSED);
    assert!(out.is_empty());
    assert_eq!(err, "sally: refused: not_found: no such model\n");
}
