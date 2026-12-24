//! `sally models pull|import|list|inspect|rm`: the model library, through `sallyd`. Every name and
//! template a file's author chose passes the clean-check before it is shown.

use std::path::Path;

use sally_proto::{Inspection, Model, Models, method};
use serde_json::json;

use crate::client::Client;
use crate::commands::{Out, Printer, call, failed};
use crate::{EXIT_FAILED, EXIT_REFUSED};

/// One model as a line: digest, size, format, the name it was imported as, when.
fn model_line(p: &mut Printer<'_, '_>, m: &Model) {
    let size = format!("{} bytes", m.size);
    p.line(&[
        &m.digest,
        "  ",
        &size,
        "  ",
        &m.format,
        "  ",
        &m.source_name,
        "  ",
        &m.imported_at,
    ]);
}

/// `sally models import <file> [--sha256 <hex>]`: `sallyd` reads the file at its absolute
/// path, checks it whole and stores it; prints the model.
pub fn import(c: &mut Client, file: &Path, sha256: Option<&str>, o: &mut Out<'_>) -> u8 {
    let absolute = std::path::absolute(file);
    let Some(path) = absolute.as_deref().ok().and_then(Path::to_str) else {
        let shown = crate::clean::line(&file.display().to_string()).text;
        let _ = writeln!(
            o.err,
            "sally: {shown}: not a UTF-8 path that can be made absolute"
        );
        return EXIT_FAILED;
    };
    let mut params = json!({ "path": path });
    if let Some(hex) = sha256 {
        params["sha256"] = json!(hex);
    }
    match call::<Model>(c, method::MODELS_IMPORT, params) {
        Ok(m) => {
            let mut p = Printer::new(o);
            model_line(&mut p, &m);
            p.code()
        }
        Err(e) => failed(&e, o.err),
    }
}

/// What a pull's user is told before it starts, on standard error.
const PULL_NOTE: &str = "sally: this may take minutes. Ctrl-C stops it; the same command then goes on from there while \
     sallyd runs.";

/// `sally models pull <repo> <file>`: `sallyd` downloads the file into the library; prints the
/// model. The call lasts as long as the download: the connection's end stops it.
pub fn pull(c: &mut Client, repo: &str, file: &str, o: &mut Out<'_>) -> u8 {
    let _ = writeln!(o.err, "{PULL_NOTE}");
    let params = json!({ "repo": repo, "file": file });
    match call::<Model>(c, method::MODELS_PULL, params) {
        Ok(m) => {
            let mut p = Printer::new(o);
            model_line(&mut p, &m);
            p.code()
        }
        Err(e) => failed(&e, o.err),
    }
}

/// `sally models list`: one line per model, in digest order.
pub fn list(c: &mut Client, o: &mut Out<'_>) -> u8 {
    match call::<Models>(c, method::MODELS_LIST, json!({})) {
        Ok(all) => {
            let mut p = Printer::new(o);
            for m in &all.models {
                model_line(&mut p, m);
            }
            p.code()
        }
        Err(e) => failed(&e, o.err),
    }
}

/// `sally models inspect <digest>`: the model, then every chat template (the named ones too),
/// each with its key and SHA-256 and then its text, and last the digest over all of them. A text
/// the reply had no room for is a line that says so and makes the exit refused; the error stream
/// says how many there are, where no template's text can stand.
pub fn inspect(c: &mut Client, digest: &str, o: &mut Out<'_>) -> u8 {
    match call::<Inspection>(c, method::MODELS_INSPECT, json!({ "digest": digest })) {
        Ok(i) => {
            let mut p = Printer::new(o);
            model_line(&mut p, &i.model);
            for t in &i.templates {
                p.line(&["template ", &t.key, "  sha256 ", &t.sha256]);
                match &t.text {
                    Some(text) => p.text(text),
                    None => p.line(&["(text not shown: too long for one reply)"]),
                }
            }
            p.line(&["templates sha256 ", &i.templates_sha256]);
            let all = i.templates.len();
            let missing = i.templates.iter().filter(|t| t.text.is_none()).count();
            if missing > 0 {
                let _ = writeln!(
                    o.err,
                    "sally: {missing} of {all} templates not shown: too long for one reply"
                );
                return EXIT_REFUSED;
            }
            p.code()
        }
        Err(e) => failed(&e, o.err),
    }
}

/// `sally models rm <digest>`: removes the model; prints what was removed.
pub fn rm(c: &mut Client, digest: &str, o: &mut Out<'_>) -> u8 {
    match call::<Model>(c, method::MODELS_REMOVE, json!({ "digest": digest })) {
        Ok(m) => {
            let mut p = Printer::new(o);
            p.line(&["removed ", &m.digest]);
            p.code()
        }
        Err(e) => failed(&e, o.err),
    }
}

#[cfg(test)]
#[path = "models_tests.rs"]
mod tests;
