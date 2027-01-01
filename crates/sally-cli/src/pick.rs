//! The model of the library that a launch names: which one `--model` and the manifest's
//! `model.ref` ask for, looked up through `sallyd`, and the lines that name it where the launch
//! asks for consent.
//!
//! A name counts only when it is exactly one model's in a whole `models.list`: one that two models
//! bear is refused, and so is any name while the list is cut, since what it leaves out may bear it
//! too. A launch shows the name beside the two digests; what it accepts and sends is the digests,
//! never the name.

use sally_core::model::hash::Digest;
use sally_proto::{Inspection, Models, Session, method};
use serde_json::{Value, json};

use crate::client::{Client, Error};
use crate::commands::{Out, call, failed};
use crate::marked::{rows_of, tell};
use crate::{EXIT_REFUSED, clean};

/// How a manifest's `model.ref` names a model of the library.
const LIBRARY: &str = "library://";

/// What `sally` says before it asks for a session with a model of the library.
pub(crate) const STARTING: &str =
    "sally: starting the model; this may take minutes. Ctrl-C ends it.";

/// The model a launch is for, as the user is shown it and as the create names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chosen {
    /// The name its file was imported or pulled as.
    pub(crate) name: String,
    /// The file's SHA-256.
    pub(crate) digest: Digest,
    /// The SHA-256 of its chat templates.
    pub(crate) templates: Digest,
}

impl Chosen {
    /// The lines that name it above a launch's question, the first of them `first`. Its name is
    /// whatever its file was called: it stands quoted on marked rows of its own ([`rows_of`]), so
    /// spaces in it cannot push a part of it onto a row that reads as the line of a digest. It
    /// comes escaped, `"` left as it is.
    pub(crate) fn lines(&self, first: &str) -> Vec<String> {
        let name = format!("\"{}\"", self.name.replace('"', "\\x22"));
        let mut lines = vec![first.to_owned()];
        lines.extend(rows_of(&name));
        lines.push(format!("  its SHA-256 is {}", self.digest));
        lines.push(format!(
            "  the SHA-256 of its chat templates is {}",
            self.templates
        ));
        lines
    }

    /// The `model` of a `sessions.create` for it.
    pub(crate) fn params(&self) -> Value {
        json!({
            "kind": "library",
            "digest": self.digest.as_hex(),
            "templates": self.templates.as_hex(),
        })
    }
}

/// What to look up for a manifest whose `model.ref` is `reference`, given `--model` as `model`: a
/// name or a SHA-256. A manifest that names a model by its SHA-256 is asked for that one alone.
///
/// # Errors
/// Why there is nothing to look up.
pub(crate) fn asked_for(reference: &str, model: Option<&str>) -> Result<String, &'static str> {
    let Some(named) = reference.strip_prefix(LIBRARY) else {
        return model.map(ToOwned::to_owned).ok_or(
            "the manifest leaves the model open (its model.ref is any): name one with --model",
        );
    };
    if Digest::parse(named).is_err() {
        // TODO(#210): a name in model.ref is not resolved yet; sallyd refuses it as well.
        return Err(
            "the manifest's model.ref names a model by its name, which is not looked up yet; \
             write library:// and its SHA-256, or any",
        );
    }
    if model.is_some_and(|m| m != named) {
        return Err(
            "the manifest's model.ref names a model by its SHA-256, and --model may name no other",
        );
    }
    Ok(named.to_owned())
}

/// The one model that `asked` names, by its name or its SHA-256; `Err` with the exit code, its
/// reason printed. An answer whose digests are not digests, or that is about another model than
/// the one asked for, is none.
pub(crate) fn choose(c: &mut Client, asked: &str, o: &mut Out<'_>) -> Result<Chosen, u8> {
    let wanted = match Digest::parse(asked) {
        Ok(digest) => digest,
        Err(_) => named(c, asked, o)?,
    };
    let params = json!({ "digest": wanted.as_hex() });
    let i: Inspection =
        call(c, method::MODELS_INSPECT, params).map_err(|e| failed(&e, &mut *o.err))?;
    let digest = Digest::parse(&i.model.digest).ok().filter(|d| *d == wanted);
    match (digest, Digest::parse(&i.templates_sha256)) {
        (Some(digest), Ok(templates)) => Ok(Chosen {
            name: i.model.source_name,
            digest,
            templates,
        }),
        _ => Err(failed(&Error::Unexpected, &mut *o.err)),
    }
}

/// The digest of the one model listed as `name`. A cut list decides nothing.
fn named(c: &mut Client, name: &str, o: &mut Out<'_>) -> Result<Digest, u8> {
    let all: Models =
        call(c, method::MODELS_LIST, json!({})).map_err(|e| failed(&e, &mut *o.err))?;
    let same: Vec<&str> = all
        .models
        .iter()
        .filter(|m| m.source_name == name)
        .map(|m| m.digest.as_str())
        .collect();
    let why = match (all.complete, &same[..]) {
        (true, [one]) => {
            return Digest::parse(one).map_err(|_| failed(&Error::Unexpected, &mut *o.err));
        }
        (true, []) => format!("no model is listed as {name} (see `sally models list`)"),
        (true, _) => format!("more than one model is listed as {name}; name one by its SHA-256:"),
        (false, _) => format!(
            "the library's list is too long to be sent whole, so which models are listed as \
             {name} is not known; name the model by its SHA-256"
        ),
    };
    // The name was typed here, but may have been copied from whoever named the file.
    tell(o.err, &format!("sally: {why}"));
    for digest in &same {
        let _ = writeln!(o.err, "  {}", clean::line(digest).text);
    }
    Err(EXIT_REFUSED)
}

/// Says on `o` when the model of `session` has a lower context than its manifest's `context`.
pub(crate) fn say_context(session: &Session, context: u32, o: &mut Out<'_>) {
    if let Some(lower) = session.model.context.filter(|n| *n < context) {
        let _ = writeln!(
            o.err,
            "sally: the context is {lower} tokens, all this model was trained for, not the \
             manifest's {context}"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    use crate::EXIT_FAILED;
    use crate::testkit::daemon;

    fn hex(pair: &str) -> String {
        pair.repeat(32)
    }

    /// One line for each way a manifest and `--model` can name a model.
    #[test]
    fn the_manifest_and_the_flag_name_one_model() {
        let (this, other) = (hex("ab"), hex("cd"));
        let pinned = format!("library://{this}");
        let name = "library://qwen";
        assert_eq!(asked_for("any", Some("m.gguf")).unwrap(), "m.gguf");
        assert_eq!(asked_for("any", Some(&this)).unwrap(), this);
        assert!(asked_for("any", None).unwrap_err().contains("--model"));
        assert_eq!(asked_for(&pinned, None).unwrap(), this);
        assert_eq!(asked_for(&pinned, Some(&this)).unwrap(), this);
        for flag in ["m.gguf", &other] {
            let why = asked_for(&pinned, Some(flag)).unwrap_err();
            assert!(why.contains("may name no other"), "{why}");
        }
        for flag in [None, Some("qwen"), Some(this.as_str())] {
            let why = asked_for(name, flag).unwrap_err();
            assert!(why.contains("not looked up yet"), "{why}");
        }
    }

    /// `choose` for `asked` when `models.inspect` answers with these digests: what it chose, the
    /// exit code of a refusal, and what it said.
    fn chosen(
        tag: &str,
        asked: &str,
        digest: &str,
        templates: &str,
    ) -> (Result<Chosen, u8>, String) {
        let model = json!({"digest": digest, "size": 42, "format": "gguf",
                           "source_name": "m.gguf", "imported_at": "2026-12-08T18:00:00Z"});
        let i = json!({"model": model, "templates": [], "templates_sha256": templates});
        let mut fake = daemon(tag, vec![Ok(i)]);
        let mut c = Client::connect(&fake.path).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut o = Out {
            out: &mut out,
            err: &mut err,
        };
        let got = choose(&mut c, asked, &mut o);
        drop(c);
        assert_eq!(fake.requests()[0]["params"], json!({ "digest": asked }));
        (got, String::from_utf8(err).unwrap())
    }

    /// What is shown and sent is the model that was asked for: an answer about another one, or one
    /// whose digests are none, is no answer.
    #[test]
    fn an_answer_about_another_model_is_refused() {
        let (this, templates) = (hex("ab"), hex("cd"));
        let (got, _) = chosen("pick-ok", &this, &this, &templates);
        let got = got.unwrap();
        assert_eq!(
            got.params(),
            json!({"kind": "library", "digest": this, "templates": templates})
        );
        assert_eq!(
            got.lines("Runs with the model"),
            [
                "Runs with the model".to_owned(),
                "  | \"m.gguf\"".to_owned(),
                format!("  its SHA-256 is {this}"),
                format!("  the SHA-256 of its chat templates is {templates}"),
            ]
        );
        for (tag, digest, templates) in [
            ("pick-other", hex("ef"), templates.clone()),
            ("pick-upper", hex("AB"), templates.clone()),
            ("pick-templates", this.clone(), "none".to_owned()),
        ] {
            let (got, err) = chosen(tag, &this, &digest, &templates);
            assert_eq!(got, Err(EXIT_FAILED), "{tag}");
            assert_eq!(err, "sally: sallyd sent an unexpected frame\n", "{tag}");
        }
    }
}
