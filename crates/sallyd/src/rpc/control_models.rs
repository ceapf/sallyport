//! The library's control methods: `models.import`, `models.list`, `models.inspect` and
//! `models.remove` (`models.pull` is in `control_pull.rs`). The library runs on a blocking
//! thread, under its lock.
//!
//! Every change is its entry first (SI-4): the library asks its gate, which appends
//! `model.import` or `model.remove`, before the blob is linked and the row inserted, or before
//! the row is deleted. An entry that cannot be written changes nothing: no reply, the
//! connection closes (as for any unwritten entry). Every refusal is a `model.refuse` naming its
//! reason, and the digest when it is known. The row is the point of no return: once it is
//! written the import stands, so no `model.refuse` follows a row. A panic in the library after
//! an import's entry is refused [`UNAVAILABLE`] with no digest: the entry before it names it.

use std::path::PathBuf;
use std::sync::Arc;

use sally_core::audit::Actor;
use sally_core::library::{Entry, Inspected, Library, LibraryError};
use sally_core::model::hash::Digest;
use sally_core::text::escape_capped;
use sally_proto::{DigestParams, ImportParams, Inspection, Model, ModelTemplate, Models, method};
use serde_json::{Map, Value, json};

use super::control::Control;
use super::control_methods::{
    DETAIL_CHARS, Done, NotAdmitted, REPLY_BYTES, SessionSet, fit, refusal, value,
};
use super::record::Recorder;
use crate::approvals::Client;
use crate::approvals::queue::who;
use crate::hf::SharedLibrary;

/// The audit event of an import, written before the blob is linked and the row inserted.
pub const IMPORT_EVENT: &str = "model.import";
/// The audit event of a remove, written before the row is deleted.
pub const REMOVE_EVENT: &str = "model.remove";
/// The audit event of every refused library call.
pub const REFUSE_EVENT: &str = "model.refuse";
/// The reason of a library that could not be reached (its lock poisoned by a panic, or its
/// blocking thread lost).
pub const UNAVAILABLE: &str = "library_unavailable";

/// `models.import`, admitted: an absolute host path, only ever read, and the SHA-256 it must
/// have when the client gave one.
#[derive(Debug)]
pub struct ImportCall {
    /// The file to import.
    pub path: PathBuf,
    /// The digest it must have.
    pub expected: Option<Digest>,
}

impl ImportCall {
    /// The call for `p`.
    ///
    /// # Errors
    /// [`NotAdmitted::InvalidParams`] for a relative path, or a digest that is not 64 lowercase
    /// hex digits.
    pub fn admit(p: ImportParams) -> Result<Self, NotAdmitted> {
        let path = PathBuf::from(p.path);
        if !path.is_absolute() {
            return Err(NotAdmitted::InvalidParams);
        }
        let expected = match p.sha256.as_deref() {
            Some(hex) => Some(Digest::parse(hex).map_err(|_| NotAdmitted::InvalidParams)?),
            None => None,
        };
        Ok(Self { path, expected })
    }

    /// What `rpc.request` records: the path, escaped and capped, and the digest asked for.
    pub(crate) fn request_args(&self, m: &mut Map<String, Value>) {
        let path = escape_capped(self.path.as_os_str().as_encoded_bytes(), DETAIL_CHARS);
        m.insert("path".into(), Value::from(path));
        if let Some(d) = &self.expected {
            m.insert("sha256".into(), Value::from(d.as_hex()));
        }
    }
}

/// The digest `p` names.
///
/// # Errors
/// [`NotAdmitted::InvalidParams`] unless it is 64 lowercase hex digits.
pub fn digest_of(p: DigestParams) -> Result<Digest, NotAdmitted> {
    Digest::parse(&p.digest).map_err(|_| NotAdmitted::InvalidParams)
}

/// A library row as the wire carries it: the source name escaped.
pub(super) fn model(e: &Entry) -> Model {
    Model {
        digest: e.digest().as_hex().to_owned(),
        size: e.size(),
        format: e.format().name().to_owned(),
        source_name: e.source_name().to_string(),
        imported_at: e.imported_at().to_string(),
    }
}

/// The answer to a list of `rows`: the leading ones within [`REPLY_BYTES`], whether that is all
/// of them, and how many there are.
// TODO(#107): the rest of a cut list.
pub(super) fn models(rows: impl IntoIterator<Item = Model>) -> Models {
    let (models, complete, total) = fit(rows, REPLY_BYTES);
    Models {
        models,
        complete,
        total,
    }
}

/// An inspected model as the wire carries it: every template with its key and digest, and its
/// text, whole, while the reply stays within [`REPLY_BYTES`]. The parser accepts more text than
/// a frame holds, so a text there is no room for is left out, never cut.
// TODO(#468): a method that answers one text, for those left out.
fn inspection(i: &Inspected) -> Inspection {
    let mut out = Inspection {
        model: model(i.entry()),
        templates: Vec::new(),
        templates_sha256: i.templates_digest().as_hex().to_owned(),
    };
    let texts = i.templates();
    out.templates = texts
        .iter()
        .map(|t| ModelTemplate {
            key: t.key().to_owned(),
            text: None,
            sha256: t.digest().as_hex().to_owned(),
        })
        .collect();
    let mut room = REPLY_BYTES.saturating_sub(wire_len(&out));
    for (shown, t) in out.templates.iter_mut().zip(&texts) {
        if let Some(left) = room.checked_sub(wire_len(t.text())) {
            room = left;
            shown.text = Some(t.text().to_owned());
        }
    }
    out
}

/// The bytes `t` takes on the wire; more than any room if it does not serialize.
fn wire_len<T: serde::Serialize + ?Sized>(t: &T) -> usize {
    serde_json::to_vec(t).map_or(usize::MAX, |v| v.len())
}

/// A change's entry args: the row it adds or removes, and the client that asked.
pub(super) fn change_args(e: &Entry, client: Client) -> Value {
    json!({
        "digest": e.digest().as_hex(),
        "size": e.size(),
        "format": e.format().name(),
        "source_name": e.source_name().to_string(),
        "client": who(client),
    })
}

/// The gate of a change: appends `event` for the entry, on the runtime `rt`, from the library's
/// blocking thread; `false` (nothing changes) when it could not be written.
fn gate(
    rec: Recorder,
    rt: tokio::runtime::Handle,
    event: &'static str,
    client: Client,
) -> impl FnOnce(&Entry) -> bool {
    move |e: &Entry| {
        let entry = rec
            .entry(Actor::User, event, None)
            .args(change_args(e, client));
        rt.block_on(rec.append(entry))
    }
}

/// Why a library call did not answer.
pub(super) enum Failed {
    /// The library's refusal or error.
    Library(LibraryError),
    /// The library could not be reached.
    Unavailable,
}

impl Failed {
    /// The reason a client and the entry are given.
    fn reason(&self) -> &'static str {
        match self {
            Self::Library(e) => e.code(),
            Self::Unavailable => UNAVAILABLE,
        }
    }

    /// The digest the error names, if any.
    fn digest(&self) -> Option<&Digest> {
        match self {
            Self::Library(e) => named_by(e),
            Self::Unavailable => None,
        }
    }

    /// The detail a client is told: the error's text, escaped and capped.
    fn detail(&self) -> String {
        match self {
            Self::Library(e) => escape_capped(e.to_string().as_bytes(), DETAIL_CHARS),
            Self::Unavailable => "the model library could not be reached".to_owned(),
        }
    }
}

/// The digest `e` names, if any.
pub(super) fn named_by(e: &LibraryError) -> Option<&Digest> {
    match e {
        LibraryError::HashMismatch { actual: d, .. }
        | LibraryError::NotFound(d)
        | LibraryError::NotRecorded(d)
        | LibraryError::NotStored(d, _)
        | LibraryError::BlobMismatch(d)
        | LibraryError::BlobLinked { digest: d, .. }
        | LibraryError::BlobHashMismatch(d)
        | LibraryError::TemplatesMismatch(d)
        | LibraryError::InUse(d) => Some(d),
        _ => None,
    }
}

/// Runs `f` on the library, on a blocking thread, under its lock.
pub(super) async fn on_library<T: Send + 'static>(
    lib: &SharedLibrary,
    f: impl FnOnce(&mut Library) -> Result<T, LibraryError> + Send + 'static,
) -> Result<T, Failed> {
    let lib = Arc::clone(lib);
    tokio::task::spawn_blocking(move || {
        let mut guard = lib.lock().map_err(|_| Failed::Unavailable)?;
        f(&mut guard).map_err(Failed::Library)
    })
    .await
    .map_err(|_| Failed::Unavailable)?
}

impl<S: SessionSet> Control<S> {
    /// `models.list`: the rows, in digest order, as many as one reply holds.
    pub(crate) async fn models_list(&self, client: Client) -> Done {
        match on_library(&self.p.library, |l| l.list()).await {
            Ok(rows) => Done::Ok(value(&models(rows.iter().map(model)))),
            Err(f) => {
                self.model_refused(method::MODELS_LIST, None, &f, client)
                    .await
            }
        }
    }

    /// `models.inspect`: the row, its blob checked and parsed again, and every template.
    pub(crate) async fn models_inspect(&self, digest: Digest, client: Client) -> Done {
        let d = digest.clone();
        match on_library(&self.p.library, move |l| Ok(inspection(&l.inspect(&d)?))).await {
            Ok(i) => Done::Ok(value(&i)),
            Err(f) => {
                let method = method::MODELS_INSPECT;
                self.model_refused(method, Some(&digest), &f, client).await
            }
        }
    }

    /// `models.import`: the file through the library's whole chain, `model.import` before the
    /// blob and the row.
    pub(crate) async fn models_import(&self, call: ImportCall, client: Client) -> Done {
        let gate = gate(
            self.p.record.clone(),
            tokio::runtime::Handle::current(),
            IMPORT_EVENT,
            client,
        );
        let res = on_library(&self.p.library, move |l| {
            l.import_file(&call.path, call.expected.as_ref(), gate)
        })
        .await;
        match res {
            Ok(entry) => Done::Ok(value(&model(&entry))),
            Err(Failed::Library(LibraryError::NotRecorded(_))) => Done::Close,
            Err(f) => {
                let digest = f.digest().cloned();
                let method = method::MODELS_IMPORT;
                self.model_refused(method, digest.as_ref(), &f, client)
                    .await
            }
        }
    }

    /// `models.remove`: `model.remove` before the row is deleted; the blob goes after it. The
    /// answer is the row removed. Once the row is deleted the removal stands: no refusal
    /// follows it.
    pub(crate) async fn models_remove(&self, digest: Digest, client: Client) -> Done {
        let gate = gate(
            self.p.record.clone(),
            tokio::runtime::Handle::current(),
            REMOVE_EVENT,
            client,
        );
        let d = digest.clone();
        let res = on_library(&self.p.library, move |l| l.remove(&d, gate)).await;
        match res {
            Ok(entry) => Done::Ok(value(&model(&entry))),
            Err(Failed::Library(LibraryError::NotRecorded(_))) => Done::Close,
            Err(f) => {
                let method = method::MODELS_REMOVE;
                self.model_refused(method, Some(&digest), &f, client).await
            }
        }
    }

    /// A refused library call, or a create whose model the library refused: `model.refuse` with
    /// its reason and digest, then the refusal.
    pub(super) async fn model_refused(
        &self,
        method: &str,
        digest: Option<&Digest>,
        f: &Failed,
        client: Client,
    ) -> Done {
        let reason = f.reason();
        let args = json!({
            "method": method, "reason": reason, "digest": digest.map(Digest::as_hex),
            "client": who(client),
        });
        let data = refusal(reason, Some(f.detail()), Vec::new());
        self.refuse(Actor::Sallyd, REFUSE_EVENT, args, data).await
    }
}
