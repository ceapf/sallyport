//! `models.pull`: one file of one Hugging Face repository into the library, in one call that
//! answers when the pull ends. One pull at a time, daemon-wide; a second is refused
//! [`PULL_BUSY`]. TODO(#467): pulls that outlive their connection, and progress.
//!
//! The pull runs in a task of its own (SI-4, in this order): `model.pull` with the repository
//! and the file, then the first lookup, then, before the blob is linked and the row inserted,
//! `model.import`. An entry that cannot be written goes no further: no reply, the connection
//! closes. Every refusal is a `model.refuse` with its reason, the repository and the file, and a
//! digest where the library's error has one: the file's when it was stored under it in vain, that of
//! the bytes that came when they are not the listed ones (`hash_mismatch`), that of a blob in place
//! which fails its checks. (A panic in the library after `model.import` is refused with no digest:
//! the entry before it names it.)
//!
//! A pull carries the Hub's token only when it asks (`use_token`): then the store is read afresh,
//! before `model.pull`, for the one name [`TOKEN_NAME`]; a store that cannot be read, or that
//! does not hold it, refuses the pull. Otherwise the store is not opened (RT-MDL-11).
//! `rpc.request` says whether the pull asked for it and `model.pull` whether it was given it,
//! never its value.
//!
//! A digest the library holds already is answered from it: the list is asked for, nothing
//! changes, and no `model.import` follows.
//!
//! The pull ends when its connection does, when the client sends anything more on it (nothing
//! else would show that such a client has gone), or when `sallyd` stops: its connections close,
//! the partial stays for a resume, and its task writes `model.refuse` with reason [`STOPPED`]
//! (also when the stop falls into the delete of a partial the Hub's answer has just spoiled).
//! A pull that waits for the library then, which an import may hold for minutes, is not waited
//! for, but it has the one place until that wait has ended ([`Underway`]).
//!
//! Two steps are not cut, and hold the place until they end:
//! - the check of the whole file: its verdict is the pull's end (a mismatch is refused as one),
//!   and a check that passes after the stop stores nothing ([`STOPPED`], unless an import has
//!   stored the digest meanwhile: then nothing changes and no entry follows, as above; or
//!   unless a blob already in place fails its checks: then that is the refusal);
//! - what follows a gate that was asked before the stop ([`Turn`]): the pull runs to its end and
//!   no `model.refuse` follows a row.
//!
//! Both can take seconds or, for the check of a large file, minutes. A `sallyd` that exits
//! meanwhile leaves the log at `model.pull`, or at `model.import` with no row, as an import does.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sally_core::audit::Actor;
use sally_core::hf::HfError;
use sally_core::hf::names::{RepoId, RepoPath};
use sally_core::hf::plan::TOKEN_NAME;
use sally_core::library::{Entry, LibraryError};
use sally_core::model::hash::Digest;
use sally_core::secrets::Secret;
use sally_core::text::escape_capped;
use sally_proto::{ErrorData, PullParams, method};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _};
use tokio::sync::{OwnedSemaphorePermit, oneshot};

use super::control::Control;
use super::control_methods::{DETAIL_CHARS, Done, SessionSet, refusal, value};
use super::control_models::{IMPORT_EVENT, REFUSE_EVENT, change_args, model, named_by};
use super::listen::until_true;
use super::record::Recorder;
use crate::approvals::Client;
use crate::approvals::queue::who;
use crate::egress::inject::{SecretSource as _, StoreFile};
use crate::hf::hub::{PullGate, Puller};
use crate::hf::{PullError, SharedLibrary, Underway};

/// The audit event of a pull, written before its first lookup or connection.
pub const PULL_EVENT: &str = "model.pull";
/// The reason of a pull asked for while another runs.
pub const PULL_BUSY: &str = "pull-busy";
/// The reason of a pull whose connection closed, or whose `sallyd` stopped, before its end.
pub const STOPPED: &str = "stopped";
/// The reason of a pull that asked for the token when the store could not be read.
pub const STORE_UNREADABLE: &str = "secret-store";
/// The reason of a pull that asked for the token when the store does not hold it.
pub const TOKEN_MISSING: &str = "secret-missing";
/// The crash reporter's name for a pull's task.
const TASK: &str = "pull";

/// `models.pull`, admitted: the repository and the file as they were asked for. Whether they
/// name anything is decided by the call, so that a refused name is a `model.refuse`.
#[derive(Debug)]
pub struct PullCall {
    repo: String,
    file: String,
    use_token: bool,
}

impl PullCall {
    /// The call for `p`.
    #[must_use]
    pub fn admit(p: PullParams) -> Self {
        Self {
            repo: p.repo,
            file: p.file,
            use_token: p.use_token,
        }
    }

    /// What `rpc.request` records: the two names, and whether the token was asked for.
    pub(crate) fn request_args(&self, m: &mut Map<String, Value>) {
        m.extend(self.shown());
        m.insert("token".into(), Value::from(self.use_token));
    }

    /// The two names as every entry of this pull carries them, escaped and capped.
    fn shown(&self) -> Map<String, Value> {
        let shown = |s: &str| Value::from(escape_capped(s.as_bytes(), DETAIL_CHARS));
        let mut m = Map::new();
        m.insert("repository".into(), shown(&self.repo));
        m.insert("file".into(), shown(&self.file));
        m
    }

    /// The names, each checked.
    fn names(&self) -> Result<(RepoId, RepoPath), HfError> {
        Ok((RepoId::parse(&self.repo)?, RepoPath::parse(&self.file)?))
    }
}

/// Which came first, the promote's gate or the pull's stop. Only the first of them acts.
#[derive(Debug, Default)]
struct Turn(AtomicBool);

impl Turn {
    /// Whether this caller is the first.
    fn take(&self) -> bool {
        !self.0.swap(true, Ordering::SeqCst)
    }
}

/// Why a pull was refused, as its entry and its client are told.
struct Refused {
    reason: &'static str,
    digest: Option<Digest>,
    detail: String,
}

impl Refused {
    /// A refusal of this method's own.
    fn plain(reason: &'static str, detail: &str) -> Self {
        Self {
            reason,
            digest: None,
            detail: escape_capped(detail.as_bytes(), DETAIL_CHARS),
        }
    }
}

/// The Hub's token from the secrets store at `path`, read now, on a blocking thread.
async fn stored_token(path: Arc<PathBuf>) -> Result<Secret<String>, Refused> {
    let store = StoreFile {
        path: path.to_path_buf(),
    };
    let loaded = tokio::task::spawn_blocking(move || store.load(&[TOKEN_NAME.to_owned()]))
        .await
        .map_err(|_| Refused::from(PullError::Task))?
        // The store's error names the file and never its text.
        .map_err(|e| Refused::plain(STORE_UNREADABLE, &e.to_string()))?;
    let token = loaded.into_iter().next().map(|(_, value)| value);
    token.ok_or_else(|| {
        let why = format!(
            "{TOKEN_NAME:?} is not in the secrets store (sally secrets set {TOKEN_NAME:?})"
        );
        Refused::plain(TOKEN_MISSING, &why)
    })
}

impl From<PullError> for Refused {
    fn from(e: PullError) -> Self {
        Self {
            reason: e.code(),
            digest: match &e {
                PullError::Library(l) => named_by(l).cloned(),
                _ => None,
            },
            detail: escape_capped(e.to_string().as_bytes(), DETAIL_CHARS),
        }
    }
}

/// One pull and what its entries say.
struct Pull {
    rec: Recorder,
    client: Client,
    /// The repository and the file, as [`PullCall::shown`] gives them.
    asked: Map<String, Value>,
    /// The secrets store, for a pull that asked for the token; `None`: it is not opened.
    store: Option<Arc<PathBuf>>,
}

impl Pull {
    /// `args` with the repository, the file and the client.
    fn args(&self, mut args: Map<String, Value>) -> Value {
        args.extend(self.asked.clone());
        args.insert("client".into(), who(self.client));
        Value::Object(args)
    }

    /// Writes `model.pull`, saying whether the pull has the token; whether it was written.
    async fn begun(&self, token: bool) -> bool {
        let mut args = Map::new();
        args.insert("token".into(), Value::from(token));
        let entry = self
            .rec
            .entry(Actor::User, PULL_EVENT, None)
            .args(self.args(args));
        self.rec.append(entry).await
    }

    /// Writes `model.refuse`; the client's refusal, or the close when it was not written.
    async fn refuse(&self, r: Refused) -> Done {
        let mut args = Map::new();
        args.insert("method".into(), Value::from(method::MODELS_PULL));
        args.insert("reason".into(), Value::from(r.reason));
        // Some reasons share a code: a denied address and host tables that cannot be read.
        args.insert("detail".into(), Value::from(r.detail.as_str()));
        args.insert(
            "digest".into(),
            json!(r.digest.as_ref().map(Digest::as_hex)),
        );
        let entry = self
            .rec
            .entry(Actor::Sallyd, REFUSE_EVENT, Some("refuse"))
            .args(self.args(args));
        if self.rec.append(entry).await {
            let data: ErrorData = refusal(r.reason, Some(r.detail), Vec::new());
            Done::Refused(data)
        } else {
            Done::Close
        }
    }

    /// The library's gate: refused once the stop came first, else `model.import`, written from
    /// the library's blocking thread.
    fn gate(&self, turn: Arc<Turn>) -> PullGate {
        let rec = self.rec.clone();
        let rt = tokio::runtime::Handle::current();
        let (asked, client) = (self.asked.clone(), self.client);
        Box::new(move |e: &Entry| {
            if !turn.take() {
                return false;
            }
            let mut args = change_args(e, client);
            if let Some(m) = args.as_object_mut() {
                m.extend(asked);
            }
            rt.block_on(rec.append(rec.entry(Actor::User, IMPORT_EVENT, None).args(args)))
        })
    }

    /// The pull from its first entry to its last. `underway` holds its place, given back by the
    /// time this answers unless a wait for the library was left behind. `stop` resolves when the
    /// pull must end, its sender gone included.
    async fn run(
        self,
        puller: Arc<dyn Puller>,
        library: SharedLibrary,
        (repo, file): (RepoId, RepoPath),
        underway: Arc<Underway>,
        stop: oneshot::Receiver<()>,
    ) -> Done {
        let token = match &self.store {
            None => None,
            Some(path) => match stored_token(Arc::clone(path)).await {
                Ok(token) => Some(token),
                Err(refused) => return self.refuse(refused).await,
            },
        };
        if !self.begun(token.is_some()).await {
            return Done::Close;
        }
        let turn = Arc::new(Turn::default());
        let gate = self.gate(Arc::clone(&turn));
        let mut pulling = puller.pull(library, repo, file, token, Arc::clone(&underway), gate);
        // Whether the stop came before the gate, which then refuses.
        let mut stopped = false;
        let ended = tokio::select! {
            // The stop first: a pull stopped already connects nothing.
            biased;
            _ = stop => {
                stopped = turn.take();
                // It gets whole in a poll of `pulling`, so never between this and the drop.
                if stopped && !underway.is_whole() {
                    None
                } else {
                    Some(pulling.as_mut().await)
                }
            }
            r = &mut pulling => Some(r),
        };
        // The task of a connection still open is told to end by this drop, and ends at the
        // yield: before an entry says that the pull ended.
        drop(pulling);
        tokio::task::yield_now().await;
        match ended {
            Some(Ok(entry)) => Done::Ok(value(&model(&entry))),
            Some(Err(PullError::Library(LibraryError::NotRecorded(_)))) if !stopped => Done::Close,
            None | Some(Err(PullError::Library(LibraryError::NotRecorded(_)))) => {
                let why = "the pull was stopped; the same call goes on from what is still stored";
                self.refuse(Refused::plain(STOPPED, why)).await
            }
            Some(Err(e)) => self.refuse(e.into()).await,
        }
    }
}

impl<S: SessionSet> Control<S> {
    /// `models.pull`. `reader` is the connection's, only watched: its end, anything more on it, or
    /// `sallyd`'s stop ends the pull, and the pull's last entry is awaited before this closes.
    /// Dropped, it ends the pull too, unawaited.
    pub(crate) async fn models_pull<R: AsyncBufRead + Unpin>(
        &self,
        call: PullCall,
        client: Client,
        reader: &mut R,
    ) -> Done {
        let pull = Pull {
            rec: self.p.record.clone(),
            client,
            asked: call.shown(),
            store: call.use_token.then(|| Arc::clone(&self.p.secrets)),
        };
        let names = match call.names() {
            Ok(names) => names,
            Err(e) => return pull.refuse(PullError::from(e).into()).await,
        };
        let Ok(place) = Arc::clone(&self.pulls).try_acquire_owned() else {
            let why = "another pull is running, or a stopped one still waits for the library or \
                       checks its whole file; one runs at a time";
            return pull.refuse(Refused::plain(PULL_BUSY, why)).await;
        };
        let (stop, stopping) = oneshot::channel();
        let mut ended = self.spawn_pull(pull, names, place, stopping);
        tokio::select! {
            biased;
            // A task that panicked answers nothing (its crash is reported).
            done = &mut ended => return done.unwrap_or(Done::Close),
            // Bytes, the end or an error alike. Behind bytes left unread no close can be seen.
            _ = reader.fill_buf() => {}
            () = until_true(self.stop.subscribe()) => {}
        }
        drop(stop);
        let _ = ended.await;
        Done::Close
    }

    /// Runs `pull` in its own task, which holds `place` until its last entry is written, or longer
    /// ([`Pull::run`]).
    fn spawn_pull(
        &self,
        pull: Pull,
        names: (RepoId, RepoPath),
        place: OwnedSemaphorePermit,
        stop: oneshot::Receiver<()>,
    ) -> oneshot::Receiver<Done> {
        let (tell, ended) = oneshot::channel();
        let (puller, library) = (Arc::clone(&self.p.puller), Arc::clone(&self.p.library));
        let underway = Arc::new(Underway::holding(place));
        self.p.crash.spawn(TASK, async move {
            // The place goes before the answer: a client told that its pull ended may ask for
            // the next.
            let done = pull.run(puller, library, names, underway, stop).await;
            let _ = tell.send(done);
        });
        ended
    }
}
