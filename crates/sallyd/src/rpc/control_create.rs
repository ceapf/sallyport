//! `sessions.create`: its connection watched until the reply, its script or its model
//! (`control_engine.rs`) and its manifest checked, the start, and what each way a start can fail
//! is told and recorded as.

use std::sync::Arc;

use sally_core::audit::Actor;
use sally_core::manifest::{AuditRecord, load};
use sally_core::model::hash::Digest;
use sally_core::secrets::StoreNames;
use sally_core::text::escape_capped;
use sally_proto::{CreateParams, Lifetime, ModelParams, method};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncBufRead;

use super::control::{Conn, Control, closed};
use super::control_engine::{EngineAsked, place_of};
use super::control_line::not_stopped;
use super::control_methods::{
    DETAIL_CHARS, Done, NotAdmitted, SessionSet, blocking, error_lines, params_of, refusal,
    session, value,
};
use super::control_recording::RecordingCall;
use super::control_run::Run;
use crate::approvals::Client;
use crate::approvals::action::hex;
use crate::approvals::queue::who;
use crate::llm::scripted::Script;
use crate::sandbox::{LaunchError, SessionId, Task};
use crate::session::{ChatSource, ClientLeft, HarnessStart, StartError, StopOutcome, StopReason};

/// `sessions.create`, admitted.
#[derive(Debug)]
pub struct CreateCall {
    /// The manifest's YAML text.
    pub manifest: String,
    /// The session's model.
    pub model: Option<ModelCall>,
    /// What the session lives as long as.
    pub lifetime: Option<Lifetime>,
    /// What the recording of its conversation needs.
    pub recording: Option<RecordingCall>,
}

/// The model of an admitted create.
#[derive(Debug)]
pub enum ModelCall {
    /// A script, not parsed yet.
    Scripted {
        /// Its JSON Lines text.
        script: String,
        /// Whether the session is declared driven.
        driven: bool,
    },
    /// A model of the library.
    Library {
        /// The model's SHA-256.
        digest: Digest,
        /// The SHA-256 of the chat templates its user was shown.
        templates: Digest,
        /// The task of the harness that is started with it. No other session can have one.
        harness: Option<Task>,
    },
}

impl CreateCall {
    /// The call for the `params` of a [`CreateParams`].
    ///
    /// # Errors
    /// [`NotAdmitted::InvalidParams`] for any other params, a `model`, a `harness` or a `recording`
    /// given as an array of its members (serde would take one), a digest that is not 64 lowercase
    /// hex digits, a `recording` with a part that is not in its form, a `harness` whose task
    /// [`is_task`](sally_proto::is_task) refuses, one without a model of the library, or one in a
    /// session not bound to its connection.
    pub fn admit(params: Map<String, Value>) -> Result<Self, NotAdmitted> {
        let array = |member: &str| params.get(member).is_some_and(Value::is_array);
        if array("model") || array("harness") || array("recording") {
            return Err(NotAdmitted::InvalidParams);
        }
        let p: CreateParams = params_of(params)?;
        // First: from here on the key is in the one type that wipes it.
        let recording = p.recording.map(RecordingCall::admit).transpose()?;
        let harness = match p.harness {
            None => None,
            // Bound, so that a harness runs only while its client is there.
            Some(h) if p.lifetime == Some(Lifetime::Connection) => {
                Some(Task::parse(&h.task).ok_or(NotAdmitted::InvalidParams)?)
            }
            Some(_) => return Err(NotAdmitted::InvalidParams),
        };
        let digest = |hex: &str| Digest::parse(hex).map_err(|_| NotAdmitted::InvalidParams);
        let model = match p.model {
            // A driven session serves the harness no socket, and one without a model no chat.
            None | Some(ModelParams::Scripted { .. }) if harness.is_some() => {
                return Err(NotAdmitted::InvalidParams);
            }
            None => None,
            Some(ModelParams::Scripted { script, driven }) => {
                Some(ModelCall::Scripted { script, driven })
            }
            Some(ModelParams::Library {
                digest: model,
                templates,
            }) => Some(ModelCall::Library {
                digest: digest(&model)?,
                templates: digest(&templates)?,
                harness,
            }),
        };
        Ok(Self {
            manifest: p.manifest,
            model,
            lifetime: p.lifetime,
            recording,
        })
    }

    /// Whether it asks for a harness.
    pub(super) fn asks_harness(&self) -> bool {
        matches!(
            self.model,
            Some(ModelCall::Library {
                harness: Some(_),
                ..
            })
        )
    }

    /// What `rpc.request` records: the manifest's size and hash, and a script's, never a text;
    /// the two hashes of a library's model, and that a harness is asked for with it, with its
    /// task's size; that a key for a recording was there, and nothing of it; and the lifetime, when
    /// one is given.
    pub(crate) fn request_args(&self, m: &mut Map<String, Value>) {
        let sha = |text: &str| Value::from(hex(&Sha256::digest(text.as_bytes())));
        m.insert("manifest_bytes".into(), Value::from(self.manifest.len()));
        m.insert("manifest_sha256".into(), sha(&self.manifest));
        match &self.model {
            None => {}
            Some(ModelCall::Scripted { script, .. }) => {
                m.insert("script_bytes".into(), Value::from(script.len()));
                m.insert("script_sha256".into(), sha(script));
            }
            Some(ModelCall::Library {
                digest,
                templates,
                harness,
            }) => {
                m.insert("digest".into(), Value::from(digest.as_hex()));
                m.insert("templates".into(), Value::from(templates.as_hex()));
                if let Some(task) = harness {
                    task.record(m);
                }
            }
        }
        if self.recording.is_some() {
            m.insert("recording_key".into(), Value::from(true));
        }
        if let Some(l) = self.lifetime {
            m.insert("lifetime".into(), json!(l));
        }
    }
}

impl<S: SessionSet> Control<S> {
    /// `sessions.create`, its connection watched from here to the reply: `reader` is the
    /// connection's. Its end, a half-close included, is told to the start, which ends the session;
    /// the create is not dropped but waited for, and this closes the connection. Dropped (at
    /// `sallyd`'s stop), it tells the start nothing. A client that sends another request behind
    /// its create hides its own end until the reply ([`closed`]).
    pub(crate) async fn create_watched<R: AsyncBufRead + Unpin>(
        &self,
        p: CreateCall,
        conn: &mut Conn,
        reader: &mut R,
    ) -> Done {
        let left = ClientLeft::default();
        let creating = self.create(p, conn, &left);
        tokio::pin!(creating);
        tokio::select! {
            biased;
            done = &mut creating => return done,
            () = closed(reader) => left.tell(),
        }
        let _ = creating.await;
        Done::Close
    }

    /// The client of a create left while session `id` started, whose log says how it ended: no
    /// reply, and an entry here only when its stop failed.
    async fn left_while_starting(&self, id: &str, stop: StopOutcome) -> Done {
        if let StopOutcome::Failed(why) = stop {
            not_stopped(&self.p.record, id, &why).await;
        }
        Done::Close
    }

    /// The script `text` of a create's `model`, parsed whole before anything launches. Only a
    /// session declared driven is served one, and its script ends at its first content or fail
    /// turn ([`Script::driven`]). The parse runs off the runtime: a script is up to
    /// [`sally_proto::MAX_SCRIPT_BYTES`].
    /// TODO(#53): `llm.sock` serves no script.
    async fn script_of(&self, text: String, driven: bool, client: Client) -> Result<Script, Done> {
        let (reason, detail) = if driven {
            let parsed =
                blocking(move || Script::parse(&text).and_then(|s| s.driven().map(|()| s)));
            match parsed.await {
                Some(Ok(s)) => return Ok(s),
                Some(Err(e)) => ("script-invalid", e.to_string()),
                None => return Err(Done::Close),
            }
        } else {
            (
                "scripted-not-driven",
                "model.driven: a scripted model is served to a driver only".to_owned(),
            )
        };
        Err(self.refuse_create(reason, &detail, client).await)
    }

    /// A `sessions.create` refused before its start: `session.refuse` with `reason` and `detail`
    /// (escaped, capped), and the same in the reply.
    pub(super) async fn refuse_create(&self, reason: &str, detail: &str, client: Client) -> Done {
        let detail = escape_capped(detail.as_bytes(), DETAIL_CHARS);
        let args = json!({
            "method": method::SESSIONS_CREATE, "reason": reason, "detail": detail,
            "client": who(client),
        });
        let data = refusal(reason, Some(detail), Vec::new());
        self.refuse(Actor::Sallyd, "session.refuse", args, data)
            .await
    }

    /// `sessions.create`, whose client's end is told through `left`
    /// ([`create_watched`](Self::create_watched)).
    async fn create(&self, p: CreateCall, conn: &mut Conn, left: &ClientLeft) -> Done {
        let client = conn.client;
        let bound = p.lifetime == Some(Lifetime::Connection);
        // A script before the manifest, a library's model after it: the manifest says which.
        let (script, library) = match p.model {
            None => (None, None),
            Some(ModelCall::Scripted { script, driven }) => {
                match self.script_of(script, driven, client).await {
                    Ok(s) => (Some(s), None),
                    Err(done) => return done,
                }
            }
            Some(ModelCall::Library {
                digest,
                templates,
                harness,
            }) => (None, Some((digest, templates, harness))),
        };
        let env = Arc::clone(&self.p.env);
        let store = Arc::clone(&self.p.secrets);
        // A fresh catalog per validation, opened only if the manifest names a secret.
        let loaded = blocking(move || {
            let names = StoreNames::new(store.to_path_buf());
            let verdict = load(&p.manifest, &env, &names);
            (verdict, names.failed().map(ToString::to_string))
        })
        .await;
        let validated = match loaded {
            // The store could not be read: a store fault, not a manifest fault.
            Some((_, Some(store))) => {
                return self.refuse_create("secret-store", &store, client).await;
            }
            Some((Ok(v), None)) => v,
            Some((Err(rejected), None)) => {
                let lines: Vec<String> = rejected.errors.iter().map(ToString::to_string).collect();
                let error = escape_capped(lines.join("; ").as_bytes(), DETAIL_CHARS);
                let data = refusal("manifest-invalid", None, error_lines(&lines));
                let args = json!({"error": error});
                return self
                    .refuse(Actor::Sallyd, "manifest.refuse", args, data)
                    .await;
            }
            None => return Done::Close,
        };
        let layers = validated.manifest.manifest().model.gpu_layers;
        let model = library.as_ref().map(|(digest, ..)| digest);
        let place = match place_of(layers, model, &self.p.gpu) {
            Ok(place) => place,
            Err((reason, detail)) => return self.refuse_create(reason, detail, client).await,
        };
        // Before the model is hashed, and before a session has an id.
        let record = validated.manifest.manifest().audit.record;
        let recorded = record == AuditRecord::Conversation;
        if let Err(e) = self.p.sessions.may_start(recorded) {
            let detail = e.to_string();
            return self.refuse_create(e.reason(), &detail, client).await;
        }
        let recording = match self
            .recording_of(record, p.recording, library.is_some(), client)
            .await
        {
            Ok(recording) => recording,
            Err(done) => return done,
        };
        // What the session's harness writes, for this connection; dropped with a start that fails.
        let mut run = None;
        let source = match library {
            None => ChatSource::from(script),
            Some((digest, templates, harness)) => {
                let harness = harness.map(|task| {
                    let (start, its) = HarnessStart::of(task);
                    run = Some(its);
                    start
                });
                let asked = EngineAsked {
                    digest: &digest,
                    templates,
                    harness,
                    recording,
                    manifest: validated.manifest.manifest(),
                    place,
                };
                match self.engine_of(asked, client, left).await {
                    Ok(m) => ChatSource::Model(Box::new(m)),
                    Err(done) => return done,
                }
            }
        };
        let starting = self
            .p
            .sessions
            .start(Arc::new(validated), source, left.clone());
        match starting.await {
            Ok(info) => {
                // Bound before the reply is written: a connection gone by then stops it at
                // once. A client that left as the start succeeded was never given its id.
                if bound || left.at().is_some() {
                    conn.bound.push(self.bind(&info.id));
                } else {
                    conn.unanswered = Some(info.id.clone());
                }
                // The serve loop sends nothing of it before the reply is written.
                conn.run = run.map(|run| Run::of(&info.id, run));
                Done::Ok(value(&session(&info)))
            }
            Err(StartError::Left { id, stop }) => self.left_while_starting(&id, stop).await,
            // Its `sandbox.refuse` could not be written: no reply without an entry.
            Err(StartError::Launch(LaunchError::Unaudited { .. })) => Done::Close,
            // The launch task ended without a result: the launcher's entry comes later, if at
            // all, so this one.
            Err(StartError::Launch(LaunchError::Lost(sid))) => self.lost(sid, client).await,
            // The launcher audited its `sandbox.refuse` with this reason and detail.
            Err(StartError::Launch(e)) => Done::Refused(refusal(
                e.reason(),
                Some(escape_capped(e.detail().as_bytes(), DETAIL_CHARS)),
                Vec::new(),
            )),
            Err(e) => self.start_refused(&e, client).await,
        }
    }

    /// A start that failed as `e` with no entry of its own: `session.refuse` with its reason, the
    /// session it had minted and, for a client that left, that cause; and the same reason in the
    /// reply.
    pub(super) async fn start_refused(&self, e: &StartError, client: Client) -> Done {
        let reason = start_reason(e);
        let detail = escape_capped(e.to_string().as_bytes(), DETAIL_CHARS);
        let mut args = json!({
            "method": method::SESSIONS_CREATE, "reason": reason, "detail": detail,
            "client": who(client),
        });
        if let (Some(id), Some(a)) = (refused_start_id(e), args.as_object_mut()) {
            a.insert("id".to_owned(), json!(id));
        }
        if let (StartError::Unwanted { .. }, Some(a)) = (e, args.as_object_mut()) {
            a.insert("cause".to_owned(), json!(StopReason::Disconnect.as_str()));
        }
        let data = refusal(reason, Some(detail), Vec::new());
        self.refuse(Actor::Sallyd, "session.refuse", args, data)
            .await
    }

    /// A launch of session `sid` whose task ended without a result: the launcher's own
    /// `sandbox.refuse` is written later by the cleanup its launch guard hands it to, and may
    /// never be (no runtime, a refused append), so this `session.refuse`, written before the
    /// reply, is the refusal's own. It and the reply say `launch-lost` with the error's fixed
    /// text, never the panic message: that is shown only in the launcher's entry, masked
    /// before any cut, while this detail is escaped and cut before the writer could mask it.
    async fn lost(&self, sid: SessionId, client: Client) -> Done {
        let id = sid.as_str().to_owned();
        let e = LaunchError::Lost(sid);
        let detail = escape_capped(e.detail().as_bytes(), DETAIL_CHARS);
        let args = json!({
            "method": method::SESSIONS_CREATE, "id": id, "reason": e.reason(),
            "detail": detail, "client": who(client),
        });
        let data = refusal(e.reason(), Some(detail), Vec::new());
        self.refuse(Actor::Sallyd, "session.refuse", args, data)
            .await
    }
}

/// The session a refused start had minted, which its `session.refuse` names. With nothing
/// launched, the session's log holds the records of what was accepted and no launch entry after
/// them, so this refusal is their ending (at `sallyd`'s stop the create may be gone, and then
/// the operational log has it); else that log ends itself. Listed in full so a new kind of
/// failure must say. A launch refusal has the launcher's entry, which names it. `Paths` and
/// `Task` name none: the first left no log, the second lost its id with the start's task.
fn refused_start_id(e: &StartError) -> Option<&str> {
    match e {
        StartError::Audit { id, .. }
        | StartError::Join { id, .. }
        | StartError::Exited { id, .. }
        | StartError::Socket { id, .. }
        | StartError::Engine { id, .. }
        | StartError::ModelSocket { id, .. }
        | StartError::Output { id, .. }
        | StartError::Recording { id, .. }
        | StartError::Stopped { id }
        | StartError::Left { id, .. } => Some(id),
        StartError::Unwanted { id } => id.as_deref(),
        StartError::ShuttingDown
        | StartError::HostMemory(_)
        | StartError::StuckThreads(_)
        | StartError::Alone(_)
        | StartError::NotAsked
        | StartError::Id(_)
        | StartError::Key(_)
        | StartError::Paths(_)
        | StartError::Launch(_)
        | StartError::Task(_) => None,
    }
}

/// The refusal reason of a start failure other than a launch refusal;
/// listed in full so a new kind of failure is named here, not swept into one.
fn start_reason(e: &StartError) -> &'static str {
    match e {
        StartError::ShuttingDown => "shutting-down",
        StartError::HostMemory(_) => "host-memory",
        StartError::StuckThreads(_) => "stuck-threads",
        StartError::Alone(refused) => refused.reason(),
        StartError::Launch(l) => l.reason(),
        StartError::NotAsked
        | StartError::Recording { .. }
        | StartError::Id(_)
        | StartError::Key(_)
        | StartError::Paths(_)
        | StartError::Exited { .. }
        | StartError::Audit { .. }
        | StartError::Socket { .. }
        | StartError::Engine { .. }
        | StartError::ModelSocket { .. }
        | StartError::Output { .. }
        | StartError::Stopped { .. }
        | StartError::Unwanted { .. }
        | StartError::Left { .. }
        | StartError::Join { .. }
        | StartError::Task(_) => "start-failed",
    }
}
