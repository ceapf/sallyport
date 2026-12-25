//! The control socket's methods: their parameters, what each does, what it
//! audits and what it answers. The serve loop and the request entry are in `control.rs`.
//!
//! Every reply that lists (`sessions.changes`, `approvals.list`, `approvals.watch`,
//! `models.list`) is held to [`REPLY_BYTES`] of serialized items, so it fits the client's frame
//! cap ([`sally_proto::MAX_FRAME`]); a cut list says so (`complete: false`, `total`).

use std::future::Future;
use std::os::fd::AsFd;
use std::sync::Arc;

use sally_core::audit::{Actor, NewEntry};
use sally_core::manifest::{Validated, load};
use sally_core::model::hash::Digest;
use sally_core::secrets::StoreNames;
use sally_core::text::escape_capped;
use sally_proto::ModelKind;
use sally_proto::method;
use sally_proto::{
    Changes, CreateParams, DecideParams, ErrorData, Lifetime, NoParams, Prompts, SessionParams,
    Sessions, Stopped,
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::io::AsyncBufRead;

use super::attach::{self, Asked, ConnState};
pub use super::attach::{AttachCall, InputCall};
use super::control::{Conn, Control, closed};
pub use super::control_models::ImportCall;
use super::control_models::digest_of;
pub use super::control_pull::PullCall;
pub use super::control_wire::REFUSAL_STYLE;
use super::control_wire::decision;
pub(crate) use super::control_wire::{
    change, error_lines, fit, prompt, refusal, refusal_entry, session, value,
};
use super::drive::{Driver, Stepped};
use super::line::Line;
use super::message::Id;
use crate::approvals::queue::who;
use crate::approvals::{Client, Desk, Seen};
use crate::llm::scripted::Script;
use crate::sandbox::{ChangesError, LaunchError, SessionId, session_changes};
use crate::session::{ClientLeft, SessionInfo, StartError, StopOutcome, StopReason};
use crate::tools::shell::Streamer;

/// `sessions.list`, `sessions.changes` and `approvals.list` per second, daemon-wide.
/// Tunable: high enough for a UI refreshing a few views, low enough that a loop of them
/// cannot keep `sallyd` busy.
pub const READ_RATE: u32 = 20;
/// Of those, how many may come at once.
pub const READ_BURST: u32 = 40;
/// Most bytes of serialized items in one listing reply. One prompt at its
/// largest fits (see the relation test), and the reply's envelope stays under the client's
/// frame cap. TODO(#107): paging, and fair order across sessions for prompts.
pub const REPLY_BYTES: usize = 768 * 1024;
/// Most characters of one detail or error line in a reply or an entry.
pub const DETAIL_CHARS: usize = 1024;
/// Most error lines of a rejected manifest in a reply; the rest are counted.
pub const MAX_ERROR_LINES: usize = 32;
/// Most characters of an unknown approval id in an entry.
pub const ID_CHARS: usize = 128;
/// The JSON-RPC code of a refused control request (implementation-defined server error).
pub const REFUSED: i64 = -32000;

/// The sessions the control socket acts on: the daemon's [`Registry`](crate::session::Registry)
/// (its implementation is pure delegation), or a test double. Sessions need containers, so
/// this seam keeps the methods unit-testable.
pub trait SessionSet: Clone + Send + Sync + 'static {
    /// The runner of an attached command.
    type Exec: Streamer;
    /// The live sessions, by id.
    fn list(&self) -> Vec<SessionInfo>;
    /// Session `id`'s line mode.
    fn line(&self, id: &str) -> Option<Arc<Line<Self::Exec>>>;
    /// Stops session `id` because the connection it was bound to closed, or its create could not
    /// be answered: reason `disconnect`; `None`: no such session (already stopped).
    fn stop_disconnected(&self, id: &str) -> impl Future<Output = Option<StopOutcome>> + Send;
    /// Session `id`'s approvals desk.
    fn desk(&self, id: &str) -> Option<Desk>;
    /// Session `id`'s drive handle: only a session declared driven at start has one.
    fn driver(&self, id: &str) -> Option<Arc<Driver>>;
    /// Starts a session from the validator's whole verdict `validated` (the manifest with its
    /// warnings, so none can be dropped by omission); with a `script`, declared driven. Told
    /// through `left` that its client left, the start ends its session.
    fn start(
        &self,
        validated: Arc<Validated>,
        script: Option<Script>,
        left: ClientLeft,
    ) -> impl Future<Output = Result<SessionInfo, StartError>> + Send;
    /// Stops session `id` (a client's request); `None`: no such session.
    fn stop(&self, id: &str) -> impl Future<Output = Option<StopOutcome>> + Send;
}

/// One admitted control request: the method with its strictly parsed params. Public for the
/// `jsonrpc_message` fuzz target.
#[derive(Debug)]
pub enum Call {
    /// `sessions.create`.
    Create(CreateParams),
    /// `sessions.list`.
    List,
    /// `sessions.stop`, its id already canonical.
    Stop(SessionId),
    /// `sessions.changes`, its id already canonical.
    Changes(SessionId),
    /// `sessions.drive`, its id already canonical. It carries nothing else: the script held by
    /// `sallyd` is the only source of a driven call.
    Drive(SessionId),
    /// `sessions.attach` ([`AttachCall::admit`]).
    Attach(AttachCall),
    /// `sessions.input` ([`InputCall::admit`]).
    Input(InputCall),
    /// `approvals.list`.
    Approvals,
    /// `approvals.decide`.
    Decide(DecideParams),
    /// `approvals.watch`.
    Watch,
    /// `models.import` ([`ImportCall::admit`]).
    ModelsImport(ImportCall),
    /// `models.list`.
    ModelsList,
    /// `models.inspect`, its digest already parsed.
    ModelsInspect(Digest),
    /// `models.remove`, its digest already parsed.
    ModelsRemove(Digest),
    /// `models.pull` ([`PullCall::admit`]).
    ModelsPull(PullCall),
}

/// Why a request was not admitted (`rpc.deny`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAdmitted {
    /// Not one of [`CONTROL_METHODS`](super::mcp::CONTROL_METHODS).
    MethodNotFound,
    /// Params with an unknown, missing or ill-typed field, or a session id that is not
    /// canonical.
    InvalidParams,
}

impl Call {
    /// The call for `method` with `params`, strictly parsed.
    ///
    /// # Errors
    /// [`NotAdmitted`].
    pub fn parse(method: &str, params: Map<String, Value>) -> Result<Self, NotAdmitted> {
        match method {
            method::SESSIONS_CREATE => Ok(Self::Create(params_of(params)?)),
            method::SESSIONS_LIST => params_of::<NoParams>(params).map(|_| Self::List),
            method::SESSIONS_STOP => Ok(Self::Stop(session_id(params)?)),
            method::SESSIONS_CHANGES => Ok(Self::Changes(session_id(params)?)),
            method::SESSIONS_DRIVE => Ok(Self::Drive(session_id(params)?)),
            method::SESSIONS_ATTACH => AttachCall::admit(params_of(params)?).map(Self::Attach),
            method::SESSIONS_INPUT => InputCall::admit(params_of(params)?).map(Self::Input),
            method::APPROVALS_LIST => params_of::<NoParams>(params).map(|_| Self::Approvals),
            method::APPROVALS_DECIDE => Ok(Self::Decide(params_of(params)?)),
            method::APPROVALS_WATCH => params_of::<NoParams>(params).map(|_| Self::Watch),
            method::MODELS_IMPORT => ImportCall::admit(params_of(params)?).map(Self::ModelsImport),
            method::MODELS_LIST => params_of::<NoParams>(params).map(|_| Self::ModelsList),
            method::MODELS_INSPECT => digest_of(params_of(params)?).map(Self::ModelsInspect),
            method::MODELS_REMOVE => digest_of(params_of(params)?).map(Self::ModelsRemove),
            method::MODELS_PULL => Ok(Self::ModelsPull(PullCall::admit(params_of(params)?))),
            _ => Err(NotAdmitted::MethodNotFound),
        }
    }

    /// The method name, from the fixed table.
    #[must_use]
    pub fn method(&self) -> &'static str {
        match self {
            Self::Create(_) => method::SESSIONS_CREATE,
            Self::List => method::SESSIONS_LIST,
            Self::Stop(_) => method::SESSIONS_STOP,
            Self::Changes(_) => method::SESSIONS_CHANGES,
            Self::Drive(_) => method::SESSIONS_DRIVE,
            Self::Attach(_) => method::SESSIONS_ATTACH,
            Self::Input(_) => method::SESSIONS_INPUT,
            Self::Approvals => method::APPROVALS_LIST,
            Self::Decide(_) => method::APPROVALS_DECIDE,
            Self::Watch => method::APPROVALS_WATCH,
            Self::ModelsImport(_) => method::MODELS_IMPORT,
            Self::ModelsList => method::MODELS_LIST,
            Self::ModelsInspect(_) => method::MODELS_INSPECT,
            Self::ModelsRemove(_) => method::MODELS_REMOVE,
            Self::ModelsPull(_) => method::MODELS_PULL,
        }
    }

    /// Whether it draws on the daemon-wide read rate: the reads, and a watch on
    /// a connection that already `watching`, which only lists again. A first watch never
    /// waits, so attaching an approver is never delayed. TODO(#142): refusals of the unrated
    /// methods are entries too, with no rate.
    pub(crate) fn rated(&self, watching: bool) -> bool {
        match self {
            Self::List
            | Self::Changes(_)
            | Self::Approvals
            | Self::ModelsList
            | Self::ModelsInspect(_) => true,
            Self::Watch => watching,
            Self::Create(_)
            | Self::Stop(_)
            | Self::Decide(_)
            | Self::Drive(_)
            | Self::Attach(_)
            | Self::Input(_)
            | Self::ModelsImport(_)
            | Self::ModelsRemove(_)
            | Self::ModelsPull(_) => false,
        }
    }

    /// The method as the connection-state gate sees it.
    pub(crate) fn asked(&self) -> Asked {
        match self {
            Self::Attach(_) => Asked::Attach,
            Self::Input(_) => Asked::Input,
            Self::Create(_)
            | Self::List
            | Self::Stop(_)
            | Self::Changes(_)
            | Self::Drive(_)
            | Self::Approvals
            | Self::Decide(_)
            | Self::Watch
            | Self::ModelsImport(_)
            | Self::ModelsList
            | Self::ModelsInspect(_)
            | Self::ModelsRemove(_)
            | Self::ModelsPull(_) => Asked::Other,
        }
    }

    /// The session id the call names, for a refusal's entry.
    fn id(&self) -> Option<&SessionId> {
        match self {
            Self::Stop(id) | Self::Changes(id) | Self::Drive(id) => Some(id),
            Self::Attach(a) => Some(&a.id),
            Self::Input(i) => Some(&i.id),
            Self::Create(_)
            | Self::List
            | Self::Approvals
            | Self::Decide(_)
            | Self::Watch
            | Self::ModelsImport(_)
            | Self::ModelsList
            | Self::ModelsInspect(_)
            | Self::ModelsRemove(_)
            | Self::ModelsPull(_) => None,
        }
    }

    /// What `rpc.request` records besides the socket, method and client: for a create, the
    /// manifest's size and hash, never its text; for a stop or a listing, the
    /// session id, canonical once parsed.
    pub(crate) fn request_args(&self) -> Map<String, Value> {
        let mut m = Map::new();
        match self {
            Self::Create(p) => {
                use sha2::Digest as _;
                let sha =
                    crate::approvals::action::hex(&sha2::Sha256::digest(p.manifest.as_bytes()));
                m.insert("manifest_bytes".into(), Value::from(p.manifest.len()));
                m.insert("manifest_sha256".into(), Value::from(sha));
                // The script's size and hash, never its text.
                if let Some(model) = &p.model {
                    let sha = crate::approvals::action::hex(&sha2::Sha256::digest(
                        model.script.as_bytes(),
                    ));
                    m.insert("script_bytes".into(), Value::from(model.script.len()));
                    m.insert("script_sha256".into(), Value::from(sha));
                }
                if let Some(l) = p.lifetime {
                    m.insert("lifetime".into(), json!(l));
                }
            }
            Self::Stop(id) | Self::Changes(id) | Self::Drive(id) => {
                m.insert("id".into(), Value::from(id.as_str()));
            }
            // The command is `sandbox.exec`'s, in the session's log.
            Self::Attach(a) => {
                m.insert("id".into(), Value::from(a.id.as_str()));
            }
            // Its size and whether it ends the input, never its bytes.
            Self::Input(i) => {
                m.insert("id".into(), Value::from(i.id.as_str()));
                m.insert("bytes".into(), Value::from(i.data.len()));
                m.insert("eof".into(), Value::from(i.eof));
            }
            // The path, escaped and capped, and the digest asked for.
            Self::ModelsImport(c) => c.request_args(&mut m),
            // The repository and the file, escaped and capped.
            Self::ModelsPull(c) => c.request_args(&mut m),
            Self::ModelsInspect(d) | Self::ModelsRemove(d) => {
                m.insert("digest".into(), Value::from(d.as_hex()));
            }
            Self::List | Self::Approvals | Self::Decide(_) | Self::Watch | Self::ModelsList => {}
        }
        m
    }
}

fn params_of<T: DeserializeOwned>(params: Map<String, Value>) -> Result<T, NotAdmitted> {
    serde_json::from_value(Value::Object(params)).map_err(|_| NotAdmitted::InvalidParams)
}

fn session_id(params: Map<String, Value>) -> Result<SessionId, NotAdmitted> {
    let p: SessionParams = params_of(params)?;
    SessionId::parse(&p.id).map_err(|_| NotAdmitted::InvalidParams)
}

/// How a method ended.
#[derive(Debug)]
pub(crate) enum Done {
    /// The result.
    Ok(Value),
    /// Refused, with what the client is told (its entry, if any, is written).
    Refused(ErrorData),
    /// An entry could not be written: no effect, no reply, the connection closes.
    Close,
    /// Answered later by the serve loop: an attach when its command ended, an input once it was
    /// written.
    Deferred,
}

impl<S: SessionSet> Control<S> {
    /// Runs one admitted call (its `rpc.request` is written); `id` is its request id, for a
    /// reply the serve loop sends later; `reader` is the connection's, only watched.
    pub(crate) async fn run<R: AsyncBufRead + Unpin>(
        &self,
        call: Call,
        conn: &mut Conn,
        id: &Id,
        reader: &mut R,
    ) -> Done {
        // Seats of sessions that stopped are let go: they drive nothing, and a connection that
        // only holds those is no driver (the driver's refusals are for a live seat).
        conn.seats.retain(|s| !s.ended());
        let state = ConnState::of(conn.watch.is_some(), conn.drives(), conn.attach.is_some());
        if let Err(why) = attach::gate(state, call.asked()) {
            return self
                .driver_refused(call.method(), call.id(), why, conn.client)
                .await;
        }
        match call {
            Call::Create(p) => self.create_watched(p, conn, reader).await,
            Call::Attach(a) => self.attach(a, conn, id).await,
            Call::Input(i) => self.input(i, conn, id).await,
            Call::List => {
                let sessions = self.p.sessions.list().iter().map(session).collect();
                Done::Ok(value(&Sessions { sessions }))
            }
            Call::Stop(id) => self.stop(&id, conn.client).await,
            Call::Changes(id) => self.changes(id, conn.client).await,
            // A drive step can wait long (on a prompt): if its driver goes away meanwhile, the
            // step is dropped, which withdraws that prompt, and the connection closes, leaving
            // the seat gone. A create and a pull watch the reader themselves; the other methods
            // are not drop-safe and run to their end.
            Call::Drive(id) => tokio::select! {
                biased;
                d = self.drive(id, conn) => d,
                () = closed(reader) => Done::Close,
            },
            Call::Approvals => Done::Ok(value(&self.prompts())),
            Call::Decide(p) if conn.drives() => self.driver_decides(&p.id, conn.client).await,
            Call::Decide(p) => self.decide(p, conn.client).await,
            Call::Watch if conn.drives() => {
                let method = method::APPROVALS_WATCH;
                self.driver_refused(method, None, "driver-seat", conn.client)
                    .await
            }
            Call::Watch => {
                // Attached first, then listed: no prompt falls between. A
                // second watch on the connection lists again and keeps its one watcher.
                if conn.watch.is_none() {
                    conn.watch = Some(self.p.hub.watch());
                }
                Done::Ok(value(&self.prompts()))
            }
            Call::ModelsImport(c) => self.models_import(c, conn.client).await,
            Call::ModelsList => self.models_list(conn.client).await,
            Call::ModelsInspect(d) => self.models_inspect(d, conn.client).await,
            Call::ModelsRemove(d) => self.models_remove(d, conn.client).await,
            Call::ModelsPull(c) => self.models_pull(c, conn.client, reader).await,
        }
    }

    /// Writes a refusal entry, then refuses; `Close` if the entry failed.
    pub(super) async fn refuse(
        &self,
        actor: Actor,
        event: &str,
        args: Value,
        data: ErrorData,
    ) -> Done {
        let entry = self.refusal(actor, event).args(args);
        self.refused(entry, data).await
    }

    /// A refusal entry named `event`, to fill.
    fn refusal(&self, actor: Actor, event: &str) -> NewEntry {
        self.p.record.entry(actor, event, Some("refuse"))
    }

    /// Writes the refusal `entry`; the reply once it is written, else the connection closes.
    async fn refused(&self, entry: NewEntry, data: ErrorData) -> Done {
        if self.p.record.append(entry).await {
            Done::Refused(data)
        } else {
            Done::Close
        }
    }

    /// `sessions.drive`: one scripted turn of a driven session, on the seat of this connection.
    /// Every refusal is an entry of the control log, none of the
    /// session's: a refused drive writes nothing to the session.
    async fn drive(&self, id: SessionId, conn: &mut Conn) -> Done {
        let client = conn.client;
        let method = method::SESSIONS_DRIVE;
        let Some(driver) = self.p.sessions.driver(id.as_str()) else {
            // A live session without a drive handle was not declared driven.
            let live = self.p.sessions.list().iter().any(|s| s.id == id.as_str());
            return if live {
                self.driver_refused(method, Some(&id), "not-driven", client)
                    .await
            } else {
                self.unknown_session(method, &id, client).await
            };
        };
        if driver.ended() {
            let why = crate::tools::STOPPING;
            return self.driver_refused(method, Some(&id), why, client).await;
        }
        if !conn.holds(&driver) {
            if conn.watch.is_some() {
                let why = "driver-watching";
                return self.driver_refused(method, Some(&id), why, client).await;
            }
            match driver.claim() {
                Ok(seat) => conn.seats.push(seat),
                Err(r) => {
                    return self
                        .driver_refused(method, Some(&id), r.reason(), client)
                        .await;
                }
            }
        }
        let Some(seat) = conn.seat_of(&driver) else {
            return Done::Close;
        };
        match seat.step().await {
            Stepped::Step(step) => Done::Ok(value(&step)),
            Stepped::Refused(why) => self.driver_refused(method, Some(&id), why, client).await,
            Stepped::Close => Done::Close,
        }
    }

    /// A refusal of a connection's or a session's rules (the drive seat's, line mode's):
    /// `session.refuse` in the control log, nothing in the session's.
    pub(crate) async fn driver_refused(
        &self,
        method: &str,
        id: Option<&SessionId>,
        reason: &str,
        client: Client,
    ) -> Done {
        let args = json!({
            "method": method, "id": id.map(SessionId::as_str), "reason": reason,
            "client": who(client),
        });
        let data = refusal(reason, None, Vec::new());
        self.refuse(Actor::Sallyd, "session.refuse", args, data)
            .await
    }

    /// `approvals.decide` on a connection that holds a drive seat: refused for any prompt, which
    /// stays pending. The driver is never an approver.
    async fn driver_decides(&self, id: &str, client: Client) -> Done {
        let args = json!({
            "id": escape_capped(id.as_bytes(), ID_CHARS), "reason": "driver-seat",
            "client": who(client),
        });
        let data = refusal("driver-seat", None, Vec::new());
        self.refuse(Actor::User, "approval.decide", args, data)
            .await
    }

    /// The script of a create's `model`, parsed whole before anything launches:
    /// `Ok(None)` without a model. Only a scripted model declared driven starts, in this task,
    /// and its script ends at its first content or fail turn ([`Script::driven`]). The parse
    /// runs off the runtime: a script is up to [`sally_proto::MAX_SCRIPT_BYTES`].
    /// TODO(#53): a model of the library, which a harness is served, is refused here.
    async fn script_of(&self, p: &CreateParams, client: Client) -> Result<Option<Script>, Done> {
        let Some(m) = &p.model else {
            return Ok(None);
        };
        let (reason, detail) = if m.kind != ModelKind::Scripted {
            (
                "model-invalid",
                "model.kind: only scripted is accepted".to_owned(),
            )
        } else if !m.driven {
            (
                "scripted-not-driven",
                "model.driven: a scripted model is served to a driver only".to_owned(),
            )
        } else {
            let text = m.script.clone();
            let parsed =
                blocking(move || Script::parse(&text).and_then(|s| s.driven().map(|()| s)));
            match parsed.await {
                Some(Ok(s)) => return Ok(Some(s)),
                Some(Err(e)) => ("script-invalid", e.to_string()),
                None => return Err(Done::Close),
            }
        };
        Err(self.refuse_create(reason, &detail, client).await)
    }

    /// A `sessions.create` refused before validation's verdict: `session.refuse` with `reason`
    /// and `detail` (escaped, capped), and the same in the reply.
    async fn refuse_create(&self, reason: &str, detail: &str, client: Client) -> Done {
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
    pub(super) async fn create(&self, p: CreateParams, conn: &mut Conn, left: &ClientLeft) -> Done {
        let client = conn.client;
        let bound = p.lifetime == Some(Lifetime::Connection);
        let script = match self.script_of(&p, client).await {
            Ok(s) => s,
            Err(done) => return done,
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
        let starting = self
            .p
            .sessions
            .start(Arc::new(validated), script, left.clone());
        match starting.await {
            Ok(info) => {
                // Bound before the reply is written: a connection gone by then stops it at
                // once. A client that left as the start succeeded was never given its id.
                if bound || left.at().is_some() {
                    conn.bound.push(self.bind(&info.id));
                } else {
                    conn.unanswered = Some(info.id.clone());
                }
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
            Err(e) => {
                let reason = start_reason(&e);
                let detail = escape_capped(e.to_string().as_bytes(), DETAIL_CHARS);
                let mut args = json!({
                    "method": method::SESSIONS_CREATE, "reason": reason, "detail": detail,
                    "client": who(client),
                });
                if let (Some(id), Some(a)) = (refused_start_id(&e), args.as_object_mut()) {
                    a.insert("id".to_owned(), json!(id));
                }
                if let (StartError::Unwanted { .. }, Some(a)) = (&e, args.as_object_mut()) {
                    a.insert("cause".to_owned(), json!(StopReason::Disconnect.as_str()));
                }
                let data = refusal(reason, Some(detail), Vec::new());
                self.refuse(Actor::Sallyd, "session.refuse", args, data)
                    .await
            }
        }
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

    async fn stop(&self, id: &SessionId, client: Client) -> Done {
        match self.p.sessions.stop(id.as_str()).await {
            Some(StopOutcome::Stopped) => Done::Ok(value(&Stopped {
                id: id.as_str().to_owned(),
            })),
            // The session's own log is sealed by now: the control log has the entry.
            Some(StopOutcome::Failed(why)) => {
                let args = json!({
                    "method": method::SESSIONS_STOP, "id": id.as_str(), "reason": "stop-failed",
                    "client": who(client),
                });
                let entry = self.refusal(Actor::Sallyd, "session.refuse");
                let entry = refusal_entry(entry, args, "detail", &why);
                let detail = escape_capped(why.as_bytes(), DETAIL_CHARS);
                let data = refusal("stop-failed", Some(detail), Vec::new());
                self.refused(entry, data).await
            }
            None => {
                self.unknown_session(method::SESSIONS_STOP, id, client)
                    .await
            }
        }
    }

    async fn unknown_session(&self, method: &str, id: &SessionId, client: Client) -> Done {
        let args = json!({
            "method": method, "id": id.as_str(), "reason": "unknown-session",
            "client": who(client),
        });
        let data = refusal("unknown-session", None, Vec::new());
        self.refuse(Actor::Sallyd, "session.refuse", args, data)
            .await
    }

    async fn changes(&self, id: SessionId, client: Client) -> Done {
        let dir = Arc::clone(&self.p.sessions_dir);
        let sid = id.clone();
        let listed = blocking(move || session_changes(dir.as_fd(), &sid)).await;
        match listed {
            Some(Ok(all)) => {
                let (changes, complete, total) = fit(all.iter().map(change), REPLY_BYTES);
                Done::Ok(value(&Changes {
                    changes,
                    complete,
                    total,
                }))
            }
            Some(Err(ChangesError::UnknownSession)) => {
                self.unknown_session(method::SESSIONS_CHANGES, &id, client)
                    .await
            }
            Some(Err(e)) => {
                let why = e.to_string();
                let args = json!({
                    "method": method::SESSIONS_CHANGES, "id": id.as_str(),
                    "reason": "listing-failed", "client": who(client),
                });
                let entry = self.refusal(Actor::Sallyd, "session.refuse");
                let entry = refusal_entry(entry, args, "error", &why);
                let error = escape_capped(why.as_bytes(), DETAIL_CHARS);
                let data = refusal("listing-failed", Some(error), Vec::new());
                self.refused(entry, data).await
            }
            None => Done::Close,
        }
    }

    /// Every waiting prompt of every live session, by session id, then queue order, within
    /// [`REPLY_BYTES`].
    pub(crate) fn prompts(&self) -> Prompts {
        let desks = self.desks();
        let all = desks.iter().flat_map(Desk::list).map(|p| prompt(&p));
        let (prompts, complete, total) = fit(all, REPLY_BYTES);
        Prompts {
            prompts,
            complete,
            total,
        }
    }

    fn desks(&self) -> Vec<Desk> {
        let live = self.p.sessions.list();
        live.iter()
            .filter_map(|s| self.p.sessions.desk(&s.id))
            .collect()
    }

    /// Decides on the desk whose session holds the prompt. No lock is held
    /// across the decision; a prompt that closes in between is the desk's `unknown-id`.
    async fn decide(&self, p: DecideParams, client: Client) -> Done {
        let found = self
            .desks()
            .into_iter()
            .find(|d| d.list().iter().any(|q| q.id == p.id));
        let Some(desk) = found else {
            let args = json!({
                "id": escape_capped(p.id.as_bytes(), ID_CHARS), "reason": "unknown-id",
                "client": who(client),
            });
            let data = refusal("unknown-id", None, Vec::new());
            return self
                .refuse(Actor::User, "approval.decide", args, data)
                .await;
        };
        let seen = Seen {
            digest: &p.digest,
            full_shown: p.full_shown,
        };
        match desk.decide(&p.id, decision(p.decision), client, seen).await {
            Ok(()) => Done::Ok(json!({})),
            // The desk audited it, except `audit-failed` (its entry could not be written): the
            // one reply without an entry, by the maintainer's Task 11 rule. Nothing was
            // approved and a `deny_all_session` latch stays. An approve answered `withdrawn` has
            // its `approval.decide` and the `approval.withdraw` that overtook it.
            Err(e) => Done::Refused(refusal(&e.to_string(), None, Vec::new())),
        }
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
        | StartError::Stopped { id }
        | StartError::Left { id, .. } => Some(id),
        StartError::Unwanted { id } => id.as_deref(),
        StartError::ShuttingDown
        | StartError::HostMemory(_)
        | StartError::Id(_)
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
        StartError::Launch(l) => l.reason(),
        StartError::Id(_)
        | StartError::Paths(_)
        | StartError::Exited { .. }
        | StartError::Audit { .. }
        | StartError::Socket { .. }
        | StartError::Engine { .. }
        | StartError::ModelSocket { .. }
        | StartError::Stopped { .. }
        | StartError::Unwanted { .. }
        | StartError::Left { .. }
        | StartError::Join { .. }
        | StartError::Task(_) => "start-failed",
    }
}

/// Runs blocking work off the runtime. A panic in it is the connection's (it reaches the
/// daemon's crash reporter); `None` if the task was cancelled (the runtime is shutting down).
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    match tokio::task::spawn_blocking(f).await {
        Ok(t) => Some(t),
        Err(e) => match e.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            Err(_) => None,
        },
    }
}
