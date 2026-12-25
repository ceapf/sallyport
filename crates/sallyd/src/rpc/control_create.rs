//! `sessions.create`: its connection watched until the reply, its script and manifest checked, the
//! start, and what each way a start can fail is told and recorded as.

use std::sync::Arc;

use sally_core::audit::Actor;
use sally_core::manifest::load;
use sally_core::secrets::StoreNames;
use sally_core::text::escape_capped;
use sally_proto::{CreateParams, Lifetime, ModelKind, method};
use serde_json::json;
use tokio::io::AsyncBufRead;

use super::control::{Conn, Control, closed};
use super::control_line::not_stopped;
use super::control_methods::{
    DETAIL_CHARS, Done, SessionSet, blocking, error_lines, refusal, session, value,
};
use crate::approvals::Client;
use crate::approvals::queue::who;
use crate::llm::scripted::Script;
use crate::sandbox::{LaunchError, SessionId};
use crate::session::{ClientLeft, StartError, StopOutcome, StopReason};

impl<S: SessionSet> Control<S> {
    /// `sessions.create`, its connection watched from here to the reply: `reader` is the
    /// connection's. Its end, a half-close included, is told to the start, which ends the session;
    /// the create is not dropped but waited for, and this closes the connection. Dropped (at
    /// `sallyd`'s stop), it tells the start nothing. A client that sends another request behind
    /// its create hides its own end until the reply ([`closed`]).
    pub(crate) async fn create_watched<R: AsyncBufRead + Unpin>(
        &self,
        p: CreateParams,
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
    async fn create(&self, p: CreateParams, conn: &mut Conn, left: &ClientLeft) -> Done {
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
