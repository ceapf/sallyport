//! The model of a session started with one ([`Registry::start_watched`]), and what its
//! supervisor holds of it.
//!
//! The session is listed and supervised first, so its stop reaches a start that still waits.
//! Then, in this order: the instance is launched and handed to the supervisor (`instance.rs`);
//! its engine is waited for until it is ready; `llm.sock` is bound (0600) beside `agent.sock`;
//! and the supervisor is handed its server, which accepts from then on. A supervisor that is
//! ending its session takes none, so a start that lost against a stop never serves a chat; a
//! server it already has accepts until the stop shuts it down (`supervise.rs`, step 4). Once it
//! is taken, the host may chat with the same server, past its socket (`rpc/chat.rs`).
//!
//! A step that fails ends the session `start-failed`. For an engine that never got ready,
//! `infer.unload` says why; a session stopped meanwhile keeps the reason of that stop. The start
//! answers once the session has ended, or its stop has failed.
//!
//! From then on the loss of the engine ends the session `model-lost`: its backend told of one
//! ([`Loss`]), or the engine ended by itself. Nothing starts another.

use std::sync::Arc;

use sally_core::manifest::{AuditLevel, ByteSize, Cpus, Duration as ManifestDuration};
use sally_core::model::fit::EngineSize;
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot};

use super::cause::ClientLeft;
use super::instance::Message;
use super::registry::{Registry, StartError, StopOutcome, ended};
use super::types::StopReason;
use crate::daemon::bundled::EngineImage;
use crate::daemon::crash::CrashReporter;
use crate::egress::net::bind;
use crate::llm::engine::{Engine, Limits, Loss};
use crate::llm::schema::SchemaLimits;
use crate::llm::server::{Llm, Settings};
use crate::rpc::chat::HostChat;
use crate::rpc::listen::Handle;
use crate::rpc::record::Recorder;
use crate::sandbox::{InferenceRequest, InstanceSocket, RoleRunning, SessionPaths, VerifiedModel};
use crate::tools::ops::Ops;

/// The session's model socket in its harness socket directory.
pub const LLM_SOCK: &str = "llm.sock";

/// The model a session is started with, and how its engine runs. Not `Clone`: its model is one
/// hand-off, for one load.
#[derive(Debug)]
pub struct ModelStart {
    /// The model the library handed off for this load (SI-6).
    pub model: VerifiedModel,
    /// The inference image, with the engine commit its lock names.
    pub image: EngineImage,
    /// The engine's context, which also bounds a chat's token limit, and the instance's
    /// `--memory`, for that context.
    pub size: EngineSize,
    /// The instance's `--cpus`.
    pub cpus: Cpus,
    /// The time limits and the reply's bound of the engine's backend.
    pub limits: Limits,
}

/// What the start of a session's model takes from the session.
pub(super) struct ModelSession {
    pub(super) sid: String,
    pub(super) paths: SessionPaths,
    pub(super) level: AuditLevel,
    /// Its `runtime.timeout`: the instance's own backstop follows from it.
    pub(super) timeout: ManifestDuration,
    /// The session's audit handle.
    pub(super) record: Recorder,
    /// Closed, then stopped, by the session's stop.
    pub(super) ops: Ops,
    pub(super) crash: CrashReporter,
}

/// A session's model server on its way to its supervisor: its socket is bound, and nothing is
/// accepted yet.
pub(super) struct Serve {
    server: Arc<Llm<Engine<InstanceSocket>>>,
    listener: UnixListener,
    uid: u32,
    crash: CrashReporter,
    lost: mpsc::Receiver<Loss>,
    /// Answered once it is served; dropped when the session is ending.
    taken: oneshot::Sender<()>,
}

/// A session's model server, accepting.
pub(super) struct Serving {
    server: Arc<Llm<Engine<InstanceSocket>>>,
    handle: Handle,
    lost: mpsc::Receiver<Loss>,
}

impl Serving {
    /// What the session's stop takes: the listener to shut down, and the loss that may still be
    /// told. With `loss` the stop follows a loss, which the chats it cuts then name.
    pub(super) fn ending(self, loss: Option<Loss>) -> (Handle, mpsc::Receiver<Loss>) {
        if loss.is_some() {
            self.server.engine_lost();
        }
        (self.handle, self.lost)
    }
}

/// What a session's supervisor holds of its model, and of the harness that asks it.
#[derive(Default)]
pub(super) struct Model {
    /// The session's inference instance.
    pub(super) instance: Option<RoleRunning>,
    /// The session's harness.
    pub(super) harness: Option<RoleRunning>,
    /// The model's server, once the engine was ready.
    pub(super) serving: Option<Serving>,
}

impl Model {
    /// The supervisor takes the server, which accepts from now on.
    pub(super) fn serve(&mut self, s: Serve) {
        self.serving = Some(Serving {
            handle: Arc::clone(&s.server).listen(s.listener, s.uid, s.crash),
            server: s.server,
            lost: s.lost,
        });
        let _ = s.taken.send(());
    }

    /// Resolves once the engine of a served model is lost, or the harness has ended by itself; the
    /// engine's loss when both are known. An engine that is not served yet is its start's to
    /// report.
    pub(super) async fn ended(&mut self) -> Ended {
        let Self {
            instance,
            harness,
            serving,
        } = self;
        let lost = async {
            let (Some(s), Some(i)) = (serving, instance) else {
                return std::future::pending().await;
            };
            tokio::select! {
                // The backend's word first: it saw more than an end.
                biased;
                Some(loss) = s.lost.recv() => loss,
                () = i.over() => Loss::Gone,
            }
        };
        let exited = async {
            match harness {
                Some(h) => h.over().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            loss = lost => Ended::Lost(loss),
            () = exited => Ended::Harness,
        }
    }
}

/// What of a session's model ended by itself.
pub(super) enum Ended {
    /// The engine of the served model was lost: its backend told of it, or it ended.
    Lost(Loss),
    /// The harness ended.
    Harness,
}

/// The loss the backend told of while the session was ending for another reason: the engine's
/// end says so all the same, whatever `session.stop` says.
pub(super) fn told(lost: Option<&mut mpsc::Receiver<Loss>>) -> Option<Loss> {
    lost?.try_recv().ok()
}

/// A start of a model that failed.
struct Failed {
    /// The engine never got ready, for this reason.
    loss: Option<Loss>,
    error: StartError,
}

impl From<StartError> for Failed {
    fn from(error: StartError) -> Self {
        Self { loss: None, error }
    }
}

impl Registry {
    /// Starts the model of session `s`, listed and supervised, and answers once its `llm.sock` is
    /// served; a failure is answered once the session has ended, or its stop has failed. When its
    /// client leaves meanwhile (`left`) its supervisor is asked to stop, `disconnect`, and the
    /// start is answered once both ended.
    pub(super) async fn start_model(
        &self,
        s: ModelSession,
        m: ModelStart,
        left: &ClientLeft,
    ) -> Result<(), StartError> {
        let sid = s.sid.clone();
        let starting = self.serve_or_end(s, m);
        tokio::pin!(starting);
        tokio::select! {
            biased;
            () = left.told() => {}
            r = &mut starting => return r,
        }
        // Not dropped: the start is answered only once its launch has ended, also when the stop
        // gave up its own wait for that launch (`INSTANCE_WAIT`), a case no test has. Dropped, the
        // launch would go on in its own task, and the handle nobody took would be stopped.
        let (stop, _) = tokio::join!(self.stop(&sid, StopReason::Disconnect), starting);
        let stop = stop.unwrap_or(StopOutcome::Stopped);
        Err(ended(StopReason::Disconnect, sid, stop))
    }

    /// [`Self::start_model`] of a client that stays.
    async fn serve_or_end(&self, s: ModelSession, m: ModelStart) -> Result<(), StartError> {
        let sid = s.sid.clone();
        let Err(Failed { loss, error }) = self.bring_up(s, m).await else {
            return Ok(());
        };
        if let Some(requests) = self.requests(&sid) {
            let (reply, done) = oneshot::channel();
            let end = match loss {
                Some(loss) => Message::Unready(loss, reply),
                None => Message::Stop((StopReason::StartFailed, Some(reply))),
            };
            let sent = requests.send(end).await;
            // Not held through the wait: see `attach_instance`.
            drop(requests);
            if sent.is_ok() {
                let _ = done.await;
            }
        }
        Err(error)
    }

    async fn bring_up(&self, s: ModelSession, m: ModelStart) -> Result<(), Failed> {
        let ids = self.p.ids;
        // Its digest, not the name its file had when it was imported.
        let name = m.model.entry().digest().as_hex().to_owned();
        let socket = s.paths.harness_sockets().join(LLM_SOCK);
        let sid = s.sid;
        let stopped = || StartError::Stopped { id: sid.clone() };
        // A session that has ended gets no launch: its refusal would follow the last entry.
        if s.ops.is_closed() {
            return Err(stopped().into());
        }
        let instance = self
            .p
            .launcher
            .launch_inference(InferenceRequest {
                paths: s.paths,
                model: m.model,
                image: m.image,
                gpu: false,
                gpu_layers: 0,
                context: m.size.context,
                cpus: m.cpus,
                memory: ByteSize::from_bytes(m.size.memory),
                host_memory: self.p.host_memory,
                timeout: s.timeout,
                level: s.level,
            })
            .await
            .map_err(StartError::Launch)?;
        let socket_of = instance.socket(ids);
        let (engine, lost) = Engine::begin(socket_of, name.clone(), m.limits, s.crash.clone());
        // Refused: the session is ending. The handle comes back, and its drop stops the instance.
        self.attach_instance(instance)
            .await
            .map_err(|_| stopped())?;
        let ready = tokio::select! {
            biased;
            () = s.ops.stopped() => return Err(stopped().into()),
            ready = engine.ready() => ready,
        };
        ready.map_err(|loss| Failed {
            loss: Some(loss),
            error: StartError::Engine {
                id: sid.clone(),
                loss,
            },
        })?;
        let listener = bind(&socket).map_err(|source| StartError::ModelSocket {
            id: sid.clone(),
            source,
        })?;
        let settings = Settings {
            model: name,
            context: m.size.context.into(),
            schemas: SchemaLimits::default(),
        };
        let server = Arc::new(Llm::new(engine, s.record.clone(), settings));
        let chat = HostChat::build(Arc::clone(&server), s.record, s.ops, s.crash.clone());
        let (taken, served) = oneshot::channel();
        let serve = Message::Serve(Box::new(Serve {
            server,
            listener,
            uid: ids.uid,
            crash: s.crash,
            lost,
            taken,
        }));
        let requests = self.requests(&sid).ok_or_else(stopped)?;
        let sent = requests.send(serve).await;
        drop(requests);
        sent.map_err(|_| stopped())?;
        served.await.map_err(|_| stopped())?;
        // Before the start is answered: whoever is told the session's id can chat with it. Had its
        // stop begun meanwhile, its operations are closed, and a chat is refused by that.
        self.opens_chat(&sid, chat);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_loss_told_as_the_session_ends_is_found_once() {
        assert_eq!(told(None), None);
        let (tx, mut rx) = mpsc::channel(1);
        assert_eq!(told(Some(&mut rx)), None);
        tx.try_send(Loss::Malformed).unwrap();
        // The backend is gone with its server by then.
        drop(tx);
        assert_eq!(told(Some(&mut rx)), Some(Loss::Malformed));
        assert_eq!(told(Some(&mut rx)), None);
    }
}
