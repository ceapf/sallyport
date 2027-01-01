//! The model of a session started with one ([`Registry::start_watched`]), and what its
//! supervisor holds of it.
//!
//! The session is listed and supervised first, so its stop reaches a start that still waits.
//! Then, in this order: the instance is launched and handed to the supervisor (`instance.rs`);
//! its engine is waited for until it is ready; `agent.sock`, then `llm.sock` are bound (0600), and
//! the supervisor is handed both in one message: both accept from then on, neither before. A
//! supervisor that is ending its session takes neither, so a start that lost against a stop never
//! serves a call or a chat; what it already has accepts until the stop shuts it down
//! (`supervise.rs`, step 4). Then the harness, if the session was asked for with one: `out.sock` is
//! bound third and handed over with the two; the harness is launched and handed to the supervisor
//! as the instance was, so its sockets are there before it is; and its entry's three connections
//! are waited for (`channel.rs`). Without one the host may chat with the same server, past its
//! socket (`rpc/chat.rs`).
//!
//! Right before the harness's launch the start looks once more whether its client left, `sallyd`
//! stops or the session's time ran out, and whether a stop, or a kill by the watchdog, has begun:
//! then there is no launch. One that begins later finds the launch (`sandbox/launch/harness.rs`).
//!
//! A step that fails ends the session `start-failed`. For an engine that never got ready,
//! `infer.unload` says why; a session stopped meanwhile keeps the reason of that stop. The start
//! answers once the session has ended, or its stop has failed. A harness that ends once the
//! supervisor has it and its connections are taken fails no start: the session ends,
//! `harness-exit`.
//!
//! From then on the loss of the engine ends the session `model-lost`: its backend told of one
//! ([`Loss`]), or the engine ended by itself. Nothing starts another. A recorded session ends too
//! once a chat cannot be recorded: `record-failed` or `record-full` ([`RecordFault`]).

use std::sync::Arc;

use sally_core::manifest::{
    AuditLevel, ByteSize, Cpus, Duration as ManifestDuration, ValidatedManifest,
};
use sally_core::model::fit::EngineSize;
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::cause::ClientLeft;
use super::channel::{Channel, Channelled, Taking, channel};
use super::instance::Message;
use super::registry::{AGENT_SOCK, Registry, SessionAgent, StartError, StopOutcome, ended};
use super::run::{Client, ClientEnd, HarnessStart};
use super::taking::{NotTaken, OUT_SOCK};
use super::types::StopReason;
use crate::daemon::bundled::EngineImage;
use crate::daemon::crash::CrashReporter;
use crate::egress::net::bind;
use crate::llm::engine::{Engine, Limits, Loss};
use crate::llm::schema::SchemaLimits;
use crate::llm::server::{Llm, Settings};
use crate::recording::{RecordFault, Recording, RecordingStart};
use crate::rpc::chat::HostChat;
use crate::rpc::listen::Handle;
use crate::rpc::record::Recorder;
use crate::sandbox::harness_output::{OutputSide, output_link};
use crate::sandbox::{
    EngineKind, HarnessRequest, InferenceRequest, InstanceSocket, RoleRunning, SessionPaths,
    VerifiedModel,
};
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
    /// What the engine computes on; the image must be that kind's.
    pub kind: EngineKind,
    /// The engine's context, which also bounds a chat's token limit, and the instance's
    /// `--memory`, for that context.
    pub size: EngineSize,
    /// The instance's `--cpus`.
    pub cpus: Cpus,
    /// The time limits and the reply's bound of the engine's backend.
    pub limits: Limits,
    /// The session's harness, which then asks this model alone; `None`: the session gets none.
    /// Here, so that no session without a model of the library has one: the memory sum counts it
    /// with the model's.
    pub harness: Option<HarnessStart>,
    /// What the recording of the session's conversation takes, for a manifest that asks for one,
    /// and for no other. Here, since only a session with a model of the library can be recorded.
    pub recording: Option<RecordingStart>,
}

/// What the start of a session's model takes from the session.
pub(super) struct ModelSession {
    pub(super) sid: String,
    pub(super) paths: SessionPaths,
    /// The harness's image and resources.
    pub(super) manifest: Arc<ValidatedManifest>,
    pub(super) level: AuditLevel,
    /// Its `runtime.timeout`: the instance's own backstop follows from it.
    pub(super) timeout: ManifestDuration,
    /// When that time runs out.
    pub(super) deadline: Instant,
    /// The session's tool server, not listening yet.
    pub(super) agent: Arc<SessionAgent>,
    /// The session's audit handle.
    pub(super) record: Recorder,
    /// The recording of its conversation, if it is recorded, and what tells of the fault that ends
    /// that.
    pub(super) recording: Option<(Recording, mpsc::Receiver<RecordFault>)>,
    /// Closed, then stopped, by the session's stop.
    pub(super) ops: Ops,
    pub(super) crash: CrashReporter,
}

/// The two servers of a session with a model on their way to its supervisor, and its harness's
/// output channel, if it gets a harness: the sockets are bound, and none is accepted from yet.
pub(super) struct Serve {
    agent: Arc<SessionAgent>,
    agent_sock: UnixListener,
    server: Arc<Llm<Engine<InstanceSocket>>>,
    llm_sock: UnixListener,
    output: Option<(Channel, Channelled, ClientEnd)>,
    uid: u32,
    crash: CrashReporter,
    lost: mpsc::Receiver<Loss>,
    /// The fault of the session's recording, if it has one.
    fault: Option<mpsc::Receiver<RecordFault>>,
    /// Answered once it is served; dropped when the session is ending.
    taken: oneshot::Sender<()>,
}

/// A session's model server, accepting.
pub(super) struct Serving {
    server: Arc<Llm<Engine<InstanceSocket>>>,
    handle: Handle,
    lost: mpsc::Receiver<Loss>,
    fault: Option<mpsc::Receiver<RecordFault>>,
}

impl Serving {
    /// Resolves once the session's recording has ended by a fault; never for a session that is not
    /// recorded.
    async fn unrecorded(fault: &mut Option<mpsc::Receiver<RecordFault>>) -> RecordFault {
        if let Some(fault) = fault
            && let Some(fault) = fault.recv().await
        {
            return fault;
        }
        std::future::pending().await
    }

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
    /// The listener of `agent.sock`: from the start for a session without a model, else with
    /// `serving`; none for a driven session.
    pub(super) agent: Option<Handle>,
    /// The session's inference instance.
    pub(super) instance: Option<RoleRunning>,
    /// The session's harness.
    pub(super) harness: Option<RoleRunning>,
    /// Whether that harness's connections are taken; `None`: it has no output channel.
    pub(super) output: Option<Channelled>,
    /// Who is told how the session ended, with a harness.
    pub(super) client: Option<ClientEnd>,
    /// The model's server, once the engine was ready.
    pub(super) serving: Option<Serving>,
}

impl Model {
    /// The supervisor takes both servers, which accept from now on, and starts the task of the
    /// output channel; a panic in that ends the session as a crash.
    pub(super) fn serve(&mut self, s: Serve) {
        self.agent = Some(s.agent.listen(s.agent_sock, s.uid));
        if let Some((channel, channelled, client)) = s.output {
            channel.spawn(&s.crash);
            self.output = Some(channelled);
            self.client = Some(client);
        }
        self.serving = Some(Serving {
            handle: Arc::clone(&s.server).listen(s.llm_sock, s.uid, s.crash),
            server: s.server,
            lost: s.lost,
            fault: s.fault,
        });
        let _ = s.taken.send(());
    }

    /// Resolves once the engine of a served model is lost, a chat with it could not be recorded, or
    /// the harness has ended by itself; the first of these that is known, in this order. An engine
    /// that is not served yet is its start's to report, and so is a harness whose connections are
    /// not taken.
    pub(super) async fn ended(&mut self) -> Ended {
        let Self {
            instance,
            harness,
            output,
            serving,
            agent: _,
            client: _,
        } = self;
        let lost = async {
            let (Some(s), Some(i)) = (serving, instance) else {
                return std::future::pending().await;
            };
            tokio::select! {
                // The backend's word first: it saw more than an end.
                biased;
                Some(loss) = s.lost.recv() => Ended::Lost(loss),
                fault = Serving::unrecorded(&mut s.fault) => Ended::Record(fault),
                () = i.over() => Ended::Lost(Loss::Gone),
            }
        };
        let exited = async {
            let Some(h) = harness else {
                return std::future::pending().await;
            };
            if let Some(o) = output {
                o.taken().await;
            }
            h.over().await;
        };
        tokio::select! {
            biased;
            ended = lost => ended,
            () = exited => Ended::Harness,
        }
    }
}

/// What of a session's model ended by itself.
pub(super) enum Ended {
    /// The engine of the served model was lost: its backend told of it, or it ended.
    Lost(Loss),
    /// The recording: a frame could not be written, or the next chat might not fit.
    Record(RecordFault),
    /// The harness ended.
    Harness,
}

/// The loss the backend told of while the session was ending for another reason: the engine's
/// end says so all the same, whatever `session.stop` says.
pub(super) fn told(lost: Option<&mut mpsc::Receiver<Loss>>) -> Option<Loss> {
    lost?.try_recv().ok()
}

/// Why the start of a session's model did not get to its end.
enum Failed {
    /// The engine never got ready, for this reason.
    Unready(Loss),
    /// The session has to end for this reason, which its supervisor may not know of yet.
    Ends(StopReason),
    /// A step failed, or the session is ending already.
    Step(StartError),
}

impl From<StartError> for Failed {
    fn from(error: StartError) -> Self {
        Self::Step(error)
    }
}

/// A session's engine that is ready, on its way to its server.
struct Ready {
    engine: Engine<InstanceSocket>,
    lost: mpsc::Receiver<Loss>,
    fault: Option<mpsc::Receiver<RecordFault>>,
    settings: Settings,
}

impl Registry {
    /// Starts the model of session `s`, listed and supervised, and answers once its sockets are
    /// served and, if a harness was asked for, its supervisor has that and its output connections
    /// are taken; a failure is answered once the session has ended, or its stop has failed. When
    /// its client leaves meanwhile (`left`) its supervisor is asked to stop, `disconnect`, and the
    /// start is answered once both ended.
    pub(super) async fn start_model(
        &self,
        s: ModelSession,
        m: ModelStart,
        left: &ClientLeft,
    ) -> Result<(), StartError> {
        let sid = s.sid.clone();
        let starting = self.serve_or_end(s, m, left);
        tokio::pin!(starting);
        tokio::select! {
            biased;
            () = left.told() => {}
            r = &mut starting => return r,
        }
        // Not dropped: the start is answered only once its launch has ended, also when the stop
        // gave up its own wait for that launch (`INSTANCE_WAIT`; RT-AG-08b). Dropped, the launch
        // would go on in its own task, and the handle nobody took would be stopped.
        let (stop, _) = tokio::join!(self.stop(&sid, StopReason::Disconnect), starting);
        let stop = stop.unwrap_or(StopOutcome::Stopped);
        Err(ended(StopReason::Disconnect, sid, stop))
    }

    /// [`Self::start_model`] of a client that stays.
    async fn serve_or_end(
        &self,
        s: ModelSession,
        m: ModelStart,
        left: &ClientLeft,
    ) -> Result<(), StartError> {
        let (sid, kind) = (s.sid.clone(), m.kind);
        let Err(failed) = self.bring_up(s, m, left).await else {
            return Ok(());
        };
        let (reason, error) = match failed {
            Failed::Unready(loss) => {
                self.end_unready(&sid, loss).await;
                return Err(StartError::Engine {
                    id: sid,
                    kind,
                    loss,
                });
            }
            Failed::Ends(reason) => (reason, None),
            Failed::Step(error) => (StopReason::StartFailed, Some(error)),
        };
        let stop = self.stop(&sid, reason).await;
        let stop = stop.unwrap_or(StopOutcome::Stopped);
        // A failed step is answered with its own error, also when that stop failed: the session
        // then stays listed, with its `sandbox.stop_failed` or the oplog's line on its supervisor.
        Err(error.unwrap_or_else(|| ended(reason, sid, stop)))
    }

    /// Asks the supervisor of `sid` to end the session, `start-failed`, for an engine that never
    /// got ready, and waits until it has, or has given up.
    async fn end_unready(&self, sid: &str, loss: Loss) {
        let Some(requests) = self.requests(sid) else {
            return;
        };
        let (reply, done) = oneshot::channel();
        let sent = requests.send(Message::Unready(loss, reply)).await;
        // Not held through the wait: see `attach_instance`.
        drop(requests);
        if sent.is_ok() {
            let _ = done.await;
        }
    }

    /// The instance, its sockets, then the harness and its output if one was asked for.
    async fn bring_up(
        &self,
        mut s: ModelSession,
        mut m: ModelStart,
        left: &ClientLeft,
    ) -> Result<(), Failed> {
        let (sid, ops, deadline) = (s.sid.clone(), s.ops.clone(), s.deadline);
        let stopped = || StartError::Stopped { id: sid.clone() };
        // A session that has ended gets no launch: its refusal would follow the last entry.
        if ops.is_closed() {
            return Err(stopped().into());
        }
        let harness = m.harness.take().map(|HarnessStart { task, client }| {
            let (link, side) = output_link();
            let request = HarnessRequest {
                paths: s.paths.clone(),
                manifest: Arc::clone(&s.manifest),
                default_image: self.p.images.harness.clone(),
                task,
                output: Some(Arc::new(link)),
            };
            (request, (side, client))
        });
        let (harness, output) = harness.unzip();
        let recording = s.recording.take();
        let ready = self.engine_ready(&s, m, recording).await?;
        let taking = self.serve_sockets(s, ready, output).await?;
        let (Some(harness), Some(taking)) = (harness, taking) else {
            return Ok(());
        };
        // An end the supervisor has not read yet, by its cause; and one it has, or a kill by the
        // session's watchdog, by the operations, which both close. After such a kill this start's
        // own stop may reach the supervisor before the end of the workspace does: the session then
        // ends `start-failed`, and `session.resource_limit` says why. Later, the launch itself is
        // refused (`Sessions::claim_harness`, and before its start).
        if let Some(reason) = self.cause(left, Some(deadline)) {
            return Err(Failed::Ends(reason));
        }
        if ops.is_closed() {
            return Err(stopped().into());
        }
        let harness = self.p.launcher.launch_harness(harness).await;
        let harness = harness.map_err(StartError::Launch)?;
        // Refused as an instance is.
        self.attach_harness(harness).await.map_err(|_| stopped())?;
        // Once its connections are taken too, its end is the session's, not the start's.
        match taking.taken().await {
            Some(Ok(())) => Ok(()),
            Some(Err(source)) => Err(StartError::Output { id: sid, source }.into()),
            None => Err(stopped().into()),
        }
    }

    /// The session's instance launched and handed to its supervisor, and its engine ready. With a
    /// `recording` the engine's backend writes every chat to it, and the session serves whole
    /// replies only: both come from this one value.
    async fn engine_ready(
        &self,
        s: &ModelSession,
        m: ModelStart,
        recording: Option<(Recording, mpsc::Receiver<RecordFault>)>,
    ) -> Result<Ready, Failed> {
        let (recording, fault) = recording.unzip();
        let streams = recording.is_none();
        // Its digest, not the name its file had when it was imported.
        let name = m.model.entry().digest().as_hex().to_owned();
        let stopped = || StartError::Stopped { id: s.sid.clone() };
        let instance = self
            .p
            .launcher
            .launch_inference(InferenceRequest {
                paths: s.paths.clone(),
                model: m.model,
                image: m.image,
                kind: m.kind,
                context: m.size.context,
                cpus: m.cpus,
                memory: ByteSize::from_bytes(m.size.memory),
                host_memory: self.p.host_memory,
                timeout: s.timeout,
                level: s.level,
            })
            .await
            .map_err(StartError::Launch)?;
        let socket_of = instance.socket(self.p.ids);
        let crash = s.crash.clone();
        let (engine, lost) =
            Engine::begin_recorded(socket_of, name.clone(), m.limits, crash, recording);
        // Refused: the session is ending. The handle comes back, and its drop stops the instance.
        self.attach_instance(instance)
            .await
            .map_err(|_| stopped())?;
        let ready = tokio::select! {
            biased;
            () = s.ops.stopped() => return Err(stopped().into()),
            ready = engine.ready() => ready,
        };
        ready.map_err(Failed::Unready)?;
        let settings = Settings {
            model: name,
            context: m.size.context.into(),
            schemas: SchemaLimits::default(),
            streams,
        };
        Ok(Ready {
            engine,
            lost,
            fault,
            settings,
        })
    }

    /// `agent.sock` and `llm.sock` bound, in this order, and served by the supervisor: from one
    /// message, so neither accepts without the other. For a session that gets a harness, whose
    /// observer has the other side of `output`'s first and whose client is its second, `out.sock`
    /// is the third; without one the host may chat with the model too.
    async fn serve_sockets(
        &self,
        s: ModelSession,
        ready: Ready,
        output: Option<(OutputSide, Client)>,
    ) -> Result<Option<Taking>, StartError> {
        let sid = s.sid;
        let stopped = || StartError::Stopped { id: sid.clone() };
        let sockets = s.paths.harness_sockets();
        let agent_sock = bind(&sockets.join(AGENT_SOCK)).map_err(|source| StartError::Socket {
            id: sid.clone(),
            source,
        })?;
        let llm_sock = bind(&sockets.join(LLM_SOCK)).map_err(|source| StartError::ModelSocket {
            id: sid.clone(),
            source,
        })?;
        let uid = self.p.ids.uid;
        let server = Arc::new(Llm::new(ready.engine, s.record.clone(), ready.settings));
        let (output, taking, chat) = if let Some((side, client)) = output {
            let sock = bind(&sockets.join(OUT_SOCK)).map_err(|e| StartError::Output {
                id: sid.clone(),
                source: NotTaken::Socket(e),
            })?;
            let (channel, taking, channelled) =
                channel(sock, uid, side, client.output, s.record, s.ops);
            (Some((channel, channelled, client.end)), Some(taking), None)
        } else {
            let chat = HostChat::build(Arc::clone(&server), s.record, s.ops, s.crash.clone());
            (None, None, Some(chat))
        };
        let (taken, served) = oneshot::channel();
        let serve = Message::Serve(Box::new(Serve {
            agent: s.agent,
            agent_sock,
            server,
            llm_sock,
            output,
            uid,
            crash: s.crash,
            lost: ready.lost,
            fault: ready.fault,
            taken,
        }));
        let requests = self.requests(&sid).ok_or_else(stopped)?;
        let sent = requests.send(serve).await;
        drop(requests);
        sent.map_err(|_| stopped())?;
        served.await.map_err(|_| stopped())?;
        // Before the start is answered: whoever is told the session's id can chat with it. Had its
        // stop begun meanwhile, its operations are closed, and a chat is refused by that.
        if let Some(chat) = chat {
            self.opens_chat(&sid, chat);
        }
        Ok(taking)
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
