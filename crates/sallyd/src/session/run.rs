//! What the client that created a session with a harness is sent of it: what the harness writes, and
//! at last how the session ended.
//!
//! The two sides are made with the create ([`HarnessStart::of`]). The session has the one that
//! tells: its output channel (`channel.rs`) hands on the text, and its supervisor says how it ended.
//! Neither waits for the client but the task of the channel, with what is left once the harness has
//! ended. The client's connection has the other ([`HarnessRun`]).
//!
//! The end comes after the last of the output, and once: when a stop of the session, asked for as
//! it began to end, would be answered. So waiting for it starts no stop and changes no reason, and
//! a session whose container cannot be confirmed gone keeps nobody waiting: it is told as not
//! closed.

use tokio::sync::{mpsc, oneshot};

use super::registry::StopOutcome;
use super::types::StopReason;
use crate::rpc::attach::OUTPUT_QUEUE;
use crate::sandbox::{HarnessEnd, HarnessExit, Task};
use crate::tools::shell::Chunk;

/// The harness a session is started with, and the session's side of its client.
#[derive(Debug)]
pub struct HarnessStart {
    /// What the harness is to do.
    pub task: Task,
    pub(crate) client: Client,
}

/// The session's side.
#[derive(Debug)]
pub(crate) struct Client {
    /// Where the harness's text goes. With the client gone it goes nowhere.
    pub(crate) output: mpsc::Sender<Chunk>,
    pub(crate) end: ClientEnd,
}

/// Where the supervisor says how the session ended.
#[derive(Debug)]
pub(crate) struct ClientEnd(oneshot::Sender<Ending>);

/// A session that is ending, as its client is told once its stop is answered.
#[derive(Debug)]
struct Ending {
    reason: StopReason,
    harness: HarnessEnd,
    stopped: oneshot::Receiver<StopOutcome>,
}

/// The client's side: what [`next`](Self::next) gives, in its order.
#[derive(Debug)]
pub struct HarnessRun {
    output: mpsc::Receiver<Chunk>,
    /// The output may still bring text.
    output_open: bool,
    end: oneshot::Receiver<Ending>,
    ending: Option<Ending>,
}

/// What a client is sent next.
#[derive(Debug, PartialEq, Eq)]
pub enum RunEvent {
    /// Text of the harness.
    Output(Chunk),
    /// The session has ended; nothing follows.
    Ended(RunEnd),
    /// The session's supervisor is gone without a word: nobody can say how it ended.
    Lost,
}

/// How a session with a harness ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunEnd {
    /// The reason of its `session.stop`.
    pub reason: StopReason,
    /// The reason of its `harness.exit`.
    pub harness: HarnessExit,
    /// Whether nothing of it is left, as a stop would be answered; else it is still closing.
    pub closed: bool,
    /// Whether the harness ended by itself and not all it wrote was read.
    pub output_cut: bool,
}

impl HarnessStart {
    /// The harness for `task`, and its client's side.
    #[must_use]
    pub fn of(task: Task) -> (Self, HarnessRun) {
        let (text, output) = mpsc::channel(OUTPUT_QUEUE);
        let (tell, end) = oneshot::channel();
        let client = Client {
            output: text,
            end: ClientEnd(tell),
        };
        let run = HarnessRun {
            output,
            output_open: true,
            end,
            ending: None,
        };
        (Self { task, client }, run)
    }
}

impl ClientEnd {
    /// The session ends for `reason`, and its harness ended as `harness`. The client hears of it
    /// once the reply this returns is given, which is that of a stop asked for now; `None`: there
    /// is no client any more.
    pub(crate) fn ending(
        self,
        reason: StopReason,
        harness: HarnessEnd,
    ) -> Option<oneshot::Sender<StopOutcome>> {
        let (reply, stopped) = oneshot::channel();
        let ending = Ending {
            reason,
            harness,
            stopped,
        };
        self.0.send(ending).ok().map(|()| reply)
    }
}

impl HarnessRun {
    /// The next thing to send; never, until there is one. Cancel-safe: nothing is taken until this
    /// resolves. Not to be asked again after an end.
    pub async fn next(&mut self) -> RunEvent {
        if self.output_open {
            if let Some(text) = self.output.recv().await {
                return RunEvent::Output(text);
            }
            self.output_open = false;
        }
        if self.ending.is_none() {
            self.ending = (&mut self.end).await.ok();
        }
        let Some(ending) = self.ending.as_mut() else {
            return RunEvent::Lost;
        };
        let stopped = (&mut ending.stopped).await;
        RunEvent::Ended(RunEnd {
            reason: ending.reason,
            harness: ending.harness.reason,
            closed: stopped == Ok(StopOutcome::Stopped),
            output_cut: ending.harness.cut,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "run_tests.rs"]
mod tests;
