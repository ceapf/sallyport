//! A control connection that created a session with a harness: from the create's reply on it is
//! sent what the harness writes, escaped (RT-CLI-01), then one `session.ended`, after which it is
//! plain again.
//!
//! Until that frame the connection is served the stop of its own session alone (`attach.rs`): what
//! a sandbox writes and the prompts of an approver never share a connection at the same time. A
//! connection that ends without the frame means that the run did not finish, or that its client
//! took too long over what was left. The session is bound to the connection (`control_line.rs`), so
//! one that ends, or whose client does not take a frame whole in the time of one write, stops it
//! (RT-AG-09).

use sally_proto::{SessionEnded, Source, notification};
use serde_json::json;
use tokio::io::AsyncWrite;

use super::agent::line;
use super::control::{Conn, Control, write};
use super::control_line::output;
use super::control_methods::{SessionSet, value};
use crate::session::{HarnessRun, RunEnd, RunEvent};

/// The session with a harness that a connection created, until its end is told.
#[derive(Debug)]
pub(crate) struct Run {
    session: String,
    run: HarnessRun,
}

impl Run {
    /// The run of `session`.
    pub(super) fn of(session: &str, run: HarnessRun) -> Self {
        Self {
            session: session.to_owned(),
            run,
        }
    }

    /// Its session.
    pub(super) fn session(&self) -> &str {
        &self.session
    }

    /// The next thing to send ([`HarnessRun::next`]).
    pub(crate) async fn next(&mut self) -> RunEvent {
        self.run.next().await
    }
}

impl<S: SessionSet> Control<S> {
    /// Sends what `event` calls for; `false` closes the connection.
    pub(crate) async fn on_run<W: AsyncWrite + Unpin>(
        &self,
        event: RunEvent,
        conn: &mut Conn,
        w: &mut W,
    ) -> bool {
        let Some(run) = conn.run.as_ref() else {
            return true;
        };
        let frame = match event {
            RunEvent::Output(text) => output(run.session(), Source::Harness, text),
            RunEvent::Ended(end) => {
                let frame = ended(run.session(), end);
                conn.run = None;
                frame
            }
            // Its client sees a run that did not finish.
            RunEvent::Lost => return false,
        };
        write(w, &frame).await
    }
}

/// The `session.ended` notification.
fn ended(session: &str, end: RunEnd) -> Vec<u8> {
    let params = SessionEnded {
        id: session.to_owned(),
        reason: end.reason.as_str().to_owned(),
        harness: end.harness.as_str().to_owned(),
        closed: end.closed,
        output_cut: end.output_cut,
    };
    line(
        &json!({"jsonrpc": "2.0", "method": notification::SESSION_ENDED,
        "params": value(&params)}),
    )
}
