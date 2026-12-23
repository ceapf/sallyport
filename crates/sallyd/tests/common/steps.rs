//! The tests' launch spawner (RT-AG-08b): it runs the launcher's real launch task, and can end
//! the next task it spawns at a chosen step. Its trigger is checked before every poll of the
//! task's body; once it holds, the body is not polled again: the spawner says the step was
//! reached, waits (bounded) for the test's go, and then either panics on that task with
//! [`STEP_PANIC`], or, as the control, leaks the body so the launch's guard never drops.
//!
//! The steps of a launch are its podman commands, which the launch task awaits: a podman
//! wrapper ([`step_podman`]) touches a marker once the real command of an armed step has
//! finished, and the trigger reads that marker ([`armed`]).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use sallyd::sandbox::{LaunchBody, LaunchSpawner};
use tokio::sync::oneshot;

use super::container::wrap_podman;

/// The panic of a launch task ended at a step: the payload the lost launch's refusal shows.
pub const STEP_PANIC: &str = "test: the launch task panics at a parked step";

/// The longest a parked task waits for its go, and a test waits for a step.
const BOUND: Duration = Duration::from_secs(60);

/// How a parked launch task ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// It panics on the task: its body, and the guard in it, unwind.
    Panic,
    /// The control: its body is leaked, so its guard never drops and never acts.
    Leak,
}

type Trigger = Box<dyn Fn() -> bool + Send + Sync>;

/// The next task's step: when to park, how to end, and the test's side of the handshake.
struct Arm {
    trigger: Trigger,
    end: End,
    reached: oneshot::Sender<()>,
    go: oneshot::Receiver<()>,
    done: oneshot::Sender<()>,
}

/// A [`LaunchSpawner`] that runs every launch task, and ends the next one at a step once
/// armed ([`Steps::arm_next`]). Unarmed, it spawns the body as it is.
#[derive(Default)]
pub struct Steps {
    next: Mutex<Option<Arm>>,
}

impl Steps {
    /// The next task this spawner starts parks once `trigger` holds, and then ends as `end`
    /// says. Later tasks run unchanged.
    pub fn arm_next(&self, end: End, trigger: impl Fn() -> bool + Send + Sync + 'static) -> Step {
        let (reached_tx, reached) = oneshot::channel();
        let (go, go_rx) = oneshot::channel();
        let (done_tx, done) = oneshot::channel();
        *self.next.lock().unwrap() = Some(Arm {
            trigger: Box::new(trigger),
            end,
            reached: reached_tx,
            go: go_rx,
            done: done_tx,
        });
        Step {
            reached,
            go: Some(go),
            done,
        }
    }
}

impl LaunchSpawner for Steps {
    fn spawn(&self, body: LaunchBody) -> tokio::task::JoinHandle<()> {
        match self.next.lock().unwrap().take() {
            None => tokio::spawn(body),
            Some(arm) => tokio::spawn(gated(body, arm)),
        }
    }
}

/// Runs `body` until `arm`'s trigger holds, then parks and ends it as `arm` says.
async fn gated(mut body: LaunchBody, arm: Arm) {
    let Arm {
        trigger,
        end,
        reached,
        go,
        done,
    } = arm;
    let finished = std::future::poll_fn(|cx| {
        if trigger() {
            return Poll::Ready(false);
        }
        body.as_mut().poll(cx).map(|()| true)
    })
    .await;
    if finished {
        return;
    }
    let _ = reached.send(());
    let _ = tokio::time::timeout(BOUND, go).await;
    match end {
        End::Panic => panic!("{STEP_PANIC}"),
        End::Leak => {
            std::mem::forget(body);
            let _ = done.send(());
        }
    }
}

/// The test's side of an armed step. Dropping it gives the go.
pub struct Step {
    reached: oneshot::Receiver<()>,
    go: Option<oneshot::Sender<()>>,
    done: oneshot::Receiver<()>,
}

impl Step {
    /// Waits until the task parks at its step; panics after the bound.
    pub async fn reached(&mut self) {
        let got = tokio::time::timeout(BOUND, &mut self.reached).await;
        assert!(
            matches!(got, Ok(Ok(()))),
            "the launch task never reached its step"
        );
    }

    /// Lets the parked task end.
    pub fn go(&mut self) {
        if let Some(go) = self.go.take() {
            let _ = go.send(());
        }
    }

    /// Waits until a leaked task has ended (its body forgotten); panics after the bound.
    pub async fn leaked(&mut self) {
        let got = tokio::time::timeout(BOUND, &mut self.done).await;
        assert!(matches!(got, Ok(Ok(()))), "the leaked task never ended");
    }
}

/// The marker [`step_podman`] touches once an armed step's real command has finished.
fn marker(at: &Path) -> PathBuf {
    at.join("reached")
}

/// Seconds an armed step of [`step_podman`] holds after touching the marker: far longer than
/// the spawner takes to see the marker and end the task.
const HOLD_AFTER_MARK: u32 = 2;

/// What `launch.rs` asks `inspect` for to confirm a started container runs.
const RUNNING_FORMAT: &str = "{{.State.Running}} {{.State.Pid}}";

/// A podman whose role steps can be armed ([`armed`]): `create` (the role's container, never
/// its mount-link probe: `--name sp-ws-…`, `sp-h-…` or `sp-infer-…`), `start`, and `running` (the
/// `inspect` that confirms a started container runs as the checked pid, the last podman
/// command before the handle is built). An armed step runs the real command, then touches the
/// marker and holds ([`HOLD_AFTER_MARK`]) before it exits with the real command's status, so the
/// task cannot see the step end before the trigger holds. One-shot: the arm is taken by a rename.
pub fn step_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\n\
             step=none\n\
             if [ \"$3\" = start ]; then step=start; fi\n\
             if [ \"$1\" = inspect ] && [ \"$3\" = '{RUNNING_FORMAT}' ]; then step=running; fi\n\
             case \" $* \" in *' create '*' --name sp-ws-'*|*' create '*' --name sp-h-'*|\
             *' create '*' --name sp-infer-'*) step=create;; esac\n\
             if mv '{at}/arm-'\"$step\" '{at}/taken' 2>/dev/null; then\n\
             '{real}' \"$@\"; rc=$?\n\
             touch '{at}/reached'\n\
             sleep {HOLD_AFTER_MARK}\n\
             exit $rc\n\
             fi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// Arms `step` (`create`, `start` or `running`) of [`step_podman`] at `at`, and returns the
/// trigger that holds once it has run.
pub fn armed(at: &Path, step: &str) -> impl Fn() -> bool + Send + Sync + 'static {
    let _ = std::fs::remove_file(marker(at));
    std::fs::write(at.join(format!("arm-{step}")), b"").unwrap();
    let reached = marker(at);
    move || reached.exists()
}

/// A spawner for a fixture's launcher, shared with the test that arms it.
pub fn steps() -> Arc<Steps> {
    Arc::new(Steps::default())
}
