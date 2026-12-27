//! Panics in background tasks. Each session has a [`CrashReporter`] that its
//! tasks (the `agent.sock` and `llm.sock` accept loops and their connections, the accept loop of
//! `net.sock` and its clients' thread, the output channel of a harness, the relay of an engine's
//! streamed reply, the disk watchdog) report a panic through; the session registry owns the
//! receiving end and answers a crash with `session.crash`, then a normal teardown with
//! `session.stop reason "crash"`. The daemon's own tasks (`control.sock`, the observers of an
//! instance and of a harness, the thread of an instance's `infer.sock`) have a daemon-wide reporter:
//! a panic there stops every session and `sallyd` exits non-zero. The connections of `net.sock` and
//! of `infer.sock` report to neither (TODO(#49)).
//!
//! A task that is aborted (a stopping session, a dropped handle) is not a crash.
//!
//! A panic message can quote data the sandbox sent (std's own panics and `expect` on an error
//! do), so it is never cut before the logs mask it: it is held whole up to
//! [`MAX_HELD`] bytes or withheld whole; `session.crash` declares it and the writer masks it
//! before its cut at [`MAX_PAYLOAD`]; the oplog masks it before its own cap.

use std::any::Any;
use std::pin::Pin;
use std::task::{Context, Poll};

use sally_core::audit::NewEntry;
use sally_core::text::Style;
use serde_json::json;
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinError};

/// Largest panic message a `session.crash` entry shows, cut by the writer once masked.
pub const MAX_PAYLOAD: usize = 1024;
/// Largest panic message held: a longer one is withheld whole, never cut (a cut before the mask
/// could split a form). Above every sink's cut, so the sinks cut what they show.
pub const MAX_HELD: usize = 64 * 1024;
const _: () = assert!(MAX_HELD >= crate::oplog::MAX_VALUE && MAX_HELD >= MAX_PAYLOAD);
/// How `session.crash` shows the payload: cut at [`MAX_PAYLOAD`] on a character boundary, `…`
/// after a cut, unescaped (the writer's JSON escapes it, six bytes for a control byte, so an
/// entry can pass the args cap; the writer then cuts the payload lower to fit).
pub const PAYLOAD_STYLE: Style = Style::Plain { max: MAX_PAYLOAD };

/// One panicked task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    /// Which task (`agent.sock`, `watchdog`, …).
    pub task: &'static str,
    /// The panic message: raw, whole, at most [`MAX_HELD`] bytes, never cut here (see
    /// [`payload`]); escape it before showing it.
    pub payload: String,
}

/// The sending half, cloned into every task of one session (or of the daemon).
#[derive(Debug, Clone)]
pub struct CrashReporter {
    tx: mpsc::UnboundedSender<Crash>,
}

/// The receiving half, held by whoever answers the crash.
pub type CrashReceiver = mpsc::UnboundedReceiver<Crash>;

impl CrashReporter {
    /// A reporter and its receiver.
    #[must_use]
    pub fn channel() -> (Self, CrashReceiver) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self { tx }, rx)
    }

    /// Reports `e` for `task` when it is a panic; a cancelled task is not reported. Never blocks;
    /// a receiver that is gone (the session already ended) drops the report.
    pub fn joined(&self, task: &'static str, e: JoinError) {
        if let Ok(panic) = e.try_into_panic() {
            self.panicked(task, panic.as_ref());
        }
    }

    /// Reports the `panic` of `task`, a thread of its own whose panic was caught there. Never
    /// blocks, on any thread; dropped as in [`Self::joined`].
    pub fn panicked(&self, task: &'static str, panic: &(dyn Any + Send)) {
        let _ = self.tx.send(Crash {
            task,
            payload: payload(panic),
        });
    }

    /// Spawns `fut` as `task`; a panic in it is reported. The handle aborts it (no report).
    pub fn spawn<F>(&self, task: &'static str, fut: F) -> AbortHandle
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.spawn_then(task, fut, |_| ())
    }

    /// [`Self::spawn`], followed by `then` with what `fut` gave (`None`: it panicked, or was
    /// aborted). A panic is reported before `then` runs, so whoever waits for something `then`
    /// lets go finds the report there: a session's stop waits for its operations and then writes
    /// `session.crash` before `session.stop` (RT-AG-15). What `fut` itself holds is let go
    /// while it unwinds, before the report. Nobody would report a panic of `then` itself, so it
    /// only lets go and hands on.
    pub fn spawn_then<T, F>(
        &self,
        task: &'static str,
        fut: F,
        then: impl FnOnce(Option<T>) + Send + 'static,
    ) -> AbortHandle
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        let inner = tokio::spawn(fut);
        let abort = inner.abort_handle();
        let me = self.clone();
        tokio::spawn(async move {
            // The report first, then what waits for the end.
            let out = inner.await.map_err(|e| me.joined(task, e)).ok();
            then(out);
        });
        abort
    }

    /// [`Self::spawn_then`] as a value to await: what `fut` gives, or `None` once its panic is
    /// reported (or when the runtime shuts down). `fut` starts with this call, not with the first
    /// poll, and runs to its end though nobody awaits it; its panic is reported then too. `held`
    /// (an operation, a turn) is let go after that report and before the value is given.
    pub fn run<T, F, H>(
        &self,
        task: &'static str,
        held: H,
        fut: F,
    ) -> impl Future<Output = Option<T>> + Send + use<T, F, H>
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
        H: Send + 'static,
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.spawn_then(task, fut, move |out| {
            drop(held);
            let _ = tx.send(out);
        });
        async move { rx.await.ok().flatten() }
    }

    /// [`Self::spawn`], owned by the [`Owned`] it returns: `fut` runs as `task`, so a panic in it
    /// is reported at once, whether or not anyone is still awaiting it. For a task another set or
    /// handle owns and aborts (a connection's calls, a socket's accept loop), whose join result
    /// that owner could drop unread.
    pub fn owned<F>(&self, task: &'static str, fut: F) -> Owned
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (done, ended) = tokio::sync::oneshot::channel::<()>();
        let task = self.spawn_then(task, fut, move |_| drop(done));
        Owned { task, ended }
    }
}

/// A task that goes with this value ([`CrashReporter::owned`]). Awaited, it ends when the task
/// ends, and after a panic only once that is reported ([`CrashReporter::spawn_then`]). Dropped,
/// polled or not, it aborts the task (no report, unless what the task held panics as it goes).
#[derive(Debug)]
#[must_use = "dropping it aborts the task"]
pub struct Owned {
    task: AbortHandle,
    /// Closed once the task has ended and its panic, if any, is reported.
    ended: tokio::sync::oneshot::Receiver<()>,
}

impl Future for Owned {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.ended).poll(cx).map(drop)
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The text of a panic payload (`&str` or `String`; anything else is named as such): whole up
/// to [`MAX_HELD`] bytes, and past it a literal naming its size, never a cut.
#[must_use]
pub fn payload(p: &(dyn Any + Send)) -> String {
    let text = p
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| p.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-text panic payload");
    if text.len() <= MAX_HELD {
        text.to_owned()
    } else {
        format!("panic payload of {} bytes withheld", text.len())
    }
}

/// What a log says of a task that panicked when it was joined: its message is
/// only in the oplog's panic line, held whole by [`payload`] and masked there.
pub const JOIN_PANICKED: &str = "the task panicked (its message is in the oplog's panic line)";
/// What a log says of a task that was cancelled when it was joined.
pub const JOIN_CANCELLED: &str = "the task was cancelled";

/// A failed join as a log shows it: a daemon-chosen literal, never tokio's text, which quotes
/// the panic message escaped (`{:?}`) where no mask after it can match.
#[must_use]
pub fn join_text(e: &JoinError) -> &'static str {
    if e.is_panic() {
        JOIN_PANICKED
    } else {
        JOIN_CANCELLED
    }
}

/// `e` as the `session.crash` of `c`: the task and the reason as args, the payload declared in
/// [`PAYLOAD_STYLE`], so the writer masks it whole before it cuts it.
#[must_use]
pub fn crash_entry(e: NewEntry, c: &Crash) -> NewEntry {
    e.args(json!({"task": c.task, "reason": "panic"})).text(
        "payload",
        c.payload.as_str(),
        PAYLOAD_STYLE,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A payload is held whole up to [`MAX_HELD`] bytes and withheld whole
    /// past it, never cut: the sinks mask it before they cut it.
    #[test]
    fn payloads_are_text_held_whole_or_withheld_whole() {
        assert_eq!(payload(&"boom"), "boom");
        assert_eq!(payload(&String::from("bang")), "bang");
        assert_eq!(payload(&42_u32), "non-text panic payload");
        let exact = "z".repeat(MAX_HELD);
        assert_eq!(payload(&exact), exact);
        let wide = "é".repeat(MAX_HELD / 2);
        assert_eq!(payload(&wide), wide);
        let over = "z".repeat(MAX_HELD + 1);
        let withheld = payload(&over);
        assert_eq!(
            withheld,
            format!("panic payload of {} bytes withheld", MAX_HELD + 1)
        );
        assert!(!withheld.contains('z'));
    }

    const FORM: &str = "q\"u\\o\x01te-secret-value-0123456789";

    fn redactor() -> sally_core::audit::Redactor {
        sally_core::audit::Redactor::new([("Y", FORM)])
    }

    /// No 8-byte run of `FORM` raw or in any escape a sink writes.
    fn assert_no_run(shown: &str) {
        let spellings = [
            FORM.to_owned(),
            sally_core::text::escape_quoted_capped(FORM.as_bytes(), usize::MAX),
            sally_core::text::escape(FORM.as_bytes()),
        ];
        for s in &spellings {
            for w in s.as_bytes().windows(8) {
                let w = std::str::from_utf8(w).unwrap();
                assert!(!shown.contains(w), "{w:?} in ...{:?}", tail(shown));
            }
        }
    }

    fn tail(s: &str) -> &str {
        s.get(s.len().saturating_sub(80)..).unwrap_or(s)
    }

    fn crash(text: &str) -> Crash {
        Crash {
            task: "watchdog",
            payload: payload(&text.to_owned()),
        }
    }

    /// The `session.crash` payload as the writer resolves it with `FORM` registered.
    fn audited(c: &Crash) -> String {
        let e = sally_core::audit::NewEntry::new(sally_core::audit::Actor::Sallyd, "session.crash");
        let v = crash_entry(e, c).resolved(&redactor());
        assert_eq!(v["task"], "watchdog");
        assert_eq!(v["reason"], "panic");
        v["payload"]
            .as_str()
            .expect("the payload is logged")
            .to_owned()
    }

    /// The payload as an oplog line shows it, with `FORM` registered.
    fn oplogged(c: &Crash) -> String {
        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let log = crate::oplog::Oplog::new(buf.clone());
        log.set_redactor(std::sync::Arc::new(redactor()));
        log.error("test", "task panicked", &[("payload", &c.payload)]);
        assert!(log.flush(Duration::from_secs(10)));
        String::from_utf8_lossy(&buf.0.lock().unwrap()).into_owned()
    }

    /// A form straddling the audit entry's 1024-byte cut and one
    /// straddling the oplog's 4096-byte cap are masked whole before the cut, and a payload of
    /// [`MAX_HELD`] bytes of forms leaves no remnant in either sink. Control: the old cut at
    /// 1024 bytes in `payload()`.
    #[test]
    fn a_payloads_forms_are_masked_before_either_sink_cuts_it() {
        let audit = crash(&format!("{}{FORM} tail", "p".repeat(MAX_PAYLOAD - 12)));
        let shown = audited(&audit);
        assert!(shown.contains("[REDACTED:Y]"), "{}", tail(&shown));
        assert_no_run(&shown);
        let line = oplogged(&crash(&format!("{}{FORM} tail", "p".repeat(4096 - 30))));
        assert!(line.contains("[REDACTED:Y]"), "{}", tail(&line));
        assert_no_run(&line);
        let full = FORM.repeat(MAX_HELD / FORM.len());
        let held = crash(&full);
        assert_eq!(held.payload, full, "held whole at the stated max");
        for shown in [audited(&held), oplogged(&held)] {
            assert!(shown.contains("[REDACTED:Y]"));
            assert_no_run(&shown);
        }
    }

    #[tokio::test]
    async fn a_panicking_task_is_reported_with_its_name() {
        let (r, mut rx) = CrashReporter::channel();
        r.spawn("watchdog", async { panic!("disk on fire") });
        let c = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            c,
            Crash {
                task: "watchdog",
                payload: "disk on fire".into()
            }
        );
    }

    /// A thread that caught its own panic reports it as a task's is.
    #[tokio::test]
    async fn a_threads_caught_panic_is_reported() {
        let (r, mut rx) = CrashReporter::channel();
        let thread = std::thread::spawn(move || {
            let panic = std::panic::catch_unwind(|| panic!("no disk")).unwrap_err();
            r.panicked("watchdog", panic.as_ref());
        });
        let c = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((c.task, c.payload.as_str()), ("watchdog", "no disk"));
        thread.join().unwrap();
    }

    #[tokio::test]
    async fn an_aborted_or_finished_task_is_not_a_crash() {
        let (r, mut rx) = CrashReporter::channel();
        let h = r.spawn("watchdog", std::future::pending());
        h.abort();
        r.spawn("other", async {});
        drop(r);
        // Every sender is gone once both watchers end, with nothing sent.
        let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap();
        assert_eq!(got, None);
    }

    /// An owned task's panic is reported while its owner is not being polled (a set that would
    /// drop the join result unread), and the owner then ends. Control: a finished owned task
    /// ends its owner and reports nothing.
    #[tokio::test]
    async fn an_owned_tasks_panic_is_reported_whoever_awaits_it() {
        let (r, mut rx) = CrashReporter::channel();
        let ended = r.owned("agent.call", async {});
        tokio::time::timeout(Duration::from_secs(5), ended)
            .await
            .expect("control: the owner ends with its task");
        let owner = r.owned("agent.call", async { panic!("owned") });
        let c = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            c,
            Crash {
                task: "agent.call",
                payload: "owned".into()
            }
        );
        tokio::time::timeout(Duration::from_secs(5), owner)
            .await
            .expect("the owner ends once its task panicked");
    }

    /// Whoever waits for a task's end, by its owner, by its value or by what its follow-up lets
    /// go, finds the task's panic reported: a session's stop waits so and then looks. The waiter
    /// looks in the very poll that its wait ends in, and all of them are parked before the panic,
    /// so on this one-thread runtime a report made in a later poll than the end would always be
    /// missed. (The order inside the follow-up's own poll is the next test's.)
    #[tokio::test]
    async fn a_panic_is_reported_before_the_tasks_end_is_seen() {
        for way in ["owned", "run", "held", "spawn_then"] {
            let (r, mut rx) = CrashReporter::channel();
            let (open, gate) = tokio::sync::oneshot::channel::<()>();
            let fut = async move {
                let _ = gate.await;
                panic!("{way}");
            };
            let (held, freed) = tokio::sync::oneshot::channel::<()>();
            let ended: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = match way {
                "owned" => Box::pin(r.owned("t", fut)),
                "run" => {
                    let run = r.run("t", (), fut);
                    Box::pin(async move { assert_eq!(run.await, None) })
                }
                "held" => {
                    drop(r.run("t", held, fut));
                    Box::pin(async move { assert!(freed.await.is_err()) })
                }
                _ => {
                    r.spawn_then("t", fut, move |out: Option<()>| {
                        assert_eq!(out, None);
                        drop(held);
                    });
                    Box::pin(async move { assert!(freed.await.is_err()) })
                }
            };
            let looked = tokio::spawn(async move {
                ended.await;
                rx.try_recv()
            });
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            open.send(()).unwrap();
            let c = tokio::time::timeout(Duration::from_secs(5), looked).await;
            let c = c.unwrap().unwrap().expect("reported before the end");
            assert_eq!((c.task, c.payload.as_str()), ("t", way));
        }
    }

    /// The report is there at the moment anything held is let go: what is held looks for it as it
    /// is dropped, so no thread could see the end first. An aborted task's follow-up runs too,
    /// with nothing reported.
    #[tokio::test]
    async fn a_report_is_made_before_anything_held_is_let_go() {
        type Seen = Result<Crash, mpsc::error::TryRecvError>;
        struct Looks(CrashReceiver, Option<tokio::sync::oneshot::Sender<Seen>>);
        impl Drop for Looks {
            fn drop(&mut self) {
                let seen = self.0.try_recv();
                let _ = self.1.take().unwrap().send(seen);
            }
        }
        for way in ["run", "spawn_then", "aborted"] {
            let (r, rx) = CrashReporter::channel();
            let (tx, seen) = tokio::sync::oneshot::channel();
            let held = Looks(rx, Some(tx));
            let fut = async move {
                assert_eq!(way, "aborted", "{way}");
                std::future::pending::<()>().await;
            };
            if way == "run" {
                drop(r.run("t", held, fut));
            } else {
                let task = r.spawn_then("t", fut, move |out| {
                    assert_eq!(out, None);
                    drop(held);
                });
                if way == "aborted" {
                    task.abort();
                }
            }
            let seen = tokio::time::timeout(Duration::from_secs(5), seen).await;
            match seen.unwrap().unwrap() {
                Ok(c) => assert!(c.payload.contains(way), "{way}: {}", c.payload),
                Err(_) => assert_eq!(way, "aborted", "let go before the report"),
            }
        }
    }

    /// What a task holds is let go before its caller has the value, so a caller that goes on at
    /// once finds the slot free. What is held polls the caller's future as it is dropped.
    #[tokio::test]
    async fn what_is_held_is_let_go_before_the_value_is_given() {
        type Caller = std::pin::Pin<Box<dyn Future<Output = Option<u8>> + Send>>;
        type Shared = std::sync::Arc<std::sync::Mutex<Option<Caller>>>;
        struct Polls(Shared, Option<tokio::sync::oneshot::Sender<bool>>);
        impl Drop for Polls {
            fn drop(&mut self) {
                let mut caller = self.0.lock().unwrap();
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                let early = caller.as_mut().unwrap().as_mut().poll(&mut cx).is_ready();
                let _ = self.1.take().unwrap().send(early);
            }
        }
        let (r, _crashes) = CrashReporter::channel();
        let caller = Shared::default();
        let (tx, early) = tokio::sync::oneshot::channel();
        let held = Polls(caller.clone(), Some(tx));
        // Its task runs only once this one waits.
        *caller.lock().unwrap() = Some(Box::pin(r.run("t", held, async { 7 })));
        let early = tokio::time::timeout(Duration::from_secs(5), early).await;
        assert!(!early.unwrap().unwrap(), "the value came first");
        let caller = caller.lock().unwrap().take().unwrap();
        assert_eq!(caller.await, Some(7));
    }

    /// The value of a task that ends reaches its follow-up and its caller, and a task whose
    /// caller went away runs to its end.
    #[tokio::test]
    async fn a_tasks_value_is_handed_on_and_a_gone_caller_stops_nothing() {
        let (r, mut rx) = CrashReporter::channel();
        assert_eq!(r.run("t", (), async { 7 }).await, Some(7));
        let (tx, ran) = tokio::sync::oneshot::channel();
        drop(r.run("t", (), async move { tx.send(8) }));
        let ran = tokio::time::timeout(Duration::from_secs(5), ran).await;
        assert_eq!(ran.unwrap(), Ok(8));
        assert!(rx.try_recv().is_err(), "nothing panicked");
    }

    /// Dropping an owner, polled or not, aborts its task: it ends unfinished and is no crash.
    #[tokio::test]
    async fn dropping_an_owner_aborts_its_task_without_a_report() {
        let (r, mut rx) = CrashReporter::channel();
        for polled in [false, true] {
            let (tx, gone) = tokio::sync::oneshot::channel::<()>();
            let mut owner = Box::pin(r.owned("agent.call", async move {
                let _held = tx;
                std::future::pending::<()>().await;
            }));
            if polled {
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), &mut owner)
                        .await
                        .is_err()
                );
            }
            drop(owner);
            tokio::time::timeout(Duration::from_secs(5), gone)
                .await
                .unwrap_or_else(|_| panic!("the task was not aborted (polled: {polled})"))
                .unwrap_err();
        }
        drop(r);
        let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap();
        assert_eq!(got, None);
    }

    #[tokio::test]
    async fn a_report_after_the_receiver_is_gone_is_dropped() {
        let (r, rx) = CrashReporter::channel();
        drop(rx);
        let h = tokio::spawn(async { panic!("late") });
        r.joined("agent.sock", h.await.unwrap_err());
    }

    /// A failed join says only which way it failed. tokio's own text quotes the
    /// panic message escaped (`{:?}`), which no mask after it can match.
    #[tokio::test]
    async fn a_failed_join_is_a_literal_with_no_byte_of_the_message() {
        let message = "sp-q\"u\\o\u{1}te-vvvvvvvvvvvv";
        let h = tokio::task::spawn_blocking(move || panic!("{message}"));
        let e = h.await.unwrap_err();
        assert!(e.to_string().contains("sp-q\\\"u"), "tokio's text: {e}");
        assert_eq!(join_text(&e), JOIN_PANICKED);
        let h = tokio::spawn(std::future::pending::<()>());
        h.abort();
        assert_eq!(join_text(&h.await.unwrap_err()), JOIN_CANCELLED);
        assert_ne!(JOIN_PANICKED, JOIN_CANCELLED);
    }
}
