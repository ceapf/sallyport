//! The `shell` tool's runner: `podman exec` in the workspace container (maintainer's Task 11
//! decision 3; #24, #62). Container-only: its tests are the `rt_` tests.
//!
//! 1. Take the session's exec gate (the disk watchdog holds it while the container is frozen),
//!    snapshot the container's processes, start `podman exec` (null stdin, piped and drained
//!    output, killed on drop).
//! 2. Find the started process ([`procs::started`]): a candidate still in its parent's session
//!    is crun's intermediate before its `setsid` and is passed over; one that is the same process
//!    a poll later is taken, with a pidfd; release the gate. A running exec is in the container's
//!    cgroup and freezes with it, so the watchdog can measure while it runs. A command that ends
//!    before it is seen is named by the one new session it left ([`procs::new_session`], gate
//!    still held). Not found within [`START_LIMIT`] while the client still runs: kill the client
//!    and what it may have started, `killed: start-timeout`.
//! 3. Wait for the client up to the time limit; past it, kill the call ([`procs::kill_set`],
//!    repeated until a snapshot finds none) and report `killed: timeout`. After a normal exit
//!    what the command left behind in its session is killed too: one reply per call.
//!    The session's stop is watched at the gate, during the search and
//!    during the wait: it takes the same awaited kill as a timeout, `killed: session-stop`,
//!    finished before the call's `tool.result`.
//! 4. Dropped at any await (session teardown): the client is killed (`kill_on_drop`), the
//!    started process is sent `SIGKILL` through its pidfd at once, and the call's session is
//!    killed off the runtime; the output readers are aborted. The container's removal ends the
//!    rest.
//!
//! The same runner serves an attached command (`sessions.attach`): `-i`
//! with a stdin pipe that takes each `sessions.input` in order, no time limit of its own, and
//! output escaped per stream (`StreamEscaper`) into a bounded queue, a full queue pausing the
//! reads. The connection's end is watched with the session's stop at the gate, during the
//! search and during the wait, and takes the same awaited kill (`killed: disconnect`; a stop
//! goes first when both hold). A kill stops the reading at once, so a client that does not
//! read never delays it; after an exit the pipes are read to their end or to [`DRAIN_LIMIT`] of
//! idleness.
//!
//! Killing the `podman exec` client alone leaves the command running in the container (probed,
//! `docs/dev/PROBE_NOTES.md`), hence the pidfds. A process is named by its pid and start time,
//! both read through one `/proc/<pid>` directory fd, and a signal goes only through a pidfd
//! opened for a process seen in the container's pid namespace and re-checked after the open.
//!
//! The session's tool mounts are taken from the launch here too ([`session_mounts`]): a
//! [`Running`] only comes from a launch, so this one expression is container-only as well.

use std::os::unix::process::ExitStatusExt as _;
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::fd::OwnedFd;
use rustix::fs::{Mode, OFlags};
use rustix::process::{Pid, PidfdFlags, Signal};
use sally_core::manifest::ValidatedManifest;
use sally_proto::Stream;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::sync::watch;

use super::Mount;
use super::ops::{Ops, SESSION_STOP};
use super::pipe::{Counts, DRAIN_LIMIT, ended, stream, within, write_input};
use super::procs::{self, Call, Snapshot, Stat};
use super::shell::{
    AttachIo, Captured, Output, Ran, Runner, START_LIMIT, Status, Stdin, Streamer, TIME_LIMIT,
    exec_argv,
};
use crate::daemon::crash::CrashReporter;
use crate::sandbox::{Podman, Running};

/// The session's mounts as the tools reach them, from its launch: the container init's view and
/// the launcher's free-space floor (`tools::mounts`). The session registry and the container
/// tests' fixture both build the tools' mounts with this, so the floor the tools hold writes to
/// is the launch's.
#[must_use]
pub fn session_mounts(v: &ValidatedManifest, running: &Running) -> Vec<Mount> {
    super::mounts(v, &running.init_dir(), running.disk_floor())
}

/// Pause between snapshots while looking for the started process.
const POLL: Duration = Duration::from_millis(10);
/// Scan-and-kill rounds before a kill gives up (teardown ends whatever is left), and the pause
/// between them, so killed processes can leave `/proc`.
const KILL_ROUNDS: usize = 20;
const KILL_PAUSE: Duration = Duration::from_millis(2);
/// How long the client gets to exit once its command was killed.
const REAP_LIMIT: Duration = Duration::from_secs(10);

/// `podman exec` into one session's workspace container.
#[derive(Debug, Clone)]
pub struct PodmanExec {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    podman: Podman,
    container: String,
    init_dir: Arc<OwnedFd>,
    gate: Arc<tokio::sync::Mutex<()>>,
    time_limit: Duration,
    /// The session's operations: their stop kills a running call (`killed: session-stop`).
    ops: Ops,
    /// The session's reporter: a dropped call's kill runs as one of its tasks (`tool`).
    crash: CrashReporter,
}

impl PodmanExec {
    /// The runner for `running`'s container, through hermetic `podman`, with [`TIME_LIMIT`]; the
    /// stop of `ops` kills what it runs, and a panic in a dropped call's kill is reported to
    /// `crash`, the session's reporter.
    #[must_use]
    pub fn new(podman: Podman, running: &Running, ops: Ops, crash: CrashReporter) -> Self {
        Self::with(podman, running, TIME_LIMIT, ops, crash)
    }

    /// The same runner with another time limit per command.
    #[must_use]
    pub fn time_limit(self, limit: Duration) -> Self {
        let i = &self.inner;
        Self {
            inner: Arc::new(Inner {
                podman: i.podman.clone(),
                container: i.container.clone(),
                init_dir: Arc::clone(&i.init_dir),
                gate: Arc::clone(&i.gate),
                time_limit: limit,
                ops: i.ops.clone(),
                crash: i.crash.clone(),
            }),
        }
    }

    fn with(
        podman: Podman,
        running: &Running,
        time_limit: Duration,
        ops: Ops,
        crash: CrashReporter,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                podman,
                container: running.container().to_owned(),
                init_dir: running.init_dir(),
                gate: running.exec_gate(),
                time_limit,
                ops,
                crash,
            }),
        }
    }
}

impl Inner {
    /// The container's pid namespace link (`pid:[…]`), through the init's directory fd.
    fn ns(&self) -> Option<std::ffi::CString> {
        rustix::fs::readlinkat(&*self.init_dir, "ns/pid", Vec::new()).ok()
    }

    /// The container's processes now (blocking).
    fn snapshot(&self) -> Option<Snapshot> {
        let ns = self.ns()?;
        let mut procs = Vec::new();
        for e in std::fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
                continue;
            };
            if let Some(s) = stat_in(pid, Some(&ns)) {
                procs.push(s);
            }
        }
        Some(Snapshot { procs })
    }

    fn init(&self) -> Option<Stat> {
        read_stat(&self.init_dir)
    }

    /// A pidfd for `p`, if it still is `p` in the container after the open.
    fn pidfd(&self, p: Stat) -> Option<OwnedFd> {
        let fd = rustix::process::pidfd_open(Pid::from_raw(p.pid)?, PidfdFlags::empty()).ok()?;
        self.still(p).then_some(fd)
    }

    /// Whether `p` is still that process in the container.
    fn still(&self, p: Stat) -> bool {
        self.ns().and_then(|ns| stat_in(p.pid, Some(&ns))) == Some(p)
    }

    /// Whether `p` is crun's intermediate before its `setsid`: still in its parent's session.
    fn before_setsid(p: Stat) -> bool {
        stat_in(p.ppid, None).is_some_and(|parent| parent.session == p.session)
    }

    /// Kills `call` until a snapshot finds none of it (bounded rounds).
    fn kill_call(&self, call: Call) {
        let Some(init) = self.init() else {
            return;
        };
        for _ in 0..KILL_ROUNDS {
            let Some(now) = self.snapshot() else {
                return;
            };
            let set = procs::kill_set(&now, call, init);
            if set.is_empty() {
                return;
            }
            for pid in set {
                if let Some(fd) = now.get(pid).and_then(|p| self.pidfd(p)) {
                    let _ = rustix::process::pidfd_send_signal(&fd, Signal::KILL);
                }
            }
            std::thread::sleep(KILL_PAUSE);
        }
    }

    /// The session of a call never seen, from what it left since `before` (gate held).
    fn quick_session(&self, before: &Snapshot) -> Option<Call> {
        let session = procs::new_session(before, &self.snapshot()?, self.init()?)?;
        Some(Call { top: None, session })
    }
}

/// `/proc/<pid>/stat`, and its pid namespace link checked against `ns` when given, both read
/// through one `/proc/<pid>` directory fd.
fn stat_in(pid: i32, ns: Option<&std::ffi::CStr>) -> Option<Stat> {
    let dir = sally_core::fd::open(
        format!("/proc/{pid}").as_str(),
        OFlags::PATH | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .ok()?;
    if let Some(ns) = ns {
        let link = rustix::fs::readlinkat(&dir, "ns/pid", Vec::new()).ok()?;
        if link.as_c_str() != ns {
            return None;
        }
    }
    read_stat(&dir).filter(|s| s.pid == pid)
}

/// The `stat` file in a `/proc/<pid>` directory, bounded.
fn read_stat(dir: &OwnedFd) -> Option<Stat> {
    let fd = sally_core::fd::openat(dir, "stat", OFlags::RDONLY, Mode::empty()).ok()?;
    let mut text = Vec::new();
    let cap = u64::try_from(procs::MAX_STAT)
        .unwrap_or(0)
        .saturating_add(1);
    std::io::Read::read_to_end(
        &mut std::io::Read::take(std::fs::File::from(fd), cap),
        &mut text,
    )
    .ok()?;
    procs::parse_stat(&text)
}

/// Starts a dropped call's kill of its session ([`Inner::kill_call`]) off the runtime.
type SessionKill = Box<dyn FnOnce() -> tokio::task::JoinHandle<()> + Send>;

/// What a dropped call kills: the started process at once through its pidfd, and the call's
/// session off the runtime, as a task of the session's reporter (RT-AG-15).
struct KillOnDrop {
    pidfd: Option<OwnedFd>,
    session: Option<SessionKill>,
    crash: CrashReporter,
}

impl KillOnDrop {
    /// Nothing to kill yet; a kill's panic goes to `crash`.
    fn armed_by(crash: CrashReporter) -> Self {
        Self {
            pidfd: None,
            session: None,
            crash,
        }
    }

    /// From now on a drop kills `call`'s session (`None`: no session to kill).
    fn kills(&mut self, inner: &Arc<Inner>, call: Option<Call>) {
        self.session = call.map(|c| {
            let inner = Arc::clone(inner);
            off_the_runtime(move || inner.kill_call(c))
        });
    }
}

/// `kill` as a [`SessionKill`]: started, it runs on the blocking pool.
fn off_the_runtime(kill: impl FnOnce() + Send + 'static) -> SessionKill {
    Box::new(move || tokio::task::spawn_blocking(kill))
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(fd) = self.pidfd.take() {
            let _ = rustix::process::pidfd_send_signal(&fd, Signal::KILL);
        }
        // Without a runtime (it is shutting down) nothing can run the kill; the container's
        // removal ends the rest.
        if let (Some(kill), Ok(_)) = (self.session.take(), tokio::runtime::Handle::try_current()) {
            // Handed to the blocking pool here, so that it does not wait for a task to be polled.
            hand_over(&self.crash, kill);
        }
    }
}

/// Starts a dropped call's kill with `start`. A panic in the kill, or in `start` itself (tokio's
/// when the host refuses the blocking pool a thread), continues in a task that the session's
/// reporter reports as `tool`, the run section's name (RT-AG-15). Neither leaves the drop: one may
/// run while its call's panic unwinds, and a second panic there would end `sallyd`.
fn hand_over(crash: &CrashReporter, start: impl FnOnce() -> tokio::task::JoinHandle<()>) {
    let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(start));
    crash.spawn("tool", async move {
        match started {
            Ok(killed) => {
                let _ = super::joined(killed.await);
            }
            Err(panic) => std::panic::resume_unwind(panic),
        }
    });
}

/// Aborts a pipe's task when dropped.
struct Reader(tokio::task::JoinHandle<()>);

impl Reader {
    /// Ends the task now: a panic it has ended in continues here, and one still running is
    /// aborted.
    async fn end(mut self) {
        if self.0.is_finished() {
            let _ = super::joined((&mut self.0).await);
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Runner for PodmanExec {
    async fn run(&self, argv: &[String], cwd: &str) -> Output {
        let stdout = Arc::new(Mutex::new(Captured::default()));
        let stderr = Arc::new(Mutex::new(Captured::default()));
        let io = Io::Capture {
            stdout: Arc::clone(&stdout),
            stderr: Arc::clone(&stderr),
        };
        let (status, _) = self.run_io(argv, cwd, io).await;
        Output {
            status,
            stdout: take(&stdout),
            stderr: take(&stderr),
        }
    }
}

impl Streamer for PodmanExec {
    async fn attach(&self, argv: &[String], cwd: &str, io: AttachIo) -> Ran {
        let (status, n) = self.run_io(argv, cwd, Io::Attach(io)).await;
        Ran {
            status,
            stdin: n.stdin.load(Ordering::Relaxed),
            stdout: n.stdout.load(Ordering::Relaxed),
            stderr: n.stderr.load(Ordering::Relaxed),
        }
    }
}

/// What a run reads and writes: the shell tool's capture, or an attached command's ends.
enum Io {
    Capture {
        stdout: Arc<Mutex<Captured>>,
        stderr: Arc<Mutex<Captured>>,
    },
    Attach(AttachIo),
}

/// The pipe tasks of one run.
struct Pipes {
    readers: [Option<Reader>; 2],
    writer: Option<Reader>,
    /// Attach only: set once the client exited (the drain's idle bound starts) and once reading
    /// must stop (a stop or a disconnect).
    exited: Option<watch::Sender<bool>>,
    halt: Option<watch::Sender<bool>>,
}

impl PodmanExec {
    /// The one runner of the shell tool and of an attached command.
    async fn run_io(&self, argv: &[String], cwd: &str, io: Io) -> (Status, Arc<Counts>) {
        let me = &self.inner;
        let counts = Arc::new(Counts::default());
        let (stdin, limit, disconnect) = match &io {
            Io::Capture { .. } => (Stdin::Null, Some(me.time_limit), None),
            Io::Attach(a) => (Stdin::Piped, None, Some(a.disconnect.clone())),
        };
        let out = |status| (status, Arc::clone(&counts));
        let gate = tokio::select! {
            biased;
            // Nothing started yet: nothing to kill.
            why = ended(&me.ops, disconnect.clone()) => return out(Status::Killed(why)),
            g = Arc::clone(&me.gate).lock_owned() => g,
        };
        // Closed (the stop has begun): nothing new starts, as for a write.
        if me.ops.is_closed() {
            return out(Status::Killed(SESSION_STOP));
        }
        let Some(Some(before)) = blocking(me, |i| i.snapshot()).await else {
            return out(Status::Failed(
                "cannot list the container's processes".into(),
            ));
        };
        let spawned = me
            .podman
            .command()
            .args(exec_argv(&me.container, cwd, argv, stdin))
            .stdin(match stdin {
                Stdin::Null => Stdio::null(),
                Stdin::Piped => Stdio::piped(),
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => return out(Status::Failed(format!("podman exec: {e}"))),
        };
        let pipes = pipes(&mut child, io, &counts);
        let mut guard = KillOnDrop::armed_by(me.crash.clone());
        let found = tokio::select! {
            biased;
            why = ended(&me.ops, disconnect.clone()) => Err(Some(why)),
            f = self.find_started(&before, &mut child) => match f {
                Found::Lost => Err(None),
                f => Ok(f),
            },
        };
        let call = match found {
            Ok(Found::Started(call, fd)) => {
                guard.pidfd = Some(fd);
                Some(call)
            }
            Ok(Found::Exited(call)) => call,
            lost @ (Ok(Found::Lost) | Err(_)) => {
                let _ = child.kill().await;
                // Whatever the dead client may still have started is new since `before`.
                let call = blocking(me, move |i| i.quick_session(&before))
                    .await
                    .flatten();
                drop(gate);
                kill(me, call).await;
                let why = lost.err().flatten().unwrap_or("start-timeout");
                pipes.abandon().await;
                return out(Status::Killed(why));
            }
        };
        drop(gate);
        guard.kills(me, call);
        let status = tokio::select! {
            biased;
            // The same awaited kill as a timeout, finished before `tool.result`; a
            // stop goes before a disconnect, both before the limit.
            why = ended(&me.ops, disconnect.clone()) => Status::Killed(why),
            r = within(limit, child.wait()) => match r {
                Ok(Ok(s)) => Status::Exited(
                    s.code()
                        .or_else(|| s.signal().map(|n| 128 + n))
                        .unwrap_or(-1),
                ),
                Ok(Err(e)) => Status::Failed(format!("podman exec: {e}")),
                Err(_) => Status::Killed("timeout"),
            },
        };
        if matches!(status, Status::Killed(_)) {
            // A blocked output queue never delays the kill; queued chunks may still go.
            pipes.halt();
        }
        // Also after a normal exit: what the command left running ends with the call. Its top
        // has exited then, so only its session is followed (its pid could be another's now).
        let left = match status {
            Status::Killed(_) => call,
            Status::Exited(_) | Status::Failed(_) => call.map(|c| Call { top: None, ..c }),
        };
        kill(me, left).await;
        guard.session = None;
        if matches!(status, Status::Killed(_))
            && tokio::time::timeout(REAP_LIMIT, child.wait())
                .await
                .is_err()
        {
            let _ = child.kill().await;
        }
        // The guard's pidfd fires here on every path (ESRCH once the process is gone is
        // harmless; a pidfd never reaches a reused pid).
        drop(guard);
        pipes.drain(&me.ops, disconnect).await;
        out(status)
    }
}

/// Starts the tasks on the child's pipes for `io`.
fn pipes(child: &mut tokio::process::Child, io: Io, counts: &Arc<Counts>) -> Pipes {
    let (out, err) = (child.stdout.take(), child.stderr.take());
    match io {
        Io::Capture { stdout, stderr } => Pipes {
            readers: [
                out.map(|r| Reader(drain(r, stdout))),
                err.map(|r| Reader(drain(r, stderr))),
            ],
            writer: None,
            exited: None,
            halt: None,
        },
        Io::Attach(a) => {
            let (exited, halt) = (watch::Sender::new(false), watch::Sender::new(false));
            let marks = || (halt.subscribe(), exited.subscribe());
            let readers = [
                out.map(|r| {
                    let tx = a.output.clone();
                    let c = Arc::clone(counts);
                    Reader(tokio::spawn(stream(r, Stream::Stdout, tx, marks(), c)))
                }),
                err.map(|r| {
                    let tx = a.output.clone();
                    let c = Arc::clone(counts);
                    Reader(tokio::spawn(stream(r, Stream::Stderr, tx, marks(), c)))
                }),
            ];
            let writer = child
                .stdin
                .take()
                .map(|w| Reader(tokio::spawn(write_input(w, a.input, Arc::clone(counts)))));
            Pipes {
                readers,
                writer,
                exited: Some(exited),
                halt: Some(halt),
            }
        }
    }
}

impl Pipes {
    /// Stops the reading of the pipes (attach).
    fn halt(&self) {
        if let Some(h) = &self.halt {
            h.send_replace(true);
        }
    }

    /// Ends the pipe tasks of a command whose start was not seen: none is waited for. A panic one
    /// of them has already ended in continues here, as in [`Self::drain`].
    async fn abandon(self) {
        let Self {
            readers, writer, ..
        } = self;
        for task in readers.into_iter().flatten().chain(writer) {
            task.end().await;
        }
    }

    /// Ends the pipe tasks once the client exited. Each of the shell tool's readers gets
    /// [`DRAIN_LIMIT`]; an attached command's end at the end of their pipes, at [`DRAIN_LIMIT`]
    /// of a pipe's idleness, or at a stop or disconnect; time waiting for room in the output
    /// queue does not count. The input writer ends with the run: one still writing is aborted,
    /// and an input it has not written is dropped unanswered, which its connection tells as
    /// `input-closed`. A panic in one of them continues here, in the call's own task (RT-AG-15),
    /// so the writer's is told when the command ends: output that stopped at a panic is never
    /// answered as if it were whole.
    async fn drain(self, ops: &Ops, disconnect: Option<watch::Receiver<bool>>) {
        let Self {
            readers,
            writer,
            exited,
            halt,
        } = self;
        if let Some(w) = writer {
            w.end().await;
        }
        let Some(exited) = exited else {
            for r in readers.into_iter().flatten() {
                // A process outside the call's reach may still hold the pipe: keep what was read.
                let mut r = r;
                if let Ok(end) = tokio::time::timeout(DRAIN_LIMIT, &mut r.0).await {
                    let _ = super::joined(end);
                }
            }
            return;
        };
        exited.send_replace(true);
        let all = async {
            for r in readers.into_iter().flatten() {
                let mut r = r;
                let _ = super::joined((&mut r.0).await);
            }
        };
        tokio::pin!(all);
        tokio::select! {
            biased;
            () = &mut all => return,
            _ = ended(ops, disconnect) => {}
        }
        if let Some(h) = &halt {
            h.send_replace(true);
        }
        all.await;
    }
}

/// What the search for the started process found.
enum Found {
    /// The started process, with a pidfd.
    Started(Call, OwnedFd),
    /// The client ended first; the call's session if it could be told.
    Exited(Option<Call>),
    /// Nothing found within [`START_LIMIT`].
    Lost,
}

impl PodmanExec {
    async fn find_started(&self, before: &Snapshot, child: &mut tokio::process::Child) -> Found {
        let me = &self.inner;
        let deadline = tokio::time::Instant::now() + START_LIMIT;
        loop {
            let then = before.clone();
            let hit = blocking(me, move |i| {
                let now = i.snapshot()?;
                procs::started(&then, &now)
                    .into_iter()
                    .find(|c| !Inner::before_setsid(*c))
            })
            .await
            .flatten();
            if let Some(top) = hit {
                // A process can still be on its way out: take it if it is the same process a
                // poll later, and open its pidfd then.
                tokio::time::sleep(POLL).await;
                if let Some(Some(fd)) = blocking(me, move |i| i.pidfd(top)).await {
                    let call = Call {
                        top: Some(top.pid),
                        session: top.session,
                    };
                    return Found::Started(call, fd);
                }
            }
            if matches!(child.try_wait(), Ok(Some(_))) {
                // Too quick to be seen: its session, from what it left (gate held).
                let then = before.clone();
                let call = blocking(me, move |i| i.quick_session(&then))
                    .await
                    .flatten();
                return Found::Exited(call);
            }
            if tokio::time::Instant::now() >= deadline {
                return Found::Lost;
            }
            tokio::time::sleep(POLL).await;
        }
    }
}

/// Runs `f` on the runner's shared state off the runtime; `None` when cancelled. A panic in it
/// continues in the calling task (`super::joined`, RT-AG-15), which runs on the
/// session's crash reporter: a session crash, not a silent `None`. Generic over the shared
/// state only so a unit test can run it without a container; production passes [`Inner`].
async fn blocking<S: Send + Sync + 'static, T: Send + 'static>(
    inner: &Arc<S>,
    f: impl FnOnce(&S) -> T + Send + 'static,
) -> Option<T> {
    let i = Arc::clone(inner);
    super::joined(tokio::task::spawn_blocking(move || f(&i)).await)
}

/// [`Inner::kill_call`] off the runtime, for a call whose session is known.
async fn kill(inner: &Arc<Inner>, call: Option<Call>) {
    if let Some(call) = call {
        let _ = blocking(inner, move |i| i.kill_call(call)).await;
    }
}

fn take(c: &Arc<Mutex<Captured>>) -> Captured {
    std::mem::take(&mut *c.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
}

/// Reads `r` to its end into `into` (capped there).
fn drain(
    mut r: impl AsyncRead + Unpin + Send + 'static,
    into: Arc<Mutex<Captured>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => into
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(buf.get(..n).unwrap_or_default()),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::blocking;

    /// RT-AG-15 (a panic is a `session.crash`): a panic in the shell runner's blocking section
    /// continues in the calling task. Inside a run section's task (`tool`) it is reported as a
    /// crash with its payload and the task gives no result; it is never a silent `None`.
    /// Control first: a section that returns answers.
    #[tokio::test]
    async fn a_panic_in_the_shell_runners_blocking_section_is_a_crash() {
        let shared = Arc::new(3_u8);
        assert_eq!(blocking(&shared, |n| *n + 1).await, Some(4), "control");
        let (crash, mut crashes) = crate::daemon::crash::CrashReporter::channel();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crash.spawn("tool", async move {
            let r = blocking(&shared, |_| -> u8 { panic!("the runner panics") }).await;
            let _ = tx.send(r);
        });
        let c = tokio::time::timeout(Duration::from_secs(5), crashes.recv())
            .await
            .expect("a crash report within 5 s")
            .expect("the reporter is alive");
        assert_eq!(c.task, "tool");
        assert!(c.payload.contains("the runner panics"), "{}", c.payload);
        assert!(rx.await.is_err(), "the panicked section gave a result");
    }

    /// A panic in a task that reads a command's output or writes its input continues in the task
    /// that ends them, for the shell tool and for an attached command. Control first: tasks that
    /// ended without one are joined and nothing panics.
    #[tokio::test]
    async fn a_panic_in_a_pipes_task_reaches_the_call() {
        for attached in [false, true] {
            for broken in [None, Some("reader"), Some("writer")] {
                let task = |name| {
                    let h = tokio::spawn(async move {
                        assert!(broken != Some(name), "the {name} panics");
                    });
                    super::Reader(h)
                };
                let (reader, writer) = (task("reader"), task("writer"));
                while !(reader.0.is_finished() && writer.0.is_finished()) {
                    tokio::task::yield_now().await;
                }
                let pipes = super::Pipes {
                    readers: [Some(reader), None],
                    writer: Some(writer),
                    exited: attached.then(|| super::watch::Sender::new(false)),
                    halt: None,
                };
                let end = tokio::spawn(async move { pipes.drain(&super::Ops::new(), None).await });
                let end = tokio::time::timeout(Duration::from_secs(5), end)
                    .await
                    .expect("the drain ends within 5 s");
                let panicked = end.is_err_and(|e| e.is_panic());
                assert_eq!(
                    panicked,
                    broken.is_some(),
                    "{broken:?}, attached: {attached}"
                );
            }
        }
    }

    /// A command whose start was not seen: a pipe's task that has already panicked is not lost,
    /// and one that still runs is aborted, not waited for. Control first: with no panic the
    /// call goes on to its answer.
    #[tokio::test]
    async fn an_abandoned_commands_pipes_tell_a_panic_and_wait_for_nothing() {
        for broken in [None, Some("reader"), Some("writer")] {
            let (held, gone) = tokio::sync::oneshot::channel::<()>();
            let running = super::Reader(tokio::spawn(async move {
                let _held = held;
                std::future::pending::<()>().await;
            }));
            let task = |name| {
                super::Reader(tokio::spawn(async move {
                    assert!(broken != Some(name), "the {name} panics");
                }))
            };
            let (reader, writer) = (task("reader"), task("writer"));
            while !(reader.0.is_finished() && writer.0.is_finished()) {
                tokio::task::yield_now().await;
            }
            let pipes = super::Pipes {
                readers: [Some(running), Some(reader)],
                writer: Some(writer),
                exited: None,
                halt: None,
            };
            let end = tokio::time::timeout(Duration::from_secs(5), tokio::spawn(pipes.abandon()));
            let end = end.await.expect("nothing is waited for");
            assert_eq!(end.is_err_and(|e| e.is_panic()), broken.is_some());
            let aborted = tokio::time::timeout(Duration::from_secs(5), gone).await;
            assert!(aborted.expect("aborted within 5 s").is_err());
        }
    }

    /// A dropped call's kill is handed to the blocking pool by the drop itself: it runs though
    /// this one-thread runtime polls no task afterwards.
    #[tokio::test]
    async fn a_dropped_calls_kill_needs_no_task_to_be_polled() {
        let (crash, _crashes) = crate::daemon::crash::CrashReporter::channel();
        let (ran, done) = std::sync::mpsc::channel();
        let mut guard = super::KillOnDrop::armed_by(crash);
        guard.session = Some(super::off_the_runtime(move || {
            let _ = ran.send(());
        }));
        drop(guard);
        // Blocks the runtime's only thread on purpose: nothing is awaited.
        done.recv_timeout(Duration::from_secs(5))
            .expect("the kill ran while no task was polled");
    }

    /// The host refuses the kill its thread (tokio panics then) while the call's own panic
    /// unwinds: the second panic stays inside the drop, where it would end the process, and both
    /// are reported.
    #[tokio::test]
    async fn a_kill_that_cannot_start_while_its_call_panics_is_reported() {
        let (crash, mut crashes) = crate::daemon::crash::CrashReporter::channel();
        let mut guard = super::KillOnDrop::armed_by(crash.clone());
        guard.session = Some(Box::new(|| panic!("no thread for the kill")));
        crash.spawn("tool", async move {
            let _guard = guard;
            panic!("the call panics");
        });
        let mut told = Vec::new();
        for _ in 0..2 {
            let c = tokio::time::timeout(Duration::from_secs(5), crashes.recv());
            let c = c.await.expect("a report within 5 s").expect("a report");
            assert_eq!(c.task, "tool");
            told.push(c.payload);
        }
        told.sort();
        assert_eq!(told, ["no thread for the kill", "the call panics"]);
    }

    /// A dropped call's kill of its session runs off the runtime, its end watched by a task of
    /// the session's reporter: a panic in it is reported as `tool`. Control first: a kill that
    /// returns runs, on another thread than this runtime's one, and reports nothing.
    #[tokio::test]
    async fn a_panic_in_a_dropped_calls_kill_is_a_crash() {
        let (crash, mut crashes) = crate::daemon::crash::CrashReporter::channel();
        let (ran, done) = tokio::sync::oneshot::channel();
        let mut guard = super::KillOnDrop::armed_by(crash.clone());
        guard.session = Some(super::off_the_runtime(move || {
            let _ = ran.send(std::thread::current().id());
        }));
        drop(guard);
        let thread = tokio::time::timeout(Duration::from_secs(5), done)
            .await
            .expect("control: the kill ran within 5 s")
            .expect("control: the kill ran");
        assert_ne!(thread, std::thread::current().id(), "off the runtime");
        let mut guard = super::KillOnDrop::armed_by(crash);
        guard.session = Some(super::off_the_runtime(|| panic!("the kill panics")));
        drop(guard);
        let c = tokio::time::timeout(Duration::from_secs(5), crashes.recv())
            .await
            .expect("a crash report within 5 s")
            .expect("the reporter is alive");
        assert_eq!(c.task, "tool");
        assert_eq!(c.payload, "the kill panics");
        assert!(
            crashes.try_recv().is_err(),
            "the control's kill was reported"
        );
    }
}
