//! The relay: fixed buffers, bounded connections, no interpretation of the bytes.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::args::{ListenSpec, is_listen_ip};
use crate::end::{Cause, Ender, is_no_thread, no_thread};

/// Copy buffer per direction, fixed at 16 KiB; changing it changes per-connection memory.
/// Together with the kernel socket buffers this is all the data a connection can hold: a stalled
/// peer stops the other side rather than growing memory.
pub const BUF_BYTES: usize = 16 * 1024;
/// Default cap on live connections across all listeners. Each costs two threads (its relay and
/// its copy toward the server), and the process has one accept loop per listener, `main`, the
/// logger and the watchdog besides: 2 × 16 + [`MAX_LISTENERS`](crate::args::MAX_LISTENERS) (4) +
/// 3 = 39 threads, within half the harness's fixed `pids` limit of 128 (`HARNESS_PIDS` in
/// `sallyd`'s `sandbox/argv.rs`). That is the steady state: a slot comes back just before its
/// relay thread ends, so while finished ones exit the count can briefly reach about
/// 3 × 16 + 4 + 3 = 55 (a slot reused quickly can add a few more, and the last line on the way
/// out one), still within 64. A workspace's `runtime.pids` may be as
/// low as 16, which this default does not fit: there the relay must be given a smaller
/// `--max-connections`. A thread a connection needs that cannot start ends the relay
/// ([`serve`]), so until then a workspace at its `pids` limit ends on its next connection
/// instead of losing that one. TODO(#421): `sallyd` derives it from `runtime.pids` and
/// `network.max_connections`.
pub const MAX_CONNECTIONS: usize = 16;
/// Default time a connection may linger, with its server side finished, waiting for the client
/// to close. Pooled HTTP clients leave such sockets open; without a bound each would hold a slot
/// forever. It runs from the server-to-client direction's end, or from a failed write toward a
/// server that stopped reading (`sallyd` only does that by closing), whatever the client does
/// after that write: a response stream still flowing is cut only in that second case, a linger
/// after the server stopped reading. It also bounds each write call toward the client (#155): a
/// call no byte of which is accepted within a linger fails, so a client that stops reading is
/// cut. A client is cut only when a whole call passes with no room freed: what counts is room in
/// the kernel's send queue, not the client's read calls, and reads too small to reopen its
/// receive window count only when they add up (trickle readers are out of scope).
pub const LINGER: Duration = Duration::from_secs(30);
/// The longest linger [`Limiter::with_linger`] keeps: one day. Longer values are clamped, so a
/// deadline a linger from now always exists.
pub const MAX_LINGER: Duration = Duration::from_secs(24 * 60 * 60);
/// Stack for a copy thread: it only holds [`BUF_BYTES`] and a few locals. Must exceed
/// [`BUF_BYTES`] plus headroom: on musl (the shipped static binary), std raises a small stack
/// only to about 2 KiB, so a copy thread would overflow. The assertion below holds it there.
const THREAD_STACK_BYTES: usize = 128 * 1024;
const _: () = assert!(THREAD_STACK_BYTES >= BUF_BYTES + 64 * 1024);
/// Pause after a failed `accept` (descriptor exhaustion), so the loop does not spin.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
/// Transient accept failures in a row a listener survives; one more stops it, and with it the
/// relay ([`serve`]). With [`ACCEPT_BACKOFF`] after each, about 5 s of failing accepts.
pub const ACCEPT_RETRIES: u32 = 100;
/// At most one diagnostic line per this interval, process-wide.
const LOG_INTERVAL: Duration = Duration::from_secs(5);
/// Diagnostic lines the logger thread may hold unwritten; a line due while they are all
/// waiting (stderr stopped draining) is dropped.
pub const LOG_QUEUE: usize = 4;
/// How long a connect to the server's socket may stay pending before the relay ends (#313).
/// A connect to a Unix socket waits only while the listener's queue is full. The relay's own
/// connections cannot fill it: at most [`MAX_CONNECTIONS_LIMIT`](crate::args::MAX_CONNECTIONS_LIMIT)
/// (1 024) live at once, against a queue as long as the host's `somaxconn` (4 096 by default),
/// which std's `listen` asks for. So a stalled connect means `sallyd` stopped accepting, or
/// something else in the sandbox flooded the socket; either way the relay is of no more use.
/// Tests shorten it through [`Limiter::with_bounds`]; nothing in the environment or the argv
/// changes it.
///
/// The [`watchdog`] counts checks, not time: a connect ends the relay once it is still pending
/// more than [`CONNECT_CHECKS`] checks after the check it began under, so a real stall ends it
/// between the bound and the bound plus one check (5 to 6 s), never before the bound. A frozen
/// sandbox stops the checks but not the clock the checks sleep on, so each freeze, however long,
/// adds at most one check: a healthy relay would end only if a freeze came before nearly every
/// check of its connect's wait. `sallyd`, the only thing in the product that freezes a sandbox,
/// pauses again only after its unpause has returned. Such an exit is a refusal to serve.
pub const CONNECT_BOUND: Duration = Duration::from_secs(5);

/// The checks a connect may stay pending through after the check it began under; at the next
/// one the [`watchdog`] ends the relay. One check is a fifth of the bound ([`check_every`]).
pub const CONNECT_CHECKS: u32 = 5;

/// How often the [`watchdog`] checks: the connect bound over [`CONNECT_CHECKS`], at least 1 ms
/// (a zero bound then ends a stalled connect after about 6 ms, never in a busy loop).
fn check_every(connect_bound: Duration) -> Duration {
    (connect_bound / CONNECT_CHECKS).max(Duration::from_millis(1))
}

/// Starts the one logger thread of a process: it writes each line sent on the returned channel
/// to `out` (see [`write_lines`]). The channel holds at most [`LOG_QUEUE`] lines.
///
/// # Errors
/// The thread could not be started.
pub fn logger<W: Write + Send + 'static>(out: W) -> io::Result<SyncSender<String>> {
    let (tx, rx) = mpsc::sync_channel(LOG_QUEUE);
    thread::Builder::new()
        .name("log".into())
        .stack_size(THREAD_STACK_BYTES)
        .spawn(move || write_lines(&rx, out))?;
    Ok(tx)
}

/// The logger's loop: writes each line received to `out` until every sender is gone. A failed
/// write is ignored and the loop goes on: a closed stderr must not stop the shim.
fn write_lines<W: Write>(lines: &Receiver<String>, mut out: W) {
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
}

/// Writes `line` to `out` on a thread of its own and waits at most `wait` for it: for the line
/// written just before the process exits. `true` if the line was written in time. A line that
/// cannot be written in time, or whose thread cannot start, is lost; the caller's exit is not.
///
/// No direct write stands in when the thread cannot start (at the sandbox's `pids` limit):
/// stderr is a blocking descriptor, so any write to a pipe that stopped draining blocks for ever
/// (in stdio mode too, where no logger runs), and in listen mode the logger may also hold
/// stderr's lock in such a write. A direct write could keep a relay that has to exit alive
/// (`relay_stall`'s `a_stalled_connect_ends_the_relay_while_its_stderr_is_stalled_too`). So an
/// end at which no further thread can start writes no line (the crate docs' third exception).
pub fn say_last<W: Write + Send + 'static>(mut out: W, line: String, wait: Duration) -> bool {
    let (done, written) = mpsc::channel();
    let writer = thread::Builder::new()
        .name("last-line".into())
        .stack_size(THREAD_STACK_BYTES)
        .spawn(move || {
            if writeln!(out, "{line}").is_ok() {
                let _ = done.send(());
            }
        });
    writer.is_ok() && written.recv_timeout(wait).is_ok()
}

/// The connection budget and diagnostics shared by every listener of one process.
#[derive(Debug)]
pub struct Limiter {
    live: AtomicUsize,
    max: usize,
    linger: Duration,
    last_log: Mutex<Option<Instant>>,
    log: SyncSender<String>,
    connect_bound: Duration,
    /// For each connect to the server's socket still pending, by its number: the [`watchdog`]
    /// check it began under, and when.
    pending: Mutex<BTreeMap<u64, (u64, Instant)>>,
    next_connect: AtomicU64,
    /// The [`watchdog`] checks made so far.
    checks: AtomicU64,
    /// How a thread a connection needs that cannot start ends the relay ([`Limiter::end_with`]).
    ender: OnceLock<Ender>,
}

impl Limiter {
    /// A limiter allowing `max` live connections, with the default [`LINGER`]; diagnostics go to
    /// `log` (from [`logger`]).
    #[must_use]
    pub fn new(max: usize, log: SyncSender<String>) -> Arc<Self> {
        Self::with_linger(max, LINGER, log)
    }

    /// A limiter with an explicit linger time, clamped to [`MAX_LINGER`], and the default
    /// [`CONNECT_BOUND`].
    #[must_use]
    pub fn with_linger(max: usize, linger: Duration, log: SyncSender<String>) -> Arc<Self> {
        Self::with_bounds(max, linger, CONNECT_BOUND, log)
    }

    /// A limiter with an explicit linger, clamped to [`MAX_LINGER`], and connect bound. The bound
    /// covers every connect made through the limiter, the listen modes', those of `run` to its
    /// output socket and stdio mode's alike;
    /// the [`watchdog`] checks every fifth of it, at least every 1 ms (so a zero bound ends a
    /// stalled connect after about 6 ms).
    #[must_use]
    pub fn with_bounds(
        max: usize,
        linger: Duration,
        connect_bound: Duration,
        log: SyncSender<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            live: AtomicUsize::new(0),
            max,
            linger: linger.min(MAX_LINGER),
            last_log: Mutex::new(None),
            log,
            connect_bound,
            pending: Mutex::new(BTreeMap::new()),
            next_connect: AtomicU64::new(0),
            checks: AtomicU64::new(0),
            ender: OnceLock::new(),
        })
    }

    /// Makes a thread a connection needs that cannot start end the relay through `ender`
    /// ([`Cause::NoThread`]). Set once; a later call changes nothing. Without it (library tests)
    /// such a connection is dropped and noted.
    pub fn end_with(&self, ender: Ender) {
        let _ = self.ender.set(ender);
    }

    /// A thread a connection needed could not start: the relay ends ([`Limiter::end_with`]).
    fn no_thread(&self) {
        match self.ender.get() {
            Some(ender) => ender.end(Cause::NoThread),
            None => self.note("cannot start a thread; dropping a connection"),
        }
    }

    /// Connects to `socket`, recorded as pending meanwhile with the [`watchdog`] check it began
    /// under, so the watchdog sees a connect that waits. A poisoned lock is used as it is: the
    /// map is whole after any panic (each critical section is one insert or one remove), and
    /// skipping the record would hide a stalled connect from the watchdog.
    ///
    /// # Errors
    /// The connect's.
    pub fn connect(&self, socket: &Path) -> io::Result<UnixStream> {
        let id = self.next_connect.fetch_add(1, Ordering::SeqCst);
        {
            // Under the lock the checks are counted under too ([`Limiter::next_check`]), so no
            // check falls between reading the count and the record: a connect is never aged by
            // a check that came before it began.
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let check = self.checks.load(Ordering::SeqCst);
            pending.insert(id, (check, Instant::now()));
        }
        let connected = UnixStream::connect(socket);
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        connected
    }

    /// The oldest connect still pending: the check it began under, and when.
    fn oldest(&self) -> Option<(u64, Instant)> {
        let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending.values().min().copied()
    }

    /// Check number `check` (counted from 1) at `now`: the wait of the oldest pending connect
    /// once it is still pending more than [`CONNECT_CHECKS`] checks after the check it began
    /// under. Counting checks rather than reading the clock, a freeze (which stops the checks
    /// too) ages a connect by one check at most, however long it lasts. Any connect that really
    /// waits is reported, however many others finish meanwhile: the oldest began first.
    fn overdue(&self, check: u64, now: Instant) -> Option<Duration> {
        let (began, at) = self.oldest()?;
        (check.saturating_sub(began) > u64::from(CONNECT_CHECKS))
            .then(|| now.saturating_duration_since(at))
    }

    /// Counts one more [`watchdog`] check and returns its number (from 1), under the lock
    /// [`Limiter::connect`] records under.
    fn next_check(&self) -> u64 {
        let _pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        self.checks.fetch_add(1, Ordering::SeqCst).saturating_add(1)
    }

    /// Takes a slot, or `None` if the budget is spent. The slot is released on drop.
    fn admit(self: &Arc<Self>) -> Option<Slot> {
        if self.live.fetch_add(1, Ordering::SeqCst) >= self.max {
            self.live.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Slot(Arc::clone(self)))
    }

    /// Hands a diagnostic line to the logger thread, at most one per [`LOG_INTERVAL`]. Never
    /// blocks and never writes: the calling thread (an accept loop, or a connection that owns a
    /// slot) only offers the line, and a line the full queue cannot take is dropped. So a stderr
    /// that stops draining delays no accept and holds no slot; a client must not be able to stop
    /// or kill the shim by provoking diagnostics.
    fn note(&self, msg: &str) {
        let due = {
            let Ok(mut last) = self.last_log.lock() else {
                return;
            };
            let due = last.is_none_or(|t| t.elapsed() >= LOG_INTERVAL);
            if due {
                *last = Some(Instant::now());
            }
            due
        };
        if due {
            let _ = self.log.try_send(format!("sally-shim: {msg}"));
        }
    }
}

/// Starts the one watchdog thread of a process (#313). Every fifth of the connect bound
/// ([`check_every`]) it counts a check and looks at the connects to the server's socket still
/// pending; once one is still pending more than [`CONNECT_CHECKS`] checks after the check it
/// began under (so it has waited between the bound and the bound plus one check), it calls
/// `on_stall` with that wait and ends. The binary's `on_stall` ends the relay with the reserved
/// status ([`crate::end`]): nothing is left behind, because the process is gone.
///
/// # Errors
/// The thread could not be started.
pub fn watchdog<F: FnOnce(Duration) + Send + 'static>(
    limiter: &Arc<Limiter>,
    on_stall: F,
) -> io::Result<()> {
    let lim = Arc::clone(limiter);
    let tick = check_every(lim.connect_bound);
    thread::Builder::new()
        .name("watchdog".into())
        .stack_size(THREAD_STACK_BYTES)
        .spawn(move || {
            let waited = loop {
                thread::sleep(tick);
                if let Some(waited) = lim.overdue(lim.next_check(), Instant::now()) {
                    break waited;
                }
            };
            on_stall(waited);
        })?;
    Ok(())
}

/// Takes the next connection from `accept`, retrying a transient failure after `backoff` (which
/// notes and pauses) at most `retries` times in a row; the next transient failure, or any other,
/// is returned. A success starts the count again, since each call counts its own failures.
///
/// # Errors
/// The failure that stopped the retries.
pub fn accept_next<T>(
    mut accept: impl FnMut() -> io::Result<T>,
    retries: u32,
    mut backoff: impl FnMut(),
) -> io::Result<T> {
    let mut failed: u32 = 0;
    loop {
        match accept() {
            Ok(conn) => return Ok(conn),
            Err(e) if is_transient(&e) && failed < retries => {
                failed = failed.saturating_add(1);
                backoff();
            }
            Err(e) => return Err(e),
        }
    }
}

/// A connection slot; releasing it is the drop.
struct Slot(Arc<Limiter>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Binds the TCP listener for `spec`. Refuses anything outside IPv4 loopback (127/8), again (the
/// argument parser already does): inside the sandbox there is no network, but the shim must
/// never be the thing that listens beyond localhost.
///
/// # Errors
/// `InvalidInput` for an address outside 127/8; otherwise the bind error.
pub fn bind(spec: &ListenSpec) -> io::Result<TcpListener> {
    // RT-NET-10 (shim clause): rt_net_10_bind_refuses_anything_outside_ipv4_loopback.
    if !is_listen_ip(spec.addr.ip()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "listen address must be IPv4 loopback (127/8)",
        ));
    }
    TcpListener::bind(spec.addr)
}

/// Accepts connections on `listener` until it fails, relaying each to a fresh connection to
/// `socket`. Connections beyond the limiter's budget are closed at once. A transient accept
/// failure is retried after [`ACCEPT_BACKOFF`], at most [`ACCEPT_RETRIES`] times in a row
/// ([`accept_next`]). A connection whose thread cannot start ends the loop with
/// [`no_thread`](crate::end::no_thread): a thread that cannot be spawned is fatal, never a
/// dropped connection; so is one a connection's copy needs ([`Limiter::end_with`]).
///
/// # Errors
/// The accept failure that stopped the loop, or a thread that could not start.
pub fn serve(listener: TcpListener, socket: &Path, limiter: &Arc<Limiter>) -> io::Result<()> {
    loop {
        let tcp = accept_next(
            || listener.accept().map(|(tcp, _)| tcp),
            ACCEPT_RETRIES,
            || {
                limiter.note("accept failed; backing off");
                thread::sleep(ACCEPT_BACKOFF);
            },
        )?;
        let Some(slot) = limiter.admit() else {
            limiter.note("connection limit reached; dropping a connection");
            continue; // `tcp` is dropped, closing it
        };
        let path = socket.to_owned();
        let lim = Arc::clone(limiter);
        thread::Builder::new()
            .name("conn".into())
            .stack_size(THREAD_STACK_BYTES)
            .spawn(move || {
                let end = relay_connection(tcp, &path, &lim, &slot, copy_thread);
                after_relay(&lim, end);
            })
            // The closure (the stream and the slot with it) is gone; the slot was released.
            .map_err(|_| no_thread())?;
    }
}

/// How a connection's copy toward the server gets its thread: [`copy_thread`], but for a test of
/// one that cannot start.
type StartCopy = fn(Box<dyn FnOnce() + Send>) -> io::Result<JoinHandle<()>>;

/// Starts a connection's copy toward the server on a thread of its own.
fn copy_thread(copy: Box<dyn FnOnce() + Send>) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("up".into())
        .stack_size(THREAD_STACK_BYTES)
        .spawn(copy)
}

/// What a connection's thread does with its relay's end: a copy thread that could not start
/// ends the relay ([`Limiter::end_with`]); any other failure is noted.
fn after_relay(lim: &Limiter, end: io::Result<()>) {
    match end {
        Err(e) if is_no_thread(&e) => lim.no_thread(),
        Err(e) => lim.note(&format!("relay failed: {e}")),
        Ok(()) => {}
    }
}

fn is_transient(e: &io::Error) -> bool {
    !matches!(
        e.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
    )
}

/// A stream the relay can read, write and shut down through a shared reference, so both
/// directions share one descriptor instead of duplicating it.
trait Half: Send + Sync + 'static {
    fn read_some(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_all_to(&self, buf: &[u8]) -> io::Result<()>;
    fn close(&self, how: Shutdown);
    /// Bounds each later read to `wait` (not zero); a read that times out fails with
    /// `WouldBlock` or `TimedOut`.
    fn read_wait(&self, wait: Duration);
    /// Bounds each later write call to `wait`: a call that gets no byte accepted in that time
    /// fails with `WouldBlock` or `TimedOut`; one that got some returns them when its bound runs
    /// out, and [`Half::write_all_to`] (std's `write_all`) goes on with the rest in a new call
    /// with a fresh bound. A zero `wait` gives the smallest bound the platform keeps, never none.
    ///
    /// # Errors
    /// The error setting the bound; the stream is then not relayed.
    fn write_wait(&self, wait: Duration) -> io::Result<()>;
}

macro_rules! half {
    ($t:ty) => {
        impl Half for $t {
            fn read_some(&self, buf: &mut [u8]) -> io::Result<usize> {
                (&*self).read(buf)
            }
            fn write_all_to(&self, buf: &[u8]) -> io::Result<()> {
                (&*self).write_all(buf)
            }
            fn close(&self, how: Shutdown) {
                let _ = self.shutdown(how);
            }
            fn read_wait(&self, wait: Duration) {
                let _ = self.set_read_timeout(Some(wait));
            }
            fn write_wait(&self, wait: Duration) -> io::Result<()> {
                // std refuses a zero timeout (`None` would be no bound at all).
                self.set_write_timeout(Some(wait.max(Duration::from_nanos(1))))
            }
        }
    };
}
half!(TcpStream);
half!(UnixStream);

/// One TCP connection: connect to the Unix socket, then copy both ways until done, the copy
/// toward the server on the thread that `start` starts ([`copy_thread`] in the binary).
///
/// When the server-to-client direction ends (the server's EOF, a read error, or a failed write
/// to the client), the client gets [`Limiter::linger`] to close its end; after that the
/// connection is torn down both ways so the slot comes back. A client whose send failed because
/// the server stopped reading gets the same linger from that failed write (the discard deadline
/// in [`Direction::ToServer`]), whether it then sends on, half-closes or goes silent; its bytes
/// are discarded meanwhile, and the reply is relayed (#76).
/// Those two tear the connection down at a deadline; a client's read error (it reset) ends both
/// directions at once.
///
/// Writes to the client are bounded too ([`Half::write_wait`]), a linger per write call: a call
/// no byte of which is accepted fails, which ends the server-to-client direction as any failed
/// write does and starts the linger above (#155). So a client that stops reading a reply larger
/// than the buffers gets its slot back two lingers after the first write call toward it that it
/// accepted nothing of (one, if it had half-closed), whether it sends nothing, its sends
/// block because the server stopped reading without closing, or it half-closed. The calls
/// before that one add a linger each: the call that filled the queue returns its partial count
/// only when its linger runs out, and so does each later call that found room the client's
/// kernel made meanwhile; that count is the kernel's, finite because the client's receive
/// buffer is. A client that keeps reading, with pauses under the linger, is not cut by this
/// bound, as long as its reads free room in the send queue (see [`LINGER`]). A client cut this
/// way that reads again gets what was queued for it, then an EOF (a reset instead, if it had
/// sent bytes the relay never read): the reply cut short then ends like a complete one, and only
/// the relayed protocol's framing tells them apart. Writes to the server are not bounded here:
/// `sallyd` keeps its own limits.
///
/// # Errors
/// Failure to bound writes to the client or to connect to `socket`; the copy thread that could
/// not start ([`no_thread`](crate::end::no_thread)); a panicked copy thread.
fn relay_connection(
    tcp: TcpStream,
    socket: &Path,
    limiter: &Arc<Limiter>,
    _slot: &Slot,
    start: StartCopy,
) -> io::Result<()> {
    // Before the connect, so a connection that cannot be bounded never reaches the server.
    tcp.write_wait(limiter.linger)?;
    // Its own Unix connection for every TCP connection. RT-NET-10 (shim clause):
    // rt_net_10_each_tcp_connection_gets_its_own_unix_connection_and_no_crosstalk.
    // A connect still pending past the limiter's bound ends the process (`watchdog`, #313).
    let uds = limiter.connect(socket)?;
    let _ = tcp.set_nodelay(true);
    let (tcp, uds) = (Arc::new(tcp), Arc::new(uds));
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let (down_done_tx, down_done_rx) = mpsc::channel::<()>();
    let cut = Arc::new(AtomicBool::new(false));
    let upstream = {
        let (from, to) = (Arc::clone(&tcp), Arc::clone(&uds));
        let (linger, cut) = (limiter.linger, Arc::clone(&cut));
        let copy = move || {
            let toward = Direction::ToServer {
                linger,
                cut: &cut,
                down_done: &down_done_rx,
            };
            copy_half(&*from, &*to, toward);
            drop(done_tx);
        };
        // Fatal for the relay, told apart from the connect's errors by its type ([`serve`]).
        start(Box::new(copy)).map_err(|_| no_thread())?
    };
    copy_half(&*uds, &*tcp, Direction::ToClient);
    // Wakes a discard waiting on a client that half-closed (see `discard`).
    drop(down_done_tx);
    if matches!(
        done_rx.recv_timeout(limiter.linger),
        Err(RecvTimeoutError::Timeout)
    ) {
        // Set first, so a discard woken by the shutdowns reads no further: a close that finds
        // the client's bytes unread resets it, and a client that had filled its window learns
        // of the cut at once instead of after the kernel's FIN timeout.
        // The socket first, so a copy toward the server cannot pass on what it reads meanwhile.
        cut.store(true, Ordering::SeqCst);
        uds.close(Shutdown::Both);
        tcp.close(Shutdown::Both);
    }
    upstream
        .join()
        .map_err(|_| io::Error::other("copy thread panicked"))
}

/// Which way a [`copy_half`] copies, which decides what it does at a read error or a failed
/// write.
#[derive(Debug, Clone, Copy)]
enum Direction<'a> {
    /// Server to client. A failed write stops reading the server, so the server's next write
    /// fails and it learns the client is gone. No discard: the linger in [`relay_connection`]
    /// starts only after this direction ends, so a discard here would have no bound. A write the
    /// client accepted nothing of for a linger fails too (`WouldBlock` or `TimedOut`, from the
    /// bound [`relay_connection`] sets), and is handled the same way: no retry (#155).
    ToClient,
    /// Client to server. A failed write leaves the client's bytes read and discarded, so a
    /// client still sending is not reset before it reads the reply relayed the other way (#76),
    /// for at most `linger` from that write, or until `cut` (the linger in [`relay_connection`])
    /// is set. The client's EOF does not end that bound: the discard then waits for
    /// `down_done` (the server-to-client direction's end) until the same deadline. A client's
    /// read error (it reset) also shuts the server's read side: the client can read no reply,
    /// and the other direction then ends at once.
    ToServer {
        linger: Duration,
        cut: &'a AtomicBool,
        down_done: &'a Receiver<()>,
    },
}

/// Copies `from` → `to` with a fixed buffer, for one direction. It shuts down the read side of
/// `from` and the write side of `to`; only a client's read error (also the server's read side)
/// and the discard deadline (both ways, as the linger in [`relay_connection`]) shut more.
/// - At EOF it half-closes `to`, so the peer sees the end but can still answer.
/// - At a read error it shuts `from`'s read side and half-closes `to`.
/// - At a failed write it half-closes `to`, then acts as `direction` says.
fn copy_half(from: &dyn Half, to: &dyn Half, direction: Direction<'_>) {
    let mut buf = [0u8; BUF_BYTES];
    loop {
        match from.read_some(&mut buf) {
            Ok(0) => {
                to.close(Shutdown::Write);
                return;
            }
            Ok(n) => match buf.get(..n) {
                Some(chunk) if to.write_all_to(chunk).is_ok() => {}
                _ => break,
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                from.close(Shutdown::Read);
                to.close(Shutdown::Write);
                if let Direction::ToServer { .. } = direction {
                    to.close(Shutdown::Read);
                }
                return;
            }
        }
    }
    to.close(Shutdown::Write);
    match direction {
        Direction::ToClient => from.close(Shutdown::Read),
        Direction::ToServer {
            linger,
            cut,
            down_done,
        } => {
            // Cannot overflow: `Limiter::with_linger` clamps the linger to `MAX_LINGER`.
            let deadline = Instant::now() + linger;
            discard(from, to, &mut buf, deadline, cut, down_done);
        }
    }
}

/// Reads the client (`from`) into `buf` and drops the bytes until `cut` is set or `deadline`
/// passes; at the deadline it shuts both streams both ways, which also wakes the other
/// direction. At the client's EOF it waits, until the same deadline, for `down_done` to
/// disconnect (the reply relayed, or the client gone): a client that half-closed but does not
/// read would otherwise keep the other direction blocked writing to it. A read error shuts
/// `from`'s read side and the server's (`to`) read side.
fn discard(
    from: &dyn Half,
    to: &dyn Half,
    buf: &mut [u8],
    deadline: Instant,
    cut: &AtomicBool,
    down_done: &Receiver<()>,
) {
    loop {
        if cut.load(Ordering::SeqCst) {
            return;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            cut_both(from, to);
            return;
        }
        from.read_wait(left);
        match from.read_some(buf) {
            Ok(0) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if matches!(down_done.recv_timeout(left), Err(RecvTimeoutError::Timeout)) {
                    cut_both(from, to);
                }
                return;
            }
            Ok(_) => {}
            Err(e) if is_wait(&e) => {}
            Err(_) => {
                from.close(Shutdown::Read);
                to.close(Shutdown::Read);
                return;
            }
        }
    }
}

/// Shuts both streams both ways, as the linger in [`relay_connection`] does.
fn cut_both(from: &dyn Half, to: &dyn Half) {
    from.close(Shutdown::Both);
    to.close(Shutdown::Both);
}

/// A read that was interrupted or timed out, to be tried again.
fn is_wait(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Relays `input` → the Unix socket and the socket → `output` (flushing every chunk), until the
/// socket closes. When `input` ends, the socket's write side is closed so the server sees EOF.
/// The connect goes through `limiter` ([`Limiter::connect`]), the same path as the listen
/// modes', so the process's [`watchdog`] bounds it: a stdio relay into a server that stopped
/// accepting ends instead of waiting for ever. A stdio process runs three threads: this one,
/// the stdin feeder and the watchdog (a fourth for the last line on the way out).
///
/// # Errors
/// Failure to connect to `socket`, to start the stdin feeder, or a write error on `output`.
pub fn stdio<R: Read + Send + 'static, W: Write>(
    limiter: &Limiter,
    socket: &Path,
    input: R,
    mut output: W,
) -> io::Result<()> {
    // A connect still pending past the limiter's bound ends the process (`watchdog`, #313).
    let uds = Arc::new(limiter.connect(socket)?);
    let uds_w = Arc::clone(&uds);
    // Detached on purpose: a blocked read on stdin must not keep the process alive once the
    // server has closed.
    thread::Builder::new()
        .name("stdin".into())
        .stack_size(THREAD_STACK_BYTES)
        .spawn(move || feed(input, &*uds_w))?;
    drain(&*uds, &mut output)
}

/// Copies `input` → `to` until EOF or a read error, then half-closes `to` so the server sees EOF.
/// A failed write returns at once: the socket is already broken.
fn feed<R: Read>(mut input: R, to: &dyn Half) {
    let mut buf = [0u8; BUF_BYTES];
    loop {
        match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => match buf.get(..n) {
                Some(chunk) if to.write_all_to(chunk).is_ok() => {}
                _ => return,
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    to.close(Shutdown::Write);
}

/// Copies `from` → `output`, flushing every chunk, until `from` ends.
fn drain<W: Write>(from: &dyn Half, output: &mut W) -> io::Result<()> {
    let mut buf = [0u8; BUF_BYTES];
    loop {
        match from.read_some(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                let Some(chunk) = buf.get(..n) else {
                    return Ok(());
                };
                output.write_all(chunk)?;
                output.flush()?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "relay_tests.rs"]
mod tests;
