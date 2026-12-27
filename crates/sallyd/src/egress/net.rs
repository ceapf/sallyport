//! The real network side of the egress proxy: the system resolver, the TCP dialer, the host's own
//! addresses from `/proc`, the binding of the session's `net.sock` and its accept loop, and the
//! starter the launcher holds. The decisions on a connection live in `server.rs`; this file
//! performs them, and says who becomes one: the slot, the admission rate and the peer's uid, in
//! this order. It never holds a client's stream: the session's own thread does (`thread.rs`). Its
//! tests are the `rt_net_*` rows plus the unit tests below.

use std::io::{self, Read};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener as StdListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustix::fs::{Mode, OFlags};
use sally_core::manifest::{AuditLevel, BuiltinTool, ValidatedManifest};
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::addr::HostNets;
use super::ca::{self, CaError, SessionTls, Validity};
use super::hostaddrs::{self, HostAddrsError, Table};
use super::inject::{Credentials, CredentialsError, SecretSource, Spec};
use super::local::{ClientTls, Connector, LOCAL_QUEUE, Local, ORIGIN, Opened, Reach, host_grants};
use super::policy::Policy;
use super::roots::{BundleFiles, Roots, RootsError};
use super::server::{Dialer, HostAddrs, Interception, Limits, Parts, Proxy, Resolver, until_true};
use super::thread::{self, Caller, Door, Kept};
use crate::daemon::crash::{CrashReporter, Owned};
use crate::oplog::Oplog;
use crate::rpc::rate::Rate;
use crate::sandbox::audit_place::Place;
use crate::sandbox::{AuditSink, Sessions};

/// File name of the egress socket in the workspace socket directory (ARCHITECTURE §3.1).
pub const NET_SOCK: &str = "net.sock";
/// Largest `/proc` file read for the host's addresses; more refuses the connection.
pub const MAX_PROC_BYTES: u64 = 1024 * 1024;
/// Pause after a failed `accept` (EMFILE and the like) before the next one.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
/// How long connections closed over the admission rate are counted before their one
/// `egress.shed` entry is written.
pub const SHED_INTERVAL: Duration = Duration::from_secs(1);
/// How long a stopping listener waits for its connections to write `egress.close`.
pub const STOP_GRACE: Duration = Duration::from_secs(5);
/// How long the stop waits, after [`STOP_GRACE`] or the connections' own end, for the entries that
/// were asked for by then: they wait for their turn at the audit log (`sandbox::audit_place`).
pub const ENTRY_GRACE: Duration = Duration::from_secs(5);
/// How long the stop waits for the thread that has the clients (`thread.rs`), beside the wait of
/// [`ENTRY_GRACE`]: so it adds nothing to the time a stop may take.
pub const THREAD_GRACE: Duration = Duration::from_secs(1);

/// `getaddrinfo` calls in flight at once, across every session. One session may
/// hold at most a quarter of them (`session::lookup::SESSION_LOOKUPS`, through
/// `session_resolver` and `globally_bounded`), so it cannot take every slot for a resolver timeout.
pub const MAX_LOOKUPS: usize = 64;

/// A blocking name lookup of an absolute name and a port.
pub type Lookup = Arc<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

/// Name lookups off the runtime, at most as many at once as `slots` holds. A lookup that finds no
/// free slot fails at once and never queues; a slot stays taken until its blocking call returns,
/// even after the caller gave up. Lookups and audit appends share tokio's blocking pool: stuck
/// lookups take at most `slots` of its threads, so lookups alone never hold the audit log up
/// while the pool is larger than that. The daemon's runtime builder (`daemon::runtime`) sets
/// the pool to `MAX_BLOCKING_THREADS`, which its test
/// `the_blocking_pool_stays_well_above_the_lookup_cap` keeps well above [`MAX_LOOKUPS`]. The
/// appends of a session's proxy hold one thread at a time (`sandbox::audit_place`).
#[derive(Clone)]
pub struct SystemResolver {
    slots: Arc<Semaphore>,
    lookup: Lookup,
}

impl SystemResolver {
    /// A resolver over `lookup`, limited to the permits of `slots`.
    #[must_use]
    pub fn new(slots: Arc<Semaphore>, lookup: Lookup) -> Self {
        Self { slots, lookup }
    }
}

impl Default for SystemResolver {
    /// [`getaddrinfo`] with [`MAX_LOOKUPS`] slots.
    fn default() -> Self {
        Self::new(Arc::new(Semaphore::new(MAX_LOOKUPS)), Arc::new(getaddrinfo))
    }
}

impl std::fmt::Debug for SystemResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemResolver")
            .field("free_slots", &self.slots.available_permits())
            .finish_non_exhaustive()
    }
}

impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let slot = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "every lookup slot is busy"))?;
        let (name, lookup) = (absolute(host), Arc::clone(&self.lookup));
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            lookup(&name, port)
        })
        .await
        .map_err(io::Error::other)?
    }
}

/// The absolute form of a hostname (one trailing dot), so the resolver applies no search list.
/// Authorities never end in a dot (`authority::parse` strips it).
#[must_use]
pub fn absolute(host: &str) -> String {
    format!("{host}.")
}

/// The system resolver (`getaddrinfo` through std), blocking.
///
/// # Errors
/// The resolver's error.
pub fn getaddrinfo(name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok(std::net::ToSocketAddrs::to_socket_addrs(&(name, port))?.collect())
}

/// Plain TCP connects to a pinned address.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpDialer;

impl Dialer for TcpDialer {
    type Stream = TcpStream;
    async fn dial(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let s = TcpStream::connect(addr).await?;
        s.set_nodelay(true)?;
        Ok(s)
    }
}

/// The host's addresses and connected networks from `/proc/net/fib_trie`, `/proc/net/if_inet6`
/// and `/proc/net/ipv6_route`, read together on every connection (addresses and routes change;
/// the files are small).
#[derive(Debug, Clone)]
pub struct ProcHostAddrs {
    fib_trie: PathBuf,
    if_inet6: PathBuf,
    ipv6_route: PathBuf,
}

impl Default for ProcHostAddrs {
    fn default() -> Self {
        Self {
            fib_trie: "/proc/net/fib_trie".into(),
            if_inet6: "/proc/net/if_inet6".into(),
            ipv6_route: "/proc/net/ipv6_route".into(),
        }
    }
}

impl HostAddrs for ProcHostAddrs {
    async fn own(&self) -> Result<HostNets, HostAddrsError> {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.read())
            .await
            .map_err(|_| HostAddrsError::ReaderFailed)?
    }
}

impl ProcHostAddrs {
    fn read(&self) -> Result<HostNets, HostAddrsError> {
        let fib = read_bounded(&self.fib_trie, Table::FibTrie)?;
        let addrs = read_optional(&self.if_inet6, Table::IfInet6)?;
        let routes = read_optional(&self.ipv6_route, Table::Ipv6Route)?;
        let v6 = hostaddrs::Ipv6Tables {
            addrs: addrs.as_deref(),
            routes: routes.as_deref(),
        };
        hostaddrs::parse(&fib, v6)
    }
}

/// [`read_bounded`], with a file that does not exist read as `None` (IPv6 is off).
fn read_optional(path: &Path, table: Table) -> Result<Option<String>, HostAddrsError> {
    match read_bounded(path, table) {
        Ok(s) => Ok(Some(s)),
        Err(HostAddrsError::Unreadable {
            kind: io::ErrorKind::NotFound,
            ..
        }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Reads at most [`MAX_PROC_BYTES`]; a longer file is an error. Errors name the table and how
/// the read failed, never the path.
fn read_bounded(path: &Path, table: Table) -> Result<String, HostAddrsError> {
    let unreadable = |e: io::Error| HostAddrsError::Unreadable {
        table,
        kind: e.kind(),
    };
    let mut text = String::new();
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(MAX_PROC_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(unreadable)?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_PROC_BYTES {
        return Err(HostAddrsError::TooLarge { table });
    }
    Ok(text)
}

/// Binds a session's socket at `path`, owner-only (the directory is 0700 already), for the runtime
/// this is called in.
///
/// # Errors
/// As [`bind_std`]; the registration's error.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    UnixListener::from_std(bind_std(path)?)
}

/// [`bind`] for no runtime yet: `net.sock`, whose thread has one of its own.
///
/// The bind goes through `/proc/self/fd/<dir>/<name>` of the opened parent directory, so a deep
/// runtime directory or a long session id can never exceed `sun_path` (107 bytes).
///
/// # Errors
/// `InvalidInput` for a path without a parent or file name; the open, bind or chmod error.
fn bind_std(path: &Path) -> io::Result<StdListener> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let dir = sally_core::fd::open(parent, flags, Mode::empty())?;
    let short = Path::new("/proc/self/fd")
        .join(std::os::fd::AsRawFd::as_raw_fd(&dir).to_string())
        .join(name);
    let l = StdListener::bind(&short)?;
    std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600))?;
    l.set_nonblocking(true)?;
    Ok(l)
}

/// What a stopped listener left behind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Left {
    /// Entries that still wait for the audit log.
    pub entries: usize,
    /// Its thread had not ended in [`THREAD_GRACE`] (`thread.rs`).
    pub thread: bool,
}

/// A running session listener. [`EgressHandle::shutdown`] stops it in order (no new connections,
/// open tunnels end with `session-stopped` and are audited); dropping it ends the accept loop,
/// aborts every connection task and lets go of the thread that has the clients, with no wait.
#[derive(Debug)]
pub struct EgressHandle {
    /// Ends the accept loop and the connections that are left: sent after [`STOP_GRACE`], and by
    /// its own drop, which comes before `stop`'s.
    cut: watch::Sender<bool>,
    stop: watch::Sender<bool>,
    task: Owned,
    connector: Option<Local>,
    /// The proxy's place, where its entries wait for the audit log.
    place: Place,
    /// The thread that has `net.sock` and its clients.
    door: Door,
}

impl EgressHandle {
    /// The session's [`Connector`] for the `fetch` tool, when the session grants `fetch` (its
    /// upstream trust roots are then loaded: the interception's with secret grants, its own
    /// without).
    #[must_use]
    pub fn connector(&self) -> Option<Arc<dyn Connector>> {
        self.connector
            .clone()
            .map(|c| Arc::new(c) as Arc<dyn Connector>)
    }

    /// Stops accepting, ends every connection and waits up to [`STOP_GRACE`] for their
    /// `egress.close` entries; then aborts what is left, and waits up to [`ENTRY_GRACE`] until
    /// that has ended and every entry asked for by then is written or refused. Beside that wait,
    /// the thread that has the clients gets up to [`THREAD_GRACE`] to give them what was left for
    /// them and to end. Shortly before that is over it is told to close them ([`Door::gone`]), and
    /// one that has not ended by then is left behind.
    ///
    /// Returns what is left. The entries that still wait, or are being written, stay asked for,
    /// and are written later if the log takes them before the daemon exits (#156). What an aborted
    /// connection had not asked for yet, its `egress.close` for one, is lost and not counted. A
    /// panic of the loop, if it ends in that time, is reported by then. Dropped while it waits, it
    /// aborts at once.
    #[must_use]
    pub async fn shutdown(mut self) -> Left {
        self.stop.send_replace(true);
        let task = &mut self.task;
        let ended = tokio::time::timeout(STOP_GRACE, &mut *task).await.is_ok();
        self.cut.send_replace(true);
        let mut last = 0;
        let settled = async {
            if !ended {
                // Each connection has ended then, so none asks for an entry behind the last one.
                // (Not so after a panic of the accept task: its connections are aborted with it,
                // and nobody waits for them.)
                task.await;
            }
            last = 1;
            self.place.run(|| ()).await
        };
        let settled = tokio::time::timeout(ENTRY_GRACE, settled);
        let (settled, ended) = tokio::join!(settled, self.door.gone(THREAD_GRACE));
        let entries = if settled.is_ok() {
            0
        } else {
            self.place.asked().saturating_sub(last)
        };
        Left {
            entries,
            thread: !ended,
        }
    }
}

/// Who counts the thread of a session's `net.sock`, and whose clients it takes.
#[derive(Clone)]
pub struct Clients {
    /// The daemon's sessions, which count the threads.
    pub sessions: Arc<Sessions>,
    /// The uid a client's process has to have: the user's, which a workspace runs with.
    pub uid: u32,
    /// Where the end of a thread that was left behind is told.
    pub oplog: Oplog,
}

#[cfg(test)]
impl Clients {
    /// The test's own processes, counted by nobody else.
    pub(crate) fn own() -> Self {
        Self {
            sessions: Arc::new(Sessions::new(u64::MAX, usize::MAX)),
            uid: rustix::process::getuid().as_raw(),
            oplog: Oplog::new(std::io::sink()),
        }
    }
}

/// The clients of `net.sock` as the accept loop gets them: accepted and unread.
struct Accepting {
    callers: mpsc::Receiver<Caller>,
    /// The uid of a client that is admitted.
    uid: u32,
}

/// Starts the thread that owns `listener` (`thread.rs`) and runs the accept loop for `proxy` over
/// the clients it hands over: one task per connection, at most
/// [`Limits::in_flight`](super::server::Limits::in_flight) at once; past that nothing more is
/// taken until a connection ends, and one client at most waits accepted. A client over the
/// session's admission rate ([`Limits::admission_rate`], [`Limits::admission_burst`]) is closed at
/// once, unread and without an entry of its own; one `egress.shed` per [`SHED_INTERVAL`] says how
/// many were, and a stop writes the count of an unfinished interval (an abort before that entry is
/// asked for, past [`STOP_GRACE`] or on drop, loses it, as it does an `egress.close`). One within
/// the rate whose process has another uid than `uid` is refused with an entry, and closed unread. A
/// panic of the loop itself, or of the thread's, is reported; one in a single client's task is not
/// (#49).
///
/// With `reach` also the broker-originated connections of a [`Local`] connector (`local.rs`): each
/// waits for an in-flight slot like a client, is served in the same set (so a stop waits for its
/// `egress.close` too), inside its origin's scope. They never cross `net.sock` or its thread, and
/// draw nothing from the admission rate: each is one `tools/call`, already held to `agent.sock`'s
/// rate, and a shared bucket would let the workspace starve the harness's fetch.
///
/// # Errors
/// As [`thread::start`].
fn serve_with<R, D, H>(
    listener: StdListener,
    proxy: Arc<Proxy<R, D, H>>,
    reach: Option<Reach>,
    kept: Kept,
    uid: u32,
) -> io::Result<EgressHandle>
where
    R: Resolver,
    D: Dialer,
    H: HostAddrs,
{
    let crash = kept.crash.clone();
    let (callers, door) = thread::start(listener, proxy.limits().in_flight(), kept)?;
    let (stop, stopping) = watch::channel(false);
    let (cut, cutting) = watch::channel(false);
    let (tx, rx) = mpsc::channel::<Opened>(LOCAL_QUEUE);
    let connector = reach.map(|r| Local::new(tx, r));
    let place = proxy.place.clone();
    let from = Accepting { callers, uid };
    Ok(EgressHandle {
        stop,
        cut,
        task: crash.owned(NET_SOCK, accept_task(from, proxy, rx, stopping, cutting)),
        connector,
        place,
        door,
    })
}

/// [`serve_with`] for a test: no connector, the test's own uid, and a count of its own.
#[cfg(test)]
pub(crate) fn serve<R, D, H>(
    listener: UnixListener,
    proxy: Arc<Proxy<R, D, H>>,
    crash: &CrashReporter,
) -> EgressHandle
where
    R: Resolver,
    D: Dialer,
    H: HostAddrs,
{
    let clients = Clients::own();
    let kept = Kept {
        thread: clients.sessions.thread_of("s-1"),
        crash: crash.clone(),
        oplog: clients.oplog,
        session: "s-1".to_owned(),
    };
    let listener = listener.into_std();
    let handle = listener.and_then(|l| serve_with(l, proxy, None, kept, clients.uid));
    handle.unwrap_or_else(|e| panic!("net.sock: {e}"))
}

/// The accept task of [`serve_with`]: [`accept_loop`] to its end, or until `cutting`, wherever it
/// waits by then: sent, or its handle gone. The connections that are left are aborted, and have
/// ended when it returns.
async fn accept_task<R, D, H>(
    from: Accepting,
    proxy: Arc<Proxy<R, D, H>>,
    rx: mpsc::Receiver<Opened>,
    stopping: watch::Receiver<bool>,
    cutting: watch::Receiver<bool>,
) where
    R: Resolver,
    D: Dialer,
    H: HostAddrs,
{
    let mut conns = JoinSet::new();
    tokio::select! {
        // A dropped handle ends both signals: the cut is looked at first, so that the loop does
        // not stop in order and write what a drop loses.
        biased;
        () = until_true(cutting) => {}
        () = accept_loop(from, proxy, rx, stopping, &mut conns) => {}
    }
    conns.shutdown().await;
}

/// Admits from `from` and `rx` into `conns` until `stopping`, then takes no more clients, stops the
/// proxy, writes the count still owed and waits for every connection to end.
async fn accept_loop<R, D, H>(
    mut from: Accepting,
    proxy: Arc<Proxy<R, D, H>>,
    mut rx: mpsc::Receiver<Opened>,
    stopping: watch::Receiver<bool>,
    conns: &mut JoinSet<()>,
) where
    R: Resolver,
    D: Dialer,
    H: HostAddrs,
{
    let in_flight = Arc::new(Semaphore::new(proxy.limits().in_flight()));
    let stopped = until_true(stopping);
    tokio::pin!(stopped);
    let mut open = Open {
        clients: true,
        local: true,
    };
    let mut shedding = Shedding::of(proxy.limits());
    loop {
        let due = shedding.due();
        let at = due.unwrap_or_else(Instant::now);
        tokio::select! {
            biased;
            () = &mut stopped => break,
            // TODO(#49): log a connection task that panicked.
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            // Before `admit`, so a flood cannot hold the count back.
            () = tokio::time::sleep_until(at), if due.is_some() => {
                write_shed(&proxy, &mut shedding).await;
            }
            admitted = admit(&in_flight, &mut from.callers, &mut rx, &open) => match admitted {
                Admitted::Caller(slot, caller) => {
                    // The rate before the uid, so that refusals cannot grow the log faster than it.
                    if !shedding.admit(Instant::now()) {
                        drop((slot, caller));
                        continue;
                    }
                    let (p, uid) = (Arc::clone(&proxy), from.uid);
                    conns.spawn(async move {
                        let _slot = slot;
                        if caller.uid() == Some(uid) {
                            p.serve(caller.admit()).await;
                        } else {
                            p.refuse_peer(caller.uid()).await;
                        }
                    });
                }
                Admitted::Local(slot, (stream, origin)) => {
                    let p = Arc::clone(&proxy);
                    conns.spawn(ORIGIN.scope(origin, async move {
                        let _slot = slot;
                        p.serve(stream).await;
                    }));
                }
                Admitted::LocalGone => open.local = false,
                // Its end is reported where it was a panic; a fetch is served on.
                Admitted::ThreadGone => open.clients = false,
            },
        }
    }
    // The thread accepts no more, and closes the one that waited, unread.
    drop(from);
    rx.close();
    proxy.stop();
    // No next try at the stop: a count whose entry fails here is lost, as a failed
    // `egress.close` is.
    write_shed(&proxy, &mut shedding).await;
    while conns.join_next().await.is_some() {}
}

/// The admission rate of one session's `net.sock` and the connections it closed since the last
/// `egress.shed`. Owned by the accept task.
struct Shedding {
    rate: Rate,
    /// Connections closed over the rate and not yet in an entry.
    closed: u64,
    /// When the first of them was closed.
    first: Option<Instant>,
    /// When their entry is next due.
    due: Option<Instant>,
}

impl Shedding {
    /// Nothing closed yet, the burst whole.
    fn of(limits: &Limits) -> Self {
        Self {
            rate: Rate::new(limits.admission_rate, limits.admission_burst),
            closed: 0,
            first: None,
            due: None,
        }
    }

    /// Whether a connection accepted at `now` is admitted; one that is not is counted, and the
    /// first of an interval sets when its entry is due.
    fn admit(&mut self, now: Instant) -> bool {
        if self.rate.take().is_ok() {
            return true;
        }
        self.closed = self.closed.saturating_add(1);
        if self.first.is_none() {
            self.first = Some(now);
            self.due = Some(now + SHED_INTERVAL);
        }
        false
    }

    /// When an entry is due, while one is owed.
    fn due(&self) -> Option<Instant> {
        self.due
    }

    /// The owed entry's `(closed, window_ms)` at `now`: the count and the milliseconds since the
    /// first close it counts.
    fn report(&self, now: Instant) -> Option<(u64, u64)> {
        let first = self.first?;
        let ms = now.saturating_duration_since(first).as_millis();
        Some((self.closed, u64::try_from(ms).unwrap_or(u64::MAX)))
    }

    /// The entry was written: the next close opens a new interval.
    fn written(&mut self) {
        self.closed = 0;
        self.first = None;
        self.due = None;
    }

    /// The entry was not written: the count and its window stay, and the next try is one
    /// interval after `now`. Only at the stop, with no next try, does a failed entry lose its
    /// count.
    fn failed(&mut self, now: Instant) {
        if self.first.is_some() {
            self.due = Some(now + SHED_INTERVAL);
        }
    }
}

/// Writes the `egress.shed` owed, if any, and records whether it was written.
async fn write_shed<R, D, H>(proxy: &Proxy<R, D, H>, shedding: &mut Shedding)
where
    R: Resolver,
    D: Dialer,
    H: HostAddrs,
{
    let now = Instant::now();
    if let Some((closed, window_ms)) = shedding.report(now) {
        if proxy.shed(closed, window_ms).await {
            shedding.written();
        } else {
            shedding.failed(now);
        }
    }
}

/// What [`admit`] let in.
enum Admitted {
    /// A client of `net.sock`.
    Caller(OwnedSemaphorePermit, Caller),
    /// A broker-originated connection.
    Local(OwnedSemaphorePermit, Opened),
    /// Every connector is gone (no slot is held).
    LocalGone,
    /// The thread is gone, and no client comes any more (no slot is held).
    ThreadGone,
}

/// Which of the two sources may still bring a connection.
struct Open {
    clients: bool,
    local: bool,
}

/// Waits for one in-flight slot, then for whichever comes first of the sources that are `open`: a
/// client of `net.sock` or a broker-originated connection; the slot goes with it. One slot for
/// both, so a queued fetch is never kept waiting by a slot held for a client. Never, with neither
/// open. Dropping it mid-way (stop won) releases the slot; `recv` is cancel-safe.
async fn admit(
    in_flight: &Arc<Semaphore>,
    callers: &mut mpsc::Receiver<Caller>,
    rx: &mut mpsc::Receiver<Opened>,
    open: &Open,
) -> Admitted {
    let Ok(slot) = Arc::clone(in_flight).acquire_owned().await else {
        // Nobody closes the slots.
        return std::future::pending().await;
    };
    tokio::select! {
        caller = callers.recv(), if open.clients => match caller {
            Some(c) => Admitted::Caller(slot, c),
            None => Admitted::ThreadGone,
        },
        opened = rx.recv(), if open.local => match opened {
            Some(o) => Admitted::Local(slot, o),
            None => Admitted::LocalGone,
        },
        else => std::future::pending().await,
    }
}

/// A session's egress settings.
pub struct SessionEgress {
    /// The session's policy.
    pub policy: Policy,
    /// `network.max_connections`.
    pub max_connections: usize,
    /// `network.max_request_bytes` and `network.max_response_bytes`: body caps of each
    /// intercepted request and response.
    pub body_caps: (u64, u64),
    /// The session id.
    pub session: String,
    /// The session's audit level.
    pub level: AuditLevel,
    /// The audit log.
    pub audit: Arc<dyn AuditSink>,
    /// Where a panic of the listener's accept loop, or on its thread, is reported.
    pub crash: CrashReporter,
    /// Who counts that thread, and whose clients it takes.
    pub clients: Clients,
    /// Whether the session gets a session CA ([`ca::wanted`]).
    pub ca: bool,
    /// `runtime.timeout`: the CA is valid until this long plus [`ca::GRACE`] after the launch.
    pub timeout: Duration,
    /// The secret grants: names, hosts, headers and formats, no value.
    pub grants: Vec<Spec>,
    /// The CA, its leaves, the upstream roots and the credentials, once
    /// [`EgressStarter::prepare`] made them.
    pub interception: Option<Interception>,
    /// Whether the manifest grants the `fetch` tool: the session then needs upstream trust roots
    /// even without secret grants.
    pub fetch: bool,
    /// The upstream trust roots of a session that grants `fetch` but has no session CA, once
    /// [`EgressStarter::prepare`] loaded them (a CA session keeps its own in `interception`).
    pub roots: Option<Roots>,
}

impl SessionEgress {
    /// What the session's `sandbox.launch` entry records of the trust roots it loaded
    /// (`trust_roots`, at every audit level): [`Roots::audit_args`]. `None` before
    /// [`EgressStarter::prepare`] has run, and for a session that loads none.
    #[must_use]
    pub fn trust_roots(&self) -> Option<serde_json::Value> {
        self.interception
            .as_ref()
            .map(|i| &i.roots)
            .or(self.roots.as_ref())
            .map(Roots::audit_args)
    }

    /// The settings of a validated manifest.
    #[must_use]
    pub fn from_manifest(
        v: &ValidatedManifest,
        session: &str,
        audit: Arc<dyn AuditSink>,
        crash: CrashReporter,
        clients: Clients,
    ) -> Self {
        let m = v.manifest();
        Self {
            policy: Policy::from_manifest(v),
            max_connections: usize::try_from(m.network.max_connections).unwrap_or(usize::MAX),
            body_caps: (
                m.network.max_request_bytes.bytes(),
                m.network.max_response_bytes.bytes(),
            ),
            session: session.to_owned(),
            level: m.audit.level,
            audit,
            crash,
            clients,
            ca: ca::wanted(m),
            timeout: Duration::from_secs(m.runtime.timeout.as_secs()),
            grants: Spec::from_manifest(v),
            interception: None,
            fetch: m.tools.builtin.contains(&BuiltinTool::Fetch),
            roots: None,
        }
    }
}

/// Why a session's egress could not be set up. Each refuses the launch.
#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    /// No upstream trust roots.
    #[error(transparent)]
    Roots(#[from] RootsError),
    /// The session CA could not be made.
    #[error(transparent)]
    Ca(#[from] CaError),
    /// `ca-bundle.pem` or `session-ca.pem` could not be written.
    #[error("CA files: {0}")]
    Files(#[source] io::Error),
    /// `net.sock` could not be bound, or its thread not started.
    #[error("net.sock: {0}")]
    Listener(#[source] io::Error),
    /// The secrets store could not be read (Task 9a-3).
    #[error("secrets store: {0}")]
    Store(#[source] sally_core::secrets::SecretsError),
    /// The grants' credentials could not be built: a secret missing from the store, or a grant
    /// that cannot be injected or redacted.
    #[error(transparent)]
    Credentials(#[from] CredentialsError),
}

/// Starts a session's listener. Dyn-compatible, so the launcher holds `Arc<dyn EgressStarter>`;
/// the resolver, dialer, host addresses and trust roots behind it are constructor arguments
/// (decision 10; Task 9a decision 6).
pub trait EgressStarter: Send + Sync {
    /// For a session with a session CA ([`SessionEgress::ca`]): reads the grants' values from
    /// the secrets source and builds the credentials, loads the upstream trust roots, mints the
    /// CA and its leaves, and writes `ca-bundle.pem` and `session-ca.pem` into `dir` (the
    /// workspace socket directory), before the container exists. Blocking: the launcher runs it
    /// off the runtime. A session without a CA that grants `fetch` only gets its upstream trust
    /// roots loaded (no CA, no file); other sessions pass through unchanged.
    ///
    /// # Errors
    /// [`EgressError::Credentials`], [`EgressError::Store`], [`EgressError::Roots`],
    /// [`EgressError::Ca`] or [`EgressError::Files`].
    fn prepare(&self, dir: &Path, s: SessionEgress) -> Result<SessionEgress, EgressError>;

    /// Binds `sock` and serves it for the session, on a thread of its own.
    ///
    /// # Errors
    /// The bind error, or that of the thread's start.
    fn start(&self, sock: &Path, s: SessionEgress) -> io::Result<EgressHandle>;
}

/// The starter over a resolver, a dialer, a host-address source, the trust-root files and the
/// secrets source, shared by every session. No `Default`: a secrets source is always named.
#[derive(Debug)]
pub struct Egress<R, D, H> {
    /// Name lookups.
    pub resolver: Arc<R>,
    /// Upstream connections.
    pub dialer: Arc<D>,
    /// The host's own addresses.
    pub host: Arc<H>,
    /// Where the upstream trust roots are read from, per session ([`BundleFiles::default`] in
    /// production).
    pub roots: BundleFiles,
    /// Where secret values come from, per session ([`super::inject::StoreFile`] in production).
    pub secrets: Arc<dyn SecretSource>,
}

/// The starter over the system resolver, plain TCP and `/proc` host addresses. Production does not
/// share one: [`crate::session::lookup::SharedEgress`] builds one for each session, with the
/// session's own resolver ([`crate::session::lookup::SESSION_LOOKUPS`] slots) over one lookup
/// bounded by [`MAX_LOOKUPS`] across every session.
pub type SystemEgress = Egress<SystemResolver, TcpDialer, ProcHostAddrs>;

impl<R: Resolver, D: Dialer, H: HostAddrs> EgressStarter for Egress<R, D, H> {
    fn prepare(&self, dir: &Path, mut s: SessionEgress) -> Result<SessionEgress, EgressError> {
        if !s.ca {
            if s.fetch {
                s.roots = Some(self.roots.load()?);
            }
            return Ok(s);
        }
        let mut names: Vec<String> = Vec::new();
        for g in &s.grants {
            if !names.contains(&g.name) {
                names.push(g.name.clone());
            }
        }
        let values = self.secrets.load(&names).map_err(EgressError::Store)?;
        let credentials = Credentials::new(&s.grants, values)?;
        // A file that fails the roots checks refuses the launch here (RT-SEC-16).
        let roots = self.roots.load()?;
        let validity = Validity::for_session(SystemTime::now(), s.timeout)?;
        let tls = SessionTls::mint(&s.policy.grant_hosts(), validity)?;
        // Built before anything is written: a session refused here leaves no file behind
        // (security review L6).
        let interception = Interception::new(tls, roots, credentials)?;
        ca::write_files(dir, &interception.tls, &interception.roots.pem)
            .map_err(EgressError::Files)?;
        s.interception = Some(interception);
        Ok(s)
    }

    fn start(&self, sock: &Path, s: SessionEgress) -> io::Result<EgressHandle> {
        let listener = bind_std(sock)?;
        let kept = Kept {
            thread: s.clients.sessions.thread_of(&s.session),
            crash: s.crash,
            oplog: s.clients.oplog,
            session: s.session.clone(),
        };
        let reach = if s.fetch {
            ClientTls::of(s.interception.as_ref(), s.roots.as_ref())
                .map_err(io::Error::other)?
                .map(|tls| Reach {
                    tls,
                    grants: host_grants(&s.policy, &s.grants),
                })
        } else {
            None
        };
        let proxy = Proxy::new(Parts {
            policy: s.policy,
            resolver: Arc::clone(&self.resolver),
            dialer: Arc::clone(&self.dialer),
            host: Arc::clone(&self.host),
            audit: s.audit,
            session: s.session,
            level: s.level,
            limits: Limits::of_session(s.max_connections, s.body_caps),
            interception: s.interception,
        });
        serve_with(listener, Arc::new(proxy), reach, kept, s.clients.uid)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "net_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "net_ca_tests.rs"]
mod ca_tests;
