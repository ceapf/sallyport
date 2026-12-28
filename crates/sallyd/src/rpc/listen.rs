//! The accept loop every broker socket shares: at most `max`
//! connections at once (past that nothing more is accepted until one ends), and a peer-UID check
//! before a single byte is read. Rootless Podman runs the sandboxes with `--userns=keep-id` and
//! the user's own UID, so a legitimate peer is always that UID; any other peer is refused, its
//! refusal recorded by the server, and its stream closed (RT-AG-19).

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

pub(crate) use crate::daemon::crash::CrashReporter;
use crate::daemon::crash::Owned;

/// Time the accept loop waits after a failed accept (EMFILE and similar).
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
/// Time [`Handle::shutdown`] waits for open connections to finish after stop.
pub const STOP_GRACE: Duration = Duration::from_secs(2);

/// A server the loop hands its connections to.
pub trait Server: Send + Sync + 'static {
    /// Serves one stream whose peer passed the UID check; `peer` as read at accept.
    fn serve(self: Arc<Self>, stream: UnixStream, peer: Peer) -> impl Future<Output = ()> + Send;
    /// Records a refused peer (`None`: its credentials could not be read).
    fn refuse_peer(self: Arc<Self>, uid: Option<u32>) -> impl Future<Output = ()> + Send;
    /// Ends every connection (called once when the loop stops).
    fn stop(&self);
}

/// A connected peer, from `SO_PEERCRED`, read once at accept. The uid is what
/// the loop checks; the pid is audit detail only (the pid at connect time, which can be reused),
/// never used to authorize anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// The peer's uid.
    pub uid: u32,
    /// The peer's pid, in `sallyd`'s pid namespace.
    pub pid: i32,
}

/// The peer's credentials, if the kernel reports them.
#[must_use]
pub(crate) fn peer(stream: &UnixStream) -> Option<Peer> {
    rustix::net::sockopt::socket_peercred(stream)
        .ok()
        .map(|c| Peer {
            uid: c.uid.as_raw(),
            pid: c.pid.as_raw_nonzero().get(),
        })
}

/// A running accept loop. [`Handle::shutdown`] stops it in order; dropping it aborts the loop
/// and its connection tasks.
#[derive(Debug)]
pub struct Handle {
    // Before `stop`: a dropped handle aborts the loop before the loop could see its sender gone.
    task: Owned,
    stop: watch::Sender<bool>,
}

impl Handle {
    /// Stops accepting, stops the server, and waits up to [`STOP_GRACE`] for its connections;
    /// then aborts what is left. A panic of a loop that ends in that time is reported by then.
    /// Dropped while it waits, it aborts at once.
    pub async fn shutdown(self) {
        self.stop.send_replace(true);
        // The loop goes with the wait: past the grace, it is aborted here.
        let _ = tokio::time::timeout(STOP_GRACE, self.task).await;
    }
}

/// Stops its server when dropped: at the accept loop's own end, or as the loop is aborted.
struct StopOnDrop<S: Server>(Arc<S>);

impl<S: Server> Drop for StopOnDrop<S> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Runs the accept loop of `listener` for `server`: one task per connection, at most `max` at
/// once, each checked against `uid` before the server sees it. A panic of a connection's task, or
/// of the loop itself, is reported to `crash` as `task`; the session's registry then ends the
/// session (for `control.sock`, `sallyd` stops).
pub fn spawn<S: Server>(
    listener: UnixListener,
    server: Arc<S>,
    max: usize,
    uid: u32,
    task: &'static str,
    crash: CrashReporter,
) -> Handle {
    let (stop, stopping) = watch::channel(false);
    let slots = Arc::new(Semaphore::new(max.min(Semaphore::MAX_PERMITS)));
    // The server's work beside its connections ends with the loop too, however that ends, one
    // that is aborted before it began included.
    let ends = StopOnDrop(Arc::clone(&server));
    let reporter = crash.clone();
    let accepting = async move {
        let ends = ends;
        let mut conns = JoinSet::new();
        let stopped = until_true(stopping);
        tokio::pin!(stopped);
        loop {
            tokio::select! {
                biased;
                () = &mut stopped => break,
                Some(r) = conns.join_next(), if !conns.is_empty() => {
                    if let Err(e) = r {
                        crash.joined(task, e);
                    }
                }
                admitted = admit(&slots, &listener) => match admitted {
                    Ok((slot, stream)) => {
                        let s = Arc::clone(&server);
                        conns.spawn(async move {
                            let _slot = slot;
                            match peer(&stream) {
                                Some(p) if p.uid == uid => s.serve(stream, p).await,
                                other => s.refuse_peer(other.map(|p| p.uid)).await,
                            }
                        });
                    }
                    Err(_) => tokio::time::sleep(ACCEPT_BACKOFF).await,
                },
            }
        }
        drop(listener);
        drop(ends);
        while let Some(r) = conns.join_next().await {
            if let Err(e) = r {
                crash.joined(task, e);
            }
        }
    };
    Handle {
        task: reporter.owned(task, accepting),
        stop,
    }
}

/// Resolves once `rx` reads `true` (or its sender is gone).
pub(crate) async fn until_true(mut rx: watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await.map(drop);
}

/// Waits for a slot, then accepts; the slot goes with the connection.
async fn admit(
    slots: &Arc<Semaphore>,
    listener: &UnixListener,
) -> io::Result<(OwnedSemaphorePermit, UnixStream)> {
    let slot = Arc::clone(slots)
        .acquire_owned()
        .await
        .map_err(io::Error::other)?;
    let (stream, _) = listener.accept().await?;
    Ok((slot, stream))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct Probe {
        served: AtomicUsize,
        peers: Mutex<Vec<Peer>>,
        refused: Mutex<Vec<Option<u32>>>,
        live: AtomicUsize,
        peak: AtomicUsize,
        stopped: AtomicUsize,
    }

    impl Server for Probe {
        async fn serve(self: Arc<Self>, mut stream: UnixStream, peer: Peer) {
            self.peers.lock().unwrap().push(peer);
            self.served.fetch_add(1, Ordering::SeqCst);
            let now = self.live.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            // Echo one byte back, then hold the connection until the peer closes.
            let mut b = [0u8; 1];
            if stream.read_exact(&mut b).await.is_ok() {
                let _ = stream.write_all(&b).await;
                let _ = stream.read(&mut b).await;
            }
            self.live.fetch_sub(1, Ordering::SeqCst);
        }

        async fn refuse_peer(self: Arc<Self>, uid: Option<u32>) {
            self.refused.lock().unwrap().push(uid);
        }

        fn stop(&self) {
            self.stopped.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn listener() -> (tempdir::Dir, UnixListener) {
        let d = tempdir::Dir::create();
        let l = UnixListener::bind(d.path().join("s.sock")).unwrap();
        (d, l)
    }

    mod tempdir {
        //! A private temporary directory removed on drop.
        pub struct Dir(std::path::PathBuf);
        impl Dir {
            pub fn create() -> Self {
                let p = std::env::temp_dir().join(format!(
                    "sp-listen-{}-{}",
                    std::process::id(),
                    super::uniq()
                ));
                std::fs::create_dir(&p).unwrap();
                Self(p)
            }
            pub fn path(&self) -> &std::path::Path {
                &self.0
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    fn uniq() -> usize {
        static N: AtomicUsize = AtomicUsize::new(0);
        N.fetch_add(1, Ordering::SeqCst)
    }

    fn me() -> u32 {
        rustix::process::getuid().as_raw()
    }

    async fn echo(path: &std::path::Path) -> (UnixStream, bool) {
        let mut c = UnixStream::connect(path).await.unwrap();
        c.write_all(b"x").await.unwrap();
        let mut b = [0u8; 1];
        let ok = tokio::time::timeout(Duration::from_millis(500), c.read_exact(&mut b))
            .await
            .is_ok_and(|r| r.is_ok());
        (c, ok)
    }

    /// The loop with a crash reporter nobody reads (the tests below check no crash).
    fn spawn<S: Server>(l: UnixListener, s: Arc<S>, max: usize, uid: u32) -> Handle {
        super::spawn(l, s, max, uid, "test", CrashReporter::channel().0)
    }

    #[tokio::test]
    async fn the_owner_is_served() {
        let (d, l) = listener();
        let p = Arc::new(Probe::default());
        let h = spawn(l, Arc::clone(&p), 4, me());
        let (_c, ok) = echo(&d.path().join("s.sock")).await;
        assert!(ok);
        assert_eq!(p.served.load(Ordering::SeqCst), 1);
        // The peer's credentials, read at accept: this process's own.
        let own = Peer {
            uid: me(),
            pid: i32::try_from(std::process::id()).unwrap(),
        };
        assert_eq!(*p.peers.lock().unwrap(), vec![own]);
        assert!(p.refused.lock().unwrap().is_empty());
        h.shutdown().await;
        assert_eq!(p.stopped.load(Ordering::SeqCst), 1);
    }

    /// RT-AG-19: a peer with another UID is refused before a byte is read. A byte sent before the
    /// accept is still unread when the connection is closed, so the client's read is a reset.
    /// Control: in-test, first, for a peer with the expected UID the same byte is read, and the
    /// client's read after it is an end of stream.
    #[tokio::test]
    async fn rt_ag_19_another_uid_is_refused_before_a_byte_is_read() {
        for expected in [me(), me().wrapping_add(1)] {
            let (d, l) = listener();
            // Connected and written to before anything accepts.
            let mut c = UnixStream::connect(d.path().join("s.sock")).await.unwrap();
            c.write_all(b"x").await.unwrap();
            let h = spawn(l, Arc::new(Probe::default()), 4, expected);
            let mut b = [0u8; 1];
            let bound = Duration::from_secs(5);
            if expected == me() {
                let read = tokio::time::timeout(bound, c.read_exact(&mut b)).await;
                read.expect("control: no echo").unwrap();
                assert_eq!(&b, b"x", "control: the echo");
                c.shutdown().await.unwrap();
                let read = tokio::time::timeout(bound, c.read(&mut b)).await;
                assert_eq!(read.expect("control: no end").unwrap(), 0, "control");
            } else {
                let read = tokio::time::timeout(bound, c.read(&mut b)).await;
                let read = read.expect("the connection was not closed");
                assert_eq!(
                    read.map_err(|e| e.kind()),
                    Err(std::io::ErrorKind::ConnectionReset),
                    "the byte was read"
                );
            }
            h.shutdown().await;
        }
        let (d, l) = listener();
        let p = Arc::new(Probe::default());
        let other = me().wrapping_add(1);
        let h = spawn(l, Arc::clone(&p), 4, other);
        let (mut c, ok) = echo(&d.path().join("s.sock")).await;
        assert!(!ok, "a refused peer got a reply");
        // The stream was closed: the next read is end of file.
        let mut b = [0u8; 1];
        assert_eq!(c.read(&mut b).await.unwrap_or(0), 0);
        assert_eq!(p.served.load(Ordering::SeqCst), 0);
        assert_eq!(*p.refused.lock().unwrap(), vec![Some(me())]);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn connections_past_the_cap_wait_unaccepted() {
        let (d, l) = listener();
        let p = Arc::new(Probe::default());
        let h = spawn(l, Arc::clone(&p), 2, me());
        let path = d.path().join("s.sock");
        let (a, ok_a) = echo(&path).await;
        let (_b, ok_b) = echo(&path).await;
        assert!(ok_a && ok_b);
        // The third connects (the kernel backlog) but is not served while two are live.
        let (_c, ok_c) = echo(&path).await;
        assert!(!ok_c, "a connection past the cap was served");
        assert_eq!(p.peak.load(Ordering::SeqCst), 2);
        // Closing one frees a slot; the waiting connection is then accepted and served.
        drop(a);
        tokio::time::timeout(Duration::from_secs(5), async {
            while p.served.load(Ordering::SeqCst) < 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(p.peak.load(Ordering::SeqCst), 2);
        h.shutdown().await;
    }

    /// A server that panics on every connection.
    struct Bomb;

    impl Server for Bomb {
        async fn serve(self: Arc<Self>, _: UnixStream, _: Peer) {
            panic!("handler bug");
        }
        async fn refuse_peer(self: Arc<Self>, _: Option<u32>) {}
        fn stop(&self) {}
    }

    /// A connection task's panic reaches the session's crash reporter, named
    /// after the socket; the loop keeps accepting until the registry stops it.
    #[tokio::test]
    async fn a_panicking_connection_is_reported_as_a_crash() {
        let (d, l) = listener();
        let (crash, mut crashes) = CrashReporter::channel();
        let h = super::spawn(l, Arc::new(Bomb), 4, me(), "agent.sock", crash);
        let path = d.path().join("s.sock");
        let _c = UnixStream::connect(&path).await.unwrap();
        let c = tokio::time::timeout(Duration::from_secs(5), crashes.recv())
            .await
            .expect("no crash reported")
            .unwrap();
        assert_eq!(c.task, "agent.sock");
        assert_eq!(c.payload, "handler bug");
        assert!(UnixStream::connect(&path).await.is_ok());
        h.shutdown().await;
    }

    /// A server whose `stop`, which the accept loop itself calls, panics or returns.
    struct Stops {
        panics: bool,
    }

    impl Server for Stops {
        async fn serve(self: Arc<Self>, _: UnixStream, _: Peer) {}
        async fn refuse_peer(self: Arc<Self>, _: Option<u32>) {}
        fn stop(&self) {
            assert!(!self.panics, "loop bug");
        }
    }

    /// A panic of the accept loop's own task is one crash, named after the socket, and it is
    /// reported before the shutdown returns. Control: a loop that ends as it should reports none.
    #[tokio::test]
    async fn a_panicking_accept_loop_is_reported_as_a_crash() {
        for panics in [false, true] {
            let (_d, l) = listener();
            let (crash, mut crashes) = CrashReporter::channel();
            let h = super::spawn(l, Arc::new(Stops { panics }), 4, me(), "agent.sock", crash);
            h.shutdown().await;
            let told = crashes.try_recv().ok().map(|c| (c.task, c.payload));
            let wanted = panics.then(|| ("agent.sock", "loop bug".to_owned()));
            assert_eq!(told, wanted);
            let more = tokio::time::timeout(Duration::from_secs(5), crashes.recv());
            assert_eq!(more.await.unwrap(), None, "one report, then no reporter");
        }
    }

    /// An ended or aborted connection is no crash.
    #[tokio::test]
    async fn an_ordinary_end_is_not_a_crash() {
        let (d, l) = listener();
        let (crash, mut crashes) = CrashReporter::channel();
        let p = Arc::new(Probe::default());
        let h = super::spawn(l, Arc::clone(&p), 4, me(), "agent.sock", crash);
        let (c, ok) = echo(&d.path().join("s.sock")).await;
        assert!(ok);
        drop(c);
        let (_live, _) = echo(&d.path().join("s.sock")).await;
        drop(h);
        let got = tokio::time::timeout(Duration::from_secs(5), crashes.recv())
            .await
            .expect("the reporter outlived the loop");
        assert_eq!(got, None);
    }

    #[tokio::test]
    async fn a_dropped_handle_stops_accepting() {
        let (d, l) = listener();
        let p = Arc::new(Probe::default());
        let h = spawn(l, Arc::clone(&p), 4, me());
        drop(h);
        tokio::time::sleep(Duration::from_millis(50)).await;
        // The aborted loop dropped the listener: connecting is refused.
        let path = d.path().join("s.sock");
        assert!(UnixStream::connect(&path).await.is_err());
        assert_eq!(p.served.load(Ordering::SeqCst), 0);
        assert_eq!(p.stopped.load(Ordering::SeqCst), 1);
    }

    /// A handle dropped without its shutdown, as when its supervisor panicked: the connections
    /// are aborted, and the server is stopped too, so its work beside them (a host's chat) ends.
    #[tokio::test]
    async fn a_dropped_handle_aborts_live_connections_at_once() {
        let (d, l) = listener();
        let p = Arc::new(Probe::default());
        let h = spawn(l, Arc::clone(&p), 4, me());
        let mut c = UnixStream::connect(d.path().join("s.sock")).await.unwrap();
        c.write_all(b"x").await.unwrap();
        let mut b = [0u8; 1];
        c.read_exact(&mut b).await.unwrap();
        // The probe holds the connection until the peer closes, whatever its server is told:
        // only an abort ends it.
        drop(h);
        let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut b))
            .await
            .expect("the connection outlived its handle")
            .unwrap();
        assert_eq!(n, 0);
        assert_eq!(p.stopped.load(Ordering::SeqCst), 1);
    }
}
