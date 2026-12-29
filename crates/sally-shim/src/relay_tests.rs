//! Unit tests of the relay: the copy halves, the discard, feed, drain and the accept loop.
use super::*;
use std::collections::VecDeque;
use std::io::ErrorKind;

/// A diagnostics channel nobody reads: a limiter that does not log for its test.
fn quiet() -> SyncSender<String> {
    mpsc::sync_channel(LOG_QUEUE).0
}

/// One scripted read.
enum Step {
    Data(&'static [u8]),
    Fail(ErrorKind),
    /// A read that waits this long, then times out (`WouldBlock`, as a read timeout does).
    Stall(Duration),
}

/// A scripted stream. Each read takes the next step; once the script is spent, reads give
/// EOF. Writes (tried and done), shutdowns and read waits are recorded.
struct Fake {
    script: Mutex<VecDeque<Step>>,
    fail_writes: Option<ErrorKind>,
    tries: Mutex<usize>,
    written: Mutex<Vec<u8>>,
    closes: Mutex<Vec<Shutdown>>,
    waits: Mutex<Vec<Duration>>,
}

impl Fake {
    fn new(script: Vec<Step>) -> Self {
        Self {
            script: Mutex::new(script.into()),
            fail_writes: None,
            tries: Mutex::default(),
            written: Mutex::default(),
            closes: Mutex::default(),
            waits: Mutex::default(),
        }
    }
    fn waits(&self) -> Vec<Duration> {
        self.waits.lock().unwrap().clone()
    }
    /// Every write fails with a broken pipe (a server that stopped reading).
    fn failing_writes() -> Self {
        Self::failing_writes_with(ErrorKind::BrokenPipe)
    }
    /// Every write fails with `kind`.
    fn failing_writes_with(kind: ErrorKind) -> Self {
        Self {
            fail_writes: Some(kind),
            ..Self::new(Vec::new())
        }
    }
    fn tries(&self) -> usize {
        *self.tries.lock().unwrap()
    }
    fn written(&self) -> Vec<u8> {
        self.written.lock().unwrap().clone()
    }
    fn closes(&self) -> Vec<Shutdown> {
        self.closes.lock().unwrap().clone()
    }
    fn unread(&self) -> usize {
        self.script.lock().unwrap().len()
    }
}

impl Half for Fake {
    fn read_some(&self, buf: &mut [u8]) -> io::Result<usize> {
        let step = self.script.lock().unwrap().pop_front();
        match step {
            None => Ok(0),
            Some(Step::Fail(kind)) => Err(kind.into()),
            Some(Step::Stall(wait)) => {
                thread::sleep(wait);
                Err(ErrorKind::WouldBlock.into())
            }
            Some(Step::Data(d)) => {
                buf.get_mut(..d.len())
                    .expect("step too long")
                    .copy_from_slice(d);
                Ok(d.len())
            }
        }
    }
    fn write_all_to(&self, buf: &[u8]) -> io::Result<()> {
        *self.tries.lock().unwrap() += 1;
        if let Some(kind) = self.fail_writes {
            return Err(kind.into());
        }
        self.written.lock().unwrap().extend_from_slice(buf);
        Ok(())
    }
    fn close(&self, how: Shutdown) {
        self.closes.lock().unwrap().push(how);
    }
    fn read_wait(&self, wait: Duration) {
        self.waits.lock().unwrap().push(wait);
    }
    fn write_wait(&self, _wait: Duration) -> io::Result<()> {
        Ok(())
    }
}

impl Read for &Fake {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_some(buf)
    }
}

/// A linger no test reaches.
const LONG: Duration = Duration::from_secs(60);
/// A `cut` flag that stays clear.
static NOT_CUT: AtomicBool = AtomicBool::new(false);
/// A `cut` flag that is set.
static CUT: AtomicBool = AtomicBool::new(true);

/// Toward the server, with the server-to-client direction already done (its sender gone), so
/// the client's EOF ends the discard at once. The receiver is leaked, one small allocation
/// per call: a `static` one cannot exist, as `Receiver` is not `Sync`.
fn to_server(linger: Duration, cut: &AtomicBool) -> Direction<'_> {
    let down_done: &'static Receiver<()> = Box::leak(Box::new(mpsc::channel().1));
    Direction::ToServer {
        linger,
        cut,
        down_done,
    }
}

#[test]
fn copy_half_retries_an_interrupted_read_and_half_closes_at_eof() {
    for way in [Direction::ToClient, to_server(LONG, &NOT_CUT)] {
        let (from, to) = (
            Fake::new(vec![Step::Fail(ErrorKind::Interrupted), Step::Data(b"ab")]),
            Fake::new(Vec::new()),
        );
        copy_half(&from, &to, way);
        assert_eq!(to.written(), b"ab", "{way:?}");
        assert_eq!(to.closes(), [Shutdown::Write], "{way:?}");
        assert!(from.closes().is_empty(), "{way:?}");
    }
}

#[test]
fn copy_half_stops_at_a_read_error_and_closes_its_own_direction() {
    // From the client (it reset) the server's read side is shut too; from the server, only
    // the copy's own halves.
    let server_read_too = [Shutdown::Write, Shutdown::Read];
    for (way, to_closes) in [
        (Direction::ToClient, &[Shutdown::Write][..]),
        (to_server(LONG, &NOT_CUT), &server_read_too[..]),
    ] {
        let (from, to) = (
            Fake::new(vec![
                Step::Fail(ErrorKind::ConnectionReset),
                Step::Data(b"zz"),
            ]),
            Fake::new(Vec::new()),
        );
        copy_half(&from, &to, way);
        assert_eq!(to.written(), b"", "{way:?}");
        assert_eq!(from.unread(), 1, "read on after a read error ({way:?})");
        assert_eq!(from.closes(), [Shutdown::Read], "{way:?}");
        assert_eq!(to.closes(), to_closes, "{way:?}");
    }
}

#[test]
fn copy_half_toward_the_client_stops_at_a_failed_write_and_closes_only_its_own_direction() {
    let (from, to) = (
        Fake::new(vec![Step::Data(b"a"), Step::Data(b"b")]),
        Fake::failing_writes(),
    );
    copy_half(&from, &to, Direction::ToClient);
    assert_eq!(from.unread(), 1, "read on after a failed write");
    assert_eq!(from.closes(), [Shutdown::Read]);
    assert_eq!(to.closes(), [Shutdown::Write]);
}

#[test]
fn a_timed_out_write_toward_the_client_is_a_failed_write() {
    // #155: the client socket's write bound ends a blocked write with `WouldBlock` or
    // `TimedOut`. The copy stops as at any failed write toward the client: no retry, no further
    // read, only its own direction closed.
    for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        let (from, to) = (
            Fake::new(vec![Step::Data(b"a"), Step::Data(b"b")]),
            Fake::failing_writes_with(kind),
        );
        copy_half(&from, &to, Direction::ToClient);
        assert_eq!(to.tries(), 1, "retried a timed-out write ({kind:?})");
        assert_eq!(
            from.unread(),
            1,
            "read on after a timed-out write ({kind:?})"
        );
        assert_eq!(from.closes(), [Shutdown::Read], "{kind:?}");
        assert_eq!(to.closes(), [Shutdown::Write], "{kind:?}");
    }
}

/// A scratch directory, removed on drop (also when a test panics).
struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn create(name: &str) -> Self {
        // Short: a Unix socket path is limited to 107 bytes.
        let dir = std::env::temp_dir().join(format!("shu{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn relay_connection_bounds_writes_to_the_client_by_the_limiter_s_linger() {
    // A linger other than the default, so the value is the limiter's; whole seconds, so it
    // reads back exactly at any kernel tick rate (a fraction is rounded up to whole ticks,
    // which at 300 Hz is not a whole number of microseconds).
    let linger = Duration::from_secs(2);
    let dir = ScratchDir::create("wired");
    let sock = dir.0.join("u.sock");
    // The server closes at once and the client is gone, so the relay ends promptly.
    let server = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let closing = thread::spawn(move || drop(server.accept()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (tcp, _) = listener.accept().unwrap();
    let seen = tcp.try_clone().unwrap();
    drop(client);
    let limiter = Limiter::with_linger(1, linger, quiet());
    let slot = limiter.admit().unwrap();
    let relayed = relay_connection(tcp, &sock, &limiter, &slot, copy_thread);
    // Wakes the server's accept if the relay never connected, so the join below cannot hang;
    // harmless if it did (refused, or queued on a listener about to close).
    let _ = std::os::unix::net::UnixStream::connect(&sock);
    closing.join().unwrap();
    relayed.unwrap();
    assert_eq!(seen.write_timeout().unwrap(), Some(linger));
}

/// A copy thread that cannot start is told apart from every other failure of a connection where
/// it happens, and ends the relay. Control: with one that starts, the same connection ends well.
#[test]
fn a_connection_whose_copy_thread_cannot_start_is_no_thread() {
    let dir = ScratchDir::create("nocopy");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let limiter = Limiter::new(1, quiet());
    // The server closes at once and the client is gone, so the relay ends promptly. Each call has
    // a server of its own, so what one left in its queue is not the next one's.
    let relayed = |name: &str, start: StartCopy| {
        let sock = dir.0.join(name);
        let server = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let closing = thread::spawn(move || drop(server.accept()));
        drop(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
        let (tcp, _) = listener.accept().unwrap();
        let slot = limiter.admit().unwrap();
        let relayed = relay_connection(tcp, &sock, &limiter, &slot, start);
        // As above: the join cannot hang if the relay never connected.
        let _ = std::os::unix::net::UnixStream::connect(&sock);
        closing.join().unwrap();
        relayed
    };
    relayed("a", copy_thread).unwrap();
    let failed = relayed("b", |_| Err(ErrorKind::WouldBlock.into()));
    assert!(
        failed.as_ref().is_err_and(is_no_thread),
        "not told apart: {failed:?}"
    );
    let (ender, causes) = crate::end::ender(Duration::ZERO, Arc::new(|_| {}));
    limiter.end_with(ender);
    after_relay(&limiter, failed);
    assert_eq!(causes.try_recv().unwrap(), crate::end::Cause::NoThread);
}

#[test]
fn write_wait_bounds_each_later_write_on_a_tcp_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    // Whole seconds, so it reads back exactly at any kernel tick rate.
    let wait = Duration::from_secs(3);
    tcp.write_wait(wait).unwrap();
    assert_eq!(tcp.write_timeout().unwrap(), Some(wait));
    // std refuses a zero timeout; a zero linger still bounds the write, by the smallest one
    // (the kernel keeps it as one clock tick).
    tcp.write_wait(Duration::ZERO).unwrap();
    let least = tcp
        .write_timeout()
        .unwrap()
        .expect("a zero linger left writes unbounded");
    assert!(
        least > Duration::ZERO && least <= Duration::from_millis(10),
        "{least:?}"
    );
}

#[test]
fn copy_half_toward_the_server_discards_the_client_to_its_end_after_a_failed_write() {
    let (from, to) = (
        Fake::new(vec![
            Step::Data(b"a"),
            Step::Data(b"b"),
            Step::Fail(ErrorKind::Interrupted),
            Step::Stall(STALL),
            Step::Fail(ErrorKind::TimedOut),
            Step::Data(b"c"),
        ]),
        Fake::failing_writes(),
    );
    copy_half(&from, &to, to_server(LONG, &NOT_CUT));
    assert_eq!(
        from.unread(),
        0,
        "stopped discarding before the client's end"
    );
    assert!(from.closes().is_empty(), "{:?}", from.closes());
    assert_eq!(to.closes(), [Shutdown::Write]);
    // Every discarding read (five steps, then the end) waits at most what is left of the
    // linger from the failed write.
    let waits = from.waits();
    assert_eq!(waits.len(), 6, "{waits:?}");
    assert!(
        waits.iter().all(|w| *w <= LONG && *w > LONG - T_SLACK),
        "{waits:?}"
    );
    // Each wait is what is left, not the whole linger again: the reads after the stall wait
    // at least the stall less.
    let (first, last) = (waits.first().unwrap(), waits.last().unwrap());
    assert!(*last + STALL <= *first, "{waits:?}");
}

/// The stalled read in the discard test above.
const STALL: Duration = Duration::from_millis(100);

/// More than a unit test takes; less than [`LONG`].
const T_SLACK: Duration = Duration::from_secs(10);

#[test]
fn a_read_error_ends_the_discard_and_shuts_the_server_s_read_side() {
    let (from, to) = (
        Fake::new(vec![
            Step::Data(b"a"),
            Step::Fail(ErrorKind::ConnectionReset),
            Step::Data(b"zz"),
        ]),
        Fake::failing_writes(),
    );
    copy_half(&from, &to, to_server(LONG, &NOT_CUT));
    assert_eq!(from.unread(), 1, "read on after a read error");
    assert_eq!(from.closes(), [Shutdown::Read]);
    assert_eq!(to.closes(), [Shutdown::Write, Shutdown::Read]);
}

#[test]
fn the_discard_with_no_linger_left_cuts_both_ways_without_reading() {
    let (from, to) = (
        Fake::new(vec![Step::Data(b"a"), Step::Data(b"b")]),
        Fake::failing_writes(),
    );
    copy_half(&from, &to, to_server(Duration::ZERO, &NOT_CUT));
    assert_eq!(from.unread(), 1, "read on past the deadline");
    assert!(from.waits().is_empty(), "{:?}", from.waits());
    assert_eq!(from.closes(), [Shutdown::Both]);
    assert_eq!(to.closes(), [Shutdown::Write, Shutdown::Both]);
}

#[test]
fn the_discard_cuts_both_ways_once_its_linger_has_passed() {
    // Well above scheduling delays, so the first check still finds time left.
    let linger = Duration::from_millis(500);
    let (from, to) = (
        Fake::new(vec![
            Step::Data(b"a"),
            Step::Stall(linger * 2),
            Step::Data(b"b"),
        ]),
        Fake::failing_writes(),
    );
    copy_half(&from, &to, to_server(linger, &NOT_CUT));
    assert_eq!(from.unread(), 1, "read on past the deadline");
    assert_eq!(from.waits().len(), 1, "{:?}", from.waits());
    assert_eq!(from.closes(), [Shutdown::Both]);
    assert_eq!(to.closes(), [Shutdown::Write, Shutdown::Both]);
}

#[test]
fn a_cut_discard_reads_no_further_and_leaves_the_closes_to_the_linger() {
    let (from, to) = (
        Fake::new(vec![Step::Data(b"a"), Step::Data(b"b")]),
        Fake::failing_writes(),
    );
    copy_half(&from, &to, to_server(LONG, &CUT));
    assert_eq!(from.unread(), 1, "read on after the cut");
    assert!(from.waits().is_empty(), "{:?}", from.waits());
    assert!(from.closes().is_empty(), "{:?}", from.closes());
    assert_eq!(to.closes(), [Shutdown::Write]);
}

#[test]
fn a_client_eof_in_the_discard_waits_for_the_other_direction_until_the_deadline() {
    // The client half-closes after its failed send; the reply is still on its way to it
    // (the server-to-client direction's sender is held), so the bound holds.
    let linger = Duration::from_millis(300);
    let (_down_running, down_done) = mpsc::channel::<()>();
    let (from, to) = (Fake::new(vec![Step::Data(b"a")]), Fake::failing_writes());
    let started = Instant::now();
    copy_half(
        &from,
        &to,
        Direction::ToServer {
            linger,
            cut: &NOT_CUT,
            down_done: &down_done,
        },
    );
    assert!(started.elapsed() >= linger, "{:?}", started.elapsed());
    assert_eq!(from.closes(), [Shutdown::Both]);
    assert_eq!(to.closes(), [Shutdown::Write, Shutdown::Both]);
}

#[test]
fn a_client_eof_in_the_discard_ends_it_once_the_other_direction_is_done() {
    let (from, to) = (Fake::new(vec![Step::Data(b"a")]), Fake::failing_writes());
    let started = Instant::now();
    copy_half(&from, &to, to_server(LONG, &NOT_CUT));
    assert!(started.elapsed() < T_SLACK, "{:?}", started.elapsed());
    assert!(from.closes().is_empty(), "{:?}", from.closes());
    assert_eq!(to.closes(), [Shutdown::Write]);
}

#[test]
fn the_linger_is_clamped_to_a_day() {
    let tiny = Duration::from_nanos(1);
    assert_eq!(MAX_LINGER, Duration::from_secs(86_400));
    assert_eq!(
        Limiter::with_linger(1, MAX_LINGER, quiet()).linger,
        MAX_LINGER
    );
    assert_eq!(
        Limiter::with_linger(1, MAX_LINGER + tiny, quiet()).linger,
        MAX_LINGER
    );
    assert_eq!(
        Limiter::with_linger(1, Duration::MAX, quiet()).linger,
        MAX_LINGER
    );
    assert_eq!(Limiter::with_linger(1, LINGER, quiet()).linger, LINGER);
    assert_eq!(Limiter::new(1, quiet()).linger, LINGER);
}

#[test]
fn feed_retries_an_interrupted_read_and_half_closes_at_eof() {
    let input = Fake::new(vec![Step::Fail(ErrorKind::Interrupted), Step::Data(b"hi")]);
    let to = Fake::new(Vec::new());
    feed(&input, &to);
    assert_eq!(to.written(), b"hi");
    assert_eq!(to.closes(), [Shutdown::Write]);
}

#[test]
fn feed_stops_at_a_read_error_and_half_closes() {
    let input = Fake::new(vec![Step::Fail(ErrorKind::Other), Step::Data(b"zz")]);
    let to = Fake::new(Vec::new());
    feed(&input, &to);
    assert_eq!(to.written(), b"");
    assert_eq!(to.closes(), [Shutdown::Write]);
}

#[test]
fn feed_returns_at_a_failed_write_without_reading_on() {
    let input = Fake::new(vec![Step::Data(b"a"), Step::Data(b"b")]);
    let to = Fake::failing_writes();
    feed(&input, &to);
    assert_eq!(input.unread(), 1, "read on after a failed write");
    assert!(to.closes().is_empty());
}

/// A writer that records each chunk it has been asked to flush.
#[derive(Default)]
struct Flushes {
    pending: Vec<u8>,
    flushed: Vec<Vec<u8>>,
}

impl Write for Flushes {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flushed.push(std::mem::take(&mut self.pending));
        Ok(())
    }
}

#[test]
fn drain_retries_an_interrupted_read_and_flushes_every_chunk() {
    let from = Fake::new(vec![
        Step::Fail(ErrorKind::Interrupted),
        Step::Data(b"hi"),
        Step::Data(b"yo"),
    ]);
    let mut out = Flushes::default();
    drain(&from, &mut out).unwrap();
    assert_eq!(out.flushed, [b"hi".to_vec(), b"yo".to_vec()]);
    assert!(out.pending.is_empty());
}

#[test]
fn drain_returns_a_read_error() {
    let from = Fake::new(vec![
        Step::Fail(ErrorKind::ConnectionReset),
        Step::Data(b"zz"),
    ]);
    let mut out = Vec::new();
    let e = drain(&from, &mut out).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ConnectionReset);
    assert_eq!(out, b"");
}

#[test]
fn only_a_listener_that_cannot_accept_ends_the_accept_loop() {
    // EINVAL (not listening) and ENOENT are fatal; descriptor exhaustion and aborted
    // connections are transient.
    for kind in [ErrorKind::InvalidInput, ErrorKind::NotFound] {
        assert!(!is_transient(&kind.into()), "{kind:?}");
    }
    const EMFILE: i32 = 24;
    for e in [
        io::Error::from_raw_os_error(EMFILE),
        ErrorKind::ConnectionAborted.into(),
    ] {
        assert!(is_transient(&e), "{e:?}");
    }
}

#[test]
fn the_copy_buffer_is_the_fixed_16_kib_bound() {
    assert_eq!(BUF_BYTES, 16384);
}

#[test]
fn diagnostics_are_rate_limited() {
    let (tx, rx) = mpsc::sync_channel(LOG_QUEUE);
    let lim = Limiter::new(1, tx);
    lim.note("first");
    lim.note("second");
    assert_eq!(rx.try_iter().collect::<Vec<_>>(), ["sally-shim: first"]);
    // Once the interval has passed, the next line goes out.
    *lim.last_log.lock().unwrap() = Instant::now().checked_sub(LOG_INTERVAL);
    lim.note("third");
    assert_eq!(rx.try_iter().collect::<Vec<_>>(), ["sally-shim: third"]);
}

#[test]
fn accept_failures_are_retried_100_times_at_50_ms() {
    assert_eq!(ACCEPT_RETRIES, 100);
    assert_eq!(ACCEPT_BACKOFF, Duration::from_millis(50));
    assert_eq!(ACCEPT_BACKOFF * ACCEPT_RETRIES, Duration::from_secs(5));
}

/// `accept_next` over a scripted accept: each result in turn; the backoffs counted.
fn accept_script(results: Vec<io::Result<u8>>, retries: u32) -> (io::Result<u8>, u32, usize) {
    let mut left = VecDeque::from(results);
    let mut backoffs = 0;
    let got = accept_next(
        || left.pop_front().expect("accept called past the script"),
        retries,
        || backoffs += 1,
    );
    (got, backoffs, left.len())
}

fn emfile() -> io::Result<u8> {
    Err(io::Error::from_raw_os_error(24))
}

#[test]
fn transient_accept_failures_up_to_the_bound_are_retried() {
    let (got, backoffs, left) = accept_script(vec![emfile(), emfile(), emfile(), Ok(7)], 3);
    assert_eq!(got.unwrap(), 7);
    assert_eq!((backoffs, left), (3, 0));
}

#[test]
fn one_transient_failure_past_the_bound_is_returned() {
    let (got, backoffs, left) =
        accept_script(vec![emfile(), emfile(), emfile(), emfile(), Ok(7)], 3);
    assert_eq!(got.unwrap_err().raw_os_error(), Some(24));
    assert_eq!(
        (backoffs, left),
        (3, 1),
        "no fourth backoff, no fifth accept"
    );
}

#[test]
fn a_failure_that_cannot_pass_is_returned_at_once() {
    let fatal = || Err(io::Error::from(ErrorKind::InvalidInput));
    let (got, backoffs, left) = accept_script(vec![fatal(), Ok(7)], 3);
    assert_eq!(got.unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!((backoffs, left), (0, 1));
    let (got, backoffs, _) = accept_script(vec![emfile(), fatal()], 3);
    assert_eq!(got.unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(backoffs, 1);
}

/// Each call counts its own failures: a success between them starts the count again.
#[test]
fn failures_count_only_in_a_row() {
    let mut script = VecDeque::from(vec![emfile(), emfile(), Ok(1), emfile(), emfile(), Ok(2)]);
    let mut accept = || script.pop_front().expect("script");
    assert_eq!(accept_next(&mut accept, 2, || {}).unwrap(), 1);
    assert_eq!(accept_next(&mut accept, 2, || {}).unwrap(), 2);
}

#[test]
fn zero_retries_returns_the_first_failure() {
    let (got, backoffs, _) = accept_script(vec![emfile(), Ok(7)], 0);
    assert!(got.is_err());
    assert_eq!(backoffs, 0);
}

/// A connection's copy thread that cannot start ends the relay through its ender; any other
/// failure of the relay is noted and ends nothing. Without an ender it is noted.
#[test]
fn a_copy_thread_that_cannot_start_ends_the_relay() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let exit: crate::end::Exit = Arc::new(move |code| log.lock().unwrap().push(code));
    let (e, causes) = crate::end::ender(Duration::ZERO, exit);
    let (tx, rx) = mpsc::sync_channel(LOG_QUEUE);
    let lim = Limiter::new(1, tx);
    lim.end_with(e);
    after_relay(&lim, Err(io::Error::other("refused")));
    after_relay(&lim, Ok(()));
    assert!(
        causes.try_recv().is_err(),
        "an ordinary failure ended the relay"
    );
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(
        rx.try_iter().collect::<Vec<_>>(),
        ["sally-shim: relay failed: refused"]
    );
    after_relay(&lim, Err(crate::end::no_thread()));
    assert_eq!(causes.try_recv().unwrap(), crate::end::Cause::NoThread);
    assert_eq!(*seen.lock().unwrap(), [70]);

    let (tx, rx) = mpsc::sync_channel(LOG_QUEUE);
    let alone = Limiter::new(1, tx);
    after_relay(&alone, Err(crate::end::no_thread()));
    assert_eq!(
        rx.try_iter().collect::<Vec<_>>(),
        ["sally-shim: cannot start a thread; dropping a connection"]
    );
}

/// The ender is set once: a second one changes nothing.
#[test]
fn the_ender_is_set_once() {
    let (first, first_causes) = crate::end::ender(Duration::ZERO, Arc::new(|_| {}));
    let (second, second_causes) = crate::end::ender(Duration::ZERO, Arc::new(|_| {}));
    let lim = Limiter::new(1, quiet());
    lim.end_with(first);
    lim.end_with(second);
    lim.no_thread();
    assert_eq!(
        first_causes.try_recv().unwrap(),
        crate::end::Cause::NoThread
    );
    assert!(second_causes.try_recv().is_err());
}

/// Threads of a relay process besides its connections: `main`, the logger and the watchdog.
const FIXED_THREADS: usize = 3;

#[test]
fn the_default_budget_fits_half_the_harness_pids_limit() {
    use crate::args::{MAX_CONNECTIONS_LIMIT, MAX_LISTENERS};
    assert_eq!(MAX_CONNECTIONS, 16);
    assert_eq!(MAX_CONNECTIONS_LIMIT, 1024);
    // Two threads per live connection, one accept loop per listener, plus main, the logger and
    // the watchdog.
    let threads =
        |connections: usize, listeners: usize| 2 * connections + listeners + FIXED_THREADS;
    // The harness's fixed pids limit is 128.
    assert_eq!(threads(MAX_CONNECTIONS, MAX_LISTENERS), 39);
    assert!(threads(MAX_CONNECTIONS, MAX_LISTENERS) <= 128 / 2);
    // The smallest budget, with one listener, fits half the smallest workspace limit (16), so a
    // fitting value exists for every allowed `runtime.pids`.
    assert!(threads(1, 1) <= 16 / 2);
}

#[test]
fn the_logger_holds_four_lines() {
    assert_eq!(LOG_QUEUE, 4);
}

#[test]
fn a_full_log_queue_drops_the_line_and_returns_at_once() {
    // Nobody drains `rx`, as when the logger is stuck writing to a full stderr.
    let (tx, rx) = mpsc::sync_channel(LOG_QUEUE);
    let lim = Limiter::new(1, tx);
    // On a thread, so a note that waits fails the test instead of hanging it.
    let (done_tx, done) = mpsc::channel();
    let noter = Arc::clone(&lim);
    thread::spawn(move || {
        for n in 0..=LOG_QUEUE {
            *noter.last_log.lock().unwrap() = None;
            noter.note(&format!("line {n}"));
        }
        let _ = done_tx.send(());
    });
    assert!(
        done.recv_timeout(Duration::from_secs(1)).is_ok(),
        "a note waited"
    );
    let held: Vec<String> = rx.try_iter().collect();
    let want: Vec<String> = (0..LOG_QUEUE)
        .map(|n| format!("sally-shim: line {n}"))
        .collect();
    assert_eq!(held, want, "the line past the queue is dropped");
}

#[test]
fn a_gone_logger_drops_the_line() {
    let (tx, rx) = mpsc::sync_channel(LOG_QUEUE);
    drop(rx);
    Limiter::new(1, tx).note("nobody hears this");
}

/// A writer whose first write fails; later ones are recorded.
struct FailsOnce {
    failed: bool,
    out: Vec<u8>,
}

impl Write for FailsOnce {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.failed {
            self.failed = true;
            return Err(io::Error::from(ErrorKind::BrokenPipe));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_logger_writes_each_line_and_goes_on_past_a_failed_write() {
    let (tx, rx) = mpsc::sync_channel(LOG_QUEUE);
    tx.send("one".to_owned()).unwrap();
    tx.send("two".to_owned()).unwrap();
    drop(tx);
    let mut out = FailsOnce {
        failed: false,
        out: Vec::new(),
    };
    write_lines(&rx, &mut out);
    assert_eq!(String::from_utf8(out.out).unwrap(), "two\n");
}

/// A writer that keeps what it is given, readable through a clone.
#[derive(Clone)]
struct Shared(Arc<Mutex<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_logger_thread_writes_what_it_is_sent() {
    let seen = Shared(Arc::new(Mutex::new(Vec::new())));
    let tx = logger(seen.clone()).unwrap();
    tx.send("hello".to_owned()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    // `writeln!` may write the line and its newline in two calls: wait for the newline.
    while !seen.0.lock().unwrap().ends_with(b"\n") && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(seen.0.lock().unwrap().as_slice(), b"hello\n");
}

/// The host's cap on a listener's queue.
fn somaxconn() -> usize {
    std::fs::read_to_string("/proc/sys/net/core/somaxconn")
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// A Unix listener whose queue is full and never drained, at a scratch path: a connect to it
/// waits. The filler's blocked connect fails, and its thread ends, once `listener` drops.
struct FullQueue {
    listener: Option<std::os::unix::net::UnixListener>,
    filler: Option<thread::JoinHandle<Vec<UnixStream>>>,
    // Removed after `drop` has joined the filler.
    dir: ScratchDir,
}

impl FullQueue {
    fn at(name: &str) -> Self {
        let dir = ScratchDir::create(name);
        let path = dir.0.join("u.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let queued = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&queued);
        let filler = thread::spawn(move || {
            let mut held = Vec::new();
            while let Ok(s) = UnixStream::connect(&path) {
                held.push(s);
                count.fetch_add(1, Ordering::SeqCst);
            }
            held
        });
        // A full queue holds at least `somaxconn` connections (std's `listen` asks for that).
        let full = somaxconn();
        let (mut last, mut still) = (usize::MAX, 0);
        let deadline = Instant::now() + T_SLACK;
        while (still < 3 || last < full) && !filler.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(200));
            let now = queued.load(Ordering::SeqCst);
            still = if now == last { still + 1 } else { 0 };
            last = now;
        }
        // A count that stopped because the filler's connect failed (EMFILE under a soft
        // `nofile` below the queue's length), or a filler starved under load, is not a full
        // queue.
        assert!(
            !filler.is_finished() && last >= full,
            "the filler stopped after {last} connects, before the queue filled ({full}; nofile \
             below somaxconn + 1?)"
        );
        Self {
            listener: Some(listener),
            filler: Some(filler),
            dir,
        }
    }
    fn sock(&self) -> std::path::PathBuf {
        self.dir.0.join("u.sock")
    }
}

impl Drop for FullQueue {
    fn drop(&mut self) {
        drop(self.listener.take());
        if let Some(f) = self.filler.take() {
            let _ = f.join();
        }
    }
}

#[test]
fn the_connect_bound_is_five_seconds_unless_a_test_sets_it() {
    assert_eq!(CONNECT_BOUND, Duration::from_secs(5));
    assert_eq!(Limiter::new(1, quiet()).connect_bound, CONNECT_BOUND);
    assert_eq!(
        Limiter::with_linger(1, LINGER, quiet()).connect_bound,
        CONNECT_BOUND
    );
    let short = Duration::from_millis(7);
    assert_eq!(
        Limiter::with_bounds(1, LINGER, short, quiet()).connect_bound,
        short
    );
}

/// The check interval is the bound over the checks a connect may wait through, five: a real
/// stall ends the relay between the bound and the bound plus one check.
#[test]
fn the_watchdog_checks_every_fifth_of_the_bound() {
    assert_eq!(CONNECT_CHECKS, 5);
    assert_eq!(check_every(CONNECT_BOUND), Duration::from_secs(1));
    assert_eq!(check_every(CONNECT_BOUND) * CONNECT_CHECKS, CONNECT_BOUND);
    assert_eq!(
        check_every(Duration::from_millis(300)),
        Duration::from_millis(60)
    );
    assert_eq!(
        check_every(Duration::ZERO),
        Duration::from_millis(1),
        "never a busy loop"
    );
}

#[test]
fn a_connect_is_pending_only_while_it_waits() {
    let lim = Limiter::with_bounds(1, LINGER, Duration::ZERO, quiet());
    assert_eq!(lim.oldest(), None, "nothing pending");
    // A connect that ends, failed or made, leaves nothing pending behind.
    let missing = std::env::temp_dir().join(format!("shu{}-none/u.sock", std::process::id()));
    assert!(lim.connect(&missing).is_err());
    let s = ScratchDir::create("ok");
    let _l = std::os::unix::net::UnixListener::bind(s.0.join("u.sock")).unwrap();
    assert!(lim.connect(&s.0.join("u.sock")).is_ok());
    assert!(lim.pending.lock().unwrap().is_empty());
    assert_eq!(lim.oldest(), None);
}

/// The oldest pending connect is the one begun under the earliest check, whatever its number
/// (connect numbers and check numbers need not run in the same order).
#[test]
fn the_oldest_pending_connect_counts_whatever_its_number() {
    let lim = Limiter::with_bounds(1, LINGER, CONNECT_BOUND, quiet());
    let began = Instant::now();
    lim.pending.lock().unwrap().insert(0, (3, began));
    lim.pending
        .lock()
        .unwrap()
        .insert(1, (5, began + CONNECT_BOUND));
    assert_eq!(lim.oldest(), Some((3, began)));
    lim.pending
        .lock()
        .unwrap()
        .insert(2, (1, began + CONNECT_BOUND));
    assert_eq!(lim.oldest(), Some((1, began + CONNECT_BOUND)));
}

/// Checks are counted from one, and a connect records the count it began under.
#[test]
fn a_connect_records_the_check_it_began_under() {
    let lim = Limiter::with_bounds(1, LINGER, CONNECT_BOUND, quiet());
    assert_eq!(lim.next_check(), 1);
    assert_eq!(lim.next_check(), 2);
    let q = FullQueue::at("began");
    let connecting = Arc::clone(&lim);
    let sock = q.sock();
    thread::spawn(move || connecting.connect(&sock));
    let deadline = Instant::now() + T_SLACK;
    let began = loop {
        if let Some((check, _)) = lim.oldest() {
            break check;
        }
        assert!(Instant::now() < deadline, "never seen pending");
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(began, 2);
    assert_eq!(lim.next_check(), 3);
}

#[test]
fn nothing_pending_is_no_stall_at_any_check() {
    let lim = Limiter::with_bounds(1, LINGER, CONNECT_BOUND, quiet());
    for check in [1, 6, 1_000] {
        assert_eq!(lim.overdue(check, Instant::now()), None, "{check}");
    }
}

/// A connect ends the relay at the sixth check after the one it began under, not the fifth:
/// begun just after check k, it has waited more than five checks (the bound) at check k + 6 and
/// at most six. Both sides of the comparison, for a connect begun under check 0 and under 2.
#[test]
fn a_connect_pending_more_than_five_checks_after_its_own_is_a_stall() {
    let tick = check_every(CONNECT_BOUND);
    for began in [0, 2] {
        let lim = Limiter::with_bounds(1, LINGER, CONNECT_BOUND, quiet());
        let at = Instant::now();
        lim.pending.lock().unwrap().insert(7, (began, at));
        assert_eq!(
            lim.overdue(began + 5, at + 5 * tick),
            None,
            "five checks after the one it began under ({began})"
        );
        assert_eq!(
            lim.overdue(began + 6, at + 6 * tick),
            Some(6 * tick),
            "six checks after ({began}): the wait since it began"
        );
    }
}

/// A frozen cgroup (sallyd pauses a sandbox while it walks a stage) stops the relay's threads,
/// the watchdog's checks with them, but not the clock: after the thaw the watchdog's sleep is
/// over at once and it makes one check. However long the freeze, a connect is one check older,
/// so one that finishes soon after the thaw is no stall.
#[test]
fn a_freeze_of_any_length_ages_a_connect_by_one_check() {
    let tick = check_every(CONNECT_BOUND);
    let lim = Limiter::with_bounds(1, LINGER, CONNECT_BOUND, quiet());
    let at = Instant::now();
    lim.pending.lock().unwrap().insert(0, (0, at));
    assert_eq!(
        lim.overdue(1, at + tick),
        None,
        "the check before the freeze"
    );
    // A freeze of an hour, then the one check after the thaw.
    let thawed = at + Duration::from_secs(3_600);
    assert_eq!(lim.overdue(2, thawed), None, "the check after the thaw");
    lim.pending.lock().unwrap().remove(&0);
    assert_eq!(
        lim.overdue(3, thawed + tick),
        None,
        "it finished after the thaw"
    );
}

/// A flood whose connects each finish within five checks is no stall; one that does not is,
/// one check after the older one would have been, whatever finished before it.
#[test]
fn a_queue_draining_one_connect_per_check_reports_the_younger_one_check_later() {
    let tick = check_every(CONNECT_BOUND);
    let lim = Limiter::with_bounds(2, LINGER, CONNECT_BOUND, quiet());
    let at = Instant::now();
    lim.pending.lock().unwrap().insert(0, (0, at));
    lim.pending.lock().unwrap().insert(1, (1, at + tick));
    lim.pending.lock().unwrap().remove(&0);
    assert_eq!(
        lim.overdue(6, at + 6 * tick),
        None,
        "the older one finished"
    );
    assert_eq!(lim.overdue(7, at + 7 * tick), Some(6 * tick));
}

/// A zero bound still counts five checks, at the shortest interval: never a busy loop, never at
/// the first check.
#[test]
fn a_zero_bound_counts_the_same_checks() {
    let lim = Limiter::with_bounds(1, LINGER, Duration::ZERO, quiet());
    let at = Instant::now();
    lim.pending.lock().unwrap().insert(0, (0, at));
    assert_eq!(lim.overdue(1, at), None);
    assert_eq!(lim.overdue(5, at), None);
    assert_eq!(lim.overdue(6, at), Some(Duration::ZERO));
}

#[test]
fn a_poisoned_pending_lock_still_records_and_reports() {
    let lim = Limiter::with_bounds(1, LINGER, Duration::ZERO, quiet());
    let poison = Arc::clone(&lim);
    let _ = thread::spawn(move || {
        let _held = poison.pending.lock().unwrap();
        panic!("poison the pending lock");
    })
    .join();
    assert!(lim.pending.is_poisoned());
    // A connect that is made leaves nothing pending behind it, poisoned lock or not: a stale
    // entry would end a healthy relay.
    let room = ScratchDir::create("poisonok");
    let _l = std::os::unix::net::UnixListener::bind(room.0.join("u.sock")).unwrap();
    assert!(lim.connect(&room.0.join("u.sock")).is_ok());
    assert_eq!(
        lim.oldest(),
        None,
        "a made connect stayed pending behind a poisoned lock"
    );
    let q = FullQueue::at("poison");
    let connecting = Arc::clone(&lim);
    let sock = q.sock();
    thread::spawn(move || connecting.connect(&sock));
    let deadline = Instant::now() + T_SLACK;
    while lim.oldest().is_none() {
        assert!(
            Instant::now() < deadline,
            "a connect behind a poisoned lock was never seen pending"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn the_watchdog_calls_on_stall_for_a_connect_to_a_full_queue() {
    let q = FullQueue::at("wdog");
    let bound = Duration::from_millis(300);
    let lim = Limiter::with_bounds(1, LINGER, bound, quiet());
    let (tx, stalled) = mpsc::channel();
    watchdog(&lim, move |waited| {
        let _ = tx.send(waited);
    })
    .unwrap();
    let started = Instant::now();
    let connecting = Arc::clone(&lim);
    let sock = q.sock();
    thread::spawn(move || connecting.connect(&sock));
    let waited = stalled
        .recv_timeout(bound + Duration::from_secs(2))
        .expect("no stall reported");
    assert!(waited >= bound, "{waited:?}");
    assert!(started.elapsed() >= bound, "reported before the bound");
}

#[test]
fn the_watchdog_stays_quiet_while_connects_succeed() {
    let s = ScratchDir::create("quiet");
    let path = s.0.join("u.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    thread::spawn(move || for _ in listener.incoming() {});
    // Well above a connect's time to a listener with room, even under load.
    let lim = Limiter::with_bounds(1, LINGER, Duration::from_millis(250), quiet());
    let (tx, stalled) = mpsc::channel();
    watchdog(&lim, move |waited| {
        let _ = tx.send(waited);
    })
    .unwrap();
    for _ in 0..20 {
        assert!(lim.connect(&path).is_ok());
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        stalled.recv_timeout(Duration::from_millis(600)).is_err(),
        "a stall reported with no connect waiting"
    );
}

/// A writer whose writes never return until its sender is dropped, as a write to a pipe that
/// stopped draining does; then each write fails.
struct Held(mpsc::Receiver<()>);

impl Write for Held {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        let _ = self.0.recv();
        Err(io::Error::other("released"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The wait the last-line tests pass, and their margin.
const LAST_WAIT: Duration = Duration::from_millis(150);

#[test]
fn a_last_line_on_a_stalled_writer_is_given_up_after_the_wait() {
    // Control: a direct write to the same kind of writer is still blocked after the wait.
    let (release_direct, held) = mpsc::channel();
    let (done, wrote) = mpsc::channel();
    thread::spawn(move || {
        let mut held = Held(held);
        let _ = writeln!(held, "direct");
        let _ = done.send(());
    });
    assert_eq!(
        wrote.recv_timeout(LAST_WAIT),
        Err(RecvTimeoutError::Timeout),
        "control: a direct write to a stalled writer returns"
    );
    drop(release_direct);
    let (release, held) = mpsc::channel::<()>();
    // Released after the margin in any case, so a say_last that waits on the write fails on
    // its time below instead of hanging the test.
    thread::spawn(move || {
        thread::sleep(LAST_WAIT + T_SLACK);
        drop(release);
    });
    let started = Instant::now();
    let written = say_last(Held(held), "sally-shim: last".to_owned(), LAST_WAIT);
    let took = started.elapsed();
    assert!(!written, "a line on a stalled writer was reported written");
    assert!(took >= LAST_WAIT, "gave up before the wait: {took:?}");
    assert!(took < LAST_WAIT + T_SLACK, "still waiting after {took:?}");
}

#[test]
fn a_last_line_on_a_draining_writer_is_whole_when_say_last_returns() {
    let out = Shared(Arc::new(Mutex::new(Vec::new())));
    let seen = out.clone();
    assert!(
        say_last(out, "sally-shim: last".to_owned(), T_SLACK),
        "a line on a draining writer was not reported written"
    );
    assert_eq!(seen.0.lock().unwrap().as_slice(), b"sally-shim: last\n");
}
