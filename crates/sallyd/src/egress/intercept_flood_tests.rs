//! RT-NET-15 for bytes that never end, from clients or from upstreams: no wait for the next of them
//! bounds what one connection reads. What does is its turn in the
//! session's line (`line.rs`), and no more than one of the session's connections has one.
//!
//! The four with [`MANY`] connections do not run in mutation runs: `.config/nextest.toml` leaves
//! them out by their full names, and a test in `sally-core/tests/mutants_config.rs` holds that list.
//! A mutant that has to be caught needs a test with [`FEW`] connections, or one without a clock.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

use super::*;
use crate::daemon::crash::CrashReporter;
use crate::egress::held::{HELD, longest_pause};
use crate::egress::line::TURN_BYTES;
use crate::egress::net::{Left, STOP_GRACE, serve};
use crate::egress::scratch::scratch_for_sockets;

/// Connections that flood at once: as many as a session may have if its manifest does not say, and
/// as many as a manifest may say.
const FEW: usize = 32;
const MANY: usize = 1024;
/// The threads that the far sides share, so that they send faster than one proxy reads.
const THREADS: usize = 4;
/// What a sender writes at once: each test has one of the two.
const SMALL: usize = 1024;
const LARGE: usize = 16 * 1024;
/// While they flood, a task that another thread wakes waits for less than this. With the session's
/// line it waits for one turn; without it, a session of the most connections was over this in every
/// run.
const WAITS: Duration = Duration::from_millis(300);
/// How long they flood once all of them have bytes ready.
const TIME: Duration = Duration::from_secs(1);
/// Longer than all of them take to open.
const LONG: Duration = Duration::from_secs(30);

/// Who sends without an end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum From {
    /// The clients, in a request.
    Clients,
    /// The upstreams, in a response.
    Upstreams,
}

/// One client in an intercepted tunnel, which it says in `open` once its request is sent. It floods
/// when `go` says so, `piece` bytes at a time, counted in `sent`; without a `sent` it reads. Returns
/// once the tunnel ends.
async fn client(
    r: Arc<Rig>,
    sock: PathBuf,
    open: Arc<AtomicU64>,
    mut go: watch::Receiver<bool>,
    flood: Option<(usize, Arc<AtomicU64>)>,
) {
    let c = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let (head, tls) = r.tunnel(c, &format!("{HOST}:443")).await;
    let mut tls = tls.unwrap_or_else(|| panic!("not opened: {head}"));
    let head = if flood.is_some() {
        format!("POST /x HTTP/1.1\r\nHost: {HOST}\r\nTransfer-Encoding: chunked\r\n\r\n")
    } else {
        get("/endless", "")
    };
    tls.write_all(head.as_bytes()).await.unwrap();
    open.fetch_add(1, Ordering::SeqCst);
    if let Some((piece, sent)) = flood {
        let _ = go.wait_for(|go| *go).await;
        let zeros = vec![b'0'; piece];
        while tls.write_all(&zeros).await.is_ok() {
            sent.fetch_add(zeros.len() as u64, Ordering::SeqCst);
        }
    } else {
        let mut buf = [0u8; 4096];
        while !matches!(tls.read(&mut buf).await, Ok(0) | Err(_)) {}
    }
}

/// The runtimes of [`THREADS`] threads, each of which runs until its sender is dropped.
fn threads() -> (Vec<tokio::runtime::Handle>, Vec<oneshot::Sender<()>>) {
    (0..THREADS)
        .map(|_| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let (end, ended) = oneshot::channel();
            let handle = runtime.handle().clone();
            std::thread::spawn(move || runtime.block_on(ended));
            (handle, end)
        })
        .unzip()
}

/// `clients` to their end, on [`THREADS`] threads of their own.
fn run<F>(clients: Vec<F>) -> Vec<std::thread::JoinHandle<()>>
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut shares: Vec<Vec<F>> = (0..THREADS).map(|_| Vec::new()).collect();
    for (n, client) in clients.into_iter().enumerate() {
        shares[n % THREADS].push(client);
    }
    shares
        .into_iter()
        .map(|share| {
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let mut all: JoinSet<()> = share.into_iter().collect();
                    while let Some(ended) = all.join_next().await {
                        ended.unwrap();
                    }
                });
            })
        })
        .collect()
}

/// RT-NET-15: requests that never come to an end, from as many clients as a session has by default,
/// do not hold the daemon's thread; a stop in the middle of them ends in its time and writes the
/// close of each tunnel. Control, in-test: they go on sending all the while. This one stays green
/// without the session's line, since the pair (`pair.rs`) already bounds what these clients have
/// ready: it is red where the daemon reads their streams itself and there is no line.
#[tokio::test]
async fn rt_net_15_a_request_without_an_end_does_not_hold_the_daemon() {
    flooded(From::Clients, FEW, LARGE).await;
}

/// RT-NET-15: the same in other pieces. Without the line alone it is red in some runs and not in
/// others; it is always red where the one before is.
#[tokio::test]
async fn rt_net_15_a_request_without_an_end_in_other_pieces_does_not_hold_the_daemon() {
    flooded(From::Clients, FEW, SMALL).await;
}

/// RT-NET-15: the same from as many clients as any manifest allows. With so many, a bound for each
/// connection shows as none for the session.
#[tokio::test]
async fn rt_net_15_a_thousand_requests_without_an_end_do_not_hold_the_daemon() {
    flooded(From::Clients, MANY, LARGE).await;
}

/// RT-NET-15: and in other pieces.
#[tokio::test]
async fn rt_net_15_a_thousand_requests_in_other_pieces_do_not_hold_the_daemon() {
    flooded(From::Clients, MANY, SMALL).await;
}

/// RT-NET-15, from the other side: responses that never come to an end.
#[tokio::test]
async fn rt_net_15_an_answer_without_an_end_does_not_hold_the_daemon() {
    flooded(From::Upstreams, FEW, LARGE).await;
}

/// RT-NET-15: the same in other pieces.
#[tokio::test]
async fn rt_net_15_an_answer_without_an_end_in_other_pieces_does_not_hold_the_daemon() {
    flooded(From::Upstreams, FEW, SMALL).await;
}

/// RT-NET-15: the same in as many tunnels as any manifest allows. With the next one called as soon
/// as a turn ends, it failed in 49 of 50 runs (9 of 10, then 40 of 40), and it is not counted as
/// certain for that fault.
#[tokio::test]
async fn rt_net_15_a_thousand_answers_without_an_end_do_not_hold_the_daemon() {
    flooded(From::Upstreams, MANY, LARGE).await;
}

/// RT-NET-15: and in other pieces.
#[tokio::test]
async fn rt_net_15_a_thousand_answers_in_other_pieces_do_not_hold_the_daemon() {
    flooded(From::Upstreams, MANY, SMALL).await;
}

/// Holds the daemon's thread itself until every sender has given all that finds room, so that every
/// connection has bytes ready at once when the thread goes on.
fn all_full(sent: &[Arc<AtomicU64>]) {
    let patience = std::time::Instant::now() + LONG;
    let counts = || -> Vec<u64> { sent.iter().map(|s| s.load(Ordering::SeqCst)).collect() };
    let mut before = counts();
    loop {
        std::thread::sleep(Duration::from_millis(50));
        let now = counts();
        if now == before && now.iter().all(|sent| *sent >= 2 * TURN_BYTES as u64) {
            return;
        }
        assert!(std::time::Instant::now() < patience, "they never filled");
        before = now;
    }
}

/// The run: `many` connections, flooded by `from`, `piece` bytes at a time.
async fn flooded(from: From, many: usize, piece: usize) {
    // Both ends of every connection are here, more than a shell's usual limit allows.
    crate::daemon::process::raise_nofile().unwrap();
    let began = std::time::Instant::now();
    let (on, far) = threads();
    let (go, going) = watch::channel(false);
    let answers = Flood {
        on,
        piece,
        sent: Arc::default(),
        go: going.clone(),
    };
    let answered = Arc::clone(&answers.sent);
    let r = Arc::new(rig(Opts {
        limits: Limits {
            head: LONG,
            idle: LONG * 2,
            admission_rate: 100_000,
            admission_burst: 100_000,
            ..Limits::new(many)
        },
        handler: Arc::new(|_| {
            Some("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned())
        }),
        flood: (from == From::Upstreams).then_some(answers),
        ..Opts::default()
    }));
    let dir = scratch_for_sockets("flood", &format!("{from:?}-{many}-{piece}"));
    let sock = dir.join("net.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let handle = serve(listener, Arc::clone(&r.proxy), &CrashReporter::channel().0);

    let open = Arc::<AtomicU64>::default();
    let asked: Vec<Arc<AtomicU64>> = (0..many).map(|_| Arc::default()).collect();
    let flood = |n: usize| (from == From::Clients).then(|| (piece, Arc::clone(&asked[n])));
    let clients = (0..many)
        .map(|n| {
            let (r, open) = (Arc::clone(&r), Arc::clone(&open));
            client(r, sock.clone(), open, going.clone(), flood(n))
        })
        .collect();
    let clients = run(clients);
    let sent = || match from {
        From::Clients => asked.clone(),
        From::Upstreams => answered.lock().unwrap().clone(),
    };
    let patience = std::time::Instant::now() + LONG;
    while open.load(Ordering::SeqCst) < many as u64 || sent().len() < many {
        assert!(std::time::Instant::now() < patience, "they never opened");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let opened = began.elapsed();

    let entries = |event: &str| {
        let events = r.sink.events();
        events.iter().filter(|e| *e == event).count()
    };
    go.send(true).unwrap();
    all_full(&sent());
    let filled = began.elapsed();
    let ((), held) = longest_pause(tokio::time::sleep(TIME)).await;
    // Every one has begun, so one whose tunnel is there sends, or waits for room to.
    let sending = many - entries("egress.close");
    let asked = std::time::Instant::now();
    let (left, held_at_the_stop) = longest_pause(handle.shutdown()).await;
    let took = asked.elapsed();
    println!(
        "{from:?} {many} x {piece}: held for {held:?}, at the stop for {held_at_the_stop:?}; the stop took {took:?}; opened in {opened:?}, full in {filled:?}, all in {:?}",
        began.elapsed()
    );
    assert!(held < WAITS, "the daemon's thread was held for {held:?}");
    assert!(held_at_the_stop < HELD, "at the stop: {held_at_the_stop:?}");
    assert!(took < STOP_GRACE, "the stop took {took:?}");
    assert_eq!(sending, many, "control: these were sending until the stop");
    assert_eq!(left, Left::default());
    assert_eq!(entries("egress.allow"), many, "control: each was allowed");
    assert_eq!(entries("egress.close"), many, "each has its close entry");
    for thread in clients {
        thread.join().unwrap();
    }
    drop(far);
}
