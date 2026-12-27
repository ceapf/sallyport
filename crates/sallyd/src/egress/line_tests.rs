//! Tests of the line in which a session's connections wait to read. No clock decides any of them.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, duplex, repeat};
use tokio::sync::oneshot;
use tokio::task::{JoinSet, yield_now};

use super::*;

/// More than a lost wake may take to show.
const LONG: Duration = Duration::from_secs(20);

/// Who read how much, one entry for each poll that read anything.
type Log = Arc<Mutex<Vec<(usize, usize)>>>;

/// Reads `s` for as long as it is ready, `each` bytes at a time; what came.
fn drain<S: AsyncRead + Unpin>(s: &mut S, cx: &mut Context<'_>, each: usize) -> usize {
    let mut bytes = vec![0u8; each];
    let mut all = 0;
    loop {
        let mut buf = ReadBuf::new(&mut bytes);
        match Pin::new(&mut *s).poll_read(cx, &mut buf) {
            Poll::Ready(read) => read.unwrap(),
            Poll::Pending => return all,
        }
        all += buf.filled().len();
        assert!(all <= 100 * TURN_BYTES, "the turn does not end");
    }
}

/// Connection `me`, whose two sides never run out of bytes, for `polls` turns with something read.
async fn greedy(line: Arc<Line>, me: usize, polls: usize, log: Log) {
    let spot = line.spot();
    let mut client = InLine::new(repeat(b'0'), Arc::clone(&spot));
    let mut upstream = InLine::new(repeat(b'1'), Arc::clone(&spot));
    let mut done = 0;
    let work = poll_fn(move |cx| {
        let first = drain(&mut client, cx, 5000);
        let read = first + drain(&mut upstream, cx, 5000);
        if read > 0 {
            log.lock().unwrap().push((me, read));
            done += 1;
        }
        if done == polls {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    spot.turns(work).await;
}

/// The connections read one after the other, always in the same order, and each exactly 16 KiB,
/// from both of its sides together.
#[tokio::test]
async fn connections_read_16_kib_each_in_order() {
    let (line, log) = (Arc::<Line>::default(), Log::default());
    let mut all = JoinSet::new();
    for me in 0..3 {
        all.spawn(greedy(Arc::clone(&line), me, 4, Arc::clone(&log)));
    }
    tokio::time::timeout(LONG, all.join_all()).await.unwrap();
    let want: Vec<_> = (0..12).map(|n| (n % 3, TURN_BYTES)).collect();
    assert_eq!(*log.lock().unwrap(), want);
}

/// However many connections have bytes, a task that is no connection waits for one turn of them and
/// not for one of each.
#[tokio::test]
async fn another_task_waits_for_one_turn_however_many_read() {
    let (line, log) = (Arc::<Line>::default(), Log::default());
    let mut all = JoinSet::new();
    for me in 0..100 {
        all.spawn(greedy(Arc::clone(&line), me, usize::MAX, Arc::clone(&log)));
    }
    let seen = Arc::clone(&log);
    let other = tokio::spawn(async move {
        // The first rounds are those in which each gets in line.
        for _ in 0..5 {
            yield_now().await;
        }
        let mut most = 0;
        for _ in 0..500 {
            let before = seen.lock().unwrap().len();
            yield_now().await;
            most = most.max(seen.lock().unwrap().len() - before);
        }
        most
    });
    // Two when it is woken last in one round of the runtime and first in the next.
    let most = tokio::time::timeout(LONG, other).await.unwrap().unwrap();
    assert!((1..=2).contains(&most), "{most} turns in between");
    let turns = log.lock().unwrap().len();
    assert!(turns >= 100, "control: {turns} turns");
    // At no time does more than one of them wait to run.
    assert!(line.0.lock().unwrap().waiting.len() >= 98);
}

/// Polls `f` once, as one turn of `spot` if it has been called, and lets the runtime go round.
async fn once<T>(spot: &Arc<Spot>, f: impl FnMut(&mut Context<'_>) -> T) -> T {
    let out = polled(spot, f).await;
    yield_now().await;
    out
}

/// The same without going round.
async fn polled<T>(spot: &Arc<Spot>, mut f: impl FnMut(&mut Context<'_>) -> T) -> T {
    poll_fn(|cx| {
        let turn = spot.begin();
        let out = f(cx);
        if turn {
            spot.end();
        }
        Poll::Ready(out)
    })
    .await
}

/// A turn that has ended is given back when the runtime has gone round and not before, whatever
/// polls its connection in between; that one reads no more meanwhile, and gets in line again.
#[tokio::test]
async fn the_next_turn_comes_after_a_round_of_the_runtime() {
    let line = Arc::<Line>::default();
    let (a, b) = (line.spot(), line.spot());
    assert!(!reads(&a).await && !reads(&b).await);
    let may = |spot| polled(spot, |cx| spot.may_read(cx).is_ready());
    assert!(may(&a).await);
    for _ in 0..3 {
        assert!(!may(&a).await, "it reads after its turn");
        assert!(!may(&b).await, "called at once");
    }
    yield_now().await;
    assert!(!may(&a).await, "b was in line before it");
    assert!(may(&b).await);
}

/// Whether `spot` could read now, in a poll of its own. It is in line afterwards if not.
async fn reads(spot: &Arc<Spot>) -> bool {
    once(spot, |cx| spot.may_read(cx).is_ready()).await
}

/// One that is alone has a turn in each poll, and never two in one.
#[tokio::test]
async fn one_alone_waits_for_its_next_poll() {
    let spot = Arc::<Line>::default().spot();
    let mut s = InLine::new(repeat(b'0'), Arc::clone(&spot));
    assert_eq!(once(&spot, |cx| drain(&mut s, cx, 1 << 20)).await, 0);
    for _ in 0..3 {
        let read = once(&spot, |cx| drain(&mut s, cx, 1 << 20)).await;
        assert_eq!(read, 16 * 1024);
    }
}

/// A flush reaches the stream below, which may hold back what was written to it.
#[tokio::test]
async fn a_flush_goes_through() {
    let (near, mut far) = duplex(64);
    let mut s = InLine::new(BufWriter::new(near), Arc::<Line>::default().spot());
    let mut came = async || poll_fn(|cx| Poll::Ready(drain(&mut far, cx, 10))).await;
    s.write_all(b"held").await.unwrap();
    assert_eq!(came().await, 0, "control: nothing was held back");
    s.flush().await.unwrap();
    assert_eq!(came().await, 4);
}

/// A turn in which nothing is read, because there are no bytes or because the task waits for
/// something else, is over with its poll.
#[tokio::test]
async fn a_turn_without_a_read_is_passed_on() {
    let line = Arc::<Line>::default();
    let (quiet, busy, next) = (line.spot(), line.spot(), line.spot());
    let (mut empty, _far) = duplex(64);
    let mut silent = InLine::new(&mut empty, Arc::clone(&quiet));
    assert_eq!(once(&quiet, |cx| drain(&mut silent, cx, 10)).await, 0);
    assert!(!reads(&busy).await && !reads(&next).await);
    assert!(!reads(&next).await, "the others are ahead of it");
    // Its turn: it finds nothing, and is not in line again before it asks again.
    assert_eq!(once(&quiet, |cx| drain(&mut silent, cx, 10)).await, 0);
    once(&busy, |_| ()).await;
    assert!(reads(&next).await, "one of the two before it kept the turn");
}

/// One that asks again and again while it waits, or once it was called, keeps its place.
#[tokio::test]
async fn asking_again_does_not_lose_the_place() {
    let line = Arc::<Line>::default();
    let (a, b, c) = (line.spot(), line.spot(), line.spot());
    let twice = |s: Arc<Spot>| async move {
        once(&s, |cx| {
            s.may_read(cx).is_ready() || s.may_read(cx).is_ready()
        })
        .await
    };
    assert!(!twice(Arc::clone(&a)).await);
    assert!(!twice(Arc::clone(&b)).await && !twice(Arc::clone(&c)).await);
    assert!(!twice(Arc::clone(&b)).await);
    assert!(twice(Arc::clone(&a)).await);
    assert!(!twice(Arc::clone(&c)).await, "b came first");
    assert!(twice(Arc::clone(&b)).await);
    assert!(twice(Arc::clone(&c)).await);
}

/// A connection that ends leaves the line: while it waits, once it was called and has not run, and
/// in the middle of its turn. The next one is called each time.
#[tokio::test]
async fn one_that_ends_leaves_the_line() {
    // While it waits.
    let line = Arc::<Line>::default();
    let (a, b, c) = (line.spot(), line.spot(), line.spot());
    assert!(!reads(&a).await && !reads(&b).await && !reads(&c).await);
    drop(b);
    assert_eq!(line.0.lock().unwrap().waiting.len(), 1, "c alone waits");
    assert!(reads(&a).await && reads(&c).await);
    drop((a, c));
    assert_eq!(line.0.lock().unwrap().turn, None);

    // Called, and gone before it ran.
    let (a, b) = (line.spot(), line.spot());
    assert!(!reads(&a).await && !reads(&b).await);
    drop(a);
    assert!(reads(&b).await, "the turn went with the one that had it");

    // In its turn, as a panic would leave it.
    let (a, b) = (line.spot(), line.spot());
    assert!(!reads(&a).await && !reads(&b).await);
    a.begin();
    assert!(!reads(&b).await, "control: a has the turn");
    drop(a);
    assert!(reads(&b).await);
}

/// The same through whole tasks: some are cut (aborted), some end at a stop that they wait for
/// beside their bytes, all while they are in line, and those that are left go on in order.
#[tokio::test]
async fn connections_that_are_cut_or_stopped_hold_nobody_up() {
    let (line, log) = (Arc::<Line>::default(), Log::default());
    let greedy = |me| greedy(Arc::clone(&line), me, usize::MAX, Arc::clone(&log));
    let cut = tokio::spawn(greedy(0));
    let (stop, stopped) = oneshot::channel::<()>();
    let work = greedy(1);
    let told = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = stopped => {}
            () = work => {}
        }
    });
    let left: Vec<_> = [2, 3].map(|me| tokio::spawn(greedy(me))).into();
    let turns = |me| {
        let log = Arc::clone(&log);
        move || log.lock().unwrap().iter().filter(|(w, _)| *w == me).count()
    };
    let begun = async {
        while turns(3)() < 3 {
            yield_now().await;
        }
    };
    tokio::time::timeout(LONG, begun).await.unwrap();
    cut.abort();
    assert!(cut.await.unwrap_err().is_cancelled());
    stop.send(()).unwrap();
    told.await.unwrap();
    log.lock().unwrap().clear();
    let more = async {
        while turns(3)() < 5 {
            yield_now().await;
        }
    };
    tokio::time::timeout(LONG, more).await.unwrap();
    assert_eq!((turns(0)(), turns(1)()), (0, 0));
    let order: Vec<_> = log.lock().unwrap().iter().map(|(w, _)| *w).collect();
    assert!(order.windows(2).all(|w| w[0] != w[1]), "{order:?}");
    for task in left {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    let standing = line.0.lock().unwrap();
    assert!(standing.waiting.is_empty() && standing.turn.is_none());
}

/// No wake is lost: many connections, each fed a little at a time from another thread, all get
/// everything in order.
#[tokio::test]
async fn everything_arrives() {
    const EACH: usize = 40_000;
    let line = Arc::<Line>::default();
    let (mut readers, mut fars) = (JoinSet::new(), Vec::new());
    let done = Arc::new(AtomicUsize::new(0));
    for _ in 0..50 {
        let (near, far) = duplex(700);
        fars.push(far);
        let (spot, done) = (line.spot(), Arc::clone(&done));
        let mut s = InLine::new(near, Arc::clone(&spot));
        readers.spawn(spot.turns(async move {
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            assert!(
                got.iter()
                    .enumerate()
                    .all(|(i, b)| usize::from(*b) == i % 251)
            );
            assert_eq!(got.len(), EACH);
            s.write_all(b"ok").await.unwrap();
            done.fetch_add(1, Ordering::SeqCst);
        }));
    }
    let writer = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut all = JoinSet::new();
            for mut far in fars {
                all.spawn(async move {
                    let bytes: Vec<u8> = (0..=250u8).cycle().take(EACH).collect();
                    for piece in bytes.chunks(333) {
                        far.write_all(piece).await.unwrap();
                    }
                    far.shutdown().await.unwrap();
                    let mut ok = [0; 2];
                    far.read_exact(&mut ok).await.unwrap();
                });
            }
            all.join_all().await;
        });
    });
    let all = async { while readers.join_next().await.transpose().unwrap().is_some() {} };
    tokio::time::timeout(LONG, all)
        .await
        .expect("a wake was lost");
    writer.join().unwrap();
    assert_eq!(done.load(Ordering::SeqCst), 50);
}
