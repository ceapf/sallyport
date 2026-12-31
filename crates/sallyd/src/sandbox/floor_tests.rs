#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::mpsc::channel;

use super::*;

/// Short waits, the longer ones far enough apart to tell which of them ran out.
const SHORT: Times = Times {
    poll: Duration::from_millis(5),
    quiet: Duration::from_millis(300),
    last: Duration::from_millis(300),
    confirm: Duration::from_millis(100),
    look: Duration::from_millis(1),
    again: Duration::from_millis(50),
};
/// Longer than any wait here takes, for what must come.
const LONG: Duration = Duration::from_secs(20);

fn failed<T>() -> Result<T, ReadError> {
    Err(ReadError::Failed("no".into()))
}

/// A container whose answers are set: the last of each list is given again and again.
struct Fake {
    freeze: Result<(), ReadError>,
    frozen: Mutex<VecDeque<Result<bool, ReadError>>>,
    kill: Mutex<VecDeque<Result<(), ReadError>>>,
    did: Mutex<Vec<&'static str>>,
}

impl Fake {
    fn new(
        freeze: Result<(), ReadError>,
        frozen: impl IntoIterator<Item = Result<bool, ReadError>>,
        kill: impl IntoIterator<Item = Result<(), ReadError>>,
    ) -> Self {
        Self {
            freeze,
            frozen: Mutex::new(frozen.into_iter().collect()),
            kill: Mutex::new(kill.into_iter().collect()),
            did: Mutex::default(),
        }
    }

    /// Freezes at once, and is gone at the first kill.
    fn good() -> Self {
        Self::new(Ok(()), [Ok(true)], [Err(ReadError::Gone)])
    }

    fn did(&self) -> Vec<&'static str> {
        self.did.lock().unwrap().clone()
    }
}

fn next<T: Clone>(answers: &Mutex<VecDeque<T>>) -> T {
    let mut answers = answers.lock().unwrap();
    if answers.len() > 1 {
        answers.pop_front().unwrap()
    } else {
        answers.front().unwrap().clone()
    }
}

impl Hold for Fake {
    fn freeze(&self) -> Result<(), ReadError> {
        self.did.lock().unwrap().push("freeze");
        self.freeze.clone()
    }

    fn frozen(&self) -> Result<bool, ReadError> {
        next(&self.frozen)
    }

    fn kill(&self) -> Result<(), ReadError> {
        self.did.lock().unwrap().push("kill");
        next(&self.kill)
    }
}

/// What the judge told, and what the slot held at that moment.
#[derive(Default)]
struct Told {
    slot: Option<Arc<Slot>>,
    acted: Mutex<Vec<Held>>,
    again: Mutex<Vec<Held>>,
    /// The number that each of `again` came with.
    kills: Mutex<Vec<u32>>,
    before: Mutex<Vec<Option<Breach>>>,
}

impl Tell for Told {
    fn acted(&self, held: Held) {
        if let Some(slot) = &self.slot {
            self.before
                .lock()
                .unwrap()
                .push(slot.state().breach.clone());
        }
        self.acted.lock().unwrap().push(held);
    }

    fn again(&self, held: Held, kills: u32) {
        self.again.lock().unwrap().push(held);
        self.kills.lock().unwrap().push(kills);
    }
}

fn low() -> Why {
    Why::Below {
        filesystem: "state".into(),
        free: 1,
        floor: 2,
    }
}

/// The judge, given one breach, to its end. What it left in the slot.
fn judged(hold: &Fake, tell: &Told, slot: &Slot) -> Option<Breach> {
    let (tx, rx) = channel();
    tx.send(Seen::Enough).unwrap();
    tx.send(Seen::Breach(low())).unwrap();
    judge(&rx, hold, slot, tell, &SHORT);
    slot.take()
}

#[test]
fn the_products_waits_are_the_documented_ones() {
    let ms = |d: Duration| d.as_millis();
    let t = TIMES;
    assert_eq!(
        [t.poll, t.quiet, t.last, t.confirm, t.look, t.again].map(ms),
        [250, 4750, 250, 100, 1, 10_000]
    );
    // A reading, its wait and the freeze stay under half a second, and `NO_READING` is true.
    assert!(t.poll + t.confirm + t.look < Duration::from_millis(500));
    assert_eq!(t.quiet + t.last, Duration::from_secs(5));
}

#[test]
fn a_breach_freezes_and_its_entry_says_so() {
    let (hold, tell, slot) = (Fake::good(), Told::default(), Slot::default());
    let b = judged(&hold, &tell, &slot).unwrap();
    assert_eq!((b.why.clone(), b.held()), (low(), Held::Frozen));
    assert!(slot.breached(), "also once the breach is taken");
    assert_eq!(
        hold.did(),
        ["freeze", "kill"],
        "the kill is that of the end"
    );
    assert_eq!(*tell.acted.lock().unwrap(), [Held::Frozen]);
    assert_eq!(*tell.again.lock().unwrap(), []);
}

/// A freeze that is refused, or not seen in time, or whose state cannot be read, ends in the
/// thread's own kill. One that is seen late, but in time, does not.
#[test]
fn a_freeze_that_fails_is_a_kill() {
    let kill = || [Ok(()), Err(ReadError::Gone)];
    let kills = |hold: &Fake| hold.did().iter().filter(|d| **d == "kill").count();
    for (what, hold) in [
        ("refused", Fake::new(failed(), [Ok(true)], kill())),
        ("never", Fake::new(Ok(()), [Ok(false)], kill())),
        ("unread", Fake::new(Ok(()), [failed()], kill())),
    ] {
        assert_eq!(act(&hold, &SHORT), Held::Killed, "{what}");
        assert_eq!(kills(&hold), 1, "{what}");
    }
    let late = Fake::new(Ok(()), [Ok(false), failed(), Ok(true)], kill());
    let patient = Times {
        confirm: LONG,
        ..SHORT
    };
    assert_eq!(act(&late, &patient), Held::Frozen);
    assert_eq!(kills(&late), 0);
}

/// The freeze is given its whole time.
#[test]
fn a_freeze_has_its_time() {
    let hold = Fake::new(Ok(()), [Ok(false)], [Ok(())]);
    let begun = Instant::now();
    assert_eq!(act(&hold, &SHORT), Held::Killed);
    assert!(begun.elapsed() >= SHORT.confirm);
}

#[test]
fn what_was_done_has_one_of_four_names() {
    let gone = || Err(ReadError::Gone);
    let of = |hold: &Fake| act(hold, &SHORT).as_str();
    assert_eq!(of(&Fake::good()), "frozen");
    assert_eq!(of(&Fake::new(failed(), [Ok(false)], [Ok(())])), "killed");
    assert_eq!(of(&Fake::new(failed(), [Ok(false)], [failed()])), "failed");
    // Ended before the freeze, while it was awaited, and before the kill.
    assert_eq!(of(&Fake::new(gone(), [Ok(false)], [failed()])), "gone");
    let during = [Ok(false), Err(ReadError::Gone)];
    assert_eq!(of(&Fake::new(Ok(()), during, [failed()])), "gone");
    assert_eq!(of(&Fake::new(failed(), [Ok(false)], [gone()])), "gone");
}

/// The breach is in the slot before the container is touched, and what was done is in it before
/// the loop hears of it.
#[test]
fn the_breach_is_there_before_the_act() {
    struct Looks(Arc<Slot>, Mutex<Vec<Option<Breach>>>);
    impl Hold for Looks {
        fn freeze(&self) -> Result<(), ReadError> {
            self.1.lock().unwrap().push(self.0.state().breach.clone());
            Ok(())
        }
        fn frozen(&self) -> Result<bool, ReadError> {
            Ok(true)
        }
        fn kill(&self) -> Result<(), ReadError> {
            Err(ReadError::Gone)
        }
    }
    let slot = Arc::new(Slot::default());
    let hold = Looks(Arc::clone(&slot), Mutex::default());
    let tell = Told {
        slot: Some(Arc::clone(&slot)),
        ..Told::default()
    };
    let (tx, rx) = channel();
    tx.send(Seen::Breach(low())).unwrap();
    judge(&rx, &hold, &slot, &tell, &SHORT);
    let breach = |held| Some(Breach { why: low(), held });
    assert_eq!(*hold.1.lock().unwrap(), [breach(None)]);
    assert_eq!(*tell.before.lock().unwrap(), [breach(Some(Held::Frozen))]);
    assert_eq!(breach(None).unwrap().held(), Held::Gone);
}

/// A session that does not end is killed again and again; `held` then says so. A kill that the
/// kernel refuses leaves what the act did.
#[test]
fn what_stays_is_killed_until_it_is_gone() {
    let kills = [failed(), Ok(()), Ok(()), Err(ReadError::Gone)];
    let hold = Fake::new(Ok(()), [Ok(true)], kills);
    let (tell, slot) = (Told::default(), Slot::default());
    let begun = Instant::now();
    let b = judged(&hold, &tell, &slot).unwrap();
    assert!(begun.elapsed() >= SHORT.again * 4);
    assert_eq!(b.held(), Held::Killed);
    assert_eq!(hold.did(), ["freeze", "kill", "kill", "kill", "kill"]);
    let again = [Held::Failed, Held::Killed, Held::Killed];
    assert_eq!(*tell.again.lock().unwrap(), again);
    let hold = Fake::new(Ok(()), [Ok(true)], [failed(), Err(ReadError::Gone)]);
    let b = judged(&hold, &Told::default(), &Slot::default()).unwrap();
    assert_eq!(b.held(), Held::Frozen);
}

/// What stays for a long time is killed at every wait, and told of ever less often: each of the
/// first ten kills, then one each time their number doubles.
#[test]
fn a_repeated_kill_is_told_ever_less_often() {
    let kills = std::iter::repeat_n(Ok(()), 100).chain([Err(ReadError::Gone)]);
    let hold = Fake::new(Ok(()), [Ok(true)], kills);
    let (tell, slot) = (Told::default(), Slot::default());
    let (tx, rx) = channel();
    tx.send(Seen::Breach(low())).unwrap();
    let times = Times {
        again: SHORT.look,
        ..SHORT
    };
    judge(&rx, &hold, &slot, &tell, &times);
    let killed = hold.did().iter().filter(|d| **d == "kill").count();
    assert_eq!(killed, 101, "the last found it gone");
    let told: Vec<u32> = (1..=10).chain([20, 40, 80]).collect();
    assert_eq!(*tell.kills.lock().unwrap(), told);
}

/// The end of the watch ends the judge while it waits for the session's end.
#[test]
fn a_closed_slot_ends_the_judge() {
    let slot = Arc::new(Slot::default());
    let (tx, rx) = channel();
    tx.send(Seen::Breach(low())).unwrap();
    let (done, end) = channel();
    let judging = Arc::clone(&slot);
    std::thread::spawn(move || {
        let hold = Fake::new(Ok(()), [Ok(true)], [Ok(())]);
        let times = Times {
            again: LONG * 9,
            ..SHORT
        };
        judge(&rx, &hold, &judging, &Told::default(), &times);
        done.send(hold.did()).unwrap();
    });
    while slot
        .state()
        .breach
        .as_ref()
        .is_none_or(|b| b.held.is_none())
    {
        std::thread::sleep(SHORT.look);
    }
    assert_eq!(slot.close().unwrap().held(), Held::Frozen);
    assert_eq!(end.recv_timeout(LONG).unwrap(), ["freeze"]);
    assert_eq!(slot.close(), None, "taken once");
}

/// With the slot closed first, as at every end of a session, nothing is done to the container.
#[test]
fn nothing_is_done_once_nobody_watches() {
    let (hold, tell, slot) = (Fake::good(), Told::default(), Slot::default());
    assert_eq!(slot.close(), None);
    assert_eq!(judged(&hold, &tell, &slot), None);
    without_a_judge(&hold, &slot, &tell, &SHORT);
    assert!(!slot.breached());
    assert!(hold.did().is_empty() && tell.acted.lock().unwrap().is_empty());
}

/// It kills at once, and again until the container is gone.
#[test]
fn a_judge_that_panics_kills() {
    let killed = || Fake::new(Ok(()), [Ok(true)], [Ok(()), Err(ReadError::Gone)]);
    let (hold, tell, slot) = (killed(), Told::default(), Slot::default());
    without_a_judge(&hold, &slot, &tell, &SHORT);
    let b = slot.take().unwrap();
    let why = Why::Unread("the judge of the free space has ended".into());
    assert_eq!((b.why.clone(), b.held()), (why, Held::Killed));
    assert_eq!(hold.did(), ["kill", "kill"]);
    assert_eq!(*tell.acted.lock().unwrap(), [Held::Killed]);
    // A breach that was there keeps its reason.
    let slot = Slot::default();
    assert!(slot.put(low()));
    without_a_judge(&killed(), &slot, &tell, &SHORT);
    let b = slot.take().unwrap();
    assert_eq!((b.why.clone(), b.held()), (low(), Held::Killed));
}

#[tokio::test]
async fn the_loop_hears_of_the_act() {
    let slot = Arc::new(Slot::default());
    let judging = Arc::clone(&slot);
    std::thread::spawn(move || judged_there(&judging));
    tokio::time::timeout(LONG, slot.told()).await.unwrap();
    assert_eq!(slot.take().unwrap().held(), Held::Frozen);
    // And of a judge that panicked.
    let slot = Slot::default();
    without_a_judge(&Fake::good(), &slot, &Told::default(), &SHORT);
    tokio::time::timeout(LONG, slot.told()).await.unwrap();
}

fn judged_there(slot: &Slot) {
    let (tx, rx) = channel();
    tx.send(Seen::Breach(low())).unwrap();
    judge(&rx, &Fake::good(), slot, &Told::default(), &SHORT);
}

/// A hung reading: none comes, the reader is still there. After both waits, not after one, it is
/// a breach. Another session's judge, whose reader goes on, sees none meanwhile.
#[test]
fn no_reading_for_long_is_a_breach_of_that_session_alone() {
    let (_hung, rx) = channel();
    let (tx, other) = channel();
    let (stop, stopped) = channel();
    let reader = std::thread::spawn(move || read_on(|| Seen::Enough, &tx, &stopped, SHORT.poll));
    // Longer waits than the hung one's, so that a loaded machine does not make them run out.
    let patient = Times {
        last: Duration::from_secs(5),
        ..SHORT
    };
    let watching = std::thread::spawn(move || verdict(&other, &patient));
    let begun = Instant::now();
    assert_eq!(verdict(&rx, &SHORT), Why::Unread(NO_READING.into()));
    assert!(begun.elapsed() >= SHORT.quiet + SHORT.last);
    assert!(!watching.is_finished(), "the other session goes on");
    stop.send(()).unwrap();
    reader.join().unwrap();
    assert_eq!(watching.join().unwrap(), Why::Unread(NO_READER.into()));
}

/// A reading that comes in the second wait is no breach: what the judge acts on is the next one.
#[test]
fn a_late_reading_is_no_breach() {
    let (tx, rx) = channel();
    let patient = Times {
        last: LONG,
        ..SHORT
    };
    let judging = std::thread::spawn(move || verdict(&rx, &patient));
    std::thread::sleep(SHORT.quiet + SHORT.quiet / 2);
    tx.send(Seen::Enough).unwrap();
    tx.send(Seen::Breach(low())).unwrap();
    assert_eq!(judging.join().unwrap(), low());
}

#[test]
fn the_reader_reads_until_it_is_told_to_end() {
    // A breach is its last reading.
    let (tx, rx) = channel();
    let (_stop, stopped) = channel();
    let mut readings = VecDeque::from([Seen::Enough, Seen::Enough, Seen::Breach(low())]);
    let begun = Instant::now();
    read_on(|| readings.pop_front().unwrap(), &tx, &stopped, SHORT.poll);
    assert!(begun.elapsed() >= SHORT.poll * 2);
    drop(tx);
    let got: Vec<Seen> = rx.iter().collect();
    assert_eq!(got, [Seen::Enough, Seen::Enough, Seen::Breach(low())]);
    // Told to end, or with nobody left to tell it, or no judge: one reading each.
    let once = |tx: Sender<Seen>, stopped: Receiver<()>| {
        let mut n = 0;
        let look = || {
            n += 1;
            assert!(n < 2, "it went on");
            Seen::Enough
        };
        read_on(look, &tx, &stopped, LONG);
    };
    let (tx, _rx) = channel();
    let (stop, stopped) = channel();
    stop.send(()).unwrap();
    once(tx, stopped);
    let (tx, _rx) = channel();
    let (stop, stopped) = channel();
    drop(stop);
    once(tx, stopped);
    let (tx, rx) = channel();
    drop(rx);
    let (_stop, stopped) = channel();
    once(tx, stopped);
}

/// Each filesystem is judged before the next is read, so one that is slow or hangs holds back no
/// breach read before it. One that cannot be read is a breach that names it and why.
#[test]
fn a_look_waits_for_no_later_filesystem() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let watch = |state| super::super::disk::watch(dir, state, &[], dir).unwrap();
    let both: Vec<Watched> = watch(true).into_iter().chain(watch(false)).collect();
    let floor = DiskFloor {
        min_bytes: 2,
        percent: 0,
    };
    let of = |state: std::io::Result<u64>| {
        let asked = Mutex::new(Vec::new());
        let state = Mutex::new(Some(state));
        let read = |w: &Watched| {
            asked.lock().unwrap().push(w.label.clone());
            let free = match w.state {
                true => state.lock().unwrap().take().unwrap()?,
                false => 5,
            };
            Ok(Space {
                free,
                total: 9,
                used: 4,
            })
        };
        let seen = look(&both, &floor, read, |_| ());
        (seen, asked.into_inner().unwrap())
    };
    let (seen, asked) = of(Ok(3));
    assert_eq!((seen, asked.len()), (Seen::Enough, 2), "control: both");
    let (seen, asked) = of(Ok(1));
    assert_eq!((seen, asked), (Seen::Breach(low()), vec!["state".into()]));
    let (seen, asked) = of(Err(std::io::Error::other("stale handle")));
    let why = Why::Unread("state: stale handle".into());
    assert_eq!((seen, asked.len()), (Seen::Breach(why), 1));
}

/// The look over real filesystems: in their order, `used` of the state's alone, and the first one
/// below the floor ends it.
#[test]
fn a_look_names_the_first_filesystem_below_the_floor() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let floor = |min_bytes| DiskFloor {
        min_bytes,
        percent: 0,
    };
    let state = super::super::disk::watch(dir, true, &[], dir).unwrap();
    let audit = super::super::disk::watch(dir, false, &[], dir).unwrap();
    let heard = Mutex::new(Vec::new());
    let used = |n| heard.lock().unwrap().push(n);
    let look = |watched: &[Watched], floor: &DiskFloor, used| {
        super::look(watched, floor, Watched::space, used)
    };
    assert_eq!(look(&state, &floor(0), used), Seen::Enough);
    assert_eq!(heard.lock().unwrap().len(), 1);
    assert!(heard.lock().unwrap()[0] > 0);
    assert_eq!(look(&audit, &floor(0), used), Seen::Enough);
    assert_eq!(heard.lock().unwrap().len(), 1, "only the state's");
    match look(&audit, &floor(u64::MAX), used) {
        Seen::Breach(Why::Below {
            filesystem,
            free,
            floor,
        }) => {
            assert_eq!((filesystem.as_str(), floor), ("audit", u64::MAX));
            assert!(free > 0);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        look(&state, &floor(u64::MAX), used),
        Seen::Breach(Why::Below { .. })
    ));
    assert_eq!(heard.lock().unwrap().len(), 1, "not below the floor");
}
