use std::sync::Mutex;
use std::time::Instant;

use super::*;

/// Each status an exit was called with, and when.
type Exits = Arc<Mutex<Vec<(i32, Instant)>>>;

/// An exit that records each status and when it came, instead of exiting.
fn recorder() -> (Exit, Exits) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let exit: Exit = Arc::new(move |code| log.lock().unwrap().push((code, Instant::now())));
    (exit, seen)
}

const WAIT: Duration = Duration::from_millis(200);

#[test]
fn the_reserved_status_and_the_waits() {
    assert_eq!(RESERVED, 70);
    assert_eq!(LAST_LINE_WAIT, Duration::from_secs(1));
    assert_eq!(END_WAIT, Duration::from_secs(2));
    assert!(
        END_WAIT > LAST_LINE_WAIT,
        "the main thread's line comes first"
    );
}

#[test]
fn a_listener_end_is_told_by_type() {
    assert_eq!(Cause::of_listener(&Ok(())), Cause::ListenerReturned);
    assert_eq!(Cause::of_listener(&Err(no_thread())), Cause::NoThread);
    assert_eq!(
        Cause::of_listener(&Err(io::Error::from_raw_os_error(24))),
        Cause::ListenerFailed(Some(24))
    );
    // The same text in another type is no thread failure.
    let lookalike = io::Error::other("a thread could not be started");
    assert_eq!(
        Cause::of_listener(&Err(lookalike)),
        Cause::ListenerFailed(None)
    );
    assert!(is_no_thread(&no_thread()));
    assert!(!is_no_thread(&io::Error::from_raw_os_error(11)));
    assert!(!is_no_thread(&io::Error::other(io::Error::other(NoThread))));
}

#[test]
fn each_cause_has_its_line() {
    let cases = [
        (
            Cause::ListenerFailed(Some(24)),
            "sally-shim: a listener failed (os error 24); exiting",
        ),
        (
            Cause::ListenerFailed(None),
            "sally-shim: a listener failed; exiting",
        ),
        (
            Cause::ListenerReturned,
            "sally-shim: a listener stopped; exiting",
        ),
        (
            Cause::StalledConnect(Duration::from_millis(5300)),
            "sally-shim: a connect to the server's socket is still pending after 5.3s; exiting",
        ),
        (
            Cause::NoThread,
            "sally-shim: a thread could not be started; exiting",
        ),
        (Cause::Panic, "sally-shim: a thread panicked; exiting"),
    ];
    for (cause, want) in cases {
        assert_eq!(line(cause, false), want);
    }
    assert_eq!(
        line(Cause::Panic, true),
        "sally-shim: a thread panicked; the command was ended; exiting"
    );
    assert_eq!(NoThread.to_string(), "a thread could not be started");
}

#[test]
fn an_end_reaches_the_main_thread_then_exits_after_the_wait() {
    let (exit, seen) = recorder();
    let (e, causes) = ender(WAIT, exit);
    let begun = Instant::now();
    e.end(Cause::NoThread);
    assert_eq!(causes.try_recv().unwrap(), Cause::NoThread);
    let seen = seen.lock().unwrap();
    let [(code, at)] = seen[..] else {
        panic!("{seen:?}")
    };
    assert_eq!(code, 70);
    assert!(at.duration_since(begun) >= WAIT, "exited before the wait");
}

/// A main thread that never reads the cause (busy, or blocked) still sees the process end with
/// the reserved status, within the wait.
#[test]
fn a_main_that_never_reads_still_ends_with_the_reserved_status() {
    let (exit, seen) = recorder();
    let (e, causes) = ender(WAIT, exit);
    drop(causes);
    let begun = Instant::now();
    let other = e.clone();
    thread::spawn(move || other.end(Cause::Panic))
        .join()
        .unwrap();
    let seen = seen.lock().unwrap();
    let [(code, at)] = seen[..] else {
        panic!("{seen:?}")
    };
    assert_eq!(code, 70);
    let took = at.duration_since(begun);
    assert!(took >= WAIT && took < WAIT * 10, "{took:?}");
}

#[test]
fn exit_now_exits_at_once_with_no_cause() {
    let (exit, seen) = recorder();
    let (e, causes) = ender(Duration::from_secs(60), exit);
    let begun = Instant::now();
    e.exit_now();
    assert!(causes.try_recv().is_err());
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, 70);
    assert!(seen[0].1.duration_since(begun) < Duration::from_secs(5));
}

/// A panic on the main thread exits at once (nothing else would read the cause); on any other
/// thread the cause goes to the main thread first.
#[test]
fn a_panic_off_the_main_thread_goes_to_it_and_on_it_exits_at_once() {
    let (exit, seen) = recorder();
    let (e, causes) = ender(Duration::from_secs(60), exit);
    let begun = Instant::now();
    on_panic(&e, true);
    assert!(causes.try_recv().is_err(), "no cause from the main thread");
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(begun.elapsed() < Duration::from_secs(5), "at once");

    let (exit, seen) = recorder();
    let (e, causes) = ender(WAIT, exit);
    on_panic(&e, false);
    assert_eq!(causes.try_recv().unwrap(), Cause::Panic);
    assert_eq!(seen.lock().unwrap()[0].0, 70);

    assert!(format!("{e:?}").contains("Ender"));
}

/// The main thread is the one marked, and only it: a thread spawned from it is not. Run on
/// threads of its own so the test harness's threads stay unmarked.
#[test]
fn only_the_marked_thread_is_the_main_one() {
    let (marked, child) = thread::spawn(|| {
        let before = on_main_thread();
        mark_main();
        let child = thread::spawn(on_main_thread).join().unwrap();
        ((before, on_main_thread()), child)
    })
    .join()
    .unwrap();
    assert_eq!(marked, (false, true), "unmarked before, marked after");
    assert!(!child, "a thread it spawned is not the main one");
}
