#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::*;

/// A child that sleeps `secs`, and a pidfd of it.
fn sleeper(secs: &str) -> (std::process::Child, OwnedFd) {
    let child = Command::new("sleep")
        .arg(secs)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let fd = open_pidfd(child.id()).unwrap();
    (child, fd)
}

#[test]
fn the_waiter_wakes_when_its_process_ends() {
    let (mut child, fd) = sleeper("0.3");
    // Control: running, the pidfd is not readable.
    assert!(!has_ended(&fd));
    let began = Instant::now();
    assert_eq!(wait_end(&fd, &AtomicBool::new(false)), Ok(true));
    assert!(began.elapsed() < Duration::from_secs(5));
    assert!(has_ended(&fd));
    child.wait().unwrap();
}

#[test]
fn a_cancelled_waiter_returns_within_a_slice() {
    let (mut child, fd) = sleeper("30");
    let cancel = Arc::new(AtomicBool::new(false));
    let set = Arc::clone(&cancel);
    let setter = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        set.store(true, Ordering::Relaxed);
    });
    let began = Instant::now();
    assert_eq!(wait_end(&fd, &cancel), Ok(false));
    let took = began.elapsed();
    assert!(
        took >= Duration::from_millis(200) && took < Duration::from_secs(3),
        "{took:?}"
    );
    setter.join().unwrap();
    assert!(!has_ended(&fd));
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn a_pid_out_of_range_is_refused() {
    let e = open_pidfd(u32::MAX).unwrap_err();
    assert!(e.contains("out of range"), "{e}");
}
