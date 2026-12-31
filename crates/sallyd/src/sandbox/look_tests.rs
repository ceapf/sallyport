//! The bound on the looks at the driver's files, on the real clock: a paused one does not go on
//! while a blocking task runs.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

use super::*;

/// No look of these tests comes near it.
const LONG: Duration = Duration::from_secs(600);

/// The limit is what the documents say. Shorter than a stop's wait it is by an assertion that the
/// build checks.
#[test]
fn a_look_may_take_twenty_seconds() {
    assert_eq!(LOOK_LIMIT, Duration::from_secs(20));
}

/// A look's own answer comes through, and so does its own refusal; each leaves the next one free.
#[tokio::test]
async fn what_a_look_says_is_the_answer() {
    let looks = Looks::within(LONG);
    assert_eq!(looks.look(|_| Ok(7)).await.unwrap(), 7);
    let refused = || CardError::Driver("x".to_owned());
    let e = looks.look::<()>(move |_| Err(refused().into())).await;
    assert!(
        matches!(&e, Err(LaunchError::Card(c)) if *c == refused()),
        "{e:?}"
    );
    assert_eq!(looks.look(|_| Ok(8)).await.unwrap(), 8);
}

/// A look that hangs is refused once the limit is over. While it still hangs the next one is
/// refused at once, and nothing of it runs. Once the first has ended, a look is answered again.
#[tokio::test]
async fn a_look_that_hangs_is_given_up_and_no_second_one_begins() {
    let limit = Duration::from_millis(200);
    let mut looks = Looks::within(limit);
    assert!(!looks.hangs(), "none has begun");
    let (release, hangs) = mpsc::channel::<()>();
    let hung = looks.look(move |_| {
        let _ = hangs.recv();
        Ok(())
    });
    let answered = tokio::time::timeout(Duration::from_secs(30), hung).await;
    let e = answered.expect("the look has no limit").unwrap_err();
    assert!(
        matches!(e, LaunchError::Card(CardError::Late(l)) if l == limit),
        "{e:?}"
    );

    // With a long limit, so that only the look that hangs can be what refuses.
    looks.limit = LONG;
    let ran = Arc::new(AtomicBool::new(false));
    let sees = Arc::clone(&ran);
    let second = looks.look(move |_| {
        sees.store(true, Ordering::SeqCst);
        Ok(())
    });
    let e = second.await.unwrap_err();
    assert!(matches!(e, LaunchError::Card(CardError::Unended)), "{e:?}");
    assert!(!ran.load(Ordering::SeqCst), "nothing of it ran");
    assert!(looks.hangs(), "what sallyd says of it when it ends");

    release.send(()).unwrap();
    // Its permit is back once the thread has ended.
    drop(looks.one.acquire().await.unwrap());
    assert!(!looks.hangs());
    assert!(looks.look(|_| Ok(())).await.is_ok());
}
