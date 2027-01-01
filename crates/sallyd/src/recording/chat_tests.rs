#![allow(clippy::unwrap_used)]

use std::time::Duration;

use super::*;
use sally_core::recording::Chain;

fn frame(number: u64) -> Frame {
    Frame {
        number,
        chain: Chain::begin(&number.to_be_bytes()),
    }
}

/// The entry names what is in the file, with the chain of the last of the chat's frames.
#[test]
fn a_chat_tells_of_the_frames_it_has() {
    let recorded = Recorded::default();
    assert_eq!(recorded.told(), None);
    let writing = recorded.begin();
    assert_eq!(recorded.told(), None);
    writing.wrote(Kind::Request, frame(4));
    assert_eq!(
        recorded.told(),
        Some(json!({"request": 4, "chain": hex(frame(4).chain.link())}))
    );
    for kind in [Kind::Answer, Kind::End] {
        writing.wrote(kind, frame(5));
        assert_eq!(
            recorded.told(),
            Some(json!({"request": 4, "answer": 5, "chain": hex(frame(5).chain.link())}))
        );
    }
    // Another chat's slot is another one.
    assert_eq!(Recorded::default().told(), None);
}

/// Whoever dropped a chat waits for its frames, and for nothing when none is being written.
#[tokio::test(start_paused = true)]
async fn a_chat_is_settled_once_nothing_is_written_of_it() {
    let recorded = Recorded::default();
    recorded.settled().await;
    let writing = recorded.begin();
    let waited = tokio::time::timeout(Duration::from_secs(60), recorded.settled()).await;
    assert!(waited.is_err());
    let waiting = tokio::spawn({
        let recorded = recorded.clone();
        async move { recorded.settled().await }
    });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    drop(writing);
    waiting.await.unwrap();
    recorded.settled().await;
}

/// A chat that is dropped without a word was left by its peer; else it ends as was said.
#[test]
fn a_dropped_chat_ends_as_whoever_dropped_it_said() {
    let recorded = Recorded::default();
    let writing = recorded.begin();
    assert_eq!(
        (recorded.cut(), writing.cut()),
        (End::PeerGone, End::PeerGone)
    );
    recorded.cut_by(End::Stopped);
    assert_eq!(
        (recorded.cut(), writing.cut()),
        (End::Stopped, End::Stopped)
    );
}
