#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::time::Duration;

use super::testkit::{KEY, LOCKED, kept, start};
use super::*;
use crate::rpc::testkit::recorder;
use crate::sandbox::limit_kit::{Site, bounded};
use sally_core::recording::open;

/// The file's header has the session, the locked key and random bytes of its own, and nothing of the
/// key; two recordings with one key differ in their random bytes.
#[tokio::test]
async fn a_recording_begins_with_its_header() {
    let (one, two) = (kept("header-1").await, kept("header-2").await);
    let bytes = [&one, &two].map(|k| std::fs::read(&k.path).unwrap());
    let [one, two] = [&bytes[0], &bytes[1]].map(|b| {
        let file = open::Recording::parse(b).unwrap();
        assert_eq!(file.frames().count(), 0);
        file.header().clone()
    });
    assert_eq!((one.id.as_str(), &*one.locked), ("s-1", LOCKED));
    assert_ne!(one.random, [0; KEY_BYTES]);
    assert_ne!(one.random, two.random);
    assert!(!bytes[0].windows(KEY_BYTES).any(|w| w == KEY));
}

/// Each frame is in the file, with its number and the chain that its entry names, before it is
/// answered for; the close counts them.
#[tokio::test]
async fn frames_are_written_in_their_order_and_counted() {
    let k = kept("order").await;
    let texts = [
        (Kind::Request, "ask"),
        (Kind::Answer, "say"),
        (Kind::Request, "again"),
        (Kind::End, "stopped"),
    ];
    let mut chains = Vec::new();
    for (n, (kind, text)) in texts.into_iter().enumerate() {
        let frame = k.recording.frame(kind, text.into()).await.unwrap();
        assert_eq!(frame.number, u64::try_from(n).unwrap());
        chains.push(frame.chain);
        assert_eq!(k.chains(), chains);
    }
    let want: Vec<_> = texts.map(|(k, t)| (k, t.as_bytes().to_vec())).into();
    assert_eq!(k.frames(), want);
    let closed = k.recording.close().await.unwrap();
    assert_eq!(
        closed.told(),
        json!({"frames": 4, "chain": hex(chains[3].link())})
    );
}

/// A recording without a chat closes with the chain of its header: `session.stop` covers that too.
#[tokio::test]
async fn a_recording_without_a_chat_has_its_headers_chain() {
    let k = kept("empty").await;
    let bytes = std::fs::read(&k.path).unwrap();
    let chain = open::Recording::parse(&bytes).unwrap().chain();
    let closed = k.recording.close().await.unwrap();
    assert_eq!(closed, Closed { frames: 0, chain });
}

/// After a failure nothing is written any more, also once the file is as it was again: a number
/// that was used is not used for other bytes. A recording that failed has no close.
#[tokio::test]
async fn a_failed_frame_is_the_last() {
    let k = kept("failed").await;
    let frame = |text: &'static str| k.recording.frame(Kind::Request, text.into());
    frame("ask").await.unwrap();
    let before = std::fs::read(&k.path).unwrap();
    let aside = k.path.with_extension("aside");
    std::fs::rename(&k.path, &aside).unwrap();
    assert_eq!(frame("lost").await, Err(RecordFault::Failed));
    std::fs::rename(&aside, &k.path).unwrap();
    assert_eq!(frame("other").await, Err(RecordFault::Failed));
    assert_eq!(std::fs::read(&k.path).unwrap(), before);
    assert_eq!(k.recording.close().await, None);
}

/// A text past its kind's bound is no frame and ends the recording; one at the bound is one.
#[tokio::test]
async fn a_text_past_its_bound_ends_the_recording() {
    let k = kept("long").await;
    let most = Bytes::from(vec![b'x'; Kind::Request.most()]);
    k.recording.frame(Kind::Request, most).await.unwrap();
    let more = Bytes::from(vec![b'x'; Kind::Request.most() + 1]);
    let refused = k.recording.frame(Kind::Request, more).await;
    assert_eq!(refused, Err(RecordFault::Failed));
}

/// A request goes in only while the largest answer fits behind it. An answer is not asked: its
/// request left the room.
#[tokio::test]
async fn a_chat_that_might_not_fit_is_refused_and_the_rest_is_whole() {
    let k = kept("full").await;
    let answer = Bytes::from(vec![b'x'; Kind::Answer.most()]);
    for n in 0..3 {
        let request = k.recording.frame(Kind::Request, "ask".into()).await;
        assert_eq!(request.unwrap().number, 2 * n);
        let answer = k.recording.frame(Kind::Answer, answer.clone()).await;
        assert_eq!(answer.unwrap().number, 2 * n + 1);
    }
    let length = std::fs::metadata(&k.path).unwrap().len();
    let refused = k.recording.frame(Kind::Request, "ask".into()).await;
    assert_eq!(refused, Err(RecordFault::Full));
    assert_eq!(std::fs::metadata(&k.path).unwrap().len(), length);
    // What stands there is whole, and is closed as that.
    assert_eq!(k.recording.close().await.unwrap().frames, 6);
}

#[test]
fn a_chat_fits_to_the_last_byte() {
    let request = 100;
    let largest = u64::try_from(Kind::Answer.most() + 2 * FRAME_OVERHEAD + request).unwrap();
    let last = MAX_FILE - largest;
    assert!(fits(0, request));
    assert!(fits(last, request));
    assert!(!fits(last + 1, request));
    assert!(!fits(last, request + 1));
    assert!(!fits(u64::MAX, request));
    assert_eq!(MAX_FILE, 67_108_864);
}

/// Once the close was asked for, no frame begins, though the close itself still waits; and a frame
/// that was being written is waited for.
#[tokio::test]
async fn a_close_waits_for_a_frame_and_lets_none_begin() {
    let k = kept("close").await;
    let frame = |text: &'static str| {
        let recording = k.recording.clone();
        tokio::spawn(async move { recording.frame(Kind::Request, text.into()).await })
    };
    frame("ask").await.unwrap().unwrap();
    let held = k.recording.hangs();
    let closing = k.recording.close();
    let late = frame("late");
    let closing = tokio::spawn(closing);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!closing.is_finished() && !late.is_finished());
    drop(held);
    assert_eq!(late.await.unwrap(), Err(RecordFault::Failed));
    assert_eq!(closing.await.unwrap().unwrap().frames, 1);
    // Closed: a second close has nothing, and no frame comes after it.
    assert_eq!(k.recording.close().await, None);
    assert_eq!(k.frames().len(), 1);
}

/// A disk that hangs holds up a stop's close for no longer than the stop's limit, and what it
/// answers then is a recording that is not whole. Control: in-test, first, a close that nothing
/// holds up has its count.
#[tokio::test]
async fn a_close_at_a_stop_waits_no_longer_than_the_stops_limit() {
    let limited = |site: &Site| recorder("s-1").1.ending_in(site.ending());
    let k = kept("in-time").await;
    let site = Site::make("recording-in-time");
    let closed = k.recording.close_at_stop(&limited(&site)).await;
    assert_eq!(closed.unwrap().frames, 0, "control");

    let k = kept("hangs").await;
    let site = Site::make("recording-hangs");
    let _held = k.recording.hangs();
    let closed = bounded(k.recording.close_at_stop(&limited(&site))).await;
    assert_eq!(closed, None);
}

/// A recording that was full takes no chat any more, not one that would fit either: it ends the
/// session, and what is in it closes whole. The operator is told once.
#[tokio::test]
async fn a_full_recording_takes_no_shorter_chat() {
    const MIB: usize = 1024 * 1024;
    let k = kept("no-shorter").await;
    // 45 MiB: the longest chat and answer, 21, do not fit any more, and a short one's 16 do.
    for (kind, mib) in [
        (Kind::Request, 5),
        (Kind::Answer, 16),
        (Kind::Request, 5),
        (Kind::Answer, 16),
        (Kind::Answer, 3),
    ] {
        let text = Bytes::from(vec![b'x'; mib * MIB]);
        k.recording.frame(kind, text).await.unwrap();
    }
    let written = std::fs::metadata(&k.path).unwrap().len();
    assert!(fits(written, 2) && !fits(written, 5 * MIB));
    let longest = Bytes::from(vec![b'x'; 5 * MIB]);
    let refused = k.recording.frame(Kind::Request, longest).await;
    assert_eq!(refused, Err(RecordFault::Full));
    let said = k.said().await;
    assert_eq!(said.matches("the recording is full").count(), 1, "{said}");
    let short = k.recording.frame(Kind::Request, "hi".into()).await;
    assert_eq!(short, Err(RecordFault::Full), "nothing failed");
    let said = k.said().await;
    assert!(!said.contains("the recording is full"), "{said}");
    assert_eq!(k.recording.close().await.unwrap().frames, 5);
}

/// The close looks at the file once more: what was done to it after the last frame is found.
/// Control: [`frames_are_written_in_their_order_and_counted`].
#[tokio::test]
async fn a_file_changed_after_its_last_frame_does_not_close() {
    let k = kept("changed").await;
    let frame = k.recording.frame(Kind::Request, "ask".into()).await;
    frame.unwrap();
    std::fs::remove_file(&k.path).unwrap();
    assert_eq!(k.recording.close().await, None);
}

/// The first fault is told, and no other.
#[tokio::test]
async fn one_fault_is_told() {
    let mut k = kept("told").await;
    k.recording.ended_by(RecordFault::Full);
    k.recording.ended_by(RecordFault::Failed);
    assert_eq!(k.fault.recv().await, Some(RecordFault::Full));
    assert!(k.fault.try_recv().is_err());
}

/// No file, no recording: the start is told why.
#[tokio::test]
async fn a_recording_that_cannot_be_made_says_why() {
    let nowhere = Path::new("/nonexistent/s-1").to_owned();
    let log = Oplog::new(std::io::sink());
    let e = Recording::begin(nowhere, "s-1".to_owned(), start(), log.clone()).await;
    assert!(matches!(e, Err(BeginError::File(_))));
    let nowhere = Path::new("/nonexistent/s-1").to_owned();
    let e = Recording::begin(nowhere, "No Id".to_owned(), start(), log).await;
    assert!(matches!(e, Err(BeginError::Seal(SealError::Header))));
}

/// `session.start` names the key by two hashes, and has no part of either copy.
#[test]
fn a_start_says_whether_it_is_recorded_and_for_whom() {
    use sha2::{Digest as _, Sha256};

    assert_eq!(started(None), json!({"kind": "none"}));
    assert_eq!(
        started(Some(&start())),
        json!({
            "kind": "conversation",
            "locked_key_sha256": hex(&Sha256::digest(LOCKED)),
            "configured_key_sha256": "c".repeat(64),
        })
    );
}

/// Nothing prints the key. A recording prints its session and that there is more.
#[tokio::test]
async fn nothing_prints_a_key() {
    let recording = format!("{:?}", kept("debug").await.recording);
    assert_eq!(recording, r#"Recording { session: "s-1", .. }"#);
    let printed = format!("{:?} {recording}", start());
    assert!(printed.contains("redacted"), "{printed}");
    assert!(!printed.contains("7, 7"), "{printed}");
}

/// The key's place is wiped when it is dropped: this does not build with a type there that is not.
#[test]
fn a_dropped_key_is_wiped() {
    fn wiped_when_dropped<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let start = start();
    wiped_when_dropped(&*start.key.0);
}

/// `sallyd` writes recordings and never opens one: no source of the product names the half that
/// does. Control: the tests here do, and the same search finds them.
#[test]
fn sallyd_names_nothing_that_opens_a_recording() {
    fn sources(folder: &Path, all: &mut Vec<(std::path::PathBuf, String)>) {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, all);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                all.push((path, text));
            }
        }
    }
    let opens = |text: &str| {
        let text: String = text.split_whitespace().collect();
        ["Opener", ".opener(", "recording::open", "open::Recording"]
            .iter()
            .any(|name| text.contains(name))
            || text.split("recording::{").skip(1).any(|rest| {
                let names = rest.split('}').next().unwrap_or_default();
                names
                    .split(',')
                    .any(|n| n == "open" || n.starts_with("open::"))
            })
    };
    let mut all = Vec::new();
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut all);
    let of_tests = |path: &Path| {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        name.ends_with("tests") || name.ends_with("testkit")
    };
    let (tests, product): (Vec<_>, Vec<_>) = all.iter().partition(|(path, _)| of_tests(path));
    assert!(product.len() > 100, "{}", product.len());
    for (path, text) in product {
        assert!(!opens(text), "{}", path.display());
    }
    assert!(tests.iter().any(|(_, text)| opens(text)));
}
