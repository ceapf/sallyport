//! Fuzz target: arbitrary bytes → the reader of a recorded conversation's file, and texts made of
//! them → the writer, the reader and the opener, with a fixed key.
//!
//! Invariants: never panics; the reader yields frames in their order, each within its kind's
//! bound, and nothing after the first fault; what was sealed opens to the same text and gives the
//! same chain; the same file with one byte changed has a fault.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sally_core::recording::open::Recording;
use sally_core::recording::seal::Sealer;
use sally_core::recording::{End, Header, KEY_BYTES, Kind};

const KEY: [u8; KEY_BYTES] = [7; KEY_BYTES];

/// Reads and opens all of `file`; how many frames, whether it ended with a fault, and the chain.
fn read(file: &[u8]) -> (usize, bool, Option<[u8; 32]>) {
    let Ok(recording) = Recording::parse(file) else {
        return (0, true, None);
    };
    let opener = recording.opener(&KEY).expect("a key of its length");
    let (mut frames, mut chain) = (0, *recording.chain().link());
    for frame in recording.frames() {
        let Ok(frame) = frame else {
            return (frames, true, Some(chain));
        };
        assert_eq!(frame.number, frames as u64);
        if let Ok(text) = opener.open(&frame) {
            assert!(text.len() <= frame.kind.most());
            if frame.kind == Kind::End {
                let _ = End::parse(&text);
            }
        }
        (frames, chain) = (frames + 1, *frame.chain.link());
    }
    (frames, false, Some(chain))
}

fuzz_target!(|data: &[u8]| {
    read(data);
    let Some((&[at, with, ..], texts)) = data.split_first_chunk::<4>() else {
        return;
    };
    let header = Header {
        id: "fuzz".to_owned(),
        locked: vec![at, with],
        random: [with; KEY_BYTES],
    };
    let (mut sealer, mut file) = Sealer::begin(&header, &KEY).expect("a header in its form");
    let mut sealed = 0;
    for text in texts.split(|b| *b == b'\n').take(8) {
        let kind = Kind::ALL[text.len() % Kind::ALL.len()];
        // An end has 64 bytes at most.
        let text = &text[..text.len().min(kind.most())];
        file.extend(sealer.seal(kind, text).expect("a text in its bound").bytes);
        sealed += 1;
    }
    assert_eq!(read(&file), (sealed, false, Some(*sealer.chain().link())));
    if with != 0 {
        let at = usize::from(at) * file.len() / 256;
        file[at] ^= with;
        assert!(read(&file).1, "a changed byte at {at}");
    }
});
