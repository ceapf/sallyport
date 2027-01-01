#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::open::{Fault, Frame, Recording};
use super::seal::{SealError, Sealer};
use super::*;

/// A recording of four frames made once by another implementation (OpenSSL's ChaCha20-Poly1305
/// and HKDF, through Python's `cryptography`), by the table in the module's text: the session's key
/// is the bytes 0 to 31, `sallyd`'s are 128 to 159.
const FIXED: &str = "\
    73616c6c79706f7274207265636f7264696e670a000106736573732d31000a6c6f636b6564206b6579808182\
    838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f3a4f7b5392332c1fc1c5d3a8294feb\
    4c00201364777698804f2d022d88eebff20000000000000000010000000f387e131c5093075d69c1f3b6a6a8\
    343cbef94a1fe144e1210d79b3670d76c27b299ea475ea5ebbfeb1b8849d088219a23e7ab693b0cd7b62f8ed\
    da5dc908d80000000000000001020000000e0bcd059f263ee2619d66a4b5091d9a857b0d610eef6f4f141740\
    af3405d8a6e6e3792580bb6498075ec225d183387f0a0ff5ea3309ef18ad4b48acd94d5c0000000000000002\
    0100000002dee9ab9dd84b3d73512283abd2f9bcac9ecdea84a8e7c997331c8d7d3a202c731175e8a010e723\
    22402f0c4092943da672d50000000000000003030000000948ef14a2b9bddaabaffec38b0d0532b2956d692e\
    84342fbc5e0ea4b25614a73111d106e7092415cc2a56b4d210e2a9505052a46a8415c169b7";
/// Its last link.
const FIXED_LINK: &str = "af32513ce9e860662766a970d73a64d3634159c980761e1f41ddf1a81a9b088e";
const TEXTS: [(Kind, &[u8]); 4] = [
    (Kind::Request, b"{\"messages\":[]}"),
    (Kind::Answer, b"{\"choices\":[]}"),
    (Kind::Request, b"{}"),
    (Kind::End, b"peer-gone"),
];
/// The length of the fixed file's header.
const HEADER: usize = 105;

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let byte = |two: &[u8]| u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap();
    digits.chunks(2).map(byte).collect()
}

fn bytes_from(first: u8) -> [u8; KEY_BYTES] {
    std::array::from_fn(|i| first + u8::try_from(i).unwrap())
}

fn header() -> Header {
    Header {
        id: "sess-1".to_owned(),
        locked: b"locked key".to_vec(),
        random: bytes_from(128),
    }
}

/// The file of `header` with `texts`, and its last link.
fn sealed(header: &Header, texts: &[(Kind, &[u8])]) -> (Vec<u8>, Chain) {
    let (mut sealer, mut file) = Sealer::begin(header, &bytes_from(0)).unwrap();
    for (number, (kind, text)) in (0..).zip(texts) {
        let frame = sealer.seal(*kind, text).unwrap();
        assert_eq!((frame.number, frame.chain), (number, sealer.chain()));
        file.extend(frame.bytes);
    }
    (file, sealer.chain())
}

/// What is wrong with `file`: in the header (`None`), or in the frame of a number.
fn fault(file: &[u8]) -> (Option<u64>, Fault) {
    match Recording::parse(file) {
        Err(fault) => (None, fault),
        Ok(r) => {
            let (number, last) = (0..).zip(r.frames()).last().expect("a frame");
            (Some(number), last.expect_err("a fault"))
        }
    }
}

/// Puts `with` into `bytes` from `at` on.
fn put(bytes: &mut [u8], at: usize, with: &[u8]) {
    bytes[at..at + with.len()].copy_from_slice(with);
}

/// `file` with the last sum of its header, or of its only frame, made anew.
fn resummed(mut file: Vec<u8>, from: usize) -> Vec<u8> {
    let end = file.len() - SUM_BYTES;
    let new = sum(&file[from..end]);
    put(&mut file, end, &new);
    file
}

/// The size that the writer and the reader of a recording hold it to, in bytes.
#[test]
fn a_recording_has_at_most_64_mib() {
    assert_eq!(MAX_FILE, 67_108_864);
}

/// Both halves agree with the other implementation, to the byte.
#[test]
fn the_fixed_file_is_what_is_sealed_and_opens() {
    let fixed = unhex(FIXED);
    let (file, chain) = sealed(&header(), &TEXTS);
    assert_eq!(file, fixed);
    assert_eq!(chain.link()[..], unhex(FIXED_LINK));

    let recording = Recording::parse(&fixed).unwrap();
    assert_eq!(recording.header(), &header());
    let opener = recording.opener(&bytes_from(0)).unwrap();
    let frames: Vec<Frame> = recording.frames().map(Result::unwrap).collect();
    let opened: Vec<_> = frames.iter().map(|f| opener.open(f).unwrap()).collect();
    let read: Vec<(Kind, &[u8])> = frames
        .iter()
        .zip(&opened)
        .map(|(f, text)| (f.kind, &text[..]))
        .collect();
    assert_eq!(read, TEXTS);
    assert_eq!(frames[3].chain, chain);
    assert_eq!(frames[3].number, 3);
}

#[test]
fn a_recording_without_a_chat_is_its_header() {
    let (file, chain) = sealed(&header(), &[]);
    assert_eq!(file.len(), HEADER);
    let recording = Recording::parse(&file).unwrap();
    assert_eq!(recording.frames().count(), 0);
    assert_eq!(recording.chain(), chain);
    assert_ne!(chain, Chain::begin(b"locked key"), "it has the header too");
}

/// A bit changed anywhere is found without a secret, in the header or in the frame that it is in.
#[test]
fn a_changed_byte_is_named_by_its_frame() {
    let file = unhex(FIXED);
    let mut begins = vec![HEADER];
    for (_, text) in TEXTS {
        begins.push(begins.last().unwrap() + text.len() + FRAME_OVERHEAD);
    }
    assert_eq!(begins[4], file.len());
    for at in 0..file.len() {
        let mut changed = file.clone();
        changed[at] ^= 1;
        let frame = begins.iter().filter(|b| **b <= at).count();
        let frame = frame.checked_sub(1).map(|n| u64::try_from(n).unwrap());
        assert_eq!(fault(&changed).0, frame, "{at}");
    }
}

/// Each field of the header, with a sum that fits it again.
#[test]
fn a_header_out_of_its_form_is_refused() {
    let (file, _) = sealed(&header(), &[]);
    let changed = |at: usize, with: &[u8]| {
        let mut file = file.clone();
        put(&mut file, at, with);
        fault(&resummed(file, 0))
    };
    assert_eq!(changed(0, b"S"), (None, Fault::Magic));
    assert_eq!(changed(20, &[0, 2]), (None, Fault::Format(2)));
    assert_eq!(changed(20, &[1, 1]), (None, Fault::Format(257)));
    assert_eq!(changed(22, &[0]), (None, Fault::Id));
    assert_eq!(changed(22, &[255]), (None, Fault::Cut));
    assert_eq!(changed(23, b"-"), (None, Fault::Id));
    assert_eq!(changed(24, b"E"), (None, Fault::Id));
    assert_eq!(changed(29, &[0, 0]), (None, Fault::Locked(0)));
    assert_eq!(changed(29, &[0x10, 1]), (None, Fault::Locked(4097)));
    assert_eq!(changed(29, &[0x10, 0]), (None, Fault::Cut));
    for n in 0..file.len() {
        let expected = if n < MAGIC.len() {
            Fault::Magic
        } else {
            Fault::Cut
        };
        assert_eq!(fault(&file[..n]), (None, expected), "{n}");
    }
}

/// The longest header there is, and one byte more of each part.
#[test]
fn a_header_has_bounds() {
    let longest = Header {
        id: "a".repeat(MAX_ID),
        locked: vec![7; MAX_LOCKED],
        random: [9; KEY_BYTES],
    };
    let (file, _) = sealed(&longest, &[]);
    assert_eq!((file.len(), MAX_HEADER), (4249, 4249));
    assert_eq!(Recording::parse(&file).unwrap().header(), &longest);
    let refused = |h: Header| Sealer::begin(&h, &bytes_from(0)).unwrap_err();
    for id in ["", "-a", "A", "a_b", "é", &"a".repeat(MAX_ID + 1)] {
        let id = id.to_owned();
        let of = Header { id, ..header() };
        assert_eq!(refused(of), SealError::Header);
    }
    for length in [0, MAX_LOCKED + 1] {
        let locked = vec![7; length];
        let of = Header { locked, ..header() };
        assert_eq!(refused(of), SealError::Header);
    }
}

/// Each field of a frame's head, with a sum that fits it again; and a cut at each byte.
#[test]
fn a_frame_out_of_its_form_is_refused() {
    let (file, _) = sealed(&header(), &[(Kind::End, b"stopped")]);
    let changed = |at: usize, with: &[u8]| {
        let mut file = file.clone();
        put(&mut file, HEADER + at, with);
        fault(&resummed(file, HEADER))
    };
    assert_eq!(changed(7, &[1]), (Some(0), Fault::Number(1)));
    assert_eq!(changed(8, &[0]), (Some(0), Fault::Kind(0)));
    assert_eq!(changed(8, &[4]), (Some(0), Fault::Kind(4)));
    assert_eq!(changed(12, &[64]), (Some(0), Fault::Cut));
    assert_eq!(changed(12, &[65]), (Some(0), Fault::TooLong(65)));
    assert_eq!(changed(9, &[255; 4]), (Some(0), Fault::TooLong(u32::MAX)));
    for n in HEADER + 1..file.len() {
        assert_eq!(fault(&file[..n]), (Some(0), Fault::Cut), "{n}");
    }
    let mut longer = file.clone();
    longer.push(0);
    assert_eq!(fault(&longer), (Some(1), Fault::Cut));
}

/// A frame that is dropped, two that are swapped, and nothing after the first fault.
#[test]
fn frames_have_their_order() {
    let file = unhex(FIXED);
    let first = HEADER + TEXTS[0].1.len() + FRAME_OVERHEAD;
    let second = first + TEXTS[1].1.len() + FRAME_OVERHEAD;
    let dropped = [&file[..HEADER], &file[first..]].concat();
    assert_eq!(fault(&dropped), (Some(0), Fault::Number(1)));
    let swapped = [
        &file[..HEADER],
        &file[first..second],
        &file[HEADER..first],
        &file[second..],
    ]
    .concat();
    assert_eq!(fault(&swapped), (Some(0), Fault::Number(1)));
    assert_eq!(Recording::parse(&swapped).unwrap().frames().count(), 1);
}

/// What the sums do not show, the chain does: a frame sealed anew, and other random bytes in a
/// file without a chat, each with a sum that fits.
#[test]
fn the_chain_shows_what_was_written_anew() {
    let (one, chain) = sealed(&header(), &[(Kind::End, b"stopped")]);
    let (other, _) = sealed(&header(), &[(Kind::End, b"broker")]);
    assert_ne!(one, other);
    let last = |file: &[u8]| {
        let recording = Recording::parse(file).unwrap();
        recording.frames().last().unwrap().unwrap().chain
    };
    assert_eq!(last(&one), chain);
    assert_ne!(last(&other), chain);
    let (file, chain) = sealed(&header(), &[]);
    let mut changed = file;
    changed[HEADER - SUM_BYTES - 1] ^= 1;
    let changed = resummed(changed, 0);
    assert_ne!(Recording::parse(&changed).unwrap().chain(), chain);
}

/// Another key, another file's frame, a header with another id or other random bytes, and a kind
/// that was changed: each opens nothing, whatever the sums say.
#[test]
fn a_frame_opens_only_where_it_was_sealed() {
    let texts = [(Kind::Request, &b"{}"[..])];
    let (file, _) = sealed(&header(), &texts);
    let recording = Recording::parse(&file).unwrap();
    let frame = recording.frames().next().unwrap().unwrap();
    let opener = recording.opener(&bytes_from(0)).unwrap();
    assert_eq!(opener.open(&frame).unwrap()[..], b"{}"[..]);
    let other = recording.opener(&bytes_from(1)).unwrap();
    assert_eq!(other.open(&frame).unwrap_err(), Fault::Key);
    let id = "sess-2".to_owned();
    for header in [
        Header { id, ..header() },
        Header {
            random: bytes_from(1),
            ..header()
        },
        Header {
            locked: b"another".to_vec(),
            ..header()
        },
    ] {
        let (other, _) = sealed(&header, &[]);
        let other = Recording::parse(&other).unwrap().opener(&bytes_from(0));
        assert_eq!(other.unwrap().open(&frame).unwrap_err(), Fault::Key);
    }
    let mut changed = file.clone();
    changed[HEADER + 8] = Kind::Answer.code();
    let changed = resummed(changed, HEADER);
    let recording = Recording::parse(&changed).unwrap();
    let frame = recording.frames().next().unwrap().unwrap();
    assert_eq!(frame.kind, Kind::Answer);
    assert_eq!(opener.open(&frame).unwrap_err(), Fault::Key);
}

/// The longest text of each kind, and one byte more, after which nothing is sealed.
#[test]
fn a_text_has_a_bound_and_a_failure_is_the_end() {
    assert_eq!(Kind::ALL.map(Kind::most), [5_242_880, 16_777_216, 64]);
    for kind in Kind::ALL {
        let most = vec![b'x'; kind.most()];
        let (mut sealer, _) = Sealer::begin(&header(), &bytes_from(0)).unwrap();
        let frame = sealer.seal(kind, &most).unwrap();
        assert_eq!(frame.bytes.len(), most.len() + FRAME_OVERHEAD);
        assert_eq!(frame.bytes.capacity(), frame.bytes.len(), "it never grew");
        let chain = sealer.chain();
        let over = [&most[..], b"x"].concat();
        assert_eq!(sealer.seal(kind, &over).unwrap_err(), SealError::TooLong);
        assert_eq!(sealer.seal(kind, b"x").unwrap_err(), SealError::Ended);
        assert_eq!(sealer.chain(), chain);
    }
    assert_eq!(FRAME_OVERHEAD, 61);
}

#[test]
fn an_end_has_one_spelling() {
    let ends = [
        (End::PeerGone, "peer-gone"),
        (End::Stopped, "stopped"),
        (End::Unreachable, "unreachable"),
        (End::EarlyEnd, "early-end"),
        (End::Malformed, "malformed"),
        (End::Deadline, "deadline"),
        (End::Status(503), "status 503"),
        (End::Broker, "broker"),
    ];
    for (end, text) in ends {
        assert_eq!(end.text(), text);
        assert_eq!(End::parse(text.as_bytes()), Some(end));
        assert!(text.len() <= Kind::End.most());
    }
    for text in [
        "",
        "Broker",
        "status",
        "status ",
        "status +503",
        "status 0503",
        "status 65536",
    ] {
        assert_eq!(End::parse(text.as_bytes()), None, "{text}");
    }
    assert_eq!(End::parse(b"\xff"), None);
}

/// Neither half prints a text or a key.
#[test]
fn nothing_is_printed() {
    let (mut sealer, file) = Sealer::begin(&header(), &bytes_from(0)).unwrap();
    assert_eq!(format!("{sealer:?}"), "Sealer { next: Some(0), .. }");
    let frame = sealer.seal(Kind::Request, b"{}").unwrap();
    assert_eq!(format!("{frame:?}"), "Sealed { number: 0, bytes: 63, .. }");
    let recording = Recording::parse(&file).unwrap();
    let opener = recording.opener(&bytes_from(0)).unwrap();
    assert_eq!(format!("{opener:?}"), "Opener { .. }");
}
