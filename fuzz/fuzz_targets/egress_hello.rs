//! Fuzz target: arbitrary bytes → the spliced tunnel's first-read check (SI-9, RT-NET-13;
//! CONTRIBUTING.md: every parser of untrusted bytes has one). The parsing is rustls's; this
//! target holds the check around it.
//!
//! The first input byte picks the bytes judged: odd, the rest of the input as it is; even, a
//! minimal well-formed client hello built here whose server name is the rest of the input (so
//! the pass path is reached without a binary seed).
//!
//! Invariants: never panics; the verdict does not depend on how the bytes are cut into reads
//! (whole, in two pieces at a point the input picks, and one byte at a time for short inputs);
//! a pass is for one host only (the same bytes never pass for two different hosts); a built
//! hello naming the host passes, and a built hello passes only when its name, as rustls reads
//! it (lower-cased, one trailing dot dropped), is the host; at most `MAX_HELLO` bytes are ever
//! judged, so bytes past it change nothing.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sallyd::egress::hello::{Check, MAX_HELLO, Verdict, check};

const HOST: &str = "a.mock.test";
const OTHER: &str = "b.mock.test";

/// The verdict of the bytes fed in the given pieces (stopping at the first final verdict).
fn fed(pieces: &[&[u8]]) -> Verdict {
    let mut c = Check::start();
    let mut v = Verdict::More;
    for p in pieces {
        v = c.feed(p, HOST);
        if v != Verdict::More {
            break;
        }
    }
    v
}

/// `len` as two big-endian bytes (the inputs here are far below 64 KiB).
fn be16(len: usize) -> [u8; 2] {
    u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes()
}

/// One TLS 1.2 client hello record: one cipher suite, null compression, a signature algorithms
/// extension (rustls requires one) and a server name extension holding `name`.
fn built_hello(name: &[u8]) -> Vec<u8> {
    let mut sni = vec![0];
    sni.extend_from_slice(&be16(name.len()));
    sni.extend_from_slice(name);
    // signature_algorithms: one scheme, rsa_pss_rsae_sha256.
    let mut ext = vec![0, 0x0d, 0, 4, 0, 2, 8, 4];
    ext.extend_from_slice(&[0, 0]);
    ext.extend_from_slice(&be16(sni.len() + 2));
    ext.extend_from_slice(&be16(sni.len()));
    ext.extend_from_slice(&sni);
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0x5a; 32]);
    body.extend_from_slice(&[0, 0, 2, 0xc0, 0x2f, 1, 0]);
    body.extend_from_slice(&be16(ext.len()));
    body.extend_from_slice(&ext);
    let len = u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes();
    let mut msg = vec![1];
    msg.extend_from_slice(len.get(1..).unwrap_or_default());
    msg.extend_from_slice(&body);
    let mut out = vec![0x16, 3, 1];
    out.extend_from_slice(&be16(msg.len()));
    out.extend_from_slice(&msg);
    out
}

fuzz_target!(|input: &[u8]| {
    let Some((&mode, rest)) = input.split_first() else {
        return;
    };
    let built = mode % 2 == 0;
    let name = rest.get(..rest.len().min(1024)).unwrap_or_default();
    let data = if built { built_hello(name) } else { rest.to_vec() };
    let whole = check(&data, HOST);
    if built && rest == HOST.as_bytes() {
        assert_eq!(whole, Verdict::Pass, "a well-formed hello naming the host: {data:02x?}");
    }
    if built && whole == Verdict::Pass {
        // The name as rustls reads it: ASCII lower-cased, one trailing dot dropped.
        let lower = name.to_ascii_lowercase();
        let read = lower.strip_suffix(b".").unwrap_or(&lower);
        assert_eq!(read, HOST.as_bytes(), "a hello passed for another name: {name:02x?}");
    }
    let cut = usize::from(mode) * data.len() / 256;
    let (a, b) = data.split_at(cut.min(data.len()));
    assert_eq!(fed(&[a, b]), whole, "verdict depends on the cut at {cut}");
    if data.len() <= 2048 {
        let bytes: Vec<&[u8]> = data.chunks(1).collect();
        assert_eq!(fed(&bytes), whole, "verdict depends on single-byte reads");
    }
    if whole == Verdict::Pass {
        assert_ne!(check(&data, OTHER), Verdict::Pass, "one hello passed for two hosts");
    }
    if data.len() > MAX_HELLO {
        let head = data.get(..MAX_HELLO).unwrap_or_default();
        assert_eq!(check(head, HOST), whole, "bytes past MAX_HELLO changed the verdict");
    }
});
