#![allow(clippy::unwrap_used)]

use super::*;

const BOUND: usize = 256;

const BOTH: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n";
const LENGTH: &str = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n";
const CHUNKED: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

/// The answer once an armed reader has been given `pieces`.
fn read<P: AsRef<[u8]>>(pieces: &[P], bound: usize) -> Option<Names> {
    let watch = HeadWatch::idle(bound);
    watch.arm();
    for piece in pieces {
        watch.push(piece.as_ref());
    }
    watch.names()
}

fn whole(bytes: &str) -> Option<Names> {
    read(&[bytes], BOUND)
}

/// A head of exactly `total` bytes that names both.
fn sized(total: usize) -> String {
    let start = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\nX: ";
    let fill = total - start.len() - "\r\n\r\n".len();
    format!("{start}{}\r\n\r\n", "a".repeat(fill))
}

/// How many bytes the reader holds, and whether it still reads.
fn held(watch: &HeadWatch) -> (usize, bool) {
    let reader = watch.0.lock().unwrap();
    (reader.held.len(), reader.reading)
}

#[test]
fn only_a_head_with_both_names_is_framed_two_ways() {
    for both in [
        BOTH,
        "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\ncOnTeNt-LeNgTh: 6\r\nX: 1\r\nTRANSFER-encoding: chunked\r\n\r\n",
        // The values do not matter, nor the status.
        "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding:\r\nContent-Length:\r\n\r\n",
        // A line may end with a bare line feed.
        "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\nContent-Length: 6\n\n",
        "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\nContent-Length: 6\n\r\n",
    ] {
        assert_eq!(whole(both), Some(Names::Both), "{both:?}");
    }
    for one in [
        LENGTH,
        CHUNKED,
        "HTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Length: 6\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX: Transfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX-Transfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n",
    ] {
        assert_eq!(whole(one), Some(Names::NotBoth), "{one:?}");
    }
}

/// What is in the body is never read, however much it looks like a head.
#[test]
fn a_body_that_looks_like_a_head_changes_nothing() {
    let whole = format!("{LENGTH}{BOTH}");
    for at in 0..=whole.len() {
        let (a, b) = whole.split_at(at);
        assert_eq!(read(&[a, b], BOUND), Some(Names::NotBoth), "cut at {at}");
    }
}

#[test]
fn where_the_reads_end_does_not_matter() {
    let early = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
    for (bytes, names) in [
        (BOTH.to_owned(), Names::Both),
        (CHUNKED.to_owned(), Names::NotBoth),
        (BOTH.replace("\r\n", "\n"), Names::Both),
        (BOTH.replace("6\r\n", "6\n"), Names::Both),
        (format!("{early}{BOTH}"), Names::Both),
        (format!("{early}{early}{CHUNKED}"), Names::NotBoth),
    ] {
        for at in 0..=bytes.len() {
            let (a, b) = bytes.split_at(at);
            assert_eq!(read(&[a, b], BOUND), Some(names), "{bytes:?} cut at {at}");
        }
        let single: Vec<&[u8]> = bytes.as_bytes().chunks(1).collect();
        assert_eq!(read(&single, BOUND), Some(names), "{bytes:?} byte by byte");
    }
}

#[test]
fn a_head_that_is_not_complete_has_no_answer() {
    for at in 0..BOTH.len() {
        let (part, _) = BOTH.split_at(at);
        assert_eq!(whole(part), None, "{at}");
    }
}

/// `1xx` heads are passed over whatever they name, but for a `101`, which is final.
#[test]
fn informational_heads_are_passed_over() {
    let named = "Transfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n";
    for code in [100, 102, 103, 150, 199] {
        let early = format!("HTTP/1.1 {code} Early\r\n{named}");
        assert_eq!(whole(&early), None, "{code}: no final head yet");
        let then_one = format!("{early}{LENGTH}");
        assert_eq!(whole(&then_one), Some(Names::NotBoth), "{code}");
        let then_both = format!("HTTP/1.1 {code} Early\r\n\r\n{BOTH}");
        assert_eq!(whole(&then_both), Some(Names::Both), "{code}");
    }
    for code in [101, 200] {
        let last = format!("HTTP/1.1 {code} Last\r\n{named}{LENGTH}");
        assert_eq!(whole(&last), Some(Names::Both), "{code}");
    }
}

#[test]
fn what_the_parser_refuses_has_no_answer() {
    for bad in [
        "NOT HTTP AT ALL\r\n\r\n",
        "HTTP/2.0 200 OK\r\n\r\n",
        "HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
        // A folded line.
        "HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 6\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length : 6\r\n\r\n",
    ] {
        // Neither at once nor by what follows it.
        assert_eq!(read(&[bad, LENGTH], BOUND), None, "{bad:?}");
    }
}

/// Nothing is parsed before an empty line has come, so a head that comes byte by byte is not
/// parsed at each byte: this one is refused only then.
#[test]
fn a_head_is_parsed_only_once_an_empty_line_has_come() {
    for (broken, end) in [
        ("HTTP/1.1 200 OK\r\nno colon\r\n", "\r\n"),
        ("HTTP/1.1 200 OK\nno colon\n", "\n"),
    ] {
        let watch = HeadWatch::idle(BOUND);
        watch.arm();
        watch.push(broken.as_bytes());
        assert_eq!(held(&watch), (broken.len(), true), "{broken:?}");
        watch.push(end.as_bytes());
        assert_eq!((watch.names(), held(&watch)), (None, (0, false)));
    }
}

#[test]
fn a_head_passes_with_100_lines_and_not_with_101() {
    let lines = |n: usize| format!("HTTP/1.1 200 OK\r\n{}\r\n", "X: 1\r\n".repeat(n));
    assert_eq!(read(&[lines(100)], 4096), Some(Names::NotBoth));
    assert_eq!(read(&[lines(101)], 4096), None);
}

/// As hyper's own limit: a complete head passes up to the bound, one that is not complete is given
/// up at the bound.
#[test]
fn a_head_passes_up_to_the_bound_and_not_one_past_it() {
    let one_short = BOUND - 1;
    for (total, names) in [
        (BOUND - 1, Some(Names::Both)),
        (BOUND, Some(Names::Both)),
        (BOUND + 1, None),
        (BOUND + 100, None),
    ] {
        let head = sized(total);
        assert_eq!(read(&[&head], BOUND), names, "{total} at once");
        let (a, b) = head.split_at(one_short);
        assert_eq!(read(&[a, b], BOUND), names, "{total} cut below the bound");
        let single: Vec<&[u8]> = head.as_bytes().chunks(1).collect();
        assert_eq!(read(&single, BOUND), names, "{total} byte by byte");
    }
    // Not complete at the bound: over, though its end would have come with the next byte.
    let head = sized(BOUND + 1);
    let (a, b) = head.split_at(BOUND);
    let watch = HeadWatch::idle(BOUND);
    watch.arm();
    watch.push(a.as_bytes());
    assert_eq!(held(&watch), (0, false));
    watch.push(b.as_bytes());
    assert_eq!(watch.names(), None);
}

/// Each head has the bound for itself: what was passed over does not count.
#[test]
fn a_head_that_was_passed_over_does_not_count_towards_the_bound() {
    let early = "HTTP/1.1 103 Early Hints\r\n\r\n".repeat(BOUND);
    let watch = HeadWatch::idle(BOUND);
    watch.arm();
    watch.push(early.as_bytes());
    assert_eq!(held(&watch), (0, true));
    let head = sized(BOUND);
    let (a, b) = head.split_at(BOUND - 1);
    watch.push(a.as_bytes());
    assert_eq!(held(&watch), (BOUND - 1, true));
    watch.push(b.as_bytes());
    assert_eq!(watch.names(), Some(Names::Both));
    // One over the bound is refused though it is a `1xx`.
    let long = format!("HTTP/1.1 103 Early\r\nX: {}\r\n\r\n", "a".repeat(BOUND));
    assert_eq!(read(&[&long, BOTH], BOUND), None);
}

#[test]
fn nothing_is_read_before_it_is_armed_or_after_its_answer() {
    let watch = HeadWatch::idle(BOUND);
    watch.push(BOTH.as_bytes());
    assert_eq!((watch.names(), held(&watch)), (None, (0, false)));
    watch.arm();
    assert_eq!((watch.names(), held(&watch)), (None, (0, true)));
    watch.push(LENGTH.as_bytes());
    assert_eq!(watch.names(), Some(Names::NotBoth));
    assert_eq!(held(&watch), (0, false), "let go with the answer");
    watch.push(BOTH.as_bytes());
    assert_eq!(watch.names(), Some(Names::NotBoth));
    assert_eq!(held(&watch), (0, false));
}

#[test]
fn arming_again_drops_the_answer_and_what_was_held() {
    let watch = HeadWatch::idle(BOUND);
    watch.arm();
    watch.push(BOTH.as_bytes());
    assert_eq!(watch.names(), Some(Names::Both));
    watch.arm();
    assert_eq!(watch.names(), None);
    watch.push(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n");
    watch.arm();
    assert_eq!(held(&watch), (0, true));
    watch.push(CHUNKED.as_bytes());
    assert_eq!(watch.names(), Some(Names::NotBoth));
}

/// A reader whose lock is poisoned gives no answer, whatever it had read.
#[test]
fn a_poisoned_reader_has_no_answer() {
    let watch = HeadWatch::idle(BOUND);
    watch.arm();
    watch.push(LENGTH.as_bytes());
    assert_eq!(watch.names(), Some(Names::NotBoth));
    let other = watch.clone();
    let panicked = std::thread::spawn(move || {
        let _held = other.0.lock().unwrap();
        panic!("poisons the lock");
    });
    assert!(panicked.join().is_err());
    assert_eq!(watch.names(), None);
}
