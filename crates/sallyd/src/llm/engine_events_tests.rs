#![allow(clippy::unwrap_used)]

use super::*;

/// Every event of `input`, read in pieces of `piece` bytes.
fn frames(input: &[u8], piece: usize) -> Result<Vec<Frame>, Fault> {
    let mut lines = Lines::default();
    let mut out = Vec::new();
    for mut rest in input.chunks(piece) {
        while !rest.is_empty() {
            let (taken, frame) = lines.read(rest)?;
            assert!(
                taken > 0 && taken <= rest.len(),
                "{taken} of {}",
                rest.len()
            );
            assert!(frame.is_some() || taken == rest.len(), "bytes left unread");
            out.extend(frame);
            rest = &rest[taken..];
        }
    }
    Ok(out)
}

/// The same events however the bytes are cut.
fn events(input: &[u8]) -> Result<Vec<Frame>, Fault> {
    let whole = frames(input, input.len());
    for piece in 1..input.len().min(9) {
        assert_eq!(frames(input, piece), whole, "in pieces of {piece}");
    }
    whole
}

fn data(s: &str) -> Frame {
    Frame::Data(s.as_bytes().to_vec())
}

#[test]
fn events_are_read_however_the_bytes_are_cut() {
    let got = events(b"data: {\"a\":1}\n\ndata:{}\r\n\r\ndata: [DONE]\n\n").unwrap();
    assert_eq!(got, [data("{\"a\":1}"), data("{}"), Frame::Done]);
}

#[test]
fn only_one_space_after_the_colon_is_taken() {
    assert_eq!(events(b"data:  x\n\n").unwrap(), [data(" x")]);
    // Not the mark: its data is another.
    assert_eq!(events(b"data:  [DONE]\n\n").unwrap(), [data(" [DONE]")]);
}

#[test]
fn an_events_lines_are_joined() {
    assert_eq!(events(b"data: a\ndata: b\n\n").unwrap(), [data("a\nb")]);
    assert_eq!(events(b"data\ndata:\n\n").unwrap(), [data("\n")]);
    assert_eq!(events(b"data\n\n").unwrap(), [data("")]);
}

#[test]
fn an_event_is_given_only_at_its_empty_line() {
    assert_eq!(events(b"data: a\n").unwrap(), []);
    assert_eq!(events(b"data: [DONE]").unwrap(), []);
    assert_eq!(events(b"\n\r\n\n").unwrap(), []);
}

#[test]
fn comment_lines_are_skipped_and_not_kept() {
    let got = events(b": hello\n\n:\ndata: a\n: between\ndata: b\n\n").unwrap();
    assert_eq!(got, [data("a\nb")]);
    let mut lines = Lines::default();
    lines.read(b":").unwrap();
    for _ in 0..3 {
        lines.read(&vec![b'x'; MAX_EVENT]).unwrap();
    }
    assert!(lines.line.is_empty() && lines.data.is_none());
    assert_eq!(lines.read(b"\ndata: a\n\n").unwrap(), (10, Some(data("a"))));
}

#[test]
fn a_colon_inside_a_line_starts_no_comment() {
    let mut lines = Lines::default();
    assert_eq!(lines.read(b"data").unwrap(), (4, None));
    assert_eq!(lines.read(b": a\n\n").unwrap(), (5, Some(data("a"))));
}

#[test]
fn any_other_field_is_malformed() {
    for bad in [
        &b"event: x\n"[..],
        b"id: 1\n",
        b"retry: 1\n",
        b"dat: x\n",
        b"data x\n",
        b"database: x\n",
        b" data: x\n",
        b"\xef\xbb\xbfdata: x\n",
        b"{}\n",
    ] {
        assert_eq!(events(bad), Err(Fault::Malformed), "{bad:?}");
    }
}

/// `data: ` and `n` bytes, without the line's end.
fn line_of(n: usize) -> Vec<u8> {
    let mut line = b"data: ".to_vec();
    line.resize(n + 6, b'x');
    line
}

#[test]
fn an_event_is_bounded_at_exactly_the_limit() {
    for end in [&b"\n\n"[..], b"\r\n\r\n"] {
        let edge = [&line_of(MAX_EVENT), end].concat();
        let got = frames(&edge, 4096).unwrap();
        assert!(matches!(&got[..], [Frame::Data(d)] if d.len() == MAX_EVENT));
        let past = [&line_of(MAX_EVENT + 1), end].concat();
        assert_eq!(frames(&past, 4096), Err(Fault::Malformed));
    }
}

#[test]
fn an_events_lines_are_bounded_together() {
    // Two lines and the line feed that joins them.
    let two = |n: usize| [&line_of(MAX_EVENT / 2), &b"\n"[..], &line_of(n), b"\n\n"].concat();
    let edge = MAX_EVENT / 2 - 1;
    let got = frames(&two(edge), 4096).unwrap();
    assert!(matches!(&got[..], [Frame::Data(d)] if d.len() == MAX_EVENT));
    assert_eq!(frames(&two(edge + 1), 4096), Err(Fault::Malformed));
}

#[test]
fn a_line_without_an_end_is_refused_at_the_bound() {
    let mut lines = Lines::default();
    lines.read(&line_of(MAX_EVENT)).unwrap();
    // Room for a carriage return, and for nothing more.
    assert_eq!(lines.read(b"\r").unwrap(), (1, None));
    assert_eq!(lines.read(b"x"), Err(Fault::Malformed));
}
