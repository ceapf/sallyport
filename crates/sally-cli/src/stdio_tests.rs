#![allow(clippy::unwrap_used)]

use std::fs::File;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;

use rustix::pty::{OpenptFlags, openpt};
use rustix::termios::{Winsize, tcsetwinsize};
use sally_proto::ErrorData;

use super::*;
use crate::client::Error;
use crate::commands::{Out, Printer, failed};
use crate::testkit::{FailsOnce, Full};

/// A terminal that failed within "abc", or at once, and maybe at the next write too: whatever is
/// written there next starts a row, on each of the two streams, and what follows goes on there.
#[test]
fn what_comes_after_a_failed_write_starts_a_row() {
    for (failing, more) in [
        (FailsOnce::after as fn(usize) -> FailsOnce, 0),
        (FailsOnce::twice_after, 1),
    ] {
        for left in 0.."abc".len() {
            for next in ["d", "\nd"] {
                let screen = failing(left);
                let Both {
                    out: mut a,
                    err: mut b,
                } = Both::of(&screen, &screen);
                assert!(a.write_all(b"abc").is_err());
                for _ in 0..more {
                    assert!(a.write_all(next.as_bytes()).is_err());
                }
                // Nothing to write is no reason for a row.
                assert_eq!(a.write(b"").unwrap(), 0);
                a.write_all(next.as_bytes()).unwrap();
                a.write_all(b"e").unwrap();
                b.write_all(b"f").unwrap();
                b.write_all(b"g").unwrap();
                let rows = format!("{}\nde\nfg", &"abc"[..left]);
                assert_eq!(screen.shown(), rows, "{more} {left} {next:?}");
            }
        }
    }
}

/// The same the other way round: a write that failed on the second stream.
#[test]
fn a_failed_write_on_standard_error_cuts_the_other_stream_too() {
    let screen = FailsOnce::after(1);
    let mut two = Both::of(&screen, &screen);
    assert!(two.err.write_all(b"abc").is_err());
    two.out.write_all(b"d").unwrap();
    assert_eq!(screen.shown(), "a\nd");
}

/// What `sally` writes after a failed write needs no care of its own: a refusal's first line that
/// was cut, and an item whose end was not taken either, are not gone on with by the next item.
#[test]
fn a_quoted_item_does_not_go_on_with_what_was_cut() {
    let screen = FailsOnce::after("sally: ref".len());
    let mut err = Both::of(&screen, &screen).err;
    let data = ErrorData {
        reason: "podman".to_owned(),
        detail: Some("1234".to_owned()),
        errors: Vec::new(),
    };
    failed(&Error::Refused(data), &mut err);
    assert_eq!(screen.shown(), "sally: ref\n  | 1234\n");

    type Say = fn(&mut Printer<'_, '_>);
    let firsts: [Say; 2] = [|p| p.quoted(&[], &["1234"], &[]), |p| p.quoted_text("1234")];
    let nexts: [(Say, &str); 4] = [
        (|p| p.quoted(&[], &["cdefg"], &[]), "  | cdefg\n"),
        (|p| p.quoted(&["own"], &["cdefg"], &[]), "own\n  | cdefg\n"),
        (|p| p.quoted_text("cdefg"), "  | cdefg\n"),
        (|p| p.line(&["own"]), "own\n"),
    ];
    for first in firsts {
        for (next, rows) in nexts {
            let screen = FailsOnce::twice_after("\r  | 12".len());
            let mut two = Both::of(&screen, &screen);
            let mut o = Out {
                out: &mut two.out,
                err: &mut two.err,
            };
            let mut p = Printer::new(&mut o);
            first(&mut p);
            next(&mut p);
            p.line(&["end"]);
            assert_eq!(screen.shown(), format!("  | 12\n{rows}end\n"));
        }
    }
}

/// A file or a pipe gets what is written and no more, whatever failed there; nor does a terminal
/// beside it start a row for that.
#[test]
fn nothing_is_added_off_a_terminal() {
    struct Off<'a>(&'a FailsOnce);
    impl Write for Off<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Sink for Off<'_> {
        fn terminal(&self) -> Option<Size> {
            None
        }
    }
    let (file, screen) = (FailsOnce::after(1), FailsOnce::after(1));
    let Both {
        out: mut a,
        err: mut b,
    } = Both::of(Off(&file), &screen);
    assert!(a.write_all(b"abc").is_err());
    a.write_all(b"d").unwrap();
    b.write_all(b"x").unwrap();
    assert!(b.write_all(b"yz").is_err());
    a.write_all(b"e").unwrap();
    assert_eq!(file.shown(), "ade");
    assert_eq!(screen.shown(), "x");
}

/// A write that a signal interrupts has written nothing: it is done again, and the row goes on, as
/// it does after one of no text. One that takes nothing of a text and names no error is a failed
/// one, that of the newline before a new row too: the text is not written without it.
#[test]
fn an_interrupted_write_cuts_nothing() {
    struct Once(Option<io::Result<usize>>, Vec<u8>);
    impl Write for Once {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.take().unwrap_or_else(|| self.1.write(buf))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::StorageFull.into())
        }
    }
    impl Sink for Once {
        fn terminal(&self) -> Option<Size> {
            Some(FailsOnce::SIZE)
        }
    }
    let Both { out: mut a, err: b } = Both::of(Once(None, Vec::new()), Full(0));
    a.write_all(b"ab").unwrap();
    a.w.0 = Some(Err(io::ErrorKind::Interrupted.into()));
    a.write_all(b"c").unwrap();
    assert_eq!(a.write(b"").unwrap(), 0);
    a.write_all(b"d").unwrap();
    assert_eq!(a.w.1, b"abcd");
    for text in [b"ef", b"xy"] {
        a.w.0 = Some(Ok(0));
        assert!(a.write_all(text).is_err());
    }
    a.write_all(b"gh").unwrap();
    assert_eq!(a.w.1, b"abcd\ngh");
    assert!(a.flush().is_err());
    assert_eq!(a.terminal(), Some(FailsOnce::SIZE));
    assert_eq!(b.terminal(), None);
}

/// A standard stream with a buffer of its own, `kept`, in front of `fd`.
struct Buffered {
    fd: UnixStream,
    kept: Vec<u8>,
}

impl Write for Buffered {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.kept.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::StorageFull.into())
    }
}

impl AsFd for Buffered {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// On a terminal the buffer of the library gets nothing, so what the terminal does not take is an
/// error at once and cannot come later. Anywhere else the buffer stays in use.
#[test]
fn a_terminal_is_written_past_the_buffer() {
    for terminal in [true, false] {
        let (fd, other) = UnixStream::pair().unwrap();
        fd.set_nonblocking(true).unwrap();
        let stream = Buffered {
            fd,
            kept: Vec::new(),
        };
        let mut direct = Direct { stream, terminal };
        assert_eq!(direct.write(b"abc").unwrap(), 3);
        assert!(direct.flush().is_err(), "the stream's own");
        assert_eq!(direct.terminal().is_some(), terminal);
        if !terminal {
            assert_eq!(direct.stream.kept, b"abc");
            continue;
        }
        let full = direct.write_all(&vec![b'x'; 16 << 20]).unwrap_err();
        assert_eq!(full.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(direct.stream.kept, b"");
        drop(other);
    }
}

/// Whether a stream is a terminal is asked of the stream, and its size too.
#[test]
fn a_terminal_is_known_by_its_descriptor() {
    let file = Direct::on(File::open("/dev/null").unwrap());
    assert_eq!(file.terminal(), None);
    let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    let size = Winsize {
        ws_row: 24,
        ws_col: 10,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    tcsetwinsize(&controller, size).unwrap();
    let terminal = Direct::on(File::from(controller));
    assert_eq!(terminal.terminal(), Some(FailsOnce::SIZE));
}
