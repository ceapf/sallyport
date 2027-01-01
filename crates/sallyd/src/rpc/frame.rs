//! Newline-delimited framing (MCP stdio framing over a Unix stream). A frame is the bytes before
//! a `\n`; it is never buffered past its limit: a longer one is reported as soon as the limit is
//! crossed, and the connection cannot be resynchronised, so the caller closes it.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, ReadBuf};
use zeroize::{Zeroize as _, Zeroizing};

/// What [`Wiping`] reads at a time.
const ROOM: usize = 8 * 1024;

/// A buffered reader that wipes what was taken from it, and the rest when it is dropped. The last
/// bytes of a create may be the key of a recording, and a connection can live as long as its
/// session: they would stand in the buffer all that time.
#[derive(Debug)]
pub struct Wiping<R> {
    from: R,
    held: Zeroizing<Vec<u8>>,
    /// Of `held`, what was read and not yet taken.
    at: usize,
    end: usize,
}

impl<R> Wiping<R> {
    /// A reader of `from`.
    pub fn over(from: R) -> Self {
        Self::with_room(from, ROOM)
    }

    fn with_room(from: R, room: usize) -> Self {
        Self {
            from,
            held: Zeroizing::new(vec![0; room]),
            at: 0,
            end: 0,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncBufRead for Wiping<R> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let me = self.get_mut();
        if me.at == me.end {
            let mut read = ReadBuf::new(&mut me.held);
            ready!(Pin::new(&mut me.from).poll_read(cx, &mut read))?;
            (me.at, me.end) = (0, read.filled().len());
        }
        Poll::Ready(Ok(me.held.get(me.at..me.end).unwrap_or_default()))
    }

    fn consume(self: Pin<&mut Self>, n: usize) {
        let me = self.get_mut();
        let to = me.at.saturating_add(n).min(me.end);
        if let Some(taken) = me.held.get_mut(me.at..to) {
            taken.zeroize();
        }
        me.at = to;
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Wiping<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        to: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let there = ready!(self.as_mut().poll_fill_buf(cx))?;
        let n = there.len().min(to.remaining());
        to.put_slice(there.get(..n).unwrap_or_default());
        self.consume(n);
        Poll::Ready(Ok(()))
    }
}

/// What the next read produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// One frame, without its newline. A last frame cut by end of stream counts too.
    Line(Vec<u8>),
    /// More than the limit arrived without a newline.
    TooLarge,
    /// The peer closed the stream between frames.
    Eof,
}

/// Reads the next frame of at most `max` bytes. What was read of one that does not come to its end
/// is wiped, but for the copies left where its buffer grew.
///
/// # Errors
/// The stream's read error.
pub async fn read<R: AsyncBufRead + Unpin>(r: &mut R, max: usize) -> io::Result<Frame> {
    let mut line = Zeroizing::new(Vec::new());
    loop {
        let available = r.fill_buf().await?;
        if available.is_empty() {
            return Ok(if line.is_empty() {
                Frame::Eof
            } else {
                Frame::Line(std::mem::take(&mut *line))
            });
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let take = newline.unwrap_or(available.len());
        if line.len().saturating_add(take) > max {
            return Ok(Frame::TooLarge);
        }
        line.extend_from_slice(available.get(..take).unwrap_or_default());
        match newline {
            Some(n) => {
                r.consume(n.saturating_add(1));
                return Ok(Frame::Line(std::mem::take(&mut *line)));
            }
            None => r.consume(take),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

    async fn frames(input: &[u8], max: usize, cap: usize) -> Vec<Frame> {
        let (mut w, r) = tokio::io::duplex(64);
        let input = input.to_vec();
        let writer = tokio::spawn(async move {
            let _ = w.write_all(&input).await;
        });
        let mut r = BufReader::with_capacity(cap, r);
        let mut out = Vec::new();
        loop {
            let f = read(&mut r, max).await.unwrap();
            let end = !matches!(f, Frame::Line(_));
            out.push(f);
            if end {
                break;
            }
        }
        writer.abort();
        out
    }

    fn line(s: &str) -> Frame {
        Frame::Line(s.as_bytes().to_vec())
    }

    #[tokio::test]
    async fn frames_split_on_newlines_across_small_reads() {
        let got = frames(b"ab\ncdef\n\ng", 8, 3).await;
        assert_eq!(
            got,
            [line("ab"), line("cdef"), line(""), line("g"), Frame::Eof]
        );
    }

    /// The wiping reader gives the same bytes, frame by frame or not, whatever its room, and keeps
    /// none of those that were taken.
    #[tokio::test]
    async fn what_was_taken_is_wiped() {
        for room in [1, 3, 64] {
            let mut r = Wiping::with_room(&b"ab\ncdef\n\ngh"[..], room);
            for want in ["ab", "cdef", ""] {
                assert_eq!(read(&mut r, 8).await.unwrap(), line(want), "{room}");
                let (taken, rest) = r.held.split_at(r.at);
                assert!(taken.iter().all(|b| *b == 0), "{room}: {taken:?}");
                assert!(!rest[..r.end - r.at].contains(&0), "{room}: {rest:?}");
            }
            let mut rest = Vec::new();
            r.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"gh", "{room}");
            assert!(r.held.iter().all(|b| *b == 0), "{room}");
        }
        // Control: what was read and not taken is there.
        let mut r = Wiping::with_room(&b"a\nkey"[..], 64);
        read(&mut r, 8).await.unwrap();
        assert_eq!(r.held.get(..5).unwrap(), b"\0\0key");
    }

    /// It reads 8 KiB at a time, as tokio's own buffered reader does.
    #[tokio::test]
    async fn a_reader_has_room_for_8_kib() {
        let sent = [b'a'; 8193];
        let mut r = Wiping::over(&sent[..]);
        assert_eq!(r.fill_buf().await.unwrap().len(), 8192);
    }

    #[tokio::test]
    async fn a_frame_of_exactly_the_limit_passes() {
        let got = frames(b"abcd\nxy\n", 4, 2).await;
        assert_eq!(got, [line("abcd"), line("xy"), Frame::Eof]);
    }

    #[tokio::test]
    async fn one_byte_over_the_limit_is_too_large() {
        let got = frames(b"abcde\nxy\n", 4, 2).await;
        assert_eq!(got, [Frame::TooLarge]);
        let got = frames(b"abcde", 4, 16).await;
        assert_eq!(got, [Frame::TooLarge]);
    }

    #[tokio::test]
    async fn too_large_is_reported_without_waiting_for_a_newline() {
        let (mut w, r) = tokio::io::duplex(1024);
        w.write_all(&[b'a'; 100]).await.unwrap();
        // The writer stays open: the reader must not wait for more.
        let mut r = BufReader::with_capacity(16, r);
        let f = tokio::time::timeout(std::time::Duration::from_secs(5), read(&mut r, 50)).await;
        assert_eq!(f.unwrap().unwrap(), Frame::TooLarge);
    }

    #[tokio::test]
    async fn an_empty_stream_is_eof() {
        assert_eq!(frames(b"", 4, 4).await, [Frame::Eof]);
    }
}
