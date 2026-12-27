//! What a harness writes, read from its connections (`taking.rs`) for as long as it runs, and what
//! is left of it once it has ended.
//!
//! While the harness runs, the two streams are read in turn, a chunk of at most
//! [`MAX_OUTPUT_CHUNK`] at a time and with a [`READ_GAP`] after each, at one [`ByteRate`] for both,
//! and no further than the reader of the text takes it. So a harness that writes faster waits on
//! its own socket, one stream never starves the other, and what is held here is a chunk of each
//! (RT-AG-09). No line is ever put together: text goes on in parts, escaped per stream (RT-CLI-01).
//!
//! Once the harness has ended by itself nothing more is written, and what the kernel still holds
//! is read at once, whatever the rate and the text's reader do: at most [`MAX_REST`] of a stream,
//! and for [`REST_TIMEOUT`] in all, since a descriptor passed out of the container can hold a
//! stream open. Its entry's report is read then too (RT-AUD-03). When `sallyd` ends the harness,
//! reading ends there and then.

use std::time::Duration;

use sally_core::text::StreamEscaper;
use sally_proto::{MAX_OUTPUT_CHUNK, Stream};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use super::byte_rate::ByteRate;
use super::taking::Taken;
use crate::sandbox::harness_output::{End, OutputRead};
use crate::sandbox::harness_report::{MAX_REPORT_BYTES, Report};
use crate::tools::shell::{Chunk, read_len};

/// The least time between two reads while the harness runs, whatever they gave: a harness that
/// writes a byte at a time costs at most 200 reads a second, and what it writes meanwhile comes in
/// one of them. (Its writes may still wake `sallyd`'s one thread, which then does nothing.) A full
/// chunk every such time is well past the rate, so for full chunks the rate alone counts. A harness
/// that writes a few bytes at a time is read slower than the rate, since the kernel holds few such
/// writes (PROBE_NOTES): it waits, and loses nothing.
pub const READ_GAP: Duration = Duration::from_millis(5);
/// Bytes of one stream that are read once its harness has ended by itself: more than the kernel
/// holds of one connection at its default size (PROBE_NOTES).
pub const MAX_REST: usize = 256 * 1024;
/// How long that reading may take, both streams and the report together.
pub const REST_TIMEOUT: Duration = Duration::from_millis(500);

/// One stream on its way.
struct Side<R> {
    from: R,
    stream: Stream,
    escaper: StreamEscaper,
    buf: Vec<u8>,
    bytes: u64,
    /// Nothing more can be read: its end was, or a read failed.
    over: bool,
    /// Its end was read, so that all of it was.
    whole: bool,
}

impl<R: AsyncRead + Unpin> Side<R> {
    fn of(from: R, stream: Stream) -> Self {
        Self {
            from,
            stream,
            escaper: StreamEscaper::default(),
            buf: vec![0; MAX_OUTPUT_CHUNK],
            bytes: 0,
            over: false,
            whole: false,
        }
    }

    /// The next bytes, as many as fit a chunk with what the escaper carries; none at the stream's
    /// end, after which this never resolves. Dropped before it resolves, it has taken nothing.
    async fn next(&mut self) -> usize {
        if self.over {
            return std::future::pending().await;
        }
        self.fill(read_len(self.escaper.held())).await
    }

    /// One read of at most `room` bytes into the buffer, counted.
    async fn fill(&mut self, room: usize) -> usize {
        let room = room.min(self.buf.len());
        let space = self.buf.get_mut(..room).unwrap_or_default();
        let got = self.from.read(space).await;
        self.whole = matches!(got, Ok(0));
        let n = got.unwrap_or(0);
        self.over = n == 0;
        let read = u64::try_from(n).unwrap_or(u64::MAX);
        self.bytes = self.bytes.saturating_add(read);
        n
    }

    /// The text of the `n` bytes just read; at the stream's end, that of a character cut there.
    fn text(&mut self, n: usize) -> Chunk {
        let text = if self.over {
            std::mem::take(&mut self.escaper).finish()
        } else {
            self.escaper.push(self.buf.get(..n).unwrap_or_default())
        };
        let stream = self.stream;
        Chunk { stream, text }
    }

    /// Reads into `rest` what is left, at most [`MAX_REST`], and then whether that was all.
    async fn read_rest(&mut self, rest: &mut Vec<u8>) {
        while !self.over && rest.len() < MAX_REST {
            let n = self.fill(MAX_REST - rest.len()).await;
            rest.extend_from_slice(self.buf.get(..n).unwrap_or_default());
        }
        if !self.over {
            let mut one = [0; 1];
            self.whole = matches!(self.from.read(&mut one).await, Ok(0));
        }
    }
}

/// The output of a harness that has ended: what was read, and the text its reader has not taken
/// yet.
pub struct Rest {
    read: OutputRead,
    /// The chunk that was waiting for its reader.
    waiting: Option<Chunk>,
    /// Each stream's escaper, and the bytes that were left.
    left: [(Stream, StreamEscaper, Vec<u8>); 2],
}

impl std::fmt::Debug for Rest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rest")
            .field("read", &self.read)
            .finish_non_exhaustive()
    }
}

impl Rest {
    /// What was read.
    #[must_use]
    pub fn read(&self) -> OutputRead {
        self.read
    }

    /// Hands the text that is left to `to`, at its pace, standard output's first; ends early when
    /// that is gone.
    pub async fn send(self, to: &mpsc::Sender<Chunk>) {
        if let Some(chunk) = self.waiting
            && to.send(chunk).await.is_err()
        {
            return;
        }
        for (stream, mut escaper, bytes) in self.left {
            let mut left = bytes.as_slice();
            while !left.is_empty() {
                let part = read_len(escaper.held()).min(left.len());
                let (part, after) = left.split_at(part);
                left = after;
                let text = escaper.push(part);
                if !text.is_empty() && to.send(Chunk { stream, text }).await.is_err() {
                    return;
                }
            }
            let text = escaper.finish();
            if !text.is_empty() && to.send(Chunk { stream, text }).await.is_err() {
                return;
            }
        }
    }
}

/// Resolves with how the harness ended; a sender that is gone is a stop.
async fn ended(end: &mut watch::Receiver<Option<End>>) -> End {
    let told = end.wait_for(Option::is_some).await;
    told.ok().and_then(|e| *e).unwrap_or(End::Stopped)
}

/// Reads both streams while the harness runs, in turn and at `rate`, and hands their text to `to`.
/// Returns how it ended, and the chunk that `to` had not taken by then.
async fn running<R: AsyncRead + Unpin>(
    out: &mut Side<R>,
    err: &mut Side<R>,
    mut rate: ByteRate,
    to: &mpsc::Sender<Chunk>,
    mut end: watch::Receiver<Option<End>>,
) -> (End, Option<Chunk>) {
    // They take turns: the one just read is asked last.
    let mut err_first = false;
    loop {
        let (first, second) = if err_first {
            (&mut *err, &mut *out)
        } else {
            (&mut *out, &mut *err)
        };
        let (n, chunk) = tokio::select! {
            biased;
            how = ended(&mut end) => return (how, None),
            n = first.next() => {
                err_first = !err_first;
                (n, first.text(n))
            }
            n = second.next() => (n, second.text(n)),
        };
        let pause = rate.read(n, Instant::now()).max(READ_GAP);
        if !chunk.text.is_empty() {
            tokio::select! {
                biased;
                how = ended(&mut end) => return (how, Some(chunk)),
                room = to.reserve() => if let Ok(room) = room {
                    room.send(chunk);
                },
            }
        }
        tokio::select! {
            biased;
            how = ended(&mut end) => return (how, None),
            () = tokio::time::sleep(pause) => {}
        }
    }
}

/// Reads the output on `taken` until `end` says that the harness ended, hands its text to `to`
/// meanwhile, and returns what is left (module docs). A `to` whose receiver is gone takes nothing;
/// the reading goes on.
pub async fn read<R: AsyncRead + Unpin>(
    taken: Taken<R>,
    rate: ByteRate,
    to: &mpsc::Sender<Chunk>,
    end: watch::Receiver<Option<End>>,
) -> Rest {
    let Taken {
        stdout,
        stderr,
        report,
    } = taken;
    let mut out = Side::of(stdout, Stream::Stdout);
    let mut err = Side::of(stderr, Stream::Stderr);
    let (how, waiting) = running(&mut out, &mut err, rate, to, end).await;
    let (mut out_rest, mut err_rest, mut said) = (Vec::new(), Vec::new(), None);
    if how == End::Itself {
        let all = async {
            tokio::join!(
                out.read_rest(&mut out_rest),
                err.read_rest(&mut err_rest),
                async { said = reported(report).await },
            )
        };
        let _ = tokio::time::timeout(REST_TIMEOUT, all).await;
    }
    Rest {
        read: OutputRead {
            stdout: out.bytes,
            stderr: err.bytes,
            cut: how == End::Itself && !(out.whole && err.whole),
            report: said,
        },
        waiting,
        left: [
            (Stream::Stdout, out.escaper, out_rest),
            (Stream::Stderr, err.escaper, err_rest),
        ],
    }
}

/// The report on `from`: all of it, to its end, and no more than shows that it is too long.
async fn reported<R: AsyncRead + Unpin>(from: R) -> Option<Report> {
    let mut bytes = Vec::new();
    let most = u64::try_from(MAX_REPORT_BYTES).unwrap_or(u64::MAX);
    from.take(most).read_to_end(&mut bytes).await.ok()?;
    Report::parse(&bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "output_tests.rs"]
mod tests;
