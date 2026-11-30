//! A spliced tunnel (an allowed host without a secret grant), after its dial: the `200`, the
//! first read and its check ([`hello`](super::super::hello), RT-NET-13), then the bytes as sent
//! and the copy (`tunnel::run`).
//!
//! Order: the `200` is always written first; the check starts with the bytes the client sent
//! with its head. The upstream is neither read nor written before the check passes; on anything
//! else it is dropped unread and unwritten. The first read is bounded by [`MAX_HELLO`] bytes and
//! by the session's head time limit from the `200`, and races the session stop (stop first,
//! ending `session-stopped` with no refusal entry, as an open tunnel does). A client that ends
//! before sending a byte closes the tunnel (`closed`, or `error` on a read error) with no
//! refusal entry; one byte or more that is not forwarded is always an audited refusal. Latch
//! (RT-AUD-04): read once after the check passes and before the first forwarded byte; once set,
//! nothing is forwarded.
#![deny(clippy::indexing_slicing)]

use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::super::authority::Authority;
use super::super::hello::{Check, MAX_HELLO, Refused, Verdict};
use super::super::tunnel::{self, End, Totals};
use super::{Dialer, ESTABLISHED, HostAddrs, MAX_HEAD, Proxy, REPLY_TIMEOUT, Resolver};

/// Bytes reserved for one read of the first flight. Reserved exactly, so the buffer's capacity
/// never passes [`MAX_HELLO`].
const READ_CHUNK: usize = 4096;

// The bytes sent with the head always fit the first read's bound.
const _: () = assert!(MAX_HEAD < MAX_HELLO);

/// What the first read of a spliced tunnel came to; the bytes read are in the caller's buffer.
#[derive(Debug, PartialEq, Eq)]
enum First {
    /// A complete client hello naming the `CONNECT` host.
    Pass,
    /// Refused: the tunnel ends with an audited refusal.
    Refuse(Refused),
    /// The client ended (`closed`) or failed (`error`) before sending a byte.
    Gone(End),
}

/// Reads until the check decides. `buf` holds the bytes sent with the head on entry; every byte
/// read is appended to it, never more than [`MAX_HELLO`] in all.
async fn first_read<C: AsyncRead + Unpin>(client: &mut C, host: &str, buf: &mut Vec<u8>) -> First {
    let mut check = Box::new(Check::start());
    let mut verdict = check.feed(buf, host);
    // Each turn reads at least one byte, and the check refuses at `MAX_HELLO`: bounded.
    loop {
        match verdict {
            Verdict::Pass => return First::Pass,
            Verdict::Refuse(r) => return First::Refuse(r),
            Verdict::More => {}
        }
        let start = buf.len();
        let room = MAX_HELLO.saturating_sub(start);
        buf.reserve_exact(READ_CHUNK.min(room));
        let limit = u64::try_from(room).unwrap_or(u64::MAX);
        let read = (&mut *client).take(limit).read_buf(buf).await;
        match read {
            Ok(n) if n > 0 => {}
            Ok(_) if start == 0 => return First::Gone(End::Closed),
            Err(_) if start == 0 => return First::Gone(End::Error),
            _ => return First::Refuse(Refused::NotTls),
        }
        verdict = check.feed(buf.get(start..).unwrap_or_default(), host);
    }
}

impl<R: Resolver, D: Dialer, H: HostAddrs> Proxy<R, D, H> {
    /// `200`, the first read and its check, then the bytes read and the copy. The caller writes
    /// `egress.close` with the totals.
    pub(super) async fn splice<C, U>(
        &self,
        mut client: C,
        mut upstream: U,
        auth: &Authority,
        rest: Vec<u8>,
    ) -> Totals
    where
        C: AsyncRead + AsyncWrite + Unpin + Send,
        U: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let opened = tokio::time::timeout(REPLY_TIMEOUT, client.write_all(ESTABLISHED)).await;
        if !matches!(opened, Ok(Ok(()))) {
            return nothing(End::Error);
        }
        // The bytes sent with the head start the buffer: no second copy is kept.
        let mut buf = rest;
        let first = tokio::select! {
            biased;
            () = self.stopped() => First::Gone(End::SessionStopped),
            f = tokio::time::timeout(
                self.limits.head,
                first_read(&mut client, &auth.host, &mut buf),
            ) => f.unwrap_or(First::Refuse(Refused::HelloTimeout)),
        };
        match first {
            First::Gone(end) => nothing(end),
            First::Refuse(r) => {
                let end = self.refuse_hello(auth, &r, buf.len()).await;
                drop(client);
                drop(upstream);
                nothing(end)
            }
            First::Pass => {
                if self.latched() {
                    return nothing(End::Error);
                }
                let (sent, all) = forward(&mut upstream, &buf).await;
                let first_bytes = u64::try_from(sent).unwrap_or(u64::MAX);
                if !all {
                    // What the upstream took before the write failed or stalled is counted.
                    return Totals {
                        up: first_bytes,
                        down: 0,
                        end: End::Error,
                    };
                }
                drop(buf);
                let t = tunnel::run(client, upstream, self.limits.idle, self.stopped()).await;
                Totals {
                    up: t.up.saturating_add(first_bytes),
                    ..t
                }
            }
        }
    }

    /// `egress.deny` (`not-tls`, `server-name-mismatch`) or `egress.limit` (`hello-too-large`,
    /// `hello-timeout`); how the tunnel ended: `refused` or `limit`, `error` when the entry
    /// could not be written. Never the hello's bytes; the name as rustls read it, a plain arg.
    async fn refuse_hello(&self, auth: &Authority, r: &Refused, read: usize) -> End {
        let (event, end) = if r.is_limit() {
            ("egress.limit", End::Limit)
        } else {
            ("egress.deny", End::Refused)
        };
        let mut args = json!({"reason": r.as_str(), "host": auth.host, "port": auth.port});
        if let Some(obj) = args.as_object_mut() {
            match r {
                Refused::ServerNameMismatch(name) => {
                    obj.insert("server_name".into(), json!(name));
                }
                Refused::NotTls | Refused::HelloTooLarge | Refused::HelloTimeout => {
                    obj.insert("hello_bytes".into(), json!(read));
                }
            }
        }
        if self
            .append(self.entry(event, Some("deny")).args(args))
            .await
        {
            end
        } else {
            End::Error
        }
    }
}

/// Writes `bytes` to the upstream within [`REPLY_TIMEOUT`]: how many it took, and whether it
/// took them all.
async fn forward<U: AsyncWrite + Unpin>(upstream: &mut U, bytes: &[u8]) -> (usize, bool) {
    let mut sent = 0;
    let wrote = tokio::time::timeout(REPLY_TIMEOUT, async {
        while let Some(left) = bytes.get(sent..).filter(|l| !l.is_empty()) {
            match upstream.write(left).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => sent += n,
            }
        }
        true
    })
    .await;
    (sent, matches!(wrote, Ok(true)))
}

/// A tunnel that carried nothing.
fn nothing(end: End) -> Totals {
    Totals {
        up: 0,
        down: 0,
        end,
    }
}
