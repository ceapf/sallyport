//! The first read of a spliced tunnel (SI-9, RT-NET-13): nothing the client sends reaches the
//! upstream until its first bytes are a complete TLS client hello whose server name equals the
//! `CONNECT` host. The bytes are read by rustls's server-side [`Acceptor`], used as a parser
//! only: no handshake follows, no alert is sent, and nothing of rustls's goes to anyone.
//!
//! The name is compared as rustls reads it (lower-cased; one trailing dot dropped by
//! `rustls-pki-types`) with the host as [`authority::parse`](super::authority::parse) keeps it;
//! there is no normalising of our own on either side, and the bytes go on as sent. Only the
//! first client hello is read: what follows it is not inspected.
//!
//! This module decides; `egress/splice.rs` (mounted as `server::splice`) does the I/O and the
//! time limit.
#![deny(clippy::indexing_slicing)]

use rustls::server::Acceptor;

/// The most bytes read after the `CONNECT` head (the bytes sent with it included) before the
/// client hello must be complete: 16 KiB on the wire, record headers included.
pub const MAX_HELLO: usize = 16 * 1024;

/// Why a spliced tunnel's first bytes were refused. Each ends the tunnel after its `200`, with
/// no reply bytes; none is a [`Reason`](super::policy::Reason) (those are answered).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Not a TLS client hello, or one rustls refuses to read (for example without a signature
    /// algorithms extension, or with a malformed server name); also a stream that ended or
    /// failed after part of one.
    NotTls,
    /// A client hello whose server name is another host, an IP address (`None`) or missing
    /// (`None`).
    ServerNameMismatch(Option<String>),
    /// [`MAX_HELLO`] bytes arrived without a complete client hello.
    HelloTooLarge,
    /// The client hello was not complete within the head time limit.
    HelloTimeout,
}

impl Refused {
    /// The audit form (`egress.deny` / `egress.limit` `reason`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotTls => "not-tls",
            Self::ServerNameMismatch(_) => "server-name-mismatch",
            Self::HelloTooLarge => "hello-too-large",
            Self::HelloTimeout => "hello-timeout",
        }
    }

    /// Whether this refusal is a limit (`egress.limit`, end `limit`) rather than a denial
    /// (`egress.deny`, end `refused`).
    #[must_use]
    pub fn is_limit(&self) -> bool {
        matches!(self, Self::HelloTooLarge | Self::HelloTimeout)
    }
}

/// What the bytes so far decide.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Verdict {
    /// No complete client hello yet, and room for more.
    More,
    /// A complete client hello naming the `CONNECT` host.
    Pass,
    /// Refused: the tunnel ends.
    Refuse(Refused),
}

/// The check of one tunnel's first bytes, fed as they arrive. One rustls [`Acceptor`], never
/// re-parsed from the start. After a verdict other than [`Verdict::More`] it is spent: every
/// later feed is refused.
pub struct Check {
    acceptor: Option<Acceptor>,
    fed: usize,
}

impl Check {
    /// A check that has seen nothing.
    #[must_use]
    pub fn start() -> Self {
        Self {
            acceptor: Some(Acceptor::default()),
            fed: 0,
        }
    }

    /// Feeds the next bytes the client sent; `host` is the `CONNECT` host. At most
    /// [`MAX_HELLO`] bytes in all are read: bytes past it are refused unread.
    pub fn feed(&mut self, bytes: &[u8], host: &str) -> Verdict {
        let Some(mut acceptor) = self.acceptor.take() else {
            return Verdict::Refuse(Refused::NotTls);
        };
        let room = MAX_HELLO.saturating_sub(self.fed);
        let mut rd = bytes.get(..room.min(bytes.len())).unwrap_or_default();
        // Each turn consumes at least one byte or ends, so the loop runs at most `room` times.
        while !rd.is_empty() {
            let before = rd.len();
            if acceptor.read_tls(&mut rd).is_err() {
                return Verdict::Refuse(Refused::NotTls);
            }
            // rustls takes at least one byte of a non-empty slice; a read that took none would
            // never end, so it is refused rather than looped on.
            let Some(n) = progress(before, rd.len()) else {
                return Verdict::Refuse(Refused::NotTls);
            };
            self.fed = self.fed.saturating_add(n);
            match acceptor.accept() {
                Ok(None) => {}
                Ok(Some(accepted)) => return named(accepted.client_hello().server_name(), host),
                Err(_) => return Verdict::Refuse(Refused::NotTls),
            }
        }
        if self.fed >= MAX_HELLO {
            return Verdict::Refuse(Refused::HelloTooLarge);
        }
        self.acceptor = Some(acceptor);
        Verdict::More
    }
}

/// The bytes a read took, from the bytes left before it and after it; `None` when it took none.
fn progress(before: usize, after: usize) -> Option<usize> {
    before.checked_sub(after).filter(|&n| n > 0)
}

/// Pass when the hello's server name is the host, as rustls reads it.
fn named(server_name: Option<&str>, host: &str) -> Verdict {
    if server_name == Some(host) {
        Verdict::Pass
    } else {
        Verdict::Refuse(Refused::ServerNameMismatch(server_name.map(str::to_owned)))
    }
}

/// The whole check over `bytes` fed in one piece: the fuzz target's and the tests' entry.
pub fn check(bytes: &[u8], host: &str) -> Verdict {
    Check::start().feed(bytes, host)
}

#[cfg(test)]
#[path = "hello_tests.rs"]
pub(crate) mod tests;
