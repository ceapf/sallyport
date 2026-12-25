//! Why a Hub list or pull failed. Each variant has a stable [`PullError::code`]: the core's and
//! the library's codes pass through, and the transport's own start `hf_`. The only text a
//! variant holds is a host name the plan already validated (LDH, at most 253 bytes, a Hub
//! domain; a redirect can choose which one), or the host path of a CA bundle file this host
//! chose; none holds a header, a body or the token.

use sally_core::hf::HfError;
use sally_core::library::LibraryError;

use crate::egress::hostaddrs::HostAddrsError;
use crate::egress::roots::RootsError;

/// Why a Hub list or pull failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PullError {
    /// The decision layer refused.
    #[error(transparent)]
    Hf(#[from] HfError),
    /// The library refused or failed.
    #[error(transparent)]
    Library(#[from] LibraryError),
    /// The host name did not resolve, or answered nothing usable in time.
    #[error("{0} did not resolve")]
    ResolveFailed(String),
    /// The host resolved to an address Sallyport never connects to (loopback, private,
    /// link-local, this host's own).
    #[error("{0} resolved to an address Sallyport does not connect to")]
    AddressDenied(String),
    /// This host's own address tables cannot be trusted, so no address can be checked and
    /// nothing is looked up or connected. The same code as a denied address; the text names the
    /// table and why.
    #[error("this host's address tables cannot be used, so nothing is connected: {0}")]
    HostTables(#[from] HostAddrsError),
    /// No connection to any pinned address.
    #[error("could not connect to {0}")]
    ConnectFailed(String),
    /// The TLS handshake or the certificate check failed.
    #[error("the TLS connection to {0} failed")]
    TlsFailed(String),
    /// A step did not finish in its time.
    #[error("the Hub did not answer in time ({0})")]
    Timeout(&'static str),
    /// The HTTP exchange failed (a malformed response, a connection that ended mid-head).
    #[error("the HTTP exchange with the Hub failed")]
    Protocol,
    /// A header the decision needs was sent twice, or is not visible ASCII.
    #[error("the Hub sent a malformed {0} header")]
    HeaderInvalid(&'static str),
    /// The body ended before its length, or failed; what arrived is kept for a resume.
    #[error("the download stopped before the end of the file; pull again to resume")]
    BodyFailed,
    /// The token holds a byte an HTTP header cannot carry; it is never sent or shown.
    #[error("the Hub token holds characters an HTTP header cannot carry")]
    TokenUnusable,
    /// A blocking library task failed.
    #[error("a library task failed")]
    Task,
    /// No CA bundle may be trusted for the Hub connection (missing, wrong owner, writable by
    /// others, malformed, or empty); nothing is connected.
    #[error(transparent)]
    Roots(#[from] RootsError),
    /// The TLS configuration could not be built from the anchors.
    #[error("the TLS configuration for the Hub could not be built")]
    TlsConfig(#[source] rustls::Error),
    /// An earlier library call panicked while it held the library, so its in-memory state is
    /// no longer trusted. Permanent until sallyd restarts; never recovered in place.
    #[error("the model library is unusable after an internal failure; restart sallyd")]
    LibraryPoisoned,
}

impl PullError {
    /// The stable reason code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Hf(e) => e.code(),
            Self::Library(e) => e.code(),
            Self::ResolveFailed(_) => "hf_resolve_failed",
            Self::AddressDenied(_) | Self::HostTables(_) => "hf_address_denied",
            Self::ConnectFailed(_) => "hf_connect_failed",
            Self::TlsFailed(_) => "hf_tls_failed",
            Self::Timeout(_) => "hf_timeout",
            Self::Protocol => "hf_protocol",
            Self::HeaderInvalid(_) => "hf_header_invalid",
            Self::BodyFailed => "hf_body_failed",
            Self::TokenUnusable => "hf_token_unusable",
            Self::Task => "hf_task_failed",
            Self::LibraryPoisoned => "hf_library_poisoned",
            Self::Roots(_) => "hf_roots_failed",
            Self::TlsConfig(_) => "hf_tls_config",
        }
    }
}

#[cfg(test)]
#[path = "error_tests.rs"]
mod tests;
