//! `sally-shim`: a dumb, static, std-only relay that runs inside a sandbox and carries bytes
//! between a loopback TCP port and a Unix socket the broker bind-mounted in (AMENDMENTS-01 §3.3).
//!
//! It has three modes in the one binary: the two entry modes of the workspace and harness
//! containers, and the stdio relay the harness's own clients start:
//!
//! * `idle [--listen 127.0.0.1:3128=/run/sallyport/net.sock]...`: serve the listeners (or none)
//!   for as long as they live. Every accepted TCP connection gets **its own** Unix connection;
//!   bytes are copied both ways, opaque, until either side closes. Half-close is propagated.
//!   Once every listener is bound, the shim writes one line per listener to stderr,
//!   `sally-shim: listening on <addr>` (the bound address only, never the socket path), so a
//!   caller can wait for readiness instead of polling.
//! * `run [--listen …]... -- /abs/command [ARG]...`: the same listeners, then the command as a
//!   child (by its absolute path, never a `PATH` lookup, with an empty standard input); the
//!   process exits with the child's status, and writes nothing to stdout itself.
//! * `--stdio /run/sallyport/agent.sock`: stdin → socket, socket → stdout, for clients that
//!   expect to spawn a stdio server.
//!
//! Exit status:
//!
//! | Status | When |
//! |---|---|
//! | 0 | stdio mode: the server closed |
//! | 1 | never came up: a bind, the logger, the watchdog or an accept loop could not start, or `run`'s command did not; stdio mode's errors |
//! | 2 | usage |
//! | 70 ([`RESERVED`]) | every end after the relay was serving, in every mode: a listener lost (an accept error that cannot pass, or transient ones past their bound in a row), a connect to the server's socket still pending past its bound (stdio mode's too), a thread a connection needs that cannot start, a panic in any thread |
//! | the child's | `run` mode, when the child exits first (128 plus the signal for a killed one) |
//!
//! 70 is a diagnostic only: `run` mode passes its child's own status through, which may be 70 as
//! well. Every 70 comes with one line on stderr saying why ([`end::line`]) when stderr drains,
//! except an end whose main thread did not act within [`END_WAIT`] and a panic on the main
//! thread, which exit at once. In `run` mode the child is ended and reaped before the relay
//! exits, except in those two cases, where it ends with the container (podman-init ends the
//! container when its entry exits). A stop signal reaches the relay only: it is not passed on to
//! the child, which then also ends with the container. Nothing is read from the environment.
//!
//! The shim holds no policy and parses nothing. It exists because the sandbox has no network at
//! all (SI-1): the only way out is this relay and the broker behind it. Buffers are fixed
//! ([`relay::BUF_BYTES`] per direction) and the number of live connections is bounded, so a
//! hostile client can only exhaust the shim's own small budget, never memory.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod args;
pub mod end;
pub mod entry;
pub mod relay;

pub use args::{ArgError, ListenSpec, Listeners, Mode, parse_args};
pub use end::{Cause, END_WAIT, LAST_LINE_WAIT, RESERVED};
pub use entry::{RunEnd, run_child, status_code};
pub use relay::{
    ACCEPT_BACKOFF, ACCEPT_RETRIES, BUF_BYTES, CONNECT_CHECKS, LINGER, Limiter, MAX_CONNECTIONS,
    MAX_LINGER, accept_next, bind, logger, say_last, serve, stdio, watchdog,
};
