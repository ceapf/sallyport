//! The three connections of a harness's output, taken from its `out.sock` once: the entry of the
//! container opens them before it starts the harness, so an honest harness has no reason to
//! connect, and a hostile one finds no place. Exactly three are accepted, one after the other,
//! each from the user's own uid and each named by a first byte of its own
//! ([`Carries::named`]); then nothing listens any more (RT-FS-10). Anything else is no output
//! channel, and the start of the session fails (RT-AUD-03).

use std::time::Duration;

use tokio::io::AsyncReadExt as _;
use tokio::net::{UnixListener, UnixStream};

use crate::rpc::listen::peer;
use crate::sandbox::harness_report::Carries;

/// The socket of a harness's output in its session's harness socket directory.
pub const OUT_SOCK: &str = "out.sock";

/// How long the entry has for all three, from the harness's launch.
pub const TAKING_TIMEOUT: Duration = Duration::from_secs(10);

/// The three connections, by what each carries. Nothing but the name was read of any.
#[derive(Debug)]
pub struct Taken<S = UnixStream> {
    /// The harness's standard output.
    pub stdout: S,
    /// Its standard error.
    pub stderr: S,
    /// The entry's report of its end.
    pub report: S,
}

/// Why there is no output channel.
#[derive(Debug, thiserror::Error)]
pub enum NotTaken {
    /// A connection of another user's, or of one the kernel does not name.
    #[error("a connection to out.sock is not the user's own")]
    Peer(Option<u32>),
    /// A connection that began with another byte, or ended before its first.
    #[error("a connection to out.sock has no name")]
    Unnamed,
    /// A second connection of the same name.
    #[error("two connections to out.sock have the same name")]
    Twice,
    /// Not all three came, named, in time.
    #[error("the harness's entry did not open its three connections to out.sock in time")]
    Late,
    /// The socket could not be bound, or accepted from.
    #[error("{OUT_SOCK}: {0}")]
    Socket(#[source] std::io::Error),
}

/// Takes the three connections of `listener`, whose peers have to be `uid`, within `limit`. The
/// listener is closed when this returns, whatever it returns, so a fourth connection is refused by
/// the kernel, or closed unread if it was waiting.
///
/// # Errors
/// [`NotTaken`]: the first thing that was wrong. What had been taken is closed.
pub async fn take(listener: UnixListener, uid: u32, limit: Duration) -> Result<Taken, NotTaken> {
    let taking = tokio::time::timeout(limit, all_three(&listener, uid));
    taking.await.unwrap_or(Err(NotTaken::Late))
}

async fn all_three(listener: &UnixListener, uid: u32) -> Result<Taken, NotTaken> {
    let (mut stdout, mut stderr, mut report) = (None, None, None);
    loop {
        let (carries, stream) = named(listener, uid).await?;
        let place = match carries {
            Carries::Stdout => &mut stdout,
            Carries::Stderr => &mut stderr,
            Carries::Report => &mut report,
        };
        if place.replace(stream).is_some() {
            return Err(NotTaken::Twice);
        }
        (stdout, stderr, report) = match (stdout, stderr, report) {
            (Some(stdout), Some(stderr), Some(report)) => {
                return Ok(Taken {
                    stdout,
                    stderr,
                    report,
                });
            }
            some => some,
        };
    }
}

/// The next connection and its name. Its peer is checked before a byte of it is read (RT-AG-19).
async fn named(listener: &UnixListener, uid: u32) -> Result<(Carries, UnixStream), NotTaken> {
    let (mut stream, _) = listener.accept().await.map_err(NotTaken::Socket)?;
    let from = peer(&stream).map(|p| p.uid);
    if from != Some(uid) {
        return Err(NotTaken::Peer(from));
    }
    let first = stream.read_u8().await.ok();
    let carries = first.and_then(Carries::named).ok_or(NotTaken::Unnamed)?;
    Ok((carries, stream))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "taking_tests.rs"]
mod tests;
