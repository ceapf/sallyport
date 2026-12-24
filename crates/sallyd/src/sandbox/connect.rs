//! The broker's connect to an inference instance's `infer.sock`, in two steps. [`check`] opens
//! the name beneath the instance's root (the init's `/proc/<pid>/root`), every component
//! resolved inside it with no symlink and no magic link followed, as an `O_PATH` handle, and
//! checks it is a socket owned by the expected id. [`connect`] takes only that handle: it
//! connects through the broker's own descriptor link (`/proc/self/fd/<n>`) to the object
//! checked, whatever the name names by then, and checks the peer's uid and gid. The engine runs
//! under `--userns=keep-id`, so the expected id is the user's own (PROBE_NOTES, "The connect to
//! an instance's socket").
//!
//! TODO(#448): two connect-time checks wait: the peer's cgroup, through the peer's pidfd only
//! (`SO_PEERCRED`'s pid is the one recorded at `listen` and may be reused, so `/proc/<pid>` is
//! never looked up), and that the socket's directory is still the instance's own tmpfs.

use std::collections::HashSet;
use std::mem::{Discriminant, discriminant};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use super::types::UserIds as Ids;
use crate::llm::engine::DialError;

/// Why the broker does not connect to an instance's socket.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectError {
    /// The instance's init is gone (its `/proc/<pid>/root` cannot be opened).
    #[error("the instance's container is gone")]
    Gone,
    /// The name could not be opened or read beneath the root (a link, a component outside it,
    /// absent), or the root itself could not be opened for a reason other than its end.
    #[error("the instance's root, or infer.sock beneath it, could not be opened or read: {0}")]
    Open(Errno),
    /// The object is not a socket.
    #[error("the object at the socket's name is a {0}, not a socket")]
    NotSocket(&'static str),
    /// The socket is owned by another id.
    #[error("the socket is owned by uid {found}, not {expected}")]
    Owner {
        /// The socket's owner.
        found: u32,
        /// The engine's uid.
        expected: u32,
    },
    /// The listener's queue is full: the engine is not accepting (the connect never waits).
    #[error("the instance's infer.sock is not accepting (its queue is full)")]
    Busy,
    /// The connect, or the read of the peer's credentials, failed.
    #[error("the connect to the instance's infer.sock failed: {0}")]
    Connect(Errno),
    /// The broker's own connect task failed (a panic, or a runtime shutting down).
    #[error("the broker's connect task failed: {0}")]
    Task(String),
    /// The peer is another id.
    #[error("the peer is uid {uid} gid {gid}, not the engine's")]
    Peer {
        /// The peer's uid.
        uid: u32,
        /// The peer's gid.
        gid: u32,
    },
}

impl From<&ConnectError> for DialError {
    /// What the engine's backend is told: an engine that is not accepting may accept later, and
    /// a socket that is not the engine's is refused.
    fn from(e: &ConnectError) -> Self {
        match e {
            ConnectError::Busy | ConnectError::Connect(_) => Self::NotNow,
            ConnectError::Open(_)
            | ConnectError::NotSocket(_)
            | ConnectError::Owner { .. }
            | ConnectError::Peer { .. } => Self::Refused,
            ConnectError::Gone => Self::Gone,
            ConnectError::Task(_) => Self::Broker,
        }
    }
}

/// The checks that refused an instance's socket and were named in the log since the last
/// connection: an engine is asked many times while it loads, and each check is named once.
#[derive(Debug, Default)]
pub(crate) struct Named(Mutex<HashSet<Discriminant<ConnectError>>>);

impl Named {
    /// Whether `e` is to be named now: a refusal of the socket, or the broker's own fault, not
    /// named yet.
    pub(crate) fn first(&self, e: &ConnectError) -> bool {
        matches!(DialError::from(e), DialError::Refused | DialError::Broker)
            && self.named().insert(discriminant(e))
    }

    /// A connection was made.
    pub(crate) fn connected(&self) {
        self.named().clear();
    }

    fn named(&self) -> MutexGuard<'_, HashSet<Discriminant<ConnectError>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Opens the instance's root (`/proc/<pid>/root`) through its init's `/proc/<pid>` directory
/// fd: fails once that process is gone, even if its pid was reused.
///
/// # Errors
/// [`ConnectError::Gone`] when the process is gone (`ENOENT`, `ESRCH`); [`ConnectError::Open`]
/// for any other failure (out of descriptors, say), which is not the instance's end.
pub(crate) fn instance_root(proc_dir: &OwnedFd) -> Result<OwnedFd, ConnectError> {
    sally_core::fd::openat(
        proc_dir,
        "root",
        OFlags::PATH.union(OFlags::DIRECTORY),
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT | Errno::SRCH => ConnectError::Gone,
        other => ConnectError::Open(other),
    })
}

/// A socket checked beneath an instance's root, and the id its peer must have.
#[derive(Debug)]
pub(crate) struct Checked {
    handle: OwnedFd,
    expect: Ids,
}

/// Opens `rel` beneath `root` and checks it is a socket owned by `expect`'s uid.
///
/// # Errors
/// [`ConnectError`]: `Open`, `NotSocket` or `Owner`.
pub(crate) fn check(root: &OwnedFd, rel: &str, expect: Ids) -> Result<Checked, ConnectError> {
    // IN_ROOT, as for every container root the broker enters (inside.rs, mount_probe.rs): the
    // name resolves as the container sees it. With no link followed, it differs from BENEATH
    // only on `..`, which `rel` (a constant) never holds.
    // Flags joined by `union`, not `|`: on disjoint bits `^` would be the same value.
    let resolve = ResolveFlags::IN_ROOT
        .union(ResolveFlags::NO_SYMLINKS)
        .union(ResolveFlags::NO_MAGICLINKS);
    let handle = sally_core::fd::openat2(
        root,
        rel,
        OFlags::PATH.union(OFlags::NOFOLLOW),
        Mode::empty(),
        resolve,
    )
    .map_err(ConnectError::Open)?;
    let st = rustix::fs::fstat(&handle).map_err(ConnectError::Open)?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::Socket => {}
        other => return Err(ConnectError::NotSocket(kind(other))),
    }
    if st.st_uid != expect.uid {
        return Err(ConnectError::Owner {
            found: st.st_uid,
            expected: expect.uid,
        });
    }
    Ok(Checked { handle, expect })
}

/// What a file type is called in a refusal.
fn kind(t: FileType) -> &'static str {
    match t {
        FileType::RegularFile => "regular file",
        FileType::Directory => "directory",
        FileType::Symlink => "symlink",
        FileType::Fifo => "fifo",
        FileType::CharacterDevice => "character device",
        FileType::BlockDevice => "block device",
        FileType::Socket => "socket",
        FileType::Unknown => "unknown type",
    }
}

/// Connects to the checked socket through its handle, and checks the peer. The socket is
/// non-blocking from the start, so a listener that never accepts is refused at once rather than
/// holding the caller: an `AF_UNIX` connect waits while the listener's queue is full. The
/// stream answered stays non-blocking and close-on-exec. This bounds the connect only: an engine
/// that is connected and never answers is the caller's to bound (a deadline on every read and
/// write).
///
/// # Errors
/// [`ConnectError`]: `Busy`, `Connect` or `Peer`.
pub(crate) fn connect(c: &Checked) -> Result<UnixStream, ConnectError> {
    let link = format!("/proc/self/fd/{}", c.handle.as_raw_fd());
    let addr = SocketAddrUnix::new(link.as_str()).map_err(ConnectError::Connect)?;
    let s = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC.union(SocketFlags::NONBLOCK),
        None,
    )
    .map_err(ConnectError::Connect)?;
    match rustix::net::connect(&s, &addr) {
        Ok(()) => {}
        Err(Errno::AGAIN) => return Err(ConnectError::Busy),
        Err(e) => return Err(ConnectError::Connect(e)),
    }
    let peer = rustix::net::sockopt::socket_peercred(&s).map_err(ConnectError::Connect)?;
    let (uid, gid) = (peer.uid.as_raw(), peer.gid.as_raw());
    if (uid, gid) == (c.expect.uid, c.expect.gid) {
        Ok(UnixStream::from(s))
    } else {
        Err(ConnectError::Peer { uid, gid })
    }
}

#[cfg(test)]
#[path = "connect_tests.rs"]
mod tests;
