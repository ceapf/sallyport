//! The broker's connect to an inference instance's `infer.sock`, in two steps. [`check`] opens
//! the name beneath the instance's root (the init's `/proc/<pid>/root`), every component
//! resolved inside it with no symlink and no magic link followed, as an `O_PATH` handle, and
//! checks it is a socket owned by the expected id. [`connect`] takes only that handle: it
//! connects through the broker's own descriptor link (`/proc/self/fd/<n>`) to the object
//! checked, whatever the name names by then, and checks the peer's uid and gid. The engine runs
//! under `--userns=keep-id`, so the expected id is the user's own (PROBE_NOTES, "The connect to
//! an instance's socket"). RT-INF-06 tests both steps. What is written of a refusal is
//! `infer_socket.rs`'s.
//!
//! TODO(#448): two connect-time checks wait: the peer's cgroup, through the peer's pidfd only
//! (`SO_PEERCRED`'s pid is the one recorded at `listen` and may be reused, so `/proc/<pid>` is
//! never looked up), and that the socket's directory is still the instance's own tmpfs.

use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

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
    /// The instance's root could not be opened for a reason other than its end: nothing beneath
    /// it was looked at.
    #[error("the instance's root could not be opened: {0}")]
    Root(Errno),
    /// The name could not be opened or read beneath the root (a link on the way to it, absent).
    #[error("infer.sock beneath the instance's root could not be opened or read: {0}")]
    Open(Errno),
    /// The object is not a socket.
    #[error("the object at the socket's name is a {}, not a socket", kind(*.0))]
    NotSocket(FileType),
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
    /// a socket that is not the engine's is refused. The broker's own want of descriptors or
    /// memory is not the engine's doing.
    fn from(e: &ConnectError) -> Self {
        match e {
            ConnectError::Open(e) | ConnectError::Connect(e) if exhausted(*e) => Self::Broker,
            ConnectError::Busy | ConnectError::Connect(_) => Self::NotNow,
            ConnectError::Open(_)
            | ConnectError::NotSocket(_)
            | ConnectError::Owner { .. }
            | ConnectError::Peer { .. } => Self::Refused,
            ConnectError::Gone => Self::Gone,
            ConnectError::Root(_) | ConnectError::Task(_) => Self::Broker,
        }
    }
}

/// Whether `e` is the broker's or the host's want of descriptors or memory, which says nothing of
/// what was to be opened.
fn exhausted(e: Errno) -> bool {
    matches!(e, Errno::MFILE | Errno::NFILE | Errno::NOMEM)
}

/// A check that refused what stands at the socket's name, or who listens there (RT-INF-06).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Check {
    /// A symbolic link, at the name or on the way to it.
    Link,
    /// It could not be opened or read, for another reason.
    Open,
    /// It is no socket.
    Type,
    /// Another id owns it.
    Owner,
    /// Another id listens there.
    Peer,
}

impl Check {
    /// The check's name in the audit entry.
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Link => "link",
            Self::Open => "open",
            Self::Type => "type",
            Self::Owner => "owner",
            Self::Peer => "peer",
        }
    }
}

/// Why a connect that does not only wait for the engine failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Cause {
    /// Nothing stands at the socket's name: an engine that has not listened yet has none.
    Absent,
    /// A check refused what stands there.
    Refused(Check),
    /// The checks passed and the kernel refused the connect, for another reason than that nobody
    /// listens (a socket of another kind, or one whose mode does not let the broker write).
    Kernel,
    /// The broker's own fault, or the host's.
    Broker,
}

impl Cause {
    /// The cause of `e`; none for an engine that is gone, not listening or not accepting.
    pub(crate) fn of(e: &ConnectError) -> Option<Self> {
        Some(match e {
            ConnectError::Busy | ConnectError::Connect(Errno::CONNREFUSED) | ConnectError::Gone => {
                return None;
            }
            ConnectError::Root(_) | ConnectError::Task(_) => Self::Broker,
            ConnectError::Open(e) | ConnectError::Connect(e) if exhausted(*e) => Self::Broker,
            ConnectError::Connect(_) => Self::Kernel,
            ConnectError::Open(Errno::NOENT) => Self::Absent,
            ConnectError::Open(Errno::LOOP) | ConnectError::NotSocket(FileType::Symlink) => {
                Self::Refused(Check::Link)
            }
            ConnectError::Open(_) => Self::Refused(Check::Open),
            ConnectError::NotSocket(_) => Self::Refused(Check::Type),
            ConnectError::Owner { .. } => Self::Refused(Check::Owner),
            ConnectError::Peer { .. } => Self::Refused(Check::Peer),
        })
    }
}

/// Opens the instance's root (`/proc/<pid>/root`) through its init's `/proc/<pid>` directory
/// fd: fails once that process is gone, even if its pid was reused.
///
/// # Errors
/// [`ConnectError::Gone`] when the process is gone (`ENOENT`, `ESRCH`); [`ConnectError::Root`]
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
        other => ConnectError::Root(other),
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
        other => return Err(ConnectError::NotSocket(other)),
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
