//! The broker's connect to an inference instance's `infer.sock`, in two steps. [`check`] opens
//! the name beneath the instance's root (the init's `/proc/<pid>/root`), every component
//! resolved inside it with no symlink and no magic link followed, as an `O_PATH` handle, and
//! checks it is a socket owned by the expected id. [`connect`] takes only that handle: it
//! connects through the broker's own descriptor link (`/proc/self/fd/<n>`) to the object
//! checked, whatever the name names by then, and checks the peer's uid and gid. The engine runs
//! under `--userns=keep-id`, so the expected id is the user's own (PROBE_NOTES, "The connect to
//! an instance's socket").

use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use super::types::UserIds as Ids;

/// Why the broker does not connect to an instance's socket.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectError {
    /// The instance's init is gone (its `/proc/<pid>/root` cannot be opened).
    #[error("the instance's container is gone")]
    Gone,
    /// The name could not be opened beneath the root (a link, a component outside it, absent).
    #[error("the socket could not be opened beneath the instance's root: {0}")]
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
    /// The connect failed.
    #[error("the connect failed: {0}")]
    Connect(String),
    /// The peer is another id.
    #[error("the peer is uid {uid} gid {gid}, not the engine's")]
    Peer {
        /// The peer's uid.
        uid: u32,
        /// The peer's gid.
        gid: u32,
    },
}

/// Opens the instance's root (`/proc/<pid>/root`) through its init's `/proc/<pid>` directory
/// fd: fails once that process is gone, even if its pid was reused.
///
/// # Errors
/// [`ConnectError::Gone`].
pub(crate) fn instance_root(proc_dir: &OwnedFd) -> Result<OwnedFd, ConnectError> {
    sally_core::fd::openat(
        proc_dir,
        "root",
        OFlags::PATH | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .map_err(|_| ConnectError::Gone)
}

/// A socket checked beneath an instance's root, and the id its peer must have.
#[derive(Debug)]
pub(crate) struct Checked {
    handle: OwnedFd,
    pub(crate) expect: Ids,
}

/// Opens `rel` beneath `root` and checks it is a socket owned by `expect`'s uid.
///
/// # Errors
/// [`ConnectError`]: `Open`, `NotSocket` or `Owner`.
pub(crate) fn check(root: &OwnedFd, rel: &str, expect: Ids) -> Result<Checked, ConnectError> {
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let handle = sally_core::fd::openat2(
        root,
        rel,
        OFlags::PATH | OFlags::NOFOLLOW,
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

/// Connects to the checked socket through its handle, and checks the peer.
///
/// # Errors
/// [`ConnectError`]: `Connect` or `Peer`.
pub(crate) fn connect(c: &Checked) -> Result<UnixStream, ConnectError> {
    let link = format!("/proc/self/fd/{}", c.handle.as_raw_fd());
    let s = UnixStream::connect(link).map_err(|e| ConnectError::Connect(e.to_string()))?;
    let peer = rustix::net::sockopt::socket_peercred(&s)
        .map_err(|e| ConnectError::Connect(e.to_string()))?;
    let (uid, gid) = (peer.uid.as_raw(), peer.gid.as_raw());
    if (uid, gid) == (c.expect.uid, c.expect.gid) {
        Ok(s)
    } else {
        Err(ConnectError::Peer { uid, gid })
    }
}

#[cfg(test)]
#[path = "connect_tests.rs"]
mod tests;
