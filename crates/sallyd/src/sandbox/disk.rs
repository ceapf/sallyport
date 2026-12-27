//! The free-space floor (#14, maintainer design after the 6c-1 reviews): what keeps a sandbox from
//! filling a host disk.
//!
//! A session's watched filesystems are the ones written on its behalf: the filesystem of
//! Sallyport's state directory when the session has staged mounts or `.git` overlays, the
//! filesystem of every `rw` mount root (written by the sandbox), that of every `brokered`
//! mount root (written by the broker's file tools), and, for every session whatever its mounts,
//! that of the audit log, which every session's entries grow (RT-AG-09; labelled `audit` unless
//! one of the others is already on it). Each is held open (an `O_PATH` fd) for the session's
//! lifetime and read with `fstatfs` every 250 ms, by a thread of the session's own (`floor.rs`).
//! When the space available to unprivileged users falls below the floor, `max(min_bytes,
//! percent % of the filesystem)`, the container is frozen, or killed when the freeze is not
//! confirmed in time, and the session ends. A launch is refused unless every watched filesystem
//! has the floor free, plus `runtime.stage_size` on the state filesystem.
//!
//! It bounds the time a session goes on below the floor, not the bytes it writes meanwhile: within
//! half a second of the crossing the container is frozen or killed, while every watched
//! filesystem answers promptly, whatever the daemon's loop does; within about 5 s when one does
//! not. Unlike the `stage_size` walk it reads the filesystem's own accounting, so renames, open
//! unlinked files and `O_TMPFILE`s all count.
//!
//! The freeze and the kill only reach writers inside the container. The broker's own file-tool
//! writes are held to the same floor by the same reading and predicate ([`space`], [`below`])
//! before each write begins (`tools::fs::write`): a check, not a reservation, so the write that
//! crosses the floor is admitted and the ones after it are refused.

use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{Mode, OFlags};

/// The free-space floor. Set from `sallyd`'s configuration; the default is 4 GiB or 5 % of the
/// filesystem, whichever is larger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskFloor {
    /// Bytes that must stay available.
    pub min_bytes: u64,
    /// Percent of the filesystem's size that must stay available (0–100).
    pub percent: u8,
}

impl Default for DiskFloor {
    fn default() -> Self {
        Self {
            min_bytes: 4_294_967_296, // 4 GiB, a literal: cargo-mutants skips Default impls
            percent: 5,
        }
    }
}

impl DiskFloor {
    /// The floor on a filesystem of `total` bytes.
    #[must_use]
    pub fn bytes(&self, total: u64) -> u64 {
        let pct = u64::from(self.percent.min(100));
        self.min_bytes.max(total / 100 * pct)
    }
}

/// One `fstatfs` reading, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Space {
    /// Available to unprivileged users (`f_bavail`).
    pub free: u64,
    /// The filesystem's size (`f_blocks`).
    pub total: u64,
    /// In use (`f_blocks - f_bfree`).
    pub used: u64,
}

/// A filesystem a session's sandbox can write to.
#[derive(Debug)]
pub(super) struct Watched {
    /// `state`, `filesystem.mounts[n]` (the first mount found on it), or `audit` when only the
    /// audit log's directory is on it (RT-AG-09).
    pub label: String,
    /// Holds Sallyport's state directory (where staged and `.git` overlay data land).
    pub state: bool,
    fd: OwnedFd,
}

impl Watched {
    /// Reads the filesystem's space. Blocking.
    pub(super) fn space(&self) -> std::io::Result<Space> {
        Ok(space(&self.fd)?)
    }
}

/// Reads the space of the filesystem `fd` is on (an `O_PATH` fd will do). Blocking. The one
/// reading both the watchdog and the file tools' own writes (`tools::fs::write`) judge.
///
/// # Errors
/// The `fstatvfs` errno.
pub(crate) fn space(fd: impl AsFd) -> rustix::io::Result<Space> {
    let s = rustix::fs::fstatvfs(fd)?;
    let unit = s.f_frsize;
    Ok(Space {
        free: s.f_bavail.saturating_mul(unit),
        total: s.f_blocks.saturating_mul(unit),
        used: s.f_blocks.saturating_sub(s.f_bfree).saturating_mul(unit),
    })
}

fn open_dir(path: &Path) -> Result<(OwnedFd, u64), String> {
    let fd = sally_core::fd::open(path, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // The device of the object held open, not of a second lookup of the path.
    let dev = rustix::fs::fstat(&fd)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .st_dev;
    Ok((fd, dev))
}

/// Opens the watched filesystems of a session, one per device: `state` (the nearest existing
/// ancestor of `state_dir`) when `writes_state`, each written mount root (`rw` and
/// `brokered`), and last, for every session, `audit` (`audit_dir` itself, RT-AG-09). A device
/// already watched keeps its first entry's label. Blocking.
///
/// # Errors
/// A path that cannot be opened, the audit directory included.
pub(super) fn watch(
    state_dir: &Path,
    writes_state: bool,
    written_roots: &[(usize, &Path)],
    audit_dir: &Path,
) -> Result<Vec<Watched>, String> {
    let mut out: Vec<(u64, Watched)> = Vec::new();
    if writes_state {
        let Some(dir) = state_dir.ancestors().find(|a| a.is_dir()) else {
            return Err(format!("{}: no existing ancestor", state_dir.display()));
        };
        let (fd, dev) = open_dir(dir)?;
        out.push((
            dev,
            Watched {
                label: "state".into(),
                state: true,
                fd,
            },
        ));
    }
    for (i, root) in written_roots {
        let (fd, dev) = open_dir(root)?;
        add_unless_watched(&mut out, dev, format!("filesystem.mounts[{i}]"), fd);
    }
    let (fd, dev) = open_dir(audit_dir).map_err(|e| format!("audit: {e}"))?;
    add_unless_watched(&mut out, dev, "audit".into(), fd);
    Ok(out.into_iter().map(|(_, w)| w).collect())
}

/// Adds a watch on device `dev` unless one is already there.
fn add_unless_watched(out: &mut Vec<(u64, Watched)>, dev: u64, label: String, fd: OwnedFd) {
    if out.iter().all(|(d, _)| *d != dev) {
        out.push((
            dev,
            Watched {
                label,
                state: false,
                fd,
            },
        ));
    }
}

/// Whether a launch may proceed on a filesystem with `space`: the floor stays free, plus `extra`
/// bytes (the session's `stage_size` on the state filesystem).
pub(super) fn admits(space: Space, floor: &DiskFloor, extra: u64) -> bool {
    space.free >= floor.bytes(space.total).saturating_add(extra)
}

/// Whether `space` is below the floor: the watchdog's kill, and the file tools' refusal of a
/// write.
pub(crate) fn below(space: Space, floor: &DiskFloor) -> bool {
    space.free < floor.bytes(space.total)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::os::unix::fs::MetadataExt;

    const GIB: u64 = 1 << 30;

    fn space(free: u64, total: u64) -> Space {
        Space {
            free,
            total,
            used: total - free,
        }
    }

    #[test]
    fn the_floor_is_the_larger_of_bytes_and_percent() {
        let f = DiskFloor::default();
        assert_eq!(f.bytes(50 * GIB), 4 * GIB);
        assert_eq!(f.bytes(1000 * GIB), 50 * GIB);
        let custom = DiskFloor {
            min_bytes: 1,
            percent: 250,
        };
        assert_eq!(custom.bytes(100), 100, "percent is capped at 100");
    }

    #[test]
    fn launch_needs_the_floor_plus_stage_size_and_kills_below_the_floor() {
        let f = DiskFloor::default();
        assert!(admits(space(14 * GIB, 50 * GIB), &f, 10 * GIB));
        assert!(!admits(space(14 * GIB - 1, 50 * GIB), &f, 10 * GIB));
        assert!(admits(space(4 * GIB, 50 * GIB), &f, 0));
        assert!(!below(space(4 * GIB, 50 * GIB), &f));
        assert!(below(space(4 * GIB - 1, 50 * GIB), &f));
    }

    #[test]
    fn one_watch_per_device_and_space_is_readable() {
        let dir = std::env::current_dir()
            .unwrap()
            .join("../../target/disk-unit")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(dir.join("a")).unwrap();
        let w = watch(
            &dir.join("state/not/yet"),
            true,
            &[(0, &dir.join("a")), (2, &dir)],
            &dir,
        )
        .unwrap();
        assert_eq!(w.len(), 1, "same device: watched once");
        assert_eq!(w[0].label, "state");
        let s = w[0].space().unwrap();
        assert!(s.total > 0 && s.free <= s.total);
        let rw_only = watch(&dir, false, &[(3, &dir.join("a"))], &dir).unwrap();
        assert_eq!(rw_only[0].label, "filesystem.mounts[3]");
        assert!(!rw_only[0].state);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn labels(w: &[Watched]) -> Vec<(&str, bool)> {
        w.iter().map(|w| (w.label.as_str(), w.state)).collect()
    }

    /// RT-AG-09: the audit log's filesystem is watched for every session, whatever its mounts.
    /// It comes last, so a filesystem already watched for the state directory or a written mount
    /// keeps that entry's label (and the state entry its `stage_size` role).
    #[test]
    fn the_audit_logs_filesystem_is_watched_for_every_session_last_and_once() {
        let dir = std::env::current_dir()
            .unwrap()
            .join("../../target/disk-unit")
            .join(format!("{}-audit", std::process::id()));
        let (a, audit) = (dir.join("a"), dir.join("audit"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&audit).unwrap();
        let alone = watch(&dir.join("state"), false, &[], &audit).unwrap();
        assert_eq!(labels(&alone), [("audit", false)]);
        let staged = watch(&dir.join("state/not/yet"), true, &[], &audit).unwrap();
        assert_eq!(labels(&staged), [("state", true)]);
        let written = watch(&dir, false, &[(1, &a)], &audit).unwrap();
        assert_eq!(labels(&written), [("filesystem.mounts[1]", false)]);
        let proc = Path::new("/proc");
        let other = std::fs::metadata(proc).unwrap().dev();
        assert_ne!(
            other,
            std::fs::metadata(&dir).unwrap().dev(),
            "/proc must be another device than target/"
        );
        let apart = watch(&dir.join("state"), true, &[(1, &a)], proc).unwrap();
        assert_eq!(labels(&apart), [("state", true), ("audit", false)]);
        let gone = dir.join("gone");
        let e = watch(&dir, false, &[], &gone).unwrap_err();
        assert!(
            e.starts_with(&format!("audit: {}: ", gone.display())),
            "{e}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The watch fd is `O_PATH` (no read permission needed), a directory, and close-on-exec, so
    /// no podman process inherits it.
    #[test]
    fn a_watch_fd_is_a_path_fd_of_a_directory_and_close_on_exec() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::current_dir()
            .unwrap()
            .join("../../target/disk-unit")
            .join(format!("{}-flags", std::process::id()));
        let unreadable = dir.join("wx");
        std::fs::create_dir_all(&unreadable).unwrap();
        std::fs::write(dir.join("file"), b"").unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o300)).unwrap();
        let opened = open_dir(&unreadable);
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (fd, _) = opened.unwrap();
        let fd_flags = rustix::io::fcntl_getfd(&fd).unwrap();
        assert!(fd_flags.contains(rustix::io::FdFlags::CLOEXEC));
        let e = open_dir(&dir.join("file")).unwrap_err();
        assert!(e.contains("Not a directory"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
