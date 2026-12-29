//! The hold a session's floor has on its workspace: the container's scope cgroup, which it can
//! freeze and kill without podman and without the daemon's loop (`floor.rs`, RT-AG-09).
//!
//! The container's processes are in `…/libpod-<id>.scope/container`. `podman pause` and `podman
//! unpause` write the inner cgroup's `cgroup.freeze` only; this writes the scope's. A cgroup under
//! a frozen one is frozen whatever its own file says, so no `podman unpause` thaws what was frozen
//! here (PROBE_NOTES). Nothing in Sallyport ever writes a 0 to it.
//!
//! The three files are opened once, between `podman init` and `podman start`, from the same `0::`
//! line as the event files (`cgroup.rs`). A descriptor names that cgroup and not a path: once the
//! container is removed it answers `ENODEV`, and it never reaches another container. A cgroup
//! that is not the container's own scope refuses the launch.

use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::OFlags;

use super::cgroup::{
    ReadError, cgroup_dir, cgroup_list, counter, open_file, read_capped, read_error,
};

/// What the floor's thread does to a container.
pub(super) trait Hold {
    /// Asks the kernel to freeze it.
    ///
    /// # Errors
    /// [`ReadError::Gone`] when it has ended; otherwise why the kernel refused.
    fn freeze(&self) -> Result<(), ReadError>;

    /// Whether all of it is frozen: a process inside a call is not until the call returns.
    ///
    /// # Errors
    /// As [`Self::freeze`].
    fn frozen(&self) -> Result<bool, ReadError>;

    /// Kills every process of it, frozen or not.
    ///
    /// # Errors
    /// As [`Self::freeze`].
    fn kill(&self) -> Result<(), ReadError>;
}

/// The scope cgroup of one container.
#[derive(Debug)]
pub(super) struct Freezer {
    freeze: OwnedFd,
    kill: OwnedFd,
    events: OwnedFd,
}

impl Freezer {
    /// Opens the scope of the container `id` that the process of `init` (its `/proc/<pid>`
    /// directory) is in, beneath `root`. Blocking.
    ///
    /// # Errors
    /// The process is not in that container's scope, or a file could not be opened; the message
    /// names the step.
    pub(super) fn open(init: impl AsFd, root: impl AsFd, id: &str) -> Result<Self, String> {
        let text = cgroup_list(init)?;
        let scope = scope_dir(cgroup_dir(&text)?, id)?;
        let open = |file, access| open_file(&root, scope, file, access);
        Ok(Self {
            freeze: open("cgroup.freeze", OFlags::WRONLY)?,
            kill: open("cgroup.kill", OFlags::WRONLY)?,
            events: open("cgroup.events", OFlags::RDONLY)?,
        })
    }
}

impl Hold for Freezer {
    fn freeze(&self) -> Result<(), ReadError> {
        write_one(&self.freeze)
    }

    fn frozen(&self) -> Result<bool, ReadError> {
        let text = read_capped(&self.events)?;
        match counter(&text, "frozen") {
            Ok(n) => Ok(n == 1),
            Err(e) => Err(ReadError::Failed(format!("cgroup.events: {e}"))),
        }
    }

    fn kill(&self) -> Result<(), ReadError> {
        write_one(&self.kill)
    }
}

/// The scope above `rel`, the cgroup of the init of the container `id`: exactly
/// `…/libpod-<id>.scope/container`.
///
/// # Errors
/// Any other place. The message holds no path.
fn scope_dir<'a>(rel: &'a [u8], id: &str) -> Result<&'a [u8], String> {
    let other = || "the init is not in its container's libpod scope".to_owned();
    let scope = rel.strip_suffix(b"/container").ok_or_else(other)?;
    let name = scope.rsplit(|b| *b == b'/').next().unwrap_or(scope);
    if id.is_empty() || name != format!("libpod-{id}.scope").as_bytes() {
        return Err(other());
    }
    Ok(scope)
}

fn write_one(file: &OwnedFd) -> Result<(), ReadError> {
    match rustix::io::pwrite(file, b"1", 0).map_err(read_error)? {
        1 => Ok(()),
        _ => Err(ReadError::Failed("nothing was written".into())),
    }
}

#[cfg(test)]
pub(super) mod tests {
    #![allow(clippy::unwrap_used)]

    use rustix::fs::Mode;
    use sally_core::fd;

    use super::*;
    use crate::egress::scratch::{Scratch, scratch};

    const SCOPE: &str = "u.slice/libpod-ab12.scope";

    #[test]
    fn only_the_containers_own_scope_is_taken() {
        let of = |rel: &str, id: &str| {
            scope_dir(rel.as_bytes(), id).map(|s| String::from_utf8(s.to_vec()).unwrap())
        };
        assert_eq!(of(&format!("{SCOPE}/container"), "ab12").unwrap(), SCOPE);
        assert_eq!(
            of("libpod-ab12.scope/container", "ab12").unwrap(),
            "libpod-ab12.scope"
        );
        for (rel, id) in [
            // Another container's, one whose name only begins or ends alike, and no id.
            ("u.slice/libpod-ab12.scope/container", "ab13"),
            ("u.slice/libpod-ab12.scope/container", "ab1"),
            ("u.slice/xlibpod-ab12.scope/container", "ab12"),
            ("u.slice/libpod-ab12.scope.d/container", "ab12"),
            ("u.slice/libpod-.scope/container", ""),
            // Not one level under its scope.
            ("u.slice/libpod-ab12.scope", "ab12"),
            ("u.slice/libpod-ab12.scope/other", "ab12"),
            ("u.slice/libpod-ab12.scope/x/container", "ab12"),
            ("u.slice/libpod-ab12.scope/xcontainer", "ab12"),
            ("container", "ab12"),
        ] {
            assert!(of(rel, id).is_err(), "{rel} {id}");
        }
    }

    /// Plain files in the places of a container's scope and of its init's `/proc/<pid>`.
    pub(in crate::sandbox) struct Tree {
        dir: Scratch,
        proc: OwnedFd,
        root: OwnedFd,
    }

    impl Tree {
        pub(in crate::sandbox) fn make(name: &str) -> Self {
            let dir = scratch("freezer-tests", name);
            let scope = dir.join("cg").join(SCOPE);
            std::fs::create_dir_all(scope.join("container")).unwrap();
            std::fs::create_dir_all(dir.join("proc")).unwrap();
            std::fs::write(dir.join("proc/cgroup"), format!("0::/{SCOPE}/container\n")).unwrap();
            for (file, text) in [
                ("cgroup.freeze", "0\n"),
                ("cgroup.kill", ""),
                ("cgroup.events", "populated 1\nfrozen 0\n"),
            ] {
                std::fs::write(scope.join(file), text).unwrap();
            }
            let flags = OFlags::PATH | OFlags::DIRECTORY;
            let open = |d: &str| fd::open(dir.join(d), flags, Mode::empty()).unwrap();
            let (proc, root) = (open("proc"), open("cg"));
            Self { dir, proc, root }
        }

        pub(in crate::sandbox) fn file(&self, name: &str) -> std::path::PathBuf {
            self.dir.join("cg").join(SCOPE).join(name)
        }

        pub(in crate::sandbox) fn read(&self, name: &str) -> String {
            std::fs::read_to_string(self.file(name)).unwrap()
        }

        pub(in crate::sandbox) fn open(&self) -> Result<Freezer, String> {
            Freezer::open(&self.proc, &self.root, "ab12")
        }
    }

    #[test]
    fn each_act_writes_a_one_to_its_own_file() {
        let t = Tree::make("acts");
        let f = t.open().unwrap();
        f.freeze().unwrap();
        assert_eq!(
            (t.read("cgroup.freeze"), t.read("cgroup.kill")),
            ("1\n".into(), String::new())
        );
        f.kill().unwrap();
        // Again: the same place in the file, not behind the first.
        f.kill().unwrap();
        assert_eq!(t.read("cgroup.kill"), "1");
    }

    #[test]
    fn frozen_is_what_the_kernel_says() {
        let t = Tree::make("frozen");
        let f = t.open().unwrap();
        assert_eq!(f.frozen(), Ok(false));
        std::fs::write(t.file("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        assert_eq!(f.frozen(), Ok(true));
        std::fs::write(t.file("cgroup.events"), "populated 1\n").unwrap();
        let e = ReadError::Failed("cgroup.events: no frozen line".into());
        assert_eq!(f.frozen(), Err(e));
    }

    #[test]
    fn a_missing_file_and_another_container_are_refused() {
        for file in ["cgroup.freeze", "cgroup.kill", "cgroup.events"] {
            let t = Tree::make(&format!("missing-{file}"));
            std::fs::remove_file(t.file(file)).unwrap();
            let e = t.open().unwrap_err();
            assert!(e.starts_with(&format!("{file}: ")), "{e}");
        }
        let t = Tree::make("other");
        let e = Freezer::open(&t.proc, &t.root, "ab13").unwrap_err();
        assert_eq!(e, "the init is not in its container's libpod scope");
    }
}
