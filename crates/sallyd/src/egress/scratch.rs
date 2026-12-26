//! Test-only scratch directories, under `target/`, `$TMPDIR` or in memory, removed when dropped.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

/// A fresh directory for one test; removed (with its contents) on drop.
pub(crate) struct Scratch(PathBuf);

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `target/<group>/<pid>-<name>`, empty.
pub(crate) fn scratch(group: &str, name: &str) -> Scratch {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(group)
        .join(format!("{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

/// `sp-<group>-<pid>-<name>` in the temporary directory, empty: short enough for the path of a
/// socket in it (`SUN_LEN`), where `target/` is too deep, in a mutation run's copy of the tree
/// above all.
pub(crate) fn scratch_for_sockets(group: &str, name: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!("sp-{group}-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // Not recursive: others may write to the temporary directory, so a name already taken fails.
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    Scratch(dir)
}

/// An empty directory in memory (`/dev/shm`), for a test whose many audit appends each wait for
/// the disk and that proves nothing about durability. On a host without `/dev/shm`: `scratch`.
/// A killed test leaves its `/dev/shm/sallyd-test-*` behind.
pub(crate) fn scratch_in_memory(name: &str) -> Scratch {
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() {
        return scratch("in-memory-tests", name);
    }
    let dir = shm.join(format!("sallyd-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // Not recursive: anyone may write to `/dev/shm`, so a name already taken fails.
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    Scratch(dir)
}
