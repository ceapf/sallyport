//! Shared fixture of the sallyd integration tests: a throwaway `$HOME`, runtime and state
//! directories under `CARGO_TARGET_TMPDIR`, and manifest helpers.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use sally_core::manifest::{HostEnv, Validated, ValidatedManifest, load};
pub mod built;
pub mod container;
pub mod egress;
pub mod fill;
pub mod forms;
pub mod intercept;
pub mod locks;
pub mod model;
pub mod plant;
pub mod search;
pub mod served;
pub mod steps;
pub mod tools;

use sallyd::sandbox::{
    CheckedRuntime, CommonArgs, ImageRef, Installation, LaunchScan, ScanLimits, SessionId,
    SessionPaths, Task, UserIds, scan_mounts,
};

/// The text of [`task`]: in no other string of a test, so that one that holds it shows it.
pub const TASK_TEXT: &str = "sort the pears\nthen \"count\" them \u{e9}";

/// The task of a harness whose test is not about it.
pub fn task() -> Task {
    Task::parse(TASK_TEXT).unwrap()
}

/// The SHA-256 of `text`, as `sha256sum` prints it.
pub fn sha256_of(text: &str) -> String {
    use sha2::{Digest as _, Sha256};
    sallyd::approvals::action::hex(&Sha256::digest(text.as_bytes()))
}

/// The staged changes of the session at `paths`, as `sessions.changes` lists them: from the
/// `sessions/` data directory and the session id alone, live or stopped.
pub fn changes(
    paths: &SessionPaths,
) -> Result<Vec<sallyd::sandbox::Change>, sallyd::sandbox::ChangesError> {
    use rustix::fs::{Mode, OFlags};
    let sessions = sally_core::fd::open(
        paths.data_root().parent().unwrap(),
        OFlags::RDONLY | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .unwrap();
    sallyd::sandbox::session_changes(rustix::fd::AsFd::as_fd(&sessions), paths.id())
}

pub const D0: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const D1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub const D2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
pub const HEADER: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A throwaway `$HOME`, runtime and state directories, removed on drop. Lives under
/// `CARGO_TARGET_TMPDIR`: a target directory under `/tmp` cannot host it, because the runtime
/// check refuses a world-writable ancestor and the manifest denylist refuses `/tmp` mounts.
pub struct Fx {
    pub root: PathBuf,
    pub env: HostEnv,
    pub common: CommonArgs,
    pub paths: SessionPaths,
}

impl Fx {
    pub fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("sallyd-argv-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        for d in [
            "code/myproject",
            "code/other",
            "Documents/research",
            ".config/sallyport",
            ".local/share/sallyport",
        ] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        for d in ["run", "bin", "profiles", "hooks"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let root = std::fs::canonicalize(&root).unwrap();
        let crun = root.join("bin/crun");
        std::fs::write(&crun, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&crun, std::fs::Permissions::from_mode(0o755)).unwrap();
        let home = root.join("home");
        let env = host_env(&root);
        let common = CommonArgs {
            runtime: CheckedRuntime::check(&crun).unwrap(),
            ids: UserIds {
                uid: 1000,
                gid: 1000,
            },
            profiles: root.join("profiles"),
            hooks_dir: root.join("hooks"),
            mounts_file: root.join("mounts.conf"),
            // Fixed, so the argv snapshots are stable; container fixtures use a fresh one.
            installation: Installation::parse("00000000-0000-4000-8000-000000000001").unwrap(),
        };
        let paths = SessionPaths::new(
            SessionId::parse("s-0001").unwrap(),
            &root.join("run/sallyport"),
            &home.join(".local/share/sallyport"),
        )
        .unwrap();
        Self {
            root,
            env,
            common,
            paths,
        }
    }

    pub fn load(&self, body: &str) -> ValidatedManifest {
        self.validated(body).manifest
    }

    /// The validator's whole verdict for `body`: the manifest with its warnings, as a session
    /// starts from it.
    pub fn validated(&self, body: &str) -> Validated {
        validated_with(&self.env, body)
    }

    /// Creates `.git` directories and `.git` files under `~/<at>`.
    pub fn tree(&self, at: &str, dirs: &[&str], files: &[&str]) {
        let base = self.root.join("home").join(at);
        for d in dirs {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        for f in files {
            let p = base.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "gitdir: elsewhere\n").unwrap();
        }
    }

    /// The launch scan of `v`, as the launcher would run it.
    pub fn scan(&self, v: &ValidatedManifest) -> LaunchScan {
        scan_mounts(v, &ScanLimits::default()).unwrap()
    }

    pub fn redact(&self, args: &[String]) -> String {
        let root = self.root.display().to_string();
        args.iter()
            .map(|a| a.replace(&root, "$ROOT"))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// [`Fx`]'s host facts for the fixture at `root`: its home, runtime directory and podman
/// storage. Also built by a process that reads another's fixture without owning it.
pub fn host_env(root: &Path) -> HostEnv {
    let home = root.join("home");
    HostEnv {
        home: home.clone(),
        other_homes: Vec::new(),
        xdg_config_home: None,
        xdg_data_home: None,
        xdg_state_home: None,
        configured_binaries: Vec::new(),
        refused_fs_kinds: Vec::new(),
        xdg_runtime_dir: Some(root.join("run")),
        podman_storage: vec![home.join(".local/share/containers/storage")],
        env_dirs: Vec::new(),
        nproc: 8,
        mem_bytes: 16 << 30,
    }
}

/// The validator's whole verdict for `body` under `env`, with the stored secrets' names.
pub fn validated_with(env: &HostEnv, body: &str) -> Validated {
    let secrets: BTreeSet<String> = egress::STORED.map(str::to_owned).into_iter().collect();
    match load(&format!("{HEADER}{body}"), env, &secrets) {
        Ok(v) => v,
        Err(e) => panic!("{e:#?}"),
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn image(name: &str, digest: &str) -> ImageRef {
    ImageRef::parse(&format!("ghcr.io/sallyport/{name}@sha256:{digest}")).unwrap()
}

pub fn ws_image() -> ImageRef {
    image("workspace", D1)
}

pub fn mount(host: &str, guest: &str, mode: &str) -> String {
    format!("    - host: \"{host}\"\n      guest: {guest}\n      mode: {mode}\n")
}

pub fn mounts(list: &[String]) -> String {
    format!("filesystem:\n  mounts:\n{}", list.concat())
}

/// The relative path that climbs from host directory `from` to host path `to` (`../../x`), as a
/// process would try it from where `from` is mounted.
pub fn climb(from: &std::path::Path, to: &std::path::Path) -> String {
    let from: Vec<_> = from.components().collect();
    let to: Vec<_> = to.components().collect();
    let common = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let mut parts: Vec<String> = vec!["..".into(); from.len() - common];
    parts.extend(
        to[common..]
            .iter()
            .map(|c| c.as_os_str().to_str().unwrap().to_owned()),
    );
    parts.join("/")
}

/// The guest path that `rel` reaches from `/run/sallyport` inside a container (`..` stops at
/// `/`).
pub fn inside(rel: &str) -> String {
    let mut parts = vec!["run", "sallyport"];
    for c in rel.split('/') {
        if c == ".." {
            parts.pop();
        } else {
            parts.push(c);
        }
    }
    format!("/{}", parts.join("/"))
}

/// Every entry under `root` (symlinks not followed), sorted: path, type, mode, size, mtime and
/// the bytes of each file or the target of each link. Equal states mean an unchanged tree (the
/// red-team rows' "tree hash"; fixtures are small, so the bytes are kept rather than hashed).
pub fn tree_state(root: &std::path::Path) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(p) = todo.pop() {
        let m = std::fs::symlink_metadata(&p).unwrap();
        let rel = p.strip_prefix(root).unwrap().display().to_string();
        let body = if m.is_dir() {
            for e in std::fs::read_dir(&p).unwrap() {
                todo.push(e.unwrap().path());
            }
            String::new()
        } else if m.file_type().is_symlink() {
            std::fs::read_link(&p).unwrap().display().to_string()
        } else {
            String::from_utf8_lossy(&std::fs::read(&p).unwrap()).into_owned()
        };
        out.push(format!(
            "{rel} {:o} {} {}.{} {body:?}",
            m.mode(),
            m.len(),
            m.mtime(),
            m.mtime_nsec()
        ));
    }
    out.sort();
    out
}

pub const PROXY: &str = "network:\n  mode: proxy\n  allow:\n    - host: pypi.org\n";

/// An oplog writer the test reads back.
#[derive(Clone, Default)]
pub struct Lines(pub std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Lines {
    /// Everything written so far, as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
