//! The daemon's startup steps that run before anything else exists: process
//! hardening, the identity checks, the allocator's settings, and the single-instance lock on the
//! runtime directory.
//!
//! The decisions are pure functions ([`check_ids`], [`check_core_dumps`] with the two it calls,
//! [`has_allocator_settings`], [`check_state_dir`], [`nofile_target`]), unit-tested here with the
//! lock. The calls that change this process for good (umask, limits, dumpable, its restart) are in
//! `process.rs`: a test cannot make them without breaking the test process, so the `sallyd`
//! binary's tests cover them.

use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{FileType, FlockOperation, Mode, OFlags};

/// The directory under `$XDG_RUNTIME_DIR` that holds `control.sock` and the session socket
/// directories, and whose fd carries the single-instance lock.
pub const STATE_DIR: &str = "sallyport";
/// `NOFILE` is never raised past this, even under an unlimited hard limit (the kernel's default
/// `fs.nr_open`).
pub const NOFILE_CEILING: u64 = 1 << 20;

/// Why `sallyd` refused to start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// `sallyd` never runs as root.
    #[error("sallyd refuses to run as root (euid 0); run it as the desktop user")]
    Root,
    /// A set-id launch: the real and effective ids differ.
    #[error("sallyd refuses to run set-id ({what} {real} differs from effective {effective})")]
    SetId {
        /// `uid` or `gid`.
        what: &'static str,
        /// Real id.
        real: u32,
        /// Effective id.
        effective: u32,
    },
    /// The runtime directory failed a check.
    #[error("{path}: {why}")]
    StateDir {
        /// The directory.
        path: String,
        /// The failed check.
        why: String,
    },
    /// Another `sallyd` of this user holds the lock.
    #[error("sallyd is already running ({0} is locked)")]
    AlreadyRunning(String),
    /// `sallyd` started itself again and its allocator settings are still not its own.
    #[error("sallyd's allocator setting {0} is still wrong after its restart")]
    Allocator(&'static str),
    /// `sallyd` could not start itself again with its allocator settings.
    #[error("{path}: sallyd could not start itself again with its allocator settings: {source}")]
    Restart {
        /// The binary it tried to start.
        path: String,
        /// Why that failed.
        #[source]
        source: std::io::Error,
    },
    /// The hard core limit is 0, so podman could not be given the limit that keeps a crash from
    /// leaving a dump.
    #[error(
        "the hard limit on core dumps is 0 and sallyd needs 1: with 0 a host's crash program still \
         gets a sandbox's memory, with 1 it is not started; raise the hard limit `core` to 1 or \
         more (/etc/security/limits.conf, or LimitCORE= in the unit that starts sallyd)"
    )]
    CoreLimit,
    /// The host gives core dumps to a socket, whatever the limit.
    #[error(
        "{CORE_PATTERN} begins with @: the kernel gives a sandbox's memory to that socket when a \
         program in it crashes, whatever its core limit; set another core_pattern"
    )]
    CoreSocket,
    /// A hardening call failed.
    #[error("{what}: {source}")]
    Harden {
        /// The call.
        what: &'static str,
        /// Its error.
        #[source]
        source: std::io::Error,
    },
}

/// Refuses euid 0 and any set-id launch.
///
/// # Errors
/// [`StartError::Root`] or [`StartError::SetId`].
pub fn check_ids(uid: u32, euid: u32, gid: u32, egid: u32) -> Result<(), StartError> {
    if euid == 0 {
        return Err(StartError::Root);
    }
    if uid != euid {
        return Err(StartError::SetId {
            what: "uid",
            real: uid,
            effective: euid,
        });
    }
    if gid != egid {
        return Err(StartError::SetId {
            what: "gid",
            real: gid,
            effective: egid,
        });
    }
    Ok(())
}

/// Where the kernel says what it does with a core dump: a file's name, or `|` and a program, or
/// `@` and a socket.
pub const CORE_PATTERN: &str = "/proc/sys/kernel/core_pattern";

/// Refuses a host on which a sandbox's crash could leave a dump all the same: both checks of a
/// start, of its `hard` core limit and of the `pattern` read from [`CORE_PATTERN`].
///
/// # Errors
/// As [`check_core_limit`] and [`check_core_pattern`].
pub fn check_core_dumps(
    hard: Option<u64>,
    pattern: std::io::Result<Vec<u8>>,
) -> Result<(), StartError> {
    check_core_limit(hard)?;
    check_core_pattern(pattern)
}

/// Refuses a hard core limit of 0 (`None`: unlimited): an unprivileged process cannot raise it,
/// so no container could get its limit of 1 (RT-FS-27).
///
/// # Errors
/// [`StartError::CoreLimit`].
pub fn check_core_limit(hard: Option<u64>) -> Result<(), StartError> {
    if hard == Some(0) {
        return Err(StartError::CoreLimit);
    }
    Ok(())
}

/// Refuses a host whose `core_pattern`, as read from [`CORE_PATTERN`], names a socket: there the
/// kernel does not look at the core limit at all. A kernel without the file makes no core dumps.
/// Asked at start and again at every launch, since root on the host can change it (RT-FS-27).
///
/// # Errors
/// [`StartError::CoreSocket`]; [`StartError::Harden`] when the file cannot be read.
pub fn check_core_pattern(pattern: std::io::Result<Vec<u8>>) -> Result<(), StartError> {
    match pattern {
        Ok(p) if p.starts_with(b"@") => Err(StartError::CoreSocket),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StartError::Harden {
            what: CORE_PATTERN,
            source,
        }),
    }
}

/// The setting `sallyd` runs with (glibc's own default, 128 KiB, but fixed): a larger block is
/// mapped alone and goes back to the system when it is freed. Without it glibc raises the
/// threshold to the largest block freed so far, and what chats leave behind stays in the process:
/// the bound on the check of a chat's body (`llm::body::MAX_OBJECTS`, RT-INF-03) then does not
/// hold once chats have been served.
pub const MMAP_THRESHOLD: (&str, &str) = ("MALLOC_MMAP_THRESHOLD_", "131072");
/// What would override or undo [`MMAP_THRESHOLD`]: never set in the `sallyd` that serves.
pub const ALLOCATOR_OVERRIDES: [&str; 4] = [
    "GLIBC_TUNABLES",
    "MALLOC_MMAP_MAX_",
    "MALLOC_TRIM_THRESHOLD_",
    "MALLOC_TOP_PAD_",
];
/// Set in the environment `sallyd` starts itself again with, so that it does so once.
pub const RESTARTED: &str = "SALLYD_RESTARTED";

/// Whether this process has `sallyd`'s allocator settings (glibc reads them from the environment
/// before `main`), or is to start itself again with them. `var` reads its environment.
///
/// # Errors
/// [`StartError::Allocator`] when it has started itself again already and a setting is still
/// wrong: starting again would never end.
pub fn has_allocator_settings(var: impl Fn(&str) -> Option<OsString>) -> Result<bool, StartError> {
    let (name, value) = MMAP_THRESHOLD;
    let wrong = if var(name).is_none_or(|v| v != value) {
        Some(name)
    } else {
        ALLOCATOR_OVERRIDES.into_iter().find(|v| var(v).is_some())
    };
    match wrong {
        None => Ok(true),
        Some(name) if var(RESTARTED).is_some() => Err(StartError::Allocator(name)),
        Some(_) => Ok(false),
    }
}

/// The opened state directory must be a directory owned by `euid` with mode exactly 0700.
///
/// # Errors
/// The failed check, as text.
pub fn check_state_dir(mode: u32, owner: u32, euid: u32) -> Result<(), &'static str> {
    if FileType::from_raw_mode(mode) != FileType::Directory {
        return Err("is not a directory");
    }
    if owner != euid {
        return Err("is not owned by the current user");
    }
    if mode & 0o7777 != 0o700 {
        return Err("must be mode 0700 exactly");
    }
    Ok(())
}

/// The soft `NOFILE` to set: the hard limit (`None`: unlimited), never past [`NOFILE_CEILING`],
/// never below the current soft limit.
#[must_use]
pub fn nofile_target(soft: Option<u64>, hard: Option<u64>) -> u64 {
    let cap = hard.unwrap_or(NOFILE_CEILING).min(NOFILE_CEILING);
    cap.max(soft.unwrap_or(0).min(cap))
}

/// Opens the state directory: never through a symlink, and never anything but a directory (an
/// `O_RDONLY` open of a FIFO planted there would block until a writer came).
fn open_state_dir(path: &Path) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    sally_core::fd::open(path, flags, Mode::empty())
}

/// The runtime directory and the lock: creates `<runtime>/sallyport` (0700; an existing one is
/// fine), opens it without following a symlink, checks the opened directory, and takes the
/// single-instance lock on that fd. The returned fd holds the lock for as long as it lives
/// (close-on-exec: no child inherits it).
///
/// # Errors
/// [`StartError::StateDir`], or [`StartError::AlreadyRunning`] when another `sallyd` holds it.
pub fn open_and_lock(runtime: &Path) -> Result<OwnedFd, StartError> {
    let path = runtime.join(STATE_DIR);
    let shown = path.display().to_string();
    let fail = |why: String| StartError::StateDir {
        path: shown.clone(),
        why,
    };
    match rustix::fs::mkdir(&path, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(fail(format!("mkdir: {e}"))),
    }
    let dir = open_state_dir(&path).map_err(|e| fail(format!("open: {e}")))?;
    let st = rustix::fs::fstat(&dir).map_err(|e| fail(format!("fstat: {e}")))?;
    check_state_dir(st.st_mode, st.st_uid, rustix::process::geteuid().as_raw())
        .map_err(|why| fail(why.to_owned()))?;
    match rustix::fs::flock(&dir, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(dir),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(StartError::AlreadyRunning(shown)),
        Err(e) => Err(fail(format!("flock: {e}"))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const DIR: u32 = 0o040_000;

    #[test]
    fn root_and_set_id_launches_are_refused() {
        assert!(check_ids(1000, 1000, 1000, 1000).is_ok());
        assert!(matches!(check_ids(0, 0, 0, 0), Err(StartError::Root)));
        assert!(matches!(
            check_ids(1000, 0, 1000, 1000),
            Err(StartError::Root)
        ));
        let e = check_ids(1000, 1001, 1000, 1000).unwrap_err();
        assert!(matches!(e, StartError::SetId { what: "uid", .. }), "{e}");
        let e = check_ids(1000, 1000, 1000, 1001).unwrap_err();
        assert!(matches!(e, StartError::SetId { what: "gid", .. }), "{e}");
        assert!(e.to_string().contains("1000") && e.to_string().contains("1001"));
    }

    #[test]
    fn a_hard_core_limit_of_zero_is_refused_and_says_how_to_raise_it() {
        for hard in [Some(1), Some(2), Some(u64::MAX), None] {
            assert!(check_core_limit(hard).is_ok(), "{hard:?}");
        }
        let e = check_core_limit(Some(0)).unwrap_err();
        assert!(matches!(e, StartError::CoreLimit), "{e}");
        let text = e.to_string();
        assert!(
            text.contains("limits.conf") && text.contains("LimitCORE"),
            "{text}"
        );
    }

    /// A program and a file are stopped by the limit; a socket is not. A pattern that cannot be
    /// read is not taken for a harmless one; one that is not there is a kernel without dumps.
    #[test]
    fn a_core_pattern_that_names_a_socket_is_refused() {
        for text in ["core", "|/usr/lib/crash %p", "/var/core/%p@%h", "", "\n"] {
            assert!(check_core_pattern(Ok(text.into())).is_ok(), "{text:?}");
        }
        for text in ["@/run/dumps.sock\n", "@@/run/dumps.sock", "@"] {
            let e = check_core_pattern(Ok(text.into())).unwrap_err();
            assert!(matches!(e, StartError::CoreSocket), "{text:?}: {e}");
            assert!(e.to_string().contains(CORE_PATTERN), "{e}");
        }
        let failed = |kind: std::io::ErrorKind| check_core_pattern(Err(kind.into()));
        assert!(failed(std::io::ErrorKind::NotFound).is_ok());
        let e = failed(std::io::ErrorKind::PermissionDenied).unwrap_err();
        assert!(
            matches!(e, StartError::Harden { what, .. } if what == CORE_PATTERN),
            "{e}"
        );
    }

    #[test]
    fn a_start_needs_both_a_hard_core_limit_and_a_pattern_without_a_socket() {
        let start = |hard: u64, pattern: &str| check_core_dumps(Some(hard), Ok(pattern.into()));
        assert!(start(1, "core").is_ok());
        assert!(matches!(start(0, "core"), Err(StartError::CoreLimit)));
        assert!(matches!(
            start(1, "@/run/dumps.sock"),
            Err(StartError::CoreSocket)
        ));
        assert!(start(0, "@/run/dumps.sock").is_err());
    }

    /// [`has_allocator_settings`] in the environment `env`.
    fn allocator(env: &[(&str, &str)]) -> Result<bool, StartError> {
        has_allocator_settings(|name| {
            let found = env.iter().find(|(n, _)| *n == name);
            found.map(|(_, v)| OsString::from(v))
        })
    }

    #[test]
    fn sallyd_starts_itself_again_until_its_allocator_settings_are_its_own() {
        let threshold = ("MALLOC_MMAP_THRESHOLD_", "131072");
        assert!(allocator(&[threshold]).unwrap());
        // Another variable of the allocator's is not looked at.
        assert!(allocator(&[threshold, ("MALLOC_ARENA_MAX", "1")]).unwrap());
        for env in [
            vec![],
            vec![("MALLOC_MMAP_THRESHOLD_", "131073")],
            vec![("MALLOC_MMAP_THRESHOLD_", "")],
            vec![threshold, ("GLIBC_TUNABLES", "")],
            vec![threshold, ("MALLOC_MMAP_MAX_", "0")],
            vec![threshold, ("MALLOC_TRIM_THRESHOLD_", "1")],
            vec![threshold, ("MALLOC_TOP_PAD_", "1")],
        ] {
            assert!(!allocator(&env).unwrap(), "{env:?}");
        }
    }

    /// Once only: a `sallyd` that has started itself again goes on with its settings, or refuses
    /// the start and names the one that is wrong.
    #[test]
    fn a_restarted_sallyd_with_a_wrong_setting_refuses_the_start() {
        let threshold = ("MALLOC_MMAP_THRESHOLD_", "131072");
        let again = (RESTARTED, "1");
        assert!(allocator(&[threshold, again]).unwrap());
        for (env, named) in [
            (vec![again], "MALLOC_MMAP_THRESHOLD_"),
            (
                vec![threshold, again, ("GLIBC_TUNABLES", "x")],
                "GLIBC_TUNABLES",
            ),
        ] {
            let e = allocator(&env).unwrap_err();
            assert!(matches!(e, StartError::Allocator(n) if n == named), "{e}");
        }
    }

    #[test]
    fn the_state_dir_must_be_an_owned_0700_directory() {
        assert_eq!(check_state_dir(DIR | 0o700, 7, 7), Ok(()));
        assert!(check_state_dir(DIR | 0o700, 8, 7).is_err());
        for m in [0o750, 0o701, 0o710, 0o600, 0o1700, 0o4700, 0o500, 0o770] {
            assert!(check_state_dir(DIR | m, 7, 7).is_err(), "{m:o}");
        }
        assert!(check_state_dir(0o100_000 | 0o700, 7, 7).is_err(), "a file");
        assert!(
            check_state_dir(0o120_000 | 0o700, 7, 7).is_err(),
            "a symlink"
        );
    }

    #[test]
    fn nofile_goes_to_the_hard_limit_within_the_ceiling() {
        assert_eq!(nofile_target(Some(1024), Some(4096)), 4096);
        assert_eq!(nofile_target(Some(1024), Some(1024)), 1024);
        assert_eq!(nofile_target(Some(1024), None), NOFILE_CEILING);
        assert_eq!(nofile_target(None, None), NOFILE_CEILING);
        assert_eq!(
            nofile_target(Some(1024), Some(NOFILE_CEILING + 1)),
            NOFILE_CEILING
        );
        // Never lowered below the soft limit already in force, within the hard limit.
        assert_eq!(nofile_target(Some(9000), Some(4096)), 4096);
        assert_eq!(
            nofile_target(Some(NOFILE_CEILING * 2), None),
            NOFILE_CEILING
        );
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("sp-startup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        d
    }

    #[test]
    fn the_lock_is_exclusive_and_ends_with_its_fd() {
        let rt = scratch("lock");
        let held = open_and_lock(&rt).unwrap();
        let mode = std::fs::metadata(rt.join(STATE_DIR))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o700);
        let e = open_and_lock(&rt).unwrap_err();
        assert!(matches!(e, StartError::AlreadyRunning(_)), "{e}");
        assert!(
            e.to_string().starts_with("sallyd is already running"),
            "{e}"
        );
        drop(held);
        drop(open_and_lock(&rt).unwrap());
        std::fs::remove_dir_all(&rt).unwrap();
    }

    /// A FIFO planted where the directory belongs is refused at once (`O_DIRECTORY`): an
    /// `O_RDONLY` open of it would block startup until a writer came.
    #[test]
    fn a_fifo_in_place_of_the_state_dir_is_refused_without_blocking() {
        let rt = scratch("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            rt.join(STATE_DIR),
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o700),
            0,
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let at = rt.clone();
        std::thread::spawn(move || {
            let _ = tx.send(open_and_lock(&at).map(drop));
        });
        let e = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the open blocked on the FIFO")
            .unwrap_err();
        assert!(e.to_string().contains("open: "), "{e}");
        std::fs::remove_dir_all(&rt).unwrap();
    }

    #[test]
    fn the_lock_fd_is_close_on_exec() {
        let rt = scratch("cloexec");
        let fd = open_and_lock(&rt).unwrap();
        let flags = rustix::io::fcntl_getfd(&fd).unwrap();
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        drop(fd);
        std::fs::remove_dir_all(&rt).unwrap();
    }

    #[test]
    fn a_loose_or_symlinked_state_dir_is_refused() {
        let rt = scratch("loose");
        let dir = rt.join(STATE_DIR);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let e = open_and_lock(&rt).unwrap_err();
        assert!(e.to_string().contains("0700"), "{e}");
        std::fs::remove_dir(&dir).unwrap();
        let target = rt.join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&target, &dir).unwrap();
        let e = open_and_lock(&rt).unwrap_err();
        assert!(matches!(e, StartError::StateDir { .. }), "{e}");
        std::fs::remove_dir_all(&rt).unwrap();
    }
}
