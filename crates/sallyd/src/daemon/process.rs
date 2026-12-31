//! The startup calls that change the `sallyd` process for good: its restart with its allocator
//! settings, the first hardening, the root and set-id refusal, and the raised `NOFILE`.
//! A test process cannot make them and keep working (a non-dumpable process cannot read its own
//! `/proc/self/…` files as other tests do), so the binary's tests in `tests/daemon.rs` cover
//! them; the decisions are the pure functions of `startup.rs`.

use std::os::unix::process::CommandExt;
use std::process::Command;

use rustix::fs::Mode;
use rustix::process::{DumpableBehavior, Resource, Rlimit};

use super::startup::{
    ALLOCATOR_OVERRIDES, CORE_PATTERN, MMAP_THRESHOLD, RESTARTED, StartError, check_core_dumps,
    check_ids, has_allocator_settings, nofile_target,
};
use crate::sandbox::CORE_LIMIT;

/// Goes on with `sallyd`'s allocator settings only: a process without them becomes, in place, the
/// same binary with the same arguments and those settings.
///
/// After [`check_own_ids`], since glibc does not take its variables in a set-id program. Nor does
/// it in a file with capabilities, which the ids do not show: glibc 2.39 removes them from the
/// environment there (PROBE_NOTES), so such a `sallyd` starts itself again once and then refuses.
/// Only 2.39 was measured (#474).
///
/// Before `main` starts the log's thread, so nothing of `sallyd` runs when the process is replaced.
/// Before [`harden`], since a trace of a start cannot read the arguments of a non-dumpable
/// process's `execve`, and RT-SUP-04 takes every such call for a podman of `sallyd`'s.
///
/// The binary is the path that `/proc/self/exe` names: a `sallyd` started through the dynamic
/// loader by hand starts the loader again, not itself, with whatever arguments followed
/// `sallyd`'s own name.
///
/// # Errors
/// [`StartError::Restart`] when the binary cannot be started again: `sallyd` never goes on
/// without the settings. (The failed call has put back the default `SIGPIPE`, so with stderr a
/// pipe that nobody reads any more the refusal ends by that signal, unsaid.)
/// [`StartError::Allocator`] as [`has_allocator_settings`].
// TODO(#474): a glibc before 2.39 may ignore the variable in a file with capabilities and leave it
// visible; such a start would have to be refused.
pub fn with_allocator_settings() -> Result<(), StartError> {
    if has_allocator_settings(|name| std::env::var_os(name))? {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|source| StartError::Restart {
        path: "/proc/self/exe".to_owned(),
        source,
    })?;
    let mut again = Command::new(&exe);
    let mut args = std::env::args_os();
    if let Some(name) = args.next() {
        again.arg0(name);
    }
    for name in ALLOCATOR_OVERRIDES {
        again.env_remove(name);
    }
    let (name, value) = MMAP_THRESHOLD;
    again.args(args).env(name, value).env(RESTARTED, "1");
    // Returns only when it failed.
    let source = again.exec();
    Err(StartError::Restart {
        path: exe.display().to_string(),
        source,
    })
}

/// The first hardening: umask 077, no core dumps, not dumpable. The first step of the `sallyd`
/// that serves, before the runtime, secrets and the audit log exist; only the id check,
/// [`with_allocator_settings`] and the operations log's thread come before it.
///
/// The core limit is [`CORE_LIMIT`], not 0, for what `sallyd` starts: podman inherits it, cannot
/// raise it, and gives it to every container. `sallyd` itself leaves no dump because it is not
/// dumpable.
///
/// # Errors
/// [`StartError::CoreLimit`] or [`StartError::CoreSocket`] on a host where a sandbox's crash
/// could leave a dump all the same; [`StartError::Harden`] naming the call that failed.
pub fn harden() -> Result<(), StartError> {
    rustix::process::umask(Mode::from_raw_mode(0o077));
    let hard = rustix::process::getrlimit(Resource::Core).maximum;
    check_core_dumps(hard, std::fs::read(CORE_PATTERN))?;
    let least = Rlimit {
        current: Some(CORE_LIMIT),
        maximum: Some(CORE_LIMIT),
    };
    rustix::process::setrlimit(Resource::Core, least).map_err(|e| StartError::Harden {
        what: "setrlimit(RLIMIT_CORE)",
        source: e.into(),
    })?;
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|e| {
        StartError::Harden {
            what: "prctl(PR_SET_DUMPABLE)",
            source: e.into(),
        }
    })
}

/// The root and set-id refusal, for this process.
///
/// # Errors
/// As [`check_ids`].
pub fn check_own_ids() -> Result<(), StartError> {
    use rustix::process::{getegid, geteuid, getgid, getuid};
    check_ids(
        getuid().as_raw(),
        geteuid().as_raw(),
        getgid().as_raw(),
        getegid().as_raw(),
    )
}

/// Raises the soft `NOFILE` toward the hard limit; the limit now in force.
///
/// # Errors
/// [`StartError::Harden`].
pub fn raise_nofile() -> Result<u64, StartError> {
    let now = rustix::process::getrlimit(Resource::Nofile);
    let target = nofile_target(now.current, now.maximum);
    rustix::process::setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(target),
            maximum: now.maximum,
        },
    )
    .map_err(|e| StartError::Harden {
        what: "setrlimit(RLIMIT_NOFILE)",
        source: e.into(),
    })?;
    Ok(target)
}
