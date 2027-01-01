//! Hermetic `podman` (#11). `check_argv` only sees the argv, but Podman also reads configuration
//! from outside it: `containers.conf` (system, user, drop-ins, `CONTAINERS_CONF_OVERRIDE`),
//! `mounts.conf`, OCI hook directories and environment variables such as `CONTAINER_HOST`. Each
//! can add a mount, a device, a capability, a hook or a remote connection. So every podman
//! process `sallyd` starts gets:
//!
//! - a cleared environment plus a short allowlist ([`Podman::env`]), to which the `create` of a
//!   harness alone adds one variable, its task ([`Podman::create_with`]);
//! - `CONTAINERS_CONF` pointing at a file `sallyd` generates in its 0700 state directory, which
//!   replaces (does not merge with) every system and user file on Podman 4.9.3 (probed in
//!   Task 6b); `CONTAINERS_CONF_OVERRIDE` is never passed. The file names the network
//!   backend, so podman on a store it has never used writes nothing into the private
//!   directories below while it chooses one ([`containers_conf`]);
//! - `XDG_CONFIG_HOME` pointing at an empty directory of that state directory, so the user's
//!   `~/.config/containers/{storage,registries}.conf` are not read either;
//! - `HOME` pointing at another empty directory of it (`home/`), with `XDG_DATA_HOME` always set
//!   so the image store stays the user's: podman reads `$HOME/.config/containers/mounts.conf`
//!   whatever `XDG_CONFIG_HOME` says;
//! - `--default-mounts-file` naming an empty Sallyport-owned file on `create` (in the checked
//!   argv), `init` and `start` ([`Podman::spec_args`]), which keeps the user's and the system
//!   `mounts.conf` out. Podman builds the OCI spec, and with it the `mounts.conf`
//!   subscriptions, at `init`: until Task 14 that call had no flag, so the user's file was
//!   copied into `/run/secrets` of every container (found by the OCI config verifier; the
//!   Task 6b probe that said otherwise was wrong);
//! - an empty Sallyport-owned hooks directory, named by `hooks_dir` in the generated
//!   `containers.conf` and by `--hooks-dir` in the checked `create` argv. On Podman 4.9.3 hooks
//!   are resolved at `init` from that call's configuration, and the `create` flag alone did not
//!   stop one (probed, `docs/dev/PROBE_NOTES.md`). So what keeps a user's hook out of `init`
//!   and `start` is their configuration: the generated file in place of the user's
//!   `containers.conf`, with `HOME` and `XDG_CONFIG_HOME` private (RT-SUP-04 holds them
//!   together, not each). The empty `hooks_dir` stands in for podman's default system hook
//!   directories by design (not probed);
//! - the OCI config verifier (`sandbox::oci`), which refuses a container whose generated config
//!   holds anything the argv did not ask for, whatever podman read;
//! - a podman binary resolved once to an absolute path: `sandbox.podman_path` with the runtime's
//!   ownership checks, else a root-owned `podman` in a fixed system directory, never through
//!   `sallyd`'s `PATH` (`binaries.rs`), re-checked under the same policy before every
//!   launch.

use std::ffi::OsString;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sally_core::config::ConfigError;

use super::binaries::{PodmanSource, ResolvedPodman, check_podman, first_root_owned};
use super::task::{TASK_VAR, Task};
use super::types::CheckedRuntime;

/// Directories podman and its helpers (`conmon`, `newuidmap`) may be found in. Root-owned on
/// every supported host; never the user's `PATH`. Podman's own `PATH`, and the list (in this
/// order) the system search looks for `podman` in when `sandbox.podman_path` is unset.
pub const PODMAN_PATH_VAR: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
/// Podman's global flag naming the mounts file ([`Podman::spec_args`], and the one global
/// option the image build's helper lets through, `sandbox::hermetic`).
pub const DEFAULT_MOUNTS_FILE_FLAG: &str = "--default-mounts-file";
/// Where `catatonit` (`--init`) lives on supported distributions, in podman's search order.
const INIT_CANDIDATES: [&str; 4] = [
    "/usr/libexec/podman/catatonit",
    "/usr/lib/podman/catatonit",
    "/usr/local/libexec/podman/catatonit",
    "/usr/bin/catatonit",
];
/// Where `conmon` lives, in podman's search order.
const CONMON_CANDIDATES: [&str; 5] = [
    "/usr/libexec/podman/conmon",
    "/usr/lib/podman/conmon",
    "/usr/local/libexec/podman/conmon",
    "/usr/bin/conmon",
    "/usr/sbin/conmon",
];

/// The private, empty directories of the state directory: the hooks directory (`--hooks-dir`),
/// podman's `XDG_CONFIG_HOME` and podman's `HOME`. Each is checked empty before every launch, so
/// nothing podman would read from them can appear.
const EMPTY_DIRS: [&str; 3] = ["hooks", "config", "home"];

/// How many entries the refusal of a directory that must be empty names.
const FOUND_MAX: usize = 8;

/// Why hermetic podman could not be set up.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PodmanError {
    /// A configured podman, the runtime or a helper failed its checks, or a `--version` probe
    /// failed.
    #[error(transparent)]
    Binary(#[from] ConfigError),
    /// The podman the system search found failed the root-owned checks.
    #[error("{0}; sandbox.podman_path can name another podman")]
    System(ConfigError),
    /// The system search found no podman.
    #[error("podman: not found in any of {0:?}; sandbox.podman_path can name a podman elsewhere")]
    NoSystemPodman(Vec<PathBuf>),
    /// A binary podman needs was not found in any of its candidates.
    #[error("{0}: not found in any of {1:?}")]
    Missing(&'static str, Vec<PathBuf>),
    /// A host directory is not private, or not what it should be.
    #[error("{path}: {msg}")]
    Dir {
        /// Host path.
        path: String,
        /// What is wrong.
        msg: String,
    },
    /// An I/O error.
    #[error("{path}: {source}")]
    Io {
        /// Host path.
        path: String,
        /// The underlying error.
        source: std::io::Error,
    },
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> PodmanError + '_ {
    move |source| PodmanError::Io {
        path: path.display().to_string(),
        source,
    }
}

fn dir_err<T>(path: &Path, msg: &str) -> Result<T, PodmanError> {
    Err(PodmanError::Dir {
        path: path.display().to_string(),
        msg: msg.to_owned(),
    })
}

/// The host environment podman needs; everything else is dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodmanHost {
    /// `$HOME` (podman's default storage lives under it).
    pub home: PathBuf,
    /// `$XDG_RUNTIME_DIR` (podman's run root, the pause process, the event socket).
    pub xdg_runtime_dir: PathBuf,
    /// `$XDG_DATA_HOME`, passed only when set, so the user's image store is found.
    pub xdg_data_home: Option<PathBuf>,
}

/// A helper's candidates as paths, for [`first_root_owned`].
fn candidates(list: &[&str]) -> Vec<PathBuf> {
    list.iter().map(PathBuf::from).collect()
}

/// Field names for helper binaries in errors: they come from fixed system paths, not settings.
const INIT_FIELD: &str = "podman helper catatonit";
const CONMON_FIELD: &str = "podman helper conmon";

/// A path as a TOML basic string: refuse what would need escaping rather than escape it.
fn toml_path(p: &Path) -> Result<String, PodmanError> {
    match p.to_str() {
        Some(s)
            if p.is_absolute() && !s.chars().any(|c| c == '"' || c == '\\' || c.is_control()) =>
        {
            Ok(format!("\"{s}\""))
        }
        _ => dir_err(
            p,
            "must be an absolute UTF-8 path without quotes, backslashes or control characters",
        ),
    }
}

/// The binaries `containers.conf` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfBinaries {
    /// The checked OCI runtime.
    pub runtime: PathBuf,
    /// `catatonit`, the `--init` process.
    pub init: PathBuf,
    /// `conmon`.
    pub conmon: PathBuf,
}

/// The generated `containers.conf`: no default volumes, devices, capabilities, environment,
/// sysctls, ulimits, annotations or hooks; private namespaces; the pinned runtime and helpers;
/// events and logs off; never remote; the network backend named. Podman 4.9.3 on a store it has
/// never used probes the CNI configuration directory while it chooses a backend, leaving
/// `cni/net.d/cni.lock` in the private `config/` that every start and launch requires empty
/// (#377); naming netavark skips the probe. A host whose podman cannot find netavark stops at
/// start: the storage read fails (podman exits 125). With the CNI backend it was refused by the
/// empty-directory check already.
///
/// `cdi_spec_dirs` names the same empty folder as `hooks_dir`, which every launch checks: podman
/// reads no description of a device that another program put on the host. The key is not left out,
/// as podman may then use folders of its own choice.
///
/// # Errors
/// [`PodmanError::Dir`] if a path cannot be written as a TOML string.
// TODO(#418): `sally doctor` checks that podman finds netavark.
pub fn containers_conf(hooks_dir: &Path, b: &ConfBinaries) -> Result<String, PodmanError> {
    let hooks = toml_path(hooks_dir)?;
    let runtime = toml_path(&b.runtime)?;
    let init = toml_path(&b.init)?;
    let conmon = toml_path(&b.conmon)?;
    Ok(format!(
        r#"# Generated by sallyd for every podman it runs (CONTAINERS_CONF). It replaces the system
# and user containers.conf files and their drop-ins; do not edit, it is rewritten at startup.

[containers]
annotations = []
cgroupns = "private"
default_capabilities = []
default_sysctls = []
default_ulimits = []
devices = []
env = []
env_host = false
http_proxy = false
init = false
init_path = {init}
ipcns = "private"
keyring = false
label = false
log_driver = "none"
mounts = []
no_hosts = true
pidns = "private"
read_only = true
utsns = "private"
volumes = []

[engine]
active_service = ""
cdi_spec_dirs = [{hooks}]
conmon_path = [{conmon}]
env = []
events_logger = "none"
hooks_dir = [{hooks}]
remote = false
runtime = "crun"

[engine.runtimes]
crun = [{runtime}]

[network]
network_backend = "netavark"
"#
    ))
}

/// Hermetic podman for one `sallyd`: the checked binary, the generated configuration and the
/// environment every podman process gets.
#[derive(Debug, Clone)]
pub struct Podman {
    bin: PathBuf,
    /// Where `bin` came from: its ownership policy at every re-check.
    source: PodmanSource,
    state: PathBuf,
    conf_text: String,
    env: Vec<(OsString, OsString)>,
    /// The checked `catatonit` that `containers.conf` names as `init_path`.
    init: PathBuf,
}

impl Podman {
    /// Prepares `state` (`~/.local/share/sallyport/podman`, created 0700): an empty `hooks/`, an
    /// empty `config/` (the `XDG_CONFIG_HOME` podman sees), an empty `mounts.conf` and a freshly
    /// written `containers.conf`. Performs blocking I/O.
    ///
    /// # Errors
    /// [`PodmanError`] if a binary fails its checks or a directory is not private and empty.
    /// `conmon` and `catatonit` must be root-owned.
    pub fn setup(
        podman: ResolvedPodman,
        runtime: &CheckedRuntime,
        state: &Path,
        host: &PodmanHost,
    ) -> Result<Self, PodmanError> {
        // Root-only even beside a configured user-owned podman: `first_root_owned`
        // is the one helper search, unit-tested in `binaries_tests.rs`.
        let bins = ConfBinaries {
            runtime: runtime.path().to_owned(),
            init: first_root_owned(INIT_FIELD, &candidates(&INIT_CANDIDATES))?,
            conmon: first_root_owned(CONMON_FIELD, &candidates(&CONMON_CANDIDATES))?,
        };
        private_dir(state)?;
        for d in EMPTY_DIRS {
            let d = state.join(d);
            private_dir(&d)?;
            ensure_empty(&d)?;
        }
        let text = containers_conf(&state.join("hooks"), &bins)?;
        replace_0600(state, "containers.conf", text.as_bytes())?;
        replace_0600(state, "mounts.conf", b"")?;
        let p = Self {
            bin: podman.path().to_owned(),
            source: podman.source(),
            env: Self::env(host, state),
            state: state.to_owned(),
            conf_text: text,
            init: bins.init,
        };
        p.recheck()?;
        Ok(p)
    }

    /// The complete environment of every podman process but the `create` of a harness, which has
    /// its task too ([`create_with`](Self::create_with)): `HOME` (the empty `home/` of `state`,
    /// never the host home: podman reads `~/.config/containers/mounts.conf` from `HOME` on any
    /// spec-building call without `--default-mounts-file`, found by the OCI config verifier in
    /// Task 14; [`Podman::spec_args`] now gives every such call the flag), the host's
    /// `XDG_RUNTIME_DIR`, `XDG_DATA_HOME` (the host's, else `<host home>/.local/share`, so the
    /// user's image store is found), a root-owned `PATH`, `CONTAINERS_CONF` and
    /// `XDG_CONFIG_HOME`. Nothing else, in particular no `CONTAINERS_CONF_OVERRIDE`,
    /// `CONTAINER_HOST`, `DOCKER_HOST`, `CONTAINERS_STORAGE_CONF`, `TMPDIR` or proxy variable.
    #[must_use]
    pub fn env(host: &PodmanHost, state: &Path) -> Vec<(OsString, OsString)> {
        let data = host
            .xdg_data_home
            .clone()
            .unwrap_or_else(|| host.home.join(".local/share"));
        vec![
            ("HOME".into(), state.join("home").into_os_string()),
            (
                "XDG_RUNTIME_DIR".into(),
                host.xdg_runtime_dir.clone().into_os_string(),
            ),
            ("PATH".into(), PODMAN_PATH_VAR.into()),
            (
                "CONTAINERS_CONF".into(),
                state.join("containers.conf").into_os_string(),
            ),
            (
                "XDG_CONFIG_HOME".into(),
                state.join("config").into_os_string(),
            ),
            ("XDG_DATA_HOME".into(), data.into_os_string()),
        ]
    }

    /// The checked podman binary.
    #[must_use]
    pub fn bin(&self) -> &Path {
        &self.bin
    }

    /// Where the podman binary came from.
    #[must_use]
    pub fn source(&self) -> PodmanSource {
        self.source
    }

    /// The empty hooks directory, for `--hooks-dir`.
    #[must_use]
    pub fn hooks_dir(&self) -> PathBuf {
        self.state.join("hooks")
    }

    /// The empty mounts file, for [`DEFAULT_MOUNTS_FILE_FLAG`].
    #[must_use]
    pub fn mounts_file(&self) -> PathBuf {
        self.state.join("mounts.conf")
    }

    /// The argv of a verb that builds the container's OCI spec (`init`, `start`):
    /// `--default-mounts-file <empty file> <verb> <id>`. Podman 4.9.3 reads `mounts.conf` (the
    /// user's, `/etc/containers`, `/usr/share/containers`) when the spec is built, at `init`,
    /// not at `create`, and ignores `default_mounts_file` in `containers.conf`; only this global
    /// flag, before the verb, switches every one of them off (Task 14).
    ///
    /// TODO(#410): the empty hooks directory on these calls too.
    #[must_use]
    pub fn spec_args(&self, verb: &str, id: &str) -> [OsString; 4] {
        [
            DEFAULT_MOUNTS_FILE_FLAG.into(),
            self.mounts_file().into_os_string(),
            verb.into(),
            id.into(),
        ]
    }

    /// The checked `catatonit` (`init_path` in `containers.conf`): the source of every
    /// container's `/run/podman-init`.
    #[must_use]
    pub fn init_path(&self) -> &Path {
        &self.init
    }

    /// The environment passed to podman.
    #[must_use]
    pub fn environment(&self) -> &[(OsString, OsString)] {
        &self.env
    }

    /// Re-checks, before each launch, everything podman reads from Sallyport's state: the state
    /// directory is private, `hooks/`, `config/` and `home/` are empty, `mounts.conf` is empty
    /// and `containers.conf` is exactly what was generated; and the podman binary still passes
    /// the ownership checks of its source (root-owned for the system search). Performs blocking
    /// I/O.
    ///
    /// # Errors
    /// [`PodmanError`] naming what changed.
    pub fn recheck(&self) -> Result<(), PodmanError> {
        private_dir(&self.state)?;
        for d in EMPTY_DIRS {
            let d = self.state.join(d);
            private_dir(&d)?;
            ensure_empty(&d)?;
        }
        check_private_file(&self.mounts_file(), b"")?;
        check_private_file(
            &self.state.join("containers.conf"),
            self.conf_text.as_bytes(),
        )?;
        check_podman(&self.bin, self.source)?;
        Ok(())
    }

    /// A podman command with the hermetic environment, no stdin, killed if dropped, run from the
    /// private state directory: the container's conmon inherits the working directory and writes
    /// into it (an `oom` marker when the sandbox is OOM-killed), never into `sallyd`'s own.
    #[must_use]
    pub fn command(&self) -> tokio::process::Command {
        let mut c = tokio::process::Command::new(&self.bin);
        c.env_clear()
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .current_dir(&self.state)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        c
    }

    /// [`command`](Self::command) for the `create` of a container with `task`: the one podman
    /// whose environment has one more variable, the one that the argv names alone (RT-SUP-04).
    /// `None` is [`command`](Self::command).
    #[must_use]
    pub fn create_with(&self, task: Option<&Task>) -> tokio::process::Command {
        let mut c = self.command();
        c.envs(task.map(|t| (TASK_VAR, t.text())));
        c
    }
}

/// Creates `dir` 0700 if missing; it must be a directory (not a symlink) owned by the current
/// user with no group or other permission bits.
pub(crate) fn private_dir(dir: &Path) -> Result<(), PodmanError> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_err(dir)(e)),
    }
    let meta = std::fs::symlink_metadata(dir).map_err(io_err(dir))?;
    if !meta.is_dir() {
        return dir_err(dir, "is not a directory (or is a symlink)");
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return dir_err(dir, "is not owned by the current user");
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return dir_err(dir, "must be mode 0700 (chmod 700 it)");
    }
    Ok(())
}

fn ensure_empty(dir: &Path) -> Result<(), PodmanError> {
    let mut entries = std::fs::read_dir(dir).map_err(io_err(dir))?;
    if entries.next().is_some() {
        let found = found_text(&entries_below(dir));
        return dir_err(
            dir,
            &format!("must be empty; sallyd owns it and puts nothing in it ({found})"),
        );
    }
    Ok(())
}

/// What a refusal says about `entries`: the first [`FOUND_MAX`], whether there are more, or that
/// none could be listed (unreadable, or gone since the check).
fn found_text(entries: &[String]) -> String {
    if entries.is_empty() {
        return "no entry could be listed".to_owned();
    }
    let named: Vec<&str> = entries.iter().take(FOUND_MAX).map(String::as_str).collect();
    let more = if entries.len() > FOUND_MAX {
        " and more"
    } else {
        ""
    };
    format!("found {}{more}", named.join(", "))
}

/// Entries below `dir`, each as its quoted path from `dir`, so a refusal says what was written
/// there: at most one more than [`FOUND_MAX`], which tells the caller the list was cut. It does
/// not descend into a link, unless a directory is swapped for one while it reads (only the
/// owner of the private directory, or root, could), and skips what it cannot read: the caller
/// refuses the directory whatever this returns.
fn entries_below(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut todo = vec![dir.to_owned()];
    while let Some(next) = todo.pop() {
        for entry in std::fs::read_dir(next).into_iter().flatten().flatten() {
            if found.len() > FOUND_MAX {
                return found;
            }
            let path = entry.path();
            found.push(format!("{:?}", path.strip_prefix(dir).unwrap_or(&path)));
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                todo.push(path);
            }
        }
    }
    found
}

/// A regular file (not a symlink) owned by the current user, mode 0600, holding exactly
/// `want`.
fn check_private_file(path: &Path, want: &[u8]) -> Result<(), PodmanError> {
    let meta = std::fs::symlink_metadata(path).map_err(io_err(path))?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o777 != 0o600
    {
        return dir_err(
            path,
            "must be a regular file owned by the current user, mode 0600",
        );
    }
    if std::fs::read(path).map_err(io_err(path))? != want {
        return dir_err(path, "changed since sallyd wrote it");
    }
    Ok(())
}

/// Writes `name` in `dir` through a fresh temporary file and a rename (never through an
/// existing file or symlink).
fn replace_0600(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), PodmanError> {
    let tmp = dir.join(format!("{name}.tmp"));
    let target = dir.join(name);
    let _ = std::fs::remove_file(&tmp);
    write_new_0600(&tmp, bytes)?;
    std::fs::rename(&tmp, &target).map_err(io_err(&target))
}

fn write_new_0600(path: &Path, bytes: &[u8]) -> Result<(), PodmanError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(io_err(path))?;
    f.write_all(bytes).map_err(io_err(path))
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn bins() -> ConfBinaries {
        ConfBinaries {
            runtime: "/opt/sp/crun".into(),
            init: "/usr/libexec/podman/catatonit".into(),
            conmon: "/usr/bin/conmon".into(),
        }
    }

    #[test]
    fn the_generated_conf_empties_every_default_that_adds_reach() {
        let c = containers_conf(Path::new("/s/hooks"), &bins()).unwrap();
        for line in [
            "volumes = []",
            "devices = []",
            "cgroupns = \"private\"",
            "ipcns = \"private\"",
            "pidns = \"private\"",
            "utsns = \"private\"",
            "default_capabilities = []",
            "env = []",
            "mounts = []",
            "annotations = []",
            "default_sysctls = []",
            "default_ulimits = []",
            "env_host = false",
            "http_proxy = false",
            "keyring = false",
            "remote = false",
            "active_service = \"\"",
            "events_logger = \"none\"",
            "log_driver = \"none\"",
            "hooks_dir = [\"/s/hooks\"]",
            "cdi_spec_dirs = [\"/s/hooks\"]",
            "crun = [\"/opt/sp/crun\"]",
            "init_path = \"/usr/libexec/podman/catatonit\"",
            "conmon_path = [\"/usr/bin/conmon\"]",
        ] {
            assert!(c.lines().any(|l| l == line), "{line} missing:\n{c}");
        }
        // It parses as TOML, so podman reads every key rather than stopping at a syntax error.
        let parsed: toml::Table = toml::from_str(&c).unwrap();
        assert!(parsed.contains_key("containers") && parsed.contains_key("engine"));
    }

    /// The network backend is named, so podman on an empty store does not probe the CNI
    /// configuration directory (which it does under `XDG_CONFIG_HOME`, the private `config/`,
    /// while choosing a backend). Parsed, not matched by line: the same line under
    /// `[engine.runtimes]` would name a runtime instead.
    #[test]
    fn the_generated_conf_names_the_network_backend_and_nothing_else_under_network() {
        let c = containers_conf(Path::new("/s/hooks"), &bins()).unwrap();
        let parsed: toml::Table = toml::from_str(&c).unwrap();
        let mut want = toml::Table::new();
        want.insert("network_backend".into(), "netavark".into());
        assert_eq!(
            parsed.get("network"),
            Some(&toml::Value::Table(want)),
            "{c}"
        );
        let runtimes = parsed
            .get("engine")
            .and_then(|e| e.get("runtimes"))
            .and_then(toml::Value::as_table)
            .unwrap();
        assert_eq!(runtimes.keys().collect::<Vec<_>>(), ["crun"], "{c}");
        // The engine runs that entry: without the name, a podman whose own default is another
        // runtime would ignore the checked path.
        assert_eq!(
            parsed
                .get("engine")
                .and_then(|e| e.get("runtime"))
                .and_then(toml::Value::as_str),
            Some("crun"),
            "{c}"
        );
    }

    #[test]
    fn paths_that_would_need_toml_escaping_are_refused() {
        for bad in ["/s/ho\"oks", "/s/ho\\oks", "/s/ho\noks", "relative"] {
            assert!(containers_conf(Path::new(bad), &bins()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_environment_is_an_allowlist() {
        let host = PodmanHost {
            home: "/home/u".into(),
            xdg_runtime_dir: "/run/user/1000".into(),
            xdg_data_home: None,
        };
        let env = Podman::env(&host, Path::new("/s"));
        let pairs: Vec<(&str, &str)> = env
            .iter()
            .map(|(k, v)| (k.to_str().unwrap(), v.to_str().unwrap()))
            .collect();
        // HOME is Sallyport's own empty directory, never the host home: podman reads the user's
        // `~/.config/containers/mounts.conf` from it (Task 14). The image store
        // stays where it is through XDG_DATA_HOME, which is always passed.
        assert_eq!(
            pairs,
            [
                ("HOME", "/s/home"),
                ("XDG_RUNTIME_DIR", "/run/user/1000"),
                ("PATH", PODMAN_PATH_VAR),
                ("CONTAINERS_CONF", "/s/containers.conf"),
                ("XDG_CONFIG_HOME", "/s/config"),
                ("XDG_DATA_HOME", "/home/u/.local/share"),
            ]
        );
        let with_data = Podman::env(
            &PodmanHost {
                xdg_data_home: Some("/d".into()),
                ..host
            },
            Path::new("/s"),
        );
        assert_eq!(
            with_data.last().map(|(k, v)| (k.to_str(), v.to_str())),
            Some((Some("XDG_DATA_HOME"), Some("/d")))
        );
        assert!(!with_data.iter().any(|(_, v)| v == "/home/u"));
    }

    /// The `create` of a container with a task has one variable more than every other podman, the
    /// task; without one it is every other podman.
    #[test]
    fn a_task_is_one_variable_more_for_its_create() {
        let s = Scratch::new("create-with");
        let p = podman_at(&s.0);
        let vars = |c: tokio::process::Command| -> Vec<(OsString, Option<OsString>)> {
            let of = |(k, v): (&std::ffi::OsStr, Option<&std::ffi::OsStr>)| {
                (k.to_owned(), v.map(ToOwned::to_owned))
            };
            c.as_std().get_envs().map(of).collect()
        };
        let plain = vars(p.command());
        assert_eq!(plain.len(), p.environment().len());
        assert!(!plain.iter().any(|(k, _)| k == "SALLY_TASK"));
        assert_eq!(vars(p.create_with(None)), plain);
        let task = Task::parse("two\nwords").unwrap();
        let given = vars(p.create_with(Some(&task)));
        let (more, rest): (Vec<_>, Vec<_>) = given.into_iter().partition(|v| !plain.contains(v));
        assert_eq!(more, [("SALLY_TASK".into(), Some("two\nwords".into()))]);
        assert_eq!(rest, plain);
    }

    /// The helpers' candidate lists, as paths, in their order.
    #[test]
    fn helper_candidates_keep_their_order() {
        assert_eq!(
            candidates(&INIT_CANDIDATES),
            INIT_CANDIDATES.map(PathBuf::from).to_vec()
        );
        assert_eq!(
            candidates(&["/b", "/a"]),
            vec![PathBuf::from("/b"), PathBuf::from("/a")]
        );
    }

    /// The re-check before every launch applies the policy the binary was
    /// resolved under. The test binary (user-owned) passes as configured and fails as a
    /// system podman.
    #[test]
    fn recheck_applies_the_policy_of_the_binary_s_source() {
        let s = Scratch::new("recheck-source");
        let mut p = podman_at(&s.0);
        p.bin = std::env::current_exe().unwrap();
        p.recheck().unwrap();
        p.source = PodmanSource::System;
        let e = p.recheck().unwrap_err();
        assert!(matches!(e, PodmanError::System(_)), "{e}");
        assert_eq!(p.source(), PodmanSource::System);
    }

    /// A private scratch directory, removed (after restoring write access) on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("sp-podman-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The state `Podman::setup` leaves, without the host's catatonit and conmon.
    fn podman_at(state: &Path) -> Podman {
        let host = PodmanHost {
            home: "/home/u".into(),
            xdg_runtime_dir: "/run/user/1000".into(),
            xdg_data_home: None,
        };
        podman_running(state, Path::new("/bin/sh"), &host)
    }

    /// The state `Podman::setup` leaves for `host`, running `bin` as a configured podman,
    /// without the host's catatonit and conmon: the fixture the hermetic call's tests share.
    pub(crate) fn podman_running(state: &Path, bin: &Path, host: &PodmanHost) -> Podman {
        private_dir(state).unwrap();
        for d in EMPTY_DIRS {
            private_dir(&state.join(d)).unwrap();
        }
        let text = containers_conf(&state.join("hooks"), &bins()).unwrap();
        replace_0600(state, "containers.conf", text.as_bytes()).unwrap();
        replace_0600(state, "mounts.conf", b"").unwrap();
        Podman {
            bin: bin.to_owned(),
            source: PodmanSource::Configured,
            env: Podman::env(host, state),
            state: state.to_owned(),
            conf_text: text,
            init: bins().init,
        }
    }

    fn dir_msg(r: Result<(), PodmanError>) -> String {
        match r {
            Err(PodmanError::Dir { msg, .. }) => msg,
            other => panic!("want a Dir error, got {other:?}"),
        }
    }

    #[test]
    fn the_accessors_name_the_state_files() {
        let s = Scratch::new("acc");
        let p = podman_at(&s.0);
        assert_eq!(p.hooks_dir(), s.0.join("hooks"));
        assert_eq!(p.mounts_file(), s.0.join("mounts.conf"));
        assert_eq!(p.environment(), p.env.as_slice());
        assert_eq!(p.environment().len(), 6);
        assert_eq!(p.bin(), Path::new("/bin/sh"));
        assert_eq!(p.init_path(), bins().init);
    }

    /// `init` and `start` build the OCI spec (and its `mounts.conf` subscriptions); each gets
    /// the empty mounts file before the verb, exactly (Task 14; probe case D).
    #[test]
    fn spec_generating_verbs_carry_the_empty_mounts_file_before_the_verb() {
        let s = Scratch::new("spec");
        let p = podman_at(&s.0);
        let file = s.0.join("mounts.conf").into_os_string();
        for verb in ["init", "start"] {
            assert_eq!(
                p.spec_args(verb, "abc"),
                [
                    OsString::from("--default-mounts-file"),
                    file.clone(),
                    verb.into(),
                    "abc".into()
                ],
                "{verb}"
            );
        }
    }

    /// The re-check passes on the state setup wrote and refuses each kind of tampering.
    #[test]
    fn recheck_refuses_every_change_to_the_state() {
        type Tamper = fn(&Path);
        let cases: [(&str, Tamper, &str); 11] = [
            ("state mode", |s| chmod(s, 0o750), "must be mode 0700"),
            (
                "hooks entry",
                |s| touch(&s.join("hooks/x")),
                "must be empty",
            ),
            (
                "config entry",
                |s| touch(&s.join("config/x")),
                "must be empty",
            ),
            // podman's HOME: a `.config/containers/mounts.conf` there would add mounts.
            (
                "home entry",
                |s| touch(&s.join("home/.config")),
                "must be empty",
            ),
            ("home mode", |s| chmod(&s.join("home"), 0o755), "mode 0700"),
            (
                "mounts body",
                |s| put(&s.join("mounts.conf"), b"x"),
                "changed since",
            ),
            (
                "conf body",
                |s| put(&s.join("containers.conf"), b"x"),
                "changed since",
            ),
            (
                "mounts mode",
                |s| chmod(&s.join("mounts.conf"), 0o644),
                "mode 0600",
            ),
            (
                "mounts dir",
                |s| as_dir(&s.join("mounts.conf")),
                "mode 0600",
            ),
            (
                "mounts link",
                |s| as_link(&s.join("mounts.conf")),
                "mode 0600",
            ),
            (
                "hooks link",
                |s| as_link(&s.join("hooks")),
                "is not a directory",
            ),
        ];
        for (what, tamper, want) in cases {
            let s = Scratch::new("recheck");
            let p = podman_at(&s.0);
            p.recheck()
                .unwrap_or_else(|e| panic!("{what}: control: {e}"));
            tamper(&s.0);
            let msg = dir_msg(p.recheck());
            assert!(msg.contains(want), "{what}: {msg}");
        }
        let s = Scratch::new("recheck-bin");
        let mut p = podman_at(&s.0);
        p.bin = "/nonexistent/podman".into();
        assert!(matches!(p.recheck(), Err(PodmanError::Binary(_))));
    }

    /// The refusal of a directory that must be empty names what it holds: nested entries by
    /// their path below it, a link as itself (never what it points to), a name's control
    /// characters escaped.
    #[test]
    fn a_directory_that_must_be_empty_names_what_it_holds() {
        let s = Scratch::new("found");
        let (dir, outside) = (s.0.join("home"), s.0.join("outside"));
        std::fs::create_dir_all(dir.join(".cache/tool")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        ensure_empty(&outside).unwrap();
        touch(&outside.join("behind-the-link"));
        touch(&dir.join(".cache/tool/a\nb"));
        std::os::unix::fs::symlink(&outside, dir.join("link")).unwrap();
        let msg = dir_msg(ensure_empty(&dir));
        for want in [
            "must be empty; ",
            r#"".cache""#,
            r#"".cache/tool""#,
            r#"".cache/tool/a\nb""#,
            r#""link""#,
        ] {
            assert!(msg.contains(want), "{want}: {msg}");
        }
        assert!(!msg.contains("behind-the-link"), "{msg}");
    }

    /// The refusal names at most [`FOUND_MAX`] entries, however many there are, and says when
    /// there are more.
    #[test]
    fn a_directory_that_must_be_empty_names_a_bounded_number_of_entries() {
        let s = Scratch::new("found-many");
        for (n, more) in [(FOUND_MAX, false), (FOUND_MAX + 1, true)] {
            let dir = s.0.join(n.to_string());
            std::fs::create_dir(&dir).unwrap();
            for i in 0..n {
                touch(&dir.join(format!("entry-{i}")));
            }
            let msg = dir_msg(ensure_empty(&dir));
            assert_eq!(msg.matches("entry-").count(), FOUND_MAX, "{msg}");
            assert_eq!(msg.ends_with(" and more)"), more, "{msg}");
        }
    }

    /// The bound counts entries over all subdirectories, not per directory.
    #[test]
    fn the_bound_on_named_entries_spans_subdirectories() {
        let s = Scratch::new("found-spread");
        let dir = s.0.join("home");
        for sub in ["sub-a", "sub-b"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            for i in 0..FOUND_MAX - 2 {
                touch(&dir.join(sub).join(format!("entry-{i}")));
            }
        }
        let msg = dir_msg(ensure_empty(&dir));
        // Each named path is one quoted string; both directories are named before their entries.
        assert_eq!(msg.matches('"').count(), 2 * FOUND_MAX, "{msg}");
        assert!(msg.ends_with(" and more)"), "{msg}");
        // The walk itself stops there; the message alone would hide one that reads the whole tree.
        assert_eq!(entries_below(&dir).len(), FOUND_MAX + 1);
    }

    /// A directory whose entries could not be listed says so, not an empty list.
    #[test]
    fn a_refusal_says_when_no_entry_could_be_listed() {
        assert_eq!(found_text(&[]), "no entry could be listed");
        assert_eq!(found_text(&["\"a\"".to_owned()]), "found \"a\"");
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn touch(p: &Path) {
        std::fs::write(p, b"").unwrap();
    }

    /// Rewrites `p` keeping its mode 0600, so only the bytes differ.
    fn put(p: &Path, bytes: &[u8]) {
        std::fs::write(p, bytes).unwrap();
        chmod(p, 0o600);
    }

    /// Replaces the file `p` with a 0600 directory of the same name.
    fn as_dir(p: &Path) {
        std::fs::remove_file(p).unwrap();
        std::fs::DirBuilder::new().mode(0o600).create(p).unwrap();
    }

    /// Replaces `p` with a symlink to a copy that would pass every other check.
    fn as_link(p: &Path) {
        let real = p.with_extension("real");
        std::fs::rename(p, &real).unwrap();
        std::os::unix::fs::symlink(&real, p).unwrap();
    }

    #[test]
    fn private_dir_creates_0700_and_keeps_an_existing_private_dir() {
        let s = Scratch::new("private");
        let d = s.0.join("new");
        private_dir(&d).unwrap();
        let mode = std::fs::metadata(&d).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        private_dir(&d).unwrap();
        // A failure other than "exists" is reported as itself, not as the later lstat's NotFound.
        chmod(&s.0, 0o500);
        let e = private_dir(&s.0.join("other"));
        chmod(&s.0, 0o700);
        if !rustix::process::geteuid().is_root() {
            match e {
                Err(PodmanError::Io { source, .. }) => {
                    assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Another user's directory is refused even when its mode would pass (`/root` is root's,
    /// 0700 on supported hosts).
    #[test]
    fn a_directory_of_another_user_is_refused() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let root_home = Path::new("/root");
        let meta = std::fs::symlink_metadata(root_home).unwrap();
        assert_eq!((meta.uid(), meta.permissions().mode() & 0o077), (0, 0));
        assert!(dir_msg(private_dir(root_home)).contains("not owned by the current user"));
    }

    #[test]
    fn replace_writes_a_fresh_0600_file_and_never_follows_a_link() {
        let s = Scratch::new("replace");
        let outside = s.0.join("outside");
        std::fs::write(&outside, b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, s.0.join("f")).unwrap();
        std::os::unix::fs::symlink(&outside, s.0.join("f.tmp")).unwrap();
        replace_0600(&s.0, "f", b"new").unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
        assert_eq!(std::fs::read(s.0.join("f")).unwrap(), b"new");
        let meta = std::fs::symlink_metadata(s.0.join("f")).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(write_new_0600(&s.0.join("f"), b"x").is_err(), "create_new");
    }
}
