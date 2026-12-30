//! Pure `podman` argv builders, one per role (AMENDMENTS-01 §2): workspace (mounts, egress
//! socket, toolchain), harness (model socket, tool socket and the socket of its own output only),
//! inference (read-only weights, no GPU yet).
//!
//! Every builder returns the arguments that follow the `podman` program name, starting with
//! `--runtime <checked path> --hooks-dir <empty dir> --default-mounts-file <empty file> create`,
//! and runs [`check_argv`] on its own
//! output, against an [`Allowed`] policy derived from the role and the manifest, before
//! returning it. The launcher creates the container, checks it, and only then starts it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use sally_core::manifest::{
    Cpus, Duration as ManifestDuration, MountMode, NetworkMode, ValidatedManifest,
};

use super::card::DEVICE;
use super::check::{Allowed, EnginePolicy, Grant, Source, check_argv};
use super::commands::{PODMAN_TIMEOUT, RM_ATTEMPTS, RM_RETRY};
use super::engine::{EngineKind, INFERENCE_PIDS, engine_command};
use super::launch::START_GRACE;
use super::mount_probe::{probe_argv, probe_name};
use super::oci::intent::{Built, Intent, Probe, Wanted};
use super::scan::{GitScan, LaunchScan};
use super::task::{TASK_VAR, Task};
use super::types::{
    ArgvError, CommonArgs, Engine, INSTALLATION_LABEL, ImageRef, InferenceSpec, OverlayDirs, Role,
    SessionPaths, WORKDIR, core_ulimit, input, msgqueue_ulimit, nofile_ulimit,
};
use super::unload::END_WAIT;
use super::watchdog::EVENTS_TIMEOUT;
use crate::session::exit::EXIT_POLL;
use crate::session::{INSTANCE_WAIT, STOP_ATTEMPTS, STOP_RETRY};
use crate::tools::ops::STOP_DRAIN;

/// The relay (`sally-shim`), the entry of the workspace and harness containers: every such image,
/// bundled or named by a manifest, carries it at this path. A new path, not the old
/// `/opt/sallyport/entry`, so that an image built for the old contract fails at start instead
/// of running its script with the new arguments; `check_argv` refuses the old command.
/// RT-NET-10 (`rt_net_10_a_killed_relay_ends_the_session_relay_lost`): as the container's
/// main process, a killed relay ends the container, and the session ends `relay-lost`.
pub(super) const SHIM: &str = "/opt/sallyport/sally-shim";
/// The harness image's command, run by the relay as its child, with no arguments.
pub(super) const HARNESS_COMMAND: &str = "/opt/sallyport/harness";
/// The workspace relay's one listener in proxy mode: [`PROXY_URL`]'s port to `net.sock`.
pub(super) const NET_LISTEN: &str = "127.0.0.1:3128=/run/sallyport/net.sock";
/// The harness relay's one listener: [`OPENAI_BASE_URL`]'s port to `llm.sock`.
pub(super) const LLM_LISTEN: &str = "127.0.0.1:8080=/run/sallyport/llm.sock";

/// The command after the image for `role`: the relay in `idle` mode for the workspace (with its
/// proxy listener only in proxy mode), in `run` mode for the harness with the harness command
/// as its child; `None` for inference, whose command is checked on its own. The argv builder
/// writes it and `check_argv` compares the argv's with it token for token.
pub(super) fn entry_command(role: Role, network: NetworkMode) -> Option<Vec<&'static str>> {
    match (role, network) {
        (Role::Workspace, NetworkMode::Proxy) => Some(vec![SHIM, "idle", "--listen", NET_LISTEN]),
        (Role::Workspace, NetworkMode::None) => Some(vec![SHIM, "idle"]),
        // RT-AG-11 clause (2) (`rt_ag_11_the_harness_has_no_hands`): the harness relay listens
        // on the model's port only; nothing in the harness listens on the proxy's 3128.
        (Role::Harness, _) => Some(vec![
            SHIM,
            "run",
            "--listen",
            LLM_LISTEN,
            "--",
            HARNESS_COMMAND,
        ]),
        (Role::Inference, _) => None,
    }
}

/// [`entry_command`] of a role that has one. Empty for another, which [`check_argv`] refuses.
fn relay_command(role: Role, network: NetworkMode) -> Vec<String> {
    let command = entry_command(role, network).unwrap_or_default();
    command.into_iter().map(str::to_owned).collect()
}
/// Where each role's socket directory appears inside its container.
pub(super) const SOCKETS_GUEST: &str = "/run/sallyport";
/// The shim inside the workspace listens here and forwards to `net.sock` (SI-1).
pub(super) const PROXY_URL: &str = "http://127.0.0.1:3128";
/// `secrets[].expose_env` value: a public constant, never the secret (MANIFEST_SPEC).
pub(super) const PLACEHOLDER: &str = "sallyport-placeholder";
/// Trust bundles for the session CA when the proxy intercepts TLS (ARCHITECTURE §7).
pub(super) const CA_BUNDLE: &str = "/run/sallyport/ca-bundle.pem";
pub(super) const SESSION_CA: &str = "/run/sallyport/session-ca.pem";
pub(super) const CA_BUNDLE_VARS: [&str; 7] = [
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "PIP_CERT",
    "CARGO_HTTP_CAINFO",
    "AWS_CA_BUNDLE",
];
pub(super) const PROXY_VARS: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];
/// The harness reaches the model through the shim on this port (AMENDMENTS-01 §3.2).
pub(super) const OPENAI_BASE_URL: &str = "http://127.0.0.1:8080/v1";
/// A dummy key: the broker answers on `llm.sock` and needs none (AMENDMENTS-01 §3.2).
pub(super) const HARNESS_API_KEY: &str = "sallyport";
/// Where the model file appears in the inference container.
pub(super) const MODEL_GUEST: &str = "/models/model.gguf";
/// `llama-server` listens here, inside the inference socket directory.
pub(super) const INFER_SOCKET: &str = "/run/sallyport/infer.sock";
/// The inference role's socket directory: a tmpfs of this many bytes inside the container,
/// never a host directory.
pub(crate) const SOCKETS_TMPFS_BYTES: u64 = 65_536;
/// The inference role's socket-directory tmpfs, exactly: the only `--tmpfs` besides `/tmp`, and
/// only in that role (spelled out so the checker compares one string; see the relation test).
pub(crate) const SOCKETS_TMPFS: &str = "/run/sallyport:rw,noexec,nosuid,nodev,size=65536";
/// Harness resources are fixed in v1 (AMENDMENTS-01 §2).
const HARNESS_CPU_MILLIS: u32 = 1000;
pub(super) const HARNESS_MEMORY: u64 = 1024 * 1024 * 1024;
/// The relay's default connection budget (`sally-shim`'s `MAX_CONNECTIONS`) is sized to half of
/// this: lowering it means checking that budget again.
const HARNESS_PIDS: u32 = 128;
/// `/tmp` of the harness and inference containers.
const SMALL_TMP: u64 = 256 * 1024 * 1024;

/// One reading of an engine's counters, at its longest: its own, and one of its observer's before
/// each of the two times it takes the observer's lock.
const READING: Duration = EVENTS_TIMEOUT.saturating_mul(3);
/// The timed waits of a timeout stop before its first removal: the launch's last grace and the
/// exit check that may run first, the drain, then a lost engine's own end and two readings. Two
/// waits are not among them: the one for the stop's audit entries (`ENTRIES_WAIT`), and the one
/// for the observer of a harness that ended by itself ([`EVENTS_TIMEOUT`]). They fit in what a
/// workspace's stop and a harness's leave of [`LONGEST_STOP`], as the relation test checks.
const BEFORE_REMOVALS: Duration = START_GRACE
    .saturating_add(EXIT_POLL)
    .saturating_add(STOP_DRAIN)
    .saturating_add(END_WAIT)
    .saturating_add(READING.saturating_mul(2));
/// The longest stop of one container, its retries included: a podman budget, a reading in each
/// attempt, the pauses within and between the attempts, and one wait for work on the container
/// that is not the stop's own.
pub(crate) const LONGEST_STOP: Duration = PODMAN_TIMEOUT
    .saturating_add(READING.saturating_mul(STOP_ATTEMPTS))
    .saturating_add(RM_RETRY.saturating_mul((RM_ATTEMPTS - 1) * STOP_ATTEMPTS))
    .saturating_add(STOP_RETRY.saturating_mul(STOP_ATTEMPTS - 1))
    .saturating_add(INSTANCE_WAIT);
/// The containers a session has at most, one of each role.
const SESSION_CONTAINERS: u32 = 3;

/// How long past `runtime.timeout` conmon kills a session's container by itself (`--timeout`,
/// #92): the bound on a container, the instance's included, whose `sallyd` was killed outright.
/// Counted from `podman init`. Longer than the supervisor's whole timeout stop, so
/// `session.timeout` comes first (the relation test in `session/supervise.rs`): the waits before
/// the removals, then the stops of a session's containers as if one followed the other, in whole
/// seconds. One value for every session, whichever containers it has.
pub(crate) const BACKSTOP_GRACE: Duration = Duration::from_secs(
    BEFORE_REMOVALS
        .saturating_add(LONGEST_STOP.saturating_mul(SESSION_CONTAINERS))
        .as_secs()
        + 1,
);

/// The `--timeout` of a session's container, in seconds: `runtime.timeout` +
/// [`BACKSTOP_GRACE`]. The manifest's duration has whole-second resolution, so nothing is
/// rounded and the backstop never fires before that.
///
/// # Errors
/// [`ArgvError::Input`] naming `runtime.timeout` when the sum overflows.
fn backstop_secs(timeout: ManifestDuration) -> Result<u64, ArgvError> {
    match timeout.as_secs().checked_add(BACKSTOP_GRACE.as_secs()) {
        Some(s) => Ok(s),
        None => input("runtime.timeout: too long for the conmon backstop"),
    }
}

/// A path as it may appear in a `-v`, `--security-opt` or `--runtime` argument: absolute, UTF-8,
/// and free of `:`, `,` and control characters, which would change the meaning of the argument.
pub(crate) fn path_arg(p: &Path, what: &str) -> Result<String, ArgvError> {
    let Some(s) = p.to_str() else {
        return input(format!("{what}: not valid UTF-8"));
    };
    if !p.is_absolute() {
        return input(format!("{what}: must be an absolute path"));
    }
    if s.chars().any(|c| c == ':' || c == ',' || c.is_control())
        || s.split('/')
            .skip(1)
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return input(format!(
            "{what}: contains ':', ',', a control character, or an empty, . or .. segment"
        ));
    }
    Ok(s.to_owned())
}

/// A `.git` path found by the launch scan, relative to its mount: plain segments only, ending in
/// `.git`, with no `.git` segment before the last (the scanner does not descend into one).
fn git_rel(p: &Path, what: &str) -> Result<String, ArgvError> {
    let bad = || {
        input(format!(
            "{what}: must be a relative path of plain segments ending in .git, with no other \
             .git segment"
        ))
    };
    let Some(s) = p.to_str() else { return bad() };
    let segs: Vec<&str> = s.split('/').collect();
    let Some((last, parents)) = segs.split_last() else {
        return bad();
    };
    let plain = segs
        .iter()
        .all(|seg| !seg.is_empty() && *seg != "." && *seg != "..");
    if s.starts_with('/') || !plain || *last != ".git" || parents.contains(&".git") {
        return bad();
    }
    if s.chars().any(|c| c == ':' || c == ',' || c.is_control()) {
        return bad();
    }
    Ok(s.to_owned())
}

/// The argv being built, and what it asks for (every method that pushes a flag
/// the verifier compares also records it).
struct Argv {
    args: Vec<String>,
    intent: Intent,
    /// The container name (`--name`).
    name: String,
}

impl Argv {
    /// The `create` argv every role starts with: the checked runtime, the empty hooks
    /// directory and mounts file, the container name and label, and the role's confinement.
    /// `kind` is the engine's, the processor in every other role.
    fn begin(
        c: &CommonArgs,
        name: String,
        role: Role,
        kind: EngineKind,
    ) -> Result<Self, ArgvError> {
        let mut a = Self {
            args: Vec::new(),
            intent: Intent {
                kind,
                ..Intent::begin(role, c.ids, c.profiles.clone())
            },
            name: name.clone(),
        };
        a.push([
            "--runtime",
            &path_arg(c.runtime.path(), "runtime")?,
            "--hooks-dir",
            &path_arg(&c.hooks_dir, "hooks directory")?,
            "--default-mounts-file",
            &path_arg(&c.mounts_file, "mounts file")?,
            "create",
            "--rm",
        ]);
        a.push(["--name", &name]);
        // The orphan sweeps remove only this installation's containers.
        a.push([
            "--label",
            &format!("{INSTALLATION_LABEL}={}", c.installation.as_str()),
        ]);
        // AMENDMENTS-01 §6.1: never contact a registry, never inherit host proxies, keep no logs,
        // leave no core dump (`CORE_LIMIT`, RT-FS-27). The descriptor limit (`NOFILE_LIMIT`,
        // RT-AG-09) caps each process's open files, soft and hard; it does not bound descriptors
        // in flight (#271). No POSIX message queue (`MSGQUEUE_LIMIT`, RT-AG-09): its bytes are
        // charged up to the host account's allowance.
        a.push([
            "--pull=never",
            "--http-proxy=false",
            "--log-driver=none",
            "--ulimit",
            &core_ulimit(),
            "--ulimit",
            &nofile_ulimit(),
            "--ulimit",
            &msgqueue_ulimit(),
        ]);
        a.push([
            "--network=none",
            "--no-hosts",
            "--read-only",
            "--read-only-tmpfs=false",
        ]);
        let seccomp = path_arg(&c.profiles.join(role.profile(kind)), "seccomp profile")?;
        a.push(["--cap-drop=ALL", "--security-opt", "no-new-privileges"]);
        a.push(["--security-opt", &format!("seccomp={seccomp}")]);
        a.push(["--security-opt", "label=disable"]);
        a.push([
            "--userns=keep-id",
            "--user",
            &format!("{}:{}", c.ids.uid, c.ids.gid),
        ]);
        // Image-declared volumes are disabled: the image does not add mounts (RT-FS-02) or
        // volumes (RT-SUP-05). Image health checks are disabled too (RT-SUP-05).
        a.push([
            "--workdir",
            WORKDIR,
            "--image-volume=ignore",
            "--no-healthcheck",
        ]);
        Ok(a)
    }

    fn push<const N: usize>(&mut self, items: [&str; N]) {
        self.args.extend(items.iter().map(|s| (*s).to_owned()));
    }

    fn tmpfs(&mut self, bytes: u64, exec: bool) {
        self.intent.tmp = Some((bytes, exec));
        let exec = if exec { "exec" } else { "noexec" };
        self.push([
            "--tmpfs",
            &format!("/tmp:rw,{exec},nosuid,nodev,size={bytes}"),
        ]);
    }

    /// The inference role's socket directory, a tmpfs inside the container ([`SOCKETS_TMPFS`]).
    fn sockets_tmpfs(&mut self) {
        self.intent.sockets_tmpfs = true;
        self.push(["--tmpfs", SOCKETS_TMPFS]);
    }

    fn limits(&mut self, pids: u32, cpus: Cpus, memory: u64) {
        self.intent.pids = Some(pids);
        self.intent.cpu_millis = Some(cpus.millis());
        self.intent.memory = Some(memory);
        // Swap equal to memory: no swap at all, in any role.
        let memory = format!("{memory}b");
        self.push([
            "--pids-limit",
            &pids.to_string(),
            "--cpus",
            &cpus.to_string(),
            "--memory",
            &memory,
            "--memory-swap",
            &memory,
        ]);
    }

    /// RT-AG-16: the conmon backstop of a session's container (#92).
    fn backstop(&mut self, secs: u64) {
        self.intent.timeout = Some(secs);
        self.push(["--timeout", &secs.to_string()]);
    }

    fn hostname(&mut self, name: &str) {
        self.intent.hostname = Some(name.to_owned());
        self.push(["--hostname", name]);
    }

    /// The image and the command after it: the last arguments.
    fn run(&mut self, image: &ImageRef, command: Vec<String>) {
        self.intent.image = image.as_str().to_owned();
        self.intent.command = command;
        self.args.push(image.as_str().to_owned());
        self.args.extend(self.intent.command.iter().cloned());
    }

    fn env(&mut self, name: &str, value: &str) {
        self.intent.env.push((name.to_owned(), value.to_owned()));
        self.push(["--env", &format!("{name}={value}")]);
    }

    /// The harness's task: its variable's name alone, so that its text is in no argv. The one
    /// `create` of this argv is given the value
    /// ([`Podman::create_with`](super::Podman::create_with)).
    fn task(&mut self, task: &Task) {
        self.intent.task = Some(task.clone());
        self.push(["--env", TASK_VAR]);
    }

    /// The graphics card's device, by its own path and never by a name of the driver's tools.
    fn device(&mut self) {
        self.intent.mounts.push(Wanted::Device);
        self.push(["--device", DEVICE]);
    }

    fn bind(&mut self, host: &str, guest: &str, access: &str) {
        self.intent.mounts.push(Wanted::Bind {
            host: host.to_owned(),
            guest: guest.to_owned(),
            rw: access == "rw",
        });
        self.push(["-v", &format!("{host}:{guest}:{access},nosuid,nodev,bind")]);
    }

    /// Podman refuses other options next to `O` (probed on 4.9.3), so an overlay carries no
    /// `nosuid,nodev`; `no-new-privileges`, `--cap-drop=ALL` and the seccomp profile (no
    /// `mknod`) are what keep set-id files and device nodes inert there.
    fn overlay(&mut self, host: &str, guest: &str, dirs: &OverlayDirs) -> Result<(), ArgvError> {
        let upper = path_arg(&dirs.upper, "overlay upper directory")?;
        let work = path_arg(&dirs.work, "overlay work directory")?;
        self.push([
            "-v",
            &format!("{host}:{guest}:O,upperdir={upper},workdir={work}"),
        ]);
        self.intent.mounts.push(Wanted::Overlay {
            host: host.to_owned(),
            guest: guest.to_owned(),
            upper,
            work,
        });
        Ok(())
    }

    /// The checked argv, and its mount-link probe's (RT-FS-02): the same argv with no
    /// bind, overlay or device, without a harness's task and with the probe's name, checked under
    /// [`Allowed::probe`].
    fn finish(self, allowed: &Allowed) -> Result<Built, ArgvError> {
        check_argv(&self.args, allowed)?;
        let name = probe_name(&self.name, self.intent.role)
            .ok_or_else(|| ArgvError::Forbidden(format!("{} has no probe name", self.name)))?;
        let argv = probe_argv(&self.args, &name, &self.intent.image);
        check_argv(&argv, &allowed.probe())?;
        Ok(Built {
            argv: self.args,
            intent: self.intent,
            probe: Probe { name, argv },
        })
    }
}

/// The parts of [`Allowed`] every role shares.
fn allowed(
    c: &CommonArgs,
    role: Role,
    network: NetworkMode,
    sources: Vec<Source>,
    scratch: Option<&Path>,
    timeout: u64,
) -> Allowed {
    Allowed {
        timeout: Some(timeout),
        engine: None,
        role,
        network,
        runtime: c.runtime.path().to_owned(),
        hooks_dir: c.hooks_dir.clone(),
        mounts_file: c.mounts_file.clone(),
        ids: c.ids,
        profiles: c.profiles.clone(),
        sources,
        scratch: scratch.map(Path::to_owned),
        installation: c.installation.clone(),
        probe: false,
    }
}

fn source(path: &Path, guest: &str, grant: Grant) -> Source {
    Source {
        path: path.to_owned(),
        guest: guest.to_owned(),
        grant,
    }
}

/// The workspace container: the manifest's mounts, the egress socket in proxy mode, and the
/// toolchain image; it idles until the broker execs into it (AMENDMENTS-01 §2).
///
/// `scan` is the launch scan of the manifest's mounts (AMENDMENTS-02 B2(a)), which holds one git
/// scan per `rw` mount, empty if it found nothing: every `.git` directory becomes an overlay over
/// session scratch,
/// every `.git` file a read-only bind, and every directory between the mount root and either is
/// bound onto itself so it cannot be renamed away from under its shield (EBUSY).
///
/// `default_image` is the bundled workspace image, used when the manifest names none; `None`
/// when `images.lock` names none.
///
/// # Errors
/// [`ArgvError::Input`] for a malformed input, or for no image at all; [`ArgvError::Forbidden`]
/// if the result fails [`check_argv`] (a bug).
pub fn workspace_argv(
    c: &CommonArgs,
    paths: &SessionPaths,
    v: &ValidatedManifest,
    scan: &LaunchScan,
    default_image: Option<&ImageRef>,
) -> Result<Vec<String>, ArgvError> {
    workspace_build(c, paths, v, scan, default_image).map(|b| b.argv)
}

/// [`workspace_argv`] and its [`Intent`], for the OCI config verifier (Task 14).
///
/// # Errors
/// As [`workspace_argv`].
pub fn workspace_build(
    c: &CommonArgs,
    paths: &SessionPaths,
    v: &ValidatedManifest,
    scan: &LaunchScan,
    default_image: Option<&ImageRef>,
) -> Result<Built, ArgvError> {
    let m = v.manifest();
    if !scan.is_for(v) {
        return input("the launch scan belongs to another manifest");
    }
    let scans = scans_by_mount(v, scan.git())?;
    let name = format!("sp-ws-{}", paths.id().as_str());
    let mut a = Argv::begin(c, name, Role::Workspace, EngineKind::Processor)?;
    a.tmpfs(m.runtime.tmp_size.bytes(), m.runtime.tmp_exec);
    a.limits(m.runtime.pids, m.runtime.cpus, m.runtime.memory.bytes());
    a.push(["--init", "--env-host=false"]);
    let backstop = backstop_secs(m.runtime.timeout)?;
    a.backstop(backstop);
    a.hostname("sandbox");
    workspace_env(&mut a, v);
    let mut sources = workspace_mounts(&mut a, paths, v, &scans)?;
    let sockets = paths.workspace_sockets();
    a.bind(
        &path_arg(&sockets, "workspace socket directory")?,
        SOCKETS_GUEST,
        "ro",
    );
    sources.push(source(&sockets, SOCKETS_GUEST, Grant::Ro));
    let image = match (&m.runtime.image, default_image) {
        (Some(i), _) => ImageRef::parse(i).map_err(|e| field_err("runtime.image", e))?,
        (None, Some(d)) => d.clone(),
        (None, None) => {
            return input(
                "runtime.image: no bundled workspace image is installed; the manifest must \
                 name a digest-pinned image",
            );
        }
    };
    let network = m.network.mode;
    a.run(&image, relay_command(Role::Workspace, network));
    a.finish(&allowed(
        c,
        Role::Workspace,
        network,
        sources,
        Some(paths.data_root()),
        backstop,
    ))
}

fn field_err(field: &str, e: ArgvError) -> ArgvError {
    match e {
        ArgvError::Input(msg) => ArgvError::Input(format!("{field}: {msg}")),
        other => other,
    }
}

/// Proxy variables (proxy mode), CA bundle variables (proxy mode with secrets), and the
/// placeholder for every `expose_env` name.
fn workspace_env(a: &mut Argv, v: &ValidatedManifest) {
    let m = v.manifest();
    if m.network.mode == NetworkMode::Proxy {
        for var in PROXY_VARS {
            a.env(var, PROXY_URL);
        }
        a.env("NO_PROXY", "");
        a.env("no_proxy", "");
    }
    // The same condition under which the launcher writes the two files.
    if crate::egress::ca::wanted(m) {
        for var in CA_BUNDLE_VARS {
            a.env(var, CA_BUNDLE);
        }
        a.env("NODE_EXTRA_CA_CERTS", SESSION_CA);
    }
    let exposed: BTreeSet<&str> = m
        .secrets
        .iter()
        .filter_map(|s| s.expose_env.as_deref())
        .collect();
    for name in exposed {
        a.env(name, PLACEHOLDER);
    }
}

/// Emits every manifest mount and returns the sources the checker may accept.
fn workspace_mounts(
    a: &mut Argv,
    paths: &SessionPaths,
    v: &ValidatedManifest,
    scans: &BTreeMap<usize, &GitScan>,
) -> Result<Vec<Source>, ArgvError> {
    let mut sources = Vec::new();
    let mut overlays = 0usize;
    for (i, mt) in v.mounts().iter().enumerate() {
        let host = path_arg(&mt.host, &format!("filesystem.mounts[{i}].host"))?;
        let guest = path_arg(
            Path::new(&mt.guest),
            &format!("filesystem.mounts[{i}].guest"),
        )?;
        let grant = match mt.mode {
            MountMode::Ro | MountMode::Brokered => {
                a.bind(&host, &guest, "ro");
                Grant::Ro
            }
            MountMode::Staged => {
                a.overlay(&host, &guest, &paths.stage(i))?;
                Grant::Overlay
            }
            MountMode::Rw => {
                a.bind(&host, &guest, "rw");
                let scan = scans.get(&i).ok_or_else(|| {
                    ArgvError::Input(format!("filesystem.mounts[{i}]: rw mount has no git scan"))
                })?;
                git_shields(a, paths, (&host, &guest), scan, &mut overlays)?;
                Grant::Rw
            }
        };
        sources.push(source(&mt.host, &guest, grant));
    }
    Ok(sources)
}

/// AMENDMENTS-02 B2(a) inside one `rw` mount: pin the parents, overlay `.git` directories, bind
/// `.git` files read-only.
fn git_shields(
    a: &mut Argv,
    paths: &SessionPaths,
    (host, guest): (&str, &str),
    scan: &GitScan,
    overlays: &mut usize,
) -> Result<(), ArgvError> {
    let at = |kind: &str, j: usize| {
        format!(
            "git scan of filesystem.mounts[{}].{kind}[{j}]",
            scan.mount()
        )
    };
    let dirs = scan
        .dirs()
        .iter()
        .enumerate()
        .map(|(j, d)| git_rel(d, &at("dirs", j)))
        .collect::<Result<Vec<_>, _>>()?;
    let files = scan
        .files()
        .iter()
        .enumerate()
        .map(|(j, f)| git_rel(f, &at("files", j)))
        .collect::<Result<Vec<_>, _>>()?;
    let parents: BTreeSet<&str> = dirs
        .iter()
        .chain(&files)
        .flat_map(|rel| {
            rel.match_indices('/')
                .map(move |(k, _)| rel.get(..k).unwrap_or(rel))
        })
        .collect();
    for p in parents {
        a.bind(&format!("{host}/{p}"), &format!("{guest}/{p}"), "rw");
    }
    for rel in &dirs {
        a.overlay(
            &format!("{host}/{rel}"),
            &format!("{guest}/{rel}"),
            &paths.git_overlay(*overlays),
        )?;
        *overlays += 1;
    }
    for rel in &files {
        a.bind(&format!("{host}/{rel}"), &format!("{guest}/{rel}"), "ro");
    }
    Ok(())
}

/// Checks the git scans: each names an existing `rw` mount, once, with unique `.git` paths.
fn scans_by_mount<'a>(
    v: &ValidatedManifest,
    git: &'a [GitScan],
) -> Result<BTreeMap<usize, &'a GitScan>, ArgvError> {
    let mut out = BTreeMap::new();
    for scan in git {
        let at = format!("git scan of filesystem.mounts[{}]", scan.mount());
        match v.mounts().get(scan.mount()) {
            Some(mt) if mt.mode == MountMode::Rw => {}
            Some(_) => return input(format!("{at}: git scans apply only to rw mounts")),
            None => return input(format!("{at}: no such mount")),
        }
        if out.insert(scan.mount(), scan).is_some() {
            return input(format!("{at}: listed twice"));
        }
        let mut seen = BTreeSet::new();
        if !scan
            .dirs()
            .iter()
            .chain(scan.files())
            .all(|p| seen.insert(p))
        {
            return input(format!("{at}: a .git path is listed twice"));
        }
    }
    Ok(out)
}

/// The harness container: no mounts, no egress, no GPU; only its own socket directory with
/// `llm.sock`, `agent.sock` and `out.sock`, read-only (it only connects; RT-AG-11), and its `task`
/// by name. Resources are fixed in v1 (AMENDMENTS-01 §2).
///
/// # Errors
/// As [`workspace_argv`].
pub fn harness_argv(
    c: &CommonArgs,
    paths: &SessionPaths,
    v: &ValidatedManifest,
    default_image: &ImageRef,
    task: &Task,
) -> Result<Vec<String>, ArgvError> {
    harness_build(c, paths, v, default_image, task).map(|b| b.argv)
}

/// [`harness_argv`] and its [`Intent`], for the OCI config verifier (Task 14).
///
/// # Errors
/// As [`workspace_argv`].
pub fn harness_build(
    c: &CommonArgs,
    paths: &SessionPaths,
    v: &ValidatedManifest,
    default_image: &ImageRef,
    task: &Task,
) -> Result<Built, ArgvError> {
    let name = format!("sp-h-{}", paths.id().as_str());
    let mut a = Argv::begin(c, name, Role::Harness, EngineKind::Processor)?;
    a.tmpfs(SMALL_TMP, false);
    a.limits(
        HARNESS_PIDS,
        Cpus::from_millis(HARNESS_CPU_MILLIS),
        HARNESS_MEMORY,
    );
    a.push(["--init", "--env-host=false"]);
    let backstop = backstop_secs(v.manifest().runtime.timeout)?;
    a.backstop(backstop);
    a.hostname("sandbox");
    a.env("OPENAI_BASE_URL", OPENAI_BASE_URL);
    a.env("OPENAI_API_KEY", HARNESS_API_KEY);
    a.task(task);
    let sockets = paths.harness_sockets();
    a.bind(
        &path_arg(&sockets, "harness socket directory")?,
        SOCKETS_GUEST,
        "ro",
    );
    let image = match &v.manifest().harness {
        Some(h) => ImageRef::parse(&h.image).map_err(|e| field_err("harness.image", e))?,
        None => default_image.clone(),
    };
    let network = v.manifest().network.mode;
    a.run(&image, relay_command(Role::Harness, network));
    a.finish(&allowed(
        c,
        Role::Harness,
        network,
        vec![source(&sockets, SOCKETS_GUEST, Grant::Ro)],
        None,
        backstop,
    ))
}

/// The inference container (ARCHITECTURE §3.2, AMENDMENTS-01 §6.2): one read-only model file,
/// its socket directory (a tmpfs of its own, where `llama-server` creates the socket), this
/// launch's limits, and the engine's fixed command ([`engine_command`]). For the graphics card the
/// device and the driver's five files besides, each file read-only at its own path.
///
/// # Errors
/// As [`workspace_argv`]; [`ArgvError::Forbidden`] for memory above three quarters of the host's,
/// for an empty context, and for a card whose files are not the five.
pub fn inference_argv(c: &CommonArgs, s: &InferenceSpec) -> Result<Vec<String>, ArgvError> {
    inference_build(c, s).map(|b| b.argv)
}

/// [`inference_argv`] and its [`Intent`], for the OCI config verifier (Task 14).
///
/// # Errors
/// As [`inference_argv`].
pub fn inference_build(c: &CommonArgs, s: &InferenceSpec) -> Result<Built, ArgvError> {
    let kind = s.engine.kind();
    let name = format!("sp-infer-{}", s.session.as_str());
    let mut a = Argv::begin(c, name, Role::Inference, kind)?;
    a.tmpfs(SMALL_TMP, false);
    a.sockets_tmpfs();
    a.limits(INFERENCE_PIDS, s.cpus, s.memory.bytes());
    a.push(["--init", "--env-host=false"]);
    let backstop = backstop_secs(s.timeout)?;
    a.backstop(backstop);
    let mut sources = vec![source(s.model.path(), MODEL_GUEST, Grant::Ro)];
    match &s.engine {
        Engine::Processor => {}
        Engine::Card(card) => {
            a.device();
            for file in &card.files {
                let path = path_arg(&file.path, "driver file")?;
                a.bind(&path, &path, "ro");
                sources.push(source(&file.path, &path, Grant::Ro));
            }
        }
    }
    a.bind(&path_arg(s.model.path(), "model file")?, MODEL_GUEST, "ro");
    a.run(&s.image, engine_command(kind, s.context, s.cpus));
    a.finish(&Allowed {
        engine: Some(EnginePolicy {
            kind,
            memory: s.memory.bytes(),
            host_memory: s.host_memory.bytes(),
            pids: INFERENCE_PIDS,
            cpus: s.cpus,
            context: s.context,
        }),
        ..allowed(
            c,
            Role::Inference,
            NetworkMode::None,
            sources,
            None,
            backstop,
        )
    })
}

#[cfg(test)]
#[path = "argv_tests.rs"]
mod tests;
