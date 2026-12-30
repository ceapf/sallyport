//! The argv gate (CONTRIBUTING.md hard rules; THREAT_MODEL SI-1, SI-2, SI-11). An **allowlist**
//! per role: every podman option must be one that role's builder emits, with a value of the exact
//! expected shape, at most once unless it is a mount or an environment variable
//! (`--security-opt` and `--ulimit`: at most once per kind); every hardening option must be
//! present, `--ulimit` as exactly the core limit (RT-FS-27), the descriptor limit and the
//! message-queue limit (RT-AG-09); every `-v` source must be a declared [`Source`] with a grant
//! that covers the requested access; overlay scratch must lie
//! in the session's scratch directory; the image must be digest-pinned; the command after the
//! image must be the role's fixed command, the engine's included; every container carries exactly
//! the conmon backstop `--timeout` its policy names (#92, RT-AG-16); an inference container
//! carries exactly the memory, CPU and process limits its policy names, the memory at most three
//! quarters of the host's; and no container gets a device but the engine on the graphics card,
//! whose own rules are in `check_card.rs`. An unforeseen flag fails closed
//! instead of slipping past a denylist. The red-team harness also
//! greps argv for the forbidden flags; this is the same rule enforced in-process before launch
//! (RT-SUP-01: each forbidden flag spliced into a builder's argv is refused).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use sally_core::manifest::{Cpus, NetworkMode};

use super::argv::{
    BACKSTOP_GRACE, CA_BUNDLE, CA_BUNDLE_VARS, HARNESS_API_KEY, OPENAI_BASE_URL, PLACEHOLDER,
    PROXY_URL, PROXY_VARS, SESSION_CA, SOCKETS_TMPFS, entry_command,
};
use super::budget::{HOST_SHARE_PERCENT, within_host_share};
use super::check_card;
use super::engine::{EngineKind, engine_command};
use super::mount_probe::probe_prefix;
use super::task::TASK_VAR;
use super::types::{
    ArgvError, INSTALLATION_LABEL, ImageRef, Installation, Role, UserIds, WORKDIR, core_ulimit,
    msgqueue_ulimit, nofile_ulimit,
};

/// Options written `--flag value`, as two tokens; `--flag=value` is refused, so the argv has one
/// spelling and does not depend on how podman parses either form.
const SPACE_FLAGS: [&str; 16] = [
    "--device",
    "--timeout",
    "--workdir",
    "--name",
    "--label",
    "--ulimit",
    "--tmpfs",
    "--security-opt",
    "--user",
    "--pids-limit",
    "--cpus",
    "--memory",
    "--memory-swap",
    "--hostname",
    "--env",
    "-v",
];
/// Options written `--flag=value`, as one token; the two-token form is refused.
const EQ_FLAGS: [&str; 9] = [
    "--image-volume",
    "--pull",
    "--http-proxy",
    "--log-driver",
    "--network",
    "--read-only-tmpfs",
    "--cap-drop",
    "--userns",
    "--env-host",
];
/// Options that take no value.
const BARE_FLAGS: [&str; 5] = [
    "--rm",
    "--no-hosts",
    "--read-only",
    "--init",
    "--no-healthcheck",
];
/// Options that may appear more than once (with distinct values). `--security-opt` and `--ulimit`
/// repeat too, once per kind: `Seen::note` counts them before this list is read. `--tmpfs`
/// repeats once per target, and [`require`] counts it per role.
const REPEATABLE: [&str; 3] = ["-v", "--env", "--tmpfs"];
/// Options every role must carry exactly once (`--security-opt` and `--ulimit` are counted per
/// kind in [`require`]). `--image-volume` and `--no-healthcheck` keep image metadata from acting
/// on the host (RT-SUP-05).
/// `--tmpfs` is counted per role in [`require`] instead.
const REQUIRED: [&str; 22] = [
    "--rm",
    "--workdir",
    "--image-volume",
    "--no-healthcheck",
    "--name",
    "--label",
    "--pull",
    "--http-proxy",
    "--log-driver",
    "--network",
    "--no-hosts",
    "--read-only",
    "--read-only-tmpfs",
    "--cap-drop",
    "--userns",
    "--user",
    "--init",
    "--env-host",
    "--pids-limit",
    "--cpus",
    "--memory",
    "--timeout",
];

/// What a host path may be mounted as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// A read-only bind of exactly this path.
    Ro,
    /// A read-write bind of exactly this path; binds and overlays of paths strictly inside it,
    /// at the matching guest path, are also allowed (the `.git` shields of AMENDMENTS-02 B2(a):
    /// they only ever narrow what the `rw` bind already grants).
    Rw,
    /// An overlay of exactly this path (a `staged` mount).
    Overlay,
}

/// A host path a role's argv may use as a `-v` source, and where it must appear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Absolute host path.
    pub path: PathBuf,
    /// Absolute guest path it is mounted at; a path inside an [`Grant::Rw`] source appears at
    /// the same relative path under this.
    pub guest: String,
    /// What it may be mounted as.
    pub grant: Grant,
}

/// Everything [`check_argv`] holds an argv to.
#[derive(Debug, Clone)]
pub struct Allowed {
    /// The role the argv is for.
    pub role: Role,
    /// The validated manifest's network mode: it decides the workspace's entry command (a
    /// proxy listener only in proxy mode). Inference's argv is built with
    /// [`NetworkMode::None`] and its command is checked on its own.
    pub network: NetworkMode,
    /// The checked OCI runtime (`--runtime`, AMENDMENTS-02 B5).
    pub runtime: PathBuf,
    /// Sallyport's empty OCI hooks directory (`--hooks-dir`, #11).
    pub hooks_dir: PathBuf,
    /// Sallyport's empty mounts file (`--default-mounts-file`).
    pub mounts_file: PathBuf,
    /// The host user (`--user <uid>:<gid>`).
    pub ids: UserIds,
    /// The seccomp profile directory; the profile must be the one of the role and the engine's
    /// kind in it ([`Role::profile`]).
    pub profiles: PathBuf,
    /// The permitted `-v` sources.
    pub sources: Vec<Source>,
    /// Where overlay upper and work directories may live; `None` forbids overlays.
    pub scratch: Option<PathBuf>,
    /// The one `--label` allowed: [`INSTALLATION_LABEL`]`=<this id>`.
    pub installation: Installation,
    /// The one `--timeout` allowed, in seconds: the conmon backstop of a session's container
    /// (#92), longer than [`BACKSTOP_GRACE`] (podman reads 0 as no timeout). A policy without
    /// one is refused, whatever its role.
    pub timeout: Option<u64>,
    /// What the engine may use: `Some` exactly for inference.
    pub engine: Option<EnginePolicy>,
    /// The argv is a mount-link probe's (RT-FS-02): its name has the role's probe prefix,
    /// and it may carry no `-v` source and no overlay scratch.
    pub probe: bool,
}

/// The limits of one inference launch. Its argv carries exactly these values, and its command is
/// the engine's fixed one for this context and this CPU limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnginePolicy {
    /// What the engine computes on: its seccomp profile and its command follow from it, and the
    /// card's has the device and the driver's files.
    pub kind: EngineKind,
    /// `--memory`, in bytes: at most three quarters of `host_memory`.
    pub memory: u64,
    /// The host's total memory, in bytes.
    pub host_memory: u64,
    /// `--pids-limit`.
    pub pids: u32,
    /// `--cpus`; the engine's threads follow from it.
    pub cpus: Cpus,
    /// The context `memory` was computed for, at least 1.
    pub context: u32,
}

impl Allowed {
    /// The policy of this argv's mount-link probe: the same, with no source, no scratch and the
    /// probe's name rule. The probe's command is the real container's (`probe_argv` keeps the
    /// tail from the image on), so the same role and network mode hold it to the same relay
    /// command, token for token.
    #[must_use]
    pub fn probe(&self) -> Self {
        Self {
            sources: Vec::new(),
            scratch: None,
            probe: true,
            ..self.clone()
        }
    }
}

pub(super) fn forbid<T>(msg: impl Into<String>) -> Result<T, ArgvError> {
    Err(ArgvError::Forbidden(msg.into()))
}

/// Checks a podman argv (the arguments after the program name) against `allowed`.
///
/// # Errors
/// [`ArgvError::Forbidden`] naming the first offending option.
pub fn check_argv(args: &[String], allowed: &Allowed) -> Result<(), ArgvError> {
    check_allowed(allowed)?;
    check_globals(args, allowed)?;
    let (options, image_at) = split_options(args)?;
    let mut seen = Seen::default();
    for (flag, value) in &options {
        seen.note(flag, value.as_deref())?;
        check_option(flag, value.as_deref(), allowed, &mut seen)?;
    }
    require(&seen, allowed.role)?;
    let mounted = |guest: &str| seen.dests.contains(guest);
    check_card::require_the_card(allowed, seen.count("--device"), mounted)?;
    // RT-SUP-01: silently dropped by podman if it has none, so its name is held here and its
    // value by the OCI config verifier (RT-SUP-04).
    if allowed.role == Role::Harness && !allowed.probe && !seen.env.contains(TASK_VAR) {
        return forbid(format!("--env {TASK_VAR} is required"));
    }
    check_tail(args.get(image_at..).unwrap_or_default(), allowed)
}

/// Number of tokens before the first `create` option:
/// `--runtime <p> --hooks-dir <d> --default-mounts-file <f> create`.
const GLOBALS: usize = 7;

/// The global options are exactly the checked runtime, Sallyport's hooks directory and mounts
/// file, and the verb is `create` (the launcher inspects the container before it starts it).
fn check_globals(args: &[String], a: &Allowed) -> Result<(), ArgvError> {
    let is = |tok: &String, p: &Path| Path::new(tok) == p;
    match args {
        [f1, runtime, f2, hooks, f3, mounts, verb, ..]
            if f1 == "--runtime"
                && is(runtime, &a.runtime)
                && f2 == "--hooks-dir"
                && is(hooks, &a.hooks_dir)
                && f3 == "--default-mounts-file"
                && is(mounts, &a.mounts_file)
                && verb == "create" =>
        {
            Ok(())
        }
        _ => forbid(
            "argv must start with --runtime <checked runtime> --hooks-dir <sallyport hooks dir> \
             --default-mounts-file <sallyport mounts file> create",
        ),
    }
}

/// The limits an inference policy may name at all.
fn check_engine(e: &EnginePolicy) -> Result<(), ArgvError> {
    for (flag, none) in [
        ("--memory", e.memory == 0),
        ("--pids-limit", e.pids == 0),
        ("--cpus", e.cpus.millis() == 0),
    ] {
        if none {
            return forbid(format!(
                "an engine's {flag} must be above 0 (podman reads 0 as no limit)"
            ));
        }
    }
    if !within_host_share(e.memory.into(), e.host_memory) {
        return forbid(format!(
            "--memory {}b is more than {HOST_SHARE_PERCENT}% of the host's {} bytes",
            e.memory, e.host_memory
        ));
    }
    // The engine reads 0 as the model's own context, whatever its size.
    if e.context == 0 {
        return forbid("an engine's context must be at least 1");
    }
    Ok(())
}

fn check_allowed(a: &Allowed) -> Result<(), ArgvError> {
    // RT-AG-16 (#92): a session's container always has a backstop past the grace.
    match a.timeout {
        None => return forbid("a policy must name its --timeout"),
        Some(t) if t <= BACKSTOP_GRACE.as_secs() => {
            return forbid(format!(
                "--timeout {t} is not longer than the {} s backstop grace",
                BACKSTOP_GRACE.as_secs()
            ));
        }
        Some(_) => {}
    }
    match (a.role, &a.engine) {
        (Role::Inference, None) => {
            return forbid("an inference policy must name its engine's limits");
        }
        (Role::Inference, Some(e)) => check_engine(e)?,
        (Role::Workspace | Role::Harness, None) => {}
        (Role::Workspace | Role::Harness, Some(_)) => {
            return forbid("only an inference policy names an engine's limits");
        }
    }
    if a.probe && (!a.sources.is_empty() || a.scratch.is_some()) {
        return forbid("a probe policy must name no source and no scratch");
    }
    check_card::check_policy(a)?;
    let paths = a.sources.iter().map(|s| s.path.as_path());
    let guests = a.sources.iter().map(|s| Path::new(&s.guest));
    let all = paths.chain(guests).chain(a.scratch.as_deref()).chain([
        a.profiles.as_path(),
        a.runtime.as_path(),
        a.hooks_dir.as_path(),
        a.mounts_file.as_path(),
    ]);
    for p in all {
        // `/` as a source, scratch or profile directory would make every host path "inside" it.
        if !p.to_str().is_some_and(|s| abs_clean(s) && s != "/") {
            return forbid(format!(
                "allowed path {} must be absolute and not /",
                p.display()
            ));
        }
    }
    Ok(())
}

type Options = Vec<(String, Option<String>)>;

/// Splits the options (after the globals and the verb) from the image and command. Each option
/// must use its one spelling: [`SPACE_FLAGS`] as two tokens, [`EQ_FLAGS`] as `--flag=value`,
/// [`BARE_FLAGS`] alone; anything else is refused in [`check_option`].
fn split_options(args: &[String]) -> Result<(Options, usize), ArgvError> {
    let mut out = Vec::new();
    let mut i = GLOBALS;
    loop {
        let Some(tok) = args.get(i) else {
            return forbid("no image");
        };
        if !tok.starts_with('-') {
            return Ok((out, i));
        }
        let (flag, value) = if SPACE_FLAGS.contains(&tok.as_str()) {
            i += 1;
            let Some(v) = args.get(i) else {
                return forbid(format!("{tok} has no value"));
            };
            (tok.clone(), Some(v.clone()))
        } else if let Some((f, v)) = tok.split_once('=') {
            if !EQ_FLAGS.contains(&f) {
                return forbid(format!("{f} must not be written as {f}=…"));
            }
            (f.to_owned(), Some(v.to_owned()))
        } else if BARE_FLAGS.contains(&tok.as_str()) {
            (tok.clone(), None)
        } else if EQ_FLAGS.contains(&tok.as_str()) {
            return forbid(format!("{tok} must be written as {tok}=<value>"));
        } else {
            return forbid(format!("podman option {tok} is not allowed here"));
        };
        out.push((flag, value));
        i += 1;
    }
}

/// What has been seen so far: option counts, mount destinations, env names.
#[derive(Default)]
struct Seen {
    flags: Vec<String>,
    security: HashSet<String>,
    /// The `--ulimit` kinds so far (`core`, `nofile`, `msgqueue`): each at most once.
    ulimit: HashSet<String>,
    dests: HashSet<String>,
    /// The `--tmpfs` targets so far: each at most once.
    tmpfs: HashSet<String>,
    env: HashSet<String>,
    /// Overlay upper and work directories so far: no two may be equal or nested.
    scratch: Vec<PathBuf>,
    /// The values of `--memory` and `--memory-swap`, compared in [`require`].
    memory: Option<String>,
    swap: Option<String>,
}

impl Seen {
    fn note(&mut self, flag: &str, value: Option<&str>) -> Result<(), ArgvError> {
        let per_kind = match flag {
            "--security-opt" => Some(&mut self.security),
            "--ulimit" => Some(&mut self.ulimit),
            _ => None,
        };
        if let Some(kinds) = per_kind {
            let key = value.unwrap_or_default();
            let kind = key.split_once('=').map_or(key, |(k, _)| k);
            if !kinds.insert(kind.to_owned()) {
                return forbid(format!("{flag} {kind} appears twice"));
            }
        } else if !REPEATABLE.contains(&flag) && self.count(flag) > 0 {
            return forbid(format!("{flag} appears twice"));
        }
        self.flags.push(flag.to_owned());
        Ok(())
    }

    fn count(&self, flag: &str) -> usize {
        self.flags.iter().filter(|f| *f == flag).count()
    }
}

fn check_option(
    flag: &str,
    value: Option<&str>,
    a: &Allowed,
    seen: &mut Seen,
) -> Result<(), ArgvError> {
    let fixed = |want: &str| match value {
        Some(v) if v == want => Ok(()),
        _ => forbid(format!("{flag} must be {want}")),
    };
    let ok = |cond: bool| {
        if cond {
            Ok(())
        } else {
            forbid(format!(
                "{flag} {} is not allowed here",
                value.unwrap_or("")
            ))
        }
    };
    match (flag, value) {
        ("--rm" | "--no-hosts" | "--read-only" | "--init" | "--no-healthcheck", None) => Ok(()),
        ("--pull", _) => fixed("never"),
        ("--http-proxy" | "--read-only-tmpfs" | "--env-host", _) => fixed("false"),
        ("--log-driver" | "--network", _) => fixed("none"),
        ("--cap-drop", _) => fixed("ALL"),
        ("--userns", _) => fixed("keep-id"),
        // No core dump (RT-FS-27); the descriptor limit; no message queue (RT-AG-09). Each kind
        // once, in `note`.
        ("--ulimit", Some(v)) => {
            ok(v == core_ulimit() || v == nofile_ulimit() || v == msgqueue_ulimit())
        }
        ("--hostname", _) if a.role != Role::Inference => fixed("sandbox"),
        ("--user", _) => fixed(&format!("{}:{}", a.ids.uid, a.ids.gid)),
        ("--workdir", _) => fixed(WORKDIR),
        ("--image-volume", _) => fixed("ignore"),
        ("--security-opt", Some(v)) => security_opt(v, a),
        ("--name", Some(v)) => ok(name_ok(v, a.role, a.probe)),
        ("--label", _) => fixed(&format!("{INSTALLATION_LABEL}={}", a.installation.as_str())),
        // RT-AG-16: exactly the policy's value, in canonical digits; none without one.
        ("--timeout", _) => match a.timeout {
            Some(t) => fixed(&t.to_string()),
            None => forbid("podman option --timeout is not allowed here"),
        },
        ("--pids-limit" | "--cpus" | "--memory", Some(v)) => {
            if flag == "--memory" {
                seen.memory = Some(v.to_owned());
            }
            match &a.engine {
                Some(e) => fixed(&engine_limit(flag, e)),
                None => ok(limit_ok(flag, v)),
            }
        }
        ("--memory-swap", Some(v)) => {
            seen.swap = Some(v.to_owned());
            Ok(())
        }
        ("--tmpfs", Some(v)) => {
            let target = v.split_once(':').map_or(v, |(t, _)| t);
            if !seen.tmpfs.insert(target.to_owned()) {
                return forbid(format!("--tmpfs {target} appears twice"));
            }
            ok(tmpfs_ok(v, a.role))
        }
        ("--env", Some(v)) => env(v, a, seen),
        ("-v", Some(v)) => volume(v, a, seen),
        ("--device", Some(v)) => check_card::check_device(v, a),
        _ => forbid(format!("podman option {flag} is not allowed here")),
    }
}

/// The container name prefix of a role (`sp-ws-`, `sp-h-`, `sp-infer-`); the id follows.
#[must_use]
pub(crate) const fn container_prefix(role: Role) -> &'static str {
    match role {
        Role::Workspace => "sp-ws-",
        Role::Harness => "sp-h-",
        Role::Inference => "sp-infer-",
    }
}

/// `v` is the role's container name, or its mount-link probe's when `probe` is set: the prefix,
/// then a plain id.
fn name_ok(v: &str, role: Role, probe: bool) -> bool {
    let prefix = if probe {
        probe_prefix(role)
    } else {
        container_prefix(role)
    };
    v.strip_prefix(prefix).is_some_and(|id| {
        id.bytes().next().is_some_and(|b| b != b'-')
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// The one value of the limit `flag` (`--pids-limit`, `--cpus`, else `--memory`) in the argv of
/// an engine under `e`: its launch's own.
fn engine_limit(flag: &str, e: &EnginePolicy) -> String {
    match flag {
        "--pids-limit" => e.pids.to_string(),
        "--cpus" => e.cpus.to_string(),
        _ => format!("{}b", e.memory),
    }
}

/// Whether `v` is a limit at all for `flag`, as for [`engine_limit`]: well-formed and above 0.
fn limit_ok(flag: &str, v: &str) -> bool {
    match flag {
        "--pids-limit" => positive(v),
        "--cpus" => cpus_ok(v),
        _ => v.strip_suffix('b').is_some_and(positive),
    }
}

fn positive(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && v.bytes().any(|b| b != b'0')
}

fn cpus_ok(v: &str) -> bool {
    let (int, frac) = v.split_once('.').unwrap_or((v, "0"));
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    digits(int) && digits(frac) && v.bytes().any(|b| b.is_ascii_digit() && b != b'0')
}

/// Exactly `/tmp:rw,{exec|noexec},nosuid,nodev,size=<bytes>`, or, in the inference role only,
/// exactly [`SOCKETS_TMPFS`] (RT-FS-26). Each target at most once ([`Seen::tmpfs`]).
fn tmpfs_ok(v: &str, role: Role) -> bool {
    if v == SOCKETS_TMPFS {
        return role == Role::Inference;
    }
    let Some(opts) = v.strip_prefix("/tmp:") else {
        return false;
    };
    match opts.split(',').collect::<Vec<_>>().as_slice() {
        ["rw", exec, "nosuid", "nodev", size] => {
            matches!(*exec, "exec" | "noexec") && size.strip_prefix("size=").is_some_and(positive)
        }
        _ => false,
    }
}

fn security_opt(v: &str, a: &Allowed) -> Result<(), ArgvError> {
    // A policy without an engine is no inference policy (`check_allowed`), and the kind says
    // nothing in the other roles.
    let kind = a.engine.as_ref().map_or(EngineKind::Processor, |e| e.kind);
    let profile = a.profiles.join(a.role.profile(kind));
    let seccomp = v
        .strip_prefix("seccomp=")
        .is_some_and(|p| Path::new(p) == profile);
    if v == "no-new-privileges" || v == "label=disable" || seccomp {
        Ok(())
    } else {
        forbid(format!("--security-opt {v} is not allowed"))
    }
}

/// Each role's variables, as exact name/value pairs; the workspace may also carry token-style
/// names set to the public placeholder (`secrets[].expose_env`, validated by the manifest).
///
/// One variable is named alone, the harness's task ([`TASK_VAR`]): podman takes its value from its
/// own environment. Any other name alone would copy podman's own variable in, and a task with its
/// value would show it in the process list; both are refused, and so is a task for a probe
/// (RT-SUP-01).
fn env(v: &str, a: &Allowed, seen: &mut Seen) -> Result<(), ArgvError> {
    let role = a.role;
    let Some((name, value)) = v.split_once('=') else {
        if v != TASK_VAR || role != Role::Harness || a.probe {
            return forbid(format!("--env {v} is not NAME=value"));
        }
        if !seen.env.insert(v.to_owned()) {
            return forbid(format!("--env {v} appears twice"));
        }
        return Ok(());
    };
    if !seen.env.insert(name.to_owned()) {
        return forbid(format!("--env {name} appears twice"));
    }
    let ok = match role {
        Role::Workspace => workspace_env(name, value),
        Role::Harness => {
            (name, value) == ("OPENAI_BASE_URL", OPENAI_BASE_URL)
                || (name, value) == ("OPENAI_API_KEY", HARNESS_API_KEY)
        }
        Role::Inference => false,
    };
    if ok {
        Ok(())
    } else {
        forbid(format!("--env {name} is not allowed for this role"))
    }
}

fn workspace_env(name: &str, value: &str) -> bool {
    if PROXY_VARS.contains(&name) {
        return value == PROXY_URL;
    }
    if CA_BUNDLE_VARS.contains(&name) {
        return value == CA_BUNDLE;
    }
    match name {
        "NO_PROXY" | "no_proxy" => value.is_empty(),
        "NODE_EXTRA_CA_CERTS" => value == SESSION_CA,
        _ => {
            value == PLACEHOLDER
                && !name.starts_with("LD_")
                && !name.starts_with("SALLY")
                && name.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        }
    }
}

/// `src:dst:opts`: `src` a declared [`Source`] (or a path inside an `rw` one) whose grant covers
/// the access, `dst` its guest path and not mounted before, opts exactly
/// `{ro|rw},nosuid,nodev,bind` or `O,upperdir=<scratch>/…,workdir=<scratch>/…`.
fn volume(v: &str, a: &Allowed, seen: &mut Seen) -> Result<(), ArgvError> {
    let parts: Vec<&str> = v.split(':').collect();
    let [src, dst, opts] = parts.as_slice() else {
        return forbid(format!("-v {v} is not src:dst:options"));
    };
    if !abs_clean(src) || !abs_clean(dst) || *dst == "/" {
        return forbid(format!("-v {src}:{dst}: paths must be absolute, below /"));
    }
    if !seen.dests.insert((*dst).to_owned()) {
        return forbid(format!("-v destination {dst} is mounted twice"));
    }
    let kind = match opts.split(',').collect::<Vec<_>>().as_slice() {
        ["ro", "nosuid", "nodev", "bind"] => Kind::Ro,
        // RT-FS-26: the inference role binds nothing read-write (its socket directory is a tmpfs).
        ["rw", "nosuid", "nodev", "bind"] if a.role != Role::Inference => Kind::Rw,
        ["O", upper, work] if overlay_dirs_ok(upper, work, a, seen) => Kind::Overlay,
        _ => {
            return forbid(format!(
                "-v options {opts} must be ro|rw,nosuid,nodev,bind or an overlay in session scratch"
            ));
        }
    };
    let (src, dst) = (Path::new(src), Path::new(dst));
    if a.sources.iter().any(|s| granted(s, src, dst, kind)) {
        Ok(())
    } else {
        forbid(format!(
            "-v {}:{} ({kind:?}) is not granted by a validated mount or session directory",
            src.display(),
            dst.display()
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ro,
    Rw,
    Overlay,
}

fn granted(s: &Source, src: &Path, dst: &Path, kind: Kind) -> bool {
    if src == s.path {
        return dst == Path::new(&s.guest)
            && matches!(
                (s.grant, kind),
                (Grant::Ro, Kind::Ro)
                    | (Grant::Rw, Kind::Ro | Kind::Rw)
                    | (Grant::Overlay, Kind::Overlay)
            );
    }
    // Inside an `rw` source: any kind, at the same relative guest path.
    s.grant == Grant::Rw
        && src
            .strip_prefix(&s.path)
            .is_ok_and(|rel| !rel.as_os_str().is_empty() && dst == Path::new(&s.guest).join(rel))
}

/// Upper and work directories inside session scratch, and disjoint from each other and from
/// every other overlay's: a shared upper directory would leak one overlay's writes into another
/// (a `.git` overlay's hooks into a staged mount's changes).
fn overlay_dirs_ok(upper: &str, work: &str, a: &Allowed, seen: &mut Seen) -> bool {
    let Some(scratch) = &a.scratch else {
        return false;
    };
    let dir = |opt: &str, key: &str| {
        opt.strip_prefix(key)
            .filter(|p| abs_clean(p) && strictly_under(Path::new(p), scratch))
            .map(PathBuf::from)
    };
    let (Some(upper), Some(work)) = (dir(upper, "upperdir="), dir(work, "workdir=")) else {
        return false;
    };
    let overlaps = |x: &Path, y: &Path| x.starts_with(y) || y.starts_with(x);
    if overlaps(&upper, &work)
        || seen
            .scratch
            .iter()
            .any(|s| overlaps(s, &upper) || overlaps(s, &work))
    {
        return false;
    }
    seen.scratch.extend([upper, work]);
    true
}

fn strictly_under(p: &Path, root: &Path) -> bool {
    p != root && p.starts_with(root)
}

/// Absolute, in one spelling only: no `.`/`..` segment, no empty segment, no trailing `/`
/// (`/a/` and `/a` would be two mounts of one guest path).
fn abs_clean(p: &str) -> bool {
    p == "/"
        || (p.starts_with('/')
            && p.split('/')
                .skip(1)
                .all(|s| !s.is_empty() && s != "." && s != ".."))
}

/// `path` is `at` or below it, component by component.
fn nested(path: &str, at: &str) -> bool {
    Path::new(path).starts_with(at)
}

/// The hardening every argv carries exactly once.
fn require(seen: &Seen, role: Role) -> Result<(), ArgvError> {
    for flag in REQUIRED {
        if seen.count(flag) != 1 {
            return forbid(format!("{flag} must appear exactly once"));
        }
    }
    for kind in ["no-new-privileges", "seccomp", "label"] {
        if !seen.security.contains(kind) {
            return forbid(format!("--security-opt {kind} is required"));
        }
    }
    for kind in ["core", "nofile", "msgqueue"] {
        if !seen.ulimit.contains(kind) {
            return forbid(format!("--ulimit {kind} is required"));
        }
    }
    // `/tmp` in every role; the inference role's socket tmpfs besides it, and only there.
    let (tmpfs, times) = if role == Role::Inference {
        (2, "twice")
    } else {
        (1, "once")
    };
    if seen.count("--tmpfs") != tmpfs {
        return forbid(format!(
            "--tmpfs must appear exactly {times} for the {} role",
            role.as_str()
        ));
    }
    // A bind and a tmpfs never share a path: neither at nor below the other.
    for t in &seen.tmpfs {
        for d in &seen.dests {
            if nested(d, t) || nested(t, d) {
                return forbid(format!("-v destination {d} and --tmpfs {t} overlap"));
            }
        }
    }
    if role != Role::Inference && seen.count("--hostname") != 1 {
        return forbid("--hostname must appear exactly once");
    }
    // No swap: `--memory-swap` equals `--memory`.
    if seen.swap != seen.memory {
        return forbid("--memory-swap must equal --memory (no swap)");
    }
    Ok(())
}

/// The image (digest-pinned) and the role's fixed command (AMENDMENTS-01 §2, §6.2): for the
/// workspace and the harness, equal token for token to [`entry_command`] for the role and the
/// network mode; for inference, to [`engine_command`] for the policy's kind, context and CPU limit.
/// No prefix, no pattern.
fn check_tail(tail: &[String], a: &Allowed) -> Result<(), ArgvError> {
    let Some((image, cmd)) = tail.split_first() else {
        return forbid("no image");
    };
    ImageRef::parse(image)
        .map_err(|_| ArgvError::Forbidden("image must be pinned by digest".into()))?;
    // By role first: a relay role with no relay command is refused, never checked as inference.
    let ok = match a.role {
        Role::Inference => a
            .engine
            .as_ref()
            .is_some_and(|e| cmd == engine_command(e.kind, e.context, e.cpus)),
        Role::Workspace | Role::Harness => {
            entry_command(a.role, a.network).is_some_and(|fixed| cmd == fixed)
        }
    };
    if ok {
        Ok(())
    } else {
        forbid(format!(
            "the {:?} command must be the fixed one, not {cmd:?}",
            a.role
        ))
    }
}
