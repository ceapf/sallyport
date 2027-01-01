//! `config.toml`: host-side settings that are not part of any manifest (ARCHITECTURE §3.1).
//!
//! Strict like manifests (`deny_unknown_fields`), small, and parsed from trusted user files. Two
//! parts bear on security. The OCI runtime: Sallyport passes `--runtime <sandbox.runtime_path>` on
//! every `podman` call so it never depends on the distro `crun`, which is the release build and
//! never gets security updates (AMENDMENTS-02 B5). And `[gpu]`: which models may use the graphics
//! card, whose drivers an engine reaches.
//!
//! Blocking I/O: [`check_runtime_binary`] calls `stat`/`realpath`; async callers use
//! `spawn_blocking`.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, de};

use crate::manifest::ByteSize;
use crate::model::hash::{Digest, Hasher};

/// Largest accepted `config.toml`.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
/// The field an error about the runtime binary names.
pub const RUNTIME_PATH_FIELD: &str = "sandbox.runtime_path";
/// The field an error about the configured podman binary names.
pub const PODMAN_PATH_FIELD: &str = "sandbox.podman_path";
/// The field an error about the recording key names.
pub const RECORDING_KEY_FIELD: &str = "recording.public_key";

/// How the text of a recording key begins: the one kind of key that `sally-keys` makes.
const RECORDING_KEY_PREFIX: &str = "age1pq1";
/// The longest text of a recording key. One is about 1960 bytes.
pub const MAX_RECORDING_KEY_BYTES: usize = 4096;

/// Mode bits that let someone other than the owner change a file or directory.
const GROUP_OTHER_WRITE: u32 = 0o022;
/// Any execute bit.
const ANY_EXEC: u32 = 0o111;

/// The whole `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Sandbox driver settings.
    pub sandbox: SandboxConfig,
    /// The key for recordings of a session's conversation.
    pub recording: RecordingConfig,
    /// What may use the graphics card.
    pub gpu: GpuConfig,
}

/// `[recording]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecordingConfig {
    /// The public half of the owner's key pair, as `sally recording setup` writes it
    /// ([`with_recording_key`]). Only its form is checked here; `sally-keys`, the one program that
    /// uses it, reads it as a key. `None`: no key was made.
    pub public_key: Option<String>,
}

/// `[gpu]`: what a session that asks for the graphics card (`model.gpu_layers: all`) may have of
/// it. Neither has a default, and unless both are set no session gets the card.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GpuConfig {
    /// The most of the card's memory that an engine may be estimated to need, more than 0. It is
    /// checked before the start; the card does not enforce it.
    #[serde(deserialize_with = "card_memory")]
    pub memory: Option<ByteSize>,
    /// The models that may use the card, each by its SHA-256 and none twice.
    #[serde(deserialize_with = "card_models")]
    pub models: Vec<Digest>,
}

/// `gpu.memory`. 0 is refused: it reads like no limit, and would let no model on.
fn card_memory<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ByteSize>, D::Error> {
    let memory = ByteSize::deserialize(d)?;
    if memory.bytes() == 0 {
        return Err(de::Error::custom("gpu.memory: must be more than 0"));
    }
    Ok(Some(memory))
}

/// `gpu.models`; a text that is no digest is named by its place. One named twice is refused: with
/// one of the two taken out, the model would still be allowed.
fn card_models<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Digest>, D::Error> {
    let mut models = Vec::new();
    for (i, text) in Vec::<String>::deserialize(d)?.iter().enumerate() {
        let wrong = |why: &str| de::Error::custom(format!("gpu.models[{i}]: {why}"));
        let model = Digest::parse(text).map_err(|e| wrong(&e.to_string()))?;
        if models.contains(&model) {
            return Err(wrong("is named twice"));
        }
        models.push(model);
    }
    Ok(models)
}

/// `[sandbox]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxConfig {
    /// Which OCI runtime family the argv builder targets (AMENDMENTS-01 §6.5). v1 ships `crun`.
    pub runtime: RuntimeKind,
    /// Absolute path of the runtime binary. `None` = [`default_runtime_path`], the pinned
    /// upstream build installed by `install.sh`.
    pub runtime_path: Option<PathBuf>,
    /// Absolute path of the `podman` binary, checked like the runtime (root or the user, #11).
    /// `None` = `podman` in `/usr/bin`, `/bin`, `/usr/sbin` or `/sbin` (in that order; the first
    /// that exists), which must be owned by root, with every directory above it. `sallyd`'s
    /// `PATH` is never consulted. Resolved once, at startup.
    pub podman_path: Option<PathBuf>,
}

/// OCI runtime family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeKind {
    /// `crun` (v1 default).
    #[default]
    Crun,
    /// gVisor `runsc` (M6 spike). Parsed so the error is specific; refused in v1.
    Runsc,
}

/// Why `config.toml` or the runtime binary was refused. Messages name the field.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// Input exceeds [`MAX_CONFIG_BYTES`].
    #[error("config.toml is larger than {MAX_CONFIG_BYTES} bytes")]
    TooLarge,
    /// Not valid TOML, or an unknown key or value.
    #[error("config.toml: {0}")]
    Parse(String),
    /// A value parsed but is not acceptable.
    #[error("{field}: {msg}")]
    Invalid {
        /// Dotted field path, e.g. `sandbox.runtime_path`.
        field: &'static str,
        /// What is wrong.
        msg: &'static str,
    },
    /// A trusted binary (the runtime, podman) failed a host check.
    #[error("{field}: {path}: {msg}")]
    Binary {
        /// The setting the binary came from, e.g. `sandbox.runtime_path`.
        field: &'static str,
        /// Host path as configured.
        path: String,
        /// What is wrong.
        msg: String,
    },
}

/// What is wrong, and then where. The parser's own text has it the other way round and shows the
/// whole line, twice as long as a long list: a log that cuts its values would lose the reason.
fn why_first(e: &toml::de::Error) -> String {
    let (shown, why) = (e.to_string(), e.message());
    let shown = shown.trim_end();
    let place = shown.strip_suffix(why).unwrap_or(shown);
    format!("{why}\n{place}").trim_end().to_owned()
}

/// Parses `config.toml` text.
///
/// # Errors
/// [`ConfigError`] for oversize input, TOML errors, unknown keys, `runtime = "runsc"` (not
/// supported in v1), a relative runtime path, or a recording key that has not the form of one.
pub fn parse_config(text: &str) -> Result<Config, ConfigError> {
    if text.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge);
    }
    let config: Config = toml::from_str(text).map_err(|e| ConfigError::Parse(why_first(&e)))?;
    if config.sandbox.runtime == RuntimeKind::Runsc {
        return Err(ConfigError::Invalid {
            field: "sandbox.runtime",
            msg: "runsc is not supported in v1 (gVisor is the M6 spike); use crun",
        });
    }
    for (field, path) in [
        (RUNTIME_PATH_FIELD, &config.sandbox.runtime_path),
        (PODMAN_PATH_FIELD, &config.sandbox.podman_path),
    ] {
        if path.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(ConfigError::Invalid {
                field,
                msg: "must be an absolute path",
            });
        }
    }
    let key = config.recording.public_key.as_deref();
    if key.is_some_and(|k| !is_recording_key(k)) {
        return Err(ConfigError::Invalid {
            field: RECORDING_KEY_FIELD,
            msg: "is not a recording key",
        });
    }
    Ok(config)
}

/// The text of `config.toml` with the recording key `key`, given its `text` now: the text as it
/// is, comments and all, and a `[recording]` table after it. A key that is set is never replaced.
///
/// # Errors
/// [`ConfigError`]: `text` does not parse or has a key, or the new text does not parse (a
/// `[recording]` table without a key is there, `key` has not the form of one, or it is too large).
pub fn with_recording_key(text: &str, key: &str) -> Result<String, ConfigError> {
    if parse_config(text)?.recording.public_key.is_some() {
        return Err(ConfigError::Invalid {
            field: RECORDING_KEY_FIELD,
            msg: "is set already",
        });
    }
    let line_end = if text.is_empty() || text.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    let gap = if text.is_empty() { "" } else { "\n" };
    let new = format!("{text}{line_end}{gap}[recording]\npublic_key = \"{key}\"\n");
    parse_config(&new)?;
    Ok(new)
}

/// Whether `key` has the form of a public key that `sally recording setup` makes: its prefix, then
/// lowercase letters and digits only, at most [`MAX_RECORDING_KEY_BYTES`] in all.
#[must_use]
pub fn is_recording_key(key: &str) -> bool {
    key.len() <= MAX_RECORDING_KEY_BYTES
        && key.strip_prefix(RECORDING_KEY_PREFIX).is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// The fingerprint of the public key `key`: the SHA-256 of its text as `config.toml` has it.
/// `sally recording setup` prints it, a create names it, and `session.start` has it.
#[must_use]
pub fn recording_key_fingerprint(key: &str) -> Digest {
    let mut h = Hasher::default();
    h.update(key.as_bytes());
    h.finish()
}

/// Why `config.toml` could not be read: the file and what is wrong.
#[derive(Debug, thiserror::Error)]
#[error("{path}: {msg}")]
pub struct ReadConfigError {
    /// The file, as given.
    pub path: String,
    /// What is wrong.
    pub msg: String,
}

/// Reads `config.toml` at `path`, or the defaults when it (or a folder on the way) does not
/// exist, through the reader of trusted files ([`crate::trusted::read_trusted`]: no link
/// followed in the path, every folder on the way and the file itself checked, at most
/// [`MAX_CONFIG_BYTES`]), then parsed by [`parse_config`]. `sallyd` reads it once at start, and
/// once more for each create that is to be recorded, for `[recording]` alone. The CLI reads the
/// same file the same way: for its host facts; for the recording key at each launch that is to be
/// recorded, and in `sally manifest summary --model` of a manifest that asks for a recording; and
/// in `sally recording setup`. The image build's podman helper reads it once for each call.
///
/// # Errors
/// [`ReadConfigError`]: a failed check of the trusted-file reader, text that is not UTF-8, or a
/// [`ConfigError`].
pub fn read_config(path: &Path) -> Result<Config, ReadConfigError> {
    let fail = |msg: String| ReadConfigError {
        path: path.display().to_string(),
        msg,
    };
    let max = u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX);
    let Some(bytes) =
        crate::trusted::read_trusted(path, max).map_err(|e| fail(e.refusal.to_string()))?
    else {
        return Ok(Config::default());
    };
    let text = String::from_utf8(bytes).map_err(|_| fail("is not UTF-8 text".into()))?;
    parse_config(&text).map_err(|e| fail(e.to_string()))
}

/// Where `install.sh` puts the pinned upstream runtime: `<data_home>/sallyport/bin/crun`.
#[must_use]
pub fn default_runtime_path(data_home: &Path) -> PathBuf {
    data_home.join("sallyport/bin/crun")
}

/// Checks that the runtime binary cannot be swapped by anyone but its owner or root: it
/// resolves to a regular executable file, and that file and **every directory above it** are
/// owned by the current user or root and not writable by group or others (whoever can rename
/// any ancestor can swap the whole subtree). Returns the realpath, which is what
/// `podman --runtime` gets; a symlink is followed (the install layout is `crun -> crun-<ver>`).
///
/// This narrows but cannot close the window between the check and podman's exec of the path;
/// the sandbox driver re-checks before every launch.
///
/// # Errors
/// [`ConfigError::Binary`] naming `sandbox.runtime_path`, the path and the failed check.
pub fn check_runtime_binary(path: &Path) -> Result<PathBuf, ConfigError> {
    check_trusted_binary(path, RUNTIME_PATH_FIELD)
}

/// The checks of [`check_runtime_binary`] for any binary `sallyd` executes with the user's
/// authority that a setting names (the runtime, a configured podman); errors name `field`.
///
/// # Errors
/// [`ConfigError::Binary`] naming `field`, the path and the failed check.
pub fn check_trusted_binary(path: &Path, field: &'static str) -> Result<PathBuf, ConfigError> {
    check_binary(path, field, Owner::RootOrUser)
}

/// Who may own a trusted binary and every directory above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// Root only: a binary `sallyd` finds by searching fixed system directories (podman when
    /// `sandbox.podman_path` is unset, `conmon`, `catatonit`).
    Root,
    /// Root or the current user: a binary a setting names (`sandbox.runtime_path`,
    /// `sandbox.podman_path`).
    RootOrUser,
}

impl Owner {
    /// The failed check, as the error message says it.
    fn refusal(self) -> &'static str {
        match self {
            Self::Root => "is not owned by root",
            Self::RootOrUser => "is owned by another user",
        }
    }
}

/// The checks of [`check_runtime_binary`] under the ownership policy `owner`: the realpath is a
/// regular executable file, not writable by group or others, and it and every directory above
/// it are owned as `owner` allows and not writable by group or others. Returns the realpath.
///
/// # Errors
/// [`ConfigError::Binary`] naming `field`, the path and the failed check.
pub fn check_binary(
    path: &Path,
    field: &'static str,
    owner: Owner,
) -> Result<PathBuf, ConfigError> {
    let fail = |msg: &str| ConfigError::Binary {
        field,
        path: path.display().to_string(),
        msg: msg.to_owned(),
    };
    let real = std::fs::canonicalize(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => fail("does not exist"),
        _ => fail(&format!("cannot be resolved: {e}")),
    })?;
    let euid = rustix::process::geteuid().as_raw();
    let meta = std::fs::metadata(&real).map_err(|e| fail(&format!("cannot be inspected: {e}")))?;
    if !meta.is_file() {
        return Err(fail("is not a regular file"));
    }
    let mode = meta.permissions().mode();
    if mode & ANY_EXEC == 0 {
        return Err(fail("is not executable"));
    }
    if mode & GROUP_OTHER_WRITE != 0 {
        return Err(fail("is writable by group or others"));
    }
    if !owner_ok(meta.uid(), euid, owner) {
        return Err(fail(owner.refusal()));
    }
    for dir in real.ancestors().skip(1) {
        let d = dir.display();
        let dmeta = std::fs::metadata(dir).map_err(|e| fail(&format!("{d}: {e}")))?;
        if dmeta.permissions().mode() & GROUP_OTHER_WRITE != 0 {
            return Err(fail(&format!(
                "{d}: directory is writable by group or others"
            )));
        }
        if !owner_ok(dmeta.uid(), euid, owner) {
            return Err(fail(&format!("{d}: directory {}", owner.refusal())));
        }
    }
    Ok(real)
}

/// Whether `file_uid` may own a trusted binary or a directory above it: root always; the
/// current user only under [`Owner::RootOrUser`].
fn owner_ok(file_uid: u32, euid: u32, owner: Owner) -> bool {
    match owner {
        Owner::Root => file_uid == 0,
        Owner::RootOrUser => file_uid == 0 || file_uid == euid,
    }
}

#[cfg(test)]
mod tests {
    use super::{Owner, owner_ok};

    #[test]
    fn runtime_owner_must_be_root_or_us() {
        assert!(owner_ok(0, 1000, Owner::RootOrUser));
        assert!(owner_ok(1000, 1000, Owner::RootOrUser));
        assert!(!owner_ok(1001, 1000, Owner::RootOrUser));
        assert!(!owner_ok(1000, 1001, Owner::RootOrUser));
    }

    /// A searched binary is root's alone, even when the user owns it.
    #[test]
    fn a_searched_binary_must_be_owned_by_root() {
        assert!(owner_ok(0, 1000, Owner::Root));
        assert!(owner_ok(0, 0, Owner::Root));
        assert!(!owner_ok(1000, 1000, Owner::Root));
        assert!(!owner_ok(1001, 1000, Owner::Root));
    }

    #[test]
    fn each_policy_names_its_own_failed_check() {
        assert_eq!(Owner::Root.refusal(), "is not owned by root");
        assert_eq!(Owner::RootOrUser.refusal(), "is owned by another user");
    }
}
