//! Inputs of the argv builder. Every value that ends up in an argv is validated when it is
//! constructed, so the builder never has to trust a raw string.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sally_core::library::{Entry, HandOff};
use sally_core::model::hash::Digest;

use sally_core::config::{ConfigError, check_runtime_binary};
use sally_core::manifest::{ByteSize, Cpus, is_pinned_image_ref};

/// Why an argv could not be built.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ArgvError {
    /// An input is malformed (a path that would break the `-v` syntax, a bad id, a git scan
    /// entry outside its mount).
    #[error("sandbox argv input: {0}")]
    Input(String),
    /// The argv contains a flag or value the sandbox must never run with (CONTRIBUTING.md hard
    /// rules). From the builder this means a bug: it checks its own output and refuses to return
    /// it.
    #[error("sandbox argv refused: {0}")]
    Forbidden(String),
}

pub(crate) fn input<T>(msg: impl Into<String>) -> Result<T, ArgvError> {
    Err(ArgvError::Input(msg.into()))
}

/// The OCI runtime binary after `sally_core::config::check_runtime_binary`: a realpath that only
/// its owner or root can swap (AMENDMENTS-02 B5). Passed as `--runtime` on every `podman` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedRuntime(PathBuf);

impl CheckedRuntime {
    /// Runs the runtime binary checks and keeps the realpath. Performs blocking I/O.
    ///
    /// # Errors
    /// [`ConfigError::Binary`] naming the failed check.
    pub fn check(path: &Path) -> Result<Self, ConfigError> {
        check_runtime_binary(path).map(Self)
    }

    /// The checked realpath.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

/// A session or inference-instance id: `[a-z0-9][a-z0-9-]{0,63}`. It becomes part of container
/// names and host paths, so it is restricted to characters that are safe in both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionId(String);

impl SessionId {
    /// Validates an id.
    ///
    /// # Errors
    /// [`ArgvError::Input`] if it does not match the grammar.
    pub fn parse(s: &str) -> Result<Self, ArgvError> {
        let mut b = s.bytes();
        let ok = s.len() <= 64
            && b.next()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            input("id must be 1-64 characters of a-z, 0-9 and -, starting with a letter or digit")
        }
    }

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The container label naming the installation that created a container.
pub const INSTALLATION_LABEL: &str = "sallyport.installation";

/// Every container's working directory, chosen by the launcher (`--workdir`), never by the
/// image: a runtime creates a missing working directory while it places the mounts, so an
/// image-chosen one below a mount's guest path would land in the host folder (RT-FS-02).
pub const WORKDIR: &str = "/";

/// Every container's descriptor limit, soft and hard (`--ulimit nofile=512:512`, RT-AG-09): the
/// most open files one sandbox process has. It does not bound descriptors in flight (#271).
/// Hard equals soft: every seccomp profile allows `setrlimit` and `prlimit64`, so a lower soft
/// limit alone could be raised.
pub const NOFILE_LIMIT: u64 = 512;

/// The `--ulimit` value that sets [`NOFILE_LIMIT`] (`nofile=512:512`).
#[must_use]
pub fn nofile_ulimit() -> String {
    format!("nofile={NOFILE_LIMIT}:{NOFILE_LIMIT}")
}

/// Every container's POSIX message-queue limit in bytes, soft and hard (`--ulimit
/// msgqueue=0:0`, RT-AG-09): none. A queue's bytes are charged up to the host account (the
/// owner of the sandbox's user namespace; under keep-id, the same kernel uid), and no role
/// uses POSIX message queues.
pub const MSGQUEUE_LIMIT: u64 = 0;

/// The `--ulimit` value that sets [`MSGQUEUE_LIMIT`] (`msgqueue=0:0`).
#[must_use]
pub fn msgqueue_ulimit() -> String {
    format!("msgqueue={MSGQUEUE_LIMIT}:{MSGQUEUE_LIMIT}")
}

/// The id of one Sallyport installation (one state directory): a random UUID v4 in its
/// lowercase hyphenated form. Every container the launcher creates carries it as
/// [`INSTALLATION_LABEL`], and the orphan sweeps remove only containers that carry this
/// installation's id, never another daemon's or a test run's. It never leaves the
/// machine and never reaches the audit log (SI-12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installation(String);

impl Installation {
    /// Validates an id: 36 characters, `xxxxxxxx-xxxx-4xxx-[89ab]xxx-xxxxxxxxxxxx`, lowercase
    /// hex.
    ///
    /// # Errors
    /// [`ArgvError::Input`] otherwise.
    pub fn parse(s: &str) -> Result<Self, ArgvError> {
        let b = s.as_bytes();
        let shape = b.len() == 36
            && b.iter().enumerate().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => *c == b'-',
                _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
            })
            && b.get(14) == Some(&b'4')
            && b.get(19).is_some_and(|c| b"89ab".contains(c));
        if shape {
            Ok(Self(s.to_owned()))
        } else {
            input("installation id must be a lowercase UUID v4")
        }
    }

    /// A fresh id from getrandom(2).
    ///
    /// # Errors
    /// The getrandom error, or a short read.
    pub fn fresh() -> std::io::Result<Self> {
        let mut r = [0u8; 16];
        let n = rustix::rand::getrandom(&mut r, rustix::rand::GetRandomFlags::empty())?;
        if n != r.len() {
            return Err(std::io::Error::other("getrandom returned a short read"));
        }
        Self::parse(&uuid_v4(r)).map_err(|e| std::io::Error::other(e.to_string()))
    }

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `r` as a UUID v4: version nibble 4, variant bits 10. The bits are added to the masked byte
/// (its high bits are clear, so `+` cannot carry): unlike `|`, no operator swap gives the same
/// value.
fn uuid_v4(mut r: [u8; 16]) -> String {
    r[6] = 0x40 + (r[6] & 0x0f);
    r[8] = 0x80 + (r[8] & 0x3f);
    let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// An image pinned by digest (SI-11), in the grammar of
/// [`sally_core::manifest::is_pinned_image_ref`]: never a Podman transport such as `dir:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef(String);

impl ImageRef {
    /// Validates an image reference.
    ///
    /// # Errors
    /// [`ArgvError::Input`] unless it is a digest-pinned reference with a plain name.
    pub fn parse(s: &str) -> Result<Self, ArgvError> {
        if is_pinned_image_ref(s) {
            Ok(Self(s.to_owned()))
        } else {
            input(
                "image must be <registry/name>@sha256:<64 lowercase hex>, with no transport prefix",
            )
        }
    }

    /// The reference.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The host user the container maps to (`--userns=keep-id --user <uid>:<gid>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserIds {
    /// Host uid.
    pub uid: u32,
    /// Host gid.
    pub gid: u32,
}

/// The three sandbox roles (AMENDMENTS-01 §2; SI-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Mounts, the egress socket and the toolchain.
    Workspace,
    /// The agent: model and tool sockets only.
    Harness,
    /// The model server: GPU and read-only weights.
    Inference,
}

impl Role {
    /// The role's name in audit entries (`sandbox.launch`, `sandbox.refuse`, `sandbox.stop`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Harness => "harness",
            Self::Inference => "inference",
        }
    }

    /// The role's seccomp profile file name under [`CommonArgs::profiles`].
    #[must_use]
    pub const fn profile(self) -> &'static str {
        match self {
            Self::Workspace => "seccomp-workspace.json",
            Self::Harness => "seccomp-harness.json",
            Self::Inference => "seccomp-inference.json",
        }
    }
}

/// Settings shared by every role.
#[derive(Debug, Clone)]
pub struct CommonArgs {
    /// Checked OCI runtime.
    pub runtime: CheckedRuntime,
    /// Host user.
    pub ids: UserIds,
    /// Directory holding `seccomp-{workspace,harness,inference}.json`.
    ///
    /// TODO(#10): check its ownership like [`CheckedRuntime`] (AMENDMENTS-02 B5).
    pub profiles: PathBuf,
    /// Sallyport's empty OCI hooks directory, passed as `--hooks-dir` on `create` (#11). Hooks
    /// are resolved at `init`, so what keeps a user's hook out of `init` and `start` is their
    /// configuration: the generated `containers.conf` and the private `HOME` and
    /// `XDG_CONFIG_HOME` (`podman.rs`).
    pub hooks_dir: PathBuf,
    /// Sallyport's empty mounts file, passed as `--default-mounts-file` so no system
    /// `mounts.conf` adds a mount (6b security review M4).
    pub mounts_file: PathBuf,
    /// This installation's id, the container's [`INSTALLATION_LABEL`].
    pub installation: Installation,
}

/// Host directories of one session (ARCHITECTURE §3.1, AMENDMENTS-01 §2, AMENDMENTS-02 B2).
#[derive(Debug, Clone)]
pub struct SessionPaths {
    id: SessionId,
    sockets: PathBuf,
    data: PathBuf,
}

impl SessionPaths {
    /// `sockets` is `$XDG_RUNTIME_DIR/sallyport`, `data` is `~/.local/share/sallyport`; the
    /// session's directories are `sessions/<id>` under each.
    ///
    /// # Errors
    /// [`ArgvError::Input`] if a root is not absolute.
    pub fn new(id: SessionId, sockets: &Path, data: &Path) -> Result<Self, ArgvError> {
        Self::under(id, sockets, data)
    }

    /// [`SessionPaths::new`]: the session's directories under the `sockets` and `data` roots.
    ///
    /// # Errors
    /// [`ArgvError::Input`] if a root is not absolute.
    pub fn under(id: SessionId, sockets: &Path, data: &Path) -> Result<Self, ArgvError> {
        if !sockets.is_absolute() || !data.is_absolute() {
            return input("session roots must be absolute paths");
        }
        let sockets = sockets.join("sessions").join(id.as_str());
        let data = data.join("sessions").join(id.as_str());
        Ok(Self { id, sockets, data })
    }

    /// The session id.
    #[must_use]
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// The session's socket root: one subdirectory per role, never shared.
    #[must_use]
    pub fn socket_root(&self) -> &Path {
        &self.sockets
    }

    /// Socket directory of the workspace role (`net.sock`, CA bundle).
    #[must_use]
    pub fn workspace_sockets(&self) -> PathBuf {
        self.sockets.join("workspace")
    }

    /// Socket directory of the harness role (`llm.sock`, `agent.sock`).
    #[must_use]
    pub fn harness_sockets(&self) -> PathBuf {
        self.sockets.join("harness")
    }

    /// What a workspace launch creates, and only its failure may remove: `sessions/<id>` under
    /// both roots (a stop keeps the `staged` changes).
    #[must_use]
    pub fn created_dirs(&self) -> Vec<PathBuf> {
        vec![self.sockets.clone(), self.data.clone()]
    }

    /// The session's scratch root (stage and `.git` overlay directories).
    #[must_use]
    pub fn data_root(&self) -> &Path {
        &self.data
    }

    /// Upper and work directories of the staged mount at manifest index `mount`; kept after the
    /// session so `sally session changes` can read them.
    #[must_use]
    pub fn stage(&self, mount: usize) -> OverlayDirs {
        OverlayDirs::under(&self.data.join("stage").join(mount.to_string()))
    }

    /// Upper and work directories of the `k`-th `.git` overlay; discarded at teardown.
    #[must_use]
    pub fn git_overlay(&self, k: usize) -> OverlayDirs {
        OverlayDirs::under(&self.data.join("git").join(k.to_string()))
    }
}

/// Host directories of one inference instance: `infer/<id>` under the socket
/// root (the socket directory, bound read-write) and under the data root (its seccomp
/// profiles). An instance is not a session: these are never a session's directories.
#[derive(Debug, Clone)]
pub struct InstancePaths {
    id: SessionId,
    sockets: PathBuf,
    data: PathBuf,
}

impl InstancePaths {
    /// `sockets` is `$XDG_RUNTIME_DIR/sallyport`, `data` is `~/.local/share/sallyport`.
    ///
    /// # Errors
    /// [`ArgvError::Input`] if a root is not absolute.
    pub fn under(id: SessionId, sockets: &Path, data: &Path) -> Result<Self, ArgvError> {
        if !sockets.is_absolute() || !data.is_absolute() {
            return input("instance roots must be absolute");
        }
        let at = |root: &Path| root.join("infer").join(id.as_str());
        Ok(Self {
            sockets: at(sockets),
            data: at(data),
            id,
        })
    }

    /// The instance id.
    #[must_use]
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// The socket directory, `$XDG_RUNTIME_DIR/sallyport/infer/<id>`.
    #[must_use]
    pub fn socket_dir(&self) -> &Path {
        &self.sockets
    }

    /// The instance's data directory, `<data>/infer/<id>`.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data
    }

    /// The directory holding the instance's seccomp profiles.
    #[must_use]
    pub fn profiles(&self) -> PathBuf {
        self.data.join("profiles")
    }

    /// What an instance's launch creates, and its failure or its stop may remove.
    #[must_use]
    pub fn created_dirs(&self) -> Vec<PathBuf> {
        vec![self.sockets.clone(), self.data.clone()]
    }
}

/// The scratch directories of one overlay mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayDirs {
    /// Receives every change made through the overlay.
    pub upper: PathBuf,
    /// Overlayfs work directory (same filesystem as `upper`).
    pub work: PathBuf,
}

impl OverlayDirs {
    fn under(d: &Path) -> Self {
        Self {
            upper: d.join("upper"),
            work: d.join("work"),
        }
    }
}

/// One inference instance (ARCHITECTURE §3.2, AMENDMENTS-01 §6.2).
#[derive(Debug, Clone)]
pub struct InferenceSpec {
    /// Instance id.
    pub instance: SessionId,
    /// Host socket directory, `$XDG_RUNTIME_DIR/sallyport/infer/<id>`.
    pub socket_dir: PathBuf,
    /// The handed-off model blob (SI-6), mounted read-only.
    pub model: ModelBind,
    /// Inference image.
    pub image: ImageRef,
    /// Pass the GPU through (`--device nvidia.com/gpu=all`).
    pub gpu: bool,
    /// `-ngl`.
    pub gpu_layers: u32,
    /// `-c`.
    pub context: u32,
    /// `--cpus`.
    pub cpus: Cpus,
    /// `--memory`; optional because mmap'd weights count as page cache.
    pub memory: Option<ByteSize>,
}

/// A model handed to an engine (SI-6). Its one constructor, [`VerifiedModel::handed`], takes the
/// library's [`HandOff`] and no path: the library opened the blob once and checked it on that
/// descriptor (one link, the SHA-256 of every byte, the header under today's rules), and the
/// pin is that descriptor's identity. It is not `Clone`: a load consumes it, so every load runs
/// a hand-off of its own.
#[derive(Debug)]
pub struct VerifiedModel {
    hand: Arc<HandOff>,
}

impl VerifiedModel {
    /// The model the library handed off.
    #[must_use]
    pub fn handed(hand: HandOff) -> Self {
        Self {
            hand: Arc::new(hand),
        }
    }

    /// The model's row.
    #[must_use]
    pub fn entry(&self) -> &Entry {
        self.hand.entry()
    }

    /// The digest of its chat templates, from the hand-off's own parse.
    #[must_use]
    pub fn templates_digest(&self) -> &Digest {
        self.hand.templates_digest()
    }

    /// What its read-only bind needs: the blob's path and the identity the hand-off pinned.
    #[must_use]
    pub fn bind(&self) -> ModelBind {
        let (dev, ino) = self.hand.identity();
        ModelBind {
            path: self.hand.path().to_owned(),
            dev,
            ino,
        }
    }

    /// A hold on the hand-off for as long as its engine may run: the blob stays open and the
    /// library refuses to remove the model while any lease lives.
    #[must_use]
    pub fn lease(&self) -> ModelLease {
        ModelLease {
            _hand: Arc::clone(&self.hand),
        }
    }
}

/// Keeps a handed-off model in use (see [`VerifiedModel::lease`]).
#[derive(Debug, Clone)]
pub struct ModelLease {
    _hand: Arc<HandOff>,
}

/// The read-only bind of a handed-off model blob: its path, and the identity its hand-off pinned
/// on the descriptor it checked. Only [`VerifiedModel::bind`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelBind {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl ModelBind {
    /// The blob's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `(st_dev, st_ino)` of the descriptor the hand-off checked.
    #[must_use]
    pub const fn identity(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn an_instance_lives_under_infer_in_both_roots_and_needs_absolute_roots() {
        let id = SessionId::parse("i-1").unwrap();
        let p = InstancePaths::under(id.clone(), Path::new("/r/sallyport"), Path::new("/d/sp"))
            .unwrap();
        assert_eq!(p.id().as_str(), "i-1");
        assert_eq!(p.socket_dir(), Path::new("/r/sallyport/infer/i-1"));
        assert_eq!(p.data_dir(), Path::new("/d/sp/infer/i-1"));
        assert_eq!(p.profiles(), Path::new("/d/sp/infer/i-1/profiles"));
        assert_eq!(
            p.created_dirs(),
            [
                Path::new("/r/sallyport/infer/i-1"),
                Path::new("/d/sp/infer/i-1")
            ]
        );
        for (s, d) in [("r", "/d"), ("/r", "d"), ("r", "d")] {
            let e = InstancePaths::under(id.clone(), Path::new(s), Path::new(d)).unwrap_err();
            assert_eq!(
                e.to_string(),
                "sandbox argv input: instance roots must be absolute",
                "{s} {d}"
            );
        }
    }

    #[test]
    fn a_session_lives_under_sessions_in_both_roots_and_needs_absolute_roots() {
        let id = SessionId::parse("i-1").unwrap();
        let s =
            SessionPaths::under(id.clone(), Path::new("/r/sallyport"), Path::new("/d/sp")).unwrap();
        assert_eq!(
            s.created_dirs(),
            [
                Path::new("/r/sallyport/sessions/i-1"),
                Path::new("/d/sp/sessions/i-1")
            ]
        );
        assert_eq!(s.id(), &id);
        for (s, d) in [("r", "/d"), ("/r", "d"), ("r", "d")] {
            let e = SessionPaths::under(id.clone(), Path::new(s), Path::new(d)).unwrap_err();
            assert_eq!(
                e.to_string(),
                "sandbox argv input: session roots must be absolute paths",
                "{s} {d}"
            );
        }
    }

    /// The limit is 512 open files, soft and hard (RT-AG-09). It bounds no descriptors in flight
    /// (#271), so the test claims no such bound.
    #[test]
    fn the_descriptor_limit_is_512_soft_and_hard() {
        assert_eq!(nofile_ulimit(), "nofile=512:512");
        assert_eq!(NOFILE_LIMIT, 512);
    }

    /// No message-queue bytes, soft and hard (RT-AG-09).
    #[test]
    fn the_message_queue_limit_is_zero_soft_and_hard() {
        assert_eq!(msgqueue_ulimit(), "msgqueue=0:0");
        assert_eq!(MSGQUEUE_LIMIT, 0);
    }

    /// The comment block (the run of `//` lines) that holds `anchor` on one of its comment lines,
    /// as one line with its whitespace collapsed; `None` unless exactly one comment line holds
    /// it, so a later comment quoting the phrase cannot switch the block that is read.
    fn comment_block(src: &str, anchor: &str) -> Option<String> {
        let lines: Vec<&str> = src.lines().map(str::trim_start).collect();
        let is_comment = |l: &&str| l.starts_with("//");
        let holds = |l: &&str| is_comment(l) && l.contains(anchor);
        if lines.iter().filter(|l| holds(l)).count() != 1 {
            return None;
        }
        let at = lines.iter().position(holds)?;
        let start = lines[..at]
            .iter()
            .rposition(|l| !is_comment(l))
            .map_or(0, |i| i + 1);
        let end = lines[at..]
            .iter()
            .position(|l| !is_comment(l))
            .map_or(lines.len(), |i| at + i);
        let words: Vec<&str> = lines[start..end]
            .iter()
            .flat_map(|l| {
                l.trim_start_matches('/')
                    .trim_start_matches('!')
                    .split_whitespace()
            })
            .collect();
        Some(words.join(" "))
    }

    /// The wording of the three comments on the descriptor limit: each keeps saying what the
    /// limit does not bound, so none drifts back to claiming a bound on descriptors in flight.
    /// The sentence and this test change in the pull request that fixes #271. Each block is
    /// found by a phrase of its own; a block reworded past that phrase fails here too. Controls,
    /// first: a block with the phrase and without the sentence reads false, though the sentence
    /// stands in the blocks just before (ended by a code line) and after (ended by a blank
    /// line); the sentence wrapped over two comment lines reads true; a phrase on two comment
    /// lines finds no block.
    #[test]
    fn the_descriptor_limit_comments_say_what_it_does_not_bound() {
        const SENTENCE: &str = "does not bound descriptors in flight (#271)";
        let without = "// it does not bound descriptors in flight (#271)\nlet a = 1;\n\
            // The limit X caps open files.\n// Nothing more.\n\n\
            // it does not bound descriptors in flight (#271)\nlet b = 2;\n";
        let without = comment_block(without, "The limit X").expect("control: the block is found");
        assert!(!without.contains(SENTENCE), "control: {without}");
        let twice = "// The limit X caps open files.\nlet a = 1;\n// The limit X again.\n";
        assert_eq!(
            comment_block(twice, "The limit X"),
            None,
            "control: two holders"
        );
        let wrapped =
            "    /// The limit X: it does not bound\n    /// descriptors in flight (#271).\n";
        let wrapped = comment_block(wrapped, "The limit X").expect("control: the block is found");
        assert!(wrapped.contains(SENTENCE), "control: {wrapped}");
        for (file, src, anchor) in [
            (
                "types.rs",
                include_str!("types.rs"),
                "Every container's descriptor limit",
            ),
            (
                "argv.rs",
                include_str!("argv.rs"),
                "The descriptor limit (`NOFILE_LIMIT`",
            ),
            (
                "oci/process.rs",
                include_str!("oci/process.rs"),
                "`RLIMIT_NOFILE` at the",
            ),
        ] {
            let block = comment_block(src, anchor)
                .unwrap_or_else(|| panic!("{file}: not exactly one comment holds {anchor:?}"));
            assert!(block.contains(SENTENCE), "{file}: {block}");
        }
    }

    #[test]
    fn each_role_has_its_own_audit_name() {
        assert_eq!(Role::Workspace.as_str(), "workspace");
        assert_eq!(Role::Harness.as_str(), "harness");
        assert_eq!(Role::Inference.as_str(), "inference");
    }

    #[test]
    fn uuid_v4_sets_the_version_and_variant_bits() {
        assert_eq!(uuid_v4([0; 16]), "00000000-0000-4000-8000-000000000000");
        assert_eq!(uuid_v4([0xff; 16]), "ffffffff-ffff-4fff-bfff-ffffffffffff");
        let r: [u8; 16] = std::array::from_fn(|i| u8::try_from(i).unwrap() * 17);
        assert_eq!(uuid_v4(r), "00112233-4455-4677-8899-aabbccddeeff");
    }

    // Whatever the random bytes, the version nibble is 4 and the variant bits are 10, and only
    // those bits change: the low nibble of byte 6 and the low six bits of byte 8 are kept.
    #[test]
    fn every_byte_value_gets_the_version_and_variant_bits_and_keeps_the_rest() {
        for b in 0..=u8::MAX {
            let id = uuid_v4([b; 16]);
            let byte = |at: usize| u8::from_str_radix(&id[at..at + 2], 16).unwrap();
            assert_eq!(byte(14), 0x40 | (b & 0x0f), "{id}");
            assert_eq!(byte(19), 0x80 | (b & 0x3f), "{id}");
            assert!(Installation::parse(&id).is_ok(), "{id}");
        }
        for _ in 0..64 {
            let id = Installation::fresh().unwrap();
            assert_eq!(&id.as_str()[14..15], "4", "{}", id.as_str());
            assert!("89ab".contains(&id.as_str()[19..20]), "{}", id.as_str());
        }
    }
}
