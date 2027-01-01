//! Real-container fixture (rootless Podman) shared by `launch.rs`, `roles.rs` and `rpc.rs`: the
//! test images, a launcher with hermetic podman, and `podman exec`.
//!
//! These tests never skip: without podman or the base image they fail. CI pulls the base image
//! by digest first (`ci.yml`); the test images are built from it offline.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use sally_core::audit::{AuditError, NewEntry};
use sally_core::manifest::{AuditLevel, ByteSize, Cpus, Duration, ValidatedManifest};
use sallyd::daemon::bundled::{Bundled, EngineImage, parse_lock};
use sallyd::sandbox::card::{Card, CardError, FindCard, LOOK_LIMIT, Looking};
use sallyd::sandbox::{
    AuditSink, CheckedRuntime, CleanupSchedule, CommonArgs, DiskFloor, Engine, EngineKind,
    HARNESS_EXIT_EVENT, HarnessRequest, ImageRef, InferenceRequest, InferenceSpec, Installation,
    LaunchError, Launcher, LauncherParts, ModelBind, Podman, PodmanHost, ReserveError, Running,
    ScanLimits, SessionDirs, SessionId, SessionPaths, Sessions, TASK_VAR, UNLOAD_EVENT, UserIds,
    VerifiedModel, WorkspaceRequest, resolve_podman,
};

use sallyd::session::{Registry, RegistryParts};

use super::Fx;

/// The base image CI pulls by digest; everything else is built from it without a network.
pub const BASE: &str = "docker.io/library/alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc";
/// Container name prefixes of every role and of its mount-link probe (`sp-ws-`, `sp-h-`,
/// `sp-infer-`, each also after `sp-probe-`; then the session id).
const PREFIXES: [&str; 6] = [
    "sp-ws-",
    "sp-h-",
    "sp-infer-",
    "sp-probe-ws-",
    "sp-probe-h-",
    "sp-probe-infer-",
];
/// What an instance of these tests gets, unless the test says otherwise, and the total memory of
/// the host its launch is told of.
pub const ENGINE_MEMORY: ByteSize = ByteSize::from_bytes(ByteSize::GIB);
pub const HOST_MEMORY: ByteSize = ByteSize::from_bytes(16 * ByteSize::GIB);
/// The `runtime.timeout` of an instance's session: the default one.
const ENGINE_TIMEOUT: Duration = Duration::from_secs(7200);
/// The red-team syscall probe inside the test image (`tests/redteam/probe/probe.c`).
pub const PROBE: &str = "/usr/local/bin/sp-probe";

pub fn podman(args: &[&str]) -> std::process::Output {
    Command::new("podman")
        .args(args)
        .output()
        .expect("podman must be installed")
}

pub fn executable(path: &Path, body: &[u8]) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The output channel of a harness that a test launches by itself, without the start of a session
/// (`session/channel.rs`): `out.sock` in `sockets`, the folder the harness gets as its socket
/// folder, whose connections are taken and read to their end until one harness has made its three,
/// each under a name of its own. Then it is removed, so that the folder holds what the session put
/// there. A name that comes again is the next harness's, after one that ended before its third.
/// Nothing without that folder: such a launch is refused.
pub fn take_output(sockets: &Path) {
    take_output_to(sockets, None);
}

/// [`take_output`], and each connection's bytes, its name first, sent to `to` at its end.
pub fn take_output_to(sockets: &Path, to: Option<std::sync::mpsc::Sender<Vec<u8>>>) {
    let Ok(dir) = std::fs::File::open(sockets) else {
        return;
    };
    // Through its fd: the fixture's paths are longer than `SUN_LEN`.
    let at = Path::new("/proc/self/fd")
        .join(std::os::fd::AsRawFd::as_raw_fd(&dir).to_string())
        .join("out.sock");
    let bind = || std::os::unix::net::UnixListener::bind(&at);
    let listener = match bind() {
        Ok(l) => l,
        // The one of an earlier request, which no harness has made its three connections to.
        Err(_) if at.exists() => return,
        // One that its harness had used, and which has just gone.
        Err(_) => bind().expect("out.sock"),
    };
    std::thread::spawn(move || {
        let mut named = Vec::new();
        while named.len() < 3 {
            let (mut c, _) = listener.accept().unwrap();
            let mut name = [0];
            if std::io::Read::read_exact(&mut c, &mut name).is_err() {
                continue; // Its harness ended before it named it.
            }
            if named.contains(&name) {
                named.clear();
            }
            named.push(name);
            let to = to.clone();
            std::thread::spawn(move || {
                let Some(to) = to else {
                    let _ = std::io::copy(&mut c, &mut std::io::sink());
                    return;
                };
                let mut said = name.to_vec();
                std::io::Read::read_to_end(&mut c, &mut said).unwrap();
                let _ = to.send(said);
            });
        }
        // The session may be gone by now, and its folder with it.
        let _ = std::fs::remove_file(&at);
        drop(dir);
    });
}

/// Waits until a harness with the socket folder `sockets` has its output channel ([`take_output`]).
pub async fn output_taken(sockets: &Path) {
    let at = sockets.join("out.sock");
    for _ in 0..600 {
        if !at.exists() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the harness never opened its output connections");
}

/// What a harness's `argv` mounts as its socket folder; `None` for another role's.
fn harness_folder(argv: &[String]) -> Option<PathBuf> {
    argv.iter().find(|a| *a == TASK_VAR)?;
    let spec = argv.iter().find_map(|a| a.split_once(":/run/sallyport:"));
    Some(PathBuf::from(spec?.0))
}

/// A podman wrapper at `<at>/podman`, whose script is `body(at, real)` with both paths as text.
/// The scripts write the paths unescaped, so neither may hold a quote, a backslash or a space.
pub fn wrap_podman(at: &Path, real: &Path, body: impl FnOnce(&str, &str) -> String) -> PathBuf {
    let (at, real) = (at.display().to_string(), real.display().to_string());
    for p in [&at, &real] {
        assert!(
            !p.contains(['\'', '"', '\\', ' ']),
            "the test writes {p:?} into a script unescaped"
        );
    }
    let bin = PathBuf::from(&at).join("podman");
    executable(&bin, body(&at, &real).as_bytes());
    bin
}

/// A podman whose `start` (`<flag> <mounts file> start <container>`, the launcher's one) also
/// attaches to the container until its end, for at most a minute, and leaves what it wrote in
/// `<at>/output` and its exit status in `<at>/status`: an ended container is removed at once, and
/// can be asked for neither after that. Otherwise the real one.
fn attaching_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nif [ \"$3\" = start ] && [ $# -eq 4 ]; then\n\
             timeout 60 '{real}' \"$1\" \"$2\" start --attach \"$4\" >'{at}/output' 2>&1\n\
             echo $? >'{at}/status'\n\
             exit 0\nfi\n\
             exec '{real}' \"$@\"\n"
        )
    })
}

/// The exit status and the output of the one container that `launch` starts, which ends by itself
/// at once: every check of the launch passes, it is started, and the launcher's look after that
/// finds it ended.
#[allow(dead_code)] // Only the image job's tests read what an ended command wrote.
pub async fn ended<T>(
    tag: &str,
    launch: impl AsyncFnOnce(Lx) -> Result<T, LaunchError>,
) -> (i32, String) {
    let at = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ended-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).unwrap();
    let _removed = RemoveOnDrop(at.clone());
    let x = Lx::with_podman(|real| attaching_podman(&at, real));
    match launch(x).await {
        Ok(_) => panic!("{tag}: the container is still running"),
        Err(e) => assert!(matches!(e, LaunchError::NotRunning(_)), "{tag}: {e:?}"),
    }
    let read = |name: &str| std::fs::read_to_string(at.join(name)).unwrap();
    let status = read("status").trim().parse().unwrap();
    // `timeout`'s own status, which says that the container did not end.
    assert_ne!(status, 124, "{tag}: still running after a minute");
    (status, read("output"))
}

/// The spec of an instance `id` on the test image, serving `model`, with the limits above.
#[allow(dead_code)] // Only the tests that build an inference argv themselves.
pub fn engine_spec(id: &str, model: ModelBind) -> InferenceSpec {
    InferenceSpec {
        session: SessionId::parse(id).unwrap(),
        model,
        image: test_image(),
        engine: Engine::Processor,
        context: 512,
        cpus: Cpus::from_millis(1000),
        memory: ENGINE_MEMORY,
        host_memory: HOST_MEMORY,
        timeout: ENGINE_TIMEOUT,
    }
}

/// Removes a test's directory when dropped.
pub struct RemoveOnDrop(pub PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The probe, compiled static from the red-team tree. It goes into the throwaway test images, and
/// the controls of RT-FS-24, RT-FS-27 and RT-GPU-05 run it on the host with no filter. Test-only: it
/// is part of no product binary and no release image (CONTRIBUTING.md).
pub fn probe_binary(out: &Path) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/redteam/probe/probe.c");
    let status = Command::new("cc")
        .args(["-static", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(out)
        .arg(&src)
        .status()
        .expect("a C compiler (cc) must be installed");
    assert!(status.success(), "cc {}", src.display());
}

/// This run's id: `SALLYPORT_TEST_RUN` when `scripts/test-run.sh` set it (a malformed value
/// panics, never falls back), otherwise a per-process token of the same shape.
/// Every container name a fixture makes carries it ([`Lx::scope`]), so the wrapper's sweep finds
/// exactly this run's leftovers and a reused pid never meets another run's.
pub fn run_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        resolve_run_id(std::env::var("SALLYPORT_TEST_RUN"), random_run_id)
            .unwrap_or_else(|e| panic!("{e}"))
    })
}

/// The run id from the variable's value: unset → `random()`; set → it must parse as a run id,
/// including a value that is not UTF-8 (it panics in [`run_id`], never falls back).
pub fn resolve_run_id(
    var: Result<String, std::env::VarError>,
    random: impl FnOnce() -> String,
) -> Result<String, String> {
    let bad = |v: &dyn std::fmt::Debug| format!("SALLYPORT_TEST_RUN must be 8 of [a-z0-9]: {v:?}");
    match var {
        Ok(v) => parse_run_id(&v).map(str::to_owned).ok_or_else(|| bad(&v)),
        Err(std::env::VarError::NotPresent) => Ok(random()),
        Err(std::env::VarError::NotUnicode(v)) => Err(bad(&v)),
    }
}

/// 8 characters of `[a-z0-9]` from `/dev/urandom` (a slight modulo bias is fine: a label that
/// keeps concurrent runs apart, not a secret).
pub fn random_run_id() -> String {
    let mut b = [0u8; 8];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut b).unwrap();
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
    b.iter()
        .map(|x| char::from(alphabet[usize::from(*x) % alphabet.len()]))
        .collect()
}

/// `s` if it is a run id: exactly 8 of `[a-z0-9]` (no dash, so `t<run>-` ends the run part).
pub fn parse_run_id(s: &str) -> Option<&str> {
    (s.len() == 8
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
    .then_some(s)
}

/// The run part of test image tags: the wrapper's id, or `local` for ad-hoc runs, whose images
/// stay cached and are never swept.
pub fn image_run() -> &'static str {
    if std::env::var_os("SALLYPORT_TEST_RUN").is_some() {
        run_id()
    } else {
        "local"
    }
}

pub use super::locks::*;

/// Builds `localhost/<name>:<run>-<input key>` once and returns that tag and
/// `localhost/<name>@sha256:…`.
/// `<run>` is [`image_run`]; the key is a hash of every input (the base reference, the entry,
/// the stand-in, the probe source). The build runs under the per-user image lock: a process
/// finding the tag reuses it. So a tag never moves to another image, and an earlier process's
/// `name@digest` always resolves (CI saw "image not known" when parallel builds re-tagged one
/// name). Each run owns its tags: `scripts/test-run.sh` untags only its own afterwards, and
/// `--layers=false` leaves no untagged intermediate images.
fn build(name: &str, entry: Entry) -> (String, String) {
    build_with(name, entry, "", None)
}

/// What an image carries at the relay's entry path, [`ENTRY_PATH`]. Never a script: a test
/// image's entry is the real relay binary, or nothing.
#[derive(Clone, Copy, Hash)]
enum Entry {
    /// The real relay, as every shipped image does.
    Relay,
    /// No file at all: the entry's `execve` fails as soon as the container starts.
    Absent,
}

/// The entry path of the workspace and harness containers (sallyd's argv builder names it).
pub const ENTRY_PATH: &str = "/opt/sallyport/sally-shim";
/// The harness command the relay runs as its child; in the test images, an idle stand-in.
pub const HARNESS_PATH: &str = "/opt/sallyport/harness";

/// As [`build`], with a bundled image's labels ([`labelled`]) and `extra` appended to the
/// Containerfile and, when `format` is set, built in that image format instead of the default OCI
/// one (all are part of the input key).
fn build_with(name: &str, entry: Entry, extra: &str, format: Option<&str>) -> (String, String) {
    build_of(name, entry, &labelled(extra), format, &[])
}

/// `extra` behind the labels a bundled image carries: this tree's contract number and, as an
/// inference image, the engine commit of the model checks. Every test image has both but the two
/// below; `extra` may set them again.
fn labelled(extra: &str) -> String {
    let commit = sally_core::model::ENGINE_COMMIT;
    format!(
        "{}LABEL sallyport.engine-commit={commit}\n{extra}",
        contract_label()
    )
}

/// The Containerfile line of a bundled image's contract label, with this tree's number. A test
/// image whose `extra` begins another stage sets it again there: the last stage has only its own.
pub fn contract_label() -> String {
    let n = sally_core::image_contract::IMAGE_CONTRACT;
    format!("LABEL sallyport.contract={n}\n")
}

/// As [`test_image`], without the label that names its engine commit.
#[allow(dead_code)] // Only the test of an inference image's label.
pub fn image_without_engine_label() -> ImageRef {
    unlabelled(&contract_label())
}

/// As [`test_image`], with neither label.
#[allow(dead_code)] // Only the tests of a bundled image's contract.
pub fn image_without_labels() -> ImageRef {
    unlabelled("")
}

/// The tag of [`image_without_labels`].
#[allow(dead_code)] // Only the daemon's test of a bundled image's contract.
pub fn image_without_labels_tag() -> String {
    build_of("sallyport-test", Entry::Relay, "", None, &[]).0
}

fn unlabelled(extra: &str) -> ImageRef {
    let (_, pinned) = build_of("sallyport-test", Entry::Relay, extra, None, &[]);
    ImageRef::parse(&pinned).unwrap()
}

/// As [`build_with`], with the stand-in engine's binary `engine` as the file `engine` that
/// `extra` may copy (empty: none).
fn build_of(
    name: &str,
    entry: Entry,
    extra: &str,
    format: Option<&str>,
    engine: &[u8],
) -> (String, String) {
    use std::hash::{Hash, Hasher};
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/redteam/probe/probe.c");
    let shim = shim_binary();
    let mut h = std::hash::DefaultHasher::new();
    (entry, STAND_IN, std::fs::read(&src).unwrap(), shim).hash(&mut h);
    // The whole Containerfile, `extra` included, so any change to it builds a new image.
    containerfile(entry, extra).hash(&mut h);
    // After `extra`, and tagged by `Option`, so no `extra` reads as a format.
    format.hash(&mut h);
    engine.hash(&mut h);
    let tag = format!("localhost/{name}:{}-{:016x}", image_run(), h.finish());
    let _held = lock("test-image", true);
    if !podman(&["image", "exists", &tag]).status.success() {
        build_image(&tag, entry, shim, extra, format, engine);
    }
    let out = podman(&["image", "inspect", "--format", "{{.Digest}}", &tag]);
    assert!(
        out.status.success(),
        "inspect: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pinned = format!(
        "localhost/{name}@{}",
        String::from_utf8_lossy(&out.stdout).trim()
    );
    (tag, pinned)
}

/// The test images' Containerfile, with `extra` appended: the one text both the build and the
/// image's input key read.
fn containerfile(entry: Entry, extra: &str) -> String {
    let entry = match entry {
        Entry::Relay => format!("COPY entry {ENTRY_PATH}\n"),
        Entry::Absent => String::new(),
    };
    format!(
        "FROM {BASE}\nCOPY sally-shim {SHIM}\n{entry}COPY harness {HARNESS_PATH}\nCOPY \
         llama-server /usr/local/bin/llama-server\nCOPY probe {PROBE}\n{extra}"
    )
}

/// The stand-in for `llama-server` and for the harness's command: it idles.
pub const STAND_IN: &str = "#!/bin/sh\nexec sleep 2147483647\n";

/// Every image carries the relay at [`SHIM`] (for the tests' own `--stdio` use) and, unless
/// `entry` says otherwise, at [`ENTRY_PATH`]; the idle stand-in at [`HARNESS_PATH`] and as
/// `llama-server`; and the probe.
fn build_image(
    tag: &str,
    entry: Entry,
    shim: &[u8],
    extra: &str,
    format: Option<&str>,
    engine: &[u8],
) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("test-image-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("Containerfile"), containerfile(entry, extra)).unwrap();
    executable(&dir.join("sally-shim"), shim);
    if let Entry::Relay = entry {
        executable(&dir.join("entry"), shim);
    }
    executable(&dir.join("harness"), STAND_IN.as_bytes());
    executable(&dir.join("llama-server"), STAND_IN.as_bytes());
    probe_binary(&dir.join("probe"));
    if !engine.is_empty() {
        executable(&dir.join("engine"), engine);
    }
    let mut args = vec![
        "build",
        "--pull=never",
        "--network=none",
        "--layers=false",
        "--timestamp",
        "0",
        "-q",
    ];
    if let Some(f) = format {
        args.extend(["--format", f]);
    }
    args.extend(["-t", tag, dir.to_str().unwrap()]);
    let out = podman(&args);
    assert!(
        out.status.success(),
        "build: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `localhost/sallyport-test@sha256:…`: the base image, the relay as the entry, a harness
/// command and a `llama-server` that both idle, and the probe.
pub fn test_image() -> ImageRef {
    ImageRef::parse(&test_image_built().1).unwrap()
}

/// The tag [`test_image`] was built under: `localhost/sallyport-test:<run>-<input key>`.
pub fn test_image_tag() -> &'static str {
    &test_image_built().0
}

fn test_image_built() -> &'static (String, String) {
    static IMAGE: OnceLock<(String, String)> = OnceLock::new();
    IMAGE.get_or_init(|| build("sallyport-test", Entry::Relay))
}

/// Where every test image keeps a second copy of the relay, for a test's own `--stdio` use.
pub const SHIM: &str = "/usr/local/bin/sally-shim";

/// A shell command for inside a container that prints the relay's old readiness line,
/// `sally-shim: listening on 127.0.0.1:<port>`, once a socket listens on that loopback port
/// (IPv4, by `/proc/net/tcp`), and nothing before. The relay is the container's entry, so its
/// stderr is no longer in a file a test can read; the readiness checks keep their assertion.
/// Any listener on that port satisfies it, not only the relay: it is a readiness wait, not
/// proof that the relay started (the shim's own binary tests hold its real readiness line).
pub fn listening(port: u16) -> String {
    format!(
        "grep -qs ': 0100007F:{port:04X} 00000000:0000 0A ' /proc/net/tcp && \
         echo 'sally-shim: listening on 127.0.0.1:{port}'"
    )
}

/// The static shim, built once per test process as `make shim` builds the shipped one. A
/// missing musl target or a failed build fails the test.
pub fn shim_binary() -> &'static [u8] {
    static SHIM_BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    SHIM_BYTES.get_or_init(shim_build)
}

fn shim_build() -> Vec<u8> {
    static_build("sally-shim", &["-p", "sally-shim"])
}

/// The stand-in engine (`crates/sally-shim/examples/stand_in_engine.rs`), built as the shim is.
fn engine_binary() -> &'static [u8] {
    static ENGINE_BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    ENGINE_BYTES.get_or_init(|| {
        let what = ["-p", "sally-shim", "--example", "stand_in_engine"];
        static_build("examples/stand_in_engine", &what)
    })
}

/// As [`test_image`], whose `llama-server` is the stand-in engine in `mode` (its own source
/// names the modes).
#[allow(dead_code)] // Only the tests of a session with a model run an engine that answers.
pub fn engine_image(mode: &str) -> ImageRef {
    let extra = format!(
        "COPY engine /usr/local/bin/llama-server\nRUN echo '{mode}' > /etc/stand-in-engine\n"
    );
    let (_, pinned) = build_of(
        "sallyport-test",
        Entry::Relay,
        &labelled(&extra),
        None,
        engine_binary(),
    );
    ImageRef::parse(&pinned).unwrap()
}

/// The release binary `out` of a static build of `what`.
fn static_build(out: &str, what: &[&str]) -> Vec<u8> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let target = "x86_64-unknown-linux-musl";
    // Its own target directory: `cargo test` holds the workspace one's lock while tests run.
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("shim-build");
    let status = Command::new(cargo)
        .current_dir(&root)
        .args(["build", "-q", "--locked", "--release", "--target", target])
        .args(what)
        .arg("--target-dir")
        .arg(&dir)
        // A plain release build even under coverage or a wrapper (Rust review L11).
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_RUSTFLAGS")
        .env_remove("CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .status()
        .expect("cargo must run");
    assert!(status.success(), "building the musl {out} failed");
    std::fs::read(dir.join(format!("{target}/release/{out}"))).unwrap()
}

/// The image of the proxy-mode tests. Every test image's entry is the relay, which sallyd's
/// argv starts with the normative listener (`127.0.0.1:3128=/run/sallyport/net.sock`) in proxy
/// mode, so this is [`test_image`]; [`listening`] tells when it is ready.
pub fn net_image() -> ImageRef {
    test_image()
}

/// As [`test_image`], but with no file at the entry path, so `execve` fails as soon as the
/// container starts, with no start-up to race the launcher's grace period (PROBE_NOTES, "The
/// relay as the container's entry").
pub fn exiting_image() -> ImageRef {
    static IMAGE: OnceLock<String> = OnceLock::new();
    let r = IMAGE.get_or_init(|| build("sallyport-test-exit", Entry::Absent).1);
    ImageRef::parse(r).unwrap()
}

/// As [`test_image`], with Containerfile lines `extra` (an image config or root filesystem an
/// attacker chose). Same name, its own tag (the input key differs), so `scripts/test-run.sh`
/// untags it with the run's other test images.
pub fn image_with(extra: &str) -> ImageRef {
    let (_, pinned) = build_with("sallyport-test", Entry::Relay, extra, None);
    ImageRef::parse(&pinned).unwrap()
}

/// As [`image_with`], built in Docker format.
#[allow(dead_code)] // Only the image-metadata and image build tests build one.
pub fn docker_image_with(extra: &str) -> ImageRef {
    let (_, pinned) = build_with("sallyport-test", Entry::Relay, extra, Some("docker"));
    ImageRef::parse(&pinned).unwrap()
}

/// Records every audit entry's event name and arguments; appends of the events named by
/// [`Events::fail`] fail, unrecorded.
#[derive(Default)]
pub struct Events(
    Mutex<Vec<(String, serde_json::Value)>>,
    Mutex<Vec<&'static str>>,
    /// Appends of these events wait (outside every lock) until released.
    Mutex<Vec<&'static str>>,
    /// The event of each append waiting in a hold now, one per append.
    Mutex<Vec<String>>,
    /// Every recorded entry's `Debug` form (which shows its session id), oldest first.
    Mutex<Vec<String>>,
);

impl AuditSink for Events {
    fn append(&self, e: NewEntry, _: AuditLevel) -> Result<(), AuditError> {
        let mut parked = false;
        while self.2.lock().unwrap().contains(&e.event()) {
            if !parked {
                parked = true;
                self.3.lock().unwrap().push(e.event().to_owned());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if parked {
            let mut p = self.3.lock().unwrap();
            if let Some(at) = p.iter().position(|x| x == e.event()) {
                p.remove(at);
            }
        }
        if self.1.lock().unwrap().contains(&e.event()) {
            return Err(AuditError::InvalidEntry("fake failure"));
        }
        // The args as a writer with no secrets writes them, declared texts included.
        let args = e.resolved(&sally_core::audit::Redactor::default());
        self.4.lock().unwrap().push(format!("{e:?}"));
        self.0.lock().unwrap().push((e.event().to_owned(), args));
        Ok(())
    }
}

impl Events {
    /// From now on, appends of `events` fail (an empty list: none does).
    #[allow(dead_code)] // Not every test binary that includes this module fails appends.
    pub fn fail(&self, events: &[&'static str]) {
        *self.1.lock().unwrap() = events.to_vec();
    }

    /// From now on, appends of `events` wait until released (an empty list: none does).
    #[allow(dead_code)] // Not every test binary that includes this module holds appends.
    pub fn hold(&self, events: &[&'static str]) {
        *self.2.lock().unwrap() = events.to_vec();
    }

    /// [`hold`](Self::hold), and a guard that lifts every hold when dropped: a failed assertion
    /// inside the held window then fails the test instead of hanging it (a parked append is a
    /// blocking task, which the runtime's drop waits for).
    #[allow(dead_code)] // Not every test binary that includes this module holds appends.
    pub fn held(&self, events: &[&'static str]) -> Unhold<'_> {
        self.hold(events);
        Unhold(self)
    }
}

/// Lifts every hold of its [`Events`] when dropped ([`Events::held`]).
pub struct Unhold<'a>(&'a Events);

impl Drop for Unhold<'_> {
    fn drop(&mut self) {
        self.0.hold(&[]);
    }
}

/// The longest [`Events::until_parked`] waits. A test may begin that wait before its container is
/// launched, so it covers a whole launch on a loaded machine; it ends as soon as the entry waits.
const PARKED_BOUND: std::time::Duration = std::time::Duration::from_secs(60);

impl Events {
    /// Waits until `n` appends of `event` are waiting in a hold; panics after [`PARKED_BOUND`].
    #[allow(dead_code)] // Not every test binary that includes this module holds appends.
    pub async fn until_parked(&self, event: &str, n: usize) {
        self.until_parked_as(event, n, "hold").await;
    }

    /// [`Self::until_parked`], with `who` leading the failure message (`control` for a
    /// control's wait).
    #[allow(dead_code)] // Not every test binary that includes this module holds appends.
    pub async fn until_parked_as(&self, event: &str, n: usize, who: &str) {
        let end = std::time::Instant::now() + PARKED_BOUND;
        loop {
            let now = self
                .3
                .lock()
                .unwrap()
                .iter()
                .filter(|e| *e == event)
                .count();
            if now == n {
                return;
            }
            assert!(
                std::time::Instant::now() < end,
                "{who}: {n} appends of {event} never waited in the hold ({now} do)"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    pub fn list(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(e, _)| e.clone())
            .collect()
    }

    /// Every entry's event name and arguments, oldest first.
    pub fn all(&self) -> Vec<(String, serde_json::Value)> {
        self.0.lock().unwrap().clone()
    }

    /// Every recorded entry's `Debug` form (event, session id; arguments omitted), oldest first.
    #[allow(dead_code)] // Not every test binary that includes this module reads them.
    pub fn debug(&self) -> Vec<String> {
        self.4.lock().unwrap().clone()
    }

    /// The arguments of the last entry named `event`.
    pub fn args(&self, event: &str) -> Option<serde_json::Value> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(e, _)| e == event)
            .map(|(_, a)| a.clone())
    }
}

/// The `harness.exit`, `infer.unload`, `session.stop`, `sandbox.stop` and `session.closed` of
/// `all`, a `sandbox.stop` with its container's role. Nothing else of an end, such as a failed
/// stop's entry.
#[allow(dead_code)] // Only the tests of a harness's and an instance's end read them.
pub fn ends(all: &[(String, serde_json::Value)]) -> Vec<String> {
    let kept = [
        HARNESS_EXIT_EVENT,
        UNLOAD_EVENT,
        "session.stop",
        "sandbox.stop",
        "session.closed",
    ];
    all.iter()
        .filter(|(e, _)| kept.contains(&e.as_str()))
        .map(|(e, a)| match (e.as_str(), a["role"].as_str()) {
            ("sandbox.stop", Some(role)) => format!("{e} {role}"),
            _ => e.clone(),
        })
        .collect()
}

/// A redactor target that keeps the last redactor it was given.
#[derive(Default)]
pub struct Swapped(Mutex<Option<sally_core::audit::Redactor>>);

impl sallyd::session::secrets::RedactorTarget for Swapped {
    fn set_redactor(&self, redactor: sally_core::audit::Redactor) {
        *self.0.lock().unwrap() = Some(redactor);
    }
}

impl Swapped {
    /// `text` through the last redactor swapped in (unchanged before the first).
    pub fn redact(&self, text: &str) -> String {
        self.0
            .lock()
            .unwrap()
            .as_ref()
            .map_or(text.to_owned(), |r| r.redact_str(text).into_owned())
    }
}

/// What a fixture's launcher varies from production.
#[derive(Clone)]
struct Knobs {
    /// The failed-launch cleanup's pauses.
    cleanup: CleanupSchedule,
    /// The uid the trust roots file must have (`None`: the test's own).
    roots_owner: Option<u32>,
    /// What the launcher is told `images.lock` names (nothing, as without a lock).
    bundled: Bundled,
    /// The file that each launch reads as the host's `core_pattern` (`None`: the host's own).
    core_pattern: Option<PathBuf>,
    /// How a launch finds the graphics card. Only the tests that are run by hand give the host's own
    /// search; no other test starts anything on a card.
    find_card: FindCard,
    /// How long that may take.
    look_limit: std::time::Duration,
}

/// The answer of a host without a graphics card.
pub fn no_card(_: &Looking) -> Result<Card, CardError> {
    Err(CardError::Unsupported("the test's host has none".into()))
}

impl Knobs {
    const PRODUCTION: Self = Self {
        cleanup: CleanupSchedule::PRODUCTION,
        roots_owner: None,
        bundled: Bundled {
            workspace: None,
            harness: None,
            inference: None,
            inference_gpu: None,
            engine_commit: None,
        },
        core_pattern: None,
        find_card: no_card,
        look_limit: LOOK_LIMIT,
    };
}

/// `image` as an `images.lock` names it that gives `commit` as its engine's, or none.
#[allow(dead_code)] // Only the tests that launch an instance, or a session with a model.
pub fn engine_built_from(image: ImageRef, commit: Option<&str>) -> EngineImage {
    let lock = commit.map(|c| parse_lock(format!("engine_commit={c}\n").as_bytes()).unwrap());
    let lock = Bundled {
        inference: Some(image),
        ..lock.unwrap_or_default()
    };
    lock.engine().unwrap()
}

/// `image` as an `images.lock` of this version names it: its engine is the model checks' own.
#[allow(dead_code)] // Only the tests that launch an instance, or a session with a model.
pub fn as_engine(image: ImageRef) -> EngineImage {
    engine_built_from(image, Some(sally_core::model::ENGINE_COMMIT))
}

pub struct Lx {
    pub f: Fx,
    pub launcher: Arc<Launcher>,
    pub podman: Podman,
    pub runtime: CheckedRuntime,
    pub events: Arc<Events>,
    pub xdg: PathBuf,
    /// The directory the launcher is told holds the audit log (`LauncherParts::audit_dir`).
    #[allow(dead_code)] // Only the floor tests fill its filesystem.
    pub audit_dir: PathBuf,
    /// The fake network side of every session's egress listener.
    pub egress: Arc<super::egress::FakeEgress>,
    /// The launcher's egress starter: [`Self::egress`], and a switch that makes the next start
    /// panic on the launch task.
    #[allow(dead_code)] // Only the unwound-launch tests switch it on.
    pub starter: Arc<super::egress::Starter>,
    /// The launcher's spawner: every launch task, and a switch that ends the next one at a
    /// chosen step ([`super::steps::Steps::arm_next`]).
    #[allow(dead_code)] // Only the lost-launch tests arm it.
    pub steps: Arc<super::steps::Steps>,
    /// The launcher's live sessions, for a test that reads whether one still holds its claim.
    #[allow(dead_code)] // Only the lost-launch tests read it.
    pub sessions: Arc<Sessions>,
    /// The launcher's live secrets, and the last redactor they swapped in. The test sink
    /// ([`Events`]) never applies it, so no red-team row is passed by a redaction it does not
    /// name.
    pub redactors: Arc<sallyd::session::secrets::Redactors>,
    pub redacted: Arc<Swapped>,
    /// An operational log that is the redactors' second target, as the daemon's is, and what it
    /// wrote: a registry built over it (`registry_logged`) shows what production's oplog
    /// redacts.
    pub oplog: sallyd::oplog::Oplog,
    pub oplog_lines: super::Lines,
    /// Prefix of every session id this fixture makes: `t<run>-<pid>-<n>`, with [`run_id`],
    /// so every container name carries the run and `Drop` and the wrapper's
    /// sweep remove only their own.
    pub scope: String,
    /// This fixture's installation id: the label of every container its launcher creates.
    pub installation: Installation,
    /// The launcher's crash receiver: a panic in a task it spawns (a failed launch's retried
    /// cleanup) is read here ([`Lx::assert_no_crash`]), as `sallyd` reads its own.
    crashes: Mutex<sallyd::daemon::crash::CrashReceiver>,
    /// The shared I/O lock ([`io_lock`]); released after `Drop` has removed the containers.
    _io: Option<std::fs::File>,
}

fn host_env(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from)
}

/// The OCI runtime the tests use; `SALLYPORT_TEST_RUNTIME` overrides `/usr/bin/crun`.
pub fn test_runtime() -> PathBuf {
    PathBuf::from(
        std::env::var("SALLYPORT_TEST_RUNTIME").unwrap_or_else(|_| "/usr/bin/crun".into()),
    )
}

impl Lx {
    pub fn new() -> Self {
        Self::build(None, None, None, DiskFloor::default(), Some(io_lock(false)))
    }

    /// `runtime`: the OCI runtime podman is given (default: [`test_runtime`]).
    pub fn with_runtime(runtime: &Path) -> Self {
        Self::build(
            None,
            Some(runtime),
            None,
            DiskFloor::default(),
            Some(io_lock(false)),
        )
    }

    /// `wrap` turns the real podman binary into the one the launcher runs (a test wrapper that
    /// ends by running the real one). The wrapper enters as `sandbox.podman_path` would name it:
    /// the root-or-user checks, never the system search's root rule.
    pub fn with_podman(wrap: impl FnOnce(&Path) -> PathBuf) -> Self {
        Self::with_home_and_podman(None, wrap)
    }

    /// [`with_podman`](Self::with_podman), with `cleanup` as the failed-launch cleanup's
    /// pauses in place of the production schedule, passed in as `sallyd` passes its own.
    #[allow(dead_code)] // Only the cleanup tests shorten the schedule.
    pub fn with_podman_and_cleanup(
        wrap: impl FnOnce(&Path) -> PathBuf,
        cleanup: CleanupSchedule,
    ) -> Self {
        let real = resolve_podman(None).unwrap().path().to_owned();
        Self::build_as(
            None,
            None,
            Some(wrap(&real)),
            DiskFloor::default(),
            Some(io_lock(false)),
            None,
            Knobs {
                cleanup,
                ..Knobs::PRODUCTION
            },
        )
    }

    /// [`with_podman`](Self::with_podman), with a launcher that is told `bundled` is what
    /// `images.lock` names.
    #[allow(dead_code)] // Only the tests of a bundled image's contract have a lock.
    pub fn with_podman_and_lock(wrap: impl FnOnce(&Path) -> PathBuf, bundled: Bundled) -> Self {
        let real = resolve_podman(None).unwrap().path().to_owned();
        Self::build_as(
            None,
            None,
            Some(wrap(&real)),
            DiskFloor::default(),
            Some(io_lock(false)),
            None,
            Knobs {
                bundled,
                ..Knobs::PRODUCTION
            },
        )
    }

    /// [`with_podman`](Self::with_podman), with a launcher that reads the file at `core_pattern`
    /// as the host's: only root sets the real one.
    #[allow(dead_code)] // Only RT-FS-27 changes what the host does with core dumps.
    pub fn with_podman_and_core_pattern(
        wrap: impl FnOnce(&Path) -> PathBuf,
        core_pattern: PathBuf,
    ) -> Self {
        let real = resolve_podman(None).unwrap().path().to_owned();
        Self::build_as(
            None,
            None,
            Some(wrap(&real)),
            DiskFloor::default(),
            Some(io_lock(false)),
            None,
            Knobs {
                core_pattern: Some(core_pattern),
                ..Knobs::PRODUCTION
            },
        )
    }

    /// [`with_podman`](Self::with_podman), with a launcher that is given `find_card`'s answer when
    /// it looks for the graphics card.
    #[allow(dead_code)] // Only the tests of a launch on the card.
    pub fn with_podman_and_card(wrap: impl FnOnce(&Path) -> PathBuf, find_card: FindCard) -> Self {
        Self::with_podman_and_look(wrap, find_card, LOOK_LIMIT)
    }

    /// [`with_podman_and_card`](Self::with_podman_and_card), where each look at the driver's files
    /// may take `look_limit`.
    #[allow(dead_code)] // Only the tests of a launch on the card.
    pub fn with_podman_and_look(
        wrap: impl FnOnce(&Path) -> PathBuf,
        find_card: FindCard,
        look_limit: std::time::Duration,
    ) -> Self {
        let real = resolve_podman(None).unwrap().path().to_owned();
        Self::build_as(
            None,
            None,
            Some(wrap(&real)),
            DiskFloor::default(),
            Some(io_lock(false)),
            None,
            Knobs {
                find_card,
                look_limit,
                ..Knobs::PRODUCTION
            },
        )
    }

    /// [`with_podman`](Self::with_podman), and `podman_home` as the host `$HOME` hermetic podman
    /// is set up from (default: the real one).
    pub fn with_home_and_podman(
        podman_home: Option<PathBuf>,
        wrap: impl FnOnce(&Path) -> PathBuf,
    ) -> Self {
        let real = resolve_podman(None).unwrap().path().to_owned();
        Self::build(
            podman_home,
            None,
            Some(wrap(&real)),
            DiskFloor::default(),
            Some(io_lock(false)),
        )
    }

    /// `floor`: the launcher's free-space floor, as `sallyd`'s configuration would set it. For
    /// the disk-filling tests, whose caller already holds [`io_lock`] exclusively.
    pub fn with_floor(floor: DiskFloor) -> Self {
        Self::build(None, None, None, floor, None)
    }

    /// [`with_floor`](Self::with_floor), with a wrapper as in [`with_podman`](Self::with_podman).
    #[allow(dead_code)] // Only some of the disk tests hold podman.
    pub fn with_floor_and_podman(floor: DiskFloor, wrap: impl FnOnce(&Path) -> PathBuf) -> Self {
        Self::with_floor_podman_and_cleanup(floor, wrap, CleanupSchedule::PRODUCTION)
    }

    /// [`with_floor_and_podman`](Self::with_floor_and_podman), with `cleanup` as the pauses of a
    /// failed launch's cleanup.
    #[allow(dead_code)] // Only the floor's tests hold podman back.
    pub fn with_floor_podman_and_cleanup(
        floor: DiskFloor,
        wrap: impl FnOnce(&Path) -> PathBuf,
        cleanup: CleanupSchedule,
    ) -> Self {
        let real = resolve_podman(None).unwrap().path().to_owned();
        let knobs = Knobs {
            cleanup,
            ..Knobs::PRODUCTION
        };
        Self::build_as(None, None, Some(wrap(&real)), floor, None, None, knobs)
    }

    /// The egress starter requires the trust roots file to be owned by `owner` instead of the
    /// test's own uid (RT-SEC-16's owner case).
    #[allow(dead_code)] // Only RT-SEC-16 changes the required owner.
    pub fn with_roots_owner(owner: u32) -> Self {
        Self::build_as(
            None,
            None,
            None,
            DiskFloor::default(),
            Some(io_lock(false)),
            None,
            Knobs {
                roots_owner: Some(owner),
                ..Knobs::PRODUCTION
            },
        )
    }

    /// The next `sallyd` of this fixture's installation (same id, so the same label): a new
    /// launcher with no live sessions, as after a crash.
    #[allow(dead_code)] // Only the orphan tests play a second sallyd.
    pub fn next_sallyd(&self) -> Self {
        Self::build_as(
            None,
            None,
            None,
            DiskFloor::default(),
            Some(io_lock(false)),
            Some(self.installation.clone()),
            Knobs::PRODUCTION,
        )
    }

    /// [`next_sallyd`](Self::next_sallyd) over a podman wrapper, as
    /// [`with_podman`](Self::with_podman). Its `Drop` still removes leftovers through the real
    /// podman, never the wrapper.
    #[allow(dead_code)] // Only the orphan tests play a second sallyd over a wrapper.
    pub fn next_sallyd_with_podman(&self, wrap: impl FnOnce(&Path) -> PathBuf) -> Self {
        let real = resolve_podman(None).unwrap().path().to_owned();
        Self::build_as(
            None,
            None,
            Some(wrap(&real)),
            DiskFloor::default(),
            Some(io_lock(false)),
            Some(self.installation.clone()),
            Knobs::PRODUCTION,
        )
    }

    fn build(
        podman_home: Option<PathBuf>,
        runtime: Option<&Path>,
        podman_bin: Option<PathBuf>,
        floor: DiskFloor,
        io: Option<std::fs::File>,
    ) -> Self {
        Self::build_as(
            podman_home,
            runtime,
            podman_bin,
            floor,
            io,
            None,
            Knobs::PRODUCTION,
        )
    }

    /// `installation`: `None` for a fresh one, so no two fixtures sweep each other's containers.
    fn build_as(
        podman_home: Option<PathBuf>,
        runtime: Option<&Path>,
        podman_bin: Option<PathBuf>,
        floor: DiskFloor,
        io: Option<std::fs::File>,
        installation: Option<Installation>,
        knobs: Knobs,
    ) -> Self {
        let installation =
            installation.unwrap_or_else(|| Installation::fresh().expect("an installation id"));
        let f = Fx::new();
        let xdg = f.root.join("run");
        std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o700)).unwrap();
        let real_home = host_env("HOME").unwrap();
        let host = PodmanHost {
            home: podman_home.unwrap_or_else(|| real_home.clone()),
            xdg_runtime_dir: host_env("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR"),
            xdg_data_home: Some(
                host_env("XDG_DATA_HOME").unwrap_or(real_home.join(".local/share")),
            ),
        };
        let runtime = CheckedRuntime::check(runtime.unwrap_or(&test_runtime())).unwrap();
        // Sallyport's own layout over the fixture's home: its state directory, and the audit
        // directory whose filesystem the floor watches for every session (RT-AG-09). This
        // fixture's audit sink is in memory; the directory is the audit log's only because the
        // launcher is told so.
        let layout = sally_core::paths::Paths::from_lookup(|k| {
            (k == "HOME").then(|| f.root.join("home").into_os_string())
        })
        .unwrap();
        std::fs::create_dir_all(layout.state()).unwrap();
        let audit_dir = layout.audit();
        std::fs::create_dir_all(&audit_dir).unwrap();
        std::fs::set_permissions(&audit_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = layout.state().join("podman");
        // A test wrapper enters as a configured podman, through the product's own resolution:
        // no root-rule bypass.
        let bin = resolve_podman(podman_bin.as_deref()).unwrap();
        let podman = Podman::setup(bin, &runtime, &state, &host).unwrap();
        // The product's own start-time read (RT-SUP-06), on a thread of its own: this fixture is
        // often built inside a test's runtime.
        let storage = {
            let p = podman.clone();
            std::thread::spawn(move || rt().block_on(sallyd::sandbox::read_storage(&p)))
                .join()
                .unwrap()
                .expect("podman's storage roots")
        };
        let events = Arc::new(Events::default());
        let egress = match knobs.roots_owner {
            Some(owner) => super::egress::fake_egress_owned(&f.root, owner),
            None => super::egress::fake_egress(&f.root),
        };
        let starter = super::egress::Starter::over(Arc::clone(&egress));
        let redacted = Arc::new(Swapped::default());
        let oplog_lines = super::Lines::default();
        let oplog = sallyd::oplog::Oplog::new(oplog_lines.clone());
        let redactors = Arc::new(sallyd::session::secrets::Redactors::new(vec![
            Arc::clone(&redacted) as Arc<dyn sallyd::session::secrets::RedactorTarget>,
            Arc::new(oplog.clone()) as Arc<dyn sallyd::session::secrets::RedactorTarget>,
        ]));
        let (crash, crashes) = sallyd::daemon::crash::CrashReporter::channel();
        // Well past what the test sessions need; the budget and the session limit are
        // unit-tested in `overlap.rs`.
        let sessions = Arc::new(Sessions::new(
            1 << 20,
            sallyd::sandbox::budget::MAX_LIVE_SESSIONS,
        ));
        let steps = super::steps::steps();
        let state = f.root.join("notes");
        std::fs::create_dir_all(&state).unwrap();
        let notes = sallyd::daemon::unaudited::Notes::open(&std::fs::File::open(&state).unwrap());
        let notes = notes.unwrap();
        let launcher = Launcher::new(LauncherParts {
            podman: podman.clone(),
            runtime: runtime.clone(),
            storage,
            ids: ids(),
            xdg_runtime_dir: xdg.clone(),
            audit_dir: audit_dir.clone(),
            sessions: Arc::clone(&sessions),
            audit: events.clone(),
            limits: ScanLimits::default(),
            disk_floor: floor,
            egress: starter.clone(),
            redactors: Arc::clone(&redactors),
            // The same readable oplog as the redactors' second target, so a test reads the
            // launcher's lines too (`session.closed` not audited, for one).
            oplog: oplog.clone(),
            installation: installation.clone(),
            bundled: knobs.bundled,
            crash,
            cleanup: knobs.cleanup,
            spawner: steps.clone(),
            notes: Arc::new(notes),
            core_pattern: knobs
                .core_pattern
                .unwrap_or_else(|| "/proc/sys/kernel/core_pattern".into()),
            find_card: knobs.find_card,
            look_limit: knobs.look_limit,
        });
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self {
            f,
            launcher,
            podman,
            runtime,
            events,
            xdg,
            audit_dir,
            egress,
            starter,
            steps,
            sessions,
            redactors,
            redacted,
            oplog,
            oplog_lines,
            scope: format!("t{}-{}-{n}", run_id(), std::process::id()),
            installation,
            crashes: Mutex::new(crashes),
            _io: io,
        }
    }

    /// Fails the test with the panic's task and text if a task the launcher spawned (a failed
    /// launch's retried cleanup) has panicked, so a test waiting on that task fails at once
    /// rather than at its bound. `Drop` checks it too.
    pub fn assert_no_crash(&self) {
        let got = self
            .crashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .try_recv();
        if let Ok(c) = got {
            panic!("task {} panicked: {}", c.task, c.payload);
        }
    }

    pub fn paths(&self, tag: &str) -> SessionPaths {
        self.session_paths(&format!("{}-{tag}", self.scope))
    }

    /// The directories of session `id` (one the registry made, or [`Lx::paths`]).
    pub fn session_paths(&self, id: &str) -> SessionPaths {
        SessionPaths::new(
            SessionId::parse(id).unwrap(),
            &self.xdg.join("sallyport"),
            &self.f.root.join("home/.local/share/sallyport"),
        )
        .unwrap()
    }

    /// A session registry over this fixture's launcher, appending to `audit`, its session ids
    /// scoped like [`Lx::paths`] (so `Drop` removes its containers).
    pub fn registry(
        &self,
        audit: Arc<dyn AuditSink>,
        default_image: Option<ImageRef>,
    ) -> Arc<Registry> {
        self.registry_logged(
            audit,
            default_image,
            sallyd::oplog::Oplog::new(std::io::sink()),
        )
    }

    /// [`registry`](Self::registry) with its operational log written to `oplog`; the production
    /// hub with no watcher, so every prompt is denied `no-approver`.
    pub fn registry_logged(
        &self,
        audit: Arc<dyn AuditSink>,
        default_image: Option<ImageRef>,
        oplog: sallyd::oplog::Oplog,
    ) -> Arc<Registry> {
        let hub = Arc::new(sallyd::approvals::hub::Hub::default());
        self.registry_hub(audit, default_image, oplog, hub)
    }

    /// [`registry_logged`](Self::registry_logged) with its prompts going to `hub`.
    pub fn registry_hub(
        &self,
        audit: Arc<dyn AuditSink>,
        default_image: Option<ImageRef>,
        oplog: sallyd::oplog::Oplog,
        hub: Arc<sallyd::approvals::hub::Hub>,
    ) -> Arc<Registry> {
        let images = Bundled {
            workspace: default_image,
            harness: Some(test_image()),
            ..Default::default()
        };
        self.registry_with(audit, images, oplog, hub)
    }

    /// [`registry_hub`](Self::registry_hub) whose default images are `images`.
    pub fn registry_with(
        &self,
        audit: Arc<dyn AuditSink>,
        images: Bundled,
        oplog: sallyd::oplog::Oplog,
        hub: Arc<sallyd::approvals::hub::Hub>,
    ) -> Arc<Registry> {
        Registry::new(RegistryParts {
            launcher: self.launcher.clone(),
            audit,
            podman: self.podman.clone(),
            ids: ids(),
            sockets: self.xdg.join("sallyport"),
            data: self.f.root.join("home/.local/share/sallyport"),
            images,
            host_memory: HOST_MEMORY,
            oplog,
            approver: hub,
            // A supervisor panic shows as a missing stop in the test; nobody reads these.
            crash: sallyd::daemon::crash::CrashReporter::channel().0,
            scope: self.scope.clone(),
        })
    }

    pub fn request(&self, v: &ValidatedManifest, tag: &str) -> WorkspaceRequest {
        WorkspaceRequest {
            paths: self.paths(tag),
            manifest: Arc::new(v.clone()),
            default_image: Some(test_image()),
            // A watchdog panic is not what these tests watch; nobody reads the reports.
            crash: sallyd::daemon::crash::CrashReporter::channel().0,
        }
    }

    pub async fn launch(&self, v: &ValidatedManifest, tag: &str) -> Result<Running, LaunchError> {
        self.launcher.launch_workspace(self.request(v, tag)).await
    }

    pub async fn stop(&self, r: Running) {
        // A launcher-level stop: no registry, so no `session.closed` (the token is dropped).
        let gone = self.launcher.stop(r).await.unwrap();
        let _done = self.launcher.confirm(&gone).await.unwrap();
    }

    /// Asserts that for five seconds each launch of `v` is refused as an overlap with session
    /// `holder`, whose container is gone and which has an operation in flight: well past what a
    /// stop with nothing in flight takes from there to the release. `tag` names the attempts.
    #[allow(dead_code)] // Only the launch and role launch tests hold an operation.
    pub async fn assert_folder_held(&self, v: &ValidatedManifest, holder: &str, tag: &str) {
        let when = "the folder was released while an operation of its session ran";
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut n = 0;
        while std::time::Instant::now() < end {
            n += 1;
            let refused = self.launch(v, &format!("{tag}-{n}")).await;
            assert_held_by(&refused.expect_err(when), holder, when);
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }

    /// Drops `r` as a `sallyd` killed outright leaves it: on a thread with no runtime, so no
    /// stop can be spawned and its container keeps running (the product's no-runtime path).
    /// Asserts the one oplog line that leaves it to the next start's sweep.
    #[allow(dead_code)] // Only the orphan tests play a killed sallyd.
    pub fn drop_as_killed(&self, r: Running) {
        let name = r.name().to_owned();
        let id = r.paths().id().as_str().to_owned();
        std::thread::spawn(move || drop(r)).join().unwrap();
        assert!(
            self.launcher.unconfirmed_containers().contains(&id),
            "a shutdown now names it"
        );
        let log = self.oplog_text();
        assert!(
            log.lines().any(|l| l
                .contains("container not confirmed gone, left to the next start's sweep")
                && l.contains(&name)),
            "{log}"
        );
    }

    /// What the operational log holds once every line queued so far is written: its writer is a
    /// thread of its own, so a line logged a moment ago may not be in [`Lx::oplog_lines`] yet.
    #[allow(dead_code)] // Only the tests that read the oplog.
    pub fn oplog_text(&self) -> String {
        assert!(
            self.oplog.flush(std::time::Duration::from_secs(10)),
            "the oplog's queued lines are written within 10s"
        );
        String::from_utf8_lossy(&self.oplog_lines.0.lock().unwrap()).into_owned()
    }

    /// Whether `podman ps --all` lists a container of this fixture: its scope is part of every
    /// session id, so of every container name. The probe of the "nothing was created" checks; a
    /// failed `ps` panics at the check itself, so it never reads as "nothing was created".
    #[allow(dead_code)] // Only the launch-refusal tests probe for created containers.
    pub fn listed(&self) -> bool {
        listed_names().iter().any(|n| self.owns(n))
    }

    /// Whether a container name is one of this fixture's: a known prefix, then the scope and a
    /// dash, so scope `…-1` never matches `…-10`. The one match of [`Lx::listed`] and `Drop`.
    fn owns(&self, name: &str) -> bool {
        PREFIXES
            .iter()
            .any(|p| name.starts_with(&format!("{p}{}-", self.scope)))
    }

    /// The control of a "nothing was created" check (#122): `v`, which the launcher accepts,
    /// launched as `tag` on this fixture is [`Lx::listed`], and is no longer once stopped. Returns
    /// the number of audit entries written so far, so a refusal's entries can be read after them.
    #[allow(dead_code)] // Only the launch-refusal tests probe for created containers.
    pub async fn listed_control(&self, v: &ValidatedManifest, tag: &str) -> usize {
        assert!(!self.listed(), "control: listed before any launch");
        let r = self.launch(v, tag).await.expect("control: the launch");
        assert!(self.listed(), "control: the launched container is listed");
        self.stop(r).await;
        assert!(!self.listed(), "control: still listed after its stop");
        self.events.list().len()
    }

    /// The harness request of the session `tag` (its workspace launched first), and the stand-in
    /// that takes its output.
    #[allow(dead_code)] // Only the role launch tests launch a harness.
    pub fn harness(&self, v: &ValidatedManifest, tag: &str) -> HarnessRequest {
        self.harness_at(v, self.paths(tag))
    }

    /// [`harness`](Self::harness) for the session at `paths`, one a registry started.
    #[allow(dead_code)] // As above.
    pub fn harness_at(&self, v: &ValidatedManifest, paths: SessionPaths) -> HarnessRequest {
        take_output(&paths.harness_sockets());
        HarnessRequest {
            paths,
            manifest: Arc::new(v.clone()),
            default_image: Some(test_image()),
            task: super::task(),
            output: None,
        }
    }

    /// Session `tag` made live with no workspace container: its directories as the workspace
    /// launch makes them, and its id reserved. For the tests of a role launched beside it that
    /// are not about the workspace.
    #[allow(dead_code)] // Only the role launch tests launch beside a live session.
    pub fn live_session(&self, tag: &str) -> SessionPaths {
        let paths = self.paths(tag);
        let _dirs = SessionDirs::create(&paths, &self.xdg, &[], 0).unwrap();
        self.sessions
            .reserve(paths.id().as_str(), vec![], 0)
            .unwrap();
        paths
    }

    /// A CPU inference request for the session `tag` (live first: [`Lx::live_session`], or its
    /// workspace launched) serving `model`.
    #[allow(dead_code)] // Only the role launch tests launch inference.
    pub fn inference(&self, model: VerifiedModel, tag: &str) -> InferenceRequest {
        InferenceRequest {
            paths: self.paths(tag),
            model,
            image: as_engine(test_image()),
            kind: EngineKind::Processor,
            context: 512,
            cpus: Cpus::from_millis(1000),
            memory: ENGINE_MEMORY,
            host_memory: HOST_MEMORY,
            timeout: ENGINE_TIMEOUT,
            level: AuditLevel::default(),
        }
    }

    /// A model (the stand-in `llama-server` never reads it) handed off from this fixture's
    /// library: a fresh hand-off for every call, as every load takes one.
    #[allow(dead_code)] // Only the tests that launch an instance, or a session with a model.
    pub fn model(&self) -> VerifiedModel {
        super::model::handed(&self.f.root.join("data"), "container")
    }

    /// The container name of session `tag`'s inference instance.
    #[allow(dead_code)] // Only the role launch tests launch inference.
    pub fn instance_name(&self, tag: &str) -> String {
        format!("sp-infer-{}", self.paths(tag).id().as_str())
    }

    /// Session `tag`'s instance is gone and left nothing of its own on the host: no container
    /// or mount-link probe, no `infer/` under either root, and its session's profiles, which it
    /// used and did not make, are still there.
    #[allow(dead_code)] // Only the role launch tests launch inference.
    #[track_caller]
    pub fn assert_instance_gone(&self, tag: &str) {
        let paths = self.paths(tag);
        assert!(!exists(&self.instance_name(tag)));
        assert!(!exists(&format!("sp-probe-infer-{}", paths.id().as_str())));
        for root in [
            self.xdg.join("sallyport"),
            self.f.root.join("home/.local/share/sallyport"),
        ] {
            assert!(!root.join("infer").exists(), "{}", root.display());
        }
        let profile = paths.data_root().join("profiles/seccomp-inference.json");
        assert!(profile.is_file(), "{}", profile.display());
    }

    /// The common argv inputs for a session's directories.
    pub fn common_args(&self, dirs: &SessionDirs) -> CommonArgs {
        CommonArgs {
            runtime: self.runtime.clone(),
            ids: ids(),
            profiles: dirs.profiles().to_owned(),
            hooks_dir: self.podman.hooks_dir(),
            mounts_file: self.podman.mounts_file(),
            installation: self.installation.clone(),
        }
    }

    /// `podman create <argv>`, `podman init`, then `podman start`, all hermetic, in the
    /// launcher's order (conmon, and a `--timeout` clock, start at `init`); the container id. A
    /// harness has its output channel by then.
    pub async fn create_and_start(&self, argv: Vec<String>) -> String {
        let id = self.start_without_entry(&argv).await;
        if let Some(sockets) = harness_folder(&argv) {
            output_taken(&sockets).await;
        }
        id
    }

    /// [`create_and_start`](Self::create_and_start), but a harness is not waited for: for an image
    /// without the entry that opens its output channel.
    pub async fn start_without_entry(&self, argv: &[String]) -> String {
        let out = self.hermetic(argv).await;
        let id = out.lines().last().unwrap().to_owned();
        self.hermetic(&["init".to_owned(), id.clone()]).await;
        self.hermetic(&["start".to_owned(), id.clone()]).await;
        id
    }

    /// Runs hermetic podman with `args` (as the launcher would, so with [`super::task`] where a
    /// harness's argv names it, and with that harness's [`take_output`]); stdout on success.
    pub async fn hermetic(&self, args: &[String]) -> String {
        if let Some(sockets) = harness_folder(args) {
            take_output(&sockets);
        }
        let task = args.iter().any(|a| a == TASK_VAR).then(super::task);
        let mut podman = self.podman.create_with(task.as_ref());
        let out = podman.args(args).output().await.unwrap();
        assert!(
            out.status.success(),
            "podman {}: {}",
            args.first().map(String::as_str).unwrap_or_default(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// A red-team control (#122): the product-built workspace argv for `v` and
    /// session `tag` with exactly one defence left out (`leave_out`), created and started by
    /// hermetic podman outside the launcher; the container id. The container carries the
    /// session's name, so the fixture removes it.
    #[allow(dead_code)] // Only the escape, launch and session tests run workspace controls.
    pub async fn control_workspace(
        &self,
        v: &ValidatedManifest,
        tag: &str,
        leave_out: LeaveOut<'_>,
    ) -> String {
        let argv = self.product_workspace_argv(v, tag, &test_image());
        self.control(argv, leave_out).await
    }

    /// [`Lx::control_workspace`] from `image` instead of the test image.
    #[allow(dead_code)] // Only the escape, rpc and session tests run image controls.
    pub async fn control_workspace_image(
        &self,
        v: &ValidatedManifest,
        tag: &str,
        image: &ImageRef,
        leave_out: LeaveOut<'_>,
    ) -> String {
        let argv = self.product_workspace_argv(v, tag, image);
        self.control(argv, leave_out).await
    }

    /// The product-built workspace argv for `v`, session `tag` and `image`, its directories
    /// made.
    fn product_workspace_argv(
        &self,
        v: &ValidatedManifest,
        tag: &str,
        image: &ImageRef,
    ) -> Vec<String> {
        let paths = self.paths(tag);
        let dirs = SessionDirs::create(&paths, &self.xdg, &[], 0).unwrap();
        let scan = sallyd::sandbox::scan_mounts(v, &ScanLimits::default()).unwrap();
        sallyd::sandbox::workspace_argv(&self.common_args(&dirs), &paths, v, &scan, Some(image))
            .unwrap()
    }

    /// RT-AG-16 (#92): the product-built workspace argv for `v` and session
    /// `tag`, checked to carry exactly one `--timeout` of `runtime.timeout` + 689 s, with that
    /// value replaced by `secs` (a short stand-in), created and started by hermetic podman with
    /// no `sallyd` at all; the container id.
    #[allow(dead_code)] // Only the launch tests run the backstop.
    pub async fn backstop_workspace(&self, v: &ValidatedManifest, tag: &str, secs: u64) -> String {
        let argv = self.product_workspace_argv(v, tag, &test_image());
        self.backstop(argv, v.manifest().runtime.timeout, secs)
            .await
    }

    /// [`Lx::backstop_workspace`] for an instance: the product-built inference argv of
    /// [`engine_spec`] for session `tag`.
    #[allow(dead_code)] // Only the launch tests run the backstop.
    pub async fn backstop_instance(&self, tag: &str, secs: u64) -> String {
        self.backstop(self.product_instance_argv(tag), ENGINE_TIMEOUT, secs)
            .await
    }

    /// [`Lx::backstop_workspace`] for a harness, on the test image, whose command idles.
    #[allow(dead_code)] // Only the launch tests run the backstop.
    pub async fn backstop_harness(&self, v: &ValidatedManifest, tag: &str, secs: u64) -> String {
        let argv = self.product_harness_argv(v, tag);
        self.backstop(argv, v.manifest().runtime.timeout, secs)
            .await
    }

    /// The product-built harness argv for `v` and session `tag`, its session's directories made.
    #[allow(dead_code)] // Only the launch tests run the backstop.
    pub fn product_harness_argv(&self, v: &ValidatedManifest, tag: &str) -> Vec<String> {
        let paths = self.paths(tag);
        let dirs = SessionDirs::create(&paths, &self.xdg, &[], 0).unwrap();
        let common = self.common_args(&dirs);
        sallyd::sandbox::harness_argv(&common, &paths, v, &test_image(), &super::task()).unwrap()
    }

    /// The product-built inference argv of [`engine_spec`] for session `tag`, its session's
    /// directories made.
    #[allow(dead_code)] // Only the launch tests run the backstop.
    pub fn product_instance_argv(&self, tag: &str) -> Vec<String> {
        let paths = self.paths(tag);
        let dirs = SessionDirs::create(&paths, &self.xdg, &[], 0).unwrap();
        let spec = engine_spec(paths.id().as_str(), self.model().bind());
        sallyd::sandbox::inference_argv(&self.common_args(&dirs), &spec).unwrap()
    }

    /// `argv`, checked to carry the backstop of `timeout`, started with it at `secs`.
    async fn backstop(&self, mut argv: Vec<String>, timeout: Duration, secs: u64) -> String {
        let at = only_flag(&argv, "--timeout", "--timeout");
        let want = timeout.as_secs() + 689;
        let got = value_after(&argv, at, "the product backstop");
        assert_eq!(got, want.to_string(), "the product backstop");
        argv[at + 1] = secs.to_string();
        self.create_and_start(argv).await
    }

    /// [`Lx::control_workspace`] for any role: `argv` is a product builder's output
    /// (`workspace_argv`, `harness_argv` or `inference_argv`), never one written by hand.
    ///
    /// A [`LeaveOut::Bind`] source must lie strictly below this fixture's root (it panics
    /// otherwise), so a control never mounts anything of the real host.
    #[allow(dead_code)] // Only the escape, launch, roles and session tests run controls.
    pub async fn control(&self, argv: Vec<String>, leave_out: LeaveOut<'_>) -> String {
        let argv = self.left_out(argv, leave_out);
        self.create_and_start(argv).await
    }

    /// The product-built `argv` with exactly the defence `leave_out` left out, as
    /// [`Lx::control`] creates it.
    #[allow(dead_code)] // Only the escape, launch, oci, roles and session tests run controls.
    pub fn left_out(&self, mut argv: Vec<String>, leave_out: LeaveOut<'_>) -> Vec<String> {
        match leave_out {
            LeaveOut::Bind { host, guest } => self.add_binds(&mut argv, &[(host, guest)]),
            LeaveOut::Binds(binds) => self.add_binds(&mut argv, binds),
            LeaveOut::Source { guest, host } => {
                let host = self.below_root(host);
                let suffix = format!(":{guest}:");
                let spec = argv.iter_mut().find(|a| a.contains(&suffix)).unwrap();
                let (_, options) = spec.split_once(&suffix).unwrap();
                *spec = format!("{}{suffix}{options}", host.display());
            }
            LeaveOut::NonRecursive { guest } => {
                let suffix = format!(":{guest}:");
                let spec = argv
                    .iter_mut()
                    .find(|a| a.contains(&suffix) && a.ends_with(",bind"))
                    .unwrap();
                let recursive = format!("{}rbind", spec.strip_suffix("bind").unwrap());
                *spec = recursive;
            }
            LeaveOut::Timeout => {
                let at = only_flag(&argv, "--timeout", "--timeout");
                value_after(&argv, at, "the product backstop");
                argv.drain(at..at + 2);
            }
            LeaveOut::Workdir => {
                let at = only_flag(&argv, "--workdir", "--workdir");
                let dir = value_after(&argv, at, "the product working directory");
                assert_eq!(dir, "/", "the product working directory");
                argv.drain(at..at + 2);
            }
            LeaveOut::ImageVolume => {
                let at = only_flag(&argv, "--image-volume", "--image-volume=ignore");
                argv.remove(at);
            }
            LeaveOut::Healthcheck => {
                let at = only_flag(&argv, "--no-healthcheck", "--no-healthcheck");
                argv.remove(at);
            }
            LeaveOut::Nofile => {
                let at = ulimit_at(&argv, "nofile=");
                assert_eq!(
                    argv[at + 1],
                    "nofile=512:512",
                    "the product descriptor limit"
                );
                argv.drain(at..at + 2);
            }
            LeaveOut::Msgqueue => {
                let at = ulimit_at(&argv, "msgqueue=");
                assert_eq!(
                    argv[at + 1],
                    "msgqueue=0:0",
                    "the product message-queue limit"
                );
                argv.drain(at..at + 2);
            }
            LeaveOut::Core => {
                let at = ulimit_at(&argv, "core=");
                assert_eq!(argv[at + 1], "core=1:1", "the product core limit");
                argv[at + 1] = "core=0:0".to_owned();
            }
            LeaveOut::GitShields { guest } => remove_binds_below(&mut argv, guest),
            LeaveOut::Probe => {}
        }
        argv
    }

    /// `path` canonicalized; panics unless it lies strictly below this fixture's root.
    fn below_root(&self, path: &Path) -> PathBuf {
        let root = self.f.root.canonicalize().unwrap();
        let path = path.canonicalize().unwrap();
        assert!(
            path != root && path.starts_with(&root),
            "a control binds only below the fixture root: {}",
            path.display()
        );
        path
    }

    /// Inserts one `ro` bind per `(host, guest)` just before the argv's image: its first argument
    /// that is an image reference pinned by digest.
    fn add_binds(&self, argv: &mut Vec<String>, binds: &[(&Path, &str)]) {
        let image = |a: &String| ImageRef::parse(a).is_ok();
        let at = argv.iter().position(image).unwrap();
        let specs = binds.iter().flat_map(|(host, guest)| {
            let host = self.below_root(host);
            [
                "-v".to_owned(),
                format!("{}:{guest}:ro,nosuid,nodev,bind", host.display()),
            ]
        });
        let specs: Vec<String> = specs.collect();
        argv.splice(at..at, specs);
    }
}

/// The one defence a [`Lx::control`] container leaves out: an edit of the product argv, or (for
/// [`LeaveOut::Probe`]) a launcher-side check, with the argv unedited.
#[allow(dead_code)] // Only the escape, launch, roles and session tests run controls.
pub enum LeaveOut<'a> {
    /// The mount set: one more `ro` bind of `host` (below the fixture root) at `guest`.
    Bind { host: &'a Path, guest: &'a str },
    /// The mount set, for one class of host state: one `ro` bind per
    /// `(host, guest)`, each below the fixture root.
    Binds(&'a [(&'a Path, &'a str)]),
    /// The mount set at `guest`: its bind's source becomes `host` (below the fixture root).
    Source { guest: &'a str, host: &'a Path },
    /// Non-recursive binds: the bind at `guest` becomes `rbind`.
    NonRecursive { guest: &'a str },
    /// The conmon backstop (#92): `--timeout` and its value are removed.
    Timeout,
    /// The fixed working directory: `--workdir` and its value are removed, so the image's own
    /// working directory applies.
    Workdir,
    /// Disabled image volumes: `--image-volume=ignore` is removed, so the image's volumes are
    /// created.
    ImageVolume,
    /// Disabled image health checks: `--no-healthcheck` is removed, so the image's health check
    /// applies.
    Healthcheck,
    /// The descriptor limit: `--ulimit nofile=512:512` is removed, so podman's inherited limit
    /// applies.
    Nofile,
    /// The message-queue limit: `--ulimit msgqueue=0:0` is removed, so podman's inherited limit
    /// applies.
    Msgqueue,
    /// The core limit of 1: `--ulimit core=1:1` becomes `core=0:0`, which a host's crash program
    /// is started in spite of. Nothing crashes in a container that has it.
    Core,
    /// The git shields of the mount at `guest` (RT-FS-12): every bind and overlay below it is
    /// removed.
    GitShields { guest: &'a str },
    /// The mount-link probe (RT-FS-02): the argv is unedited. Running it outside the
    /// launcher leaves out every launcher-side check, and of those only the probe runs before
    /// `init`, so it is the one defence left out of what the runtime does at `init`.
    Probe,
}

/// The index of the argv's one argument starting with `flag`; panics unless there is exactly
/// one such argument and it is exactly `token` (the flag alone when its value follows as the
/// next token, or `flag=value`).
fn only_flag(argv: &[String], flag: &str, token: &str) -> usize {
    let at: Vec<usize> = argv
        .iter()
        .enumerate()
        .filter(|(_, a)| a.starts_with(flag))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 1, "exactly one {flag} in {argv:?}");
    assert_eq!(argv[at[0]], token, "{flag} is {token}");
    at[0]
}

/// Where the one `--ulimit` whose value starts with `kind` (`nofile=`) is in `argv`.
fn ulimit_at(argv: &[String], kind: &str) -> usize {
    let at: Vec<usize> = argv
        .windows(2)
        .enumerate()
        .filter(|(_, w)| w[0] == "--ulimit" && w[1].starts_with(kind))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 1, "exactly one --ulimit {kind}… in {argv:?}");
    at[0]
}

/// Removes every `-v` of `argv` whose guest path lies strictly below `guest`; panics when there
/// is none, so a control never runs with everything in place.
fn remove_binds_below(argv: &mut Vec<String>, guest: &str) {
    let below = format!("{guest}/");
    let at: Vec<usize> = argv
        .windows(2)
        .enumerate()
        .filter(|(_, w)| {
            let to = w[1].split(':').nth(1).unwrap_or_default();
            w[0] == "-v" && to.starts_with(&below)
        })
        .map(|(i, _)| i)
        .collect();
    assert!(!at.is_empty(), "no -v below {guest} in {argv:?}");
    for i in at.into_iter().rev() {
        argv.drain(i..i + 2);
    }
}

/// The token after `argv[at]` (a two-token flag's value); panics, naming `what`, when the
/// argv ends there.
fn value_after<'a>(argv: &'a [String], at: usize, what: &str) -> &'a str {
    argv.get(at + 1)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("{what}: no value after {}", argv[at]))
}

/// Whether `podman ps --all` lists a container named exactly `name`; a failed `ps` panics, so
/// it never reads as "gone".
#[allow(dead_code)] // Only the launch tests probe one name.
pub fn listed_name(name: &str) -> bool {
    listed_names().iter().any(|n| n == name)
}

/// The names of every container podman lists. The probe is checked at its own moment: a failed `ps`
/// panics, and so does one whose output was lost, since no container at all is `[]` there. Neither
/// ever reads as "nothing listed".
fn listed_names() -> Vec<String> {
    let out = podman(&["ps", "--all", "--format", "json"]);
    assert!(
        out.status.success(),
        "podman ps: {} ({})",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    names_in(&out.stdout)
}

/// The names in what `podman ps --format json` printed; panics on anything but its list.
pub fn names_in(listed: &[u8]) -> Vec<String> {
    let all: Vec<serde_json::Value> = serde_json::from_slice(listed)
        .unwrap_or_else(|e| panic!("podman ps gave no list ({e}): {listed:?}"));
    let names = all.iter().flat_map(|c| {
        let names = c["Names"].as_array();
        names.unwrap_or_else(|| panic!("a container without its names: {c}"))
    });
    names.map(|n| n.as_str().unwrap().to_owned()).collect()
}

pub fn ids() -> UserIds {
    UserIds {
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    }
}

impl Drop for Lx {
    /// Removes this fixture's containers even when a test failed, then its files (overlay work
    /// directories belong to the container's user namespace).
    fn drop(&mut self) {
        let names = podman(&["ps", "--all", "--format", "{{.Names}}"]);
        for name in String::from_utf8_lossy(&names.stdout).lines() {
            if self.owns(name) {
                // With its anonymous volumes: a control without `--image-volume=ignore` makes
                // them.
                let _ = podman(&["rm", "--force", "--volumes", "--time", "0", name]);
            }
        }
        let _ = podman(&["unshare", "rm", "-rf", "--", self.f.root.to_str().unwrap()]);
        // A panic a test never waited on still fails it, after the cleanup above.
        if !std::thread::panicking() {
            self.assert_no_crash();
        }
    }
}

/// `podman exec` in the container: (exit code, stdout + stderr).
pub fn exec_in(container: &str, args: &[&str]) -> (i32, String) {
    let mut all = vec!["exec", container];
    all.extend_from_slice(args);
    let out = podman(&all);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), text)
}

/// `sh -c <script>` in the workspace container, as the broker will exec: holding the session's
/// exec gate (so it never meets a container frozen for a measurement), off the runtime (the
/// watchdog runs on it).
pub async fn exec(r: &Running, script: &str) -> (i32, String) {
    let gate = r.exec_gate();
    let _held = gate.lock().await;
    let (c, s) = (r.container().to_owned(), script.to_owned());
    tokio::task::spawn_blocking(move || exec_in(&c, &["sh", "-c", &s]))
        .await
        .unwrap()
}

/// What a command of a test prints last where its good answer would be empty, or would only lack
/// something: `podman exec` once answered exit 0 with its output lost, and such a test would have
/// passed on that.
pub const ANSWERED: &str = "the-command-ran";

/// `script`, which prints [`ANSWERED`] once its last command succeeded. A failure there keeps its
/// exit code and prints none; a script of several commands chains them with `&&`.
#[allow(dead_code)] // Not every test file has a command with an empty answer.
pub fn marked(script: &str) -> String {
    format!("{script} && echo {ANSWERED}")
}

/// The output of a [`marked`] command that succeeded, without the marker's line. Panics on a
/// failure, and on a success without the marker.
#[allow(dead_code)] // As `marked`.
#[track_caller]
pub fn succeeded((code, out): (i32, String)) -> String {
    assert_eq!(code, 0, "{out}");
    let (marks, said): (Vec<&str>, Vec<&str>) = out.lines().partition(|l| *l == ANSWERED);
    assert_eq!(marks, [ANSWERED], "exit 0 without its marker: {out:?}");
    said.join("\n")
}

/// Whether `path` is there in `container`. A success without the marker is a panic and no answer.
#[allow(dead_code)] // As `marked`.
#[track_caller]
pub fn is_there(container: &str, path: &str) -> bool {
    let answer = exec_in(
        container,
        &["sh", "-c", &marked(&format!("test -e '{path}'"))],
    );
    let there = answer.0 == 0;
    if there {
        succeeded(answer);
    }
    there
}

/// The cgroup folder of a container on the host.
#[allow(dead_code)] // Only the tests of a kill's order and of a frozen container read it.
pub async fn cgroup(x: &Lx, container: &str) -> PathBuf {
    let path = x
        .hermetic(&[
            "inspect".into(),
            "--format".into(),
            "{{.State.CgroupPath}}".into(),
            container.into(),
        ])
        .await;
    let cg = Path::new("/sys/fs/cgroup").join(path.trim().trim_start_matches('/'));
    assert!(cg.join("cgroup.events").exists(), "{}", cg.display());
    cg
}

/// The `cgroup.events` of the container's folder `cg` at the moment its `session.resource_limit`
/// is seen waiting in `hold`: `populated 1` while the container runs or is frozen. One read of the
/// host's, no podman call, and the entry is let go at once: a kill waits for its entry for at most
/// a second. An unreadable file is told as text.
#[allow(dead_code)] // Only the tests of a kill's order look at it.
pub async fn while_its_entry_waits(x: &Lx, cg: &Path, hold: Unhold<'_>) -> String {
    x.events.until_parked("session.resource_limit", 1).await;
    let seen = std::fs::read_to_string(cg.join("cgroup.events"));
    drop(hold);
    seen.unwrap_or_else(|e| format!("unreadable: {e}"))
}

/// The pid of `parent`'s one child, by `/proc/<pid>/stat`'s parent field; panics after 10 s
/// without exactly one.
#[allow(dead_code)] // Only the relay's container legs look for it.
pub fn only_child(parent: u32) -> u32 {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let kids: Vec<u32> = std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .filter(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
                    s.rsplit_once(") ")
                        .and_then(|(_, rest)| rest.split(' ').nth(1))
                        == Some(parent.to_string().as_str())
                })
            })
            .collect();
        if let [kid] = kids[..] {
            return kid;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "children of {parent}: {kids:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// The host pid of `container`'s entry, the relay: the one child of its init (`--init`).
#[allow(dead_code)] // Only the relay's container legs look for it.
pub async fn relay_host_pid(x: &Lx, container: &str) -> u32 {
    let init = x
        .hermetic(&[
            "inspect".to_owned(),
            "--format".to_owned(),
            "{{.State.Pid}}".to_owned(),
            container.to_owned(),
        ])
        .await;
    only_child(init.parse().unwrap())
}

/// Lowers the soft descriptor limit of host process `pid` to its lowest free descriptor number,
/// from the host (the launch runs the relay as the host user, `--userns=keep-id`), so every
/// new descriptor it asks for fails with EMFILE.
#[allow(dead_code)] // Only the relay's container legs starve it.
pub fn starve_descriptors(pid: u32) {
    let listed: Vec<usize> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_str().unwrap().parse().unwrap())
        .collect();
    let lowest_free = (0..).find(|n| !listed.contains(n)).unwrap();
    let status = std::process::Command::new("prlimit")
        .args([
            "--pid",
            &pid.to_string(),
            &format!("--nofile={lowest_free}:"),
        ])
        .status()
        .unwrap();
    assert!(status.success(), "prlimit: {status:?}");
}

/// `sh -c <script>` in `container` through hermetic podman; its status and stdout.
#[allow(dead_code)] // Only the relay's container legs run it.
pub async fn exec_in_container(x: &Lx, container: &str, script: &str) -> (i32, String) {
    let out = x
        .podman
        .command()
        .args(["exec", container, "sh", "-c", script])
        .output()
        .await
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// Waits until the relay in `container` listens on `port`; panics after 10 s.
#[allow(dead_code)] // Only the relay's container legs wait for it.
pub async fn until_listening(x: &Lx, container: &str, port: u16) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let (_, out) = exec_in_container(x, container, &listening(port)).await;
        if out.contains("listening") {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the relay never listened on {port}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Holds `n` connections to `127.0.0.1:<port>` open from inside `container`, detached.
#[allow(dead_code)] // Only the relay's container legs hold them.
pub async fn hold_connections(x: &Lx, container: &str, port: u16, n: usize) {
    for _ in 0..n {
        x.hermetic(&[
            "exec".to_owned(),
            "-d".to_owned(),
            container.to_owned(),
            "sh".to_owned(),
            "-c".to_owned(),
            format!("sleep 60 | nc 127.0.0.1 {port}"),
        ])
        .await;
    }
}

/// `podman create` of a session-named container out of band, with `label` if given.
#[allow(dead_code)] // Only the sweep tests make one.
pub fn create_out_of_band(name: &str, label: Option<&str>) {
    let image = test_image();
    let mut args = vec!["create", "--pull=never", "--network=none", "--name", name];
    let label = label.map(|id| format!("sallyport.installation={id}"));
    if let Some(l) = &label {
        args.extend(["--label", l.as_str()]);
    }
    args.push(image.as_str());
    let made = podman(&args);
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
}

/// Asserts that `e` refuses a launch as an overlap with a folder that session `holder` holds
/// (`overlap`, naming it), and for no other reason a reservation can have; `when` is told with it.
#[allow(dead_code)] // Only the overlap tests are refused one.
#[track_caller]
pub fn assert_held_by(e: &LaunchError, holder: &str, when: &str) {
    assert!(
        matches!(e, LaunchError::Overlap(ReserveError::Overlap(c)) if c.session == holder),
        "{when}: not refused as an overlap with session {holder}: {e:?}"
    );
}

/// Whether `container` exists. `podman container exists` exits 0 when it does and 1 when it does
/// not; any other status is podman failing, which panics rather than reading as gone.
pub fn exists(container: &str) -> bool {
    let out = podman(&["container", "exists", container]);
    match out.status.code() {
        Some(0) => true,
        Some(1) => false,
        _ => panic!(
            "podman container exists {container}: {} ({})",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}

pub fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
