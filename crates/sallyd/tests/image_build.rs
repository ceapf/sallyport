//! The image build's build step (`images/build.sh`, sourced) on real podman: a step that reaches
//! for the network sees loopback alone, fails the build and leaves no lock and no image; the
//! same step fed from an input that went through the fetcher builds and writes the lock; a
//! pinned base absent from the store fails, pulling nothing; a base with an `ONBUILD` trigger is
//! refused; an image holding a set-uid file, a set-gid file, a set-gid directory or a file
//! capability fails the check from outside, each alone, as do an entry that is not executable
//! or is a link, a harness command that is missing, not executable or a link, each config
//! difference, and a mount of the walked image left behind (another image's mount does not). The
//! image job runs the same functions on the real images. An image derived for that job's tests
//! (`common/built.rs`) is refused when it adds anything but its clients, and the idle harness image
//! when it changes anything but the harness's command.
//!
//! The build's helper here is a wrapper that re-executes this test binary into
//! `sallyd::daemon::helper::run` (the function the example's `main` calls, rebuilt with the
//! tests), never a path-located example binary, which `cargo test` would not rebuild.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::container::{BASE, docker_image_with, executable, image_run, podman, test_runtime};
use common::locks::lock;
use common::plant::{Hostile, Plant, assert_plain, hostile_home};
use sallyd::sandbox::ImageRef;
use sallyd::sandbox::oci::linux::{MASKED, READONLY};

/// The re-executed helper: the file holding its NUL-separated arguments.
const INNER: &str = "SP_IMAGE_HELPER_ARGV";
/// The exit status of a test wrapper that refused a podman `build`, `run` or `create` call
/// lacking `--network=none` (distinct from the control's 97).
const NO_NETWORK_FLAG: i32 = 96;
/// The wrappers' first lines: a `build`, `run` or `create` argument with no `--network=none`
/// argument exits [`NO_NETWORK_FLAG`] before anything runs.
const NETWORK_GUARD: &str = "verb=; net=\nfor a in \"$@\"; do\n  case \"$a\" in\n    \
     build|run|create) verb=1 ;;\n    --network=none) net=1 ;;\n  esac\ndone\n\
     if [ -n \"$verb\" ] && [ -z \"$net\" ]; then\n  \
     echo 'test wrapper: a podman build, run or create without --network=none is never run' >&2\n  \
     exit 96\nfi\n";
/// The line the inner process prints before running the helper; the wrapper drops stdout up to
/// it (the test harness's own header).
const MARK: &str = "SP-IMAGE-HELPER-STDOUT";
const ROOT: &str = env!("CARGO_MANIFEST_DIR");

/// The helper, when re-executed by the wrapper; listed as ignored otherwise.
#[test]
#[ignore = "re-executed by this file's tests as the image build's helper"]
fn image_helper_inner() {
    let Some(file) = std::env::var_os(INNER) else {
        return;
    };
    let raw = std::fs::read(file).unwrap();
    // `printf '%s\0'` ends every argument, the last included, with a NUL.
    let args: Vec<std::ffi::OsString> = match raw.strip_suffix(&[0]) {
        Some(body) => body
            .split(|b| *b == 0)
            .map(|a| std::os::unix::ffi::OsStringExt::from_vec(a.to_vec()))
            .collect(),
        None => Vec::new(),
    };
    println!("{MARK}");
    std::io::stdout().flush().unwrap();
    let dirs = sallyd::daemon::serve::Dirs::from_env().unwrap();
    let code = match sallyd::daemon::helper::run(&dirs, args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("build_podman: {e}");
            1
        }
    };
    std::process::exit(code.into());
}

/// One build's scratch: a source tree with one image (`img`, or `harness`), the pins, the output
/// directory, the helper wrapper (re-executing this binary) and a stand-in curl.
struct Build {
    root: PathBuf,
    img: &'static str,
}

impl Drop for Build {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The repository of every image these tests build: `scripts/test-run.sh` untags the run's tags.
const REPO: &str = "localhost/sallyport-test";
/// The contract number these builds label their images with, and its file.
const CONTRACT: &str = "1";
const CONTRACT_FILE: &str = "1\n";
/// The environment list of these builds: the test base's own, which every image here inherits.
const BASE_ENV_FILE: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n";

impl Build {
    /// `pins` (lines after the base), and the image's Containerfile: the base, the relay at the
    /// entry path, a step writing `tag` and this process's id (so each image's top layer is its
    /// own: the walk from outside fails while another walk holds a mount of the same layer, from
    /// another test, test process or worktree), then `steps`, then the user every image declares.
    fn new(tag: &str, base: &str, pins: &str, steps: &str) -> Self {
        Self::image(tag, "img", base, pins, steps)
    }

    /// As [`Build::new`], for the image named `img`. The harness image's Containerfile also
    /// copies its command, an idle script, to `/opt/sallyport/harness`, before `steps`.
    fn image(tag: &str, img: &'static str, base: &str, pins: &str, steps: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("ib-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in [
            &format!("src/{img}"),
            "out",
            "inputs",
            "config/sallyport",
            "bin",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let root = std::fs::canonicalize(&root).unwrap();
        // The fetched-inputs folder as the build re-checks it: the user's, 0700.
        std::fs::set_permissions(root.join("inputs"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        std::fs::write(root.join("src/contract"), CONTRACT_FILE).unwrap();
        std::fs::write(root.join("src/env"), BASE_ENV_FILE).unwrap();
        std::fs::write(root.join("src/bases"), format!("{img} base\n")).unwrap();
        std::fs::write(
            root.join("config/sallyport/config.toml"),
            format!(
                "[sandbox]\nruntime_path = \"{}\"\n",
                test_runtime().display()
            ),
        )
        .unwrap();
        std::fs::write(root.join("pins"), format!("base base {base}\n{pins}")).unwrap();
        let command = if img == "harness" {
            executable(
                &root.join("src/harness/harness"),
                b"#!/bin/sh\nexec sleep 1\n",
            );
            "COPY harness /opt/sallyport/harness\n"
        } else {
            ""
        };
        std::fs::write(
            root.join(format!("src/{img}/Containerfile")),
            format!(
                "FROM {base}\nCOPY sally-shim /opt/sallyport/sally-shim\n{command}RUN echo \
                 {tag}-{} > /opt/test-leg\n{steps}USER 65534:65534\n",
                std::process::id()
            ),
        )
        .unwrap();
        executable(&root.join("bin/shim"), b"#!/bin/sh\nexit 0\n");
        let b = Self { root, img };
        b.helper_env("");
        b
    }

    /// (Re)writes the helper wrapper, which starts the helper with `env` (shell assignments,
    /// written unescaped) after its own `XDG_CONFIG_HOME`, so `env` may replace it. Each call's
    /// arguments stay in a file `argv.*` of the build's root (NUL-separated, the state first).
    /// A `build`, `run` or `create` call without `--network=none` is refused before anything
    /// runs (exit [`NO_NETWORK_FLAG`]): the hard rule on podman networks holds in tests too, so a
    /// build flag dropped by mistake fails here rather than build on the default network. A
    /// guard only; the flag's holder is the exact-argv check.
    fn helper_env(&self, env: &str) {
        let text = self.root.display().to_string();
        assert!(!text.contains('\''), "single-quoted in the wrapper");
        let exe = std::env::current_exe().unwrap();
        executable(
            &self.root.join("bin/helper"),
            format!(
                "#!/usr/bin/env bash\nset -o pipefail\n{NETWORK_GUARD}\
                 f=\"$(mktemp '{text}/argv.XXXXXX')\"\n\
                 printf '%s\\0' '{text}/state' \"$@\" > \"$f\"\n\
                 {INNER}=\"$f\" XDG_CONFIG_HOME='{text}/config' {env} '{}' --ignored --exact \
                 image_helper_inner -q --nocapture --test-threads=1 \
                 | sed -u '1,/^{MARK}$/d'\n",
                exe.display()
            )
            .as_bytes(),
        );
    }

    /// Every helper call's arguments so far, the state directory first.
    fn helper_calls(&self) -> Vec<Vec<String>> {
        let mut calls = Vec::new();
        for e in std::fs::read_dir(&self.root).unwrap() {
            let e = e.unwrap();
            if !e.file_name().to_string_lossy().starts_with("argv.") {
                continue;
            }
            let raw = std::fs::read(e.path()).unwrap();
            let body = raw.strip_suffix(&[0]).unwrap_or(&raw);
            calls.push(
                body.split(|b| *b == 0)
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect(),
            );
        }
        calls
    }

    /// Fetches `body` as the pinned file `payload` (see [`payload_pin`]) into this build's
    /// inputs folder with the fetcher and a stand-in downloader that writes `body`.
    fn fetch_payload(&self, body: &[u8]) {
        let (sha, _) = payload_pin(body);
        std::fs::write(self.root.join("body"), body).unwrap();
        let curl = self.root.join("bin/curl");
        executable(
            &curl,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do [ \"$p\" = --output ] && o=\"$a\"; p=\"$a\"; done\n\
                 cat '{}' > \"$o\"\n",
                self.root.join("body").display()
            )
            .as_bytes(),
        );
        let fetched = self.script(
            "fetch_file",
            &[
                curl.to_str().unwrap(),
                "1000",
                "7",
                "payload",
                "https://files.example/payload",
                &sha,
                &body.len().to_string(),
                self.root.join("inputs").to_str().unwrap(),
            ],
        );
        assert!(fetched.status.success(), "{}", text(&fetched));
    }

    /// `bash -c` over `images/build.sh` sourced, running `call` with this build's arguments.
    fn script(&self, call: &str, args: &[&str]) -> std::process::Output {
        Command::new("bash")
            .arg("-c")
            .arg(format!("source \"$1\" && shift && {call} \"$@\""))
            .arg("sh")
            .arg(Path::new(ROOT).join("../../images/build.sh"))
            .args(args)
            .output()
            .unwrap()
    }

    fn build(&self) -> std::process::Output {
        let r = |p: &str| self.root.join(p).display().to_string();
        let prefix = format!("{}-", image_run());
        self.script(
            "build_images",
            &[
                &r("pins"),
                &r("src"),
                &r("out"),
                &r("inputs"),
                &r("bin/helper"),
                &r("state/mounts.conf"),
                &r("bin/shim"),
                REPO,
                &prefix,
                self.img,
            ],
        )
    }

    /// `assemble` with this build's arguments: the context directory it made (or reused).
    fn assemble(&self) -> PathBuf {
        let r = |p: &str| self.root.join(p).display().to_string();
        let out = self.script(
            "assemble",
            &[
                &r("pins"),
                &r("src"),
                self.img,
                &r("bin/shim"),
                &r("inputs"),
                &r("out"),
            ],
        );
        assert!(out.status.success(), "{}", text(&out));
        let line = String::from_utf8(out.stdout).unwrap();
        PathBuf::from(line.trim_end().rsplit_once(' ').unwrap().0)
    }

    /// `check_image` on `reference` with this build's helper, contract and environment list.
    fn check(&self, reference: &str) -> std::process::Output {
        let r = |p: &str| self.root.join(p).display().to_string();
        self.script(
            "check_image",
            &[
                &r("bin/helper"),
                self.img,
                reference,
                CONTRACT,
                &r("src/env"),
            ],
        )
    }

    /// `check_base` on `reference` with this build's helper and output directory.
    fn base(&self, reference: &str) -> std::process::Output {
        let r = |p: &str| self.root.join(p).display().to_string();
        self.script(
            "check_base",
            &[&r("bin/helper"), &r("out"), "base", reference],
        )
    }

    fn lock(&self) -> Option<String> {
        std::fs::read_to_string(self.root.join("out/images.lock")).ok()
    }
}

fn text(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Images of the store carrying `label=value`. None at all is `[]` there, so a lost answer panics
/// and never reads as "none".
fn labelled(label: &str) -> Vec<serde_json::Value> {
    let filter = format!("label={label}");
    let out = podman(&["images", "-a", "--format", "json", "--filter", &filter]);
    assert!(out.status.success(), "{}", text(&out));
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("podman images gave no list ({e}): {}", text(&out)))
}

/// The sha256 of `body` (hex) and the pins line of the file `payload` holding it.
fn payload_pin(body: &[u8]) -> (String, String) {
    use sha2::Digest as _;
    let sha: String = sha2::Sha256::digest(body)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    let line = format!(
        "file payload https://files.example/payload {sha} {} img\n",
        body.len()
    );
    (sha, line)
}

/// An image built outside the chain (Docker format, which keeps a health check), checked by
/// `check_image` alone: the test base, an executable at the relay's path, a step writing
/// `outside-`, `leg` and this process's id (the prefix keeps it apart from every [`Build`]
/// image's marker, its tag; so a walked image's top layer is its own: the walk fails while another
/// walk holds a mount of the same layer, in this process, another test process or another
/// worktree's run), then `extra`, built with `--identity-label=false` and one `--label` per entry
/// of `labels`. Tagged in [`REPO`] as `<image run>-<16 hex>` (its inputs' hash), so
/// `scripts/test-run.sh` untags it. Built under the per-user test-image lock, which serialises
/// every test process. Returns the reference by digest.
fn outside_image(leg: &str, extra: &str, labels: &[&str]) -> String {
    use std::hash::{Hash, Hasher};
    const SHIM: &[u8] = b"#!/bin/sh\nexit 0\n";
    let file = format!(
        "FROM {BASE}\nCOPY sally-shim /opt/sallyport/sally-shim\nRUN echo outside-{leg}-{} > \
         /opt/test-leg\n{extra}",
        std::process::id()
    );
    let mut h = std::hash::DefaultHasher::new();
    (&file, SHIM, labels).hash(&mut h);
    let key = format!("{:016x}", h.finish());
    let tag = format!("{REPO}:{}-{key}", image_run());
    let _held = lock("test-image", true);
    if !podman(&["image", "exists", &tag]).status.success() {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("ib-outside-{key}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Containerfile"), &file).unwrap();
        executable(&dir.join("sally-shim"), SHIM);
        let mut args = vec![
            "build",
            "--pull=never",
            "--network=none",
            "--layers=false",
            "--timestamp",
            "0",
            "--format",
            "docker",
            "--identity-label=false",
            "-q",
        ];
        for l in labels {
            args.extend(["--label", l]);
        }
        let d = dir.display().to_string();
        args.extend(["-t", &tag, &d]);
        let out = podman(&args);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(out.status.success(), "{}", text(&out));
    }
    let out = podman(&["image", "inspect", "--format", "{{.Digest}}", &tag]);
    assert!(out.status.success(), "{}", text(&out));
    format!("{REPO}@{}", String::from_utf8(out.stdout).unwrap().trim())
}

/// The labels every image of these builds carries: the contract's alone.
const CONTRACT_LABEL: &[&str] = &["sallyport.contract=1"];

/// A step that reaches for the network fails the build with its own name-resolution error,
/// writes no lock and leaves no image. The same step's input, fetched by the fetcher instead
/// (a `file` pin, a stand-in downloader), builds and writes the lock; that image passes the check
/// from outside, the control of the set-id legs below.
#[test]
fn a_build_step_that_reaches_for_the_network_fails_and_a_fetched_input_builds() {
    let leg = format!("sallyport.test-leg=net-{}", std::process::id());
    let b = Build::new(
        "net",
        BASE,
        "",
        &format!(
            "LABEL {leg}\nRUN printf 'interfaces:%s.\\n' \"$(ls /sys/class/net | tr '\\n' ,)\" \
             >&2; wget -T 5 -O /tmp/x https://probe.invalid/payload\n"
        ),
    );
    let out = b.build();
    let t = text(&out);
    assert!(!out.status.success(), "{t}");
    // The step sees loopback alone: with a network it would list another interface.
    assert!(t.contains("interfaces:lo,.\n"), "{t}");
    assert!(t.contains("bad address 'probe.invalid'"), "{t}");
    assert_eq!(b.lock(), None);
    let left = labelled(&leg);
    assert!(left.is_empty(), "the failed build left an image: {left:?}");

    let body = b"the payload, fetched";
    let f = Build::new(
        "fetched",
        BASE,
        &payload_pin(body).1,
        "COPY payload /payload\nRUN cat /payload\n",
    );
    f.fetch_payload(body);
    let out = f.build();
    assert!(out.status.success(), "{}", text(&out));
    let lock = f.lock().unwrap();
    assert!(
        lock.starts_with(&format!("img={REPO}@sha256:")) && lock.lines().count() == 1,
        "{lock}"
    );
}

/// The tests' helper wrapper refuses a podman `build`, `run` or `create` call that lacks
/// `--network=none` before anything runs, so a flag dropped from the builder never puts a test
/// build on the default network. Nothing is started here: each call is refused by the wrapper.
#[test]
fn a_test_wrapper_refuses_a_podman_build_without_the_network_flag() {
    let b = Build::new("noflag", BASE, "", "");
    assert!(
        NETWORK_GUARD.contains(&format!("exit {NO_NETWORK_FLAG}\n")),
        "the guard's status"
    );
    for verb in ["build", "run", "create"] {
        let out = Command::new(b.root.join("bin/helper"))
            .args(["--default-mounts-file", "/m", verb, "-t", "x", "/ctx"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(NO_NETWORK_FLAG),
            "{verb}: {}",
            text(&out)
        );
        assert!(
            text(&out).contains("without --network=none"),
            "{verb}: {}",
            text(&out)
        );
    }
    assert!(b.helper_calls().is_empty(), "no call reached the helper");
}

/// A pinned base that is not in the store fails the build, first at the base check's `image
/// inspect`; and the build call itself, given that base's assembled context, fails under
/// `--pull=never` with podman's own "image not known", pulling nothing. That message is what
/// shows no pull was tried (a pull from `registry.example` fails with a registry error); the
/// `image exists` checks only confirm nothing was stored.
#[test]
fn a_pinned_base_absent_from_the_store_fails_the_build() {
    let absent = format!("registry.example/absent@sha256:{}", "0".repeat(64));
    let b = Build::new("absent", &absent, "", "");
    let out = b.build();
    let t = text(&out);
    assert!(!out.status.success(), "{t}");
    assert!(t.contains("image not known"), "{t}");
    assert_eq!(b.lock(), None);
    let ctx = b.assemble().display().to_string();
    let r = |p: &str| b.root.join(p).display().to_string();
    // Ends in 16 hex digits, so scripts/test-run.sh would untag it if a regression made it.
    let tag = format!("{REPO}:{}-{}", image_run(), "0".repeat(16));
    let out = b.script(
        "build_context",
        &[
            &r("bin/helper"),
            &r("state/mounts.conf"),
            &ctx,
            &tag,
            CONTRACT,
        ],
    );
    let t = text(&out);
    assert!(!out.status.success(), "{t}");
    assert!(t.contains("image not known"), "{t}");
    assert!(!podman(&["image", "exists", &absent]).status.success());
    assert!(!podman(&["image", "exists", &tag]).status.success());
}

/// A base whose raw config holds an ONBUILD trigger is refused by the base check (`image
/// inspect` does not show the trigger; the config blob from `save` does). The pinned test base,
/// with no trigger, passes the same check: the control. The trigger's base is a local image
/// (Docker format, which keeps the trigger) checked by its local reference; the pins reader is
/// not loosened for it.
#[test]
fn a_base_with_an_onbuild_trigger_is_refused() {
    let b = Build::new("onbuild", BASE, "", "");
    let out = b.base(BASE);
    assert!(out.status.success(), "{}", text(&out));
    let bad = docker_image_with("ONBUILD RUN touch /tmp/onbuild-ran\n");
    let out = b.base(bad.as_str());
    let t = text(&out);
    assert!(!out.status.success(), "{t}");
    assert!(t.contains("its config is refused"), "{t}");
}

/// A set-uid file, a set-gid file and a set-gid directory each fail the check from outside on
/// their own, and no lock is written. The image without them passes (the fetched-input leg
/// above).
#[test]
fn each_set_id_entry_fails_the_check_from_outside() {
    for (tag, step, path) in [
        (
            "suid",
            "RUN cp /bin/busybox /usr/local/bin/s && chmod u+s /usr/local/bin/s\n",
            "/usr/local/bin/s",
        ),
        (
            "sgid",
            "RUN cp /bin/busybox /usr/local/bin/g && chmod g+s /usr/local/bin/g\n",
            "/usr/local/bin/g",
        ),
        (
            "sgid-dir",
            "RUN mkdir /usr/local/d && chmod g+s /usr/local/d\n",
            "/usr/local/d",
        ),
    ] {
        let b = Build::new(tag, BASE, "", step);
        let out = b.build();
        let t = text(&out);
        assert!(!out.status.success(), "{tag}: {t}");
        assert!(
            t.contains("set-id entries") && t.contains(path),
            "{tag}: {t}"
        );
        assert_eq!(b.lock(), None, "{tag}");
    }
}

/// A file capability fails the check from outside, and no lock is written. COPY keeps a context
/// file's capability (docs/dev/PROBE_NOTES.md), so the leg sets one on the assembled context's
/// entry, which the context check (bytes and modes) lets through.
#[test]
fn a_file_capability_fails_the_check_from_outside() {
    // Its own inputs, so no other test's image of the same key is reused under its tag. A file,
    // not a label: the labels are checked exactly, before the walk.
    let step = format!("RUN echo cap-{} > /opt/test-leg\n", std::process::id());
    let b = Build::new("cap", BASE, "", &step);
    let entry = b.assemble().join("sally-shim");
    let set = podman(&[
        "unshare",
        "/usr/sbin/setcap",
        "cap_net_raw+ep",
        entry.to_str().unwrap(),
    ]);
    assert!(set.status.success(), "{}", text(&set));
    let out = b.build();
    let t = text(&out);
    assert!(!out.status.success(), "{t}");
    assert!(
        t.contains("file capabilities") && t.contains("/opt/sallyport/sally-shim cap_net_raw=ep"),
        "{t}"
    );
    assert_eq!(b.lock(), None);
}

/// An entry that is not executable, an entry that is a link, and an entry under a directory
/// that is a link each fail the check from outside, and no lock is written.
#[test]
fn an_entry_that_is_not_an_executable_file_fails_the_check() {
    for (tag, step) in [
        ("entry-mode", "RUN chmod -x /opt/sallyport/sally-shim\n"),
        (
            "entry-link",
            // An absolute target that exists on the host too: followed from outside, it would
            // name the host's file, executable there.
            "RUN rm /opt/sallyport/sally-shim && ln -s /bin/sh /opt/sallyport/sally-shim\n",
        ),
        (
            "entry-dir-link",
            // A link on a directory of the path. Relative, so the entry under it is found in
            // the image and is executable: only the per-component link check refuses it.
            "RUN mv /opt/sallyport /opt/real && ln -s real /opt/sallyport\n",
        ),
    ] {
        let b = Build::new(tag, BASE, "", step);
        let out = b.build();
        let t = text(&out);
        assert!(!out.status.success(), "{tag}: {t}");
        assert!(
            t.contains("no executable entry at /opt/sallyport/sally-shim"),
            "{tag}: {t}"
        );
        assert_eq!(b.lock(), None, "{tag}");
    }
}

/// The harness image's command is checked from outside as the relay is: a command that is
/// missing, not executable or a link each fails the check, and no lock is written. Control: the
/// same harness image with its command in place builds and writes the lock.
#[test]
fn a_harness_command_that_is_not_an_executable_file_fails_the_check() {
    let good = Build::image("cmd-ok", "harness", BASE, "", "");
    let out = good.build();
    assert!(out.status.success(), "control: {}", text(&out));
    let lock = good.lock().unwrap_or_default();
    assert!(lock.starts_with("harness="), "control: {lock}");
    for (tag, step) in [
        ("cmd-missing", "RUN rm /opt/sallyport/harness\n"),
        ("cmd-mode", "RUN chmod -x /opt/sallyport/harness\n"),
        (
            "cmd-link",
            "RUN rm /opt/sallyport/harness && ln -s /bin/sh /opt/sallyport/harness\n",
        ),
    ] {
        let b = Build::image(tag, "harness", BASE, "", step);
        let out = b.build();
        let t = text(&out);
        assert!(!out.status.success(), "{tag}: {t}");
        assert!(
            t.contains("no executable entry at /opt/sallyport/harness"),
            "{tag}: {t}"
        );
        assert_eq!(b.lock(), None, "{tag}");
    }
}

/// The relay, and the harness's command, are compared with the build context's own in the finished
/// image: one that is still an executable regular file at its path, but holds a byte more, is
/// refused and no lock is written. An image found under its tag is judged the same way: every
/// check reads the finished image. Control: the harness image as it is builds
/// ([`a_harness_command_that_is_not_an_executable_file_fails_the_check`]).
#[test]
fn a_launched_file_that_is_not_the_one_built_in_fails_the_check() {
    for (tag, img, path) in [
        ("bytes-relay", "img", "/opt/sallyport/sally-shim"),
        ("bytes-cmd", "harness", "/opt/sallyport/harness"),
    ] {
        let b = Build::image(tag, img, BASE, "", &format!("RUN echo >> {path}\n"));
        let out = b.build();
        let t = text(&out);
        assert!(!out.status.success(), "{tag}: {t}");
        assert!(
            t.contains(&format!(
                "{path} in the image is not the file built into it"
            )),
            "{tag}: {t}"
        );
        assert_eq!(b.lock(), None, "{tag}");
    }
}

/// A mount of `image` in the pause namespace, held until drop.
struct Mounted(String);

impl Mounted {
    fn of(image: &str) -> Self {
        let out = podman(&["unshare", "podman", "image", "mount", image]);
        assert!(out.status.success(), "{}", text(&out));
        Self(image.to_owned())
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        // A mount left in the pause namespace fails every later walk of its layer: say so.
        let out = podman(&["unshare", "podman", "image", "umount", &self.0]);
        if !out.status.success() {
            eprintln!("unmounting {}: {}", self.0, text(&out));
        }
    }
}

/// The walk's last check looks for its own image's mount point only: a mount of another image
/// (a parallel build's walk) does not fail it, while a mount of the walked image that remains
/// does. A mount point is the image's top layer's, so the walked image gets a layer of its own
/// (a file naming this process), which no parallel test's image shares; the other is the test
/// base, which no test walks (its config fails first) and whose layers differ.
#[test]
fn only_a_mount_of_the_walked_image_left_behind_fails_the_walk() {
    let b = Build::new("mount", BASE, "", "");
    let walked = outside_image("walked", "USER 65534:65534\n", CONTRACT_LABEL);
    let good = outside_image("mount-other", "USER 65534:65534\n", CONTRACT_LABEL);
    // The top layer's diff ID: the last of the image's layers.
    let layer = |image: &str| {
        let out = podman(&[
            "image",
            "inspect",
            "--format",
            "{{json .RootFS.Layers}}",
            image,
        ]);
        assert!(out.status.success(), "{}", text(&out));
        let layers: Vec<String> = serde_json::from_slice(&out.stdout).unwrap();
        layers.last().unwrap().clone()
    };
    assert_ne!(layer(&walked), layer(&good), "a layer of its own");
    let held = Mounted::of(BASE);
    let out = b.check(&walked);
    drop(held);
    assert!(
        out.status.success(),
        "another image's mount: {}",
        text(&out)
    );
    let held = Mounted::of(&walked);
    let out = b.check(&walked);
    drop(held);
    let t = text(&out);
    assert!(!out.status.success(), "{t}");
    assert!(t.contains("an image mount remains"), "{t}");
}

/// The image's config is checked against what every image declares: an entrypoint, a volume, a
/// health check and another user each fail the check on their own; the same image without
/// them passes. The images here are built outside the chain (Docker format, which keeps a health
/// check), since a Containerfile of the build may not declare a volume or a health check.
#[test]
fn each_config_difference_fails_the_check() {
    let b = Build::new("config", BASE, "", "");
    let user = "USER 65534:65534\n";
    let good = outside_image("config", user, CONTRACT_LABEL);
    let out = b.check(&good);
    assert!(out.status.success(), "{}", text(&out));
    for (extra, want) in [
        (
            format!("{user}ENTRYPOINT [\"/bin/sh\"]\n"),
            "entrypoint=[\"/bin/sh\"]",
        ),
        (format!("{user}VOLUME /v\n"), "volumes=1"),
        (format!("{user}HEALTHCHECK CMD true\n"), "health={"),
        ("USER 0:0\n".to_string(), "user=0:0"),
    ] {
        let image = outside_image("config", &extra, CONTRACT_LABEL);
        let out = b.check(&image);
        let t = text(&out);
        assert!(!out.status.success(), "{extra}: {t}");
        assert!(t.contains("config: ") && t.contains(want), "{extra}: {t}");
    }
}

/// The labels are exactly the contract's and the environment exactly the build's list: an image
/// with no label, another contract number, a label besides the contract's, or one more variable
/// each fails the check on its own; the same image with the contract label alone passes. Then,
/// through the build: a step adding a label and a step adding a variable each fail it, and no
/// lock is written.
#[test]
fn each_label_or_environment_difference_fails_the_check() {
    let b = Build::new("labels", BASE, "", "");
    let user = "USER 65534:65534\n";
    let good = outside_image("labels", user, CONTRACT_LABEL);
    let out = b.check(&good);
    assert!(out.status.success(), "control: {}", text(&out));
    let env_extra = format!("ENV SALLYPORT_TEST_LEG=1\n{user}");
    for (what, extra, labels, want) in [
        ("no label", user, &[][..], "labels null"),
        (
            "another number",
            user,
            &["sallyport.contract=2"][..],
            "\"sallyport.contract\":\"2\"",
        ),
        (
            "another label",
            user,
            &["sallyport.contract=1", "sallyport.test-leg=x"][..],
            "\"sallyport.test-leg\":\"x\"",
        ),
        (
            "another variable",
            env_extra.as_str(),
            CONTRACT_LABEL,
            "SALLYPORT_TEST_LEG=1",
        ),
    ] {
        let image = outside_image("labels", extra, labels);
        let out = b.check(&image);
        let t = text(&out);
        assert!(!out.status.success(), "{what}: {t}");
        assert!(
            t.contains("exactly sallyport.contract=1") && t.contains(want),
            "{what}: {t}"
        );
    }
    for (tag, step, want) in [
        (
            "label-step",
            "LABEL sallyport.test-leg=x\n",
            "\"sallyport.test-leg\":\"x\"",
        ),
        (
            "env-step",
            "ENV SALLYPORT_TEST_LEG=1\n",
            "SALLYPORT_TEST_LEG=1",
        ),
    ] {
        let b = Build::new(tag, BASE, "", step);
        let out = b.build();
        let t = text(&out);
        assert!(!out.status.success(), "{tag}: {t}");
        assert!(
            t.contains("exactly sallyport.contract=1") && t.contains(want),
            "{tag}: {t}"
        );
        assert_eq!(b.lock(), None, "{tag}");
    }
}

// RT-SUP-07: the build step's confinement, and the fetched inputs hashed at use.

/// A build step that writes what it sees into its image: the route table, the interfaces, its
/// mounts, its status (the capability sets), its environment, its cgroup, its cgroup namespace
/// and the processes in the cgroup it has mounted. A first step marks the image as this
/// process's, so no earlier run's image of the same key is reused under its tag.
fn report_step() -> String {
    format!(
        "RUN echo sup07-{} > /opt/test-leg\nRUN mkdir /opt/report && cat /proc/net/route > \
         /opt/report/route && cat /proc/net/dev > /opt/report/dev && cat /proc/self/mountinfo > \
         /opt/report/mountinfo && cat /proc/self/status > /opt/report/status && env > \
         /opt/report/env && cat /proc/self/cgroup > /opt/report/cgroup && \
         readlink /proc/self/ns/cgroup > /opt/report/cgroupns && \
         cat /sys/fs/cgroup/cgroup.procs > /opt/report/procs\n",
        std::process::id()
    )
}

/// What one build step wrote ([`report_step`]), read from outside the image.
#[derive(Debug, Clone)]
struct Report {
    route: String,
    dev: String,
    mountinfo: String,
    status: String,
    env: String,
    cgroup: String,
    cgroupns: String,
    procs: String,
}

const REPORT_FILES: [&str; 8] = [
    "route",
    "dev",
    "mountinfo",
    "status",
    "env",
    "cgroup",
    "cgroupns",
    "procs",
];

/// The report in `reference`, read under `podman unshare` from the image's mount, which is
/// unmounted again; nothing of the image runs.
fn report(reference: &str) -> Report {
    let out = podman(&[
        "unshare",
        "sh",
        "-c",
        "m=\"$(podman image mount \"$1\")\" || exit 1\n\
         trap 'podman image umount \"$1\" >/dev/null' EXIT\n\
         for f in route dev mountinfo status env cgroup cgroupns procs; do \
         printf '== %s\\n' \"$f\"; cat \"$m/opt/report/$f\" || exit 1; done",
        "sh",
        reference,
    ]);
    assert!(out.status.success(), "{}", text(&out));
    let all = String::from_utf8(out.stdout).unwrap();
    let mut parts: Vec<(String, String)> = Vec::new();
    for line in all.lines() {
        match line.strip_prefix("== ") {
            Some(name) if REPORT_FILES.contains(&name) => {
                parts.push((name.to_owned(), String::new()));
            }
            _ => {
                let (_, body) = parts.last_mut().expect("a report section");
                body.push_str(line);
                body.push('\n');
            }
        }
    }
    let names: Vec<&str> = parts.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, REPORT_FILES, "{all}");
    let mut it = parts.into_iter().map(|(_, b)| b);
    let mut next = || it.next().unwrap();
    Report {
        route: next(),
        dev: next(),
        mountinfo: next(),
        status: next(),
        env: next(),
        cgroup: next(),
        cgroupns: next(),
        procs: next(),
    }
}

/// The route table holds its header and no route.
fn no_route(r: &Report) -> Result<(), String> {
    let mut lines = r.route.lines();
    match lines.next() {
        Some(h) if h.starts_with("Iface\tDestination\tGateway") => {}
        other => return Err(format!("no route table read: {other:?}")),
    }
    let routes: Vec<&str> = lines.filter(|l| !l.trim().is_empty()).collect();
    if routes.is_empty() {
        Ok(())
    } else {
        Err(format!("routes: {routes:?}"))
    }
}

/// The interfaces are exactly `lo`.
fn only_lo(r: &Report) -> Result<(), String> {
    if !r.dev.starts_with("Inter-|") {
        return Err(format!("no interface table read: {:?}", r.dev));
    }
    let names: Vec<&str> = r
        .dev
        .lines()
        .skip(2)
        .filter_map(|l| l.split_once(':'))
        .map(|(n, _)| n.trim())
        .collect();
    if names == ["lo"] {
        Ok(())
    } else {
        Err(format!("interfaces: {names:?}"))
    }
}

/// One mount the step saw: its id and that of the mount it sits on, its filesystem's device
/// number, mount point, filesystem type, root within its source, the mount's own options
/// (`flags`: `ro` or `rw` and the like) and the filesystem's (`options`).
#[derive(Debug)]
struct Mount {
    id: String,
    parent: String,
    dev: String,
    point: String,
    fstype: String,
    root: String,
    flags: String,
    options: String,
}

fn mounts(r: &Report) -> Vec<Mount> {
    r.mountinfo
        .lines()
        .map(|l| {
            let (left, right) = l.split_once(" - ").expect("a mountinfo line");
            let left: Vec<&str> = left.split(' ').collect();
            let right: Vec<&str> = right.split(' ').collect();
            Mount {
                id: left.first().expect("id").to_string(),
                parent: left.get(1).expect("parent id").to_string(),
                dev: left.get(2).expect("device").to_string(),
                root: left.get(3).expect("root").to_string(),
                point: left.get(4).expect("mount point").to_string(),
                flags: left.get(5).expect("mount options").to_string(),
                fstype: right.first().expect("type").to_string(),
                options: right.get(2).unwrap_or(&"").to_string(),
            }
        })
        .collect()
}

/// The report with the one mount line at `point` changed, or taken out (`None`).
fn with_mount_line(r: &Report, point: &str, change: impl Fn(&str) -> Option<String>) -> Report {
    let at = |l: &str| l.split(' ').nth(4) == Some(point);
    assert_eq!(
        r.mountinfo.lines().filter(|l| at(l)).count(),
        1,
        "control: one mount at {point}"
    );
    let mut changed = r.clone();
    changed.mountinfo = r
        .mountinfo
        .lines()
        .filter_map(|l| if at(l) { change(l) } else { Some(l.to_owned()) })
        .map(|l| l + "\n")
        .collect();
    assert_ne!(changed.mountinfo, r.mountinfo, "control: {point} changed");
    changed
}

/// The mounts a confined build step sees, by mount point and type: podman's own, and of the host
/// only the step's two files from buildah's own run directory (type [`HOST_FS`], checked by
/// root) and the root filesystem from the user's image store. The entries under `/proc/` and
/// `/sys/`, but for the cgroup mount, are podman's default masked and read-only paths (4.9.3),
/// each there exactly when the host's kernel has it ([`step_mounts`]).
const STEP_MOUNTS: &[(&str, &str)] = &[
    ("/", "overlay"),
    ("/dev", "tmpfs"),
    ("/dev/full", "devtmpfs"),
    ("/dev/mqueue", "mqueue"),
    ("/dev/null", "devtmpfs"),
    ("/dev/pts", "devpts"),
    ("/dev/random", "devtmpfs"),
    ("/dev/shm", "tmpfs"),
    ("/dev/tty", "devtmpfs"),
    ("/dev/urandom", "devtmpfs"),
    ("/dev/zero", "devtmpfs"),
    ("/etc/hostname", HOST_FS),
    ("/proc", "proc"),
    ("/proc/acpi", "tmpfs"),
    ("/proc/asound", "proc"),
    ("/proc/bus", "proc"),
    ("/proc/fs", "proc"),
    ("/proc/irq", "proc"),
    ("/proc/kcore", "devtmpfs"),
    ("/proc/keys", "devtmpfs"),
    ("/proc/latency_stats", "devtmpfs"),
    ("/proc/sched_debug", "devtmpfs"),
    ("/proc/scsi", "tmpfs"),
    ("/proc/sys", "proc"),
    ("/proc/sysrq-trigger", "proc"),
    ("/proc/timer_list", "devtmpfs"),
    ("/proc/timer_stats", "devtmpfs"),
    ("/run/.containerenv", HOST_FS),
    ("/sys", "sysfs"),
    ("/sys/dev/block", "tmpfs"),
    ("/sys/devices/virtual/powercap", "tmpfs"),
    ("/sys/firmware", "tmpfs"),
    ("/sys/fs/cgroup", "cgroup2"),
    ("/sys/fs/selinux", "tmpfs"),
];

/// The type [`STEP_MOUNTS`] gives a file bound from the host: whatever filesystem holds
/// buildah's run directory.
const HOST_FS: &str = "<host>";

/// [`STEP_MOUNTS`] on this host. Podman mounts over a fixed list of kernel paths, and the runtime
/// skips one the kernel does not have: GitHub's runner has `/proc/latency_stats` and no
/// `/sys/fs/selinux`, WSL2 the other way round. Neither has `/proc/asound`, `/proc/sched_debug`,
/// `/proc/timer_stats` or the powercap directory: their types here are by analogy, not measured.
fn step_mounts() -> Vec<(&'static str, &'static str)> {
    STEP_MOUNTS
        .iter()
        .copied()
        .filter(|(p, _)| !kernel_path(p) || Path::new(p).try_exists().unwrap())
        .collect()
}

/// One of podman's default masked or read-only paths in [`STEP_MOUNTS`].
fn kernel_path(p: &str) -> bool {
    (p.starts_with("/proc/") || p.starts_with("/sys/")) && p != "/sys/fs/cgroup"
}

/// The kernel paths of [`STEP_MOUNTS`] with one of `types`, sorted.
fn kernel_paths(types: &[&str]) -> Vec<&'static str> {
    let mut paths: Vec<&str> = STEP_MOUNTS
        .iter()
        .filter(|(p, t)| kernel_path(p) && types.contains(t))
        .map(|(p, _)| *p)
        .collect();
    paths.sort_unstable();
    paths
}

/// [`STEP_MOUNTS`], written by hand, names the same kernel paths as the launch check's two lists:
/// read-only paths are typed `proc`, masked ones `tmpfs` or `devtmpfs`. Neither measured host has
/// all of them, so without this one could leave the list unseen.
fn assert_kernel_paths_agree() {
    let sorted = |paths: &[&'static str]| {
        let mut paths = paths.to_vec();
        paths.sort_unstable();
        paths
    };
    assert_eq!(kernel_paths(&["proc"]), sorted(&READONLY), "read-only");
    assert_eq!(
        kernel_paths(&["tmpfs", "devtmpfs"]),
        sorted(&MASKED),
        "masked"
    );
}

/// Every mount but the root sits on the mount its path lies in, the one with the longest mount
/// point above it. The table still lists a mount that a later one covers: masks set before the
/// one `/proc` was mounted over them are all there, but their parent is not the `/proc` in sight.
/// (A second line for `/proc` is extra, by the one-for-one comparison in [`mounts_exact`].)
fn none_covered(all: &[Mount]) -> Result<(), String> {
    let above = |point: &str, p: &str| {
        point
            .strip_prefix(p)
            .is_some_and(|rest| !rest.is_empty() && (p == "/" || rest.starts_with('/')))
    };
    for m in all.iter().filter(|m| m.point != "/") {
        let holder = all
            .iter()
            .filter(|o| above(&m.point, &o.point))
            .max_by_key(|o| o.point.len())
            .ok_or_else(|| format!("mounts: nothing holds {}", m.point))?;
        if m.parent != holder.id {
            return Err(format!("mounts: {} is not on {}", m.point, holder.point));
        }
    }
    Ok(())
}

/// Whether a kernel path of [`STEP_MOUNTS`] is mounted from what it should be: a masked file from
/// the null device, a read-only path from itself in the step's own `/proc` (device number
/// `proc_dev`), a masked folder from what the runtime puts there. crun 1.14.1 mounts a new, empty
/// `tmpfs`, known here by its `size=0k` (which sets no limit: that it is new and `ro` keeps it
/// empty); crun 1.30.1 binds the empty folder it keeps in its state folder.
fn from_its_source(m: &Mount, proc_dev: &str) -> bool {
    match m.fstype.as_str() {
        "devtmpfs" => m.root == "/null",
        "proc" => m.point.strip_prefix("/proc") == Some(&m.root) && m.dev == proc_dev,
        _ => {
            (m.root == "/" && m.options.split(',').any(|o| o == "size=0k"))
                || m.root.ends_with("/crun/.empty-directory")
        }
    }
}

/// The step's mounts are exactly [`step_mounts`], none covered by another ([`none_covered`]);
/// `/sys` and the masked and read-only paths among them are mounted `ro`, each from what it
/// should be ([`from_its_source`]); each host file is bound from buildah's run directory for this
/// step, and the root's layers are in the user's image store (`data`, the data home).
fn mounts_exact(r: &Report, data: &Path) -> Result<(), String> {
    let all = mounts(r);
    let mut got: Vec<(&str, &str)> = all
        .iter()
        .map(|m| {
            // Bound from a file of the same name in buildah's run directory for the step.
            let host = m.root.starts_with("/var/tmp/buildah")
                && Path::new(&m.root).file_name() == Path::new(&m.point).file_name();
            (m.point.as_str(), if host { HOST_FS } else { &m.fstype })
        })
        .collect();
    let mut missing = step_mounts();
    // One for one, so a second mount at an expected point is extra.
    missing.retain(|w| match got.iter().position(|g| g == w) {
        Some(i) => {
            got.swap_remove(i);
            false
        }
        None => true,
    });
    if !(missing.is_empty() && got.is_empty()) {
        return Err(format!("mounts: missing {missing:?}, extra {got:?}"));
    }
    // Not `/sys/fs/cgroup`: it is `rw`, and the step's own ([`own_cgroup`]).
    if let Some(m) = all.iter().find(|m| {
        (kernel_path(&m.point) || m.point == "/sys") && !m.flags.split(',').any(|f| f == "ro")
    }) {
        return Err(format!("mounts: not read-only: {} ({})", m.point, m.flags));
    }
    let proc = all.iter().find(|m| m.point == "/proc").expect("/proc");
    if let Some(m) = all
        .iter()
        .find(|m| kernel_path(&m.point) && !from_its_source(m, &proc.dev))
    {
        return Err(format!(
            "mounts: {} is mounted from {} ({}, {})",
            m.point, m.root, m.dev, m.options
        ));
    }
    none_covered(&all)?;
    let store = format!("upperdir={}/containers/storage/", data.display());
    match all.iter().find(|m| m.point == "/") {
        Some(m) if m.options.contains(&store) => Ok(()),
        other => Err(format!("the root is not from {store}: {other:?}")),
    }
}

/// The step has a cgroup namespace of its own: not this process's, and it reads its cgroup as the
/// root (so would a process of the host's own root cgroup, hence the first half). The `rw` mount
/// on `/sys/fs/cgroup` starts at that cgroup: a mount of more of the host's tree would show a root
/// above it (`/..`). And only the step's processes are in it: its own process 1 is listed, which
/// it is under that number only in a process namespace of the step's own, and there a process
/// from outside would be listed as 0.
fn own_cgroup(r: &Report) -> Result<(), String> {
    let host = std::fs::read_link("/proc/self/ns/cgroup").expect("this process's namespace");
    let ns = r.cgroupns.trim_end();
    if !ns.starts_with("cgroup:[") || Path::new(ns) == host {
        return Err(format!("cgroup: namespace {ns:?}, this process's {host:?}"));
    }
    let procs: Vec<&str> = r.procs.lines().collect();
    if !procs.contains(&"1") || !procs.iter().all(|p| p.parse::<u32>().is_ok_and(|n| n > 0)) {
        return Err(format!("cgroup: processes {procs:?}"));
    }
    let roots: Vec<String> = mounts(r)
        .into_iter()
        .filter(|m| m.point == "/sys/fs/cgroup")
        .map(|m| m.root)
        .collect();
    if r.cgroup == "0::/\n" && roots == ["/"] {
        Ok(())
    } else {
        Err(format!("cgroup: {:?}, mounted from {roots:?}", r.cgroup))
    }
}

/// Every capability set is empty.
fn caps_zero(r: &Report) -> Result<(), String> {
    let sets: Vec<&str> = r.status.lines().filter(|l| l.starts_with("Cap")).collect();
    let names: Vec<&str> = sets.iter().filter_map(|l| l.split(':').next()).collect();
    if names != ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        return Err(format!("capability sets: {sets:?}"));
    }
    if sets.iter().all(|l| l.ends_with(":\t0000000000000000")) {
        Ok(())
    } else {
        Err(format!("capabilities: {sets:?}"))
    }
}

/// No variable of the step names a proxy; the environment was read (it holds `PATH`).
fn no_proxy(r: &Report) -> Result<(), String> {
    if !r.env.lines().any(|l| l.starts_with("PATH=")) {
        return Err(format!("no environment read: {:?}", r.env));
    }
    let found: Vec<&str> = r
        .env
        .lines()
        .filter(|l| {
            l.split('=')
                .next()
                .is_some_and(|n| n.to_ascii_uppercase().contains("PROXY"))
        })
        .collect();
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!("proxy variables: {found:?}"))
    }
}

/// The proxy variables every RT-SUP-07 leg starts its podman with.
const PROXY_VARS: &str =
    "http_proxy=http://proxy.invalid:3128 HTTPS_PROXY=http://proxy.invalid:3128";

/// The data home of this process, as sallyd derives it: the user's image store is under it.
fn data_home() -> PathBuf {
    match std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
        Some(d) if d.is_absolute() => d,
        _ => PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".local/share"),
    }
}

/// The control's podman, as `build_context`'s helper: raw podman with the product's environment
/// (`sallyd::sandbox::Podman::env` for this build's state) less `CONTAINERS_CONF`,
/// `XDG_CONFIG_HOME` and `HOME`, with `HOME` the analogue plant and [`PROXY_VARS`] set. It
/// takes the global `--default-mounts-file <file>`, `--cap-drop=all` and `--http-proxy=false`
/// out of the product's argv (each must be there, in that order) and names the test runtime on
/// the build (the product names it in the generated `containers.conf`, dropped here). Everything
/// else of the argv, `--network=none` and `--pull=never` included, is the product's; a build
/// without `--network=none` is refused before podman runs ([`NETWORK_GUARD`]).
fn control_helper(b: &Build, plant: &Hostile) -> PathBuf {
    assert_eq!(
        plant.plant,
        Plant::Analogue,
        "control: only the analogue plant"
    );
    let host = sallyd::sandbox::PodmanHost {
        home: plant.home.clone(),
        xdg_runtime_dir: PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").expect("runtime")),
        xdg_data_home: Some(data_home()),
    };
    let all = sallyd::sandbox::Podman::env(&host, &b.root.join("state"));
    let dropped = ["CONTAINERS_CONF", "XDG_CONFIG_HOME", "HOME"];
    for d in dropped {
        assert!(
            all.iter().any(|(k, _)| k == d),
            "control: the product environment holds {d}"
        );
    }
    let mut env: Vec<String> = all
        .iter()
        .filter(|(k, _)| !dropped.iter().any(|d| k == d))
        .map(|(k, v)| {
            let v = v.to_string_lossy();
            assert_plain(&v);
            format!("{}='{v}'", k.to_string_lossy())
        })
        .collect();
    env.push(format!("HOME='{}'", plant.home.display()));
    let env = env.join(" ");
    let runtime = test_runtime().display().to_string();
    assert_plain(&runtime);
    let path = b.root.join("bin/control-podman");
    executable(
        &path,
        format!(
            "#!/usr/bin/env bash\nset -u\n{NETWORK_GUARD}args=()\nseen=\nwhile (($#)); do\n  \
             case \"$1\" in\n    \
             --default-mounts-file) seen+=m; shift 2 ;;\n    --cap-drop=all) seen+=c; shift ;;\n    \
             --http-proxy=false) seen+=p; shift ;;\n    build) args+=(build --runtime '{runtime}'); \
             shift ;;\n    *) args+=(\"$1\"); shift ;;\n  esac\ndone\n\
             [ \"$seen\" = mcp ] || {{ echo \"control: the product argv lacks a defence ($seen)\" >&2; \
             exit 97; }}\nexec env -i {env} {PROXY_VARS} podman \"${{args[@]}}\"\n"
        )
        .as_bytes(),
    );
    path
}

/// A route table with one route and an interface table with one interface besides `lo`: the
/// route clause's analogue control (a build with a network is what the hard rules forbid).
const CANNED_ROUTE: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\t\
                            Window\tIRTT\neth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
const CANNED_DEV: &str = "Inter-|   Receive |  Transmit\n face |bytes packets|bytes packets\n    \
                          lo: 0 0 0 0\n  eth0: 0 0 0 0\n";
/// What a step in the host's cgroup namespace reads: its cgroup's path in the host's tree.
const CANNED_CGROUP: &str = "0::/host.slice/build\n";

/// RT-SUP-07: a step of the image build sees no route and only `lo`, no mount of the host
/// beyond its own run files and the user's image store, no capability, no proxy variable, and
/// nothing of a hostile podman configuration, though the helper starts with a hostile `HOME`,
/// a hostile `XDG_CONFIG_HOME` (each holding the full RT-SUP-04 plant) and proxy variables. Its
/// build call is exactly the confined argv. Defences: `--network=none`; `--cap-drop=all` with
/// the helper's `default_capabilities = []`; `--http-proxy=false` with the helper's cleared
/// environment; the helper's private `HOME`, `CONTAINERS_CONF` and `XDG_CONFIG_HOME` and the
/// empty `--default-mounts-file`.
///
/// Control (analogue), first: raw podman builds the same context by the product's own
/// `build_context`, with `--default-mounts-file`, `--cap-drop=all` and `--http-proxy=false`
/// taken out, the product environment less `CONTAINERS_CONF` and `XDG_CONFIG_HOME`, `HOME` the
/// analogue plant and the proxy variables set ([`control_helper`]); `--network=none` stays. On
/// the same parse it shows both planted volumes and the subscription mount, a non-zero
/// capability set and the proxy variable. A build with a network, the route clause's direct
/// control, is what the hard rules forbid: the canned table with one route and a second
/// interface fails the same route clauses. For podman's masked and read-only paths, `podman
/// build` 4.9.3 documents no option that takes one away: the confined step's own table with one
/// line changed fails the mounts clause. The cgroup namespace is podman's default and the helper's
/// `cgroupns = "private"`; a step in the host's (`--cgroupns=host`) could write to the user's own
/// cgroups, so none is run: this process's namespace, a process from outside, the numbers of the
/// host's process namespace, a canned path in a host's tree, and a mount that starts above the
/// step's cgroup fail the clause. The control shows no planted `containers.conf` variable and no
/// hook run on podman 4.9.3, so neither is a clause here.
#[test]
fn rt_sup_07_a_build_step_sees_no_route_no_host_mount_no_capability_and_no_hostile_configuration() {
    assert_kernel_paths_agree();
    let data = data_home();
    let b = Build::new("sup07", BASE, "", &report_step());
    let ctx = b.assemble();
    let r = |p: &str| b.root.join(p).display().to_string();

    let c = hostile_home(Plant::Analogue);
    let control_tag = {
        use std::hash::{Hash, Hasher};
        let mut h = std::hash::DefaultHasher::new();
        ("control", &ctx).hash(&mut h);
        format!("{REPO}:{}-{:016x}", image_run(), h.finish())
    };
    let helper = control_helper(&b, &c);
    let out = b.script(
        "build_context",
        &[
            helper.to_str().unwrap(),
            &r("state/mounts.conf"),
            ctx.to_str().unwrap(),
            &control_tag,
            CONTRACT,
        ],
    );
    assert!(out.status.success(), "control: {}", text(&out));
    let control = report(&control_tag);
    // The reads worked; the control keeps --network=none.
    no_route(&control).unwrap();
    only_lo(&control).unwrap();
    let points: Vec<String> = mounts(&control).into_iter().map(|m| m.point).collect();
    for p in ["/hostile", "/hostile2", "/run/secrets/hostile"] {
        assert!(points.iter().any(|x| x == p), "control: {p} in {points:?}");
    }
    let refused = mounts_exact(&control, &data).expect_err("control: mounts");
    let (_, extra) = refused.split_once("], extra [").expect("control: extra");
    for p in ["/hostile", "/hostile2", "/run/secrets/hostile"] {
        assert!(
            extra.contains(&format!("(\"{p}\", ")),
            "control: {p} extra: {refused}"
        );
    }
    assert!(caps_zero(&control).is_err(), "control: capabilities");
    // The clause sees the proxy itself, not a missing environment read.
    let proxy = no_proxy(&control).unwrap_err();
    assert!(
        proxy.starts_with("proxy variables:"),
        "control: proxy: {proxy}"
    );
    let canned = Report {
        route: CANNED_ROUTE.to_owned(),
        dev: CANNED_DEV.to_owned(),
        ..control
    };
    assert!(no_route(&canned).is_err(), "control: a route");
    assert!(only_lo(&canned).is_err(), "control: an interface");
    drop(c);

    let home = hostile_home(Plant::Full);
    let config = hostile_home(Plant::Full);
    let config_home = config.home.join(".config");
    std::fs::create_dir_all(config_home.join("sallyport")).unwrap();
    // The configured runtime: a regular-file copy of the test runtime at a path podman would
    // never choose by itself (a link would resolve back to the default path), so the record's
    // runtime line holds only while the generated containers.conf names it.
    let configured = b.root.join("bin/crun");
    std::fs::copy(test_runtime(), &configured).unwrap();
    std::fs::set_permissions(&configured, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_plain(&configured.display().to_string());
    std::fs::write(
        config_home.join("sallyport/config.toml"),
        format!("[sandbox]\nruntime_path = \"{}\"\n", configured.display()),
    )
    .unwrap();
    assert_plain(&data.display().to_string());
    b.helper_env(&format!(
        "HOME='{}' XDG_CONFIG_HOME='{}' XDG_DATA_HOME='{}' {PROXY_VARS}",
        home.home.display(),
        config_home.display(),
        data.display()
    ));
    let out = b.build();
    assert!(out.status.success(), "{}", text(&out));
    let lock = b.lock().unwrap();
    let reference = lock.trim_end().strip_prefix("img=").unwrap();
    let confined = report(reference);
    no_route(&confined).unwrap();
    only_lo(&confined).unwrap();
    // The masks' analogue control: the step's own table with one line changed.
    let writable = with_mount_line(&confined, "/proc/sys", |l| {
        Some(l.replacen(" ro,", " rw,", 1))
    });
    let refused = mounts_exact(&writable, &data).expect_err("control: /proc/sys writable");
    assert!(
        refused.starts_with("mounts: not read-only: /proc/sys "),
        "control: /proc/sys writable: {refused}"
    );
    let unmasked = with_mount_line(&confined, "/proc/kcore", |_| None);
    assert_eq!(
        mounts_exact(&unmasked, &data),
        Err("mounts: missing [(\"/proc/kcore\", \"devtmpfs\")], extra []".to_owned()),
        "control: /proc/kcore unmasked"
    );
    // A masked folder, a masked file and `/sys`: every host has these three.
    for p in ["/sys/firmware", "/proc/kcore", "/sys"] {
        let writable = with_mount_line(&confined, p, |l| Some(l.replacen(" ro,", " rw,", 1)));
        let refused = mounts_exact(&writable, &data).expect_err("control: writable");
        assert!(
            refused.starts_with(&format!("mounts: not read-only: {p} ")),
            "control: {p} writable: {refused}"
        );
    }
    // A masked file, a masked folder and a read-only path, each mounted from something else (its
    // device number, then its root); for the folder also a whole `tmpfs` without crun's mark, for
    // the read-only path also another `/proc`.
    for (p, dev, root) in [
        ("/proc/kcore", None, "/zero"),
        ("/sys/firmware", None, "/folder"),
        ("/sys/firmware", None, "/"),
        ("/proc/sys", None, "/bus"),
        ("/proc/sys", Some("0:999999"), "/sys"),
    ] {
        let elsewhere = with_mount_line(&confined, p, |l| {
            let mut fields: Vec<&str> = l.split(' ').collect();
            fields[2] = dev.unwrap_or(fields[2]);
            fields[3] = root;
            let line = fields.join(" ");
            Some(match root {
                "/" => line.replacen("size=0k", "size=64k", 1),
                _ => line,
            })
        });
        let refused = mounts_exact(&elsewhere, &data).expect_err("control: another source");
        assert!(
            refused.starts_with(&format!("mounts: {p} is mounted from {root} (")),
            "control: {p} mounted from {root}: {refused}"
        );
    }
    // The masks on another `/proc`, then on another `/sys`, than the one in sight.
    for p in ["/proc", "/sys"] {
        let over = with_mount_line(&confined, p, |l| {
            l.split_once(' ').map(|(_, rest)| format!("999999 {rest}"))
        });
        let refused = mounts_exact(&over, &data).expect_err("control: masks covered");
        assert!(
            refused.starts_with(&format!("mounts: {p}/"))
                && refused.ends_with(&format!(" is not on {p}")),
            "control: masks covered by another {p}: {refused}"
        );
    }
    let host_ns = std::fs::read_link("/proc/self/ns/cgroup").unwrap();
    let host_ns = Report {
        cgroupns: format!("{}\n", host_ns.display()),
        ..confined.clone()
    };
    let outsider = Report {
        procs: format!("0\n{}", confined.procs),
        ..confined.clone()
    };
    let host_procs = Report {
        procs: "4242\n".to_owned(),
        ..confined.clone()
    };
    let host_path = Report {
        cgroup: CANNED_CGROUP.to_owned(),
        ..confined.clone()
    };
    let host_tree = with_mount_line(&confined, "/sys/fs/cgroup", |l| {
        Some(l.replacen(" / /sys/fs/cgroup ", " /../.. /sys/fs/cgroup ", 1))
    });
    for (host, named) in [
        (&host_ns, "cgroup: namespace "),
        (&outsider, "cgroup: processes [\"0\""),
        (&host_procs, "cgroup: processes [\"4242\"]"),
        (&host_path, "cgroup: \"0::/host.slice/build"),
        (&host_tree, "cgroup: \"0::/\\n\", mounted from [\"/../..\"]"),
    ] {
        let refused = own_cgroup(host).expect_err("control: a host's cgroup");
        assert!(refused.starts_with(named), "control: {named}: {refused}");
    }
    own_cgroup(&confined).unwrap();
    let twice = with_mount_line(&confined, "/proc/sys", |l| Some(format!("{l}\n{l}")));
    assert_eq!(
        mounts_exact(&twice, &data),
        Err("mounts: missing [], extra [(\"/proc/sys\", \"proc\")]".to_owned()),
        "control: a second mount over /proc/sys"
    );
    mounts_exact(&confined, &data).unwrap();
    caps_zero(&confined).unwrap();
    no_proxy(&confined).unwrap();
    // The record names the seven host tools by absolute path: podman, the runtime the step ran
    // under (the configured copy, from podman's own report: it fails when the generated
    // containers.conf stops naming the configured runtime), the walk's find and getcap, the base
    // check's python3, and sha256sum and tar as the shell found them.
    let record = std::fs::read_to_string(b.root.join("out/images.fetched")).unwrap();
    let tools: Vec<&str> = record
        .lines()
        .filter_map(|l| l.strip_prefix("tool "))
        .filter_map(|l| l.split(' ').next())
        .collect();
    assert_eq!(tools.len(), 7, "{record}");
    assert!(tools.iter().all(|p| p.starts_with('/')), "{record}");
    assert!(
        tools.first().is_some_and(|p| p.ends_with("/podman")),
        "{record}"
    );
    let runtime = configured.display().to_string();
    assert_ne!(
        configured,
        test_runtime(),
        "the configured runtime is not podman's default"
    );
    assert_eq!(
        tools.get(1..5),
        Some(
            &[
                runtime.as_str(),
                "/usr/bin/find",
                "/usr/sbin/getcap",
                "/usr/bin/python3"
            ][..]
        ),
        "{record}"
    );
    assert!(
        tools.get(5).is_some_and(|p| p.ends_with("/sha256sum"))
            && tools.get(6).is_some_and(|p| p.ends_with("/tar")),
        "{record}"
    );
    // The one build call, exactly the confined argv.
    let key = ctx
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("img-")
        .unwrap()
        .to_owned();
    let builds: Vec<Vec<String>> = b
        .helper_calls()
        .into_iter()
        .filter(|c| c.iter().any(|a| a == "build"))
        .collect();
    let want: Vec<String> = [
        r("state"),
        "--default-mounts-file".into(),
        r("state/mounts.conf"),
        "build".into(),
        "--pull=never".into(),
        "--network=none".into(),
        "--cap-drop=all".into(),
        "--http-proxy=false".into(),
        "--identity-label=false".into(),
        "--no-cache".into(),
        "--layers=false".into(),
        "--timestamp".into(),
        "0".into(),
        "--label".into(),
        "sallyport.contract=1".into(),
        "-q".into(),
        "-f".into(),
        ctx.join("Containerfile").display().to_string(),
        "-t".into(),
        format!("{REPO}:{}-{key}", image_run()),
        ctx.display().to_string(),
    ]
    .to_vec();
    assert_eq!(builds, [want]);
}

/// `lines` on top of `from`, by the build the derived images use (`common/built.rs`). The lines may
/// copy `client`, a file with bytes of its own, so that over another file it is a change.
fn derived_over(b: &Build, from: &ImageRef, lines: &str) -> ImageRef {
    let file = format!("FROM {}\n{lines}", from.as_str());
    let (key, _) = payload_pin(file.as_bytes());
    let ctx = b.root.join(format!("client-{key}"));
    std::fs::create_dir_all(&ctx).unwrap();
    std::fs::write(ctx.join("Containerfile"), &file).unwrap();
    executable(&ctx.join("client"), key.as_bytes());
    let tag = format!("{REPO}:{}-{}", image_run(), &key[..16]);
    let p = |p: &Path| p.display().to_string();
    let args = [
        p(&b.root.join("bin/helper")),
        p(&b.root.join("state/mounts.conf")),
        p(&ctx),
        tag.clone(),
        CONTRACT.to_owned(),
    ];
    let out = b.script("build_context", &args.each_ref().map(String::as_str));
    assert!(out.status.success(), "{lines}: {}", text(&out));
    let digest = podman(&["image", "inspect", "--format", "{{.Digest}}", &tag]);
    ImageRef::parse(&format!("{REPO}@{}", text(&digest).trim())).unwrap()
}

/// The check that keeps the idle harness image (`common/built.rs`) a stand-in for the built one:
/// one more layer, in which the harness's command is another file and nothing else differs. Shown
/// first to pass on such an image; then another file replaced, the command and one file more, the
/// command removed, nothing changed, a changed config and a second layer each fail it, alone.
#[test]
fn an_idle_harness_image_that_changes_more_than_the_command_is_refused() {
    use common::built::only_the_command_replaced;
    const COMMAND: &str = "COPY client /opt/sallyport/harness\n";
    const RELAY: &str = "COPY client /opt/sallyport/sally-shim\n";
    let b = Build::image("idle", "harness", BASE, "", "");
    let out = b.build();
    assert!(out.status.success(), "{}", text(&out));
    let lock = b.lock().unwrap();
    let built = ImageRef::parse(lock.trim().strip_prefix("harness=").unwrap()).unwrap();
    let good = derived_over(&b, &built, COMMAND);
    only_the_command_replaced(&built, &good).unwrap();

    let both = format!("{COMMAND}{RELAY}");
    let config = format!("{COMMAND}ENV EXTRA=1\n");
    let removed = "USER 0:0\nRUN rm /opt/sallyport/harness\nUSER 65534:65534\n";
    for (lines, want) in [
        (RELAY, "paths: "),
        (&both, "paths: "),
        (removed, "paths: "),
        ("RUN true\n", "paths: "),
        (&config, "config: "),
    ] {
        let e = only_the_command_replaced(&built, &derived_over(&b, &built, lines)).unwrap_err();
        assert!(e.starts_with(want), "{lines}: {e}");
    }
    let twice = derived_over(&b, &good, COMMAND);
    let e = only_the_command_replaced(&built, &twice).unwrap_err();
    assert!(e.starts_with("layers: "), "{e}");
}

/// The check that keeps a client image (`common/built.rs`) a stand-in for the image it is derived
/// from: one more layer, holding the named files alone. Shown first to pass on such an image;
/// then a path beside the named ones, a replaced file, a removed file, a changed config, a name
/// the `PATH` already holds, a second layer, no layer at all and another layer below each fail
/// it, alone.
#[test]
fn a_client_image_that_changes_anything_else_is_refused() {
    use common::built::only_clients_added;
    const CLIENT: &str = "/usr/local/bin/client";
    let b = Build::new("client", BASE, "", "");
    let out = b.build();
    assert!(out.status.success(), "{}", text(&out));
    let lock = b.lock().unwrap();
    let built = ImageRef::parse(lock.trim().strip_prefix("img=").unwrap()).unwrap();
    let derive = |from: &ImageRef, lines: &str| {
        derived_over(&b, from, &format!("COPY client {CLIENT}\n{lines}"))
    };
    let good = derive(&built, "");
    only_clients_added(&built, &good, &[CLIENT]).unwrap();

    let removed = "USER 0:0\nRUN rm /opt/test-leg\nUSER 65534:65534\n";
    for (lines, files, want) in [
        ("COPY client /opt/extra\n", &[CLIENT][..], "paths: "),
        (
            "COPY client /opt/sallyport/sally-shim\n",
            &[CLIENT],
            "paths: ",
        ),
        (removed, &[CLIENT], "paths: "),
        ("ENV EXTRA=1\n", &[CLIENT], "config: "),
        (
            "COPY client /usr/local/bin/ls\n",
            &[CLIENT, "/usr/local/bin/ls"],
            "on the PATH already: /bin/ls",
        ),
    ] {
        let e = only_clients_added(&built, &derive(&built, lines), files).unwrap_err();
        assert!(e.starts_with(want), "{lines}: {e}");
    }
    // As many layers as `built`, the top one another: `client` over it has the right number.
    let base = ImageRef::parse(BASE).unwrap();
    let sibling = derive(&base, "COPY client /opt/sibling\n");
    for (image, files) in [
        (
            derive(&good, "COPY client /opt/second\n"),
            &[CLIENT, "/opt/second"][..],
        ),
        (built.clone(), &[]),
        (derive(&sibling, ""), &[CLIENT]),
    ] {
        let e = only_clients_added(&built, &image, files).unwrap_err();
        assert!(e.starts_with("layers: "), "{e}");
    }
}

/// RT-SUP-07: a fetched input is hashed against the pins at use. Control, first: the input as
/// fetched builds and writes the lock. Then one byte of it changed (the file still the user's,
/// 0600, in the 0700 folder) fails the build, naming the input, and no lock is written.
#[test]
fn rt_sup_07_a_fetched_input_changed_by_one_byte_fails_the_build_and_writes_no_lock() {
    let body = format!(
        "the payload, fetched for RT-SUP-07 by {}",
        std::process::id()
    );
    let b = Build::new(
        "sup07-input",
        BASE,
        &payload_pin(body.as_bytes()).1,
        "COPY payload /payload\nRUN cat /payload\n",
    );
    b.fetch_payload(body.as_bytes());
    let out = b.build();
    assert!(out.status.success(), "control: {}", text(&out));
    assert!(
        b.lock().unwrap_or_default().starts_with("img="),
        "control: {:?}",
        b.lock()
    );
    std::fs::remove_file(b.root.join("out/images.lock")).unwrap();

    let input = b.root.join("inputs/payload");
    let mut bytes = std::fs::read(&input).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&input, &bytes).unwrap();
    let mode = std::fs::metadata(&input).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
    let out = b.build();
    let t = text(&out);
    assert!(!out.status.success(), "{t}");
    assert!(
        t.contains("images: img: payload differs from images/pins"),
        "{t}"
    );
    assert_eq!(b.lock(), None);
}
