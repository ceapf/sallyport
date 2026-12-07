//! The image build's build step (`images/build.sh`, sourced) on real podman: a step that reaches
//! for the network sees loopback alone, fails the build and leaves no lock and no image; the
//! same step fed from an input that went through the fetcher builds and writes the lock; a
//! pinned base absent from the store fails, pulling nothing; a base with an `ONBUILD` trigger is
//! refused; an image holding a set-uid file, a set-gid file, a set-gid directory or a file
//! capability fails the check from outside, each alone, as do an entry that is not executable
//! or is a link, a harness command that is missing, not executable or a link, each config
//! difference, and a mount of the walked image left behind (another image's mount does not). The image job runs the same functions on the real images.
//!
//! The build's helper here is a wrapper that re-executes this test binary into
//! `sallyd::daemon::helper::run` (the function the example's `main` calls, rebuilt with the
//! tests), never a path-located example binary, which `cargo test` would not rebuild.
#![allow(clippy::unwrap_used)]

mod common;

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use common::container::{BASE, docker_image_with, executable, image_run, podman, test_runtime};

/// The re-executed helper: the file holding its NUL-separated arguments.
const INNER: &str = "SP_IMAGE_HELPER_ARGV";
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
    /// entry path, then `steps`, then the user every image declares.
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
                "FROM {base}\nCOPY sally-shim /opt/sallyport/sally-shim\n{command}{steps}USER \
                 65534:65534\n"
            ),
        )
        .unwrap();
        executable(&root.join("bin/shim"), b"#!/bin/sh\nexit 0\n");
        let text = root.display().to_string();
        assert!(!text.contains('\''), "single-quoted in the wrapper");
        let exe = std::env::current_exe().unwrap();
        executable(
            &root.join("bin/helper"),
            format!(
                "#!/usr/bin/env bash\nset -o pipefail\nf=\"$(mktemp '{text}/argv.XXXXXX')\"\n\
                 printf '%s\\0' '{text}/state' \"$@\" > \"$f\"\n\
                 {INNER}=\"$f\" XDG_CONFIG_HOME='{text}/config' '{}' --ignored --exact \
                 image_helper_inner -q --nocapture --test-threads=1 \
                 | sed -u '1,/^{MARK}$/d'\n",
                exe.display()
            )
            .as_bytes(),
        );
        Self { root, img }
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

/// Images of the store carrying `label=value`.
fn labelled(label: &str) -> String {
    let out = podman(&["images", "-a", "-q", "--filter", &format!("label={label}")]);
    assert!(out.status.success(), "{}", text(&out));
    String::from_utf8(out.stdout).unwrap()
}

/// Serialises [`outside_image`]: two tests asking for the same image build it once.
static OUTSIDE: Mutex<()> = Mutex::new(());

/// An image built outside the chain (Docker format, which keeps a health check), checked by
/// `check_image` alone: the test base, an executable at the relay's path, then `extra`, built with
/// `--identity-label=false` and one `--label` per entry of `labels`. Tagged in [`REPO`] as
/// `<image run>-<16 hex>` (its inputs' hash), so `scripts/test-run.sh` untags it. Returns the
/// reference by digest.
fn outside_image(extra: &str, labels: &[&str]) -> String {
    use std::hash::{Hash, Hasher};
    const SHIM: &[u8] = b"#!/bin/sh\nexit 0\n";
    let file = format!("FROM {BASE}\nCOPY sally-shim /opt/sallyport/sally-shim\n{extra}");
    let mut h = std::hash::DefaultHasher::new();
    (&file, SHIM, labels).hash(&mut h);
    let key = format!("{:016x}", h.finish());
    let tag = format!("{REPO}:{}-{key}", image_run());
    let _held = OUTSIDE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    assert_eq!(labelled(&leg), "", "an image of the failed build is left");

    let body = b"the payload, fetched";
    let sha = {
        use sha2::Digest as _;
        sha2::Sha256::digest(body)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    };
    let pin = format!(
        "file payload https://files.example/payload {sha} {}\n",
        body.len()
    );
    let f = Build::new(
        "fetched",
        BASE,
        &pin,
        "COPY payload /payload\nRUN cat /payload\n",
    );
    std::fs::write(f.root.join("body"), body).unwrap();
    let curl = f.root.join("bin/curl");
    executable(
        &curl,
        format!(
            "#!/bin/sh\nfor a in \"$@\"; do [ \"$p\" = --output ] && o=\"$a\"; p=\"$a\"; done\n\
             cat '{}' > \"$o\"\n",
            f.root.join("body").display()
        )
        .as_bytes(),
    );
    let fetched = f.script(
        "fetch_file",
        &[
            curl.to_str().unwrap(),
            "1000",
            "7",
            "payload",
            "https://files.example/payload",
            &sha,
            &body.len().to_string(),
            f.root.join("inputs").to_str().unwrap(),
        ],
    );
    assert!(fetched.status.success(), "{}", text(&fetched));
    let out = f.build();
    assert!(out.status.success(), "{}", text(&out));
    let lock = f.lock().unwrap();
    assert!(
        lock.starts_with(&format!("img={REPO}@sha256:")) && lock.lines().count() == 1,
        "{lock}"
    );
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
    let walked = outside_image(
        &format!(
            "RUN echo walked-{} > /opt/test-leg\nUSER 65534:65534\n",
            std::process::id()
        ),
        CONTRACT_LABEL,
    );
    let good = outside_image("USER 65534:65534\n", CONTRACT_LABEL);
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
    let good = outside_image(user, CONTRACT_LABEL);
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
        let image = outside_image(&extra, CONTRACT_LABEL);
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
    let good = outside_image(user, CONTRACT_LABEL);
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
        let image = outside_image(extra, labels);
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
