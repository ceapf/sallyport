//! The image build's podman helper through the daemon's own setup: the config reader, the
//! podman resolver (`sandbox.podman_path` naming a stand-in) and `Podman::setup`, in a state
//! directory of the helper's. No container runs; the stand-in records each run and answers the
//! storage read.
#![allow(clippy::unwrap_used)]

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use sallyd::daemon::helper::{HelperError, run};
use sallyd::daemon::serve::Dirs;
use sallyd::sandbox::hermetic::CallError;
use sallyd::sandbox::storage::READ_ARGS;
use sallyd::sandbox::{Podman, PodmanHost};

static N: AtomicUsize = AtomicUsize::new(0);

/// Records each run under `<root>/calls/<n>` (argv one per line, environment as the kernel gave
/// it, working directory) and answers the storage read with roots inside the given directories.
const STAND_IN: &str = r#"#!/bin/sh
d='@ROOT@'
c="$d/calls/$(ls "$d/calls" | wc -l | tr -d ' ')"
mkdir "$c"
printf '%s\n' "$@" > "$c/argv"
cat /proc/$$/environ > "$c/env"
pwd -P > "$c/cwd"
if [ "$1" = --log-level=debug ]; then
  printf 'time="t" level=debug msg="Using graph root %s"\n' "$d/data/containers/storage" >&2
  printf 'time="t" level=debug msg="Using run root %s"\n' "$d/run/containers" >&2
fi
exit 0
"#;

fn test_runtime() -> PathBuf {
    PathBuf::from(
        std::env::var("SALLYPORT_TEST_RUNTIME").unwrap_or_else(|_| "/usr/bin/crun".into()),
    )
}

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A host layout with a config naming the stand-in as `sandbox.podman_path`.
fn layout() -> Root {
    let n = N.fetch_add(1, Ordering::Relaxed);
    let root =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("bh-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in [
        "home",
        "data/sallyport",
        "data/containers/storage",
        "run/containers",
        "config/sallyport",
        "bin",
        "calls",
        "build",
    ] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let root = std::fs::canonicalize(&root).unwrap();
    for (d, mode) in [("", 0o755), ("bin", 0o755), ("run", 0o700)] {
        std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let text = root.display().to_string();
    assert!(!text.contains('\''), "single-quoted in the stand-in");
    let bin = root.join("bin/podman");
    std::fs::write(&bin, STAND_IN.replace("@ROOT@", &text)).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        root.join("config/sallyport/config.toml"),
        format!(
            "[sandbox]\nruntime_path = \"{}\"\npodman_path = \"{}\"\n",
            test_runtime().display(),
            bin.display()
        ),
    )
    .unwrap();
    Root(root)
}

fn dirs(root: &Path) -> Dirs {
    let vars: Vec<(&str, PathBuf)> = vec![
        ("HOME", root.join("home")),
        ("XDG_RUNTIME_DIR", root.join("run")),
        ("XDG_DATA_HOME", root.join("data")),
        ("XDG_CONFIG_HOME", root.join("config")),
    ];
    Dirs::from_lookup(|name| {
        vars.iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.clone().into_os_string())
    })
    .unwrap()
}

fn args(state: &Path, rest: &[&str]) -> Vec<OsString> {
    std::iter::once(state.as_os_str().to_owned())
        .chain(rest.iter().map(OsString::from))
        .collect()
}

/// `(argv, sorted environment, working directory)` of each run.
fn calls(root: &Path) -> Vec<(Vec<String>, Vec<String>, String)> {
    let n = std::fs::read_dir(root.join("calls")).unwrap().count();
    (0..n)
        .map(|i| {
            let c = root.join("calls").join(i.to_string());
            let argv = std::fs::read_to_string(c.join("argv")).unwrap();
            let mut env: Vec<String> = std::fs::read(c.join("env"))
                .unwrap()
                .split(|b| *b == 0)
                .filter(|e| !e.is_empty())
                .map(|e| String::from_utf8(e.to_vec()).unwrap())
                .collect();
            env.sort();
            let cwd = std::fs::read_to_string(c.join("cwd")).unwrap();
            (
                argv.lines().map(str::to_owned).collect(),
                env,
                cwd.trim_end().to_owned(),
            )
        })
        .collect()
}

/// The configured stand-in runs the storage read and then the call, each with exactly the
/// environment the daemon's own podman gets for the helper's state, from that state; the
/// state holds the generated configuration.
#[test]
fn the_helper_sets_podman_up_by_the_daemons_steps_and_runs_the_call() {
    let root = layout();
    let r = &root.0;
    let state = r.join("build/podman");
    let d = dirs(r);
    assert_eq!(run(&d, args(&state, &["build", "x"])).unwrap(), 0);
    let host = PodmanHost {
        home: d.home.clone(),
        xdg_runtime_dir: d.runtime.clone(),
        xdg_data_home: d.data_home_var.clone(),
    };
    let mut want: Vec<String> = Podman::env(&host, &state)
        .iter()
        .map(|(k, v)| format!("{}={}", k.to_str().unwrap(), v.to_str().unwrap()))
        .collect();
    want.sort();
    let got = calls(r);
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0].0, READ_ARGS.map(str::to_owned).to_vec());
    assert_eq!(got[1].0, ["build", "x"]);
    for (_, env, cwd) in &got {
        assert_eq!(env, &want);
        assert_eq!(Path::new(cwd), state);
    }
    let conf = std::fs::metadata(state.join("containers.conf")).unwrap();
    assert_eq!(conf.permissions().mode() & 0o777, 0o600);
}

/// `make images-install` puts the lock where sallyd looks: `images/build.sh`'s `state_dir` gives
/// `Paths::state()` for `XDG_DATA_HOME` absolute, unset and relative, and refuses a relative
/// `HOME` as `Paths` does.
#[test]
fn the_image_lock_install_targets_the_daemons_state_directory() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../images/build.sh");
    let state_dir = |data: &str, home: &str| {
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg("source \"$1\" && state_dir \"$2\" \"$3\"")
            .args([
                "sh".as_ref(),
                script.as_os_str(),
                data.as_ref(),
                home.as_ref(),
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap())
    };
    for (data, home) in [
        ("/d", "/h"),
        ("", "/h"),
        ("rel", "/h"),
        ("/d", ""),
        ("/d", "rel"),
    ] {
        let paths = sally_core::paths::Paths::from_lookup(|name| match name {
            "XDG_DATA_HOME" if !data.is_empty() => Some(data.into()),
            "HOME" if !home.is_empty() => Some(home.into()),
            _ => None,
        });
        assert_eq!(
            state_dir(data, home),
            paths.ok().map(|p| p.state().to_str().unwrap().to_owned()),
            "XDG_DATA_HOME={data:?} HOME={home:?}"
        );
    }
}

/// The daemon's state directory, a directory inside it and a link into it are refused before
/// any podman runs or the state is created; with no podman arguments, nothing runs either.
#[test]
fn a_state_in_the_daemons_state_directory_is_refused_before_anything_runs() {
    let root = layout();
    let r = &root.0;
    std::os::unix::fs::symlink(r.join("data/sallyport"), r.join("link")).unwrap();
    let d = dirs(r);
    assert_eq!(d.state(), r.join("data/sallyport"));
    for state in [
        r.join("data/sallyport"),
        r.join("data/sallyport/build"),
        r.join("link/build"),
    ] {
        let e = run(&d, args(&state, &["build", "x"])).unwrap_err();
        assert!(
            matches!(e, HelperError::Call(CallError::State { .. })),
            "{}: {e}",
            state.display()
        );
    }
    assert!(!r.join("data/sallyport/build").exists());
    let e = run(&d, args(&r.join("build/podman"), &[])).unwrap_err();
    assert!(matches!(e, HelperError::Usage), "{e}");
    assert!(calls(r).is_empty());
    assert!(!r.join("build/podman").exists());
}
