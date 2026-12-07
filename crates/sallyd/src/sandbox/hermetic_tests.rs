#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use super::*;
use crate::egress::scratch::{Scratch, scratch};
use crate::sandbox::PodmanHost;
use crate::sandbox::podman::tests::podman_running;
use crate::sandbox::storage::READ_ARGS;

/// A stand-in podman under `<root>/bin`: each run records its argv, its environment (as the
/// kernel gave it, from `/proc/$$/environ`) and its working directory under `<root>/calls/<n>`.
/// The storage read (`--log-level=debug`) answers with the roots named in `<root>/graph` and
/// `<root>/run`; every other run is "the call". For each of `read` and `call`, a file
/// `<root>/<w>-plant` names a directory the run creates, and `<root>/<w>-exit` its exit status.
const STAND_IN: &str = r#"#!/bin/sh
d='@ROOT@'
c="$d/calls/$(ls "$d/calls" | wc -l | tr -d ' ')"
mkdir "$c"
printf '%s\n' "$@" > "$c/argv"
cat /proc/$$/environ > "$c/env"
pwd -P > "$c/cwd"
if [ "$1" = --log-level=debug ]; then
  w=read
  printf 'time="t" level=debug msg="Using graph root %s"\n' "$(cat "$d/graph-root")" >&2
  printf 'time="t" level=debug msg="Using run root %s"\n' "$(cat "$d/run-root")" >&2
else
  w=call
fi
if [ -f "$d/$w-plant" ]; then mkdir "$(cat "$d/$w-plant")"; fi
if [ -f "$d/$w-exit" ]; then exit "$(cat "$d/$w-exit")"; fi
exit 0
"#;

/// A stand-in's root, the host it runs for and the podman set up over it.
struct Fixture {
    root: PathBuf,
    host: PodmanHost,
    podman: Podman,
}

/// One run of the stand-in.
#[derive(Debug)]
struct Record {
    argv: Vec<String>,
    /// `KEY=value` entries, sorted.
    env: Vec<String>,
    cwd: PathBuf,
}

/// Lays out `root` (idempotent: the re-executed leg calls it again over the same root) and sets
/// podman up over its state with the stand-in as a configured binary.
fn fixture(root: &Path) -> Fixture {
    for d in [
        "home",
        "bin",
        "calls",
        "data/containers/storage",
        "run/containers",
        "elsewhere/storage",
    ] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    for d in [root.parent().unwrap(), root, &root.join("bin")] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let text = root.display().to_string();
    assert!(!text.contains('\''), "single-quoted in the stand-in");
    let bin = root.join("bin/podman");
    std::fs::write(&bin, STAND_IN.replace("@ROOT@", &text)).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    put(root, "graph-root", &root.join("data/containers/storage"));
    put(root, "run-root", &root.join("run/containers"));
    let host = PodmanHost {
        home: root.join("home"),
        xdg_runtime_dir: root.join("run"),
        xdg_data_home: Some(root.join("data")),
    };
    let podman = podman_running(&root.join("state"), &bin, &host);
    Fixture {
        root: root.to_owned(),
        host,
        podman,
    }
}

/// A fresh fixture in its own scratch directory (kept alive by the returned guard).
fn fresh(name: &str) -> (Scratch, Fixture) {
    let s = scratch("hermetic", name);
    let root = std::fs::canonicalize(&s).unwrap();
    let f = fixture(&root);
    (s, f)
}

fn put(root: &Path, name: &str, value: &Path) {
    std::fs::write(root.join(name), value.as_os_str().as_encoded_bytes()).unwrap();
}

impl Fixture {
    fn calls(&self) -> Vec<Record> {
        let n = std::fs::read_dir(self.root.join("calls")).unwrap().count();
        (0..n)
            .map(|i| {
                let c = self.root.join("calls").join(i.to_string());
                let argv = std::fs::read_to_string(c.join("argv")).unwrap();
                let env = std::fs::read(c.join("env")).unwrap();
                let cwd = std::fs::read_to_string(c.join("cwd")).unwrap();
                Record {
                    argv: argv.lines().map(str::to_owned).collect(),
                    env: entries(&env),
                    cwd: PathBuf::from(cwd.trim_end_matches('\n')),
                }
            })
            .collect()
    }

    fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    /// The environment every run must have had, sorted.
    fn want_env(&self) -> Vec<String> {
        let mut v: Vec<String> = Podman::env(&self.host, &self.state())
            .iter()
            .map(|(k, v)| format!("{}={}", k.to_str().unwrap(), v.to_str().unwrap()))
            .collect();
        v.sort();
        v
    }

    fn run(&self, args: &[&str]) -> Result<u8, CallError> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(call(
                &self.podman,
                args.iter().map(OsString::from).collect(),
            ))
    }
}

/// NUL-separated `KEY=value` entries, sorted.
fn entries(raw: &[u8]) -> Vec<String> {
    let mut v: Vec<String> = raw
        .split(|b| *b == 0)
        .filter(|e| !e.is_empty())
        .map(|e| String::from_utf8(e.to_vec()).unwrap())
        .collect();
    v.sort();
    v
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| (*a).to_owned()).collect()
}

/// Allow: the storage read runs first, then the call with exactly the caller's arguments; both
/// with exactly the hermetic environment and the state directory as working directory. The
/// call's exit status 0 is the helper's.
#[test]
fn a_call_runs_after_the_storage_read_with_exactly_the_hermetic_environment() {
    let (_s, f) = fresh("allow");
    let args = ["build", "--network=none", "-f", "/x/Containerfile", "/x"];
    assert_eq!(f.run(&args).unwrap(), 0);
    let calls = f.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    let (read, run) = (&calls[0], &calls[1]);
    assert_eq!(read.argv, strings(&READ_ARGS));
    assert_eq!(run.argv, strings(&args));
    for c in &calls {
        assert_eq!(c.env, f.want_env(), "{c:?}");
        assert_eq!(c.cwd, f.state(), "{c:?}");
    }
}

/// The call's own exit status is the helper's, so a failed build step fails the build.
#[test]
fn the_call_s_exit_status_is_the_helper_s() {
    let (_s, f) = fresh("exit");
    std::fs::write(f.root.join("call-exit"), "3").unwrap();
    assert_eq!(f.run(&["build"]).unwrap(), 3);
    assert_eq!(f.calls().len(), 2);
}

/// Deny: a graph root outside podman's `XDG_DATA_HOME` stops the call; only the read ran.
#[test]
fn a_storage_root_outside_its_directory_stops_before_the_call() {
    let (_s, f) = fresh("outside");
    put(&f.root, "graph-root", &f.root.join("elsewhere/storage"));
    let e = f.run(&["pull", "x"]).unwrap_err();
    assert!(matches!(e, CallError::Outside(_)), "{e}");
    assert!(e.to_string().contains("graph"), "{e}");
    let calls = f.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].argv, strings(&READ_ARGS));
}

/// Deny: a storage read that fails stops the call.
#[test]
fn a_failed_storage_read_stops_before_the_call() {
    let (_s, f) = fresh("readfail");
    std::fs::write(f.root.join("read-exit"), "125").unwrap();
    let e = f.run(&["pull", "x"]).unwrap_err();
    assert!(matches!(e, CallError::Storage(_)), "{e}");
    assert_eq!(f.calls().len(), 1);
}

/// Deny: an entry already in `config/` stops the call before anything runs, the read included.
#[test]
fn an_entry_in_the_state_before_the_call_stops_it_unrun() {
    let (_s, f) = fresh("before");
    std::fs::create_dir(f.state().join("config/cni")).unwrap();
    let e = f.run(&["pull", "x"]).unwrap_err();
    assert!(matches!(e, CallError::Before(_)), "{e}");
    assert!(f.calls().is_empty());
}

/// Deny: an entry the storage read leaves in `config/` stops the call after the read.
#[test]
fn an_entry_the_storage_read_leaves_stops_the_call() {
    let (_s, f) = fresh("afterread");
    put(&f.root, "read-plant", &f.state().join("config/cni"));
    let e = f.run(&["pull", "x"]).unwrap_err();
    assert!(matches!(e, CallError::Before(_)), "{e}");
    assert_eq!(f.calls().len(), 1);
}

/// Deny: an entry the call leaves in `config/` fails it although podman exited 0; the entry
/// stays (nothing cleans it).
#[test]
fn an_entry_the_call_leaves_in_the_state_fails_it() {
    let (_s, f) = fresh("after");
    let planted = f.state().join("config/cni");
    put(&f.root, "call-plant", &planted);
    let e = f.run(&["build", "x"]).unwrap_err();
    assert!(matches!(e, CallError::After(_)), "{e}");
    assert!(e.to_string().contains("config"), "{e}");
    assert_eq!(f.calls().len(), 2);
    assert!(planted.exists());
}

/// Each exit status maps to itself; a signal or a status outside a byte is [`FAILED`].
#[test]
fn exit_statuses_map_to_their_byte_and_the_rest_fail() {
    assert_eq!(FAILED, 1);
    for (code, want) in [
        (Some(0), 0),
        (Some(3), 3),
        (Some(125), 125),
        (Some(255), 255),
        (Some(256), FAILED),
        (Some(-1), FAILED),
        (None, FAILED),
    ] {
        assert_eq!(exit_byte(code), want, "{code:?}");
    }
}

/// The helper's state is never the daemon's: relative, equal and inside are refused; a parent
/// or a sibling that merely shares a prefix is not.
#[test]
fn the_daemon_s_state_directory_is_never_the_helper_s() {
    let daemon = Path::new("/run/user/1/sallyport");
    for (state, msg) in [
        ("target/build", "is not absolute"),
        (
            "/run/user/1/sallyport",
            "is the daemon's state directory or inside it",
        ),
        (
            "/run/user/1/sallyport/podman",
            "is the daemon's state directory or inside it",
        ),
        (
            "/run/user/1/sallyport/./x",
            "is the daemon's state directory or inside it",
        ),
    ] {
        match check_state(Path::new(state), daemon) {
            Err(CallError::State { path, msg: got }) => {
                assert_eq!((path.as_str(), got), (state, msg));
            }
            other => panic!("{state}: {other:?}"),
        }
    }
    for state in [
        "/run/user/1/sallyport2",
        "/run/user/1",
        "/w/target/build-podman",
    ] {
        check_state(Path::new(state), daemon).unwrap();
    }
}

/// The re-executed leg's marker: the scratch root it works in.
const INNER: &str = "SP_HERMETIC_INNER";
const NAME: &str = "sandbox::hermetic::tests::hostile_variables_of_the_helper_never_reach_podman";
/// Variables that would change what podman reads or where it connects.
const HOSTILE: [(&str, &str); 9] = [
    ("CONTAINERS_CONF", "/hostile/containers.conf"),
    ("CONTAINERS_CONF_OVERRIDE", "/hostile/override.conf"),
    ("CONTAINERS_STORAGE_CONF", "/hostile/storage.conf"),
    ("CONTAINER_HOST", "unix:///hostile/podman.sock"),
    ("XDG_CONFIG_HOME", "/hostile/config"),
    ("HOME", "/hostile/home"),
    ("TMPDIR", "/hostile/tmp"),
    ("https_proxy", "http://hostile.invalid:1"),
    ("HTTPS_PROXY", "http://hostile.invalid:1"),
];

/// The helper is a separate process whose own environment holds every hostile variable; each
/// podman it runs has exactly the hermetic environment. Control: the hostile values are in the
/// re-executed process's own environment.
#[test]
fn hostile_variables_of_the_helper_never_reach_podman() {
    if let Some(root) = std::env::var_os(INNER) {
        return inner(Path::new(&root));
    }
    let (_s, f) = fresh("hostile");
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
        .env(INNER, &f.root)
        .envs(HOSTILE)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    let own = entries(&std::fs::read(f.root.join("inner-env")).unwrap());
    for (k, v) in HOSTILE {
        assert!(own.contains(&format!("{k}={v}")), "control: {k} in {own:?}");
    }
    let calls = f.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    for c in &calls {
        assert_eq!(c.env, f.want_env(), "{c:?}");
    }
}

/// The re-executed half: one call over the fixture at `root`, then its own environment.
fn inner(root: &Path) {
    let f = fixture(root);
    assert_eq!(f.run(&["build", "x"]).unwrap(), 0);
    let own = std::fs::read("/proc/self/environ").unwrap();
    std::fs::write(root.join("inner-env"), own).unwrap();
}
