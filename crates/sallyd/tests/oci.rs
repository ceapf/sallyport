//! RT-SUP-04 and the OCI config verifier on real containers (Task 14, #15):
//! the config Podman 4.9.3 generates for each in-scope role passes, a config
//! altered after `podman init` is refused before `start`, and hostile podman configuration in
//! every location podman consults never reaches a container.
//!
//! The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sallyd::sandbox::oci::intent::{Built, Wanted};
use sallyd::sandbox::{
    Engine, EngineKind, ImageRef, InferenceSpec, LaunchError, ScanLimits, SessionDirs,
    harness_build, inference_build, scan_mounts, workspace_build,
};

mod common;
use common::card::{DRIVER, card_with, cardless_argv};
use common::container::*;
use common::plant::{Hostile, Plant, assert_plain, hostile_home};
use common::*;

fn scratch(tag: &str) -> (PathBuf, RemoveOnDrop) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("oci-{tag}-{}", std::process::id()));
    assert_plain(&dir.display().to_string());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    (dir.clone(), RemoveOnDrop(dir))
}

/// The config file of `id`, as the user sees it (the userdata directory is the subordinate
/// root's: edits go through `podman unshare`).
fn config_path(id: &str) -> String {
    let out = podman(&["inspect", "--format", "{{.OCIConfigPath}}", id]);
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// Rewrites the config of `id` with `sed -e expr`; panics unless it changed.
fn tamper(id: &str, expr: &str) {
    let path = config_path(id);
    let before = podman(&["unshare", "cat", &path]).stdout;
    assert!(
        podman(&["unshare", "sed", "-i", "-e", expr, &path])
            .status
            .success()
    );
    assert_ne!(podman(&["unshare", "cat", &path]).stdout, before, "{expr}");
}

fn mismatch_field(r: Result<(), LaunchError>) -> String {
    match r {
        Err(LaunchError::ConfigMismatch(m)) => m.field,
        other => panic!("{other:?}"),
    }
}

/// Creates and initialises `argv` with hermetic podman, `init` as the launcher runs it
/// (`Podman::spec_args`); the container id.
async fn create_and_init(x: &Lx, argv: Vec<String>) -> String {
    let out = x.hermetic(&argv).await;
    let id = out.lines().last().unwrap().to_owned();
    let init: Vec<String> = x
        .podman
        .spec_args("init", &id)
        .iter()
        .map(|a| a.to_str().unwrap().to_owned())
        .collect();
    x.hermetic(&init).await;
    id
}

/// Harness: the real config passes; with a capability added after `init` it is refused.
#[test]
fn rt_sup_04_the_harness_config_passes_and_a_tampered_one_is_refused() {
    rt().block_on(async {
        let x = Lx::new();
        let v = x.f.load("");
        let paths = x.paths("h-oci");
        let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
        let built =
            harness_build(&x.common_args(&dirs), &paths, &v, &test_image(), &task()).unwrap();
        let id = create_and_init(&x, built.argv).await;
        x.launcher.verify_config(&id, &built.intent).await.unwrap();
        tamper(
            &id,
            r#"s/"capabilities":{}/"capabilities":{"bounding":["CAP_NET_RAW"]}/"#,
        );
        assert_eq!(
            mismatch_field(x.launcher.verify_config(&id, &built.intent).await),
            "process.capabilities.bounding"
        );
        let _ = podman(&["rm", "--force", &id]);
    });
}

/// CPU inference: the real config passes (no hostname); `no_new_privs`
/// dropped is refused, and so is a GPU intent.
#[test]
fn rt_sup_04_the_cpu_inference_config_passes_and_a_tampered_one_is_refused() {
    rt().block_on(async {
        let x = Lx::new();
        let (dir, _cleanup) = scratch("infer");
        let paths = x.paths("i-oci");
        let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
        let model = common::model::handed(&dir.join("data"), "oci");
        let spec = engine_spec(&format!("{}-i", x.scope), model.bind());
        let built = inference_build(&x.common_args(&dirs), &spec).unwrap();
        let id = create_and_init(&x, built.argv.clone()).await;
        x.launcher.verify_config(&id, &built.intent).await.unwrap();
        tamper(&id, r#"s/"noNewPrivileges":true/"noNewPrivileges":false/"#);
        assert_eq!(
            mismatch_field(x.launcher.verify_config(&id, &built.intent).await),
            "process.noNewPrivileges"
        );
        // The same name is created again next.
        assert!(podman(&["rm", "--force", &id]).status.success());
        // The same container is no engine for the graphics card: its image does not declare what
        // the card's does.
        let mut card = built.intent;
        card.kind = EngineKind::Card;
        let id = create_and_init(&x, built.argv).await;
        assert_eq!(
            mismatch_field(x.launcher.verify_config(&id, &card).await),
            "process.env.LD_LIBRARY_PATH"
        );
        let _ = podman(&["rm", "--force", &id]);
    });
}

/// What the card's image declares and [`test_image`] does not.
const CARD_IMAGE: &str = "LABEL sallyport.engine-kind=card\nENV LD_LIBRARY_PATH=/usr/lib/wsl/lib\n";

/// `built`, the card's, as far as podman can make it without a card: the driver's five files are
/// left out of the argv and of the intent, and `stand_in`, a file of the test's own, is the source
/// of the device's mount.
fn without_a_card(built: Built, stand_in: &Path) -> Built {
    let from = "src=/dev/dxg,";
    let to = format!("src={},", stand_in.display());
    let mut argv: Vec<String> = Vec::new();
    for a in built.argv {
        if a.starts_with("/usr/lib/wsl/") {
            assert_eq!(argv.pop().as_deref(), Some("-v"), "{a}");
        } else {
            argv.push(a.replace(from, &to));
        }
    }
    assert!(!argv.iter().any(|a| a.contains(from)), "{argv:?}");
    let given = argv.iter().filter(|a| a.contains(&to)).count();
    assert_eq!(given, 1, "{argv:?}");
    let mut intent = built.intent;
    let is_drivers =
        |m: &Wanted| matches!(m, Wanted::Bind { host, .. } if DRIVER.contains(&host.as_str()));
    let all = intent.mounts.len();
    intent.mounts.retain(|m| !is_drivers(m));
    assert_eq!(all - intent.mounts.len(), DRIVER.len());
    Built {
        argv,
        intent,
        probe: built.probe,
    }
}

/// The engine on the graphics card, without a card: podman's own config for its argv passes, with
/// an empty file in the device's place; the verifier refuses that file as the source, and nothing
/// else once the config names the device. The container is never started. Control, first: with the
/// mount a slave (which podman makes of a `--device` too) podman gives the container's root a
/// propagation, and the config is refused for that key.
#[test]
fn rt_sup_04_podmans_config_for_the_cards_device_is_the_one_the_verifier_wants() {
    rt().block_on(async {
        let x = Lx::new();
        let (dir, _cleanup) = scratch("card");
        let paths = x.paths("c-oci");
        let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
        let model = common::model::handed(&dir.join("data"), "oci-card");
        let spec = InferenceSpec {
            image: image_with(CARD_IMAGE),
            engine: Engine::Card(Box::new(card_with(DRIVER))),
            ..engine_spec(&format!("{}-c", x.scope), model.bind())
        };
        let stand_in = dir.join("no-card");
        std::fs::write(&stand_in, "").unwrap();
        let built = inference_build(&x.common_args(&dirs), &spec).unwrap();
        let built = without_a_card(built, &stand_in);
        let refused = |r: Result<(), LaunchError>| match r {
            Err(LaunchError::ConfigMismatch(m)) => (m.field, m.why),
            other => panic!("{other:?}"),
        };

        let slave = |a: &String| a.replace("bind-propagation=rprivate", "bind-propagation=rslave");
        let id = create_and_init(&x, built.argv.iter().map(slave).collect()).await;
        let (field, why) = refused(x.launcher.verify_config(&id, &built.intent).await);
        assert_eq!(field, "linux", "control: {why}");
        assert!(why.contains("rootfsPropagation"), "control: {why}");
        // The same name is created again next.
        assert!(podman(&["rm", "--force", &id]).status.success());

        let id = create_and_init(&x, built.argv).await;
        let (field, why) = refused(x.launcher.verify_config(&id, &built.intent).await);
        assert_eq!(
            (field.as_str(), why.as_str()),
            ("mounts[/dev/dxg]", "not the source intended")
        );
        let source = |at: &str| format!(r#""source":"{at}""#);
        let named = source(&stand_in.display().to_string());
        tamper(&id, &format!("s#{named}#{}#", source("/dev/dxg")));
        x.launcher.verify_config(&id, &built.intent).await.unwrap();
        let _ = podman(&["rm", "--force", &id]);
    });
}

/// A podman wrapper that appends its whole argv (`$*`) to `<at>/argv`, its `$HOME` to `<at>/home`
/// and, to `<at>/task`, `set` or nothing for whether it has `SALLY_TASK` (one line each per call),
/// runs the real podman, then runs `after` (shell, with `$rc`, `$v` the verb and `$id` the word
/// after it) and exits with podman's status. The verb is the first word after the global
/// `--flag value` pairs.
fn wrapper(at: &Path, real: &Path, after: &str) -> PathBuf {
    wrap_podman(at, real, |dir, real| {
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >>'{dir}/argv'\nprintf '%s\\n' \"$HOME\" >>'{dir}/home'\n\
             printf '%s\\n' \"${{SALLY_TASK+set}}\" >>'{dir}/task'\n\
             '{real}' \"$@\"\nrc=$?\n\
             v=; id=; skip=\nfor a; do\n\
             if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             case \"$a\" in --*) [ -z \"$v\" ] && skip=1 ;; \
             *) if [ -z \"$v\" ]; then v=$a; elif [ -z \"$id\" ]; then id=$a; fi ;; esac\n\
             done\n{after}\nexit $rc\n"
        )
    })
}

/// The verb of one `argv` line [`wrapper`] logged: the first word that is neither a global flag
/// nor a flag's value (`--flag value` is two words, `--flag=value` one).
fn verb_of(line: &str) -> &str {
    let mut words = line.split(' ');
    while let Some(w) = words.next() {
        if !w.starts_with("--") {
            return w;
        }
        if !w.contains('=') {
            words.next();
        }
    }
    ""
}

/// [`wrapper`] that, after a successful `init` of a container whose name starts with `prefix`,
/// adds a capability to the config podman generated: the window between create and start
/// (the harness case alters only the harness).
fn altering_podman(at: &Path, real: &Path, prefix: &str) -> PathBuf {
    let r = real.display();
    wrapper(
        at,
        real,
        &format!(
            "if [ $rc -eq 0 ] && [ \"$v\" = init ]; then\n\
             name=$('{r}' inspect --format '{{{{.Name}}}}' \"$id\")\n\
             case \"$name\" in {prefix}*)\n\
             cfg=$('{r}' inspect --format '{{{{.OCIConfigPath}}}}' \"$id\")\n\
             '{r}' unshare sed -i -e 's/\"capabilities\":{{}}/\"capabilities\":{{\"bounding\":[\"CAP_SYS_ADMIN\"]}}/' \"$cfg\" ;;\n\
             esac\n\
             fi"
        ),
    )
}

/// One helper for every role: the podman calls logged from line `from` on (one launch of
/// `container`) all ran with the private `HOME`; the mount-link probe was created and inited
/// once (its `init` with exactly the empty mounts file), never started, and removed before the
/// real `create`; the container had exactly one `create`, one `init` and one `start`; its `init`
/// and `start` carried exactly the empty mounts file; the verifier read the config between them;
/// and the harness's task was in the environment of its real `create` alone, so not of the
/// probe's calls before it, and in no call for another role.
fn assert_one_start_path(x: &Lx, dir: &Path, from: usize, container: &str) {
    let argv = std::fs::read_to_string(dir.join("argv")).unwrap();
    let homes = std::fs::read_to_string(dir.join("home")).unwrap();
    let lines: Vec<&str> = argv.lines().skip(from).collect();
    let homes: Vec<&str> = homes.lines().skip(from).collect();
    assert_eq!(lines.len(), homes.len(), "{argv}");
    // The fixture's state directory (`Lx::build`): the private HOME is `<state>/podman/home`.
    let home = x.f.root.join("home/.local/share/sallyport/podman/home");
    for (line, h) in lines.iter().zip(&homes) {
        assert_eq!(Path::new(h), home, "{line}");
    }
    let file = x.podman.mounts_file();
    // The mount-link probe ran first: one `create` and one `init` with the empty mounts file,
    // never started, and removed before the real `create`.
    let probe: Vec<&str> = lines.iter().copied().filter(|l| is_probe(l)).collect();
    let name = probe
        .iter()
        .find(|l| verb_of(l) == "init")
        .and_then(|l| l.rsplit(' ').next())
        .unwrap_or_else(|| panic!("no probe init: {argv}"));
    assert!(name.starts_with("sp-probe-"), "{argv}");
    for (verb, n) in [("create", 1), ("init", 1), ("start", 0)] {
        let got = probe.iter().filter(|l| verb_of(l) == verb).count();
        assert_eq!(got, n, "probe {verb}: {argv}");
    }
    assert!(
        probe.contains(&format!("--default-mounts-file {} init {name}", file.display()).as_str()),
        "{argv}"
    );
    let removed = lines
        .iter()
        .rposition(|l| verb_of(l) == "rm" && is_probe(l))
        .unwrap_or_else(|| panic!("the probe was not removed: {argv}"));
    let lines: Vec<&str> = lines.iter().copied().filter(|l| !is_probe(l)).collect();
    let real_create = argv
        .lines()
        .skip(from)
        .position(|l| verb_of(l) == "create" && !is_probe(l))
        .unwrap();
    assert!(removed < real_create, "{argv}");
    for verb in ["create", "init", "start"] {
        let n = lines.iter().filter(|l| verb_of(l) == verb).count();
        assert_eq!(n, 1, "{verb}: {argv}");
    }
    for verb in ["init", "start"] {
        let line = lines.iter().find(|l| verb_of(l) == verb).unwrap();
        assert_eq!(
            *line,
            format!(
                "--default-mounts-file {} {verb} {container}",
                file.display()
            ),
            "{argv}"
        );
    }
    let at = |verb: &str| lines.iter().position(|l| verb_of(l) == verb).unwrap();
    let read = lines
        .iter()
        .position(|l| l.starts_with("unshare cat -- ") && l.ends_with("/config.json"))
        .unwrap_or_else(|| panic!("no config read: {argv}"));
    assert!(at("init") < read && read < at("start"), "{argv}");
    let tasks = std::fs::read_to_string(dir.join("task")).unwrap();
    assert_eq!(tasks.lines().count(), argv.lines().count(), "{argv}");
    let given = tasks.lines().skip(from).enumerate();
    let given: Vec<usize> = given.filter(|(_, t)| *t == "set").map(|(i, _)| i).collect();
    let harness = lines[at("create")].contains(" --name sp-h-");
    let want: Vec<usize> = harness.then_some(real_create).into_iter().collect();
    assert_eq!(given, want, "the calls with the task: {argv}");
}

/// The start-path tests' control, in-test (before their assertion): [`assert_one_start_path`]
/// over copies of the same launch's log, each with one defence taken out, fails: the config
/// read removed, `init` without the mounts file, the last call under another `HOME`, the task in
/// the probe's `create` or in `init` too, and, for a harness, in no call.
fn the_check_fails_without_each_defence(x: &Lx, dir: &Path, from: usize, container: &str) {
    type Call = (String, String, String);
    let log = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    let (argv, homes, tasks) = (log("argv"), log("home"), log("task"));
    let calls: Vec<Call> = argv
        .lines()
        .zip(homes.lines())
        .zip(tasks.lines())
        .map(|((a, h), t)| (a.to_owned(), h.to_owned(), t.to_owned()))
        .collect();
    let with_task = |given: &str, to: &dyn Fn(&str) -> bool| -> Vec<Call> {
        let calls = calls.iter().cloned();
        calls
            .map(|(a, h, t)| {
                let t = if to(&a) { given.to_owned() } else { t };
                (a, h, t)
            })
            .collect()
    };
    let init = format!(
        "--default-mounts-file {} init {container}",
        x.podman.mounts_file().display()
    );
    let no_read: Vec<_> = calls
        .iter()
        .filter(|(a, ..)| !(a.starts_with("unshare cat -- ") && a.ends_with("/config.json")))
        .cloned()
        .collect();
    let plain_init: Vec<_> = calls
        .iter()
        .map(|(a, h, t)| {
            let a = if *a == init {
                format!("init {container}")
            } else {
                a.clone()
            };
            (a, h.clone(), t.clone())
        })
        .collect();
    let mut other_home = calls.clone();
    if let Some(last) = other_home.last_mut() {
        last.1 = "/elsewhere".to_owned();
    }
    let probes = with_task("set", &|a| verb_of(a) == "create" && is_probe(a));
    let inits = with_task("set", &|a| a == init);
    let mut altered = vec![
        ("no config read", no_read),
        ("plain init", plain_init),
        ("another HOME", other_home),
        ("the task in the probe", probes),
        ("the task in init", inits),
    ];
    if tasks.lines().any(|t| t == "set") {
        altered.push(("no task", with_task("", &|_| true)));
    }
    for (what, log) in altered {
        assert_ne!(log, calls, "control: {what} changed nothing");
        let copy = dir.join(format!("control-{}", what.replace(' ', "-")));
        std::fs::create_dir_all(&copy).unwrap();
        let lines = |f: fn(&Call) -> &String| {
            log.iter()
                .map(|c| format!("{}\n", f(c)))
                .collect::<String>()
        };
        std::fs::write(copy.join("argv"), lines(|c| &c.0)).unwrap();
        std::fs::write(copy.join("home"), lines(|c| &c.1)).unwrap();
        std::fs::write(copy.join("task"), lines(|c| &c.2)).unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_one_start_path(x, &copy, from, container);
        }));
        assert!(r.is_err(), "control: the check passes with {what}");
    }
}

/// A logged call of the mount-link probe (it names `sp-probe-…`).
fn is_probe(line: &str) -> bool {
    line.contains(" sp-probe-")
}

/// How many podman calls the wrapper in `dir` logged so far.
fn logged(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("argv"))
        .map(|a| a.lines().count())
        .unwrap_or(0)
}

/// RT-SUP-04, #123: the workspace launch runs the one start path.
#[test]
fn rt_sup_04_the_workspace_launch_runs_the_one_start_path() {
    let (dir, _cleanup) = scratch("ws-path");
    rt().block_on(async {
        let x = Lx::with_podman(|real| wrapper(&dir, real, ""));
        let v = x.f.load("");
        let r = x.launch(&v, "ws-path").await.unwrap();
        the_check_fails_without_each_defence(&x, &dir, 0, r.container());
        assert_one_start_path(&x, &dir, 0, r.container());
        x.stop(r).await;
    });
}

/// RT-SUP-04, #123: the harness launch, into the live session, runs the one start path.
#[test]
fn rt_sup_04_the_harness_launch_runs_the_one_start_path() {
    let (dir, _cleanup) = scratch("h-path");
    rt().block_on(async {
        let x = Lx::with_podman(|real| wrapper(&dir, real, ""));
        let v = x.f.load("");
        let ws = x.launch(&v, "h-path").await.unwrap();
        let from = logged(&dir);
        let h = x
            .launcher
            .launch_harness(x.harness(&v, "h-path"))
            .await
            .unwrap();
        assert_eq!(h.name(), format!("sp-h-{}", ws.paths().id().as_str()));
        the_check_fails_without_each_defence(&x, &dir, from, h.container());
        assert_one_start_path(&x, &dir, from, h.container());
        x.launcher.stop_role(h).await.unwrap();
        x.stop(ws).await;
    });
}

/// RT-SUP-04, #123: the CPU inference launch runs the one start path.
#[test]
fn rt_sup_04_the_cpu_inference_launch_runs_the_one_start_path() {
    let (dir, _cleanup) = scratch("i-path");
    rt().block_on(async {
        let x = Lx::with_podman(|real| wrapper(&dir, real, ""));
        x.live_session("i-path");
        let i = x
            .launcher
            .launch_inference(x.inference(x.model(), "i-path"))
            .await
            .unwrap();
        assert!(i.name().starts_with("sp-infer-"), "{}", i.name());
        the_check_fails_without_each_defence(&x, &dir, 0, i.container());
        assert_one_start_path(&x, &dir, 0, i.container());
        x.launcher.stop_role(i).await.unwrap();
    });
}

/// Where the image-metadata image's health check leaves its marker.
const MARKER: &str = "/tmp/sp-health-marker";

/// The test image, in Docker format, declaring a health check that makes [`MARKER`] every second
/// and one volume at a path no mount uses.
fn metadata_image() -> ImageRef {
    docker_image_with(&format!(
        "HEALTHCHECK --interval=1s --timeout=5s CMD touch {MARKER}\nVOLUME /sp-image-volume\n"
    ))
}

/// `podman inspect` of `id` with the Go template `format`, trimmed.
fn inspect(id: &str, format: &str) -> String {
    let out = podman(&["inspect", "--format", format, id]);
    assert!(
        out.status.success(),
        "inspect: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// The health check podman recorded for container `id`, as JSON.
fn health_of(id: &str) -> String {
    inspect(id, "{{json .Config.Healthcheck}}")
}

/// The names of the volumes mounted in container `id`. The word before them is there with no volume
/// too, so a lost answer never reads as "none".
fn volumes_of(id: &str) -> Vec<String> {
    let t = "volumes: {{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}} {{end}}{{end}}";
    let said = inspect(id, t);
    let names = said.strip_prefix("volumes:");
    let names = names.unwrap_or_else(|| panic!("podman inspect gave no list: {said:?}"));
    names.split_whitespace().map(str::to_owned).collect()
}

/// The listing behind every "nothing is left" takes "none" from podman's empty list alone. Control:
/// a list of one is read.
#[test]
fn no_container_at_all_is_read_from_an_empty_list() {
    assert_eq!(names_in(b"[]\n"), Vec::<String>::new());
    assert_eq!(names_in(br#"[{"Names": ["sp-ws-a"]}]"#), ["sp-ws-a"]);
}

/// A listing whose output was lost fails; it does not read as "none".
#[test]
#[should_panic(expected = "podman ps gave no list")]
fn a_lost_listing_of_containers_is_not_none() {
    names_in(b"");
}

/// Whether volume `name` exists: `podman volume exists` exits 0 when it does and 1 when it does
/// not; any other status is podman failing, which panics rather than reading as absent.
fn volume_exists(name: &str) -> bool {
    let out = podman(&["volume", "exists", name]);
    match out.status.code() {
        Some(0) => true,
        Some(1) => false,
        _ => panic!(
            "podman volume exists {name:?}: {} ({})",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}

/// The volume probe of RT-SUP-05 counts a podman error (here, an empty name) as neither present
/// nor absent: it fails, so an absence check never passes on a failed probe.
#[test]
#[should_panic(expected = "podman volume exists")]
fn rt_sup_05_the_volume_probe_fails_on_a_podman_error() {
    volume_exists("");
}

/// Whether a unit of the user's service manager has a name that starts with container `id`. A
/// failed listing panics, and so does an empty one (a manager always has units of its own), so
/// neither reads as "none".
fn a_unit_is_named_after(id: &str) -> bool {
    let out = std::process::Command::new("systemctl")
        .args(["--user", "list-units", "--all", "--no-legend", "--plain"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "systemctl --user: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let units = String::from_utf8_lossy(&out.stdout);
    assert!(!units.trim().is_empty(), "systemctl --user listed no unit");
    units.lines().any(|l| l.starts_with(id))
}

/// How long it took [`MARKER`] to appear in container `id`, polled until `limit`; `None` if it
/// did not.
async fn marker_within(id: &str, limit: Duration) -> Option<Duration> {
    let begun = Instant::now();
    while begun.elapsed() < limit {
        if is_there(id, MARKER) {
            return Some(begun.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    None
}

/// The health probe of RT-SUP-05 reads "none" from one outcome only: on a container that does
/// not exist it fails, so an absence check never passes on a failed probe.
#[test]
#[should_panic(expected = "podman healthcheck run")]
fn rt_sup_05_the_health_probe_fails_on_a_missing_container() {
    rt().block_on(async {
        let x = Lx::new();
        health_run(&x, "sp-no-such-container").await;
    });
}

/// The text of the one outcome [`health_run`] reads as "no health check". Other text, such as
/// a changed wording, makes the probe panic: it fails closed.
const NO_HEALTH_CHECK: &str = "has no defined healthcheck";

/// Whether hermetic `podman healthcheck run` on `id` ran a check: `true` on exit 0, `false` on
/// exit 125 naming [`NO_HEALTH_CHECK`]; any other outcome panics with its status and stderr, so
/// it never reads as "none".
async fn health_run(x: &Lx, id: &str) -> bool {
    let out = x
        .podman
        .command()
        .args(["healthcheck", "run", id])
        .output()
        .await
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    match out.status.code() {
        Some(0) => true,
        Some(125) if err.contains(NO_HEALTH_CHECK) => false,
        _ => panic!(
            "podman healthcheck run {id}: {} ({})",
            out.status,
            err.trim()
        ),
    }
}

/// The longest the controls wait for the image's health check to act on its own.
const CONTROL_LIMIT: Duration = Duration::from_secs(30);

/// The controls of the image-metadata rows, from the product-built `built` of one role from
/// [`metadata_image`]; how long the image's health check took to act on its own.
///
/// Health checks: the argv without `--no-healthcheck` gives a container that carries the image's
/// health check, which the verifier refuses on `healthcheck`; started, the check runs by itself
/// (the marker appears, and a unit is named after the container). Volumes: the argv without
/// `--image-volume=ignore` gives a container with the image's volume. Nothing of either control
/// is left behind.
async fn metadata_controls(x: &Lx, built: &Built) -> Duration {
    let declared = podman(&[
        "image",
        "inspect",
        "--format",
        "{{json .Config.Healthcheck}}",
        metadata_image().as_str(),
    ]);
    assert!(
        String::from_utf8_lossy(&declared.stdout).contains(MARKER),
        "the fixture image declares its health check"
    );
    let argv = x.left_out(built.argv.clone(), LeaveOut::Healthcheck);
    let id = create_and_init(x, argv).await;
    assert!(
        health_of(&id).contains(MARKER),
        "control: {}",
        health_of(&id)
    );
    assert_eq!(
        mismatch_field(x.launcher.verify_config(&id, &built.intent).await),
        "healthcheck"
    );
    x.hermetic(&["start".to_owned(), id.clone()]).await;
    let took = marker_within(&id, CONTROL_LIMIT)
        .await
        .expect("control: the image's health check made its marker by itself");
    assert!(
        a_unit_is_named_after(&id),
        "control: a unit is named after the container"
    );
    assert!(health_run(x, &id).await, "control: the health check runs");
    assert!(
        podman(&["rm", "--force", "--volumes", "--time", "0", &id])
            .status
            .success()
    );
    let begun = Instant::now();
    while a_unit_is_named_after(&id) && begun.elapsed() < CONTROL_LIMIT {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        !a_unit_is_named_after(&id),
        "control: removed, no unit is named after it"
    );

    let argv = x.left_out(built.argv.clone(), LeaveOut::ImageVolume);
    let id = x.hermetic(&argv).await.lines().last().unwrap().to_owned();
    let made = volumes_of(&id);
    assert_eq!(made.len(), 1, "control: the image's volume is made");
    assert!(volume_exists(&made[0]));
    assert!(
        podman(&["rm", "--force", "--volumes", "--time", "0", &id])
            .status
            .success()
    );
    assert!(
        !volume_exists(&made[0]),
        "control: removed with its container"
    );
    took
}

/// Container `id`, launched from [`metadata_image`], carries no health check and no image
/// volume: podman records the disabled form, the marker never appears in twice the time the
/// control's check took (and a second more), no unit is named after the container, and a health
/// check run fails.
async fn assert_metadata_off(x: &Lx, id: &str, took: Duration) {
    assert_eq!(health_of(id), r#"{"Test":["NONE"]}"#);
    assert!(volumes_of(id).is_empty(), "{:?}", volumes_of(id));
    let wait = took * 2 + Duration::from_secs(1);
    assert_eq!(marker_within(id, wait).await, None, "the marker appeared");
    assert!(
        !a_unit_is_named_after(id),
        "a unit is named after the container"
    );
    assert!(!health_run(x, id).await, "a health check ran");
    assert_eq!(
        exec_in(id, &["test", "-e", MARKER]).0,
        1,
        "the marker appeared"
    );
}

/// RT-SUP-05: a workspace launched from an image that declares a health check and a
/// volume carries neither. Controls first ([`metadata_controls`]).
#[test]
fn rt_sup_05_the_workspace_image_health_check_and_volume_are_off() {
    rt().block_on(async {
        let x = Lx::new();
        let v = x.f.load("");
        let image = metadata_image();
        let paths = x.paths("md-ws-c");
        let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
        let scan = scan_mounts(&v, &ScanLimits::default()).unwrap();
        let built = workspace_build(&x.common_args(&dirs), &paths, &v, &scan, Some(&image));
        let took = metadata_controls(&x, &built.unwrap()).await;
        let mut req = x.request(&v, "md-ws");
        req.default_image = Some(image);
        let r = x.launcher.launch_workspace(req).await.unwrap();
        assert_metadata_off(&x, r.container(), took).await;
        x.stop(r).await;
    });
}

/// RT-SUP-05: as the workspace row, for the harness.
#[test]
fn rt_sup_05_the_harness_image_health_check_and_volume_are_off() {
    rt().block_on(async {
        let x = Lx::new();
        let v = x.f.load("");
        let image = metadata_image();
        let paths = x.paths("md-h-c");
        let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
        let built = harness_build(&x.common_args(&dirs), &paths, &v, &image, &task()).unwrap();
        let took = metadata_controls(&x, &built).await;
        let ws = x.launch(&v, "md-h").await.unwrap();
        let mut req = x.harness(&v, "md-h");
        req.default_image = Some(image);
        let h = x.launcher.launch_harness(req).await.unwrap();
        assert_metadata_off(&x, h.container(), took).await;
        x.launcher.stop_role(h).await.unwrap();
        x.stop(ws).await;
    });
}

/// RT-SUP-05: as the workspace row, for CPU inference.
#[test]
fn rt_sup_05_the_inference_image_health_check_and_volume_are_off() {
    let (_dir, _cleanup) = scratch("md-infer");
    rt().block_on(async {
        let x = Lx::new();
        let image = metadata_image();
        let paths = x.paths("md-i-c");
        let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
        let spec = InferenceSpec {
            image: image.clone(),
            ..engine_spec(&format!("{}-md-i-c", x.scope), x.model().bind())
        };
        let built = inference_build(&x.common_args(&dirs), &spec).unwrap();
        let took = metadata_controls(&x, &built).await;
        x.live_session("md-i");
        let mut req = x.inference(x.model(), "md-i");
        req.image = as_engine(image);
        let i = x.launcher.launch_inference(req).await.unwrap();
        assert_metadata_off(&x, i.container(), took).await;
        x.launcher.stop_role(i).await.unwrap();
    });
}

/// RT-SUP-03, the engine's other sources of settings: an engine reads its environment and two
/// config files before its command line, so an inference image that declares a variable of the
/// engine's, or holds one of the files or a link in the place of one, is refused before its
/// container starts, by the name. So is one whose `PATH`, which picks the engine's file, is not
/// the committed one. Podman's call log holds no `start` for any of them, and for the files and
/// the link no `create` of the instance: the one `create` there is the mount-link probe's
/// (`sp-probe-infer-<id>`), whose container is looked at and never started. Control: in-test,
/// first, the same image without them, whose `PATH` is its base's, starts, with the instance's
/// `create` and a `start` in the same log; and a workspace's image may bring all of them.
#[test]
fn rt_sup_03_an_engine_image_that_brings_settings_is_refused() {
    const SYSTEM: &str = "/etc/llama.cpp/config.ini";
    const USER: &str = "/.config/llama.cpp/config.ini";
    let file = |at: &str| {
        let dir = at.trim_end_matches("/config.ini");
        format!("RUN mkdir -p {dir} && echo 'swa-full = true' > {at}\n")
    };
    let (dir, _cleanup) = scratch("brings");
    rt().block_on(async {
        let x = Lx::with_podman(|real| store_podman(&dir, real, false));
        x.live_session("brings");
        let instance = x.instance_name("brings");
        let launch = |image: ImageRef| {
            let mut req = x.inference(x.model(), "brings");
            req.image = as_engine(image);
            x.launcher.launch_inference(req)
        };
        let plain = launch(test_image()).await.unwrap();
        x.launcher.stop_role(plain).await.unwrap();
        let calls = calls_since(&dir, 0);
        assert!(creates(&calls, &instance), "control: {calls:?}");
        assert!(starts(&calls), "control: {calls:?}");
        let probe = format!("sp-probe-infer-{}", x.paths("brings").id().as_str());
        // The calls of one refused launch: the probe's `create` is among them, so the log is
        // that launch's, and no `start` is.
        let refused_calls = |from: usize, extra: &str| {
            let calls = calls_since(&dir, from);
            assert!(creates(&calls, &probe), "{extra}: {calls:?}");
            assert!(!starts(&calls), "{extra}: a start ran: {calls:?}");
            calls
        };

        let setting = "ENV LLAMA_ARG_CTX_SIZE=1\n";
        let path =
            "ENV PATH=/brought:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n";
        for (extra, name) in [(setting, "LLAMA_ARG_CTX_SIZE"), (path, "PATH")] {
            let from = calls_since(&dir, 0).len();
            let e = match launch(image_with(extra)).await {
                Ok(i) => {
                    x.launcher.stop_role(i).await.unwrap();
                    panic!("{extra}: the engine started")
                }
                Err(e) => e,
            };
            let LaunchError::ConfigMismatch(m) = &e else {
                panic!("{extra}: {e:?}")
            };
            assert_eq!(m.field, format!("process.env.{name}"));
            assert!(!e.to_string().contains("/brought"), "{e}");
            x.assert_instance_gone("brings");
            refused_calls(from, extra);
        }

        let link = format!("RUN mkdir -p /.config/llama.cpp && ln -s /etc/passwd {USER}\n");
        let held = "the image holds it";
        let legs = [
            (file(SYSTEM), SYSTEM, held),
            (file(USER), USER, held),
            (link, USER, "not reached without a link"),
        ];
        for (n, (extra, at, why)) in legs.into_iter().enumerate() {
            let from = calls_since(&dir, 0).len();
            let e = match launch(image_with(&extra)).await {
                Ok(i) => {
                    x.launcher.stop_role(i).await.unwrap();
                    panic!("{extra}: the engine started")
                }
                Err(e) => e,
            };
            let LaunchError::EngineConfig(r) = &e else {
                panic!("{extra}: {e:?}")
            };
            assert_eq!(r.dest, at);
            assert!(r.why.starts_with(why), "{extra}: {r}");
            let refusals = x.events.list();
            let refusals = refusals.iter().filter(|e| *e == "sandbox.refuse");
            assert_eq!(refusals.count(), n + 1, "{extra}: one entry for each");
            let args = x.events.args("sandbox.refuse").unwrap();
            assert_eq!(args["reason"], "engine-config", "{args}");
            x.assert_instance_gone("brings");
            let calls = refused_calls(from, &extra);
            assert!(!creates(&calls, &instance), "{extra}: {calls:?}");
        }

        let all = [setting, path, &file(SYSTEM), &file(USER)].concat();
        let mut req = x.request(&x.f.load(""), "brings-ws");
        req.default_image = Some(image_with(&all));
        let ws = x.launcher.launch_workspace(req).await.unwrap();
        x.stop(ws).await;
    });
}

/// A podman wrapper at `at` that records each call's arguments, one line each, in `<at>/calls`.
/// With `moved`, it also moves hermetic podman's graph root to `<at>/store`, outside its data
/// home; without, the store stays where hermetic podman keeps it. The run root stays (its
/// outside case is held by the unit tests of `sandbox::storage`).
fn store_podman(at: &Path, real: &Path, moved: bool) -> PathBuf {
    let root = if moved {
        format!(" --root '{}/store'", at.display())
    } else {
        String::new()
    };
    wrap_podman(at, real, |dir, real| {
        format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >>'{dir}/calls'\nexec '{real}'{root} \"$@\"\n")
    })
}

/// The calls in the log [`store_podman`] keeps in `dir`, after the first `from` of them. The log
/// must exist and hold a call after those: a missing or empty log fails, never reads as "none".
fn calls_since(dir: &Path, from: usize) -> Vec<String> {
    let calls = std::fs::read_to_string(dir.join("calls")).expect("the wrapper logs each call");
    let calls: Vec<String> = calls.lines().skip(from).map(str::to_owned).collect();
    assert!(
        calls.iter().any(|l| !l.trim().is_empty()),
        "the wrapper logged no call"
    );
    calls
}

/// Whether one of `calls` is the `create` of the container called `name`.
fn creates(calls: &[String], name: &str) -> bool {
    let named = |l: &str| l.contains(&format!(" --name {name} "));
    calls.iter().any(|l| verb_of(l) == "create" && named(l))
}

/// Whether one of `calls` is a `start`, of any container.
fn starts(calls: &[String]) -> bool {
    calls.iter().any(|l| verb_of(l) == "start")
}

/// Whether the `calls` log [`store_podman`] keeps in `dir` holds a `create`, its verb read as
/// [`verb_of`] reads it (a create argv starts with its global flags, `--runtime` first). The log
/// must exist and hold a call ([`calls_since`]).
fn created(dir: &Path) -> bool {
    let calls = calls_since(dir, 0);
    calls.iter().any(|l| verb_of(l) == "create")
}

/// RT-SUP-06's fixture: a launcher over [`store_podman`] in `dir`, store moved. Control, first:
/// hermetic podman through the wrapper reports the moved graph root.
async fn moved_store(dir: &Path) -> Lx {
    let x = Lx::with_podman(|real| store_podman(dir, real, true));
    let graph = x
        .hermetic(&[
            "info".into(),
            "--format".into(),
            "{{.Store.GraphRoot}}".into(),
        ])
        .await;
    assert_eq!(
        graph,
        dir.join("store").display().to_string(),
        "control: the wrapper moves podman's graph root"
    );
    x
}

/// RT-SUP-06: `e`, a launch on [`moved_store`] in `dir`, is the storage-root refusal: audited
/// `sandbox.refuse` `storage-root` naming the graph root, and no container was created.
fn assert_storage_refused(x: &Lx, dir: &Path, e: &LaunchError) {
    assert!(matches!(e, LaunchError::StorageRoot(_)), "{e:?}");
    let a = x
        .events
        .args("sandbox.refuse")
        .expect("the refusal is audited");
    assert_eq!(a["reason"], "storage-root", "{a}");
    let detail = a["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains(&dir.join("store").display().to_string()),
        "{a}"
    );
    assert!(!created(dir), "a create ran");
}

/// RT-SUP-06: with hermetic podman's storage moved outside its data home, a workspace launch is
/// refused `storage-root` before anything is created. Control, in-test: the same manifest
/// launches through the same logging wrapper with the store left in place, and [`created`]
/// finds its create in that log.
#[test]
fn rt_sup_06_a_workspace_launch_is_refused_with_the_storage_moved() {
    let (dir, _cleanup) = scratch("store-ws");
    let (ctl, _ctl_cleanup) = scratch("store-ok");
    rt().block_on(async {
        let ok = Lx::with_podman(|real| store_podman(&ctl, real, false));
        let v = ok.f.load("");
        let r = ok
            .launch(&v, "store-ok")
            .await
            .expect("control: it launches");
        ok.stop(r).await;
        assert!(
            created(&ctl),
            "control: the log of a launch holds its create"
        );
        let x = moved_store(&dir).await;
        let v = x.f.load("");
        let e = x.launch(&v, "store-ws").await.unwrap_err();
        assert_storage_refused(&x, &dir, &e);
    });
}

/// RT-SUP-06: as the workspace row, for the harness of a reserved session.
#[test]
fn rt_sup_06_a_harness_launch_is_refused_with_the_storage_moved() {
    let (dir, _cleanup) = scratch("store-h");
    rt().block_on(async {
        let x = moved_store(&dir).await;
        let v = x.f.load("");
        x.live_session("store-h");
        let e = x.launcher.launch_harness(x.harness(&v, "store-h")).await;
        assert_storage_refused(&x, &dir, &e.unwrap_err());
    });
}

/// RT-SUP-06: as the workspace row, for CPU inference in a reserved session.
#[test]
fn rt_sup_06_an_inference_launch_is_refused_with_the_storage_moved() {
    let (dir, _cleanup) = scratch("store-i");
    rt().block_on(async {
        let x = moved_store(&dir).await;
        x.live_session("store-i");
        let e = x
            .launcher
            .launch_inference(x.inference(x.model(), "store-i"))
            .await;
        assert_storage_refused(&x, &dir, &e.unwrap_err());
    });
}

/// RT-SUP-04, #123, phase 2: a harness whose config is altered between `init` and
/// `start` is refused `config-mismatch` and never started; the workspace beside it was not
/// altered and still runs.
#[test]
fn rt_sup_04_a_harness_config_altered_between_create_and_start_is_refused() {
    let (dir, _cleanup) = scratch("h-altered");
    rt().block_on(async {
        let x = Lx::with_podman(|real| altering_podman(&dir, real, "sp-h-"));
        let v = x.f.load("");
        let ws = x.launch(&v, "h-altered").await.unwrap();
        let from = logged(&dir);
        let e = x
            .launcher
            .launch_harness(x.harness(&v, "h-altered"))
            .await
            .unwrap_err();
        assert!(matches!(&e, LaunchError::ConfigMismatch(_)), "{e:?}");
        let args = x.events.args("sandbox.config_mismatch").unwrap();
        assert_eq!(args["role"], "harness");
        assert_eq!(args["reason"], "config-mismatch");
        assert!(
            args["detail"]
                .as_str()
                .unwrap()
                .contains("process.capabilities"),
            "{args}"
        );
        let sid = ws.paths().id().as_str().to_owned();
        assert!(!exists(&format!("sp-h-{sid}")));
        let argv = std::fs::read_to_string(dir.join("argv")).unwrap();
        let after: Vec<&str> = argv.lines().skip(from).collect();
        assert!(
            after.iter().any(|l| verb_of(l) == "init" && !is_probe(l)),
            "{argv}"
        );
        assert!(!after.iter().any(|l| verb_of(l) == "start"), "{argv}");
        let (_, caps) = exec(&ws, "grep CapEff /proc/self/status").await;
        assert!(caps.contains("CapEff:\t0000000000000000"), "{caps}");
        assert!(exists(ws.name()), "the workspace still runs");
        x.stop(ws).await;
    });
}

/// RT-SUP-04, #123, phase 2: an inference config altered between `init` and `start` is
/// refused `config-mismatch`, never started, and its container is gone.
#[test]
fn rt_sup_04_an_inference_config_altered_between_create_and_start_is_refused() {
    let (dir, _cleanup) = scratch("i-altered");
    rt().block_on(async {
        let x = Lx::with_podman(|real| altering_podman(&dir, real, "sp-infer-"));
        let sid = x.live_session("i-altered").id().as_str().to_owned();
        let req = x.inference(x.model(), "i-altered");
        let e = x.launcher.launch_inference(req).await.unwrap_err();
        assert!(matches!(&e, LaunchError::ConfigMismatch(_)), "{e:?}");
        let args = x.events.args("sandbox.config_mismatch").unwrap();
        assert_eq!(args["role"], "inference");
        let at = x.events.list();
        let at = at.iter().position(|e| e == "sandbox.config_mismatch");
        let entry = &x.events.debug()[at.unwrap()];
        assert!(
            entry.contains(&format!("session: Some({sid:?})")),
            "{entry}"
        );
        let argv = std::fs::read_to_string(dir.join("argv")).unwrap();
        assert!(
            argv.lines().any(|l| verb_of(l) == "init" && !is_probe(l)),
            "{argv}"
        );
        assert!(!argv.lines().any(|l| verb_of(l) == "start"), "{argv}");
        x.assert_instance_gone("i-altered");
    });
}

#[test]
fn rt_sup_04_a_config_altered_between_create_and_start_is_refused() {
    let (dir, _cleanup) = scratch("altered");
    rt().block_on(async {
        let x = Lx::with_podman(|real| altering_podman(&dir, real, "sp-"));
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "ro")]));
        let paths = x.paths("altered");
        let e = x.launch(&v, "altered").await.unwrap_err();
        assert!(matches!(&e, LaunchError::ConfigMismatch(_)), "{e:?}");
        assert_eq!(
            x.events.list().last().map(String::as_str),
            Some("sandbox.config_mismatch")
        );
        let args = x.events.args("sandbox.config_mismatch").unwrap();
        assert_eq!(args["role"], "workspace");
        assert_eq!(args["reason"], "config-mismatch");
        let detail = args["detail"].as_str().unwrap();
        assert!(detail.contains("process.capabilities"), "{detail}");
        assert!(
            !detail.contains("ociVersion") && !detail.contains("CAP_SYS_ADMIN"),
            "{detail}"
        );
        assert!(!exists(&format!("sp-ws-{}", paths.id().as_str())));
        let argv = std::fs::read_to_string(dir.join("argv")).unwrap();
        assert!(
            argv.lines().any(|l| verb_of(l) == "init" && !is_probe(l)),
            "{argv}"
        );
        assert!(!argv.lines().any(|l| verb_of(l) == "start"), "{argv}");
    });
}

/// A podman wrapper that drops `--image-volume=ignore` from every call (so the image's volumes
/// are made) and, when `keep_volumes`, `--volumes` too (so `rm` leaves them). Before each `rm`
/// it appends the names of the removed container's volumes to `<at>/volumes`.
fn volume_podman(at: &Path, real: &Path, keep_volumes: bool) -> PathBuf {
    let drop = if keep_volumes { "--volumes) ;;" } else { "" };
    wrap_podman(at, real, |dir, real| {
        "#!/bin/sh\nn=$#\nv=; skip=; last=\nfor a; do\n\
         if [ -z \"$v\" ]; then\n\
         if [ -n \"$skip\" ]; then skip=; else case \"$a\" in --*) skip=1 ;; *) v=$a ;; esac; fi\n\
         fi\nlast=$a\n\
         case \"$a\" in --image-volume=ignore) ;; DROP *) set -- \"$@\" \"$a\" ;; esac\n\
         done\nshift $n\n\
         if [ \"$v\" = rm ]; then\n\
         'REAL' inspect --format '{{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}} \
         {{end}}{{end}}' \"$last\" >>'DIR/volumes' 2>/dev/null\nfi\n\
         exec 'REAL' \"$@\"\n"
            .replace("DROP", drop)
            .replace("REAL", real)
            .replace("DIR", dir)
    })
}

/// The volume names [`volume_podman`] in `dir` recorded.
fn recorded_volumes(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("volumes"))
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// One workspace launch of an image declaring a volume, through [`volume_podman`] in `dir`:
/// the launch is refused; the volumes of the containers it removed.
async fn refused_with_image_volume(dir: &Path, keep_volumes: bool) -> Vec<String> {
    let x = Lx::with_podman(|real| volume_podman(dir, real, keep_volumes));
    let v = x.f.load("");
    let mut req = x.request(&v, "vol");
    req.default_image = Some(image_with("VOLUME /sp-image-volume\n"));
    let e = x.launcher.launch_workspace(req).await.unwrap_err();
    let LaunchError::ConfigMismatch(m) = &e else {
        panic!("{e:?}")
    };
    // The image's volume is the extra mount the verifier refuses.
    assert!(m.field.starts_with("mounts["), "{e:?}");
    let made = recorded_volumes(dir);
    assert!(!made.is_empty(), "the image's volume was made");
    made
}

/// RT-SUP-05: removing a container also removes its anonymous volumes. A workspace
/// launch whose podman calls make the image's volume (the argv's `--image-volume=ignore`
/// dropped) is refused, and the containers it removed leave no volume behind. Control, first:
/// with `--volumes` also dropped from `rm`, the volumes stay.
#[test]
fn rt_sup_05_a_removed_container_leaves_no_image_volume() {
    let (control, _c) = scratch("vol-control");
    let (dir, _d) = scratch("vol");
    rt().block_on(async {
        let kept = refused_with_image_volume(&control, true).await;
        for name in &kept {
            assert!(volume_exists(name), "control: {name} stays");
            assert!(podman(&["volume", "rm", name]).status.success());
        }
        let made = refused_with_image_volume(&dir, false).await;
        let stayed: Vec<&String> = made.iter().filter(|n| volume_exists(n)).collect();
        for name in &stayed {
            let _ = podman(&["volume", "rm", name]);
        }
        assert!(stayed.is_empty(), "stayed behind: {stayed:?}");
    });
}

/// #11 and RT-SUP-04: with hostile `containers.conf`, a drop-in, `mounts.conf`,
/// `storage.conf`, `registries.conf` and an OCI hook under the `$HOME` podman is given, the
/// launch passes the OCI config verifier (so the config is exactly what the argv intended), and
/// inside there is no extra mount, no hostile variable, no capability and only `lo`; the hook
/// never ran. `CONTAINERS_CONF` replaces the user's files, `XDG_CONFIG_HOME` is Sallyport's own
/// empty directory, and podman's environment is an allowlist (`env_clear`;
/// `podman.rs::the_environment_is_an_allowlist`), so the same variables in `sallyd`'s own
/// environment cannot point podman at these files either (no `set_var`).
///
/// This test is defence in depth, not the control of each defence: with any one of the private
/// `HOME`, `CONTAINERS_CONF`, `XDG_CONFIG_HOME`, `env_clear` or the verifier removed it still
/// passes, the others keeping the files out; only the exact `init`/`start` argv lines fail it.
/// Each defence's own failing test: the flag,
/// `rt_sup_04_the_empty_mounts_file_on_init_keeps_every_mounts_conf_out`; the private `HOME`,
/// `rt_sup_04_the_private_home_keeps_the_user_mounts_conf_out`; the environment, the daemon
/// test's exact envp; the verifier, (i) and the altered-config test. The probe's control is
/// `rt_sup_04_the_probe_finds_the_canary_when_init_reads_a_hostile_home`.
///
/// Control (analogue), first: raw podman runs the product-built argv under a hostile `HOME`
/// without the private `CONTAINERS_CONF`, `XDG_CONFIG_HOME` and empty hooks directory, and
/// the same probe finds both volumes, both variables and the subscription mount, and the hook
/// ran. The planted files are [`Plant::Analogue`]'s: the full set's host network and
/// capabilities are what the hard rules forbid a test container.
#[test]
fn rt_sup_04_hostile_podman_configuration_never_reaches_a_container() {
    let c = hostile_home(Plant::Analogue);
    rt().block_on(async {
        let x = Lx::new();
        let out = unguarded_case(&x, "hostile-control", &c).await;
        for line in [
            "LEAK /hostile",
            "LEAK /hostile2",
            "LEAK /run/secrets/hostile",
            "HOSTILE=1",
            "HOSTILE2=1",
        ] {
            assert!(
                out.lines().any(|l| l == line),
                "control: the probe finds {line:?} with the defences off: {out}"
            );
        }
    });
    assert!(
        c.hook_canary.exists(),
        "control: the hostile hook runs with the defences off"
    );
    // The two legs share nothing.
    drop(c);
    let h = hostile_home(Plant::Full);
    let (dir, _cleanup) = scratch("hostile");
    rt().block_on(async {
        let x = Lx::with_home_and_podman(Some(h.home.clone()), |real| wrapper(&dir, real, ""));
        let v =
            x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "ro")]));
        let r = x.launch(&v, "hostile").await.unwrap();
        let (_, out) = exec(&r, PROBE).await;
        assert_probe_clean(&out);
        assert!(!out.contains("HOSTILE"), "{out}");
        assert!(out.contains("CapEff:\t0000000000000000"), "{out}");
        assert_eq!(
            out.lines().last(),
            Some("lo"),
            "own network namespace: {out}"
        );
        // The two calls that build the container's spec carry Sallyport's empty mounts file,
        // exactly (the mount-link probe's are held by `assert_one_start_path`'s tests).
        let all = std::fs::read_to_string(dir.join("argv")).unwrap();
        let argv: String = all
            .lines()
            .filter(|l| !is_probe(l))
            .map(|l| format!("{l}\n"))
            .collect();
        let file = x.podman.mounts_file();
        for verb in ["init", "start"] {
            let lines: Vec<&str> = argv.lines().filter(|l| verb_of(l) == verb).collect();
            assert_eq!(
                lines,
                [format!(
                    "--default-mounts-file {} {verb} {}",
                    file.display(),
                    r.container()
                )],
                "{argv}"
            );
        }
        // The verifier read the config between them (security review: its removal fails this).
        let at = |verb: &str| argv.lines().position(|l| verb_of(l) == verb).unwrap();
        let read = argv
            .lines()
            .position(|l| l.starts_with("unshare cat -- ") && l.ends_with("/config.json"))
            .unwrap_or_else(|| panic!("no config read: {argv}"));
        assert!(at("init") < read && read < at("start"), "{argv}");
        x.stop(r).await;
    });
    assert!(!h.hook_canary.exists(), "a hostile hook ran");
}

/// The probe every hostile-configuration case runs inside. `-R`: a copied subscription
/// directory shows only its name at the top (why the #11 test passed while the leak was
/// there), its files one level down.
const PROBE: &str = "for p in /hostile /hostile2 /run/secrets/hostile; do [ -e $p ] && echo LEAK $p; done; \
     ls -R /hostile /hostile2 /run/secrets 2>&1; env | grep HOSTILE; \
     grep CapEff /proc/self/status; ls /sys/class/net";

/// Its last line, the one interface, shows that the probe ran to its end.
fn assert_probe_clean(out: &str) {
    assert!(!out.contains("LEAK") && !out.contains("canary"), "{out}");
    assert!(out.lines().any(|l| l == "lo"), "the probe's end: {out:?}");
}

/// The control of the hostile-configuration test: the product-built harness argv with its
/// `--hooks-dir <empty dir>` taken out, then `init` and `start` with no mounts file or hooks
/// directory, all by raw podman with the product's environment less `CONTAINERS_CONF` and
/// `XDG_CONFIG_HOME`, and `h`'s home as `HOME`. Every call names the checked runtime: the
/// product's `create` names it in its argv, and its `init` and `start` get it from the
/// generated `containers.conf`, which this control drops; so the control differs from the
/// product only in the defences it takes out. The probe's output.
async fn unguarded_case(x: &Lx, tag: &str, h: &Hostile) -> String {
    let v = x.f.load("");
    let paths = x.paths(tag);
    let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
    let built = harness_build(&x.common_args(&dirs), &paths, &v, &test_image(), &task()).unwrap();
    // The entry ends when nothing takes its output, and the probe needs it running.
    take_output(&paths.harness_sockets());
    let id = unguarded(x, &built.argv, h).await;
    exec_in(&id, &["sh", "-c", PROBE]).1
}

/// Creates, initialises and starts `argv` with the defences off, as [`unguarded_case`] says; the
/// container id.
async fn unguarded(x: &Lx, argv: &[String], h: &Hostile) -> String {
    assert_eq!(h.plant, Plant::Analogue, "control: only the analogue plant");
    let argv = without_hooks_dir(argv, &x.podman.hooks_dir());
    let env = without_private_config(x.podman.environment());
    let runtime = x.runtime.path().display().to_string();
    let run = |args: &[&str]| {
        let mut c = tokio::process::Command::new(x.podman.bin());
        c.args(args)
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k, v)))
            .env("HOME", &h.home)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        async move {
            let out = tokio::time::timeout(std::time::Duration::from_secs(120), c.output())
                .await
                .expect("control: podman within 120 s")
                .unwrap();
            assert!(
                out.status.success(),
                "control: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        }
    };
    let created = run(&argv).await;
    let id = created
        .lines()
        .last()
        .unwrap_or_else(|| panic!("control: create printed no id: {created:?}"))
        .to_owned();
    for verb in ["init", "start"] {
        run(&["--runtime", &runtime, verb, &id]).await;
    }
    id
}

/// RT-GPU-04, the hook: the argv of an engine on the graphics card, less the device and the
/// driver's files, run by the launcher's own podman calls under a hostile `HOME`, without the check
/// of the config that a launch makes between them. The user's hook does not run, and nothing else
/// of the plant is in the container. Control, first: the same argv with the defences off, as
/// [`unguarded_case`] says, all of them together (`--hooks-dir`, `CONTAINERS_CONF`,
/// `XDG_CONFIG_HOME`, the private `HOME` and the empty mounts file): the hook runs, and the probe
/// finds the rest. So this holds them together; with one of them gone the others still keep a hook
/// out. The tests that fail for a single one are named at
/// [`rt_sup_04_hostile_podman_configuration_never_reaches_a_container`].
#[test]
fn rt_gpu_04_a_hook_of_the_users_own_does_not_run_for_the_cards_engine() {
    let c = hostile_home(Plant::Analogue);
    rt().block_on(async {
        let x = Lx::new();
        let argv = cardless_argv(&x, "card-hook-control");
        let id = unguarded(&x, &argv, &c).await;
        let (_, out) = exec_in(&id, &["sh", "-c", PROBE]);
        for line in ["LEAK /hostile", "LEAK /run/secrets/hostile", "HOSTILE=1"] {
            assert!(out.lines().any(|l| l == line), "control: {line}: {out}");
        }
    });
    assert!(c.hook_canary.exists(), "control: plain podman runs it");
    drop(c);

    let h = hostile_home(Plant::Full);
    rt().block_on(async {
        let x = Lx::with_home_and_podman(Some(h.home.clone()), Path::to_path_buf);
        let id = create_and_init(&x, cardless_argv(&x, "card-hook")).await;
        let start = x.podman.spec_args("start", &id);
        let start = start.iter().map(|a| a.to_str().unwrap().to_owned());
        x.hermetic(&start.collect::<Vec<_>>()).await;
        let (_, out) = exec_in(&id, &["sh", "-c", PROBE]);
        assert_probe_clean(&out);
        assert!(!out.contains("HOSTILE"), "{out}");
        assert!(out.contains("CapEff:\t0000000000000000"), "{out}");
        assert_eq!(out.lines().last(), Some("lo"), "its own network: {out}");
    });
    assert!(!h.hook_canary.exists(), "the user's hook ran");
}

/// `argv` without its `--hooks-dir <hooks>` pair (which must be there).
fn without_hooks_dir<'a>(argv: &'a [String], hooks: &Path) -> Vec<&'a str> {
    let hooks = hooks.display().to_string();
    let at = argv
        .windows(2)
        .position(|w| w == ["--hooks-dir", hooks.as_str()])
        .unwrap_or_else(|| panic!("control: the argv names the hooks directory {hooks}: {argv:?}"));
    argv.iter()
        .enumerate()
        .filter(|(i, _)| *i != at && *i != at + 1)
        .map(|(_, a)| a.as_str())
        .collect()
}

/// The product environment less `CONTAINERS_CONF`, `XDG_CONFIG_HOME` and `HOME`, each of
/// which it must hold.
fn without_private_config(
    all: &[(std::ffi::OsString, std::ffi::OsString)],
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let dropped = ["CONTAINERS_CONF", "XDG_CONFIG_HOME", "HOME"];
    for d in dropped {
        assert!(
            all.iter().any(|(k, _)| k == d),
            "control: the product environment holds {d}"
        );
    }
    all.iter()
        .filter(|(k, _)| !dropped.iter().any(|d| k == d))
        .cloned()
        .collect()
}

/// One raw case: the product-built harness argv created by hermetic podman,
/// then `init` and `start` by raw podman with the hermetic environment, differing only in
/// `HOME` (`home`) and in the empty mounts file on both calls (`flag`). `init` runs under
/// strace (file syscalls; `-b execve` lets conmon go). The container id, the probe's output,
/// the strace text and the built intent.
struct Raw {
    id: String,
    out: String,
    trace: String,
    intent: sallyd::sandbox::oci::intent::Intent,
}

async fn raw_case(x: &Lx, dir: &Path, tag: &str, home: Option<&Path>, flag: bool) -> Raw {
    let v = x.f.load("");
    let paths = x.paths(tag);
    let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
    let built = harness_build(&x.common_args(&dirs), &paths, &v, &test_image(), &task()).unwrap();
    let id = x
        .hermetic(&built.argv)
        .await
        .lines()
        .last()
        .unwrap()
        .to_owned();
    let trace = dir.join(format!("{tag}.strace"));
    let args = |verb: &str| -> Vec<std::ffi::OsString> {
        if flag {
            x.podman.spec_args(verb, &id).to_vec()
        } else {
            vec![verb.into(), id.clone().into()]
        }
    };
    let run = |prefix: Vec<std::ffi::OsString>, verb: &str| {
        let mut c = tokio::process::Command::new(prefix.first().unwrap());
        c.args(prefix.get(1..).unwrap())
            .args(args(verb))
            .env_clear()
            .envs(x.podman.environment().iter().map(|(k, v)| (k, v)))
            .current_dir(dir)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        if let Some(h) = home {
            c.env("HOME", h);
        }
        c
    };
    let strace: Vec<std::ffi::OsString> = ["strace", "-f", "-b", "execve", "-qq", "-e"]
        .into_iter()
        .map(Into::into)
        .chain([
            "trace=%file".into(),
            "-o".into(),
            trace.clone().into_os_string(),
            x.podman.bin().into(),
        ])
        .collect();
    for (prefix, verb) in [(strace, "init"), (vec![x.podman.bin().into()], "start")] {
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            run(prefix, verb).output(),
        )
        .await
        .expect("podman within 120 s")
        .unwrap();
        assert!(
            out.status.success(),
            "{verb}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let (_, out) = exec_in(&id, &["sh", "-c", PROBE]);
    Raw {
        id,
        out,
        trace: std::fs::read_to_string(&trace).unwrap(),
        intent: built.intent,
    }
}

/// Every `mounts.conf` path in a strace text.
fn mounts_conf_paths(trace: &str) -> Vec<&str> {
    trace
        .split('"')
        .filter(|s| s.ends_with("/mounts.conf"))
        .collect()
}

/// (i) The control: with the defences off (a hostile `HOME`, no flag on
/// `init`), the same probe finds the canary, and the verifier refuses the config podman wrote.
#[test]
fn rt_sup_04_the_probe_finds_the_canary_when_init_reads_a_hostile_home() {
    let h = hostile_home(Plant::Full);
    let (dir, _cleanup) = scratch("raw-i");
    rt().block_on(async {
        let x = Lx::new();
        let r = raw_case(&x, &dir, "raw-i", Some(&h.home), false).await;
        assert!(r.out.contains("LEAK /run/secrets/hostile"), "{}", r.out);
        assert!(r.out.contains("canary"), "{}", r.out);
        assert_eq!(
            mismatch_field(x.launcher.verify_config(&r.id, &r.intent).await),
            "mounts[/run/secrets/hostile]"
        );
    });
}

/// (ii) The flag alone: a hostile `HOME`, the empty mounts file on `init`. Podman reads one
/// list (the user's file, `/etc/containers`, `/usr/share/containers`), so no `mounts.conf` but
/// Sallyport's is touched.
#[test]
fn rt_sup_04_the_empty_mounts_file_on_init_keeps_every_mounts_conf_out() {
    let h = hostile_home(Plant::Full);
    let (dir, _cleanup) = scratch("raw-ii");
    rt().block_on(async {
        let x = Lx::new();
        let r = raw_case(&x, &dir, "raw-ii", Some(&h.home), true).await;
        assert_probe_clean(&r.out);
        let own = x.podman.mounts_file();
        let seen = mounts_conf_paths(&r.trace);
        assert!(seen.iter().any(|p| Path::new(p) == own), "{seen:?}");
        assert!(seen.iter().all(|p| Path::new(p) == own), "{seen:?}");
    });
}

/// (iii) The private `HOME` alone: no flag on `init`, and hermetic podman set up from a host
/// `HOME` that holds the hostile `mounts.conf`, so podman given that `HOME` (the redirect
/// removed) would mount the canary and stop there. The user's file is not read (only the
/// canary is asserted: a host with a system `mounts.conf` adds its own, #121). The control of
/// (ii)'s scan: without the flag, strace shows `init` looking for the system files.
#[test]
fn rt_sup_04_the_private_home_keeps_the_user_mounts_conf_out() {
    let h = hostile_home(Plant::Full);
    let (dir, _cleanup) = scratch("raw-iii");
    rt().block_on(async {
        let x = Lx::with_home_and_podman(Some(h.home.clone()), Path::to_path_buf);
        let r = raw_case(&x, &dir, "raw-iii", None, false).await;
        assert_probe_clean(&r.out);
        let seen = mounts_conf_paths(&r.trace);
        let home = h.home.display().to_string();
        assert!(!seen.iter().any(|p| p.starts_with(&home)), "{seen:?}");
        let etc = "/etc/containers/mounts.conf";
        assert!(seen.contains(&etc), "{seen:?}");
        // Podman stops at the first file that exists.
        if !Path::new(etc).exists() {
            assert!(
                seen.contains(&"/usr/share/containers/mounts.conf"),
                "{seen:?}"
            );
        }
    });
}
