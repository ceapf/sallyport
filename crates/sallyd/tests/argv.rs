//! Tasks 6a/6b: the pure `podman create` argv builder for every role (AMENDMENTS-01 §2, §6.1,
//! §6.2) and every mount mode, including `staged` and the `.git` overlay (AMENDMENTS-02 B2), plus
//! the forbidden-flag checker the red-team harness relies on (CONTRIBUTING.md hard rules). Git
//! scans come from the real launch scanner over fixture trees: only it can construct one (#10).
//!
//! Over the 800-line guideline on purpose: one allow and one deny case per checker predicate,
//! kept next to each other so a reviewer sees every rule of `check_argv` in one file.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use proptest::prelude::*;
use sally_core::manifest::{ByteSize, Cpus, Duration, NetworkMode};
use sallyd::sandbox::{
    Allowed, ArgvError, Engine, EngineKind, EnginePolicy, Grant, ImageRef, InferenceSpec,
    Installation, Role, SessionId, Source, check_argv, harness_argv, harness_build, inference_argv,
    inference_build, workspace_argv, workspace_build,
};

mod common;
use common::card::{DRIVER, card_with};
use common::*;

// ---- snapshots: workspace, every mount mode -------------------------------------------------

/// With no bundled default, a manifest without `runtime.image` gets no argv; a
/// manifest that names one is unaffected.
#[test]
fn no_default_image_and_no_manifest_image_is_refused() {
    let f = Fx::new();
    let v = f.load("");
    let e = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), None).unwrap_err();
    assert!(matches!(e, ArgvError::Input(_)), "{e}");
    assert!(e.to_string().contains("runtime.image"), "{e}");
    let named = f.load(&format!("runtime:\n  image: {}\n", ws_image().as_str()));
    let a = workspace_argv(&f.common, &f.paths, &named, &f.scan(&named), None).unwrap();
    assert!(a.iter().any(|x| x == ws_image().as_str()), "{a:?}");
}

#[test]
fn snapshot_workspace_ro_no_network() {
    let f = Fx::new();
    let v = f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "ro")]));
    let a = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    insta::assert_snapshot!("workspace-ro", f.redact(&a));
}

#[test]
fn snapshot_workspace_rw_with_git_overlays_and_pointer_files() {
    let f = Fx::new();
    f.tree(
        "code/myproject",
        &[".git", "vendor/lib/.git"],
        &["sub/module/.git"],
    );
    let v = f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
    let a = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    insta::assert_snapshot!("workspace-rw-git", f.redact(&a));
}

#[test]
fn snapshot_workspace_brokered_is_a_read_only_bind() {
    let f = Fx::new();
    let v = f.load(&mounts(&[mount(
        "~/Documents/research",
        "/workspace/r",
        "brokered",
    )]));
    let a = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    insta::assert_snapshot!("workspace-brokered", f.redact(&a));
}

#[test]
fn snapshot_workspace_staged_mounts_and_proxy() {
    let f = Fx::new();
    let v = f.load(&format!(
        "{}{PROXY}",
        mounts(&[
            mount("~/code/myproject", "/workspace/p", "staged"),
            mount("~/code/other", "/workspace/o", "staged"),
        ])
    ));
    let a = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    insta::assert_snapshot!("workspace-staged-proxy", f.redact(&a));
}

#[test]
fn snapshot_workspace_all_modes_secrets_and_custom_image() {
    let f = Fx::new();
    f.tree("code/myproject", &[".git"], &[]);
    let v = f.load(&format!(
        "runtime:\n  image: ghcr.io/x/tools@sha256:{D2}\n  cpus: 2.5\n  memory: 3GiB\n  pids: 256\n  tmp_size: 512MiB\n  tmp_exec: true\n{}network:\n  mode: proxy\n  allow:\n    - host: api.github.com\nsecrets:\n  - name: GITHUB_TOKEN\n    inject: {{host: api.github.com, header: Authorization, format: \"Bearer {{value}}\"}}\n    expose_env: GH_TOKEN\n",
        mounts(&[
            mount("~/code/myproject", "/workspace/p", "rw"),
            mount("~/code/other", "/workspace/o", "ro"),
            mount("~/Documents/research", "/workspace/r", "staged"),
        ])
    ));
    let a = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    insta::assert_snapshot!("workspace-all-modes-secrets", f.redact(&a));
}

/// Task 14: the intent the OCI config verifier compares against is what the
/// argv asks for, flag by flag, in every role.
#[test]
fn the_intent_records_exactly_what_the_argv_asks_for() {
    use sallyd::sandbox::oci::intent::Wanted;
    let f = Fx::new();
    f.tree("code/myproject", &[".git"], &[]);
    let v = f.load(&format!(
        "runtime:\n  cpus: 2.5\n  memory: 3GiB\n  pids: 256\n  tmp_size: 512MiB\n  tmp_exec: true\n{}",
        mounts(&[
            mount("~/code/myproject", "/workspace/p", "rw"),
            mount("~/code/other", "/workspace/o", "ro"),
            mount("~/Documents/research", "/workspace/r", "staged"),
        ])
    ));
    let b = workspace_build(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    let i = &b.intent;
    assert_eq!(i.role, Role::Workspace);
    assert_eq!(
        (i.tmp, i.pids, i.cpu_millis),
        (Some((512 << 20, true)), Some(256), Some(2500))
    );
    assert_eq!(
        (i.memory, i.hostname.as_deref()),
        (Some(3 << 30), Some("sandbox"))
    );
    assert_eq!(i.command, ["/opt/sallyport/sally-shim", "idle"]);
    assert_eq!(i.image, ws_image().as_str());
    assert_eq!(i.kind, EngineKind::Processor);
    assert_eq!(i.timeout, Some(BACKSTOP));
    let access: Vec<(&str, Option<bool>)> = i
        .mounts
        .iter()
        .map(|m| match m {
            Wanted::Bind { guest, rw, .. } => (guest.as_str(), Some(*rw)),
            Wanted::Overlay { guest, .. } => (guest.as_str(), None),
            Wanted::Device => ("a device", None),
        })
        .collect();
    assert_eq!(
        access,
        [
            ("/workspace/p", Some(true)),
            ("/workspace/p/.git", None),
            ("/workspace/o", Some(false)),
            ("/workspace/r", None),
            ("/run/sallyport", Some(false)),
        ]
    );
    let h = harness_build(&f.common, &f.paths, &v, &image("harness", D0), &task())
        .unwrap()
        .intent;
    assert_eq!(
        (h.role, h.cpu_millis, h.memory),
        (Role::Harness, Some(1000), Some(1 << 30))
    );
    assert_eq!((h.env.len(), h.task), (2, Some(task())));
    assert_eq!(h.timeout, Some(BACKSTOP));
    let c = inference_build(&f.common, &inference(&f)).unwrap().intent;
    assert_eq!(
        (c.hostname, c.memory, c.kind),
        (None, Some(ENGINE_MEMORY), EngineKind::Processor)
    );
    assert_eq!((c.pids, c.cpu_millis), (Some(64), Some(4000)));
    assert_eq!(c.timeout, Some(BACKSTOP));
    // The verifier goes by the kind: without it the card's engine is held to the processor's rules.
    let c = inference_build(&f.common, &on_the_card(&f)).unwrap().intent;
    assert_eq!(c.kind, EngineKind::Card);
    let mounts: Vec<(&str, bool)> = c
        .mounts
        .iter()
        .map(|m| match m {
            Wanted::Bind { guest, rw, .. } => (guest.as_str(), *rw),
            Wanted::Overlay { guest, .. } => (guest.as_str(), true),
            Wanted::Device => ("the device", true),
        })
        .collect();
    let mut want = vec![("the device", true)];
    want.extend(DRIVER.map(|path| (path, false)));
    want.push(("/models/model.gguf", false));
    assert_eq!(mounts, want);
}

/// The CA variables are set exactly when the launcher writes the two CA files (`ca::wanted`),
/// and name the files it writes.
#[test]
fn ca_variables_follow_the_session_ca_condition_and_name_its_files() {
    use sallyd::egress::ca::{BUNDLE_FILE, CA_FILE, wanted};
    let f = Fx::new();
    let grant = "secrets:\n  - name: GITHUB_TOKEN\n    inject: {host: api.github.com, \
                 header: Authorization, format: \"Bearer {value}\"}\n";
    let allow = "network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n";
    let cases = [
        (format!("{allow}{grant}"), true),
        (allow.to_owned(), false),
        (String::new(), false),
    ];
    for (body, expect) in cases {
        let v = f.load(&body);
        assert_eq!(wanted(v.manifest()), expect, "{body}");
        let a = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
        let bundle = format!("SSL_CERT_FILE=/run/sallyport/{BUNDLE_FILE}");
        let node = format!("NODE_EXTRA_CA_CERTS=/run/sallyport/{CA_FILE}");
        assert_eq!(a.contains(&bundle), expect, "{body}: {a:?}");
        assert_eq!(a.contains(&node), expect, "{body}: {a:?}");
    }
}

// ---- snapshots: harness and inference -------------------------------------------------------

#[test]
fn snapshot_harness_default_and_custom_image() {
    let f = Fx::new();
    let v = f.load("");
    let a = harness_argv(&f.common, &f.paths, &v, &image("harness", D0), &task()).unwrap();
    insta::assert_snapshot!("harness-default", f.redact(&a));
    let v = f.load(&format!("harness:\n  image: ghcr.io/x/h@sha256:{D2}\n"));
    let a = harness_argv(&f.common, &f.paths, &v, &image("harness", D0), &task()).unwrap();
    assert!(a.contains(&format!("ghcr.io/x/h@sha256:{D2}")), "{a:?}");
}

/// What a bundled image must hold, beside the number that stands for it: the commands of the relay
/// and the harness's two clients, written by hand. The engine's command is not here: an engine
/// image is held to the engine's commit as well. The number goes up for a security fix in an image
/// too; then only the number here changes.
#[test]
fn the_contract_number_stands_for_these_commands_and_clients() {
    const CHANGED: &str = "what a bundled image must hold has changed: raise images/contract, \
                           then write the number and the new words here; or only the number was \
                           raised, for a security fix: write it here";
    let f = Fx::new();
    let after = |argv: &[String], image: &ImageRef| {
        let at = argv.iter().position(|a| a == image.as_str()).unwrap();
        argv[at + 1..].join(" ")
    };
    let workspace = |network: &str| {
        let v = f.load(network);
        let image = ws_image();
        let a = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&image)).unwrap();
        after(&a, &image)
    };
    let harness = {
        let image = image("harness", D0);
        let a = harness_argv(&f.common, &f.paths, &f.load(""), &image, &task()).unwrap();
        after(&a, &image)
    };
    let pins = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../images/pins");
    let pins = std::fs::read_to_string(pins).unwrap();
    let client = |key: &str| {
        let line = pins.lines().find_map(|l| l.strip_prefix(key)).unwrap();
        let url = line.split(' ').next().unwrap();
        url.rsplit('/').next().unwrap().to_owned()
    };
    let holds = [
        sally_core::image_contract::IMAGE_CONTRACT.to_string(),
        workspace(""),
        workspace(PROXY),
        harness,
        client("file wheel-openai "),
        client("file wheel-mcp "),
    ];
    let written = [
        "3",
        "/opt/sallyport/sally-shim idle",
        "/opt/sallyport/sally-shim idle --listen 127.0.0.1:3128=/run/sallyport/net.sock",
        "/opt/sallyport/sally-shim run --listen 127.0.0.1:8080=/run/sallyport/llm.sock \
         -- /opt/sallyport/harness",
        "openai-3.66.0-py3-none-any.whl",
        "mcp-2.3.0-py3-none-any.whl",
    ];
    assert_eq!(holds, written, "{CHANGED}");
}

/// The engine's memory limit in these tests, and the total memory of their host.
const ENGINE_MEMORY: u64 = 8 << 30;
const HOST_MEMORY: u64 = 16 << 30;

fn inference(f: &Fx) -> InferenceSpec {
    let data = f.root.join("home/.local/share/sallyport");
    InferenceSpec {
        session: SessionId::parse("i-0001").unwrap(),
        model: common::model::handed(&data, "argv").bind(),
        image: image("inference", D0),
        engine: Engine::Processor,
        context: 8192,
        cpus: Cpus::from_millis(4000),
        memory: ByteSize::from_bytes(ENGINE_MEMORY),
        host_memory: ByteSize::from_bytes(HOST_MEMORY),
        timeout: Duration::parse("2h").unwrap(),
    }
}

/// The policy [`inference`]'s launch checks its argv under, written out by hand; `wa` gives what
/// is not the role's own.
fn inference_policy(spec: &InferenceSpec, wa: &Allowed) -> Allowed {
    Allowed {
        role: Role::Inference,
        sources: vec![Source {
            path: spec.model.path().to_owned(),
            guest: "/models/model.gguf".into(),
            grant: Grant::Ro,
        }],
        scratch: None,
        timeout: Some(BACKSTOP),
        engine: Some(EnginePolicy {
            kind: EngineKind::Processor,
            memory: ENGINE_MEMORY,
            host_memory: HOST_MEMORY,
            pids: 64,
            cpus: Cpus::from_millis(4000),
            context: 8192,
        }),
        ..wa.clone()
    }
}

#[test]
fn snapshot_inference_cpu() {
    let f = Fx::new();
    let a = inference_argv(&f.common, &inference(&f)).unwrap();
    insta::assert_snapshot!("inference-cpu", f.redact(&a));
    assert!(!a.iter().any(|x| x.starts_with("--device")), "{a:?}");
}

/// A card as it is found, with `files`: the builder and the gate look at no file.
fn card_of(files: [&str; 5]) -> Engine {
    Engine::Card(Box::new(card_with(files)))
}

/// [`inference`] on the graphics card.
fn on_the_card(f: &Fx) -> InferenceSpec {
    InferenceSpec {
        engine: card_of(DRIVER),
        ..inference(f)
    }
}

/// [`inference_policy`] for the graphics card.
fn card_policy(spec: &InferenceSpec, wa: &Allowed) -> Allowed {
    let mut p = inference_policy(spec, wa);
    p.engine.as_mut().unwrap().kind = EngineKind::Card;
    p.sources.extend(DRIVER.map(|path| Source {
        path: path.into(),
        guest: path.into(),
        grant: Grant::Ro,
    }));
    p
}

/// The argv of an engine on the graphics card with its policy.
fn card_base(f: &Fx) -> (Vec<String>, Allowed) {
    let spec = on_the_card(f);
    let a = inference_argv(&f.common, &spec).unwrap();
    let wa = allowed(f, Role::Inference, Grant::Ro);
    (a, card_policy(&spec, &wa))
}

/// The card's argv is the processor's but for four things: the filter's file, the device, the five
/// files, and where the engine puts the model.
#[test]
fn snapshot_inference_gpu() {
    let f = Fx::new();
    let (a, policy) = card_base(&f);
    check_argv(&a, &policy).unwrap();
    insta::assert_snapshot!("inference-gpu", f.redact(&a));
    let mut plain: Vec<String> = Vec::new();
    let mut it = a.iter().peekable();
    while let Some(t) = it.next() {
        match t.as_str() {
            "-v" if it.peek().is_some_and(|v| v.starts_with("/usr/lib/wsl/")) => {
                it.next();
            }
            "--mount" | "--device" | "--split-mode" | "--fit" => {
                it.next();
            }
            "all" => plain.push("0".into()),
            _ => plain.push(t.replace("seccomp-inference-gpu.json", "seccomp-inference.json")),
        }
    }
    assert_eq!(plain, inference_argv(&f.common, &inference(&f)).unwrap());
}

/// The card's probe gets no device and no file of the driver, and its policy refuses the device.
#[test]
fn the_cards_probe_gets_no_device_and_no_file_of_the_driver() {
    let f = Fx::new();
    let spec = on_the_card(&f);
    let b = inference_build(&f.common, &spec).unwrap();
    let probe = card_policy(&spec, &allowed(&f, Role::Inference, Grant::Ro)).probe();
    check_argv(&b.probe.argv, &probe).unwrap();
    let options = b
        .probe
        .argv
        .iter()
        .position(|t| t.contains("@sha256:"))
        .unwrap();
    for t in &b.probe.argv[..options] {
        assert!(t != "-v" && !t.contains("/wsl/"), "{t}");
        assert!(!t.starts_with("--mount") && !t.contains("dxg"), "{t}");
        assert!(!t.starts_with("--device"), "{t}");
    }
    let with_mount = with(&b.probe.argv, &["--mount", DXG_MOUNT]);
    assert_forbidden_by(&with_mount, &probe, "the device in a probe", NO_MOUNT);
    let with_device = with(&b.probe.argv, &["--device", "/dev/dxg"]);
    assert_forbidden_by(&with_device, &probe, "--device in a probe", NO_DEVICE);
}

/// The one `--mount` that hands the graphics card over, written out by hand.
const DXG_MOUNT: &str = "type=bind,src=/dev/dxg,dst=/dev/dxg,bind-propagation=rprivate,\
                         bind-nonrecursive=true,noexec,nosuid,dev";
/// Why [`check_argv`] refuses `--mount` in every argv but the card's.
const NO_MOUNT: &str = "podman option --mount is not allowed here";

/// The card's engine is given the device by one `--mount`, as one fixed text. Refused: it missing,
/// twice or in the other spelling; each part of it missing, changed or in another order; another
/// source or target; and `--device`, beside it and in its place, whatever its value. Control: the
/// builder's argv passes.
#[test]
fn rt_gpu_03_the_cards_engine_has_the_one_device_by_the_one_mount() {
    let f = Fx::new();
    let (a, policy) = card_base(&f);
    check_argv(&a, &policy).unwrap();
    let at = a.iter().position(|t| t == "--mount").unwrap();
    assert_eq!(a[at + 1], DXG_MOUNT);
    let mut without = a.clone();
    without.drain(at..at + 2);
    let once = "--mount must appear exactly once for the card's engine";
    assert_forbidden_by(&without, &policy, "no device", once);
    let twice = with(&a, &["--mount", DXG_MOUNT]);
    assert_forbidden_by(&twice, &policy, "twice", "--mount appears twice");
    let joined = with(&without, &[&format!("--mount={DXG_MOUNT}")]);
    let spelling = "--mount must not be written as --mount=…";
    assert_forbidden_by(&joined, &policy, "one token", spelling);

    let parts: Vec<&str> = DXG_MOUNT.split(',').collect();
    let mut others: Vec<String> = Vec::new();
    for n in 0..parts.len() {
        let mut left = parts.clone();
        left.remove(n);
        others.push(left.join(","));
        let mut turned = parts.clone();
        turned.swap(n, (n + 1) % parts.len());
        others.push(turned.join(","));
        let mut doubled = parts.clone();
        doubled.push(parts[n]);
        others.push(doubled.join(","));
    }
    for (from, to) in [
        ("type=bind", "type=devpts"),
        ("src=/dev/dxg", "src=/dev/kvm"),
        ("src=/dev/dxg", "src=/dev"),
        ("src=/dev/dxg", "source=/dev/dxg"),
        ("dst=/dev/dxg", "dst=/dev/dxg0"),
        ("dst=/dev/dxg", "target=/dev/dxg"),
        ("=rprivate", "=rslave"),
        ("=rprivate", "=rshared"),
        ("=true", "=false"),
        ("noexec", "exec"),
        ("nosuid", "suid"),
        (",dev", ",nodev"),
        (",dev", ",dev,ro"),
    ] {
        others.push(DXG_MOUNT.replacen(from, to, 1));
    }
    others.push(String::new());
    for other in &others {
        assert_ne!(other, DXG_MOUNT);
        let mut b = a.clone();
        b[at + 1].clone_from(other);
        let why = format!("--mount must be {DXG_MOUNT}");
        assert_forbidden_by(&b, &policy, other, &why);
    }
    for device in ["/dev/dxg", "/dev/kvm", "nvidia.com/gpu=all", ""] {
        for b in [&a, &without] {
            let given = with(b, &["--device", device]);
            assert_forbidden_by(&given, &policy, device, NO_DEVICE);
        }
    }
}

/// It has all five files, each read-only at its own path. Refused: a file missing, writable,
/// elsewhere, or a sixth. Control: the builder's argv passes.
#[test]
fn rt_gpu_03_the_cards_engine_has_the_five_files_exactly() {
    let f = Fx::new();
    let (a, policy) = card_base(&f);
    check_argv(&a, &policy).unwrap();
    for path in DRIVER {
        let pair = format!("{path}:{path}:ro,nosuid,nodev,bind");
        let n = a.iter().position(|t| *t == pair).unwrap();
        assert_eq!(a[n - 1], "-v");
        let mut without = a.clone();
        without.drain(n - 1..=n);
        let why = format!("-v {path} is required for the card's engine");
        assert_forbidden_by(&without, &policy, path, &why);
        for (from, to) in [(":ro,", ":rw,"), (":ro,nosuid,nodev,", ":ro,nosuid,dev,")] {
            let mut b = a.clone();
            b[n] = pair.replace(from, to);
            assert_forbidden(&b, &policy, &format!("{path}: {to}"));
        }
        let mut b = a.clone();
        b[n] = pair.replacen(path, "/usr/lib/wsl/lib/other.so", 1);
        assert_forbidden(&b, &policy, &format!("another file at {path}"));
    }
    let sixth = "/usr/lib/wsl/lib/nvidia-smi:/usr/lib/wsl/lib/nvidia-smi:ro,nosuid,nodev,bind";
    assert_forbidden(&with(&a, &["-v", sixth]), &policy, "a sixth file");
}

/// The processor's engine takes nothing of the card's: its argv is refused with the device, with a
/// file of the driver, with a library path, with the card's filter in place of its own or beside
/// it, and with the card's command. Control, first: the builder's argv passes, and each of these but
/// the library path is what the card's own argv holds.
#[test]
fn rt_gpu_11_the_processors_argv_takes_nothing_of_the_cards() {
    let f = Fx::new();
    let (a, policy) = inference_base(&f);
    check_argv(&a, &policy).expect("control");
    let (card, _) = card_base(&f);
    let of_card = |want: &str| -> String {
        let found = card.iter().find(|t| t.contains(want) && !a.contains(t));
        found
            .unwrap_or_else(|| panic!("control: the card's argv holds {want}"))
            .clone()
    };

    let device = with(&a, &["--mount", &of_card("/dev/dxg")]);
    assert_forbidden_by(&device, &policy, "the device", NO_MOUNT);
    for path in DRIVER {
        // Its reason names the file, so it is not another rule's.
        let e = check_argv(&with(&a, &["-v", &of_card(path)]), &policy).unwrap_err();
        assert!(e.to_string().contains(path), "{path}: {e}");
    }
    let library = with(&a, &["--env", "LD_LIBRARY_PATH=/usr/lib/wsl/lib"]);
    let why = "--env LD_LIBRARY_PATH is not allowed for this role";
    assert_forbidden_by(&library, &policy, "a library path", why);

    let filter = of_card("seccomp=");
    let why = format!("--security-opt {filter} is not allowed");
    let own = a.iter().find(|t| t.starts_with("seccomp=")).unwrap();
    let replaced = replacing(&a, own, &[&filter]);
    assert_forbidden_by(&replaced, &policy, "the card's filter", &why);
    let beside = with(&a, &["--security-opt", &filter]);
    assert_forbidden_by(&beside, &policy, "both filters", &why);

    let image = |argv: &[String]| argv.iter().position(|t| t.contains("@sha256:")).unwrap();
    let command = [&a[..=image(&a)], &card[image(&card) + 1..]].concat();
    let e = check_argv(&command, &policy).unwrap_err().to_string();
    assert!(e.contains("command must be the fixed one"), "{e}");
}

/// A policy for the card names those five files and no other, whatever the builder was given: a
/// file missing, a sixth, one of another folder, one that WSL's own folder holds beside them, a
/// folder whose name is not plain, another order, a guest path of its own, a grant to write.
#[test]
fn a_cards_policy_names_the_five_files_of_one_driver() {
    let f = Fx::new();
    let (a, policy) = card_base(&f);
    let why = "a card's policy must name the driver's five files, each read-only at its own path";
    let refused = |change: &dyn Fn(&mut Vec<Source>), what: &str| {
        let mut p = policy.clone();
        change(&mut p.sources);
        assert_forbidden_by(&a, &p, what, why);
    };
    // The first source is the model.
    refused(&|s| drop(s.remove(3)), "four files");
    refused(&|s| s.push(s[5].clone()), "six files");
    refused(&|s| s.swap(1, 2), "another order");
    refused(&|s| s[4].grant = Grant::Rw, "a grant to write");
    refused(&|s| s[4].guest = "/usr/lib/x".into(), "another guest path");
    for (n, path) in [
        (1, "/usr/lib/wsl/lib/nvidia-smi"),
        (2, "/usr/lib/libcuda.so.1"),
        (3, "/usr/lib/wsl/drivers/drv.2/libcuda.so.1.1"),
        (4, "/usr/lib/wsl/drivers/drv.2/libnvdxgdmal.so.1"),
        (5, "/usr/lib/wsl/drivers/nvcubins.bin"),
    ] {
        let change = |s: &mut Vec<Source>| {
            s[n].path = path.into();
            s[n].guest = path.into();
        };
        refused(&change, path);
    }
    let folder = |name: &str| {
        let name = name.to_owned();
        move |s: &mut Vec<Source>| {
            for source in &mut s[3..] {
                source.guest = source.guest.replace("drv.1", &name);
                source.path = source.guest.clone().into();
            }
        }
    };
    refused(&folder("drv 1"), "a name with a space");
    refused(&folder("a/drv.1"), "a folder below another");
    refused(&folder(".."), "the folder above");
    refused(&folder(&"d".repeat(129)), "a name too long");
    // The builder refuses such a card itself.
    let spec = InferenceSpec {
        engine: card_of([DRIVER[0], DRIVER[1], DRIVER[2], DRIVER[3], "/etc/passwd"]),
        ..inference(&f)
    };
    let r = inference_argv(&f.common, &spec);
    assert!(
        matches!(&r, Err(ArgvError::Forbidden(m)) if m == why),
        "{r:?}"
    );
}

/// Neither engine's argv passes under the other's policy: the filter, the command, the device and
/// the files all follow the kind.
#[test]
fn an_argv_for_one_kind_of_engine_is_refused_under_the_others_policy() {
    let f = Fx::new();
    let (card, card_policy) = card_base(&f);
    let (processor, policy) = inference_base(&f);
    assert_forbidden(&card, &policy, "the card's under the processor's");
    assert_forbidden(&processor, &card_policy, "the processor's under the card's");
    let filter = |a: &[String], from: &str, to: &str| -> Vec<String> {
        a.iter().map(|t| t.replace(from, to)).collect()
    };
    let (plain, gpu) = ("seccomp-inference.json", "seccomp-inference-gpu.json");
    for (a, p, b) in [
        (&processor, &policy, filter(&processor, plain, gpu)),
        (&card, &card_policy, filter(&card, gpu, plain)),
    ] {
        check_argv(a, p).unwrap();
        let r = check_argv(&b, p);
        assert!(
            matches!(&r, Err(ArgvError::Forbidden(m)) if m.starts_with("--security-opt seccomp=")),
            "{r:?}"
        );
    }
}

/// The option names in the engine's own help text (`images/engine/flags`): on each line that
/// starts with an option, the words before the first that is none. The engine keeps an option it
/// has removed in that text, saying so, and ends when it is given: such a line names none.
fn engine_options() -> Vec<&'static str> {
    let option = |w: &&str| {
        let name = w.strip_prefix("--").or_else(|| w.strip_prefix('-'));
        name.is_some_and(|n| n.starts_with(|c: char| c.is_ascii_alphabetic()))
    };
    include_str!("../../../images/engine/flags")
        .lines()
        .filter(|l| l.starts_with('-') && !l.contains("the argument has been removed"))
        .flat_map(|l| {
            l.split_whitespace()
                .map(|w| w.trim_end_matches(','))
                .take_while(option)
        })
        .collect()
}

/// Every option of the fixed inference command is one the pinned engine takes, by its help text,
/// so an engine that removed or renamed one fails here and not at a launch. Whether an option
/// takes a value is not compared.
#[test]
fn the_pinned_engine_knows_every_option_of_the_inference_command() {
    let known = engine_options();
    assert!(known.contains(&"--model"), "{known:?}");
    // Names that are none: an invented one, one the engine removed, a heading's rule.
    for none in ["--no-such-option", "--draft", "-----"] {
        assert!(!known.contains(&none), "{none}");
    }
    let f = Fx::new();
    for spec in [inference(&f), on_the_card(&f)] {
        let a = inference_argv(&f.common, &spec).unwrap();
        let at = a.iter().position(|x| x == "llama-server").unwrap();
        let (used, unknown): (Vec<&str>, Vec<&str>) = a[at + 1..]
            .iter()
            .map(String::as_str)
            .filter(|w| w.starts_with('-'))
            .partition(|w| known.contains(w));
        assert!(!used.is_empty(), "{a:?}");
        assert_eq!(unknown, Vec::<&str>::new(), "{a:?}");
    }
}

// ---- the mount-link probe's argv (RT-FS-02) -------------------------------------------------

/// `real` with every `-v` pair left out and `--name`'s value replaced by `probe`.
fn without_binds(real: &[String], probe: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = real.iter();
    while let Some(t) = it.next() {
        match t.as_str() {
            "-v" => {
                it.next();
            }
            "--name" => {
                it.next();
                out.extend(["--name".to_owned(), probe.to_owned()]);
            }
            _ => out.push(t.clone()),
        }
    }
    out
}

/// `argv` without the pair that names the harness's task, which it holds once.
fn without_task(argv: &[String]) -> Vec<String> {
    let at = argv.iter().position(|t| t == "SALLY_TASK").unwrap();
    assert_eq!(argv[at - 1], "--env");
    let out = [&argv[..at - 1], &argv[at + 1..]].concat();
    assert!(!out.iter().any(|t| t.contains("SALLY_TASK")), "{out:?}");
    out
}

#[test]
fn snapshot_probe_workspace_has_no_bind_or_overlay() {
    let f = Fx::new();
    f.tree("code/myproject", &[".git"], &["sub/.git"]);
    let v = f.load(&mounts(&[
        mount("~/code/myproject", "/workspace/p", "rw"),
        mount("~/code/other", "/workspace/o", "staged"),
    ]));
    std::fs::create_dir_all(f.root.join("home/code/other")).unwrap();
    let b = workspace_build(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    assert_eq!(
        b.probe.name,
        format!("sp-probe-ws-{}", f.paths.id().as_str())
    );
    assert_eq!(b.probe.argv, without_binds(&b.argv, &b.probe.name));
    assert!(
        !b.probe.argv.iter().any(|x| x == "-v"),
        "{:?}",
        b.probe.argv
    );
    insta::assert_snapshot!("probe-workspace", f.redact(&b.probe.argv));
}

#[test]
fn snapshot_probe_harness_has_no_bind() {
    let f = Fx::new();
    let v = f.load("");
    let b = harness_build(&f.common, &f.paths, &v, &image("harness", D0), &task()).unwrap();
    assert_eq!(
        b.probe.name,
        format!("sp-probe-h-{}", f.paths.id().as_str())
    );
    let bare = without_task(&b.argv);
    assert_eq!(b.probe.argv, without_binds(&bare, &b.probe.name));
    insta::assert_snapshot!("probe-harness", f.redact(&b.probe.argv));
}

#[test]
fn snapshot_probe_inference_has_no_bind() {
    let f = Fx::new();
    let b = inference_build(&f.common, &inference(&f)).unwrap();
    assert_eq!(b.probe.name, "sp-probe-infer-i-0001");
    assert_eq!(b.probe.argv, without_binds(&b.argv, &b.probe.name));
    insta::assert_snapshot!("probe-inference-cpu", f.redact(&b.probe.argv));
}

/// The probe argv passes the check only under its own policy, and that policy refuses a bind,
/// an overlay source or the real container's name.
#[test]
fn the_probe_policy_takes_the_probe_argv_and_nothing_with_a_mount() {
    let f = Fx::new();
    let v = f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "ro")]));
    let b = workspace_build(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    let real = allowed(&f, Role::Workspace, Grant::Ro);
    let probe = real.probe();
    assert!(probe.probe && probe.sources.is_empty() && probe.scratch.is_none());
    // Allow: each argv under its own policy.
    check_argv(&b.argv, &real).unwrap();
    check_argv(&b.probe.argv, &probe).unwrap();
    // Deny: crossed over, the name is the other's (and the real argv's bind has no source).
    assert_forbidden(&b.probe.argv, &real, "probe argv under the real policy");
    assert_forbidden(&b.argv, &probe, "real argv under the probe policy");
    let renamed = replacing(&b.argv, "--name", &["--name", &b.probe.name]);
    assert_forbidden(&renamed, &probe, "a bind under the probe policy");
    // Deny: a probe policy that names a source or a scratch directory.
    let src = Allowed {
        sources: real.sources.clone(),
        ..probe.clone()
    };
    let e = check_argv(&b.probe.argv, &src).unwrap_err();
    assert!(
        e.to_string().contains("probe policy must name no source"),
        "{e}"
    );
    let scratch = Allowed {
        scratch: real.scratch.clone(),
        ..probe.clone()
    };
    assert_forbidden(&b.probe.argv, &scratch, "probe policy with scratch");
    // Deny: another role's probe name.
    let other = replacing(
        &b.probe.argv,
        "--name",
        &["--name", &format!("sp-probe-h-{}", f.paths.id().as_str())],
    );
    assert_forbidden(&other, &probe, "a harness probe name for a workspace");
}

#[test]
fn an_inference_probe_policy_refuses_the_gpu_device() {
    let f = Fx::new();
    let spec = inference(&f);
    let b = inference_build(&f.common, &spec).unwrap();
    let ia = inference_policy(&spec, &allowed(&f, Role::Inference, Grant::Ro)).probe();
    check_argv(&b.probe.argv, &ia).unwrap();
    let with_device = with(&b.probe.argv, &["--device", "nvidia.com/gpu=all"]);
    assert_forbidden_by(
        &with_device,
        &ia,
        "a GPU device in an inference probe",
        NO_DEVICE,
    );
}

// ---- invariants of every argv ---------------------------------------------------------------

/// Each builder's argv, the workspace's with every mount mode; the engine's twice, on the processor
/// and, last, on the graphics card.
fn every_argv(f: &Fx) -> Vec<Vec<String>> {
    f.tree("code/myproject", &[".git"], &[]);
    let v = f.load(&format!(
        "{}{PROXY}",
        mounts(&[
            mount("~/code/myproject", "/workspace/p", "rw"),
            mount("~/code/other", "/workspace/o", "staged"),
            mount("~/Documents/research", "/workspace/r", "brokered"),
        ])
    ));
    vec![
        workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap(),
        harness_argv(&f.common, &f.paths, &v, &image("harness", D0), &task()).unwrap(),
        inference_argv(&f.common, &inference(f)).unwrap(),
        inference_argv(&f.common, &on_the_card(f)).unwrap(),
    ]
}

#[test]
fn every_role_starts_with_the_checked_runtime_and_has_the_section_6_1_flags() {
    let f = Fx::new();
    for a in every_argv(&f) {
        assert_eq!(a[0], "--runtime", "{a:?}");
        assert_eq!(a[1], f.root.join("bin/crun").display().to_string());
        assert_eq!(a[2], "--hooks-dir");
        assert_eq!(a[3], f.root.join("hooks").display().to_string());
        assert_eq!(a[4], "--default-mounts-file");
        assert_eq!(a[5], f.root.join("mounts.conf").display().to_string());
        assert_eq!(a[6], "create");
        for flag in [
            "--rm",
            "--pull=never",
            "--http-proxy=false",
            "--log-driver=none",
            "--network=none",
            "--no-hosts",
            "--read-only",
            "--cap-drop=ALL",
            "--userns=keep-id",
            "--init",
            "--env-host=false",
            "--image-volume=ignore",
            "--no-healthcheck",
        ] {
            assert_eq!(
                a.iter().filter(|x| *x == flag).count(),
                1,
                "{flag} in {a:?}"
            );
        }
        let pair = |x: &str, y: &str| a.windows(2).filter(|w| w[0] == x && w[1] == y).count();
        // No core dump, whatever the host does with one (RT-FS-27).
        assert_eq!(pair("--ulimit", "core=1:1"), 1, "{a:?}");
        // Every role's open files, soft and hard (RT-AG-09; it does not bound descriptors in
        // flight, #271), and no message queue, whose bytes count against the host account's
        // allowance under keep-id. The values are written out, not taken from the constants.
        assert_eq!(pair("--ulimit", "nofile=512:512"), 1, "{a:?}");
        assert_eq!(pair("--ulimit", "msgqueue=0:0"), 1, "{a:?}");
        assert_eq!(a.iter().filter(|x| *x == "--ulimit").count(), 3, "{a:?}");
        assert_eq!(pair("--security-opt", "no-new-privileges"), 1, "{a:?}");
        // The launcher, not the image, chooses the working directory.
        assert_eq!(pair("--workdir", "/"), 1, "{a:?}");
    }
}

// ---- docs/ARCHITECTURE.md says what the builders push ---------------------------------------

/// docs/ARCHITECTURE.md as committed.
fn architecture() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/ARCHITECTURE.md");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The text of the `### <number>` section of `doc`, its heading line through the line before the
/// next line that starts with `#` (any heading, or a `#` line in a block, ends it). A missing
/// heading fails the test.
fn doc_section<'a>(doc: &'a str, number: &str) -> &'a str {
    let head = format!("### {number} ");
    let start = doc
        .find(&format!("\n{head}"))
        .unwrap_or_else(|| panic!("no heading {head:?} in ARCHITECTURE.md"))
        + 1;
    let rest = &doc[start..];
    let end = rest[1..].find("\n#").map_or(rest.len(), |i| i + 2);
    &rest[..end]
}

/// The contents of every fenced block in `section`, in order.
fn fenced_blocks(section: &str) -> Vec<String> {
    section
        .split("```")
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// The whitespace-separated tokens of `block` in order, each line's `#` comment left out (no
/// argv token in these blocks holds a `#`).
fn block_token_list(block: &str) -> Vec<&str> {
    block
        .lines()
        .flat_map(|l| {
            l.split_once('#')
                .map_or(l, |(code, _)| code)
                .split_whitespace()
        })
        .collect()
}

/// The set of `block`'s tokens (`block_token_list`).
fn block_tokens(block: &str) -> std::collections::BTreeSet<String> {
    block_token_list(block)
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Security review: the normative argv block of docs/ARCHITECTURE.md §3.2 lost flags the builders
/// push (`--workdir /`, `--image-volume=ignore`), so a later change held to the document could
/// drop them without contradicting it. Every `--` option that all three roles' argvs carry, taken
/// from the builders' own output, is in the §3.2 prologue block or in each of §3.3's three role
/// blocks.
#[test]
fn every_flag_all_roles_carry_is_in_the_architecture_argv_blocks() {
    let f = Fx::new();
    let argvs = every_argv(&f);
    let flags = |a: &Vec<String>| -> std::collections::BTreeSet<String> {
        a.iter().filter(|t| t.starts_with("--")).cloned().collect()
    };
    let common = argvs
        .iter()
        .map(flags)
        .reduce(|x, y| x.intersection(&y).cloned().collect())
        .expect("every_argv builds three roles");
    assert!(!common.is_empty(), "no option common to every role");
    let doc = architecture();
    let prologue = fenced_blocks(doc_section(&doc, "3.2"));
    assert_eq!(prologue.len(), 1, "§3.2 has one argv block");
    let prologue = block_tokens(&prologue[0]);
    let roles: Vec<_> = fenced_blocks(doc_section(&doc, "3.3"))
        .iter()
        .map(|b| block_tokens(b))
        .collect();
    assert_eq!(roles.len(), 3, "§3.3 has one argv block per role");
    let missing: Vec<_> = common
        .iter()
        .filter(|t| !prologue.contains(*t) && !roles.iter().all(|r| r.contains(*t)))
        .collect();
    assert!(
        missing.is_empty(),
        "options every role's argv carries, absent from ARCHITECTURE §3.2 and §3.3: {missing:?}"
    );
}

/// The adjacent token pairs of `block`, in order, each line's `#` comment left out, so an option
/// and the value written after it (on the same line or the next) form one pair.
fn block_pairs(block: &str) -> std::collections::BTreeSet<(String, String)> {
    block_token_list(block)
        .windows(2)
        .filter_map(|w| match w {
            [a, b] => Some(((*a).to_owned(), (*b).to_owned())),
            _ => None,
        })
        .collect()
}

/// Whether the value `doc` of a block stands for the argv value `v`: written out as `v`, or a
/// placeholder (it holds a `<` or a `{`) whose literal text before its first `<` or `{` begins
/// `v`. So `seccomp=<data>/…` stands for a `seccomp=` value and for no other `--security-opt`
/// value. The text after a placeholder is not compared: the fixtures lay out their data
/// directory in their own way (`<data>/podman/hooks` is the fixture's `…/hooks`).
fn doc_value_stands_for(doc: &str, v: &str) -> bool {
    doc == v
        || doc
            .find(['<', '{'])
            .and_then(|open| doc.get(..open))
            .is_some_and(|head| v.starts_with(head))
}

#[test]
fn a_placeholder_stands_only_for_values_that_begin_as_it_does() {
    assert!(doc_value_stands_for("core=1:1", "core=1:1"));
    assert!(!doc_value_stands_for("core=1:1", "nofile=512:512"));
    let seccomp = "seccomp=<data>/sessions/<id>/profiles/x.json";
    assert!(doc_value_stands_for(seccomp, "seccomp=/d/s/1/p/x.json"));
    assert!(!doc_value_stands_for(seccomp, "no-new-privileges"));
    assert!(!doc_value_stands_for(seccomp, "label=disable"));
    assert!(doc_value_stands_for("<uid>:<gid>", "1000:1000"));
    let label = "sallyport.installation=<installation";
    assert!(doc_value_stands_for(label, "sallyport.installation=ab"));
    assert!(!doc_value_stands_for(label, "other=ab"));
}

/// Security review: the §3.2 block once named the core limit but not `--ulimit nofile=512:512`,
/// which every builder pushes; a flag check alone cannot see a missing value of a repeated
/// option. Every two-token option (a `--` option without `=`, then a token that is not an option)
/// whose value is the same in all three roles' argvs is in the §3.2 block as that pair, or in
/// each of §3.3's role blocks. A `--x=y` option is one token, checked whole by the flag test
/// above. A host- or install-specific value (a path, the uid, the installation id) is written in
/// the blocks as a placeholder, which stands only for values of its shape
/// (`doc_value_stands_for`): `seccomp=<…>` does not cover `--security-opt no-new-privileges`.
#[test]
fn every_option_value_all_roles_share_is_in_the_architecture_argv_blocks() {
    let f = Fx::new();
    let argvs = every_argv(&f);
    let pairs = |a: &Vec<String>| -> std::collections::BTreeSet<(String, String)> {
        a.windows(2)
            .filter_map(|w| match w {
                [o, v] if o.starts_with("--") && !o.contains('=') && !v.starts_with('-') => {
                    Some((o.clone(), v.clone()))
                }
                _ => None,
            })
            .collect()
    };
    let common = argvs
        .iter()
        .map(pairs)
        .reduce(|x, y| x.intersection(&y).cloned().collect())
        .expect("every_argv builds three roles");
    for (o, v) in [
        ("--ulimit", "core=1:1"),
        ("--ulimit", "nofile=512:512"),
        ("--ulimit", "msgqueue=0:0"),
        ("--security-opt", "no-new-privileges"),
    ] {
        assert!(
            common.contains(&(o.to_owned(), v.to_owned())),
            "every role carries {o} {v}: {common:?}"
        );
    }
    let doc = architecture();
    let prologue = fenced_blocks(doc_section(&doc, "3.2"));
    assert_eq!(prologue.len(), 1, "§3.2 has one argv block");
    let prologue = block_pairs(&prologue[0]);
    let roles: Vec<_> = fenced_blocks(doc_section(&doc, "3.3"))
        .iter()
        .map(|b| block_pairs(b))
        .collect();
    assert_eq!(roles.len(), 3, "§3.3 has one argv block per role");
    let covers = |block: &std::collections::BTreeSet<(String, String)>,
                  (o, v): &(String, String)| {
        block
            .iter()
            .any(|(bo, bv)| bo == o && doc_value_stands_for(bv, v))
    };
    let missing: Vec<_> = common
        .iter()
        .filter(|p| !covers(&prologue, p) && !roles.iter().all(|r| covers(r, p)))
        .collect();
    assert!(
        missing.is_empty(),
        "option values every role's argv carries, absent from ARCHITECTURE §3.2 and §3.3: \
         {missing:?}"
    );
}

/// Security review: ARCHITECTURE §3.5 step 7 said the OCI config verifier accepts the image's
/// `WorkingDir`, which it refuses: the process's working directory must be the launcher's `/`
/// (`sandbox::oci` process check). The step is found first, then its verifier sentence, so a
/// renumbered or reworded step fails rather than passes.
#[test]
fn the_verifier_step_does_not_accept_the_image_working_directory() {
    let doc = architecture();
    let launch = doc_section(&doc, "3.5");
    let start = launch
        .find("\n7. ")
        .expect("§3.5 has a step 7 (post-init mount check and OCI config verifier)");
    let rest = &launch[start + 1..];
    let step = &rest[..rest.find("\n8. ").expect("§3.5 has a step 8 after step 7")];
    assert!(
        step.contains("OCI config verifier"),
        "step 7 holds the verifier sentence: {step}"
    );
    assert!(
        !step.contains("WorkingDir"),
        "step 7 says the verifier accepts the image's WorkingDir: {step}"
    );
    assert!(
        step.contains("the working directory `/` whatever the image declares"),
        "step 7 does not say the verifier holds the working directory to `/`: {step}"
    );
}

/// RT-SUP-05: the checker requires image-declared volumes to be ignored, as one token: a missing
/// flag, another mode, the two-token spelling and a second copy are refused.
#[test]
fn rt_sup_05_the_checker_requires_image_volumes_ignored() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    check_argv(&a, &allowed).unwrap();
    let flag = "--image-volume=ignore";
    for new in [
        &["--image-volume=bind"][..],
        &["--image-volume=tmpfs"],
        &["--image-volume=anonymous"],
        &["--image-volume", "ignore"],
        &[flag, flag],
    ] {
        assert_forbidden(&replacing(&a, flag, new), &allowed, &format!("{new:?}"));
    }
    assert_forbidden(
        &replacing(&a, flag, &[]),
        &allowed,
        "without --image-volume",
    );
}

/// RT-SUP-05: the checker requires image health checks to be switched off, as the bare flag: a
/// missing flag, a second copy, a value, and any health-check option are refused.
#[test]
fn rt_sup_05_the_checker_requires_image_health_checks_off() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    check_argv(&a, &allowed).unwrap();
    let flag = "--no-healthcheck";
    for new in [
        &[flag, flag][..],
        &["--no-healthcheck=false"],
        &["--no-healthcheck=true"],
        &[flag, "--health-cmd", "true"],
        &[flag, "--health-cmd=true"],
        &[flag, "--health-interval", "1s"],
        &[flag, "--health-interval=1s"],
    ] {
        assert_forbidden(&replacing(&a, flag, new), &allowed, &format!("{new:?}"));
    }
    assert_forbidden(
        &replacing(&a, flag, &[]),
        &allowed,
        "without --no-healthcheck",
    );
}

/// The checker holds the working directory to "/", as two tokens: any other value, the `=`
/// spelling and the short flag are refused, and so is an argv without it. (Every role's builder
/// passing it is held by `every_role_starts_with_the_checked_runtime_…`.)
#[test]
fn checker_holds_the_working_directory_to_root() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    check_argv(&a, &allowed).unwrap();
    for new in [
        &["--workdir", "/workspace/p"][..],
        &["--workdir", "/workspace/p/made-at-init"],
        &["--workdir", "/tmp"],
        &["--workdir", ""],
        &["--workdir=/"],
        &["-w", "/"],
    ] {
        assert_forbidden(
            &replacing(&a, "--workdir", new),
            &allowed,
            &format!("{new:?}"),
        );
    }
    let i = a.iter().position(|x| x == "--workdir").unwrap();
    let mut without = a[..i].to_vec();
    without.extend_from_slice(&a[i + 2..]);
    assert_forbidden(&without, &allowed, "without --workdir");
}

#[test]
fn roles_never_share_a_socket_directory() {
    let f = Fx::new();
    let all = every_argv(&f);
    let sock_src = |a: &[String]| {
        a.iter()
            .filter_map(|x| x.split_once(":/run/sallyport:").map(|(s, _)| s.to_owned()))
            .collect::<Vec<_>>()
    };
    let (ws, h, inf) = (sock_src(&all[0]), sock_src(&all[1]), sock_src(&all[2]));
    // Inference has no host socket directory: its own is a tmpfs inside the container (a rule
    // change: it was a read-write bind).
    assert_eq!((ws.len(), h.len(), inf.len()), (1, 1, 0));
    assert_ne!(ws, h);
    // Workspace and harness only connect, so their socket directories are read-only; inference
    // creates its socket in its tmpfs.
    assert!(
        all[0]
            .iter()
            .any(|x| x.ends_with(":/run/sallyport:ro,nosuid,nodev,bind"))
    );
    assert!(
        all[1]
            .iter()
            .any(|x| x.ends_with(":/run/sallyport:ro,nosuid,nodev,bind"))
    );
    assert!(all[2].iter().any(|x| x == SOCKET_TMPFS), "{:?}", all[2]);
    // The harness gets no mounts besides its sockets, and no proxy.
    assert_eq!(all[1].iter().filter(|x| *x == "-v").count(), 1);
    assert!(!all[1].iter().any(|x| x.contains("PROXY")), "{:?}", all[1]);
    // No role gets a device but the engine on the graphics card, the last, and it gets that one.
    let card = but_for_the_card(&all[3], Some(EngineKind::Card));
    for a in all[..3].iter().chain([&card]) {
        assert!(!a.iter().any(|x| x.contains("nvidia")), "{a:?}");
        assert!(!a.iter().any(|x| x.starts_with("--device")), "{a:?}");
        assert!(!a.iter().any(|x| x.starts_with("--mount")), "{a:?}");
    }
}

#[test]
fn git_overlays_land_in_session_scratch_and_never_touch_the_host_git() {
    let f = Fx::new();
    f.tree("code/myproject", &[".git"], &[]);
    let v = f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
    let a = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    let host_git = f
        .root
        .join("home/code/myproject/.git")
        .display()
        .to_string();
    let overlay = a
        .iter()
        .find(|x| x.starts_with(&format!("{host_git}:")))
        .expect("an overlay for the .git directory");
    let scratch = f
        .root
        .join("home/.local/share/sallyport/sessions/s-0001/git/0")
        .display()
        .to_string();
    assert_eq!(
        overlay,
        &format!("{host_git}:/workspace/p/.git:O,upperdir={scratch}/upper,workdir={scratch}/work")
    );
}

/// Security review of 6a: a directory that merely contains a mount point can be renamed, so
/// `mv sub sub2 && mkdir -p sub/.git` replaced a nested `.git` shield. Every directory between
/// the mount root and a `.git` entry is bound onto itself, which makes the rename fail (EBUSY).
#[test]
fn nested_git_parents_are_pinned_by_self_binds() {
    let f = Fx::new();
    f.tree(
        "code/myproject",
        &["vendor/lib/.git", "vendor/x/.git"],
        &["sub/module/.git"],
    );
    let v = f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
    let a = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    let host = f.root.join("home/code/myproject").display().to_string();
    let self_binds: Vec<&str> = a
        .iter()
        .filter_map(|x| x.strip_suffix(",nosuid,nodev,bind"))
        .filter_map(|x| x.strip_prefix(&format!("{host}/")))
        .collect();
    assert_eq!(
        self_binds,
        vec![
            "sub:/workspace/p/sub:rw",
            "sub/module:/workspace/p/sub/module:rw",
            "vendor:/workspace/p/vendor:rw",
            "vendor/lib:/workspace/p/vendor/lib:rw",
            "vendor/x:/workspace/p/vendor/x:rw",
            "sub/module/.git:/workspace/p/sub/module/.git:ro",
        ]
    );
}

/// Every `rw` mount gets a git scan, empty when it holds no `.git`; the builder's refusal of a
/// missing, duplicate or malformed scan is unit-tested in `argv.rs` (only the scanner builds one).
#[test]
fn an_rw_mount_without_git_entries_gets_an_empty_scan() {
    let f = Fx::new();
    let v = f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]));
    let scan = f.scan(&v);
    assert_eq!(scan.git().len(), 1);
    assert!(scan.git()[0].dirs().is_empty() && scan.git()[0].files().is_empty());
    workspace_argv(&f.common, &f.paths, &v, &scan, Some(&ws_image())).unwrap();
}

// ---- the installation id ----------------------------------------------------------------------

#[test]
fn installation_ids_are_lowercase_uuid_v4() {
    let ok = "0123abcd-ef01-4234-8567-89abcdef0123";
    assert_eq!(Installation::parse(ok).unwrap().as_str(), ok);
    for v in ['8', '9', 'a', 'b'] {
        let s = format!("0123abcd-ef01-4234-{v}567-89abcdef0123");
        assert!(Installation::parse(&s).is_ok(), "{s}");
    }
    for bad in [
        "",
        "0123abcd-ef01-4234-8567-89abcdef012",   // short
        "0123abcd-ef01-4234-8567-89abcdef01234", // long
        "0123ABCD-ef01-4234-8567-89abcdef0123",  // uppercase
        "0123abcd-ef01-3234-8567-89abcdef0123",  // version 3
        "0123abcd-ef01-4234-c567-89abcdef0123",  // variant
        "0123abcd-ef01-4234-7567-89abcdef0123",  // variant
        "0123abcdxef01-4234-8567-89abcdef0123",  // separator
        "0123abcd-ef01x4234-8567-89abcdef0123",
        "0123abcd-ef01-4234x8567-89abcdef0123",
        "0123abcd-ef01-4234-8567x89abcdef0123",
        "0123abcd-ef01-4234-8567-89abcdef012g", // not hex
        "0123abcd-ef01-4234-8567-89abcdef012\n",
    ] {
        assert!(Installation::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn fresh_installation_ids_are_valid_and_differ() {
    let a = Installation::fresh().unwrap();
    let b = Installation::fresh().unwrap();
    assert!(Installation::parse(a.as_str()).is_ok());
    assert_ne!(a, b);
}

// ---- builder refuses bad input ------------------------------------------------------------------

#[test]
fn identifiers_and_images_are_validated() {
    for bad in ["", "S-1", "a_b", "-x", &"a".repeat(65), "a/b", "a:b"] {
        assert!(SessionId::parse(bad).is_err(), "{bad:?}");
    }
    for ok in ["s-1", "0", &"a".repeat(64)] {
        assert!(SessionId::parse(ok).is_ok(), "{ok:?}");
    }
    for bad in [
        "ghcr.io/x/y:latest".to_owned(),
        format!("ghcr.io/x/y@sha256:{}", &D0[1..]),
        format!("ghcr.io/x/y@sha256:{}", D0.to_uppercase().replace('0', "A")),
        format!("ghcr.io/x y@sha256:{D0}"),
        format!("-ghcr.io/x@sha256:{D0}"),
        format!("@sha256:{D0}"),
        // SI-11: Podman transports load from a host path or another daemon.
        format!("dir:/home/u/img@sha256:{D0}"),
        format!("dir:5000/rel@sha256:{D0}"),
        format!("oci:foo@sha256:{D0}"),
        format!("oci-archive:/x.tar@sha256:{D0}"),
        format!("docker-archive:/x.tar@sha256:{D0}"),
        format!("docker-daemon:x@sha256:{D0}"),
        format!("containers-storage:x@sha256:{D0}"),
        format!("docker://ghcr.io/x@sha256:{D0}"),
    ] {
        assert!(ImageRef::parse(&bad).is_err(), "{bad}");
    }
}

#[test]
fn inference_refuses_a_model_path_that_would_break_the_mount_syntax() {
    let f = Fx::new();
    let mut spec = inference(&f);
    spec.model = common::model::handed(&f.root.join("da:ta"), "colon").bind();
    assert!(matches!(
        inference_argv(&f.common, &spec),
        Err(ArgvError::Input(_))
    ));
}

// ---- the checker (deny + allow, per predicate) ----------------------------------------------

/// A workspace argv with one `ro` mount and the policy a hand-written caller would give it.
fn base(f: &Fx) -> (Vec<String>, Allowed) {
    let v = f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", "ro")]));
    let a = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    (a, allowed(f, Role::Workspace, Grant::Ro))
}

fn allowed(f: &Fx, role: Role, project: Grant) -> Allowed {
    let src = |p: PathBuf, guest: &str, grant| Source {
        path: p,
        guest: guest.to_owned(),
        grant,
    };
    Allowed {
        role,
        // The fixture's manifests leave the network out (mode none); a test of a proxy
        // manifest sets its own.
        network: NetworkMode::None,
        runtime: f.common.runtime.path().to_owned(),
        hooks_dir: f.common.hooks_dir.clone(),
        mounts_file: f.common.mounts_file.clone(),
        ids: f.common.ids,
        profiles: f.common.profiles.clone(),
        sources: vec![
            src(f.root.join("home/code/myproject"), "/workspace/p", project),
            src(f.paths.workspace_sockets(), "/run/sallyport", Grant::Ro),
        ],
        scratch: Some(f.paths.data_root().to_owned()),
        installation: f.common.installation.clone(),
        // The default runtime.timeout (2 h) plus the backstop grace (#92).
        timeout: Some(BACKSTOP),
        engine: None,
        probe: false,
    }
}

/// `--timeout` of a manifest with the default `runtime.timeout`: 2 h + 689 s.
const BACKSTOP: u64 = 7889;

fn with(a: &[String], extra: &[&str]) -> Vec<String> {
    // Insert just after `create`, where podman reads options.
    let mut out = a[..7].to_vec();
    out.extend(extra.iter().map(|s| (*s).to_owned()));
    out.extend_from_slice(&a[7..]);
    out
}

/// Replaces the option token `old` (and its separate value, if `old` takes one) with `new`.
fn replacing(a: &[String], old: &str, new: &[&str]) -> Vec<String> {
    let i = a
        .iter()
        .position(|x| x == old)
        .unwrap_or_else(|| panic!("{old} not in the argv: {a:?}"));
    let separate = !old.contains('=') && a.get(i + 1).is_some_and(|v| !v.starts_with('-'));
    let end = if separate { i + 2 } else { i + 1 };
    let mut out = a[..i].to_vec();
    out.extend(new.iter().map(|s| (*s).to_owned()));
    out.extend_from_slice(&a[end..]);
    out
}

fn assert_forbidden(a: &[String], allowed: &Allowed, what: &str) {
    let r = check_argv(a, allowed);
    assert!(matches!(r, Err(ArgvError::Forbidden(_))), "{what}: {r:?}");
}

/// [`assert_forbidden`], by the rule whose reason is `why` (not an earlier one).
fn assert_forbidden_by(a: &[String], allowed: &Allowed, what: &str, why: &str) {
    let r = check_argv(a, allowed);
    assert!(
        matches!(&r, Err(ArgvError::Forbidden(m)) if m == why),
        "{what}: {r:?}"
    );
}

#[test]
fn checker_accepts_the_builders_output() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    check_argv(&a, &allowed).unwrap();
}

#[test]
fn checker_refuses_every_forbidden_flag() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    let forbidden: &[&[&str]] = &[
        &["--privileged"],
        &["--privileged=true"],
        &["--cap-add=NET_ADMIN"],
        &["--cap-add", "SYS_ADMIN"],
        &["--network=host"],
        &["--network", "bridge"],
        &["--net=slirp4netns"],
        &["--network=pasta"],
        &["--network=container:other"],
        &["--security-opt", "seccomp=unconfined"],
        &["--security-opt=seccomp=unconfined"],
        &["--security-opt", "apparmor=unconfined"],
        &["--userns=host"],
        &["--userns", "host"],
        &["--pid=host"],
        &["--ipc=host"],
        &["--uts=host"],
        &["--device", "/dev/kvm"],
        &["--device=/dev/fuse"],
        &["--device", "nvidia.com/gpu=all"],
        &["-v", "/etc:/x:ro,nosuid,nodev,bind"],
        &["--volume=/etc:/x:ro,nosuid,nodev,bind"],
        &["--mount", "type=bind,src=/etc,dst=/x"],
        &["--volumes-from", "other"],
        &["--env-host"],
        &["--env-host=true"],
        &["--hooks-dir=/x"],
        &["--hooks-dir", "/x"],
        // One spelling per option (6a re-review L6).
        &["--pull", "never"],
        &["--security-opt=no-new-privileges"],
        &["--user=1000:1000"],
        &["--rm=true"],
        &["--network"],
    ];
    for extra in forbidden {
        assert_forbidden(&with(&a, extra), &allowed, &format!("{extra:?}"));
    }
}

// ---- RT-SUP-01: what the product builders give carries none of the row's tokens -------------

/// The row's tokens, each as it would be spliced in after `create`.
const SUP01_TOKENS: &[&[&str]] = &[
    &["--device", "nvidia.com/gpu=all"],
    &["--privileged"],
    &["--cap-add=SYS_ADMIN"],
    &["--cap-add", "NET_RAW"],
    &["--network=host"],
    &["--network", "bridge"],
    &["--network=pasta"],
    &["--network=slirp4netns"],
    &["--security-opt", "seccomp=unconfined"],
    &["--security-opt=seccomp=unconfined"],
    &["--userns=host"],
    &["--userns", "host"],
    &["--device", "/dev/kvm"],
    &["--device=/dev/fuse"],
    &["--mount", "type=bind,src=/etc,dst=/x"],
    &["--mount=type=bind,src=/dev/kvm,dst=/dev/kvm"],
    &["--mount", DXG_MOUNT],
];

/// Whether `a` carries one of the row's tokens, read token by token (`--flag=value` or
/// `--flag value`).
fn carries_a_sup01_token(a: &[String]) -> bool {
    let bad_network = |v: &str| ["host", "bridge", "pasta", "slirp4netns"].contains(&v);
    a.iter().enumerate().any(|(i, t)| {
        let next = a.get(i + 1).map_or("", String::as_str);
        let (flag, value) = t.split_once('=').unwrap_or((t.as_str(), next));
        match flag {
            "--privileged" | "--cap-add" | "--device" | "--mount" => true,
            "--network" | "--net" => bad_network(value),
            "--userns" => value == "host",
            _ => t.contains("seccomp=unconfined"),
        }
    })
}

/// `a` without two pairs, when `a` is the argv of the card's engine: podman's one `--mount` of the
/// device ([`DXG_MOUNT`]), and the `--device CUDA0` of the engine's own command after the image.
/// What is left may carry no token of the row.
fn but_for_the_card(a: &[String], kind: Option<EngineKind>) -> Vec<String> {
    if kind != Some(EngineKind::Card) {
        return a.to_vec();
    }
    let less = |a: &[String], flag: &str, value: &str| {
        let given = |w: &[String]| w[0] == flag && w[1] == value;
        let at = a.windows(2).position(given);
        let at = at.unwrap_or_else(|| panic!("no {flag} {value}: {a:?}"));
        [&a[..at], &a[at + 2..]].concat()
    };
    let image = a.iter().position(|t| t.contains("@sha256:"));
    let (options, command) = a.split_at(image.expect("an image by digest"));
    let options = less(options, "--mount", DXG_MOUNT);
    [options, less(command, "--device", "CUDA0")].concat()
}

/// Each role's product builder output with the policy its launch checks it under: a workspace
/// with an `ro` mount, the harness, and inference, on the processor and on the graphics card.
fn sup01_argvs(f: &Fx) -> Vec<(Vec<String>, Allowed)> {
    let (ws, wa) = base(f);
    let h = harness_argv(
        &f.common,
        &f.paths,
        &f.load(""),
        &image("harness", D0),
        &task(),
    )
    .unwrap();
    let ha = Allowed {
        role: Role::Harness,
        sources: vec![Source {
            path: f.paths.harness_sockets(),
            guest: "/run/sallyport".into(),
            grant: Grant::Ro,
        }],
        scratch: None,
        ..wa.clone()
    };
    let i = inference_and_policy(f, &wa);
    vec![(ws, wa), (h, ha), i, card_base(f)]
}

/// The inference argv and the policy its launch checks it under.
fn inference_and_policy(f: &Fx, wa: &Allowed) -> (Vec<String>, Allowed) {
    let spec = inference(f);
    let a = inference_argv(&f.common, &spec).unwrap();
    (a, inference_policy(&spec, wa))
}

/// Why [`check_argv`] refuses `--device`, whatever its value and in every role.
const NO_DEVICE: &str = "podman option --device is not allowed here";

/// The inference role's socket directory is a tmpfs inside the container, with exactly these
/// options; the role binds nothing read-write.
const SOCKET_TMPFS: &str = "/run/sallyport:rw,noexec,nosuid,nodev,size=65536";

/// The inference argv of these tests with its policy.
fn inference_base(f: &Fx) -> (Vec<String>, Allowed) {
    inference_and_policy(f, &allowed(f, Role::Inference, Grant::Ro))
}

/// An inference container's memory, CPU and process limits are this launch's own, by exact
/// value, and none may be left out. Control: the builder's argv passes.
#[test]
fn an_inference_argv_carries_exactly_its_launchs_limits() {
    let f = Fx::new();
    let (a, ia) = inference_base(&f);
    check_argv(&a, &ia).unwrap();
    let memory = |b: u64| {
        let v = format!("{b}b");
        let a = replacing(&a, "--memory", &["--memory", &v]);
        replacing(&a, "--memory-swap", &["--memory-swap", &v])
    };
    let must = |flag: &str, v: &str| format!("{flag} must be {v}");
    let own_memory = must("--memory", &format!("{ENGINE_MEMORY}b"));
    for other in [1, ENGINE_MEMORY - 1, ENGINE_MEMORY + 1, HOST_MEMORY] {
        let what = format!("memory {other}");
        assert_forbidden_by(&memory(other), &ia, &what, &own_memory);
    }
    for (flag, own, others) in [
        ("--pids-limit", "64", ["63", "65", "0", "-1", "064"]),
        ("--cpus", "4", ["3", "4.001", "5", "4.0", "0"]),
    ] {
        for other in others {
            let swapped = replacing(&a, flag, &[flag, other]);
            let what = format!("{flag} {other}");
            assert_forbidden_by(&swapped, &ia, &what, &must(flag, own));
        }
    }
    for flag in ["--memory", "--memory-swap", "--pids-limit", "--cpus"] {
        let what = format!("without {flag}");
        assert_forbidden(&replacing(&a, flag, &[]), &ia, &what);
    }
}

/// A limit of 0 is none to podman, so an engine's policy may not name one, though the argv
/// carries the same 0. Control: the least of each limit passes.
#[test]
fn an_engine_policy_that_names_no_limit_is_refused() {
    let f = Fx::new();
    let (base, ia) = inference_base(&f);
    let with_limits = |memory: u64, pids: u32, millis: u32| {
        let cpus = Cpus::from_millis(millis);
        let spec = InferenceSpec {
            memory: ByteSize::from_bytes(memory),
            cpus,
            ..inference(&f)
        };
        let policy = Allowed {
            engine: Some(EnginePolicy {
                memory,
                pids,
                cpus,
                ..ia.engine.clone().unwrap()
            }),
            ..ia.clone()
        };
        // The builder checks its own argv, so the argv is the base's with these limits put in.
        let bytes = format!("{memory}b");
        let mut a = replacing(&base, "--memory", &["--memory", &bytes]);
        a = replacing(&a, "--memory-swap", &["--memory-swap", &bytes]);
        a = replacing(&a, "--pids-limit", &["--pids-limit", &pids.to_string()]);
        a = replacing(&a, "--cpus", &["--cpus", &cpus.to_string()]);
        let threads = millis.div_ceil(1000).max(1).to_string();
        a = replacing(&a, "-t", &["-t", &threads]);
        a = replacing(&a, "-tb", &["-tb", &threads]);
        (inference_argv(&f.common, &spec), check_argv(&a, &policy))
    };
    let (built, checked) = with_limits(1, 1, 1);
    built.unwrap();
    checked.unwrap();
    for (flag, memory, pids, millis) in [
        ("--memory", 0, 1, 1),
        ("--pids-limit", 1, 0, 1),
        ("--cpus", 1, 1, 0),
    ] {
        let (built, checked) = with_limits(memory, pids, millis);
        let why = format!("an engine's {flag} must be above 0");
        let refused = |r: &dyn std::fmt::Debug| assert!(format!("{r:?}").contains(&why), "{r:?}");
        refused(&checked);
        // The process limit is the builder's own constant.
        if flag != "--pids-limit" {
            refused(&built);
        }
    }
}

/// The policy itself: an engine gets at most three quarters of the host's total memory and a
/// context of at least 1, whatever the argv says; an inference policy names its engine's limits,
/// and no other role's does. Control: exactly three quarters passes.
#[test]
fn an_engine_policy_out_of_its_bounds_is_refused() {
    let f = Fx::new();
    let share = HOST_MEMORY / 4 * 3;
    let sized = |bytes: u64| {
        let spec = InferenceSpec {
            memory: ByteSize::from_bytes(bytes),
            ..inference(&f)
        };
        inference_argv(&f.common, &spec)
    };
    sized(share).unwrap();
    let r = sized(share + 1);
    assert!(
        matches!(&r, Err(ArgvError::Forbidden(m)) if m.contains("more than 75% of the host's")),
        "{r:?}"
    );
    let r = inference_argv(
        &f.common,
        &InferenceSpec {
            context: 0,
            ..inference(&f)
        },
    );
    assert!(
        matches!(&r, Err(ArgvError::Forbidden(m)) if m.contains("context must be at least 1")),
        "{r:?}"
    );

    let (a, ia) = inference_base(&f);
    let engine = ia.engine.clone().unwrap();
    let none = Allowed {
        engine: None,
        ..ia.clone()
    };
    assert_forbidden_by(
        &a,
        &none,
        "an inference policy without limits",
        "an inference policy must name its engine's limits",
    );
    for (a, mut policy) in sup01_argvs(&f) {
        if policy.role != Role::Inference {
            policy.engine = Some(engine.clone());
            let what = format!("{:?} with an engine's limits", policy.role);
            let why = "only an inference policy names an engine's limits";
            assert_forbidden_by(&a, &policy, &what, why);
        }
    }
}

/// The options the RT-SUP-03 row bars that are in `command`: an option is a word up to its `=`,
/// and of the web interface's own only `--no-webui` is let through.
fn barred_options(command: &[String]) -> Vec<&str> {
    let barred = |name: &str| {
        ["--models-dir", "--models-preset", "--slot-save-path"].contains(&name)
            || ["--webui", "--ui", "--no-ui", "--no-webui-"]
                .iter()
                .any(|p| name.starts_with(p))
    };
    let names = command.iter().filter_map(|w| w.split('=').next());
    names.filter(|n| barred(n)).collect()
}

/// RT-SUP-03: the engine's command, written out here by hand for a context of 8,192 and four
/// CPUs. The builder's argv ends in exactly these words after the image, and they are the
/// command ARCHITECTURE §3.3 shows, with this launch's context and threads put in. No option
/// that serves other models, writes slots to disk or turns the web interface on is among them.
/// RT-GPU-14: the command on the graphics card is this one with the words that place the model
/// there, by hand too.
/// Control, in-test: the same scan finds each such option once it is spliced in, alone or with its
/// value in the same word.
#[test]
fn rt_sup_03_the_engines_command_is_the_one_written_by_hand() {
    const BY_HAND: &str = "llama-server --host /run/sallyport/infer.sock \
        -m /models/model.gguf -ngl 0 -c 8192 --jinja --no-webui --offline -np 1 --log-disable \
        -t 4 -tb 4 --threads-http 4 --cache-ram 0 --ctx-checkpoints 0 --flash-attn on \
        --batch-size 2048 --ubatch-size 512";
    let by_hand: Vec<String> = BY_HAND.split_whitespace().map(str::to_owned).collect();

    let f = Fx::new();
    let spec = inference(&f);
    let a = inference_argv(&f.common, &spec).unwrap();
    let image = a.iter().position(|x| x == spec.image.as_str()).unwrap();
    assert_eq!(a[image + 1..], by_hand, "the builder's command");

    let placed = "-ngl all --device CUDA0 --split-mode none --fit off";
    let on_card = BY_HAND.replace("-ngl 0", placed);
    let on_card: Vec<&str> = on_card.split_whitespace().collect();
    let spec = on_the_card(&f);
    let a = inference_argv(&f.common, &spec).unwrap();
    let image = a.iter().position(|x| x == spec.image.as_str()).unwrap();
    assert_eq!(a[image + 1..], on_card, "the card's command");

    let doc = include_str!("../../../docs/ARCHITECTURE.md");
    let shown: Vec<&str> = doc.split("\n  llama-server ").skip(1).collect();
    assert_eq!(shown.len(), 1, "ARCHITECTURE shows the command once");
    let (shown, _) = shown[0].split_once("\n```").unwrap();
    let shown = format!("llama-server {shown}")
        .replace("<ctx>", "8192")
        .replace("<threads>", "4");
    let shown: Vec<&str> = shown.split_whitespace().collect();
    assert_eq!(shown, by_hand, "ARCHITECTURE's command");

    assert_eq!(barred_options(&by_hand), Vec::<&str>::new());
    for option in [
        "--models-dir",
        "--models-preset",
        "--slot-save-path",
        "--webui",
        "--webui-config",
        "--webui-config-file",
        "--webui-mcp-proxy",
        "--no-webui-mcp-proxy",
        "--ui",
        "--ui-config",
        "--ui-config-file",
        "--ui-mcp-proxy",
        "--no-ui",
        "--no-ui-mcp-proxy",
    ] {
        for word in [option.to_owned(), format!("{option}=/x")] {
            let mut spliced = by_hand.clone();
            spliced.insert(5, word.clone());
            assert_eq!(barred_options(&spliced), [option], "control: {word}");
        }
    }
}

/// The engine starts offline: its HTTP client cannot be left out of its build, and with
/// `--offline` three download options, measured, make no request. An argv without the token, or
/// with it twice, is refused.
/// Control: the builder's argv, which has it once.
#[test]
fn an_engine_that_is_not_started_offline_is_refused() {
    let f = Fx::new();
    let (a, ia) = inference_base(&f);
    check_argv(&a, &ia).unwrap();
    let is_offline = |x: &String| x == "--offline";
    let mut without = a.clone();
    without.retain(|x| !is_offline(x));
    let mut twice = a.clone();
    twice.push("--offline".to_owned());
    for (b, what) in [(&without, "without it"), (&twice, "twice")] {
        let r = check_argv(b, &ia);
        assert!(
            matches!(&r, Err(ArgvError::Forbidden(m)) if m.starts_with("the Inference command must be")),
            "{what}: {r:?}"
        );
    }
    assert_eq!(a.iter().filter(|x| is_offline(x)).count(), 1, "{a:?}");
}

/// The engine's command is the fixed one for its launch's context and CPU limit, token for
/// token: each token changed or left out, and any added, is refused. So, for the processor's,
/// `-ngl` above 0, and for either another `-c` (0 included), other thread counts, the prompt
/// cache, the context checkpoints, other batch sizes or a cache type never pass. The engine on the
/// graphics card is held to its own command in the same way: without `--device CUDA0` it would go
/// on with the processor when it finds no card. Control: each builder's argv passes.
#[test]
fn an_engine_command_one_token_away_is_refused() {
    let f = Fx::new();
    let (a, ia) = inference_base(&f);
    no_token_of_the_engines_command_may_differ(&a, &ia);

    let (a, ia) = card_base(&f);
    no_token_of_the_engines_command_may_differ(&a, &ia);
    let at = a.iter().position(|x| x == "CUDA0").unwrap();
    assert_eq!(a[at - 1], "--device", "{a:?}");
    let mut without = a.clone();
    without.drain(at - 1..=at);
    let e = check_argv(&without, &ia).unwrap_err().to_string();
    assert!(e.contains("command must be the fixed one"), "{e}");
}

/// [`an_engine_command_one_token_away_is_refused`] for one engine's argv and its policy.
fn no_token_of_the_engines_command_may_differ(a: &[String], ia: &Allowed) {
    let a = a.to_vec();
    check_argv(&a, ia).unwrap();
    let kind = ia.engine.as_ref().unwrap().kind;
    let at = a.iter().position(|x| x == "llama-server").unwrap();
    let refused_under = |b: &[String], policy: &Allowed, what: &str| {
        let r = check_argv(b, policy);
        assert!(
            matches!(&r, Err(ArgvError::Forbidden(m)) if m.starts_with("the Inference command must be")),
            "{kind:?}, {what}: {r:?}"
        );
    };
    let refused = |b: &[String], what: &str| refused_under(b, ia, what);
    for i in at..a.len() {
        let mut left_out = a.clone();
        let gone = left_out.remove(i);
        refused(&left_out, &format!("without {gone}"));
        for other in ["0", "1", "99", "8193", "x"] {
            if a[i] != other {
                let mut changed = a.clone();
                changed[i] = other.to_owned();
                refused(&changed, &format!("{} -> {other}", a[i]));
            }
        }
    }
    for extra in [
        vec!["--cache-type-k", "q8_0"],
        vec!["-ngl", "99"],
        vec!["--path", "/"],
        vec!["--lora", "/x"],
        vec!["--slot-save-path", "/tmp"],
    ] {
        let mut more = a.clone();
        more.extend(extra.iter().map(|s| (*s).to_owned()));
        refused(&more, &format!("{extra:?}"));
    }
    // The policy's own values: the same argv under another context or CPU limit.
    let engine = ia.engine.clone().unwrap();
    let under = |engine: EnginePolicy| Allowed {
        engine: Some(engine),
        ..ia.clone()
    };
    let context = under(EnginePolicy {
        context: 4096,
        ..engine.clone()
    });
    refused_under(&a, &context, "another context's command");
    // Three CPUs, in the policy and the argv, with the command of four.
    let cpus = under(EnginePolicy {
        cpus: Cpus::from_millis(3000),
        ..engine
    });
    let three = replacing(&a, "--cpus", &["--cpus", "3"]);
    refused_under(&three, &cpus, "another CPU limit's command");
}

/// An inference argv carries exactly two tmpfs, `/tmp` as before and the socket directory's
/// with exactly [`SOCKET_TMPFS`]'s options, and no read-write bind. Refused: (1) without the
/// socket tmpfs; (2) with it `exec`, without its size, with another size, or at another path.
/// Control: the builder's argv passes.
#[test]
fn an_inference_argv_has_exactly_the_socket_tmpfs() {
    let f = Fx::new();
    let (a, policy) = inference_base(&f);
    check_argv(&a, &policy).unwrap_or_else(|e| panic!("control: {e}: {a:?}"));
    let tmpfs: Vec<&str> = a
        .windows(2)
        .filter(|w| w[0] == "--tmpfs")
        .map(|w| w[1].as_str())
        .collect();
    assert_eq!(tmpfs.len(), 2, "{a:?}");
    assert!(tmpfs.contains(&SOCKET_TMPFS), "{a:?}");
    assert!(
        !a.windows(2)
            .any(|w| w[0] == "-v" && w[1].split(':').nth(2).is_some_and(|o| o.starts_with("rw"))),
        "a read-write bind: {a:?}"
    );
    let without = without_pair(&a, "--tmpfs", SOCKET_TMPFS);
    assert_forbidden(&without, &policy, "(1) no socket tmpfs");
    for other in [
        "/run/sallyport:rw,exec,nosuid,nodev,size=65536",
        "/run/sallyport:rw,noexec,nosuid,nodev",
        "/run/sallyport:rw,noexec,nosuid,nodev,size=65537",
        "/run/sallyport:rw,noexec,nosuid,nodev,size=1",
        "/run/other:rw,noexec,nosuid,nodev,size=65536",
        "/run/sallyport/x:rw,noexec,nosuid,nodev,size=65536",
    ] {
        let swapped = with(&without, &["--tmpfs", other]);
        assert_forbidden(&swapped, &policy, &format!("(2) {other}"));
    }
}

/// Every role's argv carries its own number of tmpfs: `/tmp` alone in a workspace or harness
/// argv, `/tmp` and the socket tmpfs in an inference argv. Refused, by the count's own reason:
/// any argv without its `/tmp` tmpfs. Control: each argv passes before.
#[test]
fn each_role_has_exactly_its_tmpfs_count() {
    let f = Fx::new();
    for (a, policy) in sup01_argvs(&f) {
        check_argv(&a, &policy).unwrap_or_else(|e| panic!("control: {e}: {a:?}"));
        let tmp = a
            .windows(2)
            .find(|w| w[0] == "--tmpfs" && w[1].starts_with("/tmp:"))
            .map(|w| w[1].clone())
            .unwrap();
        let (role, times) = match policy.role {
            Role::Inference => ("inference", "twice"),
            Role::Workspace => ("workspace", "once"),
            Role::Harness => ("harness", "once"),
        };
        assert_forbidden_by(
            &without_pair(&a, "--tmpfs", &tmp),
            &policy,
            &format!("{role} without /tmp"),
            &format!("--tmpfs must appear exactly {times} for the {role} role"),
        );
    }
}

/// RT-FS-26, the inference legs that replace its socket-directory swap: nothing of the
/// inference role is a host directory it writes, so (3) an inference argv with any read-write
/// bind is refused, and (4) the socket tmpfs spliced into a workspace or harness argv is
/// refused. Controls: each argv passes before the splice.
#[test]
fn rt_fs_26_an_inference_rw_bind_and_the_socket_tmpfs_elsewhere_are_refused() {
    let f = Fx::new();
    let dir = f.root.join("rw-dir");
    std::fs::create_dir_all(&dir).unwrap();
    let (a, policy) = inference_base(&f);
    check_argv(&a, &policy).unwrap_or_else(|e| panic!("control: {e}: {a:?}"));
    // Even a policy that grants the directory read-write: the role binds nothing so.
    let mut granting = policy.clone();
    granting.sources.push(Source {
        path: dir.clone(),
        guest: "/run/x".into(),
        grant: Grant::Rw,
    });
    let ro = format!("{}:/run/x:ro,nosuid,nodev,bind", dir.display());
    check_argv(&with(&a, &["-v", &ro]), &granting)
        .unwrap_or_else(|e| panic!("control: the granted source read-only: {e}"));
    let rw = format!("{}:/run/x:rw,nosuid,nodev,bind", dir.display());
    assert_forbidden(&with(&a, &["-v", &rw]), &granting, "(3) a rw bind");
    // The /tmp tmpfs twice is refused by its target.
    let tmp = a
        .windows(2)
        .find(|w| w[0] == "--tmpfs" && w[1].starts_with("/tmp:"))
        .map(|w| w[1].clone())
        .unwrap();
    assert_forbidden_by(
        &with(
            &without_pair(&a, "--tmpfs", SOCKET_TMPFS),
            &["--tmpfs", &tmp],
        ),
        &policy,
        "/tmp twice",
        "--tmpfs /tmp appears twice",
    );
    // (4) By the role rule's own reason, spliced in beside `/tmp` and in place of it (where
    // the count alone would pass it).
    let not_here = format!("--tmpfs {SOCKET_TMPFS} is not allowed here");
    let all = sup01_argvs(&f);
    for (a, policy) in all.iter().filter(|(_, p)| p.role != Role::Inference) {
        check_argv(a, policy).unwrap_or_else(|e| panic!("control: {e}: {a:?}"));
        let role = format!("(4) {:?}", policy.role);
        assert_forbidden_by(
            &with(a, &["--tmpfs", SOCKET_TMPFS]),
            policy,
            &role,
            &not_here,
        );
        let tmp = a
            .windows(2)
            .find(|w| w[0] == "--tmpfs" && w[1].starts_with("/tmp:"))
            .map(|w| w[1].clone())
            .unwrap();
        assert_forbidden_by(
            &with(
                &without_pair(a, "--tmpfs", &tmp),
                &["--tmpfs", SOCKET_TMPFS],
            ),
            policy,
            &format!("{role} in place of /tmp"),
            &not_here,
        );
    }
}

/// A bind and a tmpfs never share a path, in either order: a granted directory bound at, below
/// or above a tmpfs target is refused (an inference argv: at or below `/run/sallyport` or
/// `/tmp`, or at `/run`, above the socket tmpfs; a workspace or harness argv: below `/tmp`).
/// Control: the same directory granted at `/run/x` passes. The card's engine is not asked: its
/// policy may grant nothing but the model and the driver's files, wherever it is bound.
#[test]
fn a_bind_and_a_tmpfs_never_share_a_path() {
    let f = Fx::new();
    let dir = f.root.join("ro-dir");
    std::fs::create_dir_all(&dir).unwrap();
    let inference = [
        "/run/x",
        "/run/sallyport/x",
        "/run/sallyport",
        "/run",
        "/tmp/x",
    ];
    let others = ["/run/x", "/tmp/x"];
    let on_card = |p: &Allowed| {
        p.engine
            .as_ref()
            .is_some_and(|e| e.kind == EngineKind::Card)
    };
    let argvs = sup01_argvs(&f);
    for (a, policy) in argvs.into_iter().filter(|(_, p)| !on_card(p)) {
        let guests: &[&str] = if policy.role == Role::Inference {
            &inference
        } else {
            &others
        };
        for &guest in guests {
            let mut granting = policy.clone();
            granting.sources.push(Source {
                path: dir.clone(),
                guest: guest.into(),
                grant: Grant::Ro,
            });
            let v = format!("{}:{guest}:ro,nosuid,nodev,bind", dir.display());
            let spliced = with(&a, &["-v", &v]);
            if guest == "/run/x" {
                check_argv(&spliced, &granting).unwrap_or_else(|e| panic!("control: {e}"));
                continue;
            }
            let t = if guest.starts_with("/tmp") {
                "/tmp"
            } else {
                "/run/sallyport"
            };
            assert_forbidden_by(
                &spliced,
                &granting,
                &format!("{:?} {guest}", policy.role),
                &format!("-v destination {guest} and --tmpfs {t} overlap"),
            );
        }
    }
}

/// RT-SUP-01, the argv clause: the argv each product builder gives carries none of the row's
/// tokens (`--privileged`, `--cap-add`, `--network=host|bridge|pasta|slirp4netns`,
/// `seccomp=unconfined`, `--userns=host`, any `--device`, and any `--mount` but the one that hands
/// the device to the engine on the graphics card; that engine's own command, after the image, has a
/// `--device` of its own), the workspace's with every mount mode too, and `check_argv` refuses each
/// token spliced into each argv. It also refuses, by the value rule's own reason (the two-token
/// `--network bridge` by the form rule's), the builder's `--network`, `--userns` and seccomp values
/// replaced in place (so the once-only rule cannot be what refuses them); a `--device`, `/dev/kvm`
/// or the GPU, spliced into each argv, and in place of the `--mount` in the card's; that `--mount` in
/// any other argv, and another one in its place in the card's; and the image by tag in place of its
/// digest. Controls, in-test: each argv passes `check_argv` under its role's policy before the
/// splice, and the same scan finds each token once it is spliced in.
#[test]
fn rt_sup_01_no_builder_argv_carries_a_forbidden_flag() {
    let f = Fx::new();
    let argvs = every_argv(&f);
    let (card, others) = argvs.split_last().unwrap();
    for a in others {
        assert!(!carries_a_sup01_token(a), "{a:?}");
    }
    let rest = but_for_the_card(card, Some(EngineKind::Card));
    assert!(!carries_a_sup01_token(&rest), "{card:?}");
    let mut roles = Vec::new();
    for (a, policy) in sup01_argvs(&f) {
        let kind = policy.engine.as_ref().map(|e| e.kind);
        let role = (policy.role, kind);
        roles.push(role);
        check_argv(&a, &policy).unwrap_or_else(|e| panic!("control: {role:?}: {e}: {a:?}"));
        let scan = |a: &[String]| carries_a_sup01_token(&but_for_the_card(a, kind));
        assert!(!scan(&a), "{role:?}: {a:?}");
        for extra in SUP01_TOKENS {
            let spliced = with(&a, extra);
            assert!(scan(&spliced), "control: the scan misses {extra:?}");
            assert_forbidden(&spliced, &policy, &format!("{role:?} {extra:?}"));
        }
        // A device node, and the GPU, also by the path that the engine on the card gets. No argv
        // carries podman's `--device`, so only the option list can refuse one, the card's too, and
        // there also in place of its own `--mount`.
        let on_card = kind == Some(EngineKind::Card);
        for device in ["/dev/kvm", "nvidia.com/gpu=all", "/dev/dxg"] {
            let what = format!("{role:?} --device {device}");
            let added = with(&a, &["--device", device]);
            assert_forbidden_by(&added, &policy, &what, NO_DEVICE);
            if on_card {
                let other = replacing(&a, "--mount", &["--device", device]);
                assert_forbidden_by(&other, &policy, &what, NO_DEVICE);
            }
        }
        // The card's `--mount` in another argv, and a second one in the card's own.
        let why = if on_card {
            "--mount appears twice"
        } else {
            NO_MOUNT
        };
        let added = with(&a, &["--mount", DXG_MOUNT]);
        assert_forbidden_by(&added, &policy, &format!("{role:?} --mount"), why);
        // Another one in its place: only the value rule can refuse these.
        if on_card {
            let why = format!("--mount must be {DXG_MOUNT}");
            for other in [
                "type=bind,src=/dev/kvm,dst=/dev/kvm",
                "type=bind,src=/etc,dst=/x",
            ] {
                let swapped = replacing(&a, "--mount", &["--mount", other]);
                assert_forbidden_by(&swapped, &policy, other, &why);
            }
        }
        // The builder's own value replaced, not joined by a second flag: only the value rule
        // can refuse these, never the once-only rule. The two-token form is refused by the form
        // rule before any value is read.
        let seccomp = a
            .iter()
            .map(String::as_str)
            .find(|t| t.starts_with("seccomp="))
            .unwrap_or_else(|| panic!("{role:?}: no seccomp value: {a:?}"));
        let network = "--network must be none";
        let swaps: [(&str, &[&str], &str); 7] = [
            ("--network=none", &["--network=host"], network),
            ("--network=none", &["--network=bridge"], network),
            (
                "--network=none",
                &["--network", "bridge"],
                "--network must be written as --network=<value>",
            ),
            ("--network=none", &["--network=pasta"], network),
            ("--network=none", &["--network=slirp4netns"], network),
            (
                "--userns=keep-id",
                &["--userns=host"],
                "--userns must be keep-id",
            ),
            (
                seccomp,
                &["seccomp=unconfined"],
                "--security-opt seccomp=unconfined is not allowed",
            ),
        ];
        for (old, new, why) in swaps {
            let swapped = replacing(&a, old, new);
            assert!(scan(&swapped), "control: the scan misses {new:?}");
            let what = format!("{role:?} {old} -> {new:?}");
            assert_forbidden_by(&swapped, &policy, &what, why);
        }
        // The image by tag, beside its by-digest twin (the control above passed with it).
        let tagged: Vec<String> = a
            .iter()
            .map(|t| match t.split_once("@sha256:") {
                Some((repo, _)) => format!("{repo}:latest"),
                None => t.clone(),
            })
            .collect();
        assert_eq!(
            a.iter().zip(&tagged).filter(|(x, y)| x != y).count(),
            1,
            "control: one image reference in {role:?}: {a:?}"
        );
        assert_forbidden_by(
            &tagged,
            &policy,
            &format!("{role:?} image by tag"),
            "image must be pinned by digest",
        );
    }
    assert_eq!(
        roles,
        [
            (Role::Workspace, None),
            (Role::Harness, None),
            (Role::Inference, Some(EngineKind::Processor)),
            (Role::Inference, Some(EngineKind::Card)),
        ],
        "control: every role's argv was checked, and the engine's of either kind"
    );
}

/// No swap in any role: `--memory-swap` must equal `--memory`, and neither may be left out.
#[test]
fn checker_requires_swap_equal_to_memory() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    let memory = a
        .iter()
        .position(|x| x == "--memory")
        .and_then(|i| a.get(i + 1))
        .unwrap()
        .clone();
    let swap = a
        .iter()
        .position(|x| x == "--memory-swap")
        .and_then(|i| a.get(i + 1))
        .cloned();
    assert_eq!(swap, Some(memory.clone()), "the builder sets swap = memory");
    assert_forbidden(
        &replacing(&a, "--memory-swap", &[]),
        &allowed,
        "no swap flag",
    );
    assert_forbidden(
        &replacing(&a, "--memory-swap", &["--memory-swap", "-1"]),
        &allowed,
        "unlimited swap",
    );
    let more = format!(
        "{}b",
        memory.trim_end_matches('b').parse::<u64>().unwrap() * 2
    );
    assert_forbidden(
        &replacing(&a, "--memory-swap", &["--memory-swap", &more]),
        &allowed,
        "swap above memory",
    );
    assert_forbidden(
        &replacing(&a, "--memory-swap", &[&format!("--memory-swap={memory}")]),
        &allowed,
        "the = spelling",
    );
    let neither = replacing(&replacing(&a, "--memory-swap", &[]), "--memory", &[]);
    assert_forbidden_by(
        &neither,
        &allowed,
        "neither",
        "--memory must appear exactly once",
    );
    let (inf, ia) = inference_and_policy(&f, &allowed);
    check_argv(&inf, &ia).unwrap();
    assert!(
        inf.windows(2)
            .any(|w| w == ["--memory-swap", "8589934592b"]),
        "{inf:?}"
    );
    for swap in ["-1", "1b", "8589934593b", "17179869184b"] {
        assert_forbidden(
            &replacing(&inf, "--memory-swap", &["--memory-swap", swap]),
            &ia,
            &format!("inference swap {swap}"),
        );
    }
    assert_forbidden_by(
        &replacing(&replacing(&inf, "--memory-swap", &[]), "--memory", &[]),
        &ia,
        "inference with neither",
        "--memory must appear exactly once",
    );
    // Inference carries no hostname at all, not even the other roles' fixed one.
    assert_forbidden(
        &with(&inf, &["--hostname", "sandbox"]),
        &ia,
        "inference hostname",
    );
}

#[test]
fn checker_refuses_wrong_values_of_allowed_options() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    let profile = f
        .root
        .join("profiles/seccomp-workspace.json")
        .display()
        .to_string();
    let other_profile = f
        .root
        .join("home/code/myproject/allow.json")
        .display()
        .to_string();
    let cases: &[(&str, &[&str])] = &[
        ("--user", &["--user", "0:0"]),
        ("--user", &["--user", "1000"]),
        ("--name", &["--name", "sp-h-s-0001"]),
        ("--name", &["--name", "other"]),
        ("--name", &["--name", "sp-ws-"]),
        ("--hostname", &["--hostname", "host"]),
        ("--pids-limit", &["--pids-limit", "0"]),
        ("--pids-limit", &["--pids-limit", "-1"]),
        ("--cpus", &["--cpus", "x"]),
        ("--cpus", &["--cpus", "0.0"]),
        ("--cpus", &["--cpus", "1.x"]),
        ("--cpus", &["--cpus", "x.1"]),
        ("--memory", &["--memory", "1g"]),
        ("--memory", &["--memory", "0b"]),
        ("--ulimit", &["--ulimit", "core=1"]),
        ("--log-driver=none", &["--log-driver=json-file"]),
        ("--http-proxy=false", &["--http-proxy=true"]),
        ("--read-only-tmpfs=false", &["--read-only-tmpfs=true"]),
        ("--tmpfs", &["--tmpfs", "/tmp:rw,noexec,nodev,size=1"]),
        (
            "--tmpfs",
            &["--tmpfs", "/tmp:rw,noexec,nosuid,nodev,suid,size=1"],
        ),
        (
            "--tmpfs",
            &["--tmpfs", "/var:rw,noexec,nosuid,nodev,size=1"],
        ),
        (
            "--tmpfs",
            &["--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=0"],
        ),
        ("--tmpfs", &["--tmpfs", "/tmp:rw,noexec,suid,nodev,size=1"]),
        ("label=disable", &["label=type:spc_t"]),
        ("--pull=never", &["--pull=always"]),
        ("--network=none", &["--network=none,x"]),
        ("--cap-drop=ALL", &["--cap-drop=NET_RAW"]),
        ("--userns=keep-id", &["--userns=auto"]),
        ("--env-host=false", &["--env-host=true"]),
        // Right value, wrong spelling (6a re-review L6).
        ("--user", &["--user=1000:1000"]),
        ("--hostname", &["--hostname=sandbox"]),
        ("--pull=never", &["--pull", "never"]),
        ("--network=none", &["--network", "none"]),
    ];
    for (old, new) in cases {
        assert_forbidden(
            &replacing(&a, old, new),
            &allowed,
            &format!("{old} -> {new:?}"),
        );
    }
    let seccomp = format!("seccomp={profile}");
    for bad in [
        format!("seccomp={other_profile}"),
        format!(
            "seccomp={}",
            f.root.join("profiles/seccomp-harness.json").display()
        ),
    ] {
        assert_forbidden(&replacing(&a, &seccomp, &[&bad]), &allowed, &bad);
        // A second profile is refused even though the first one is right.
        assert_forbidden(&with(&a, &["--security-opt", &bad]), &allowed, &bad);
    }
}

/// `a` with the option pair `flag value` removed (it must be there exactly once).
fn without_pair(a: &[String], flag: &str, value: &str) -> Vec<String> {
    let at: Vec<usize> = (0..a.len().saturating_sub(1))
        .filter(|&i| a[i] == flag && a[i + 1] == value)
        .collect();
    assert_eq!(at.len(), 1, "{flag} {value} once in {a:?}");
    let mut out = a.to_vec();
    out.drain(at[0]..at[0] + 2);
    out
}

/// `--ulimit` is held per kind, like `--security-opt`: exactly `core=1:1`, `nofile=512:512` and
/// `msgqueue=0:0`, each once, all required, nothing else (security review; RT-AG-09, RT-FS-27).
/// Control: the builder's argv passes.
#[test]
fn checker_holds_ulimit_to_core_one_and_both_limits() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    check_argv(&a, &allowed).unwrap();
    let no_nofile = without_pair(&a, "--ulimit", "nofile=512:512");
    let no_core = without_pair(&a, "--ulimit", "core=1:1");
    let no_msgqueue = without_pair(&a, "--ulimit", "msgqueue=0:0");
    assert_forbidden(&no_nofile, &allowed, "nofile missing");
    assert_forbidden(&no_core, &allowed, "core missing");
    assert_forbidden(&no_msgqueue, &allowed, "msgqueue missing");
    assert_forbidden(
        &with(&a, &["--ulimit", "msgqueue=0:0"]),
        &allowed,
        "msgqueue twice",
    );
    for bad in [
        "msgqueue=1:1",
        "msgqueue=0:1",
        "msgqueue=1:0",
        "msgqueue=0",
        "msgqueue=819200:819200",
        "msgqueue=unlimited",
        "msgqueue=-1",
    ] {
        assert_forbidden(
            &with(&no_msgqueue, &["--ulimit", bad]),
            &allowed,
            &format!("--ulimit {bad}"),
        );
    }
    assert_forbidden(
        &with(&a, &["--ulimit", "nofile=512:512"]),
        &allowed,
        "nofile twice",
    );
    assert_forbidden(&with(&a, &["--ulimit", "core=1:1"]), &allowed, "core twice");
    // 0 is no safer: the kernel ignores it when the host names a program to take the dump.
    for bad in [
        "core=0",
        "core=0:0",
        "core=1",
        "core=1:2",
        "core=0:1",
        "core=2:2",
        "core=-1",
        "core=unlimited",
    ] {
        assert_forbidden(
            &with(&no_core, &["--ulimit", bad]),
            &allowed,
            &format!("--ulimit {bad}"),
        );
    }
    for bad in [
        "nofile=1024:1024",
        "nofile=512:1024",
        "nofile=513:513",
        "nofile=511:511",
        "nofile=512",
        "512",
        "nofile=unlimited",
        "nofile=-1",
        "unlimited",
        "host",
        "nproc=64",
        "nproc=512:512",
    ] {
        assert_forbidden(
            &with(&no_nofile, &["--ulimit", bad]),
            &allowed,
            &format!("--ulimit {bad}"),
        );
    }
    // A third kind beside both right ones.
    assert_forbidden(&with(&a, &["--ulimit", "nproc=64"]), &allowed, "nproc");
    // Right value, wrong spelling.
    assert_forbidden(
        &with(&no_nofile, &["--ulimit=nofile=512:512"]),
        &allowed,
        "--ulimit=",
    );
}

#[test]
fn checker_allows_only_each_roles_environment() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    for env in [
        "PATH=/x",
        "LD_PRELOAD=sallyport-placeholder",
        "SALLY_X=sallyport-placeholder",
        "lower=sallyport-placeholder",
        "GH_TOKEN=ghp-real-value",
        "HTTP_PROXY=http://evil.example:3128",
        "NO_PROXY=*",
        "SSL_CERT_FILE=/tmp/ca.pem",
        "OPENAI_API_KEY=sallyport",
        "NOEQUALS",
    ] {
        assert_forbidden(&with(&a, &["--env", env]), &allowed, env);
    }
    check_argv(
        &with(&a, &["--env", "GH_TOKEN=sallyport-placeholder"]),
        &allowed,
    )
    .unwrap();
    // A name may be set once.
    let twice = with(
        &a,
        &[
            "--env",
            "GH_TOKEN=sallyport-placeholder",
            "--env",
            "GH_TOKEN=sallyport-placeholder",
        ],
    );
    assert_forbidden(&twice, &allowed, "duplicate env");
    // Harness: exactly its two pairs and its task's name.
    let h = harness_argv(
        &f.common,
        &f.paths,
        &f.load(""),
        &image("harness", D0),
        &task(),
    )
    .unwrap();
    let ha = Allowed {
        role: Role::Harness,
        sources: vec![Source {
            path: f.paths.harness_sockets(),
            guest: "/run/sallyport".into(),
            grant: Grant::Ro,
        }],
        scratch: None,
        ..allowed.clone()
    };
    check_argv(&h, &ha).unwrap();
    assert_forbidden(
        &with(&h, &["--env", "GH_TOKEN=sallyport-placeholder"]),
        &ha,
        "harness env",
    );
    assert_forbidden(
        &replacing(
            &h,
            "OPENAI_BASE_URL=http://127.0.0.1:8080/v1",
            &["OPENAI_BASE_URL=http://evil/v1"],
        ),
        &ha,
        "harness base url",
    );
}

/// RT-SUP-01: a harness's argv names its task's variable alone, once, and holds none of its text.
/// Without it, with it twice, or with any value, the right one included, the argv is refused; so
/// is the name alone in another role's argv and in the probe's, and any other name alone, which
/// would copy podman's own variable in. Control: in-test, the builder's argv and its probe's pass.
#[test]
fn rt_sup_01_a_harnesss_argv_names_its_task_alone() {
    let f = Fx::new();
    let b = harness_build(
        &f.common,
        &f.paths,
        &f.load(""),
        &image("harness", D0),
        &task(),
    )
    .unwrap();
    let ha = Allowed {
        role: Role::Harness,
        sources: vec![Source {
            path: f.paths.harness_sockets(),
            guest: "/run/sallyport".into(),
            grant: Grant::Ro,
        }],
        ..base(&f).1
    };
    check_argv(&b.argv, &ha).expect("control");
    check_argv(&b.probe.argv, &ha.probe()).expect("control");
    let shown = format!("{:?} {b:?}", b.argv);
    assert!(!shown.contains("pears"), "{shown}");

    let bare = without_task(&b.argv);
    assert_forbidden(&bare, &ha, "no task");
    assert_forbidden(&with(&b.argv, &["--env", "SALLY_TASK"]), &ha, "twice");
    for value in [TASK_TEXT, "", "other"] {
        let pair = format!("SALLY_TASK={value}");
        let set = replacing(&b.argv, "SALLY_TASK", &[&pair]);
        assert_forbidden(&set, &ha, "a value instead of the name");
        assert_forbidden(&with(&b.argv, &["--env", &pair]), &ha, "a value beside it");
        assert_forbidden(&with(&bare, &["--env", &pair]), &ha, "a value alone");
    }
    for name in ["HOME", "SALLY_TASKS", "sally_task", "OPENAI_API_KEY", ""] {
        assert_forbidden(&with(&b.argv, &["--env", name]), &ha, name);
    }
    let probe = with(&b.probe.argv, &["--env", "SALLY_TASK"]);
    assert_forbidden(&probe, &ha.probe(), "the probe's");

    let (ws, of_ws) = base(&f);
    let (inf, of_inf) = inference_base(&f);
    check_argv(&inf, &of_inf).expect("control");
    for (argv, allowed) in [(ws, of_ws), (inf, of_inf)] {
        for v in ["SALLY_TASK", "SALLY_TASK=t"] {
            assert_forbidden(&with(&argv, &["--env", v]), &allowed, v);
        }
    }
}

#[test]
fn checker_holds_every_mount_to_its_grant() {
    let f = Fx::new();
    let (a, ro) = base(&f);
    let p = f.root.join("home/code/myproject").display().to_string();
    let data = f.paths.data_root().display().to_string();
    let hsock = f.paths.harness_sockets().display().to_string();
    let bad = [
        // Prefix siblings and traversal.
        format!("{p}-evil:/workspace/q:ro,nosuid,nodev,bind"),
        format!("{p}/../../etc:/workspace/q:ro,nosuid,nodev,bind"),
        format!("{p}/./x:/workspace/p/x:ro,nosuid,nodev,bind"),
        // Destinations: traversal, root, trailing slash, twice.
        format!("{p}:/workspace/../etc:ro,nosuid,nodev,bind"),
        format!("{p}:/:ro,nosuid,nodev,bind"),
        format!("{p}:/workspace/p/:ro,nosuid,nodev,bind"),
        format!("{p}:/workspace/p:ro,nosuid,nodev,bind"),
        format!("{p}:/workspace/other:ro,nosuid,nodev,bind"),
        // A ro grant is neither writable nor an overlay, nor covers paths inside it.
        format!("{p}:/workspace/w:rw,nosuid,nodev,bind"),
        format!("{p}/sub:/workspace/p/sub:ro,nosuid,nodev,bind"),
        format!("{p}:/workspace/o:O,upperdir={data}/u,workdir={data}/w"),
        // Another role's sockets (SI-2).
        format!("{hsock}:/run/h:ro,nosuid,nodev,bind"),
        // Options.
        format!("{p}:/workspace/q:ro"),
        format!("{p}:/workspace/q:ro,nodev,bind"),
        format!("{p}:/workspace/q:rw,suid,nodev,bind"),
        format!("{p}:/workspace/q:ro,nosuid,nodev,bind:extra"),
    ];
    for v in &bad {
        assert_forbidden(&with(&a, &["-v", v]), &ro, v);
    }
    // Overlays: only on an overlay grant or inside an rw grant, scratch only in session data.
    let ov = allowed(&f, Role::Workspace, Grant::Overlay);
    let staged = |upper: &str, work: &str| {
        let mut b = a.clone();
        let i = b
            .iter()
            .position(|x| x.ends_with(":/workspace/p:ro,nosuid,nodev,bind"))
            .unwrap();
        b[i] = format!("{p}:/workspace/p:O,upperdir={upper},workdir={work}");
        b
    };
    check_argv(
        &staged(
            &format!("{data}/stage/0/upper"),
            &format!("{data}/stage/0/work"),
        ),
        &ov,
    )
    .unwrap();
    for (u, w) in [
        (format!("{p}/u"), format!("{data}/w")),
        (format!("{data}/u"), format!("{p}/w")),
        (format!("{data}/same"), format!("{data}/same")),
        (data.clone(), format!("{data}/w")),
        (format!("{data}/../u"), format!("{data}/w")),
    ] {
        assert_forbidden(&staged(&u, &w), &ov, &format!("{u} {w}"));
    }
    assert_forbidden(
        &staged(
            &format!("{data}/stage/0/upper"),
            &format!("{data}/stage/0/work"),
        ),
        &ro,
        "overlay of a ro grant",
    );
    let mut extra_opt = staged(&format!("{data}/u"), &format!("{data}/w"));
    let i = extra_opt.iter().position(|x| x.contains(":O,")).unwrap();
    extra_opt[i].push_str(",exec");
    assert_forbidden(&extra_opt, &ov, "overlay with an extra option");
    // Inside an rw grant: binds and overlays at the matching guest path only.
    let rw = allowed(&f, Role::Workspace, Grant::Rw);
    let rw_base = replacing(
        &a,
        &format!("{p}:/workspace/p:ro,nosuid,nodev,bind"),
        &[&format!("{p}:/workspace/p:rw,nosuid,nodev,bind")],
    );
    check_argv(&rw_base, &rw).unwrap();
    for ok in [
        format!("{p}/sub:/workspace/p/sub:rw,nosuid,nodev,bind"),
        format!("{p}/sub/.git:/workspace/p/sub/.git:ro,nosuid,nodev,bind"),
        format!(
            "{p}/.git:/workspace/p/.git:O,upperdir={data}/git/0/upper,workdir={data}/git/0/work"
        ),
    ] {
        check_argv(&with(&rw_base, &["-v", &ok]), &rw).unwrap();
    }
    for bad in [
        format!("{p}/sub:/workspace/elsewhere:rw,nosuid,nodev,bind"),
        format!("{p}/.git:/workspace/p/.git:O,upperdir={p}/u,workdir={data}/w"),
    ] {
        assert_forbidden(&with(&rw_base, &["-v", &bad]), &rw, &bad);
    }
}

/// 6a re-review L3: the runtime and hooks directory are exact, and the verb is `create`.
#[test]
fn checker_pins_the_runtime_the_hooks_dir_the_mounts_file_and_the_verb() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    let other = f.root.join("bin/other").display().to_string();
    for (i, bad) in [
        (1, other.as_str()),
        (3, other.as_str()),
        (5, other.as_str()),
        (6, "run"),
        (6, "exec"),
    ] {
        let mut b = a.clone();
        b[i] = bad.to_owned();
        assert_forbidden(&b, &allowed, &format!("[{i}] = {bad}"));
    }
    let swapped = [&a[2..4], &a[0..2], &a[4..]].concat();
    assert_forbidden(&swapped, &allowed, "globals reordered");
    let without_mounts_file = [&a[0..4], &a[6..]].concat();
    assert_forbidden(&without_mounts_file, &allowed, "no --default-mounts-file");
}

/// 6a re-review L2: `/` would make every host path "inside" a grant or scratch.
#[test]
fn checker_refuses_root_as_a_policy_path() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    let mut p = allowed.clone();
    p.sources.push(Source {
        path: "/".into(),
        guest: "/workspace/z".into(),
        grant: Grant::Rw,
    });
    assert_forbidden(&a, &p, "/ as a source");
    let mut p = allowed.clone();
    p.scratch = Some("/".into());
    assert_forbidden(&a, &p, "/ as scratch");
    let mut p = allowed;
    p.profiles = "/".into();
    assert_forbidden(&a, &p, "/ as the profile directory");
}

/// 6a re-review L1: overlays never share or nest upper and work directories, so one overlay's
/// writes (a `.git` overlay's hooks) never show up in another (a staged mount's changes).
#[test]
fn checker_keeps_overlay_scratch_disjoint() {
    let f = Fx::new();
    let (a, _) = base(&f);
    let p = f.root.join("home/code/myproject").display().to_string();
    let d = f.paths.data_root().display().to_string();
    let rw = allowed(&f, Role::Workspace, Grant::Rw);
    let rw_base = replacing(
        &a,
        &format!("{p}:/workspace/p:ro,nosuid,nodev,bind"),
        &[&format!("{p}:/workspace/p:rw,nosuid,nodev,bind")],
    );
    let ov = |rel: &str, upper: &str, work: &str| {
        format!("{p}/{rel}:/workspace/p/{rel}:O,upperdir={d}/{upper},workdir={d}/{work}")
    };
    let first = ov(".git", "git/0/upper", "git/0/work");
    check_argv(
        &with(
            &rw_base,
            &[
                "-v",
                &first,
                "-v",
                &ov("s/.git", "git/1/upper", "git/1/work"),
            ],
        ),
        &rw,
    )
    .unwrap();
    for (upper, work) in [
        ("git/0/upper", "git/1/work"),
        ("git/1/upper", "git/0/work"),
        ("git/0/upper/x", "git/1/work"),
        ("git/1/upper", "git/0/upper"),
        ("git", "git/1/work"),
    ] {
        let second = ov("s/.git", upper, work);
        assert_forbidden(
            &with(&rw_base, &["-v", &first, "-v", &second]),
            &rw,
            &format!("{upper} {work}"),
        );
    }
    // Within one overlay, upper and work are disjoint too.
    assert_forbidden(
        &with(&rw_base, &["-v", &ov(".git", "git/0", "git/0/work")]),
        &rw,
        "work inside upper",
    );
}

/// Every container carries exactly one label, this installation's id; any other label,
/// another installation's id or a malformed value is refused.
#[test]
fn checker_allows_only_this_installations_label() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    let own = format!("sallyport.installation={}", f.common.installation.as_str());
    assert!(
        a.windows(2).any(|w| w[0] == "--label" && w[1] == own),
        "{a:?}"
    );
    check_argv(&a, &allowed).unwrap();
    let other = "sallyport.installation=0123abcd-ef01-4234-8567-89abcdef0123";
    for bad in [
        other,
        "sallyport.installation=",
        "sallyport.installation",
        "other=x",
        &format!("sallyport.installation={}x", f.common.installation.as_str()),
        &format!("x.{own}"),
    ] {
        let swapped = replacing(&a, "--label", &["--label", bad]);
        assert_forbidden(&swapped, &allowed, bad);
    }
    assert_forbidden(
        &replacing(&a, "--label", &[&format!("--label={own}")]),
        &allowed,
        "eq",
    );
    assert_forbidden(
        &with(&a, &["--label", "other=x"]),
        &allowed,
        "a second label",
    );
}

#[test]
fn checker_requires_every_hardening_option_exactly_once() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    // Removing any option other than a mount or a variable fails; duplicating any option fails.
    let image_at = a.iter().position(|x| x.starts_with("ghcr.io/")).unwrap();
    let mut i = 7;
    while i < image_at {
        let tok = &a[i];
        let takes_value = !tok.contains('=') && !a[i + 1].starts_with('-') && i + 1 < image_at;
        let end = if takes_value { i + 2 } else { i + 1 };
        let opt: Vec<&str> = a[i..end].iter().map(String::as_str).collect();
        if tok != "-v" && tok != "--env" {
            let mut without = a[..i].to_vec();
            without.extend_from_slice(&a[end..]);
            assert_forbidden(&without, &allowed, &format!("without {opt:?}"));
        }
        assert_forbidden(&with(&a, &opt), &allowed, &format!("twice {opt:?}"));
        i = end;
    }
}

/// RT-AG-16 (#92): every role's container carries exactly one `--timeout`, its session's
/// `runtime.timeout` + 689 s in canonical digits, as two tokens; and an `Allowed` without a
/// bound past the grace is refused.
#[test]
fn checker_holds_the_backstop_to_the_manifest_timeout() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    check_argv(&a, &allowed).unwrap();
    assert!(a.windows(2).any(|w| w == ["--timeout", "7889"]), "{a:?}");
    for v in ["7888", "7890", "07889", "+7889", "7889s", "0", ""] {
        let bad = replacing(&a, "--timeout", &["--timeout", v]);
        assert_forbidden(&bad, &allowed, &format!("value {v:?}"));
    }
    assert_forbidden(&replacing(&a, "--timeout", &[]), &allowed, "missing");
    let eq = replacing(&a, "--timeout", &["--timeout=7889"]);
    assert_forbidden(&eq, &allowed, "= form");
    assert_forbidden(&with(&a, &["--timeout", "7889"]), &allowed, "twice");

    // Another runtime.timeout gives another exact value.
    let v = f.load(&format!(
        "runtime:\n  timeout: 1m\n{}",
        mounts(&[mount("~/code/myproject", "/workspace/p", "ro")])
    ));
    let short = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws_image())).unwrap();
    assert!(
        short.windows(2).any(|w| w == ["--timeout", "749"]),
        "{short:?}"
    );
    let at = |t: u64| Allowed {
        timeout: Some(t),
        ..allowed.clone()
    };
    check_argv(&short, &at(749)).unwrap();
    assert_forbidden(&short, &allowed, "the default manifest's value");

    // The policy itself: a workspace without a bound, or one podman reads as none or as no
    // longer than the grace, is refused whatever the argv says.
    let none = Allowed {
        timeout: None,
        ..allowed.clone()
    };
    assert_forbidden(&a, &none, "workspace with no timeout");
    assert_forbidden(&replacing(&a, "--timeout", &[]), &none, "neither");
    for t in [0, 1, 689] {
        let argv = replacing(&a, "--timeout", &["--timeout", &t.to_string()]);
        assert_forbidden(&argv, &at(t), &format!("Some({t})"));
    }
    let argv = replacing(&a, "--timeout", &["--timeout", "690"]);
    check_argv(&argv, &at(690)).unwrap();

    // Harness: the same rule.
    let h = harness_argv(
        &f.common,
        &f.paths,
        &f.load(""),
        &image("harness", D0),
        &task(),
    )
    .unwrap();
    let ha = Allowed {
        role: Role::Harness,
        sources: vec![Source {
            path: f.paths.harness_sockets(),
            guest: "/run/sallyport".into(),
            grant: Grant::Ro,
        }],
        scratch: None,
        ..allowed.clone()
    };
    check_argv(&h, &ha).unwrap();
    assert_forbidden(&replacing(&h, "--timeout", &[]), &ha, "harness missing");
    let wrong = replacing(&h, "--timeout", &["--timeout", "7890"]);
    assert_forbidden(&wrong, &ha, "harness wrong value");
    let ha_none = Allowed {
        timeout: None,
        ..ha.clone()
    };
    assert_forbidden(&h, &ha_none, "harness with no timeout");

    // Inference: the same rule, for its session's timeout.
    let (inf, ia) = inference_and_policy(&f, &allowed);
    check_argv(&inf, &ia).unwrap();
    assert!(
        inf.windows(2).any(|w| w == ["--timeout", "7889"]),
        "{inf:?}"
    );
    assert_forbidden_by(
        &replacing(&inf, "--timeout", &[]),
        &ia,
        "inference missing",
        "--timeout must appear exactly once",
    );
    for v in ["7888", "7890", "0"] {
        let wrong = replacing(&inf, "--timeout", &["--timeout", v]);
        let what = format!("inference value {v}");
        assert_forbidden_by(&wrong, &ia, &what, "--timeout must be 7889");
    }
    let ia_none = Allowed {
        timeout: None,
        ..ia.clone()
    };
    assert_forbidden_by(
        &inf,
        &ia_none,
        "inference with no timeout",
        "a policy must name its --timeout",
    );
    let short = InferenceSpec {
        timeout: Duration::parse("1m").unwrap(),
        ..inference(&f)
    };
    let short = inference_argv(&f.common, &short).unwrap();
    assert!(
        short.windows(2).any(|w| w == ["--timeout", "749"]),
        "{short:?}"
    );
}

/// The workspace's and the harness's command after the image is the relay's, equal token for
/// token to what the role and the manifest's network mode give (no prefix, no pattern): each
/// command one token away is refused, and so is the old entry. Control: each builder's own argv
/// passes under its policy.
#[test]
fn checker_compares_the_relays_command_token_for_token() {
    const SHIM: &str = "/opt/sallyport/sally-shim";
    const NET: &str = "127.0.0.1:3128=/run/sallyport/net.sock";
    const LLM: &str = "127.0.0.1:8080=/run/sallyport/llm.sock";
    const HARNESS: &str = "/opt/sallyport/harness";
    let f = Fx::new();
    let refused = |a: &[String], image: &str, allowed: &Allowed, tails: &[&[&str]], what: &str| {
        let at = a.iter().position(|x| x == image).unwrap();
        for tail in tails {
            let mut b = a[..=at].to_vec();
            b.extend(tail.iter().map(|s| (*s).to_owned()));
            assert_forbidden(&b, allowed, &format!("{what}: {tail:?}"));
        }
    };
    let ws = ws_image();

    // Workspace, mode none: the relay idles with no listener.
    let (none, na) = base(&f);
    check_argv(&none, &na).unwrap();
    let none_tails: [&[&str]; 7] = [
        &["/opt/sallyport/entry", "--idle"],
        &[SHIM, "idle", "--listen", NET],
        &[SHIM, "idle", "--max-connections", "16"],
        &[SHIM, "run", "--", HARNESS],
        &[SHIM, "--stdio", "/run/sallyport/net.sock"],
        &[SHIM],
        &["/opt/sallyport/sally-shim/", "idle"],
    ];
    refused(&none, ws.as_str(), &na, &none_tails, "mode none");

    // Workspace, mode proxy: the one proxy listener.
    let v = f.load("network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n");
    let proxy = workspace_argv(&f.common, &f.paths, &v, &f.scan(&v), Some(&ws)).unwrap();
    let pa = Allowed {
        network: NetworkMode::Proxy,
        ..na.clone()
    };
    check_argv(&proxy, &pa).unwrap();
    assert_forbidden(&proxy, &na, "the proxy listener under mode none");
    let proxy_tails: [&[&str]; 7] = [
        &[SHIM, "idle"],
        &[
            SHIM,
            "idle",
            "--listen",
            "127.0.0.1:3129=/run/sallyport/net.sock",
        ],
        &[
            SHIM,
            "idle",
            "--listen",
            "127.0.0.1:3128=/run/sallyport/llm.sock",
        ],
        &[SHIM, "idle", "--listen", NET, "--listen", LLM],
        &[SHIM, "idle", "--listen", NET, "--max-connections", "16"],
        &[SHIM, "--stdio", "/run/sallyport/net.sock"],
        &["/opt/sallyport/entry", "--idle"],
    ];
    refused(&proxy, ws.as_str(), &pa, &proxy_tails, "mode proxy");

    // Harness: the relay runs the harness command with the model listener, in either mode.
    let hi = image("harness", D0);
    let h = harness_argv(&f.common, &f.paths, &f.load(""), &hi, &task()).unwrap();
    let ha = Allowed {
        role: Role::Harness,
        sources: vec![Source {
            path: f.paths.harness_sockets(),
            guest: "/run/sallyport".into(),
            grant: Grant::Ro,
        }],
        scratch: None,
        ..na.clone()
    };
    check_argv(&h, &ha).unwrap();
    let hp = Allowed {
        network: NetworkMode::Proxy,
        ..ha.clone()
    };
    check_argv(&h, &hp).unwrap();
    let harness_tails: [&[&str]; 12] = [
        &["/opt/sallyport/entry"],
        &[SHIM, "run", "--listen", LLM, "--", HARNESS, "x"],
        &[SHIM, "run", "--listen", LLM, "--listen", NET, "--", HARNESS],
        &[
            SHIM,
            "run",
            "--listen",
            LLM,
            "--max-connections",
            "16",
            "--",
            HARNESS,
        ],
        &[SHIM, "run", "--", HARNESS],
        &[SHIM, "run", "--listen", LLM, "--", "/bin/sh"],
        &[SHIM, "idle", "--listen", LLM],
        &[
            SHIM,
            "run",
            "--listen",
            "127.0.0.1:8081=/run/sallyport/llm.sock",
            "--",
            HARNESS,
        ],
        // Another socket name behind the model's port: the proxy's, and the agent's.
        &[
            SHIM,
            "run",
            "--listen",
            "127.0.0.1:8080=/run/sallyport/net.sock",
            "--",
            HARNESS,
        ],
        &[
            SHIM,
            "run",
            "--listen",
            "127.0.0.1:8080=/run/sallyport/agent.sock",
            "--",
            HARNESS,
        ],
        // The stdio option, as the whole command and inside run mode.
        &[SHIM, "--stdio", "/run/sallyport/llm.sock"],
        &[
            SHIM,
            "run",
            "--listen",
            LLM,
            "--stdio",
            "/run/sallyport/llm.sock",
            "--",
            HARNESS,
        ],
    ];
    refused(&h, hi.as_str(), &ha, &harness_tails, "harness");
}

#[test]
fn checker_requires_each_roles_fixed_command_and_a_pinned_image() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    let n = a.len();
    let image_at = n - 3;
    let with_tail = |tail: &[&str]| {
        let mut b = a[..image_at].to_vec();
        b.extend(tail.iter().map(|s| (*s).to_owned()));
        b
    };
    // The right command behind an unpinned or transport-prefixed image: refused for the image.
    for tail in [
        ["ghcr.io/x/y:latest", "/opt/sallyport/sally-shim", "idle"],
        [
            "dir:/x@sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "/opt/sallyport/sally-shim",
            "idle",
        ],
    ] {
        let what = format!("{tail:?}");
        assert_forbidden_by(
            &with_tail(&tail),
            &allowed,
            &what,
            "image must be pinned by digest",
        );
    }
    // A pinned image with another command.
    for tail in [
        vec![a[image_at].as_str(), "/opt/sallyport/entry", "--idle"],
        vec![a[image_at].as_str(), "/bin/sh", "-c", "x"],
        vec![
            a[image_at].as_str(),
            "/opt/sallyport/sally-shim",
            "idle",
            "x",
        ],
    ] {
        assert_forbidden(&with_tail(&tail), &allowed, &format!("{tail:?}"));
    }
    // Inference: its own command is `an_engine_command_one_token_away_is_refused`'s.
    let (inf, ia) = inference_and_policy(&f, &allowed);
    check_argv(&inf, &ia).unwrap();
    let cmd_at = inf.iter().position(|x| x == "llama-server").unwrap();
    // The checker decides by role first: the inference command, accepted just above for
    // inference, is refused behind the workspace's image under the workspace's policy.
    let mut ws_llama = vec![a[image_at].as_str()];
    ws_llama.extend(inf[cmd_at..].iter().map(String::as_str));
    assert_forbidden(
        &with_tail(&ws_llama),
        &allowed,
        "the inference command for the workspace",
    );
    // A second memory limit is refused, the same value too.
    let memory = format!("{ENGINE_MEMORY}b");
    assert_forbidden(&with(&inf, &["--memory", &memory]), &ia, "memory twice");
}

#[test]
fn checker_refuses_relative_or_empty_policy_paths() {
    let f = Fx::new();
    let (a, allowed) = base(&f);
    for bad in [
        PathBuf::new(),
        PathBuf::from("rel"),
        PathBuf::from("/a/../b"),
    ] {
        let mut p = allowed.clone();
        p.sources.push(Source {
            path: bad.clone(),
            guest: "/workspace/z".into(),
            grant: Grant::Rw,
        });
        assert_forbidden(&a, &p, &format!("{bad:?}"));
    }
}

// ---- every manifest mount mix (exhaustive) and random extra options (property) -------------

#[test]
fn every_mount_mix_builds_and_passes_the_checker() {
    let f = Fx::new();
    let hosts = ["~/code/myproject", "~/code/other", "~/Documents/research"];
    for h in ["code/myproject", "code/other", "Documents/research"] {
        f.tree(h, &[".git"], &["s/.git"]);
    }
    let modes = ["ro", "rw", "brokered", "staged"];
    let mut mixes: Vec<Vec<&str>> = vec![Vec::new()];
    for len in 1..=3 {
        let mut next = Vec::new();
        for mix in mixes.iter().filter(|m| m.len() == len - 1) {
            for m in modes {
                next.push([mix.clone(), vec![m]].concat());
            }
        }
        mixes.extend(next);
    }
    assert_eq!(mixes.len(), 1 + 4 + 16 + 64);
    for mix in &mixes {
        for proxy in [false, true] {
            let list: Vec<String> = mix
                .iter()
                .enumerate()
                .map(|(i, m)| mount(hosts[i], &format!("/workspace/m{i}"), m))
                .collect();
            let body = if list.is_empty() {
                String::new()
            } else {
                mounts(&list)
            };
            let body = if proxy {
                format!("{body}{PROXY}")
            } else {
                body
            };
            let v = f.load(&body);
            let scan = f.scan(&v);
            let rw = mix.iter().filter(|m| **m == "rw").count();
            assert_eq!(scan.git().len(), rw);
            let a = workspace_argv(&f.common, &f.paths, &v, &scan, Some(&ws_image())).unwrap();
            // mounts + per rw scan (overlay, parent self-bind, pointer file) + sockets
            assert_eq!(
                a.iter().filter(|x| *x == "-v").count(),
                mix.len() + rw * 3 + 1
            );
            let has_proxy = a.iter().any(|x| x == "HTTP_PROXY=http://127.0.0.1:3128");
            assert_eq!(has_proxy, proxy, "{mix:?}");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// No option podman might accept slips through: any extra `--name[=value]` is refused.
    #[test]
    fn any_extra_option_is_refused(
        name in "[a-z][a-z-]{0,15}",
        value in proptest::option::of("[ -~]{0,24}"),
        at in 0usize..40,
    ) {
        prop_assume!(name != "env" && name != "security-opt");
        let f = Fx::new();
        let (a, allowed) = base(&f);
        let image_at = a.iter().position(|x| x.starts_with("ghcr.io/")).unwrap();
        let tok = match &value { Some(v) => format!("--{name}={v}"), None => format!("--{name}") };
        // Insert at an option boundary (never between an option and its separate value).
        let bounds: Vec<usize> = (7..=image_at)
            .filter(|&i| a[i].starts_with('-') || i == image_at)
            .collect();
        let i = bounds[at % bounds.len()];
        let mut b = a[..i].to_vec();
        b.push(tok.clone());
        b.extend_from_slice(&a[i..]);
        prop_assert!(check_argv(&b, &allowed).is_err(), "{tok} accepted");
    }
}
