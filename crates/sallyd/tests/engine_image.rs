//! The engine `make images` built. In a container of this file's own: which of its download options
//! ask a network, with and without `--offline`. And started by the launcher, from the image as it
//! is. For the image job (`.github/workflows/images.yml`): every test here needs
//! `target/images/images.lock`, never a stand-in engine.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sallyd::daemon::bundled::{EngineImage, parse_lock};
use sallyd::sandbox::{LaunchError, SessionDirs, harness_argv};

mod common;
use common::built::{built_image, derived_image};
use common::container::*;

/// Where the engine lies in the inference image, and in the image of the download runs.
const ENGINE: &str = "/usr/local/bin/llama-server";
const DOWNLOADS: &str = include_str!("engine_image/downloads.py");

/// One run of the engine by `engine_image/downloads.py`.
#[derive(Debug, serde::Deserialize)]
struct Run {
    case: String,
    offline: bool,
    status: Option<i32>,
    connections: u32,
    output: String,
}

/// The engine of `images.lock`, asked for a remote model once in each way the script knows, on
/// the harness's own container options (it may open network sockets, which the inference container
/// may not), with no network but its loopback, where a web server counts the connections.
fn runs() -> Vec<Run> {
    let engine = built_image("inference");
    let pins = include_str!("../../../images/pins");
    let python = pins
        .lines()
        .find_map(|l| l.strip_prefix("base python "))
        .unwrap();
    let text = format!(
        "FROM {python}\nCOPY --from={} {ENGINE} /opt/test/llama-server\n\
         COPY downloads.py /opt/test/downloads.py\nUSER 65534:65534\n",
        engine.as_str()
    );
    let image = derived_image(&text, &DOWNLOADS, |context| {
        std::fs::write(context.join("downloads.py"), DOWNLOADS).unwrap();
    });
    rt().block_on(async {
        let x = Lx::new();
        let paths = x.paths("downloads");
        let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
        let v = x.f.load("");
        let mut argv = harness_argv(&x.common_args(&dirs), &paths, &v, &image).unwrap();
        // The product's options as they are; only the command after the image is this test's.
        let at = argv.iter().position(|a| a == image.as_str()).unwrap();
        argv.truncate(at + 1);
        argv.extend(["sleep".to_owned(), "600".to_owned()]);
        let container = x.create_and_start(argv).await;
        let script = [
            "/usr/local/bin/python3",
            "-I",
            "-B",
            "/opt/test/downloads.py",
        ];
        let (code, out) = exec_in(&container, &script);
        assert_eq!(code, 0, "{out}");
        // One JSON object a run; a warning of podman's own is no run.
        out.lines()
            .filter(|l| l.starts_with('{'))
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
            .collect()
    })
}

/// `--offline` keeps three download options of the engine (a model's address, a Hub repository, a
/// projector's address) from asking for their model. It is measured for these and claimed for no
/// other. Controls: the same option without the flag connects. An https address of the counting
/// server ends the engine before any connection, with its own word that it was built without TLS.
/// The option that names a Docker model ends by the same word; it names no address of that server,
/// so there the count shows nothing and the words alone do.
///
/// This measures the engine, not a launch: a launch passes none of these options, and its
/// container opens no such socket and has no network. Not run: `--hf-repo-draft`, which asks for
/// nothing before a main model has loaded, the presets that name a model of their own
/// (`--gpt-oss-20b-default` and the like), and the server's own TLS options (`--ssl-*`).
#[test]
#[ignore = "needs the built engine (make images first): runs on target/images/images.lock"]
fn the_built_engine_asks_for_no_model_offline_and_speaks_no_tls() {
    const ASKED: &str = "status code: 404";
    const ASKED_HUB: &str = "GET failed (404)";
    const NO_MODEL: &str = "exiting due to model loading error";
    const NO_TLS: &str = "failed to download model: HTTPS is not supported.";
    // The case, whether offline, whether it connects, and the engine's own words, which show that
    // the run got as far as the model and was not stopped by something else.
    let expected = [
        ("model-url", false, true, ASKED),
        ("model-url", true, false, NO_MODEL),
        ("hf-repo", false, true, ASKED_HUB),
        ("hf-repo", true, false, NO_MODEL),
        ("mmproj-url", false, true, ASKED),
        ("mmproj-url", true, false, NO_MODEL),
        ("https model-url", false, false, NO_TLS),
        ("docker-repo", true, false, NO_TLS),
    ];
    let runs = runs();
    assert_eq!(runs.len(), expected.len(), "{runs:?}");
    for (r, (case, offline, connects, words)) in runs.iter().zip(expected) {
        assert_eq!((r.case.as_str(), r.offline), (case, offline), "{r:?}");
        // The engine ended by itself, within the script's limit, by its own failure.
        assert_eq!(r.status, Some(1), "{r:?}");
        assert_eq!(r.connections > 0, connects, "{r:?}");
        assert!(r.output.contains(words), "{r:?}");
    }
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

/// The exit status and the output of the container that a launch of an instance on `image`
/// started, with a model file that is none.
fn ended(tag: &str, image: EngineImage) -> (i32, String) {
    let at = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("engine-image-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).unwrap();
    let _removed = RemoveOnDrop(at.clone());
    rt().block_on(async {
        let x = Lx::with_podman(|real| attaching_podman(&at, real));
        x.live_session(tag);
        let mut req = x.inference(x.model(), tag);
        req.image = image;
        // Every check passed and it was started; the launcher's look after that finds its end.
        let e = x.launcher.launch_inference(req).await.unwrap_err();
        assert!(matches!(e, LaunchError::NotRunning(_)), "{tag}: {e:?}");
        let read = |name: &str| std::fs::read_to_string(at.join(name)).unwrap();
        (read("status").trim().parse().unwrap(), read("output"))
    })
}

/// The built inference image, as `sallyd` reads it from the lock the build wrote, started by the
/// launcher with every check a launch makes, the engine commit of the lock and of the image's
/// label included: the engine runs, says so, and ends by its own failure on a file that is no
/// model. Control: the same image with the engine at 0644 passes the same checks up to the start,
/// and there the container's init may not run it. Both end with status 1, the init's own for that
/// and the engine's, so what each wrote tells them apart.
#[test]
#[ignore = "needs the built engine (make images first): runs on target/images/images.lock"]
fn the_built_engine_is_what_a_launch_runs() {
    // The init's word when it cannot run the command, and the engine's at its start on a build
    // without a GPU, which it prints though its log is off.
    const NOT_RUN: &str = "failed to exec pid1: Permission denied";
    const ENGINE_SAYS: &str = "llama.cpp was compiled without GPU support";
    let image = built_image("inference");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lock = std::fs::read(root.join("target/images/images.lock")).unwrap();
    let built = parse_lock(&lock).unwrap().engine().unwrap();
    assert_eq!(built.image(), &image);
    let engine = root.join("target/images/engine/llama-server");
    // The build gives the label on its command line, which `derived_image` does not take.
    let text = format!(
        "{}LABEL sallyport.engine-commit={}\n",
        include_str!("../../../images/inference/Containerfile"),
        sally_core::model::ENGINE_COMMIT
    );
    let twin = derived_image(&text, &(image.as_str(), 0o644), |context| {
        let to = context.join("llama-server");
        std::fs::copy(&engine, &to).unwrap();
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o644)).unwrap();
    });
    let (status, output) = ended("mode", as_engine(twin));
    assert_eq!(status, 1, "{output}");
    assert!(output.contains(NOT_RUN), "{output}");
    assert!(!output.contains(ENGINE_SAYS), "{output}");
    let (status, output) = ended("built", built);
    assert_eq!(status, 1, "{output}");
    assert!(output.contains(ENGINE_SAYS), "{output}");
    assert!(!output.contains(NOT_RUN), "{output}");
}
