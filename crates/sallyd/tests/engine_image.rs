//! The engine `make images` built, in containers of this file's own: which of its download options
//! ask a network, with and without `--offline`. For the image job (`.github/workflows/images.yml`):
//! every test here needs `target/images/images.lock`, never a stand-in engine.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use sallyd::sandbox::{SessionDirs, harness_argv};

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
