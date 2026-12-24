//! What the stand-in engine stands for, asked of the bundled engine itself, with a model:
//! `make engine-rows MODEL=<digest>`. By hand only: CI has neither the model nor, yet, the image.
//! The legs' bodies are `common::served`'s, which `tests/session_model.rs` runs with the
//! stand-in. This is the only test code that loads a real model file.
//!
//! The image is the one that `images.lock` of the user's own state directory names, by digest;
//! the model is named by its SHA-256, as `sally models list` shows it. Its file is copied out of
//! the user's library, which is only read, and goes through the import and the hand-off of a
//! library of the test's own. Without `MODEL`, or without the image in the lock, every test
//! fails: none skips, and none falls back to the stand-in.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use sally_core::library::{Entry, Library};
use sally_core::manifest::{ByteSize, Cpus};
use sally_core::model::ENGINE_COMMIT;
use sally_core::model::fit::{engine_memory, shape_of};
use sally_core::model::gguf;
use sally_core::paths::Paths;
use sallyd::daemon::bundled::{EngineCommit, read_lock};
use sallyd::llm::engine::Limits;
use sallyd::sandbox::{ImageRef, VerifiedModel};
use sallyd::session::{ModelStart, Registry, SessionInfo, StopOutcome, StopReason};

mod common;
use common::container::*;
use common::served::*;

/// How long the engine may work on one chat here.
const TOTAL: Duration = Duration::from_secs(120);

/// The bundled inference image, built from the engine commit the fixture's launcher is told of.
fn image(user: &Paths) -> ImageRef {
    let lock = read_lock(&user.state()).unwrap_or_else(|e| panic!("images.lock: {e:?}"));
    let commit = lock.engine_commit.as_ref().map(EngineCommit::as_str);
    assert_eq!(commit, Some(ENGINE_COMMIT), "images.lock: engine_commit");
    let image = lock.inference;
    image.expect("images.lock names no inference image: build and install the images first")
}

/// The digest in `MODEL`.
fn named() -> String {
    let digest = std::env::var("MODEL").unwrap_or_default();
    let hex = |c: char| c.is_ascii_digit() || ('a'..='f').contains(&c);
    assert!(
        digest.len() == 64 && digest.chars().all(hex),
        "MODEL must be a model's SHA-256, as `sally models list` shows it, and is {digest:?}"
    );
    digest
}

/// The model `digest` of the user's library, handed off by a library of the fixture `x`.
fn model(x: &Lx, user: &Paths, digest: &str) -> VerifiedModel {
    let blob = user.state().join("library/blobs/sha256").join(digest);
    let data = x.f.root.join("engine-rows");
    std::fs::create_dir(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A copy, never a link: a second name for a stored blob would have the library refuse it.
    let copy = data.join("model.gguf");
    std::fs::copy(&blob, &copy).unwrap_or_else(|e| panic!("model {digest}: {e}"));
    let mut lib = Library::open(&data, 0).unwrap();
    let entry = lib.import_file(&copy, None, |_: &Entry| true).unwrap();
    std::fs::remove_file(&copy).unwrap();
    assert_eq!(entry.digest().as_hex(), digest);
    VerifiedModel::handed(lib.hand_off(entry.digest(), None).unwrap())
}

/// What the engine needs for `model` and [`CONTEXT`], as the estimate says from its header: these
/// rows also show that the estimate holds the engine.
fn estimate(model: &VerifiedModel) -> ByteSize {
    let file = std::fs::File::open(model.bind().path()).unwrap();
    let len = file.metadata().unwrap().len();
    let header = gguf::parse(std::io::BufReader::new(file), len).unwrap();
    let bound = HOST_MEMORY.bytes() / 4 * 3;
    let bytes = engine_memory(&shape_of(&header).unwrap(), CONTEXT, bound).unwrap();
    ByteSize::from_bytes(bytes)
}

/// A session served the model by the bundled engine, which was waited for while it loaded.
async fn served(x: &Lx) -> (Arc<Registry>, SessionInfo) {
    let digest = named();
    let user = Paths::from_env().unwrap();
    let model = model(x, &user, &digest);
    let m = ModelStart {
        image: image(&user),
        context: CONTEXT,
        cpus: Cpus::from_millis(4000),
        memory: estimate(&model),
        model,
        limits: Limits {
            total: TOTAL,
            ..Limits::default()
        },
    };
    let reg = registry(x);
    let s = start(x, &reg, m).await.unwrap();
    (reg, s)
}

async fn stop(reg: &Arc<Registry>, s: &SessionInfo) {
    let stopped = reg.stop(&s.id, StopReason::Request).await;
    assert_eq!(stopped, Some(StopOutcome::Stopped));
}

/// It loads, answers its readiness route, and frames a whole and a streamed reply as the broker
/// reads them.
#[test]
fn the_engine_loads_and_answers_whole_and_streamed() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, s) = served(&x).await;
        answers_whole_and_streamed(&x, &s).await;
        stop(&reg, &s).await;
        assert_story(&x, &["llm.response"; 2], &["stopped"], "request");
    });
}

/// It reads `max_tokens`, the one limit member the broker writes.
#[test]
fn the_engine_stops_at_the_token_limit() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, s) = served(&x).await;
        stops_at_the_token_limit(&x, &s).await;
        stop(&reg, &s).await;
    });
}

/// A prompt past the context is a 400, and the next chat is answered.
#[test]
fn a_prompt_past_the_context_is_a_400() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, s) = served(&x).await;
        refuses(&x, &s, past_the_context, 400).await;
        assert_answers(&x, &s).await;
        stop(&reg, &s).await;
    });
}

/// A schema of a type the engine does not know is a 500, and the next chat is answered.
#[test]
fn a_schema_of_an_unknown_type_is_a_500() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, s) = served(&x).await;
        refuses(&x, &s, unknown_schema, 500).await;
        assert_answers(&x, &s).await;
        stop(&reg, &s).await;
    });
}

/// It stops its work when its client leaves: the next chat does not wait for the rest of a long
/// reply.
#[test]
fn a_harness_that_leaves_frees_the_engine() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, s) = served(&x).await;
        // When the bundled engine saw its connection end is not read: it says so nowhere.
        let _ = is_freed_by_a_harness_that_leaves(&x, &s, Duration::from_secs(20)).await;
        stop(&reg, &s).await;
    });
}

/// A schema that costs a lot of work holds the engine for the total limit at most: the chat is
/// answered, or the engine is lost and the session ends.
#[test]
fn a_costly_schema_ends_inside_the_total_limit() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, s) = served(&x).await;
        let got = ends_a_costly_chat(&x, &s, TOTAL).await;
        let entry = x.events.args("llm.response").unwrap();
        eprintln!("the costly chat ended as {entry}");
        if entry["reason"] == "model-lost" {
            assert_status(&got, "502");
            until_ended(&x, &reg).await;
            let lost = ["llm.response model-lost"];
            assert_story(&x, &lost, &["deadline"], "model-lost");
        } else {
            assert_answers(&x, &s).await;
            stop(&reg, &s).await;
        }
    });
}

/// Killed between two chats, it ends its session.
#[test]
fn an_engine_that_is_killed_ends_its_session() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, s) = served(&x).await;
        is_lost_between_chats(&x, &reg, &s).await;
    });
}

/// Its processes and threads stay below the instance's limit during a chat.
#[test]
fn the_engine_stays_below_its_process_limit() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, s) = served(&x).await;
        stays_below_its_process_limit(&x, &s).await;
        stop(&reg, &s).await;
    });
}
