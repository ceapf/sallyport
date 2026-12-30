//! What the stand-in engine stands for, asked of the bundled engine itself, with a model:
//! `make engine-rows MODEL=<digest>`. By hand only: CI has no model.
//! The legs' bodies are `common::served`'s, which `tests/session_model.rs` runs with the
//! stand-in. This is the only test code that loads a real model file.
//!
//! The image is the one that `images.lock` of the user's own state directory names, by digest;
//! the model is named by its SHA-256, as `sally models list` shows it. Its file is copied out of
//! the user's library, which is only read, and goes through the import and the hand-off of a
//! library of the test's own. Without `MODEL`, or without the image and its engine's commit in the
//! lock and the same commit in the image's label `sallyport.engine-commit`, every test fails: none
//! skips, and none falls back to the stand-in.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use sally_core::library::{Entry, HandOff, Library};
use sally_core::manifest::Cpus;
use sally_core::paths::Paths;
use sallyd::daemon::bundled::{EngineImage, read_lock};
use sallyd::llm::engine::Limits;
use sallyd::sandbox::{EngineKind, VerifiedModel};
use sallyd::session::{ModelStart, Registry, SessionInfo, StopOutcome, StopReason};

mod common;
use common::container::*;
use common::served::*;

/// How long the engine may work on one chat here.
const TOTAL: Duration = Duration::from_secs(120);

/// The bundled inference image, with the engine commit its lock names: the launch checks it.
fn image(user: &Paths) -> EngineImage {
    let lock = read_lock(&user.state()).unwrap_or_else(|e| panic!("images.lock: {e:?}"));
    let image = lock.engine();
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
fn model(x: &Lx, user: &Paths, digest: &str) -> HandOff {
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
    lib.hand_off(entry.digest(), None).unwrap()
}

/// A session served the model by the bundled engine, which was waited for while it loaded.
async fn served(x: &Lx) -> (Arc<Registry>, SessionInfo) {
    served_within(x, CONTEXT).await
}

/// The same with a context of `context` tokens.
async fn served_within(x: &Lx, context: u32) -> (Arc<Registry>, SessionInfo) {
    let digest = named();
    let user = Paths::from_env().unwrap();
    let model = model(x, &user, &digest);
    let bound = HOST_MEMORY.bytes() / 4 * 3;
    let m = ModelStart {
        image: image(&user),
        kind: EngineKind::Processor,
        // As the estimate says: these rows also show that it holds the engine.
        size: model.needs().size(context, bound).unwrap(),
        cpus: Cpus::from_millis(4000),
        model: VerifiedModel::handed(model),
        limits: Limits {
            total: TOTAL,
            ..Limits::default()
        },
        harness: None,
        recording: None,
    };
    let reg = registry(x);
    let s = start(x, &reg, m).await.unwrap();
    (reg, s)
}

async fn stop(reg: &Arc<Registry>, s: &SessionInfo) {
    let stopped = reg.stop(&s.id, StopReason::Request).await;
    assert_eq!(stopped, Some(StopOutcome::Stopped));
}

/// The control of these legs: a short chat is answered. The model may think before it answers, so
/// its tokens are counted, not its text.
async fn answers(x: &Lx, s: &SessionInfo) {
    assert_answers_with(x, s, Proof::Tokens, SHORT).await;
}

/// It loads, answers its readiness route, and frames a whole and a streamed reply as the broker
/// reads them. The one leg that wants text of it, with room for a model that thinks first.
#[test]
fn the_engine_loads_and_answers_whole_and_streamed() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, s) = served_within(&x, WIDE).await;
        answers_both_ways(&x, &s, Proof::Text, ROOM_TO_THINK).await;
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
        answers(&x, &s).await;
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
        answers(&x, &s).await;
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
        let next = Duration::from_secs(20);
        let _ = is_freed_by_a_harness_that_leaves(&x, &s, test_image(), next, Proof::Tokens).await;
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
            answers(&x, &s).await;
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
        answers(&x, &s).await;
        is_lost_after_a_chat(&x, &reg, &s).await;
    });
}

/// Its processes and threads stay below the instance's limit during a chat.
#[test]
fn the_engine_stays_below_its_process_limit() {
    rt().block_on(async {
        let x = Lx::new();
        let (reg, s) = served(&x).await;
        stays_below_its_process_limit(&x, &s, Proof::Tokens).await;
        stop(&reg, &s).await;
    });
}
