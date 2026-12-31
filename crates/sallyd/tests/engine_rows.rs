//! What the stand-in engine stands for, asked of the bundled engine itself, with a model:
//! `make engine-rows MODEL=<digest>`, and with `ENGINE=card` of the engine on the graphics card
//! (RT-GPU-09, in `make redteam-gpu`). By hand only: CI has no model.
//! The legs' bodies are `common::served`'s, which `tests/session_model.rs` runs with the
//! stand-in. The model and the image are `common::real_engine`'s: without them every test fails.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use sallyd::session::{Registry, SessionInfo};

mod common;
use common::container::*;
use common::real_engine::{TOTAL, answers, fixture, kind, served, stop};
use common::served::*;

/// A session served the model by the bundled engine, which was waited for while it loaded.
async fn begun() -> (Lx, Arc<Registry>, SessionInfo) {
    begun_within(CONTEXT).await
}

/// The same with a context of `context` tokens.
async fn begun_within(context: u32) -> (Lx, Arc<Registry>, SessionInfo) {
    let x = fixture(kind());
    let (reg, s) = served(&x, kind(), context).await;
    (x, reg, s)
}

/// It loads, answers its readiness route, and frames a whole and a streamed reply as the broker
/// reads them. The one leg that wants text of it, with room for a model that thinks first.
#[test]
fn the_engine_loads_and_answers_whole_and_streamed() {
    rt().block_on(async {
        let (x, reg, s) = begun_within(WIDE).await;
        answers_both_ways(&x, &s, Proof::Text, ROOM_TO_THINK).await;
        stop(&reg, &s).await;
        assert_story(&x, &["llm.response"; 2], &["stopped"], "request");
    });
}

/// It reads `max_tokens`, the one limit member the broker writes.
#[test]
fn the_engine_stops_at_the_token_limit() {
    rt().block_on(async {
        let (x, reg, s) = begun().await;
        stops_at_the_token_limit(&x, &s).await;
        stop(&reg, &s).await;
    });
}

/// A prompt past the context is a 400, and the next chat is answered.
#[test]
fn a_prompt_past_the_context_is_a_400() {
    rt().block_on(async {
        let (x, reg, s) = begun().await;
        refuses(&x, &s, past_the_context, 400).await;
        answers(&x, &s).await;
        stop(&reg, &s).await;
    });
}

/// A schema of a type the engine does not know is a 500, and the next chat is answered.
#[test]
fn a_schema_of_an_unknown_type_is_a_500() {
    rt().block_on(async {
        let (x, reg, s) = begun().await;
        refuses(&x, &s, unknown_schema, 500).await;
        answers(&x, &s).await;
        stop(&reg, &s).await;
    });
}

/// It stops its work when its client leaves: the next chat does not wait for the rest of a long
/// reply. The context has room for one that takes the card longer than the next chat may: it wrote
/// about 155 tokens a second, so 10 s are some 1600 of them.
#[test]
fn a_harness_that_leaves_frees_the_engine() {
    rt().block_on(async {
        let (x, reg, s) = begun_within(8192).await;
        // When the bundled engine saw its connection end is not read: it says so nowhere.
        let next = Duration::from_secs(10);
        let (leaves, proof) = (Leaves::Begun, Proof::Tokens);
        let _ = is_freed_by_a_harness_that_leaves(&x, &s, test_image(), leaves, next, proof).await;
        stop(&reg, &s).await;
    });
}

/// A schema that costs a lot of work holds the engine for the total limit at most: the chat is
/// answered, or the engine is lost and the session ends.
#[test]
fn a_costly_schema_ends_inside_the_total_limit() {
    rt().block_on(async {
        let (x, reg, s) = begun().await;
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
        let (x, reg, s) = begun().await;
        answers(&x, &s).await;
        is_lost_after_a_chat(&x, &reg, &s).await;
    });
}

/// Its processes and threads stay below the instance's limit during a chat.
#[test]
fn the_engine_stays_below_its_process_limit() {
    rt().block_on(async {
        let (x, reg, s) = begun().await;
        stays_below_its_process_limit(&x, &s, Proof::Tokens).await;
        stop(&reg, &s).await;
    });
}
