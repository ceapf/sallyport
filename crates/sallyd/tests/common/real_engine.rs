//! A bundled engine with a real model, for the tests that are run by hand: `tests/engine_rows.rs`
//! and `tests/card_rows.rs`.
//!
//! The image is the one that `images.lock` of the user's own state directory names, by digest, or the
//! one in the file of the same form that `IMAGES` names;
//! the model is named by its SHA-256 in `MODEL`, as `sally models list` shows it. Its file is copied
//! out of the user's library, which is only read, and goes through the import and the hand-off of a
//! library of the test's own. Without `MODEL`, or without the image and its engine's commit in the
//! list, every test fails: none skips, and none falls back to the stand-in. The same commit in the
//! image's label `sallyport.engine-commit` is the launcher's to check, in the tests that use it.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sally_core::library::{Entry, HandOff, Library};
use sally_core::manifest::Cpus;
use sally_core::model::ENGINE_COMMIT;
use sally_core::paths::Paths;
use sally_core::trusted::read_trusted;
use sallyd::daemon::bundled::{EngineImage, MAX_LOCK_BYTES, parse_lock, read_lock};
use sallyd::llm::engine::Limits;
use sallyd::sandbox::card::{FindCard, find_card};
use sallyd::sandbox::{EngineKind, VerifiedModel};
use sallyd::session::{ModelStart, Registry, SessionInfo, StopOutcome, StopReason};

use super::container::{HOST_MEMORY, Lx};
use super::served::{Proof, SHORT, assert_answers_with, registry, start};

/// How long the engine may work on one chat here.
pub const TOTAL: Duration = Duration::from_secs(120);

/// The kind of engine that `ENGINE` names: `processor`, also without it, or `card`. Any other word
/// fails.
pub fn kind() -> EngineKind {
    match std::env::var("ENGINE").as_deref() {
        Err(_) | Ok("" | "processor") => EngineKind::Processor,
        Ok("card") => EngineKind::Card,
        Ok(other) => panic!("ENGINE must be processor or card, and is {other:?}"),
    }
}

/// The bundled engine image of `kind`, with the engine commit its list names: the launch checks it.
/// The list is the file that `IMAGES` names, or, without it, the user's own `images.lock`. The
/// test's output says which one, and the image.
pub fn image(kind: EngineKind) -> EngineImage {
    let list = std::env::var_os("IMAGES").filter(|v| !v.is_empty());
    let list = list.as_deref().map(Path::new);
    let found = image_in(kind, list).unwrap_or_else(|e| panic!("{e}"));
    let from = list.map_or("the installed images.lock".into(), Path::to_string_lossy);
    eprintln!("{kind:?}: {} of {from}", found.image().as_str());
    found
}

/// The image of `kind` that `list` names, or, without a list, the user's own `images.lock`. Both are
/// read by [`read_lock`]'s rules, but a named list that does not exist is an error, and nothing
/// falls back to the user's own. The list must name [`ENGINE_COMMIT`], also for a row that starts
/// the engine without the launcher, which checks it.
pub fn image_in(kind: EngineKind, list: Option<&Path>) -> Result<EngineImage, String> {
    let (name, lock) = match list {
        None => {
            let state = Paths::from_env().map_err(|e| e.to_string())?.state();
            let lock = read_lock(&state).map_err(|e| e.to_string())?;
            ("images.lock".to_owned(), lock)
        }
        Some(path) => {
            let name = format!("IMAGES, {}", path.display());
            let bytes = read_trusted(path, MAX_LOCK_BYTES)
                .map_err(|e| format!("{name}: {}", e.refusal))?
                .ok_or_else(|| format!("{name}: does not exist"))?;
            let lock = parse_lock(&bytes).map_err(|e| format!("{name}: {e}"))?;
            (name, lock)
        }
    };
    let image = match kind {
        EngineKind::Processor => lock.engine(),
        EngineKind::Card => lock.card_engine(),
    };
    let image = image.ok_or_else(|| {
        format!("{name}: names no image for {kind:?}: build it, then install it or name its list")
    })?;
    match image.commit() {
        Some(commit) if commit.as_str() == ENGINE_COMMIT => Ok(image),
        other => Err(format!(
            "{name}: engine_commit must be {ENGINE_COMMIT}, and is {other:?}"
        )),
    }
}

/// What every run by hand needs, for a row that asks for neither: `MODEL` and the image of `kind`.
/// Without them it fails as the others do.
pub fn require(kind: EngineKind) {
    named();
    image(kind);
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

/// The model `MODEL` of the user's library, handed off by a library of the fixture `x`, which holds
/// it from the first call on.
pub fn model(x: &Lx) -> HandOff {
    let digest = named();
    let data = x.f.root.join("real-engine");
    if data.exists() {
        let mut lib = Library::open(&data, 0).unwrap();
        let entry = lib.list().unwrap().remove(0);
        return lib.hand_off(entry.digest(), None).unwrap();
    }
    let state = Paths::from_env().unwrap().state();
    let blob = state.join("library/blobs/sha256").join(&digest);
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

/// A fixture whose launcher finds the host's own card by `find`.
pub fn with_the_card(find: FindCard) -> Lx {
    Lx::with_podman_and_card(Path::to_path_buf, find)
}

/// The fixture for an engine of `kind`.
pub fn fixture(kind: EngineKind) -> Lx {
    match kind {
        EngineKind::Processor => Lx::new(),
        EngineKind::Card => with_the_card(find_card),
    }
}

/// A session served the model by the bundled engine of `kind` with a context of `context` tokens,
/// which was waited for while it loaded.
pub async fn served(x: &Lx, kind: EngineKind, context: u32) -> (Arc<Registry>, SessionInfo) {
    let image = image(kind);
    let model = model(x);
    let bound = HOST_MEMORY.bytes() / 4 * 3;
    let m = ModelStart {
        image,
        kind,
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

pub async fn stop(reg: &Arc<Registry>, s: &SessionInfo) {
    let stopped = reg.stop(&s.id, StopReason::Request).await;
    assert_eq!(stopped, Some(StopOutcome::Stopped));
}

/// A short chat is answered. The model may think before it answers, so its tokens are counted, not
/// its text.
pub async fn answers(x: &Lx, s: &SessionInfo) {
    assert_answers_with(x, s, Proof::Tokens, SHORT).await;
}
