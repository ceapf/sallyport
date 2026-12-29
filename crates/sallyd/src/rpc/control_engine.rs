//! The engine of a create that names a model of the library: what the manifest may ask of it, the
//! model handed off for it, and its size; and what any create may ask of the graphics card.
//!
//! The manifest's `model` is looked at first, and whether there is an image for the engine and for
//! a harness asked for: the file is hashed whole and can be large. Then
//! the library hands the model off (SI-6): its row and blob under the library's lock, every check
//! without it. A refusal there is one `model.refuse` naming the library's own reason; no session
//! exists yet, and nothing of one is recorded. The engine's context and memory are one answer,
//! read from that hand-off's own parse of the header: the file is not opened again for them.
//!
//! The hash stops when the create ends, for whatever reason. A client that leaves during it is
//! recorded as every client that leaves before its session is launched, unless a check still
//! found a fault: then that is the refusal.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sally_core::config::GpuConfig;
use sally_core::library::{HandOff, LibraryError};
use sally_core::manifest::{Cpus, GpuLayers, Manifest, Model};
use sally_core::model::hash::Digest;
use sally_proto::method;
use tokio::sync::Semaphore;

use super::control::Control;
use super::control_methods::{Done, SessionSet};
use super::control_models::{Failed, on_library};
use crate::approvals::Client;
use crate::hf::SharedLibrary;
use crate::llm::engine::Limits;
use crate::recording::RecordingStart;
use crate::sandbox::budget::host_share;
use crate::sandbox::{EngineKind, VerifiedModel};
use crate::session::{ClientLeft, HarnessStart, ModelStart, StartError};

/// The most processors an engine is given, on a host with more. Measured on 16 cores: more than
/// one for each core read faster and wrote slower (docs/dev/PROBE_NOTES.md).
const MAX_ENGINE_CPUS: u32 = 16;
/// The most on a host with fewer than 18 threads. Chosen, not measured.
const SMALL_HOST_ENGINE_CPUS: u32 = 8;
/// What `model.ref` says for a model of the library, before its name or digest.
const LIBRARY_REF: &str = "library://";
/// `model.ref` for whichever model the create names.
const ANY_REF: &str = "any";

/// The engine's processors on a host with `nproc` threads: all but one, at least 1 and at most
/// [`SMALL_HOST_ENGINE_CPUS`], or half of them, rounded down, where that is more, at most
/// [`MAX_ENGINE_CPUS`]. `nproc` counts threads, not cores: with two for each core, half of them
/// are the cores.
fn engine_cpus(nproc: u32) -> Cpus {
    let most = (nproc / 2).clamp(SMALL_HOST_ENGINE_CPUS, MAX_ENGINE_CPUS);
    Cpus::from_millis(nproc.saturating_sub(1).clamp(1, most) * 1000)
}

/// Where a create's engine runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// On the processor.
    Processor,
    /// On the graphics card.
    Card {
        /// The most of the card's memory, in bytes, that the engine may be estimated to need.
        memory: u64,
    },
}

impl Place {
    /// What an engine there computes on.
    fn kind(self) -> EngineKind {
        match self {
            Self::Processor => EngineKind::Processor,
            Self::Card { .. } => EngineKind::Card,
        }
    }
}

/// Where a create whose manifest asks for `layers` runs its engine, by what the user's
/// `config.toml` lets a session have of the graphics card (`gpu`); else the reason and the detail
/// of its refusal. It is asked for every create, whatever its `model` of the library: the launch's
/// summary says that a number above 0 is refused, and a session without one has none to run there.
/// Nothing asked of the card is ever run on the processor instead (RT-GPU-12).
pub(super) fn place_of(
    layers: GpuLayers,
    model: Option<&Digest>,
    gpu: &GpuConfig,
) -> Result<Place, (&'static str, &'static str)> {
    let detail = match (layers, model, gpu.memory) {
        (GpuLayers::Auto | GpuLayers::Layers(0), ..) => return Ok(Place::Processor),
        (GpuLayers::Layers(_), ..) => {
            "model.gpu_layers: a number above 0 is not supported: auto and 0 are the processor, \
             all is the graphics card"
        }
        (GpuLayers::All, None, _) => {
            "model.gpu_layers: this session has no model of the library to run on the graphics card"
        }
        (GpuLayers::All, Some(_), None) => {
            "model.gpu_layers: all needs [gpu] memory in config.toml, which is not set"
        }
        (GpuLayers::All, Some(model), Some(memory)) if gpu.models.contains(model) => {
            return Ok(Place::Card {
                memory: memory.bytes(),
            });
        }
        (GpuLayers::All, Some(_), Some(_)) => {
            return Err((
                "gpu-model",
                "model.gpu_layers: [gpu] models in config.toml does not name this model, so it may \
                 not use the graphics card",
            ));
        }
    };
    Err(("gpu-unsupported", detail))
}

/// Why no engine can be what the manifest's `m` asks for, for the model `digest`: the reason and
/// the detail of the refusal. A name is refused, not looked up: the user agreed to the model of
/// that name, and which one that is the library does not say yet (TODO(#210)).
fn unserved(m: &Model, digest: &Digest) -> Option<(&'static str, &'static str)> {
    let named = m.reference.strip_prefix(LIBRARY_REF);
    if m.reference != ANY_REF && named != Some(digest.as_hex()) {
        return Some((
            "model-ref",
            "model.ref: neither any nor library:// with the SHA-256 of the model asked for",
        ));
    }
    None
}

/// The stop flag of a create's hash, set when this is dropped: with the create, however it ends.
#[derive(Default)]
struct HashStop(Arc<AtomicBool>);

impl Drop for HashStop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The hand-off of model `digest` with these `templates`. When the client leaves meanwhile, the
/// hash is stopped and waited for: whatever this answers, no loan of the model is left behind but
/// the answer's own.
///
/// The library's lock is waited for on a thread, which stays when the client leaves, though its
/// connection does not. So it waits in one of `slots`, kept until the library has answered:
/// creates that leave while an import holds the library cannot take every thread, of which that
/// import needs one more to end.
async fn hand_off(
    lib: &SharedLibrary,
    slots: Arc<Semaphore>,
    digest: &Digest,
    templates: Digest,
    left: &ClientLeft,
) -> Result<HandOff, Failed> {
    let d = digest.clone();
    let begun = async {
        let slot = slots.acquire_owned().await;
        let slot = slot.map_err(|_| Failed::Unavailable)?;
        on_library(lib, move |l| {
            let _slot = slot;
            l.begin_hand_off(&d)
        })
        .await
    };
    // Not waited for: an import under way may hold the library for minutes. What is begun once it
    // is free is dropped at once.
    let pending = tokio::select! {
        biased;
        () = left.told() => return Err(Failed::Library(LibraryError::Stopped)),
        p = begun => p?,
    };
    let stop = HashStop::default();
    let flag = Arc::clone(&stop.0);
    let mut checking =
        tokio::task::spawn_blocking(move || pending.check_until(Some(&templates), &flag));
    let checked = tokio::select! {
        biased;
        c = &mut checking => c,
        () = left.told() => {
            drop(stop);
            checking.await
        }
    };
    checked
        .map_err(|_| Failed::Unavailable)?
        .map_err(Failed::Library)
}

/// What a create goes on with after a hand-off that ended as `handed`. `None`: its client has left
/// (`gone`), and that is all there is to record. A fault the checks found is recorded though the
/// client left meanwhile. A model handed off for nobody is given back here.
fn unless_left<T>(handed: Result<T, Failed>, gone: bool) -> Option<Result<T, Failed>> {
    match handed {
        Ok(_) | Err(Failed::Library(LibraryError::Stopped)) if gone => None,
        r => Some(r),
    }
}

/// What a create asks an engine for, admitted and validated.
pub(super) struct EngineAsked<'a> {
    /// The model.
    pub(super) digest: &'a Digest,
    /// The chat templates its user was shown.
    pub(super) templates: Digest,
    /// The harness that is started with it.
    pub(super) harness: Option<HarnessStart>,
    /// What the recording of its conversation takes.
    pub(super) recording: Option<RecordingStart>,
    pub(super) manifest: &'a Manifest,
    /// Where it runs, by [`place_of`].
    pub(super) place: Place,
}

impl<S: SessionSet> Control<S> {
    /// The engine for what `asked` names; else the create's refusal, recorded.
    pub(super) async fn engine_of(
        &self,
        asked: EngineAsked<'_>,
        client: Client,
        left: &ClientLeft,
    ) -> Result<ModelStart, Done> {
        let EngineAsked {
            digest,
            templates,
            harness,
            recording,
            manifest,
            place,
        } = asked;
        let m = &manifest.model;
        if let Some((reason, detail)) = unserved(m, digest) {
            return Err(self.refuse_create(reason, detail, client).await);
        }
        // Each kind of engine has an image of its own; neither stands in for the other.
        let (image, detail) = match place {
            Place::Processor => (
                &self.p.engine,
                "images.lock names no inference image: build and install the images",
            ),
            Place::Card { .. } => (
                &self.p.card_engine,
                "images.lock names no inference-gpu image: run `make images-gpu`, then `make \
                 images-install`, then restart sallyd",
            ),
        };
        let Some(image) = image.clone() else {
            return Err(self.refuse_create("no-default-image", detail, client).await);
        };
        // The launcher's own check comes after the hash and the engine's loading: minutes.
        if harness.is_some() && manifest.harness.is_none() && self.p.harness.is_none() {
            let detail = "the manifest names no harness.image and images.lock no harness image: \
                          build and install the images";
            return Err(self.refuse_create("no-default-image", detail, client).await);
        }
        let slots = Arc::clone(&self.hand_offs);
        let handed = hand_off(&self.p.library, slots, digest, templates, left).await;
        // Its loan is given back first: the model can be removed once the refusal is recorded.
        let Some(handed) = unless_left(handed, left.at().is_some()) else {
            let gone = StartError::Unwanted { id: None };
            return Err(self.start_refused(&gone, client).await);
        };
        let sized = handed.and_then(|h| {
            let size = h.needs().size(m.context, host_share(self.p.env.mem_bytes));
            // The host's share first: more of the card's memory cannot help a model above it.
            let size = match place {
                Place::Processor => size,
                Place::Card { memory } => size.and_then(|s| s.on_card(memory)),
            };
            Ok((size.map_err(|e| Failed::Library(e.into()))?, h))
        });
        match sized {
            Ok((size, model)) => Ok(ModelStart {
                model: VerifiedModel::handed(model),
                image,
                kind: place.kind(),
                size,
                cpus: engine_cpus(self.p.env.nproc),
                limits: Limits::default(),
                harness,
                recording,
            }),
            Err(f) => {
                let method = method::SESSIONS_CREATE;
                Err(self.model_refused(method, Some(digest), &f, client).await)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::rpc::testkit::gpu;

    fn digest(c: char) -> Digest {
        Digest::parse(&c.to_string().repeat(64)).unwrap()
    }

    fn asked(reference: &str) -> Model {
        Model {
            reference: reference.to_owned(),
            context: 8192,
            gpu_layers: GpuLayers::Auto,
        }
    }

    #[test]
    fn an_engine_gets_all_threads_but_one_of_a_small_host_and_half_of_a_large_one() {
        for (nproc, cpus) in [
            (0, 1),
            (1, 1),
            (2, 1),
            (3, 2),
            (8, 7),
            (9, 8),
            (10, 8),
            (16, 8),
            (17, 8),
            (18, 9),
            (24, 12),
            (31, 15),
            (32, 16),
            (33, 16),
            (64, 16),
            (u32::MAX, 16),
        ] {
            assert_eq!(engine_cpus(nproc).millis(), cpus * 1000, "{nproc}");
        }
    }

    /// Without `all` the settings decide nothing, whatever the create's model: `auto` and 0 are
    /// the processor, a number above 0 is refused, though the card may be had.
    #[test]
    fn only_all_asks_for_the_card() {
        let d = digest('a');
        for set in [gpu(None, &[]), gpu(Some(1), &[]), gpu(Some(1), &[&d])] {
            for model in [None, Some(&d)] {
                for layers in [GpuLayers::Auto, GpuLayers::Layers(0)] {
                    let place = place_of(layers, model, &set);
                    assert_eq!(place, Ok(Place::Processor), "{layers:?}, {model:?}");
                }
                for n in [1, 5, u32::MAX] {
                    let (reason, detail) = place_of(GpuLayers::Layers(n), model, &set).unwrap_err();
                    assert_eq!(reason, "gpu-unsupported", "{n}");
                    assert!(detail.contains("a number above 0"), "{n}: {detail}");
                }
            }
        }
    }

    /// `all` is the card with the memory set, for a model that is on the list, and else a refusal
    /// that names what is missing: the model, then the memory, then the list.
    #[test]
    fn the_card_is_had_by_a_listed_model_with_a_memory_set() {
        let (d, other) = (digest('a'), digest('b'));
        for (model, set, reason, why) in [
            (None, gpu(None, &[]), "gpu-unsupported", "no model of the"),
            (
                None,
                gpu(Some(7), &[&d]),
                "gpu-unsupported",
                "no model of the",
            ),
            (Some(&d), gpu(None, &[]), "gpu-unsupported", "[gpu] memory"),
            (
                Some(&d),
                gpu(None, &[&d]),
                "gpu-unsupported",
                "[gpu] memory",
            ),
            (Some(&d), gpu(Some(7), &[]), "gpu-model", "[gpu] models"),
            (
                Some(&d),
                gpu(Some(7), &[&other]),
                "gpu-model",
                "[gpu] models",
            ),
        ] {
            let refused = place_of(GpuLayers::All, model, &set).unwrap_err();
            assert_eq!(refused.0, reason, "{model:?}, {set:?}");
            assert!(refused.1.contains(why), "{model:?}, {set:?}: {refused:?}");
        }
        for listed in [&[&d][..], &[&other, &d]] {
            let place = place_of(GpuLayers::All, Some(&d), &gpu(Some(7), listed));
            assert_eq!(place, Ok(Place::Card { memory: 7 }));
        }
    }

    #[test]
    fn a_manifest_that_names_no_other_model_is_served() {
        let d = digest('a');
        let own = format!("library://{}", d.as_hex());
        for reference in ["any", &own] {
            assert_eq!(unserved(&asked(reference), &d), None, "{reference}");
        }
    }

    #[test]
    fn a_manifest_that_asks_for_another_model_is_refused() {
        let d = digest('a');
        let why = |m: &Model| unserved(m, &d).map(|(reason, _)| reason);
        let other = format!("library://{}", digest('b').as_hex());
        for reference in [
            other.as_str(),
            "library://granite",
            "library://any",
            // The digest alone is no reference.
            d.as_hex(),
        ] {
            let m = asked(reference);
            assert_eq!(why(&m), Some("model-ref"), "{reference}");
        }
    }

    /// Only a hand-off that found no fault, for a client that has left, ends the create as left.
    #[test]
    fn a_fault_is_recorded_though_the_client_left() {
        let stopped = || Err(Failed::Library(LibraryError::Stopped));
        let mismatch = || {
            let why = LibraryError::BlobHashMismatch(digest('a'));
            Err(Failed::Library(why))
        };
        assert!(unless_left(Ok(()), true).is_none());
        assert!(unless_left::<()>(stopped(), true).is_none());
        for gone in [false, true] {
            let went_on = unless_left::<()>(mismatch(), gone);
            assert!(
                matches!(
                    went_on,
                    Some(Err(Failed::Library(LibraryError::BlobHashMismatch(_))))
                ),
                "{gone}"
            );
            let went_on = unless_left::<()>(Err(Failed::Unavailable), gone);
            assert!(matches!(went_on, Some(Err(Failed::Unavailable))), "{gone}");
        }
        assert!(matches!(unless_left(Ok(()), false), Some(Ok(()))));
        assert!(matches!(
            unless_left::<()>(stopped(), false),
            Some(Err(Failed::Library(LibraryError::Stopped)))
        ));
    }

    #[test]
    fn a_dropped_stop_sets_its_flag() {
        let stop = HashStop::default();
        let flag = Arc::clone(&stop.0);
        assert!(!flag.load(Ordering::SeqCst));
        drop(stop);
        assert!(flag.load(Ordering::SeqCst));
    }
}
