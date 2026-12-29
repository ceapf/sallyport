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
use crate::sandbox::VerifiedModel;
use crate::sandbox::budget::host_share;
use crate::session::{ClientLeft, HarnessStart, ModelStart, StartError};

/// The most processors an engine is given, on a host with more. Chosen, not measured.
const MAX_ENGINE_CPUS: u32 = 8;
/// What `model.ref` says for a model of the library, before its name or digest.
const LIBRARY_REF: &str = "library://";
/// `model.ref` for whichever model the create names.
const ANY_REF: &str = "any";

/// The engine's processors on a host with `nproc`: all but one, at least 1 and at most
/// [`MAX_ENGINE_CPUS`].
fn engine_cpus(nproc: u32) -> Cpus {
    Cpus::from_millis(nproc.saturating_sub(1).clamp(1, MAX_ENGINE_CPUS) * 1000)
}

/// Why a create cannot have what the manifest's `layers` ask of the graphics card: the reason and
/// the detail of the refusal. It is asked for every create, whatever its model: the launch's
/// summary says that a number above 0 is refused, and a session without a `model` of the library
/// has none to run there. Nothing asked of the card is ever run on the processor instead.
pub(super) fn off_the_card(
    layers: GpuLayers,
    model: Option<&Digest>,
) -> Option<(&'static str, &'static str)> {
    let detail = match (layers, model) {
        (GpuLayers::Auto | GpuLayers::Layers(0), _) => return None,
        (GpuLayers::Layers(_), _) => {
            "model.gpu_layers: a number above 0 is not supported: auto and 0 are the processor, \
             all is the graphics card"
        }
        (GpuLayers::All, None) => {
            "model.gpu_layers: this session has no model of the library to run on the graphics card"
        }
        // TODO(#116): no engine runs there yet.
        (GpuLayers::All, Some(_)) => {
            "model.gpu_layers: engines do not run on the graphics card yet"
        }
    };
    Some(("gpu-unsupported", detail))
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
/// connection does not. So it waits in one of `places`, kept until the library has answered:
/// creates that leave while an import holds the library cannot take every thread, of which that
/// import needs one more to end.
async fn hand_off(
    lib: &SharedLibrary,
    places: Arc<Semaphore>,
    digest: &Digest,
    templates: Digest,
    left: &ClientLeft,
) -> Result<HandOff, Failed> {
    let d = digest.clone();
    let begun = async {
        let place = places.acquire_owned().await;
        let place = place.map_err(|_| Failed::Unavailable)?;
        on_library(lib, move |l| {
            let _place = place;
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
        } = asked;
        let m = &manifest.model;
        if let Some((reason, detail)) = unserved(m, digest) {
            return Err(self.refuse_create(reason, detail, client).await);
        }
        let Some(image) = self.p.engine.clone() else {
            let detail = "images.lock names no inference image: build and install the images";
            return Err(self.refuse_create("no-default-image", detail, client).await);
        };
        // The launcher's own check comes after the hash and the engine's loading: minutes.
        if harness.is_some() && manifest.harness.is_none() && self.p.harness.is_none() {
            let detail = "the manifest names no harness.image and images.lock no harness image: \
                          build and install the images";
            return Err(self.refuse_create("no-default-image", detail, client).await);
        }
        let places = Arc::clone(&self.hand_offs);
        let handed = hand_off(&self.p.library, places, digest, templates, left).await;
        // Its loan is given back first: the model can be removed once the refusal is recorded.
        let Some(handed) = unless_left(handed, left.at().is_some()) else {
            let gone = StartError::Unwanted { id: None };
            return Err(self.start_refused(&gone, client).await);
        };
        let sized = handed.and_then(|h| {
            let size = h.needs().size(m.context, host_share(self.p.env.mem_bytes));
            Ok((size.map_err(|e| Failed::Library(e.into()))?, h))
        });
        match sized {
            Ok((size, model)) => Ok(ModelStart {
                model: VerifiedModel::handed(model),
                image,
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
    fn an_engine_gets_the_hosts_processors_less_one_within_its_bounds() {
        for (nproc, cpus) in [
            (0, 1),
            (1, 1),
            (2, 1),
            (3, 2),
            (8, 7),
            (9, 8),
            (10, 8),
            (64, 8),
        ] {
            assert_eq!(engine_cpus(nproc).millis(), cpus * 1000, "{nproc}");
        }
    }

    /// Four askings, a detail for each that is refused; with a model of the library or without.
    #[test]
    fn only_the_processor_is_had_without_a_refusal() {
        let d = digest('a');
        for model in [None, Some(&d)] {
            for layers in [GpuLayers::Auto, GpuLayers::Layers(0)] {
                assert_eq!(off_the_card(layers, model), None, "{layers:?}, {model:?}");
            }
            for n in [1, 5, u32::MAX] {
                let (reason, detail) = off_the_card(GpuLayers::Layers(n), model).unwrap();
                assert_eq!(reason, "gpu-unsupported", "{n}");
                assert!(detail.contains("a number above 0"), "{n}: {detail}");
            }
        }
        for (model, why) in [
            (None, "no model of the library"),
            (Some(&d), "do not run on the graphics card yet"),
        ] {
            let (reason, detail) = off_the_card(GpuLayers::All, model).unwrap();
            assert_eq!(reason, "gpu-unsupported", "{model:?}");
            assert!(detail.contains(why), "{model:?}: {detail}");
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
