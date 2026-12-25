//! The engine of a create that names a model of the library: what the manifest may ask of it, the
//! model handed off for it, and its size.
//!
//! The manifest's `model` is looked at first, for the file is hashed whole and can be large. Then
//! the library hands the model off (SI-6): its row and blob under the library's lock, every check
//! without it. A refusal there is one `model.refuse` naming the library's own reason; no session
//! exists yet, and nothing of one is recorded. The engine's context and memory are one answer,
//! read from that hand-off's own parse of the header: the file is not opened again for them.
//!
//! The hash stops when the create ends, for whatever reason. A client that leaves during it is
//! recorded as every client that leaves before its session is launched.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sally_core::library::{HandOff, LibraryError};
use sally_core::manifest::{Cpus, GpuLayers, Model};
use sally_core::model::hash::Digest;
use sally_proto::method;
use tokio::sync::Semaphore;

use super::control::Control;
use super::control_methods::{Done, SessionSet};
use super::control_models::{Failed, on_library};
use crate::approvals::Client;
use crate::hf::SharedLibrary;
use crate::llm::engine::Limits;
use crate::sandbox::VerifiedModel;
use crate::sandbox::budget::host_share;
use crate::session::{ClientLeft, ModelStart, StartError};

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

/// Why no engine can be what the manifest's `m` asks for, for the model `digest`: the reason and
/// the detail of the refusal. A name is refused, not looked up: the user agreed to the model of
/// that name, and which one that is the library does not say yet (TODO(#210)).
fn unserved(m: &Model, digest: &Digest) -> Option<(&'static str, &'static str)> {
    if !matches!(m.gpu_layers, GpuLayers::Auto | GpuLayers::Layers(0)) {
        return Some((
            "gpu-unsupported",
            "model.gpu_layers: only auto or 0: engines run without a GPU",
        ));
    }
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
/// connection does not. So it waits in one of `places`, kept until the lock is there: creates
/// that leave while an import holds the library cannot take every thread, of which that import
/// needs one more to end.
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

/// Whether a hand-off that ended as `r` was refused for a reason of its own, and not stopped.
fn found_fault<T>(r: &Result<T, Failed>) -> bool {
    !matches!(r, Ok(_) | Err(Failed::Library(LibraryError::Stopped)))
}

impl<S: SessionSet> Control<S> {
    /// The engine for the model `digest` with these `templates`, under the manifest's `m`; else
    /// the create's refusal, recorded.
    pub(super) async fn engine_of(
        &self,
        digest: &Digest,
        templates: Digest,
        m: &Model,
        client: Client,
        left: &ClientLeft,
    ) -> Result<ModelStart, Done> {
        if let Some((reason, detail)) = unserved(m, digest) {
            return Err(self.refuse_create(reason, detail, client).await);
        }
        let Some(image) = self.p.engine.clone() else {
            let detail = "images.lock names no inference image: build and install the images";
            return Err(self.refuse_create("no-default-image", detail, client).await);
        };
        let places = Arc::clone(&self.hand_offs);
        let handed = hand_off(&self.p.library, places, digest, templates, left).await;
        // A check that failed before its client left is recorded for what it found.
        if !found_fault(&handed) && left.at().is_some() {
            // Its loan first: the model can be removed once the refusal is recorded.
            drop(handed);
            let gone = StartError::Unwanted { id: None };
            return Err(self.start_refused(&gone, client).await);
        }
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

    fn asked(reference: &str, gpu_layers: GpuLayers) -> Model {
        Model {
            reference: reference.to_owned(),
            context: 8192,
            gpu_layers,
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

    #[test]
    fn a_manifest_that_names_no_other_model_and_no_gpu_is_served() {
        let d = digest('a');
        let own = format!("library://{}", d.as_hex());
        for reference in ["any", &own] {
            for layers in [GpuLayers::Auto, GpuLayers::Layers(0)] {
                assert_eq!(unserved(&asked(reference, layers), &d), None, "{reference}");
            }
        }
    }

    #[test]
    fn a_manifest_that_asks_for_a_gpu_or_another_model_is_refused() {
        let d = digest('a');
        let why = |m: &Model| unserved(m, &d).map(|(reason, _)| reason);
        for n in [1, 5, u32::MAX] {
            let m = asked("any", GpuLayers::Layers(n));
            assert_eq!(why(&m), Some("gpu-unsupported"), "{n}");
        }
        let other = format!("library://{}", digest('b').as_hex());
        for reference in [
            other.as_str(),
            "library://granite",
            "library://any",
            // The digest alone is no reference.
            d.as_hex(),
        ] {
            let m = asked(reference, GpuLayers::Auto);
            assert_eq!(why(&m), Some("model-ref"), "{reference}");
        }
    }

    #[test]
    fn a_hand_off_that_was_stopped_found_no_fault() {
        assert!(!found_fault(&Ok(())));
        assert!(!found_fault::<()>(&Err(Failed::Library(
            LibraryError::Stopped
        ))));
        let mismatch = LibraryError::BlobHashMismatch(digest('a'));
        assert!(found_fault::<()>(&Err(Failed::Library(mismatch))));
        assert!(found_fault::<()>(&Err(Failed::Unavailable)));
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
