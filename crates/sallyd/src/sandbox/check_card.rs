//! What the argv gate asks of the engine on the graphics card besides every engine's rules: the one
//! device, by one fixed `--mount`, and the driver's five files, each read-only at its own path. In
//! every other container, the card's mount-link probe among them, `--mount` is refused; `--device` is
//! refused everywhere, as any option that is not known.

use std::path::Path;

use super::argv::MODEL_GUEST;
use super::card::{DEVICE_MOUNT, are_the_five};
use super::check::{Allowed, Grant, Source, forbid};
use super::engine::EngineKind;
use super::types::ArgvError;

/// Whether the argv under `a` carries the card's device and files: the card's engine itself.
fn has_the_card(a: &Allowed) -> bool {
    let kind = a.engine.as_ref().map(|e| e.kind);
    kind == Some(EngineKind::Card) && !a.probe
}

/// The sources of the driver's files under `a`: every one but the model.
fn drivers(a: &Allowed) -> impl Iterator<Item = &Source> {
    a.sources.iter().filter(|s| s.guest != MODEL_GUEST)
}

/// A card's policy names exactly the driver's five files besides the model, each read-only at its
/// own path.
pub(super) fn check_policy(a: &Allowed) -> Result<(), ArgvError> {
    if !has_the_card(a) {
        return Ok(());
    }
    let paths: Vec<&Path> = drivers(a).map(|s| s.path.as_path()).collect();
    let at_home = |s: &Source| s.path == Path::new(&s.guest) && s.grant == Grant::Ro;
    if are_the_five(&paths) && drivers(a).all(at_home) {
        Ok(())
    } else {
        forbid("a card's policy must name the driver's five files, each read-only at its own path")
    }
}

/// `--mount` with `value`: the card's device, for its engine alone.
pub(super) fn check_mount(value: &str, a: &Allowed) -> Result<(), ArgvError> {
    if !has_the_card(a) {
        return forbid("podman option --mount is not allowed here");
    }
    if value == DEVICE_MOUNT {
        Ok(())
    } else {
        forbid(format!("--mount must be {DEVICE_MOUNT}"))
    }
}

/// The card's engine carries the device's `--mount`, given `mounts` times, and every one of the
/// driver's files; `mounted` tells the destinations of the `-v` mounts.
pub(super) fn require_the_card(
    a: &Allowed,
    mounts: usize,
    mounted: impl Fn(&str) -> bool,
) -> Result<(), ArgvError> {
    if !has_the_card(a) {
        return Ok(());
    }
    if mounts != 1 {
        return forbid("--mount must appear exactly once for the card's engine");
    }
    match drivers(a).find(|s| !mounted(&s.guest)) {
        Some(s) => forbid(format!("-v {} is required for the card's engine", s.guest)),
        None => Ok(()),
    }
}
