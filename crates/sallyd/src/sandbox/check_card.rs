//! What the argv gate asks of the engine on the graphics card besides every engine's rules: the one
//! device, and the driver's five files, each read-only at its own path. In every other container,
//! the card's mount-link probe among them, `--device` is refused as any option that is not known.

use std::path::Path;

use super::argv::MODEL_GUEST;
use super::card::{DEVICE, are_the_five};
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

/// `--device` with `value`: the card's, for its engine alone.
pub(super) fn check_device(value: &str, a: &Allowed) -> Result<(), ArgvError> {
    if !has_the_card(a) {
        return forbid("podman option --device is not allowed here");
    }
    if value == DEVICE {
        Ok(())
    } else {
        forbid(format!("--device must be {DEVICE}"))
    }
}

/// The card's engine carries the device, given `devices` times, and every one of the driver's
/// files; `mounted` tells the destinations.
pub(super) fn require_the_card(
    a: &Allowed,
    devices: usize,
    mounted: impl Fn(&str) -> bool,
) -> Result<(), ArgvError> {
    if !has_the_card(a) {
        return Ok(());
    }
    if devices != 1 {
        return forbid("--device must appear exactly once for the card's engine");
    }
    match drivers(a).find(|s| !mounted(&s.guest)) {
        Some(s) => forbid(format!("-v {} is required for the card's engine", s.guest)),
        None => Ok(()),
    }
}
