//! What a launch pinned, and its two comparisons (RT-FS-26: a pin swapped between launch and run):
//! on the host after `podman create`, and in the container after `podman init`, before anything
//! runs in it. The start path (`start.rs`, steps 4 and 6) makes one call for each, for every role,
//! so nothing that was pinned can be left out of either.

use std::sync::Arc;

use rustix::fd::OwnedFd;
use sally_core::manifest::ValidatedManifest;

use super::LaunchError;
use super::parts::HostPin;
use crate::sandbox::card::{Card, Looking};
use crate::sandbox::inside::{Expect, check_in_container};
use crate::sandbox::scan::LaunchScan;

/// What a launch pinned.
pub(super) enum Recheck {
    /// The workspace's launch scan (mount roots, `.git` shields and their parents).
    Scan(LaunchScan, Arc<ValidatedManifest>),
    /// The objects a harness or inference launch binds (its socket directory, the model blob).
    Pins(Vec<HostPin>),
    /// The model blob of an engine on the graphics card, and that card. Its device and its driver's
    /// files are no pins: the card compares them itself, with its own refusals.
    Card(HostPin, Box<Card>),
}

impl Recheck {
    /// Step 4, blocking: everything pinned is on the host as it was, the card's device too.
    pub(super) fn on_the_host(&self) -> Result<(), LaunchError> {
        match self {
            Self::Scan(scan, v) => Ok(scan.recheck_host(v)?),
            Self::Pins(pins) => Ok(pins.iter().try_for_each(HostPin::recheck)?),
            Self::Card(model, card) => {
                model.recheck()?;
                Ok(card.recheck_host()?)
            }
        }
    }

    /// Whether [`in_the_container`](Self::in_the_container) reads the driver's files, so must run
    /// in a look, which bounds that.
    pub(super) fn reads_the_driver(&self) -> bool {
        matches!(self, Self::Card(..))
    }

    /// Step 6, blocking: the container whose init's `/proc/<pid>` is `init_dir` shows every bind
    /// pin, and the card's device and its driver's files, each file hashed again. A card is refused
    /// outside a look (`looking`).
    pub(super) fn in_the_container(
        &self,
        looking: Option<&Looking>,
        init_dir: &OwnedFd,
    ) -> Result<(), LaunchError> {
        check_in_container(init_dir, &self.expect()).map_err(LaunchError::MountMismatch)?;
        match (self, looking) {
            (Self::Scan(..) | Self::Pins(_), _) => Ok(()),
            (Self::Card(_, card), Some(looking)) => Ok(card.check_in_container(looking, init_dir)?),
            (Self::Card(..), None) => {
                let why = "the graphics driver's files are read only within a limit";
                Err(LaunchError::Internal(why.into()))
            }
        }
    }

    /// Every bind pin, as the container must show it after `init`.
    fn expect(&self) -> Vec<Expect> {
        match self {
            Self::Scan(scan, _) => scan.bind_expects(),
            Self::Pins(pins) => pins.iter().map(HostPin::expect).collect(),
            Self::Card(model, _) => vec![model.expect()],
        }
    }
}

#[cfg(test)]
#[path = "recheck_tests.rs"]
mod tests;
