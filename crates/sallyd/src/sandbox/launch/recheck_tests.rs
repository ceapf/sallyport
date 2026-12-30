//! The two comparisons of what a launch pinned, with this process standing in for the container's
//! init: its root is the host's, so what was pinned is there at its own path. The card is made up:
//! no host has its device, so a comparison that gets as far as the card is refused by it.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{Mode, OFlags};
use sally_core::model::hash::Digest;

use super::*;
use crate::hf::testkit::TmpLib;
use crate::sandbox::ModelBind;
use crate::sandbox::card::{CardError, DevicePin, DriverFile};

/// A card with a device that no host has.
fn no_such_card() -> Box<Card> {
    let digest = Digest::parse(&"a".repeat(64)).unwrap();
    let file = |name: &str| DriverFile {
        path: Path::new("/nowhere").join(name),
        dev: 4,
        ino: 5,
        digest: digest.clone(),
    };
    Box::new(Card {
        device: DevicePin {
            dev: 1,
            ino: 2,
            rdev: 3,
        },
        folder: "drv.1".into(),
        files: ["a", "b", "c", "d", "e"].map(file),
    })
}

/// The pin of `model`, bound at its own path: there this process shows it.
fn pin(model: &ModelBind) -> HostPin {
    HostPin::model(model, model.path().to_str().unwrap())
}

/// The `/proc` folder at `path`, held as the launch holds the init's.
fn held(path: &str) -> OwnedFd {
    sally_core::fd::open(path, OFlags::PATH | OFlags::DIRECTORY, Mode::empty()).unwrap()
}

/// Puts another file of the same bytes at the model's path.
fn swap(model: &ModelBind) {
    let new = model.path().with_file_name("new");
    std::fs::copy(model.path(), &new).unwrap();
    std::fs::rename(&new, model.path()).unwrap();
}

/// An engine on the card is held to its model and to its card, in each comparison: with the model
/// in place it is the card that refuses, and with another model it is the model.
#[test]
fn an_engine_on_the_card_is_held_to_its_model_and_to_its_card() {
    let lib = TmpLib::open("recheck-card", 0);
    let model = lib.handed("m").bind();
    let recheck = Recheck::Card(pin(&model), no_such_card());
    let ours = held("/proc/self");

    let on_host = recheck.on_the_host();
    let inside = recheck.in_the_container(&ours);
    for (at, e) in [("host", on_host), ("container", inside)] {
        assert!(
            matches!(e, Err(LaunchError::Card(CardError::Unsupported(_)))),
            "{at}: {e:?}"
        );
    }

    swap(&model);
    let e = recheck.on_the_host();
    assert!(matches!(e, Err(LaunchError::Pin(_))), "{e:?}");
    let e = recheck.in_the_container(&ours);
    assert!(matches!(e, Err(LaunchError::MountMismatch(_))), "{e:?}");
}

/// The pins of the other launches are each compared, the last one too, and nothing is asked of a
/// card. Control: untouched, both comparisons pass.
#[test]
fn every_pin_is_compared_and_no_card_is_asked_for() {
    let lib = TmpLib::open("recheck-pins", 0);
    let models = ["first", "last"].map(|tag| lib.handed(tag).bind());
    let recheck = Recheck::Pins(models.iter().map(pin).collect());
    let ours = held("/proc/self");
    recheck.on_the_host().unwrap();
    recheck.in_the_container(&ours).unwrap();

    let [_, last] = &models;
    swap(last);
    let Err(LaunchError::Pin(e)) = recheck.on_the_host() else {
        panic!("another file at the last pin's path passed")
    };
    assert_eq!(e.path, last.path().display().to_string());
    let Err(LaunchError::MountMismatch(e)) = recheck.in_the_container(&ours) else {
        panic!("another file at the last pin's path passed in the container")
    };
    assert_eq!(e.guest, last.path().display().to_string());
    let now = std::fs::symlink_metadata(last.path()).unwrap();
    assert_ne!(last.identity(), (now.dev(), now.ino()), "control: swapped");
}

/// A `/proc` folder without a root is refused: a container that has ended shows nothing.
#[test]
fn a_container_that_has_ended_is_refused() {
    let lib = TmpLib::open("recheck-ended", 0);
    let model = lib.handed("m").bind();
    let gone = held("/proc/sys");
    for recheck in [
        Recheck::Pins(vec![pin(&model)]),
        Recheck::Pins(Vec::new()),
        Recheck::Card(pin(&model), no_such_card()),
    ] {
        let e = recheck.in_the_container(&gone);
        assert!(matches!(e, Err(LaunchError::MountMismatch(_))), "{e:?}");
    }
}
