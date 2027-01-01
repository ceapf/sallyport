//! A graphics card that no host has, for the tests that go as far as one can without a card.

use sally_core::model::hash::Digest;
use sallyd::sandbox::card::{Card, CardError, DEVICE_MOUNT, DevicePin, DriverFile, Looking};
use sallyd::sandbox::{Engine, SessionDirs, inference_argv};

use super::container::{Lx, engine_spec};

/// The five files of the driver, by hand; `drv.1` is the driver's folder.
pub const DRIVER: [&str; 5] = [
    "/usr/lib/wsl/lib/libdxcore.so",
    "/usr/lib/wsl/lib/libcuda.so.1",
    "/usr/lib/wsl/drivers/drv.1/libcuda.so.1.1",
    "/usr/lib/wsl/drivers/drv.1/libnvdxgdmal.so.1",
    "/usr/lib/wsl/drivers/drv.1/nvcubins.bin",
];

/// A card with these `files`; every one of its numbers is made up, and each file's hash is 64 `a`.
pub fn card_with(files: [&str; 5]) -> Card {
    let digest = Digest::parse(&"a".repeat(64)).unwrap();
    Card {
        device: DevicePin {
            dev: 1,
            ino: 2,
            rdev: 3,
        },
        folder: "drv.1".into(),
        files: files.map(|path| DriverFile {
            path: path.into(),
            dev: 4,
            ino: 5,
            digest: digest.clone(),
        }),
    }
}

/// The argv of the card's engine in a new session `tag` on the test image, less the device and the
/// driver's files, which this host may not have: every other option and the engine's command are as
/// the builder wrote them. Makes the session's folders.
pub fn cardless_argv(x: &Lx, tag: &str) -> Vec<String> {
    let paths = x.paths(tag);
    let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
    let mut spec = engine_spec(paths.id().as_str(), x.model().bind());
    spec.engine = Engine::Card(Box::new(card_with(DRIVER)));
    let mut argv = inference_argv(&x.common_args(&dirs), &spec).unwrap();
    let at = argv.iter().position(|a| a == "--mount").unwrap();
    let gone: Vec<String> = argv.drain(at..at + 2 * 6).collect();
    let (device, files) = gone.split_at(2);
    assert_eq!(device, ["--mount", DEVICE_MOUNT]);
    for (pair, path) in files.chunks(2).zip(DRIVER) {
        let own = pair[0] == "-v" && pair[1].starts_with(&format!("{path}:"));
        assert!(own, "{gone:?}");
    }
    argv
}

/// Finds the card of [`DRIVER`], as a launcher's search does.
#[allow(clippy::unnecessary_wraps)] // A `FindCard`.
pub fn made_up(_: &Looking) -> Result<Card, CardError> {
    Ok(card_with(DRIVER))
}
