//! A graphics card that no host has, for the tests that go as far as one can without a card.

use sally_core::model::hash::Digest;
use sallyd::sandbox::card::{Card, CardError, DevicePin, DriverFile, Looking};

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

/// Finds the card of [`DRIVER`], as a launcher's search does.
#[allow(clippy::unnecessary_wraps)] // A `FindCard`.
pub fn made_up(_: &Looking) -> Result<Card, CardError> {
    Ok(card_with(DRIVER))
}
