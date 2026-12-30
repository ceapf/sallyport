//! A graphics card that no host has, for the tests that go as far as one can without a card.

use sally_core::model::hash::Digest;
use sallyd::sandbox::card::{Card, CardError, DevicePin, DriverFile, Looking};
use sallyd::sandbox::{Engine, ImageRef, SessionDirs, inference_argv};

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

/// The argv of the card's engine in the session of `dirs`, less the device and the driver's files,
/// which this host may not have: every other option and the engine's command are as the builder
/// wrote them.
pub fn cardless_argv(x: &Lx, dirs: &SessionDirs, session: &str) -> Vec<String> {
    let mut spec = engine_spec(session, x.model().bind());
    spec.engine = Engine::Card(Box::new(card_with(DRIVER)));
    let argv = inference_argv(&x.common_args(dirs), &spec).unwrap();
    let image = argv.iter().position(|a| ImageRef::parse(a).is_ok());
    let image = image.unwrap();
    let (mut kept, mut options) = (Vec::new(), argv[..image].iter());
    while let Some(option) = options.next() {
        let paired = matches!(option.as_str(), "--mount" | "-v");
        let value = paired.then(|| options.next().unwrap());
        let gone = value.is_some_and(|v| option == "--mount" || v.starts_with("/usr/lib/wsl/"));
        if !gone {
            kept.push(option.clone());
            kept.extend(value.cloned());
        }
    }
    assert_eq!(
        kept.len() + 2 * 6,
        image,
        "one device and five files: {argv:?}"
    );
    kept.extend_from_slice(&argv[image..]);
    kept
}

/// Finds the card of [`DRIVER`], as a launcher's search does.
#[allow(clippy::unnecessary_wraps)] // A `FindCard`.
pub fn made_up(_: &Looking) -> Result<Card, CardError> {
    Ok(card_with(DRIVER))
}
