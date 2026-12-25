//! A session directory that is not private right after it was made is still the failed launch's to
//! remove. A test binary of its own: the file mode mask that makes it so is process-wide.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt as _;

use rustix::fs::Mode;
use sallyd::sandbox::{MadeDirs, SessionDirs};

mod common;
use common::Fx;

/// With a mask that takes the owner's write bit, the first session directory is made 0500 and
/// refused by its check: it is recorded all the same. Control first, in `sallyd`'s own mask: a
/// session whose directories are all right records both.
#[test]
fn a_directory_refused_right_after_it_was_made_is_recorded() {
    let f = Fx::new();
    let xdg = f.root.join("run");
    std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o700)).unwrap();
    let roots = [
        f.paths.socket_root().to_owned(),
        f.paths.data_root().to_owned(),
    ];
    let made = MadeDirs::default();
    SessionDirs::create_recorded(&f.paths, &xdg, &[], 0, &made).unwrap();
    assert_eq!(made.list(), roots, "control");
    for d in &roots {
        std::fs::remove_dir_all(d).unwrap();
    }

    let made = MadeDirs::default();
    let old = rustix::process::umask(Mode::from_raw_mode(0o277));
    let refused = SessionDirs::create_recorded(&f.paths, &xdg, &[], 0, &made);
    rustix::process::umask(old);
    let e = refused.unwrap_err();
    assert!(e.to_string().contains("mode 0700"), "{e}");
    assert!(roots[0].is_dir(), "it was made");
    assert_eq!(made.list(), roots[..1]);
}
