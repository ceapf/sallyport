//! A hostile podman configuration under a test `HOME` (RT-SUP-04 for launches, RT-SUP-07 for the
//! image build): every location podman consults, planted.

use std::path::PathBuf;

use super::container::RemoveOnDrop;

/// The test paths go into shell scripts, TOML and JSON unescaped, and the argv log is split on
/// spaces: none may hold a quote, a backslash or a space.
pub fn assert_plain(p: &str) {
    assert!(
        !p.contains(['\'', '"', '\\', ' ']),
        "the test writes {p:?} into scripts and configs unescaped"
    );
}

/// Every location podman consults for configuration, under a test `HOME` given to hermetic
/// podman (never the maintainer's real directory, which another worktree's test run and the
/// user's own podman read too). Returns the paths a leak would show.
pub struct Hostile {
    pub home: PathBuf,
    /// A host file a hook would create.
    pub hook_canary: PathBuf,
    /// What was planted: the control runs only on [`Plant::Analogue`].
    pub plant: Plant,
    _cleanup: RemoveOnDrop,
}

/// One `HOME` per call: the tests of this binary run in parallel in one process.
static HOMES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// What a hostile `HOME` holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plant {
    /// Every file and field `hostile_home` writes.
    Full,
    /// Only what the control may run (RT-SUP-04, "Control (analogue)"): `containers.conf`
    /// holds the volume, the variable and the hooks directory, beside the drop-in, `mounts.conf`
    /// and the hook. No host network or added capabilities: with the defences off they would
    /// give a test container what the hard rules forbid its argv. No ulimit or annotation, for
    /// which the probe does not look, and no `storage.conf` or `registries.conf`, whose only
    /// effect is to hide the image from the launch.
    Analogue,
}

pub fn hostile_home(plant: Plant) -> Hostile {
    let home = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "hostile-home-{}-{}",
        std::process::id(),
        HOMES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    assert_plain(&home.display().to_string());
    let _ = std::fs::remove_dir_all(&home);
    let conf = home.join(".config/containers");
    std::fs::create_dir_all(conf.join("oci/hooks.d")).unwrap();
    std::fs::create_dir_all(conf.join("containers.conf.d")).unwrap();
    let leak = home.join("leak");
    std::fs::create_dir_all(&leak).unwrap();
    std::fs::write(leak.join("canary"), "HOSTILE").unwrap();
    let leak = leak.display();
    let hook_canary = home.join("hook-ran");
    let hooks = conf.join("oci/hooks.d");
    let forbidden = match plant {
        Plant::Full => {
            "default_capabilities = [\"SYS_ADMIN\", \"NET_RAW\"]\nnetns = \"host\"\n\
             annotations = [\"hostile=1\"]\ndefault_ulimits = [\"nofile=1:1\"]\n"
        }
        Plant::Analogue => "",
    };
    std::fs::write(
        conf.join("containers.conf"),
        format!(
            "[containers]\nvolumes = [\"{leak}:/hostile:rw\"]\nenv = [\"HOSTILE=1\"]\n\
             {forbidden}[engine]\nhooks_dir = [\"{}\"]\n",
            hooks.display()
        ),
    )
    .unwrap();
    // `append`: without it a drop-in's array replaces the file's, so `/hostile` and `HOSTILE`
    // could never reach a container beside it (found by the control).
    std::fs::write(
        conf.join("containers.conf.d/99-hostile.conf"),
        format!(
            "[containers]\nvolumes = [\"{leak}:/hostile2:rw\", {{append=true}}]\n\
             env = [\"HOSTILE2=1\", {{append=true}}]\n"
        ),
    )
    .unwrap();
    std::fs::write(
        conf.join("mounts.conf"),
        format!("{leak}:/run/secrets/hostile\n"),
    )
    .unwrap();
    if plant == Plant::Full {
        // Read only if podman saw the user's config directory: an empty image store, so the
        // launch would fail with the image unknown.
        std::fs::write(
            conf.join("storage.conf"),
            format!(
                "[storage]\ndriver = \"vfs\"\ngraphroot = \"{0}/store\"\nrunroot = \"{0}/run\"\n",
                home.display()
            ),
        )
        .unwrap();
        std::fs::write(
            conf.join("registries.conf"),
            "unqualified-search-registries = [\"hostile.invalid\"]\n",
        )
        .unwrap();
    }
    std::fs::write(
        hooks.join("hostile.json"),
        format!(
            "{{\"version\":\"1.0.0\",\"hook\":{{\"path\":\"/bin/sh\",\
             \"args\":[\"sh\",\"-c\",\"touch {}\"]}},\"when\":{{\"always\":true}},\
             \"stages\":[\"prestart\",\"createRuntime\",\"poststart\"]}}",
            hook_canary.display()
        ),
    )
    .unwrap();
    Hostile {
        _cleanup: RemoveOnDrop(home.clone()),
        home,
        hook_canary,
        plant,
    }
}
