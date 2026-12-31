#![allow(clippy::unwrap_used)]

use super::*;

/// What `serve` gives its launcher of its own choosing: sessions that admit exactly 64 live
/// sessions (64 reservations are the control, the 65th is refused) and share half of the
/// descriptor limit, the production cleanup schedule and the default scan limits and disk
/// floor. The egress starter and the spawner are trait objects with nothing to compare;
/// they are not asserted.
#[test]
fn rt_ag_18_the_daemons_choices_hold_the_session_limit() {
    use crate::sandbox::ReserveError;
    use crate::sandbox::budget::{FdRefusal, SessionLimit};
    let DaemonChoices {
        sessions,
        limits,
        disk_floor,
        cleanup,
        ..
    } = daemon_choices(1 << 20, PathBuf::from("/nonexistent/secrets"));
    for n in 0..64 {
        sessions.reserve(&format!("s{n}"), vec![], 0).unwrap();
    }
    assert_eq!(
        sessions.reserve("one-more", vec![], 0),
        Err(ReserveError::SessionLimit(SessionLimit {
            live: 64,
            limit: 64
        }))
    );
    assert_eq!(cleanup, CleanupSchedule::PRODUCTION);
    assert_eq!(limits, ScanLimits::default());
    assert_eq!(disk_floor, DiskFloor::default());
    let sessions = daemon_choices(1000, PathBuf::from("/nonexistent/secrets")).sessions;
    sessions.reserve("a", vec![], 500).unwrap();
    assert!(matches!(
        sessions.reserve("b", vec![], 1),
        Err(ReserveError::FdBudget(FdRefusal { limit: 500, .. }))
    ));
}

/// Every launch of the daemon looks at the kernel's own setting for core dumps, and nothing else
/// chooses the file (RT-FS-27).
#[test]
fn the_daemons_launches_read_the_hosts_own_core_pattern() {
    let choices = daemon_choices(1 << 20, PathBuf::from("/nonexistent/secrets"));
    assert_eq!(
        choices.core_pattern,
        PathBuf::from("/proc/sys/kernel/core_pattern")
    );
}

/// A launch on the graphics card looks for it on the host itself, with every check that has, and
/// for no longer than the constant says.
#[test]
fn the_daemons_launches_find_the_hosts_own_card() {
    let choices = daemon_choices(1 << 20, PathBuf::from("/nonexistent/secrets"));
    let hosts: FindCard = crate::sandbox::card::find_card;
    assert!(std::ptr::fn_addr_eq(choices.find_card, hosts));
    assert_eq!(choices.look_limit, std::time::Duration::from_secs(20));
}

/// RT-SUP-06: both storage roots read at start join the daemon's storage denylist entries,
/// after the defaults, and the check reaches the launcher unchanged, verdict included.
#[test]
fn the_storage_roots_join_the_daemons_denylist() {
    use crate::sandbox::storage::{Outside, StorageRoots};
    let env = HostEnv {
        home: PathBuf::from("/h"),
        other_homes: Vec::new(),
        xdg_config_home: None,
        xdg_data_home: None,
        xdg_state_home: None,
        configured_binaries: Vec::new(),
        refused_fs_kinds: Vec::new(),
        xdg_runtime_dir: None,
        podman_storage: vec![PathBuf::from("/h/.local/share/containers/storage")],
        env_dirs: Vec::new(),
        nproc: 8,
        mem_bytes: 16 << 30,
    };
    let outside = Outside {
        root: "graph",
        path: "/srv/store".into(),
        resolved: None,
        within: "/h/.local/share".into(),
        var: "XDG_DATA_HOME",
    };
    let check = StorageCheck {
        roots: StorageRoots {
            graph: "/srv/store".into(),
            run: "/run/user/1/containers".into(),
        },
        verdict: Err(outside),
    };
    let (env, got) = with_storage(env, check.clone(), &Oplog::new(std::io::sink()));
    assert_eq!(
        env.podman_storage,
        [
            "/h/.local/share/containers/storage",
            "/srv/store",
            "/run/user/1/containers"
        ]
        .map(PathBuf::from)
    );
    assert_eq!(got, check);
    assert_eq!(env.home, PathBuf::from("/h"));
}

/// The CLI finds the socket through `sally_core::paths`: the names agree.
#[test]
fn the_socket_names_are_the_ones_the_cli_derives() {
    assert_eq!(STATE_DIR, sally_core::paths::STATE_DIR);
    assert_eq!(CONTROL_SOCK, sally_core::paths::CONTROL_SOCKET);
}

/// A start refused at the orphan sweep says how to list this installation's
/// containers, by its label (never by an `sp-*` name), in constant text that adds no
/// byte of the listing. It also names the one way out for an engine that hangs on the graphics
/// card, which no `podman rm` ends.
#[test]
fn a_refused_orphan_sweep_names_the_label_to_list_by() {
    let e = DaemonError::Orphans(LaunchError::Command {
        verb: "ps",
        msg: "stdout refused: over 65536 bytes".into(),
    });
    assert_eq!(
        e.to_string(),
        "removing orphaned containers: podman ps: stdout refused: over 65536 bytes (list \
         them with `podman ps --all --filter label=sallyport.installation=<id>`; the id is \
         the `installation` file in sallyd's state directory; if one that used the graphics \
         card stays after another start, restart WSL, which ends everything that runs in it)"
    );
    // The hint spells the label as a literal: it must be the label the launcher sets.
    let filter = format!("label={}=<id>", crate::sandbox::INSTALLATION_LABEL);
    assert!(e.to_string().contains(&filter), "{e}");
    // A sweep that could not remove every orphan keeps the same hint.
    let e = DaemonError::Orphans(LaunchError::Command {
        verb: "rm",
        msg: "1 of 2 orphaned containers not removed; first: sp-ws-a".into(),
    });
    assert_eq!(
        e.to_string(),
        "removing orphaned containers: podman rm: 1 of 2 orphaned containers not removed; \
         first: sp-ws-a (list them with `podman ps --all --filter \
         label=sallyport.installation=<id>`; the id is the `installation` file in sallyd's \
         state directory; if one that used the graphics card stays after another start, \
         restart WSL, which ends everything that runs in it)"
    );
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/serve-tests")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    // The config is a trusted file: its path has no `..`.
    std::fs::canonicalize(&d).unwrap()
}

/// The shared reader's verdicts reach startup unchanged (its own tests are in sally-core's
/// `tests/config.rs`): the file read, and a refusal naming the file.
#[test]
fn startup_reads_the_config_through_the_shared_reader() {
    let d = scratch("config");
    let file = d.join("config.toml");
    std::fs::write(&file, "[sandbox]\nruntime_path = \"/opt/crun\"\n").unwrap();
    assert_eq!(
        read_config(&file).unwrap().sandbox.runtime_path,
        Some(PathBuf::from("/opt/crun"))
    );
    let link = d.join("link.toml");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    match read_config(&link) {
        Err(DaemonError::Config { path, msg }) => {
            assert_eq!(path, link.display().to_string());
            assert_eq!(msg, "a symlink is not followed");
        }
        other => panic!("{other:?}"),
    }
    std::fs::remove_dir_all(&d).unwrap();
}
