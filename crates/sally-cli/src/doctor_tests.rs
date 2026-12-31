#![allow(clippy::unwrap_used)]

use super::*;

fn good() -> Facts {
    Facts {
        cgroup_fs: Ok(CGROUP2_MAGIC),
        kernel: Ok("6.6.87-generic\n".into()),
        runtime_dir: Some(Ok((1000, 0o40700, true))),
        euid: 1000,
        storage_conf: false,
        core_hard: Some(1),
        core_pattern: Ok(Some("core\n".into())),
    }
}

fn is_fail(v: &Verdict) -> bool {
    matches!(v, Verdict::Fail(_))
}

#[test]
fn a_small_fact_is_read_whole_up_to_its_cap() {
    let d = std::env::temp_dir().join(format!("sc-doc-small-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let short = d.join("short");
    std::fs::write(&short, "6.6.87-generic\n").unwrap();
    assert_eq!(read_small(&short).unwrap(), "6.6.87-generic\n");
    let long = d.join("long");
    std::fs::write(&long, "k".repeat(300)).unwrap();
    assert_eq!(read_small(&long).unwrap(), "k".repeat(256));
    assert!(read_small(&d.join("missing")).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_ready_host_passes_every_check() {
    let (all, code) = verdicts(&good());
    assert_eq!(code, EXIT_OK);
    assert!(all.iter().all(|v| matches!(v, Verdict::Pass(_))), "{all:?}");
}

#[test]
fn cgroup_v1_fails() {
    assert!(is_fail(&cgroup(&Ok(0x0102_7184))));
    assert!(matches!(cgroup(&Err("x".into())), Verdict::Unknown(_)));
    let f = Facts {
        cgroup_fs: Ok(0x0102_7184),
        ..good()
    };
    assert_eq!(verdicts(&f).1, EXIT_REFUSED);
}

#[test]
fn a_kernel_before_5_14_fails() {
    for (r, ok) in [
        ("5.14.0", true),
        ("5.15.0-91-generic", true),
        ("6.0", true),
        ("5.13.19", false),
        ("5.8.0", false),
        ("4.19.0", false),
    ] {
        assert_eq!(!is_fail(&kernel(&Ok(r.into()))), ok, "{r}");
    }
    assert!(matches!(kernel(&Ok("v".into())), Verdict::Unknown(_)));
    assert!(matches!(kernel(&Err("x".into())), Verdict::Unknown(_)));
}

#[test]
fn the_runtime_dir_must_be_a_private_directory_of_the_user() {
    assert!(is_fail(&runtime_dir(&None, 1000)));
    assert!(is_fail(&runtime_dir(&Some(Ok((1000, 0o700, false))), 1000)));
    assert!(is_fail(&runtime_dir(&Some(Ok((1001, 0o700, true))), 1000)));
    assert!(is_fail(&runtime_dir(&Some(Ok((1000, 0o750, true))), 1000)));
    assert!(is_fail(&runtime_dir(&Some(Ok((1000, 0o1700, true))), 1000)));
    assert!(matches!(
        runtime_dir(&Some(Ok((1000, 0o40700, true))), 1000),
        Verdict::Pass(_)
    ));
    assert!(matches!(
        runtime_dir(&Some(Err("x".into())), 1000),
        Verdict::Unknown(_)
    ));
}

#[test]
fn root_fails_and_a_storage_conf_is_only_noted() {
    assert!(is_fail(&not_root(0)));
    assert!(matches!(not_root(1), Verdict::Pass(_)));
    assert!(matches!(storage_conf(true), Verdict::Note(_)));
    let f = Facts {
        storage_conf: true,
        ..good()
    };
    assert_eq!(verdicts(&f).1, EXIT_OK);
}

/// RT-FS-27: the two hosts on which `sallyd` refuses to start.
#[test]
fn a_hard_core_limit_of_zero_and_a_core_pattern_with_a_socket_fail() {
    assert!(is_fail(&core_limit(Some(0))));
    for hard in [Some(1), Some(2), None] {
        assert!(matches!(core_limit(hard), Verdict::Pass(_)), "{hard:?}");
    }
    let pattern = |p: &str| core_pattern(&Ok(Some(p.into())));
    for p in ["@/run/dumps.sock\n", "@@/run/dumps.sock\n"] {
        assert!(is_fail(&pattern(p)), "{p:?}");
    }
    for p in ["core\n", "|/usr/lib/crash %p\n", "/var/core/%p@%h\n", "\n"] {
        assert!(matches!(pattern(p), Verdict::Pass(_)), "{p:?}");
    }
    assert!(matches!(core_pattern(&Ok(None)), Verdict::Pass(_)));
    assert!(matches!(
        core_pattern(&Err("x".into())),
        Verdict::Unknown(_)
    ));
    for f in [
        Facts {
            core_hard: Some(0),
            ..good()
        },
        Facts {
            core_pattern: Ok(Some("@/run/dumps.sock\n".into())),
            ..good()
        },
    ] {
        assert_eq!(verdicts(&f).1, EXIT_REFUSED, "{f:?}");
    }
}

#[test]
fn a_file_that_is_not_there_is_no_failed_read() {
    let failed = |kind: std::io::ErrorKind| if_there(Err(kind.into()));
    assert_eq!(if_there(Ok("core\n".into())), Ok(Some("core\n".into())));
    assert_eq!(failed(std::io::ErrorKind::NotFound), Ok(None));
    assert!(failed(std::io::ErrorKind::PermissionDenied).is_err());
}

#[test]
fn an_unreadable_fact_outranks_a_failure() {
    let f = Facts {
        euid: 0,
        kernel: Err("x".into()),
        ..good()
    };
    assert_eq!(verdicts(&f).1, EXIT_FAILED);
}

#[test]
fn doctor_prints_one_tagged_line_per_check() {
    let f = Facts {
        euid: 0,
        runtime_dir: Some(Ok((0, 0o40700, true))),
        storage_conf: true,
        ..good()
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = doctor(
        &f,
        &mut Out {
            out: &mut out,
            err: &mut err,
        },
    );
    assert_eq!(code, EXIT_REFUSED);
    let out = String::from_utf8(out).unwrap();
    let tags: Vec<&str> = out.lines().map(|l| &l[..4]).collect();
    let want = ["PASS", "PASS", "PASS", "FAIL", "NOTE", "PASS", "PASS"];
    assert_eq!(tags, want);
}
