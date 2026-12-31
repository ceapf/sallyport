//! The seccomp profiles (ARCHITECTURE §3.4), embedded in the binary (#10). At launch they are
//! written into the session's 0700 directory, so no file outside Sallyport's control decides what
//! a sandbox may call. `scripts/gen_seccomp.py` derives them from containers-common's default
//! profile; the tests here check the properties independently of the generator. The container
//! red-team tests are RT-NET-12 (socket families), RT-NET-14 (socket options), RT-FS-17
//! (namespaces) and RT-FS-24 (seven of the removed calls, in every role).

use std::io::Write as _;
use std::os::fd::AsFd;

use rustix::fs::{Mode, OFlags};

use super::types::Role;

const WORKSPACE: &str = include_str!("../../../../profiles/seccomp-workspace.json");
const HARNESS: &str = include_str!("../../../../profiles/seccomp-harness.json");
const INFERENCE: &str = include_str!("../../../../profiles/seccomp-inference.json");

/// The embedded profile of `role`.
#[must_use]
pub fn profile(role: Role) -> &'static str {
    match role {
        Role::Workspace => WORKSPACE,
        Role::Harness => HARNESS,
        Role::Inference => INFERENCE,
    }
}

/// Writes every role's profile into `dir` (a directory Sallyport just created, 0700) as
/// `seccomp-<role>.json`, mode 0600. Refuses to replace an existing file or follow a symlink.
///
/// # Errors
/// The I/O error, e.g. `EEXIST`.
pub fn write_profiles(dir: impl AsFd) -> std::io::Result<()> {
    for role in [Role::Workspace, Role::Harness, Role::Inference] {
        let fd = sally_core::fd::openat(
            &dir,
            role.profile(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?;
        std::fs::File::from(fd).write_all(profile(role).as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use serde_json::Value;

    use super::*;

    /// ARCHITECTURE §3.4, restated here rather than imported from the generator: a regenerated
    /// profile that allows any of these fails this test.
    const REMOVED: &[&str] = &[
        "mount",
        "umount",
        "umount2",
        "pivot_root",
        "chroot",
        "fsopen",
        "fsconfig",
        "fsmount",
        "fspick",
        "move_mount",
        "open_tree",
        "mount_setattr",
        "ptrace",
        "process_vm_readv",
        "process_vm_writev",
        "pidfd_getfd",
        "keyctl",
        "add_key",
        "request_key",
        "bpf",
        "perf_event_open",
        "userfaultfd",
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "unshare",
        "setns",
        "kexec_load",
        "kexec_file_load",
        "reboot",
        "swapon",
        "swapoff",
        "init_module",
        "finit_module",
        "delete_module",
        "acct",
        "settimeofday",
        "stime",
        "clock_settime",
        "clock_settime64",
        "clock_adjtime",
        "clock_adjtime64",
        "mknod",
        "mknodat",
        "personality",
        "uselib",
        "vhangup",
        "quotactl",
        "quotactl_fd",
        "lookup_dcookie",
        "nfsservctl",
        "open_by_handle_at",
        "name_to_handle_at",
        // 6b security review: no unfilterable socket multiplexer, no kernel log.
        "socketcall",
        "syslog",
        // Flags in memory seccomp cannot read; ENOSYS makes libc fall back to `clone`.
        "clone3",
    ];
    const ROLES: [Role; 3] = [Role::Workspace, Role::Harness, Role::Inference];

    fn rules(role: Role) -> Vec<Value> {
        let p: Value = serde_json::from_str(profile(role)).unwrap();
        assert_eq!(p["defaultAction"], "SCMP_ACT_ERRNO", "{role:?}");
        p["syscalls"].as_array().unwrap().clone()
    }

    fn allows(rule: &Value, name: &str) -> bool {
        rule["action"] != "SCMP_ACT_ERRNO"
            && rule["names"].as_array().unwrap().iter().any(|n| n == name)
    }

    #[test]
    fn no_rule_of_any_role_allows_a_removed_syscall_under_any_condition() {
        for role in ROLES {
            for rule in rules(role) {
                // Every non-errno rule is a plain allow: no trace, log or user notification.
                if rule["action"] != "SCMP_ACT_ERRNO" {
                    assert_eq!(rule["action"], "SCMP_ACT_ALLOW", "{role:?}: {rule}");
                }
                for name in REMOVED {
                    assert!(!allows(&rule, name), "{role:?} allows {name}: {rule}");
                }
            }
        }
    }

    /// The IP sockets workspace and harness may make, as `(family, type, protocol)`, by the
    /// kernel's numbers; restated here rather than imported from the generator.
    const IP_SOCKETS: [(u64, u64, u64); 13] = [
        (2, 1, 0),   // AF_INET, SOCK_STREAM, its default (TCP)
        (2, 1, 6),   // TCP
        (2, 2, 0),   // SOCK_DGRAM, its default (UDP)
        (2, 2, 17),  // UDP
        (2, 2, 1),   // ICMP
        (2, 3, 1),   // SOCK_RAW, ICMP
        (2, 3, 255), // SOCK_RAW, IPPROTO_RAW
        (10, 1, 0),  // AF_INET6, the same
        (10, 1, 6),
        (10, 2, 0),
        (10, 2, 17),
        (10, 2, 58), // ICMPv6
        (10, 3, 58),
    ];

    /// 6b security review H2: an allowlist of address families, never an unconditional
    /// `socket`. AF_VSOCK (40) ignores network namespaces and reaches the hypervisor host.
    /// A rule for an IP socket holds the family, the type and the protocol together, so that no
    /// protocol outside the list (MPTCP, SMC, SCTP) can be asked for: the family and the protocol
    /// by equality on all 64 bits, the type by its low four bits, since the flags of a socket are
    /// in the same number. Each rule's whole condition is compared, so none can be wider.
    #[test]
    fn sockets_are_an_allowlist_of_families_types_and_protocols() {
        use serde_json::json;
        let eq = |index: u64, value: u64| -> serde_json::Value {
            json!({"index": index, "value": value, "valueTwo": 0, "op": "SCMP_CMP_EQ"})
        };
        let unix = json!([eq(0, 1)]);
        let netlink_route = json!([eq(0, 16), eq(2, 0)]);
        let ip = IP_SOCKETS.map(|(family, kind, protocol)| {
            json!([
                eq(0, family),
                {"index": 1, "value": 15, "valueTwo": kind, "op": "SCMP_CMP_MASKED_EQ"},
                eq(2, protocol),
            ])
        });
        for role in ROLES {
            let got: Vec<Value> = rules(role)
                .into_iter()
                .filter(|r| allows(r, "socket"))
                .map(|r| {
                    assert_eq!(r["names"], json!(["socket"]), "{role:?}: {r}");
                    assert!(r.get("includes").is_none_or(|i| i == &json!({})));
                    r["args"].clone()
                })
                .collect();
            let want: Vec<Value> = match role {
                Role::Inference => vec![unix.clone()],
                Role::Workspace | Role::Harness => std::iter::once(unix.clone())
                    .chain(ip.clone())
                    .chain([netlink_route.clone()])
                    .collect(),
            };
            assert_eq!(got, want, "{role:?}");
        }
    }

    /// Security review: `socketpair` follows the family allowlist too. In every role, exactly
    /// one rule allows it; that rule names only `socketpair` and carries an index-0 equality on
    /// AF_UNIX, so every other family gets the profile's default error.
    #[test]
    fn socketpair_is_allowed_for_af_unix_only() {
        for role in ROLES {
            let pairs: Vec<Value> = rules(role)
                .into_iter()
                .filter(|r| allows(r, "socketpair"))
                .collect();
            assert_eq!(pairs.len(), 1, "{role:?}: {pairs:?}");
            let r = &pairs[0];
            assert_eq!(
                r["names"],
                serde_json::json!(["socketpair"]),
                "{role:?}: {r}"
            );
            assert_eq!(r["action"], "SCMP_ACT_ALLOW", "{role:?}: {r}");
            assert_eq!(
                r["args"],
                serde_json::json!([{"index": 0, "value": 1, "valueTwo": 0, "op": "SCMP_CMP_EQ"}]),
                "{role:?}: AF_UNIX only"
            );
            assert!(
                r.get("includes")
                    .is_none_or(|i| i == &serde_json::json!({}))
            );
        }
    }

    /// The socket options every role may set, as `(level, option)`, by the kernel's numbers;
    /// restated here rather than imported from the generator.
    const SOCKET_OPTIONS: [(u64, u64); 18] = [
        (0, 2),   // IP_TTL
        (0, 11),  // IP_RECVERR
        (1, 2),   // SO_REUSEADDR
        (1, 6),   // SO_BROADCAST
        (1, 7),   // SO_SNDBUF
        (1, 8),   // SO_RCVBUF
        (1, 9),   // SO_KEEPALIVE
        (1, 15),  // SO_REUSEPORT
        (1, 20),  // SO_RCVTIMEO
        (1, 21),  // SO_SNDTIMEO
        (6, 1),   // TCP_NODELAY
        (6, 4),   // TCP_KEEPIDLE
        (6, 5),   // TCP_KEEPINTVL
        (6, 6),   // TCP_KEEPCNT
        (6, 30),  // TCP_FASTOPEN_CONNECT
        (41, 16), // IPV6_UNICAST_HOPS
        (41, 25), // IPV6_RECVERR
        (41, 26), // IPV6_V6ONLY
    ];

    /// `setsockopt` is an allowlist of level and option pairs in every role: each rule names
    /// only `setsockopt` and holds the whole of both arguments by equality, so a number with high
    /// bits set, which the kernel would cut off, matches none. `SO_LINGER` (level 1, option 13)
    /// is not on the list.
    #[test]
    fn socket_options_are_an_allowlist_of_level_and_option_pairs() {
        for role in ROLES {
            let mut pairs: Vec<(u64, u64)> = rules(role)
                .into_iter()
                .filter(|r| allows(r, "setsockopt"))
                .map(|r| {
                    assert_eq!(r["names"], serde_json::json!(["setsockopt"]), "{role:?}");
                    let (level, option) = (&r["args"][0]["value"], &r["args"][1]["value"]);
                    assert_eq!(
                        r["args"],
                        serde_json::json!([
                            {"index": 1, "value": level, "valueTwo": 0, "op": "SCMP_CMP_EQ"},
                            {"index": 2, "value": option, "valueTwo": 0, "op": "SCMP_CMP_EQ"},
                        ]),
                        "{role:?}: {r}"
                    );
                    assert!(
                        r.get("includes")
                            .is_none_or(|i| i == &serde_json::json!({}))
                    );
                    (level.as_u64().unwrap(), option.as_u64().unwrap())
                })
                .collect();
            pairs.sort_unstable();
            assert_eq!(pairs, SOCKET_OPTIONS, "{role:?}");
            assert!(!pairs.contains(&(1, 13)), "{role:?}: SO_LINGER");
        }
    }

    /// The kernel's sixteen process limits without number 4, the core limit; written out here
    /// rather than imported from the generator.
    const LIMITS: [u64; 15] = [0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    /// No process of a role changes its core limit, whose 1 keeps a crash from leaving a dump
    /// (RT-FS-27): `setrlimit` and `prlimit64` are allowlists of the other limits, each number by
    /// equality on all 64 bits, since the kernel reads the low 32 only. `prlimit64` may also read
    /// number 4: with a null pointer in place of a new value it changes nothing. No other rule of
    /// any role names either call.
    #[test]
    fn every_limit_but_the_core_limit_may_be_set() {
        use serde_json::json;
        let eq = |index: u64, value: u64| -> Value {
            json!({"index": index, "value": value, "valueTwo": 0, "op": "SCMP_CMP_EQ"})
        };
        let set = LIMITS.map(|n| json!([eq(0, n)]));
        let either: Vec<Value> = LIMITS
            .map(|n| json!([eq(1, n)]))
            .into_iter()
            .chain([json!([eq(1, 4), eq(2, 0)])])
            .collect();
        for role in ROLES {
            for (name, want) in [("setrlimit", &set[..]), ("prlimit64", &either[..])] {
                let got: Vec<Value> = rules(role)
                    .into_iter()
                    .filter(|r| r["names"].as_array().unwrap().iter().any(|n| n == name))
                    .map(|r| {
                        assert_eq!(r["names"], json!([name]), "{role:?}: {r}");
                        assert_eq!(r["action"], "SCMP_ACT_ALLOW", "{role:?}: {r}");
                        assert!(r.get("includes").is_none_or(|i| i == &json!({})));
                        r["args"].clone()
                    })
                    .collect();
                assert_eq!(got, want, "{role:?}: {name}");
            }
        }
    }

    /// 6b security review H1: `clone` may not create namespaces (no nested user or network
    /// namespace, so no CAP_NET_ADMIN over nf_tables); exactly Docker's mask.
    #[test]
    fn clone_is_allowed_only_without_namespace_flags() {
        for role in ROLES {
            let clone: Vec<Value> = rules(role)
                .into_iter()
                .filter(|r| allows(r, "clone"))
                .collect();
            assert_eq!(clone.len(), 1, "{role:?}");
            let r = &clone[0];
            assert_eq!(r["names"], serde_json::json!(["clone"]));
            assert_eq!(r["args"].as_array().unwrap().len(), 1);
            assert_eq!(r["args"][0]["index"], 0);
            assert_eq!(r["args"][0]["op"], "SCMP_CMP_MASKED_EQ");
            assert_eq!(r["args"][0]["value"], 0x7E02_0000_u64);
            assert_eq!(r["args"][0]["valueTwo"], 0);
        }
    }

    /// 6b security review H2: only native architectures, so the 32-bit ABI (`int 0x80`,
    /// `socketcall`) never matches an allow rule.
    #[test]
    fn only_native_architectures_are_listed() {
        for role in ROLES {
            let p: Value = serde_json::from_str(profile(role)).unwrap();
            let arches: Vec<&str> = p["archMap"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| {
                    assert_eq!(a["subArchitectures"], serde_json::json!([]), "{role:?}");
                    a["architecture"].as_str().unwrap()
                })
                .collect();
            assert_eq!(
                arches,
                ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
                "{role:?}"
            );
        }
    }

    #[test]
    fn profiles_are_written_once_0600_and_never_through_a_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sallyd-profiles-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fd = std::fs::File::open(&dir).unwrap();
        write_profiles(&fd).unwrap();
        for role in ROLES {
            let p = dir.join(role.profile());
            assert_eq!(std::fs::read_to_string(&p).unwrap(), profile(role));
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(write_profiles(&fd).is_err(), "never replaced");
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.join("seccomp-workspace.json")).unwrap();
        let fd = std::fs::File::open(&dir).unwrap();
        assert!(write_profiles(&fd).is_err(), "never through a symlink");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
