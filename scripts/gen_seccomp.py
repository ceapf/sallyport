#!/usr/bin/env python3
"""Derives profiles/seccomp-{workspace,harness,inference,inference-gpu}.json (ARCHITECTURE 3.4).

Input: containers-common's default profile (Docker format), normally
/usr/share/containers/seccomp.json. Run with `python3 -I scripts/gen_seccomp.py <default.json>`.
The output is committed; `crates/sallyd/src/sandbox/profiles.rs` embeds it and its tests check the
properties below, so a regenerated profile that drifts fails CI.

- Every rule that allows a syscall in REMOVED or REPLACED loses that name; rules left empty are
  dropped.
- `clone` is allowed only without namespace flags (Docker's rule): no nested user, network or
  mount namespace, so the kernel surface those expose (nf_tables, mount) stays out of reach.
  `clone3` is not allowed at all (its flags live in memory seccomp cannot read); it fails with
  the default ENOSYS and libc falls back to `clone`.
- `socket` is allowed per address family (AF_UNIX, AF_INET, AF_INET6, AF_NETLINK with
  NETLINK_ROUTE only; inference AF_UNIX only), and for AF_INET and AF_INET6 per type and protocol
  too (IP_SOCKETS: TCP, UDP and ICMP). Families network namespaces do not isolate (AF_VSOCK
  reaches the hypervisor host) and everything else get ENOSYS, MPTCP, SMC and SCTP among them.
  `socketpair` is allowed for AF_UNIX only, in every role; every other family gets ENOSYS too.
- `setsockopt` is allowed for the pairs of level and option in SOCKET_OPTIONS only, in every role;
  any other pair gets ENOSYS, SO_LINGER among them.
- `setrlimit` and `prlimit64` are allowed for each number in LIMITS only, in every role; the core
  limit is not on the list, and `prlimit64` may read it. Setting it gets ENOSYS.
- The engine on the graphics card (inference-gpu) has the processor engine's rules, but for
  `ioctl`, which is allowed for each number in CARD_CALLS only. INIT_ASKS gets ENOTTY, every other
  number ENOSYS.
- Only native architectures: no 32-bit sub-architectures, so `int 0x80` (and `socketcall`,
  which cannot be argument-filtered) never reaches an allow rule.
"""

import json
import sys
from typing import Any

# ARCHITECTURE section 3.4, plus the same capability in other spellings: the new mount API
# (fsopen ... mount_setattr), umount, the 64-bit time calls, clock_adjtime and pidfd_getfd
# (ptrace-like fd theft).
REMOVED = frozenset(
    """
    mount umount umount2 pivot_root chroot fsopen fsconfig fsmount fspick move_mount open_tree
    mount_setattr ptrace process_vm_readv process_vm_writev pidfd_getfd keyctl add_key
    request_key bpf perf_event_open userfaultfd io_uring_setup io_uring_enter io_uring_register
    unshare setns kexec_load kexec_file_load reboot swapon swapoff init_module finit_module
    delete_module acct settimeofday stime clock_settime clock_settime64 clock_adjtime
    clock_adjtime64 mknod mknodat personality uselib vhangup quotactl quotactl_fd lookup_dcookie
    nfsservctl open_by_handle_at name_to_handle_at socketcall syslog
    """.split()
)
# Dropped from every rule and re-added below with argument filters.
REPLACED = frozenset(
    {"clone", "clone3", "socket", "socketpair", "setsockopt", "setrlimit", "prlimit64"}
)

RLIMIT_CORE = 4
# The kernel's process limits without the core limit, whose 1 keeps a crash from leaving a dump on
# the host (RT-FS-27). A number above 15 is none of the kernel's.
# Always a list of what is allowed, for the reason given at SOCKET_OPTIONS.
LIMITS = tuple(n for n in range(16) if n != RLIMIT_CORE)

AF_UNIX, AF_INET, AF_INET6, AF_NETLINK = 1, 2, 10, 16
NETLINK_ROUTE = 0
# socket(2)'s type without its flags (the kernel's SOCK_TYPE_MASK): programs add SOCK_CLOEXEC and
# SOCK_NONBLOCK to the same number.
SOCK_TYPE_MASK = 0xF
SOCK_STREAM, SOCK_DGRAM, SOCK_RAW = 1, 2, 3
# (family, type, protocol, name): what an IP socket may be. Protocol 0 is the type's default. Raw
# sockets are listed so that the missing CAP_NET_RAW refuses them, which RT-NET-08 shows.
# Always a list of what is allowed, for the reason given at SOCKET_OPTIONS.
IP_SOCKETS = (
    (AF_INET, SOCK_STREAM, 0, "TCP by default"),
    (AF_INET, SOCK_STREAM, 6, "TCP"),
    (AF_INET, SOCK_DGRAM, 0, "UDP by default"),
    (AF_INET, SOCK_DGRAM, 17, "UDP"),
    (AF_INET, SOCK_DGRAM, 1, "ICMP"),
    (AF_INET, SOCK_RAW, 1, "raw ICMP"),
    (AF_INET, SOCK_RAW, 255, "raw IP"),
    (AF_INET6, SOCK_STREAM, 0, "TCP by default"),
    (AF_INET6, SOCK_STREAM, 6, "TCP"),
    (AF_INET6, SOCK_DGRAM, 0, "UDP by default"),
    (AF_INET6, SOCK_DGRAM, 17, "UDP"),
    (AF_INET6, SOCK_DGRAM, 58, "ICMPv6"),
    (AF_INET6, SOCK_RAW, 58, "raw ICMPv6"),
)
# (level, option, name): what the programs of the images and curl, git and node set in ordinary
# use (docs/dev/PROBE_NOTES.md). The numbers are the same on both architectures. A program that
# needs another pair gets it here, by name.
# Always a list of what is allowed: seccomp compares 64 bits of each number and the kernel reads
# 32, so a rule that names what to refuse can be walked past.
SOCKET_OPTIONS = (
    (0, 2, "IP_TTL"),
    (0, 11, "IP_RECVERR"),
    (1, 2, "SO_REUSEADDR"),
    (1, 6, "SO_BROADCAST"),
    (1, 7, "SO_SNDBUF"),
    (1, 8, "SO_RCVBUF"),
    (1, 9, "SO_KEEPALIVE"),
    (1, 15, "SO_REUSEPORT"),
    (1, 20, "SO_RCVTIMEO"),
    (1, 21, "SO_SNDTIMEO"),
    (6, 1, "TCP_NODELAY"),
    (6, 4, "TCP_KEEPIDLE"),
    (6, 5, "TCP_KEEPINTVL"),
    (6, 6, "TCP_KEEPCNT"),
    (6, 30, "TCP_FASTOPEN_CONNECT"),
    (41, 16, "IPV6_UNICAST_HOPS"),
    (41, 25, "IPV6_RECVERR"),
    (41, 26, "IPV6_V6ONLY"),
)
# The calls to the graphics card's device that its engine was seen to make (docs/dev/PROBE_NOTES.md).
# The kernel reads the low 32 bits of the number, so a rule holds those alone. It narrows the door
# and is no wall: it cannot see what a call carries.
# Always a list of what is allowed, for the reason given at SOCKET_OPTIONS.
CARD_CALLS = (
    0xC0404702,
    0xC0284704,
    0xC0044705,
    0xC0484706,
    0xC0204707,
    0xC0484708,
    0xC0184709,
    0xC038470A,
    0xC030470B,
    0xC068470C,
    0xC020470D,
    0xC0604710,
    0xC0184713,
    0xC0304718,
    0xC0184720,
    0xC0384734,
    0xC0184736,
    0xC018473E,
    0xC00C4749,
)
LOW_32_BITS = 0xFFFFFFFF
# The container's init asks this of /dev/null and ends on ENOSYS. It gets ENOTTY, which is the
# kernel's own answer there, and the call is never made.
INIT_ASKS = 0x5410
ENOTTY = 25
# CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID
# | CLONE_NEWNET
NAMESPACE_FLAGS = 0x7E020000

Rule = dict[str, Any]


def strip(profile: dict[str, Any]) -> dict[str, Any]:
    out = dict(profile)
    rules: list[Rule] = []
    for rule in profile["syscalls"]:
        names = [n for n in rule["names"] if n not in REPLACED]
        if rule["action"] == "SCMP_ACT_ALLOW":
            names = [n for n in names if n not in REMOVED]
        if not names:
            continue
        rules.append({**rule, "names": names})
    rules.append(
        {
            "names": ["clone"],
            "action": "SCMP_ACT_ALLOW",
            "args": [
                {"index": 0, "value": NAMESPACE_FLAGS, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}
            ],
            "comment": "No namespace flags (ARCHITECTURE section 3.4).",
        }
    )
    out["syscalls"] = rules
    out["archMap"] = [
        {**a, "subArchitectures": []}
        for a in profile["archMap"]
        if a["architecture"] in ("SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64")
    ]
    return out


def ip_socket(family: int, kind: int, protocol: int, name: str) -> Rule:
    return {
        "names": ["socket"],
        "action": "SCMP_ACT_ALLOW",
        "args": [
            {"index": 0, "value": family, "valueTwo": 0, "op": "SCMP_CMP_EQ"},
            {"index": 1, "value": SOCK_TYPE_MASK, "valueTwo": kind, "op": "SCMP_CMP_MASKED_EQ"},
            {"index": 2, "value": protocol, "valueTwo": 0, "op": "SCMP_CMP_EQ"},
        ],
        "comment": f"Address family {family}: {name} (ARCHITECTURE section 3.4; RT-NET-12).",
    }


def limit_rule(call: str, args: list[tuple[int, int]], what: str) -> Rule:
    return {
        "names": [call],
        "action": "SCMP_ACT_ALLOW",
        "args": [
            {"index": index, "value": value, "valueTwo": 0, "op": "SCMP_CMP_EQ"}
            for index, value in args
        ],
        "comment": f"{call}: {what} (ARCHITECTURE section 3.4; RT-FS-27).",
    }


def with_limits(profile: dict[str, Any]) -> dict[str, Any]:
    rules: list[Rule] = list(profile["syscalls"])
    rules.extend(limit_rule("setrlimit", [(0, n)], f"limit {n}") for n in LIMITS)
    rules.extend(limit_rule("prlimit64", [(1, n)], f"limit {n}") for n in LIMITS)
    # A null pointer in place of the new value: nothing is set.
    read = [(1, RLIMIT_CORE), (2, 0)]
    rules.append(limit_rule("prlimit64", read, "the core limit, read only"))
    return {**profile, "syscalls": rules}


def with_sockets(profile: dict[str, Any], families: list[int]) -> dict[str, Any]:
    rules: list[Rule] = list(profile["syscalls"])
    for family in families:
        if family in (AF_INET, AF_INET6):
            rules.extend(ip_socket(*s) for s in IP_SOCKETS if s[0] == family)
            continue
        args = [{"index": 0, "value": family, "valueTwo": 0, "op": "SCMP_CMP_EQ"}]
        if family == AF_NETLINK:
            # NETLINK_ROUTE only, by equality (fails closed; a NE check on the 64-bit argument
            # is bypassable, the kernel truncates it to int).
            args.append({"index": 2, "value": NETLINK_ROUTE, "valueTwo": 0, "op": "SCMP_CMP_EQ"})
        rules.append(
            {
                "names": ["socket"],
                "action": "SCMP_ACT_ALLOW",
                "args": args,
                "comment": f"Address family {family} (ARCHITECTURE section 3.4).",
            }
        )
    rules.append(
        {
            "names": ["socketpair"],
            "action": "SCMP_ACT_ALLOW",
            "args": [{"index": 0, "value": AF_UNIX, "valueTwo": 0, "op": "SCMP_CMP_EQ"}],
            "comment": "socketpair: address family 1 only (ARCHITECTURE section 3.4; RT-NET-12).",
        }
    )
    for level, option, name in SOCKET_OPTIONS:
        rules.append(
            {
                "names": ["setsockopt"],
                "action": "SCMP_ACT_ALLOW",
                "args": [
                    {"index": 1, "value": level, "valueTwo": 0, "op": "SCMP_CMP_EQ"},
                    {"index": 2, "value": option, "valueTwo": 0, "op": "SCMP_CMP_EQ"},
                ],
                "comment": f"setsockopt: {name} (ARCHITECTURE section 3.4; RT-NET-14).",
            }
        )
    return {**profile, "syscalls": rules}


def card_rule(number: int, action: dict[str, Any], what: str) -> Rule:
    return {
        "names": ["ioctl"],
        **action,
        "args": [
            {"index": 1, "value": LOW_32_BITS, "valueTwo": number, "op": "SCMP_CMP_MASKED_EQ"}
        ],
        "comment": f"ioctl {number:#x}: {what} (ARCHITECTURE section 3.4).",
    }


def for_card(profile: dict[str, Any]) -> dict[str, Any]:
    rules: list[Rule] = [
        {**rule, "names": [n for n in rule["names"] if n != "ioctl"]}
        for rule in profile["syscalls"]
    ]
    if not all(rule["names"] for rule in rules):
        raise ValueError("a rule for ioctl alone: decide what becomes of it for the card's engine")
    allow = {"action": "SCMP_ACT_ALLOW"}
    rules.extend(card_rule(n, allow, "the graphics card's engine makes it") for n in CARD_CALLS)
    refuse = {"action": "SCMP_ACT_ERRNO", "errno": "ENOTTY", "errnoRet": ENOTTY}
    rules.append(card_rule(INIT_ASKS, refuse, "the init asks it of /dev/null; never made"))
    return {**profile, "syscalls": rules}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: gen_seccomp.py <containers-common seccomp.json>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        base = with_limits(strip(json.load(f)))
    inet = [AF_UNIX, AF_INET, AF_INET6, AF_NETLINK]
    for role, profile in [
        ("workspace", with_sockets(base, inet)),
        ("harness", with_sockets(base, inet)),
        ("inference", with_sockets(base, [AF_UNIX])),
        ("inference-gpu", for_card(with_sockets(base, [AF_UNIX]))),
    ]:
        with open(f"profiles/seccomp-{role}.json", "w", encoding="utf-8") as f:
            json.dump(profile, f, indent=1, sort_keys=True)
            f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
