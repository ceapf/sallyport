//! The daemon's file-descriptor budget (#48). `sallyd` raises its soft
//! `RLIMIT_NOFILE` to the hard limit at startup; half of the raised limit is shared by the live
//! sessions, the other half stays for the daemon itself (control connections, audit, podman
//! pipes). A session reserves its worst case together with its overlap claim
//! ([`super::Sessions::reserve`]) and frees it on release, so the sum over sessions can never run
//! the daemon out of descriptors (one session's EMFILE would hit every session).
//!
//! The same reservation also bounds how many sessions are live at once ([`MAX_LIVE_SESSIONS`]),
//! so the orphan sweep's container listing stays under the launcher's stdout cap.
//!
//! The memory limits of a session with a model are added up before anything of it is made
//! ([`admit_memory`]): each container is held to its own, and those of this one session together
//! leave the host a quarter of its memory. What other live sessions may use is not counted.

use super::argv::HARNESS_MEMORY;
use crate::egress::server::ADMISSION_EXTRA;

/// Descriptors a session holds besides its egress connections: its listeners (`agent.sock`,
/// `llm.sock`, `out.sock`, `net.sock`), the connections on `agent.sock` and `llm.sock`, a running
/// `shell` command's pipes and process handles, the watchdog's init directory and cgroup event
/// files, the files of the scope that the free-space floor freezes and kills by, what the
/// observers of its instance and its harness hold, the three connections of its harness's output,
/// what the runtime of its `net.sock` thread holds, with the one client that waits there for a
/// slot, what that of its instance's thread holds, with the way to the engine, and a directory on
/// each filesystem that the free-space floor watches: the state's and the audit log's. Rounded up
/// past their sum (`fixed_part_covers_every_holder`): each written mount on a device of its own
/// takes one of the 10 that are left. More such devices in one manifest are not covered
/// (TODO(#579)): what they take is the daemon's own half of the limit.
pub(crate) const SESSION_FIXED_FDS: u64 = 64;

/// The budget the live sessions share: half of the raised soft `RLIMIT_NOFILE`.
#[must_use]
pub(crate) const fn session_budget(nofile: u64) -> u64 {
    nofile / 2
}

/// A session's worst case: two descriptors per egress connection (the sandbox's side and the
/// upstream's), for `max_connections` plus the [`ADMISSION_EXTRA`] answered 429, plus
/// [`SESSION_FIXED_FDS`].
#[must_use]
pub(crate) fn session_cost(max_connections: u32) -> u64 {
    let extra = u64::try_from(ADMISSION_EXTRA).unwrap_or(u64::MAX);
    u64::from(max_connections)
        .saturating_add(extra)
        .saturating_mul(2)
        .saturating_add(SESSION_FIXED_FDS)
}

/// A session refused because its worst case does not fit (`sandbox.refuse reason "fd-budget"`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the session needs {needed} file descriptors, {free} of the daemon's session budget of {limit} \
     are free (half of RLIMIT_NOFILE; lower network.max_connections or stop a session)"
)]
pub struct FdRefusal {
    /// The session's worst case.
    pub needed: u64,
    /// What the live sessions leave free.
    pub free: u64,
    /// The whole session budget.
    pub limit: u64,
}

/// Admits `needed` when it fits in what `used` leaves of `limit`; a limit too low for even one
/// session is the same refusal.
///
/// # Errors
/// [`FdRefusal`] naming the three numbers.
pub(crate) fn admit(limit: u64, used: u64, needed: u64) -> Result<(), FdRefusal> {
    let free = limit.saturating_sub(used);
    if needed <= free {
        Ok(())
    } else {
        Err(FdRefusal {
            needed,
            free,
            limit,
        })
    }
}

/// The most sessions one `sallyd` keeps live at once. Every live session can leave containers
/// in the orphan sweep's `podman ps` listing, and a listing over the launcher's stdout cap fails
/// the whole sweep, so the count is bounded where a session is admitted, not where the listing
/// is read (`orphans::tests::rt_ag_18_the_session_limit_keeps_the_worst_listing_under_the_cap`;
/// RT-AG-18).
pub const MAX_LIVE_SESSIONS: usize = 64;

/// A session refused because `limit` sessions are already live
/// (`sandbox.refuse reason "session-limit"`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{live} sessions are live, the daemon's limit is {limit} (stop a session)")]
pub struct SessionLimit {
    /// The sessions live when this one asked.
    pub live: usize,
    /// The most sessions the daemon keeps live.
    pub limit: usize,
}

/// Admits one more session while fewer than `limit` are `live`; a limit of 0 admits none.
///
/// # Errors
/// [`SessionLimit`] naming both numbers.
pub(crate) fn admit_session(limit: usize, live: usize) -> Result<(), SessionLimit> {
    if live < limit {
        Ok(())
    } else {
        Err(SessionLimit { live, limit })
    }
}

/// The most of the host's total memory that a session's containers may be given, in percent.
pub(super) const HOST_SHARE_PERCENT: u128 = 75;

/// Whether `bytes` are at most [`HOST_SHARE_PERCENT`] of a host with `host` bytes of memory in
/// all (its total, not what is free now).
pub(super) fn within_host_share(bytes: u128, host: u64) -> bool {
    bytes * 100 <= u128::from(host) * HOST_SHARE_PERCENT
}

/// The most bytes that are within a host's share ([`within_host_share`]).
pub(crate) fn host_share(host: u64) -> u64 {
    // At most `host`, so it fits.
    u64::try_from(u128::from(host) * HOST_SHARE_PERCENT / 100).unwrap_or(host)
}

/// A session with a model refused because its containers' memory limits together pass the host's
/// share (`host-memory`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the session's containers would get {workspace} (workspace), {harness} (harness) and {engine} \
     (the model's engine) bytes of memory: together more than {HOST_SHARE_PERCENT}% of the host's \
     {host} (lower runtime.memory or model.context, or take a smaller model)"
)]
pub struct HostMemory {
    /// The workspace's `runtime.memory`.
    pub workspace: u64,
    /// The harness's fixed limit.
    pub harness: u64,
    /// The engine's limit.
    pub engine: u64,
    /// The host's total memory.
    pub host: u64,
}

/// Admits a session whose workspace gets `workspace` bytes of memory and whose model's engine
/// gets `engine`, on a host with `host` in all, when these and the harness's together are at most
/// [`HOST_SHARE_PERCENT`] of it. The harness's is always counted, whether or not the session has
/// started one.
///
/// # Errors
/// [`HostMemory`] naming the four numbers.
pub(crate) fn admit_memory(workspace: u64, engine: u64, host: u64) -> Result<(), HostMemory> {
    let together: u128 = [workspace, HARNESS_MEMORY, engine]
        .map(u128::from)
        .iter()
        .sum();
    if within_host_share(together, host) {
        Ok(())
    } else {
        Err(HostMemory {
            workspace,
            harness: HARNESS_MEMORY,
            engine,
            host,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::server::MAX_CONNECTIONS as LLM_CONNECTIONS;
    use crate::rpc::agent::MAX_CONNECTIONS as AGENT_CONNECTIONS;

    /// What the runtime of a thread that owns a sandbox's streams holds: its poll and a second
    /// handle of it, its waker, and its handle of the process's signals.
    const THREAD_RUNTIME_FDS: u64 = 4;

    const GIB: u64 = 1 << 30;

    /// On a host of `R`: 0.75 R for the workspace and 0.5 R for the engine are refused, each
    /// alone within the share; 0.5 R is admitted beside 0.25 R less the harness's 1 GiB, which is
    /// in the sum. The bound is exact, to the byte.
    #[test]
    fn a_sessions_memory_limits_are_added_up_against_the_hosts_share() {
        const R: u64 = 64 * GIB;
        assert_eq!(HARNESS_MEMORY, GIB);
        let refused = |workspace, engine, host| {
            let e = HostMemory {
                workspace,
                harness: GIB,
                engine,
                host,
            };
            assert_eq!(admit_memory(workspace, engine, host), Err(e));
        };
        refused(R / 4 * 3, R / 2, R);
        assert_eq!(admit_memory(R / 4 - GIB, R / 2, R), Ok(()));
        // The harness's is in the sum.
        refused(R / 4, R / 2, R);
        refused(R / 4 - GIB, R / 2 + 1, R);
        refused(R / 4 - GIB + 1, R / 2, R);
        assert_eq!(admit_memory(R / 8, R / 2, R), Ok(()));
        refused(0, 0, GIB);
        refused(u64::MAX, u64::MAX, u64::MAX);
        refused(0, 0, 0);
    }

    #[test]
    fn a_memory_refusal_names_its_numbers() {
        let e = HostMemory {
            workspace: 11,
            harness: 22,
            engine: 33,
            host: 44,
        };
        let msg = e.to_string();
        for n in ["11", "22", "33", "44", "75%"] {
            assert!(msg.contains(n), "{n}: {msg}");
        }
    }

    #[test]
    fn the_hosts_share_is_three_quarters_to_the_byte() {
        assert!(within_host_share(75, 100) && !within_host_share(76, 100));
        assert!(within_host_share(0, 0) && !within_host_share(1, 0));
        // 75% of 101 is 75.75: whole bytes under it pass.
        assert!(within_host_share(75, 101) && !within_host_share(76, 101));
        assert!(!within_host_share(u128::from(u64::MAX), u64::MAX));
        // The most that is within the share, on any host.
        for host in [0, 1, 2, 100, 101, 16 << 30, u64::MAX] {
            let most = host_share(host);
            assert!(within_host_share(most.into(), host), "{host}");
            assert!(!within_host_share(u128::from(most) + 1, host), "{host}");
        }
    }

    #[test]
    fn fixed_part_covers_every_holder() {
        // Listeners: agent.sock, llm.sock, out.sock, net.sock. Shell: stdin, stdout, stderr, pidfd
        // and the podman pipes. Watchdog: init dir, the two cgroup event files, and the three files
        // of the scope that the free-space floor freezes and kills by. Harness: its init's pidfd,
        // two event files and the three connections of its output. Instance: its init's pidfd, two
        // event files and its init's /proc directory. The thread of net.sock: its runtime's
        // (`a_threads_runtime_holds_few_descriptors`) and the one client that waits there for a
        // slot, whose upstream does not exist yet. The instance's thread: its runtime's, and the
        // instance's root, its socket's handle and the stream while it connects. The floor's
        // reader: the state's directory and the audit log's; one more for each written mount on a
        // device of its own, for which 10 are left.
        let listeners = 4;
        let shell = 8;
        let watchdog = 6;
        let harness = 6;
        let instance = 4;
        let conns = u64::try_from(AGENT_CONNECTIONS + LLM_CONNECTIONS).unwrap_or(u64::MAX);
        let thread = THREAD_RUNTIME_FDS + 1;
        let engine = THREAD_RUNTIME_FDS + 3;
        let floor = 2;
        let sum =
            conns + listeners + shell + watchdog + harness + instance + thread + engine + floor;
        assert_eq!((sum, SESSION_FIXED_FDS - sum), (54, 10));
    }

    /// Set in the process that counts for [`a_threads_runtime_holds_few_descriptors`].
    const COUNTS_HERE: &str = "SP_BUDGET_COUNTS_HERE";

    /// The descriptors a runtime built as the thread's is adds to the process. They are counted in
    /// a process of its own, which runs no other test that could open or close some meanwhile.
    #[test]
    fn a_threads_runtime_holds_few_descriptors() {
        if std::env::var_os(COUNTS_HERE).is_some() {
            println!("\nadded: {}", descriptors_of_a_runtime());
            return;
        }
        let module = module_path!().split_once("::").unwrap().1;
        let name = format!("{module}::a_threads_runtime_holds_few_descriptors");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture", "--test-threads=1"])
            .env(COUNTS_HERE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{said}{err}");
        let added = said.lines().find_map(|l| l.strip_prefix("added: "));
        let added: u64 = added.expect("the count").parse().unwrap();
        assert!((1..=THREAD_RUNTIME_FDS).contains(&added), "{added}");
    }

    /// What one runtime adds. The first of a process also opens what the process keeps for its
    /// signals, so one is made and dropped before the count.
    fn descriptors_of_a_runtime() -> usize {
        let runtime = || {
            let mut builder = tokio::runtime::Builder::new_current_thread();
            builder.enable_all().build().unwrap()
        };
        let open = || std::fs::read_dir("/proc/self/fd").unwrap().count();
        drop(runtime());
        let before = open();
        let _held = runtime();
        open() - before
    }

    #[test]
    fn the_cost_counts_both_ends_of_every_admitted_connection() {
        assert_eq!(session_cost(0), 2 * 64 + SESSION_FIXED_FDS);
        assert_eq!(session_cost(32), 2 * (32 + 64) + SESSION_FIXED_FDS);
        // The issue's case: 1024 connections need about 1088 + 1024 descriptors and more.
        assert_eq!(session_cost(1024), 2 * 1088 + SESSION_FIXED_FDS);
        assert_eq!(session_cost(u32::MAX), 2 * (u64::from(u32::MAX) + 64) + 64);
    }

    #[test]
    fn the_budget_is_half_the_limit() {
        assert_eq!(session_budget(1024), 512);
        assert_eq!(session_budget(1025), 512);
        assert_eq!(session_budget(524_288), 262_144);
        assert_eq!(session_budget(0), 0);
    }

    #[test]
    fn a_session_that_fits_is_admitted_up_to_the_last_descriptor() {
        assert_eq!(admit(1000, 0, 1000), Ok(()));
        assert_eq!(admit(1000, 400, 600), Ok(()));
        assert_eq!(admit(1000, 999, 1), Ok(()));
        assert_eq!(admit(1000, 1000, 0), Ok(()));
    }

    #[test]
    fn a_session_past_the_budget_is_refused_naming_the_numbers() {
        let e = admit(1000, 400, 601).unwrap_err();
        assert_eq!(
            e,
            FdRefusal {
                needed: 601,
                free: 600,
                limit: 1000
            }
        );
        let msg = e.to_string();
        assert!(
            msg.contains("601") && msg.contains("600") && msg.contains("1000"),
            "{msg}"
        );
        // Over-committed (cannot happen, but never wraps): nothing is free.
        assert_eq!(admit(1000, 1200, 1).unwrap_err().free, 0);
    }

    #[test]
    fn a_session_is_admitted_while_fewer_than_the_limit_are_live() {
        assert_eq!(admit_session(64, 0), Ok(()));
        assert_eq!(admit_session(64, 63), Ok(()));
        assert_eq!(admit_session(1, 0), Ok(()));
    }

    #[test]
    fn a_session_at_the_limit_is_refused_naming_both_numbers() {
        assert_eq!(
            admit_session(64, 64),
            Err(SessionLimit {
                live: 64,
                limit: 64
            })
        );
        // Over the limit (cannot happen, the count only grows through here) is the same refusal.
        assert_eq!(
            admit_session(64, 65),
            Err(SessionLimit {
                live: 65,
                limit: 64
            })
        );
        let msg = admit_session(64, 64).unwrap_err().to_string();
        assert_eq!(
            msg,
            "64 sessions are live, the daemon's limit is 64 (stop a session)"
        );
    }

    /// The number the docs and the threat model state. The upper bound is the listing relation
    /// in `orphans`; this pins the value itself, so a lower one is a visible change too.
    #[test]
    fn the_daemon_keeps_at_most_64_sessions_live() {
        assert_eq!(MAX_LIVE_SESSIONS, 64);
    }

    /// `sally audit verify` can name every session of a daemon killed at its full load.
    #[test]
    fn every_live_session_fits_the_audit_verifiers_list_of_open_ones() {
        const { assert!(sally_core::audit::MAX_OPEN_SESSIONS >= MAX_LIVE_SESSIONS) };
    }

    #[test]
    fn a_limit_of_zero_admits_no_session() {
        assert_eq!(admit_session(0, 0), Err(SessionLimit { live: 0, limit: 0 }));
    }

    #[test]
    fn a_limit_too_low_for_one_session_refuses_it() {
        let needed = session_cost(32);
        let limit = session_budget(256);
        assert_eq!(
            admit(limit, 0, needed),
            Err(FdRefusal {
                needed,
                free: limit,
                limit
            })
        );
    }
}
