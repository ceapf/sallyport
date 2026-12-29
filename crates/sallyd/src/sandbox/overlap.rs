//! The session-overlap rule (AMENDMENTS-02 B4; RT-AG-08b). Two live sessions may mount
//! overlapping host directories only when neither mount is `rw` or `brokered`, so no sandbox ever
//! holds write access to an ancestor, a descendant or the same directory as another session's
//! mount. This also closes the 6a re-review's H1 race: the parent pins and `.git` shields of one
//! session cannot be swapped for a symlink by another live session, because none can write there.
//!
//! Overlap is decided by path *and* by identity: each claim carries the `st_dev:st_ino` of its
//! root and of every ancestor up to `/` (walked with `..` from the root, so a directory reached
//! through a bind alias, a doubly mounted subvolume or another path still conflicts; 6b security
//! review M2).
//!
//! The rule is a pure function ([`conflict`]); [`Sessions`] holds the live claims of this
//! `sallyd` and reserves atomically, together with each session's file-descriptor budget (#48).
//! One `sallyd` runs per user: it holds an exclusive `flock` on its runtime directory to its end,
//! and under that lock removes the containers a previous `sallyd` of this
//! installation left behind ([`super::Launcher::remove_orphans`], matched on the installation
//! label) before the first launch, so in-process state is the whole picture.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags};
use sally_core::manifest::{MountMode, ValidatedManifest};

use super::budget::{
    FdRefusal, HostMemory, MAX_LIVE_SESSIONS, SessionLimit, admit, admit_memory, admit_session,
    session_budget,
};
use super::harness_exit::HarnessInit;
use super::threads::{StuckThreads, Threads};
use super::types::Role;

/// Bound on the ancestor walk (the kernel's path depth is far below it).
const MAX_ANCESTORS: usize = 4096;

/// One host directory a session mounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Host realpath.
    pub host: PathBuf,
    /// Mount mode.
    pub mode: MountMode,
    /// `st_dev:st_ino` of the root, then of each ancestor up to `/`.
    pub chain: Vec<(u64, u64)>,
}

/// The claims of a validated manifest, in manifest order, with each root's identity chain.
/// Performs blocking I/O.
///
/// # Errors
/// The I/O error of a root or ancestor that cannot be opened.
pub fn claims(v: &ValidatedManifest) -> std::io::Result<Vec<Claim>> {
    v.mounts()
        .iter()
        .map(|m| {
            Ok(Claim {
                host: m.host.clone(),
                mode: m.mode,
                chain: identity_chain(&m.host)?,
            })
        })
        .collect()
}

/// The identities of `dir` and its ancestors, walking `..` from an fd (not the path string).
fn identity_chain(dir: &Path) -> std::io::Result<Vec<(u64, u64)>> {
    let flags = OFlags::PATH | OFlags::DIRECTORY;
    let mut fd = sally_core::fd::open(dir, flags | OFlags::NOFOLLOW, Mode::empty())?;
    let mut chain = Vec::new();
    for _ in 0..MAX_ANCESTORS {
        let st = rustix::fs::fstat(&fd)?;
        let id = (st.st_dev, st.st_ino);
        if chain.last() == Some(&id) {
            return Ok(chain);
        }
        chain.push(id);
        fd = sally_core::fd::openat(&fd, "..", flags, Mode::empty())?;
    }
    Err(std::io::Error::other("ancestor walk did not reach /"))
}

/// A refused overlap.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{new} ({new_mode:?}) overlaps {held} ({held_mode:?}) of live session {session}; two sessions \
     may share folders only when neither mounts them rw or brokered"
)]
pub struct Conflict {
    /// The live session.
    pub session: String,
    /// Its directory.
    pub held: String,
    /// Its mode.
    pub held_mode: MountMode,
    /// The new session's directory.
    pub new: String,
    /// Its mode.
    pub new_mode: MountMode,
}

fn writes(mode: MountMode) -> bool {
    matches!(mode, MountMode::Rw | MountMode::Brokered)
}

/// Same directory, or one inside the other: by path (component-wise), or by identity (either
/// root appears in the other's ancestor chain).
fn overlaps(a: &Claim, b: &Claim) -> bool {
    let root = |c: &Claim| c.chain.first().copied();
    a.host.starts_with(&b.host)
        || b.host.starts_with(&a.host)
        || root(a).is_some_and(|r| b.chain.contains(&r))
        || root(b).is_some_and(|r| a.chain.contains(&r))
}

/// The first conflict between `new` and any live session's claims.
#[must_use]
pub fn conflict<'a>(
    live: impl IntoIterator<Item = (&'a str, &'a [Claim])>,
    new: &[Claim],
) -> Option<Conflict> {
    for (session, held) in live {
        for h in held {
            for n in new {
                if (writes(h.mode) || writes(n.mode)) && overlaps(h, n) {
                    return Some(Conflict {
                        session: session.to_owned(),
                        held: h.host.display().to_string(),
                        held_mode: h.mode,
                        new: n.host.display().to_string(),
                        new_mode: n.mode,
                    });
                }
            }
        }
    }
    None
}

/// Why a reservation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReserveError {
    /// The session id is already live.
    #[error("session {0} is already live")]
    Duplicate(String),
    /// An overlap with a live session.
    #[error(transparent)]
    Overlap(#[from] Conflict),
    /// The session's descriptors do not fit the daemon's budget (#48).
    #[error(transparent)]
    FdBudget(#[from] FdRefusal),
    /// The daemon already keeps its most live sessions ([`super::budget::MAX_LIVE_SESSIONS`]).
    #[error(transparent)]
    SessionLimit(#[from] SessionLimit),
    /// Too many threads of ended sessions are still there ([`super::threads::MAX_STUCK_THREADS`]).
    #[error(transparent)]
    StuckThreads(#[from] StuckThreads),
}

/// The live sessions of this `sallyd`: their claims and the descriptors each reserved.
#[derive(Debug)]
pub struct Sessions {
    live: Mutex<Live>,
    /// The descriptors all sessions may hold together ([`super::budget::session_budget`]).
    fd_budget: u64,
    /// The most sessions live at once ([`super::budget::MAX_LIVE_SESSIONS`]).
    max_sessions: usize,
    /// Wakes whoever waits for the work on a session's instance or harness to end.
    work_ended: tokio::sync::Notify,
}

/// Work on one session's inference instance or harness (`role`): its launch, a failed launch's
/// cleanup, its handle, a launcher's stop, the entry of a refused connect. Counted for each role
/// from [`Sessions::role_work`] until the last clone is dropped, a panic's unwinding included, so a
/// session's stop waits for the work and its last entry and not for the claim (the model slot, the
/// session's harness), which is freed before them.
#[derive(Debug)]
pub(crate) struct RoleWork {
    sessions: Arc<Sessions>,
    /// The role and the session it is work on.
    of: (Role, String),
}

impl Clone for RoleWork {
    fn clone(&self) -> Self {
        let (role, id) = &self.of;
        self.sessions.role_work(*role, id)
    }
}

impl Drop for RoleWork {
    fn drop(&mut self) {
        let mut live = self.sessions.lock();
        if let Some(guards) = live.work.get_mut(&self.of) {
            *guards = guards.saturating_sub(1);
            if *guards > 0 {
                return;
            }
        }
        live.work.remove(&self.of);
        drop(live);
        self.sessions.work_ended.notify_waiters();
    }
}

/// What is left of a session's inference instance or harness, read under one lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoleState {
    /// No work and no claim: no container of the role is left for the session, and no entry of
    /// one is still to come.
    Clear,
    /// A launch, a cleanup, a handle, a launcher's stop or an entry being written is still there.
    Working,
    /// No work, but the claim is still held: a cleanup gave up on its containers.
    Left,
}

/// What is left of each of a session's roles beside its workspace, read under one lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Beside {
    pub(crate) harness: RoleState,
    pub(crate) instance: RoleState,
}

/// Why a harness launch could not claim its session's harness.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HarnessClaimError {
    /// The session is not live, or is stopping: a harness runs only beside a live workspace.
    #[error("session {0} is not live")]
    NotLive(String),
    /// The session's harness is already launched or launching.
    #[error("session {0} already has a harness (sp-h-{0})")]
    Claimed(String),
}

/// Why a session with a model may not start, seen before anything of it exists.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ModelRefusal {
    /// The memory limits of its containers together are more than the host's share.
    #[error(transparent)]
    HostMemory(#[from] HostMemory),
    /// Too many threads of ended sessions are still there ([`super::threads::MAX_STUCK_THREADS`]).
    #[error(transparent)]
    StuckThreads(#[from] StuckThreads),
}

/// Why an inference launch could not claim the model slot for its session.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InstanceClaimError {
    /// The session is not live: an instance runs only for a live session.
    #[error("session {0} is not live")]
    NotLive(String),
    /// This session's instance holds the slot: until its containers are confirmed gone, or
    /// until its session's stop has removed them when a failed launch's cleanup gave up.
    #[error("the one model slot is held by session {0}'s instance (container sp-infer-{0})")]
    Busy(String),
    /// Too many threads of ended sessions are still there ([`super::threads::MAX_STUCK_THREADS`]).
    #[error(transparent)]
    StuckThreads(#[from] StuckThreads),
}

/// What one live session holds.
#[derive(Debug)]
struct Held {
    claims: Vec<Claim>,
    fds: u64,
    /// Released while its instance or its harness was still claimed: only the id is left, live
    /// until both are freed. Nothing new launches into it.
    released: bool,
    /// Its session is stopping: no new instance or harness claims it ([`Sessions::shut`]).
    shut: bool,
}

#[derive(Debug, Default)]
struct Live {
    held: BTreeMap<String, Held>,
    fds: u64,
    /// Live sessions with a harness, from its launch's admission until its containers are confirmed
    /// gone: its container name is taken, so a second launch is refused before it could create, or
    /// clean up, a container of that name. With its init, from just before its `podman start`.
    harnesses: BTreeMap<String, Option<Arc<HarnessInit>>>,
    /// The session whose inference instance holds the one model slot, from its launch's
    /// admission until its containers are confirmed gone.
    instance: Option<String>,
    /// The guards of the work on each session's instance and harness ([`RoleWork`]); no entry for
    /// none.
    work: BTreeMap<(Role, String), usize>,
    /// The threads that the kernel can hold, until each has ended.
    threads: Threads,
}

impl Live {
    /// Whether session `id` is reserved and not released.
    fn open(&self, id: &str) -> bool {
        self.held.get(id).is_some_and(|h| !h.released)
    }

    /// Whether an instance or a harness may still launch into session `id`.
    fn admits(&self, id: &str) -> bool {
        self.held.get(id).is_some_and(|h| !h.released && !h.shut)
    }

    /// Whether session `id` holds the claim of `role`; a workspace has none but the session.
    fn claimed(&self, role: Role, id: &str) -> bool {
        match role {
            Role::Workspace => false,
            Role::Harness => self.harnesses.contains_key(id),
            Role::Inference => self.instance.as_deref() == Some(id),
        }
    }

    /// No instance and no harness launches into session `id` from now on.
    fn shut(&mut self, id: &str) {
        if let Some(held) = self.held.get_mut(id) {
            held.shut = true;
        }
    }

    /// The init of `id`'s harness, if it was handed in and its claim is held.
    fn harness_init(&self, id: &str) -> Option<Arc<HarnessInit>> {
        self.harnesses.get(id).cloned().flatten()
    }

    fn state(&self, role: Role, id: &str) -> RoleState {
        if self.work.contains_key(&(role, id.to_owned())) {
            RoleState::Working
        } else if self.claimed(role, id) {
            RoleState::Left
        } else {
            RoleState::Clear
        }
    }

    /// Forgets `id` once it is released and neither its instance nor its harness is claimed.
    fn end_released(&mut self, id: &str) {
        let claimed = self.claimed(Role::Harness, id) || self.claimed(Role::Inference, id);
        if !claimed && !self.open(id) {
            self.held.remove(id);
        }
    }
}

impl Sessions {
    /// No live session yet; together the sessions may hold `fd_budget` descriptors, and at most
    /// `max_sessions` of them are live at once.
    #[must_use]
    pub fn new(fd_budget: u64, max_sessions: usize) -> Self {
        Self {
            live: Mutex::new(Live::default()),
            fd_budget,
            max_sessions,
            work_ended: tokio::sync::Notify::new(),
        }
    }

    /// The daemon's sessions: half of the raised soft `RLIMIT_NOFILE` as the descriptor budget
    /// ([`session_budget`]) and at most [`MAX_LIVE_SESSIONS`] live.
    #[must_use]
    pub(crate) fn for_daemon(nofile: u64) -> Self {
        Self::new(session_budget(nofile), MAX_LIVE_SESSIONS)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Live> {
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Checks the live count against the session limit, the threads left behind against theirs
    /// (every session gets such a thread, its floor's reader), `claims` against every live session
    /// and its descriptors `fds` (`budget::session_cost`) against the budget, and records it under
    /// `id`, atomically.
    ///
    /// # Errors
    /// [`ReserveError`] for a live id, a full session limit, too many threads left behind, an
    /// overlap or a budget the session does not fit, checked in that order.
    pub fn reserve(&self, id: &str, claims: Vec<Claim>, fds: u64) -> Result<(), ReserveError> {
        let mut live = self.lock();
        if live.held.contains_key(id) {
            return Err(ReserveError::Duplicate(id.to_owned()));
        }
        admit_session(self.max_sessions, live.held.len())?;
        live.threads.admit()?;
        if let Some(c) = conflict(
            live.held
                .iter()
                .map(|(k, v)| (k.as_str(), v.claims.as_slice())),
            &claims,
        ) {
            return Err(c.into());
        }
        admit(self.fd_budget, live.fds, fds)?;
        live.fds = live.fds.saturating_add(fds);
        let held = Held {
            claims,
            fds,
            released: false,
            shut: false,
        };
        live.held.insert(id.to_owned(), held);
        Ok(())
    }

    /// How many sessions are live, as [`Self::is_live`] has it: from before anything of one is
    /// created until its containers are confirmed gone, a failed start's too.
    #[must_use]
    pub fn held(&self) -> usize {
        self.lock().held.len()
    }

    /// Whether `id` is live: reserved and not released, or released with its instance or its
    /// harness still claimed.
    #[must_use]
    pub fn is_live(&self, id: &str) -> bool {
        self.lock().held.contains_key(id)
    }

    /// Whether a session with a model may start now, before anything of it exists: by its memory
    /// limits, `workspace` and `engine` bytes on a host with `host` in all ([`admit_memory`]), and by
    /// the threads left behind ([`super::threads::MAX_STUCK_THREADS`]). It reserves nothing:
    /// [`Self::reserve`] and [`Self::claim_instance`] look at the threads again.
    ///
    /// # Errors
    /// [`ModelRefusal`].
    pub(crate) fn admits_model(
        &self,
        workspace: u64,
        engine: u64,
        host: u64,
    ) -> Result<(), ModelRefusal> {
        admit_memory(workspace, engine, host)?;
        Ok(self.lock().threads.admit()?)
    }

    /// The threads that ended sessions left behind and that have not ended.
    #[must_use]
    pub fn threads_left(&self) -> usize {
        self.lock().threads.left()
    }

    /// Whether `id` still owns a container (or probe) of `role`, so no orphan sweep takes it:
    /// every role's while the session is open; once it is released, only those of a role it still
    /// claims (its instance, its harness).
    #[must_use]
    pub(crate) fn owns(&self, role: Role, id: &str) -> bool {
        let live = self.lock();
        live.open(id) || live.claimed(role, id)
    }

    /// Whether an instance or a harness may still launch into session `id`: it is live, and not
    /// stopping.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn admits(&self, id: &str) -> bool {
        self.lock().admits(id)
    }

    /// Claims the harness of live session `id`, atomically with the liveness check, so a release
    /// or a stop cannot come between them.
    ///
    /// # Errors
    /// [`HarnessClaimError`] when `id` is not live or its session is stopping, or its harness is
    /// already claimed.
    pub(crate) fn claim_harness(&self, id: &str) -> Result<(), HarnessClaimError> {
        let mut live = self.lock();
        if !live.admits(id) {
            return Err(HarnessClaimError::NotLive(id.to_owned()));
        }
        if live.harnesses.contains_key(id) {
            return Err(HarnessClaimError::Claimed(id.to_owned()));
        }
        live.harnesses.insert(id.to_owned(), None);
        Ok(())
    }

    /// The last step before the `podman start` of `id`'s claimed harness: its `init` is handed in,
    /// for whoever ends the harness without podman, atomically with the look whether its session
    /// may still have one. So a harness that starts can always be ended by
    /// [`Self::shut_harness`], and one that a stop or a kill came before never starts.
    ///
    /// # Errors
    /// [`HarnessClaimError::NotLive`] when the session is stopping or no longer live, or holds no
    /// claim.
    pub(super) fn harness_starts(
        &self,
        id: &str,
        init: Arc<HarnessInit>,
    ) -> Result<(), HarnessClaimError> {
        let mut live = self.lock();
        let admitted = live.admits(id);
        match live.harnesses.get_mut(id) {
            Some(place) if admitted => {
                *place = Some(init);
                Ok(())
            }
            _ => Err(HarnessClaimError::NotLive(id.to_owned())),
        }
    }

    /// The init of `id`'s harness, once it was handed in and until the claim is freed.
    #[cfg(test)]
    fn harness_init(&self, id: &str) -> Option<Arc<HarnessInit>> {
        self.lock().harness_init(id)
    }

    /// Shuts `id`'s door as [`Self::shut`], and takes the init of its harness in the same step: a
    /// harness still launching is refused by [`Self::harness_starts`], any other is returned.
    pub(super) fn shut_harness(&self, id: &str) -> Option<Arc<HarnessInit>> {
        let mut live = self.lock();
        live.shut(id);
        live.harness_init(id)
    }

    /// Whether `id`'s harness is claimed.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn has_harness(&self, id: &str) -> bool {
        self.lock().harnesses.contains_key(id)
    }

    /// Frees `id`'s harness claim: its containers are confirmed gone, or never existed. A session
    /// released meanwhile ends here, unless its instance is still claimed.
    pub(crate) fn free_harness(&self, id: &str) {
        let mut live = self.lock();
        live.harnesses.remove(id);
        live.end_released(id);
    }

    /// Claims the one model slot for live session `id`'s inference instance, atomically with the
    /// liveness check, so a release or a stop cannot come between them.
    ///
    /// # Errors
    /// [`InstanceClaimError`] when `id` is not live or its session is stopping, the slot is held (by
    /// any session), or too many threads were left behind to start the instance's.
    pub(crate) fn claim_instance(&self, id: &str) -> Result<(), InstanceClaimError> {
        let mut live = self.lock();
        if !live.admits(id) {
            return Err(InstanceClaimError::NotLive(id.to_owned()));
        }
        if let Some(holder) = &live.instance {
            return Err(InstanceClaimError::Busy(holder.clone()));
        }
        live.threads.admit()?;
        live.instance = Some(id.to_owned());
        Ok(())
    }

    /// Frees the model slot if `id`'s instance holds it: its containers are confirmed gone, or
    /// never existed. A session released meanwhile ends here, unless its harness is still claimed.
    pub(crate) fn free_instance(&self, id: &str) {
        let mut live = self.lock();
        if live.claimed(Role::Inference, id) {
            live.instance = None;
            live.end_released(id);
        }
    }

    /// Frees the claim of `id`'s `role`, as [`Self::free_harness`] and [`Self::free_instance`] do;
    /// a workspace has none here.
    pub(crate) fn free(&self, role: Role, id: &str) {
        match role {
            Role::Workspace => {}
            Role::Harness => self.free_harness(id),
            Role::Inference => self.free_instance(id),
        }
    }

    /// Work on `id`'s `role` begins, counted until the guard is dropped. It claims nothing and is
    /// never refused: a launch takes it before its claim, so a stop that shuts the door between the
    /// two still waits for the launch's refusal.
    pub(crate) fn role_work(self: &Arc<Self>, role: Role, id: &str) -> RoleWork {
        let mut live = self.lock();
        let of = (role, id.to_owned());
        let guards = live.work.entry(of.clone()).or_default();
        *guards = guards.saturating_add(1);
        RoleWork {
            sessions: Arc::clone(self),
            of,
        }
    }

    /// Shuts `id`'s door to new instances and harnesses: its session is stopping, and every later
    /// claim for it is refused as for a session that is not live. What is left of each then.
    pub(crate) fn shut(&self, id: &str) -> Beside {
        let mut live = self.lock();
        live.shut(id);
        Beside {
            harness: live.state(Role::Harness, id),
            instance: live.state(Role::Inference, id),
        }
    }

    /// What is left of `id`'s `role` now.
    pub(crate) fn role_state(&self, role: Role, id: &str) -> RoleState {
        self.lock().state(role, id)
    }

    /// Resolves once `id`'s `role` has no work: with [`RoleState::Clear`] or [`RoleState::Left`].
    pub(crate) async fn role_settled(&self, role: Role, id: &str) -> RoleState {
        loop {
            let ended = self.work_ended.notified();
            tokio::pin!(ended);
            // Before the look, so a guard dropped right after it still wakes this.
            ended.as_mut().enable();
            let state = self.role_state(role, id);
            if state != RoleState::Working {
                return state;
            }
            ended.await;
        }
    }

    /// A thread of session `id` that the kernel can hold (`threads.rs`), counted from now on: what
    /// the thread itself holds for as long as it runs, and what the session holds for as long as
    /// it has the thread.
    pub(crate) fn thread_of(self: &Arc<Self>, id: &str) -> (ThreadRuns, ThreadHeld) {
        let n = self.lock().threads.begin(id);
        let sessions = Arc::clone(self);
        let held = ThreadHeld { sessions, n };
        let sessions = Arc::clone(self);
        (ThreadRuns { sessions, n }, held)
    }

    /// Forgets `id` and frees its folders and descriptors (teardown; only the launcher releases,
    /// #17); the descriptors only once a thread of it that was left behind has ended. While its
    /// instance or its harness is claimed the id itself stays live for those alone, so no sweep
    /// takes them (RT-AG-08b, [`Self::owns`]); the last of [`Self::free_instance`] and
    /// [`Self::free_harness`] then ends it.
    pub(crate) fn release(&self, id: &str) {
        let mut live = self.lock();
        let Some(held) = live.held.get_mut(id) else {
            return;
        };
        held.claims.clear();
        let fds = std::mem::take(&mut held.fds);
        held.released = true;
        held.shut = true;
        let free = live.threads.released(id, fds);
        live.fds = live.fds.saturating_sub(free);
        live.end_released(id);
    }
}

/// Held by such a thread until it ends: dropped last, when every stream or watched directory of it
/// is closed. Then the descriptors it may have kept are free.
#[derive(Debug)]
pub(crate) struct ThreadRuns {
    sessions: Arc<Sessions>,
    n: u64,
}

/// Held by the session that such a thread serves. Dropped, it lets go of the thread, which counts
/// as left behind from then on, unless it has ended.
#[derive(Debug)]
pub(crate) struct ThreadHeld {
    sessions: Arc<Sessions>,
    n: u64,
}

impl ThreadRuns {
    /// The thread has ended: for how long it had been left behind, if it was.
    pub(crate) fn ended(self) -> Option<Duration> {
        self.end()
    }

    fn end(&self) -> Option<Duration> {
        let mut live = self.sessions.lock();
        let freed = live.threads.end(self.n, Instant::now());
        live.fds = live.fds.saturating_sub(freed.fds);
        freed.after
    }
}

impl Drop for ThreadRuns {
    /// Nothing more after [`Self::ended`]: the thread is forgotten by then.
    fn drop(&mut self) {
        self.end();
    }
}

impl ThreadHeld {
    /// Lets go of the thread: whether it is left behind, or had ended by then.
    pub(crate) fn let_go(self) -> bool {
        self.leave()
    }

    fn leave(&self) -> bool {
        let mut live = self.sessions.lock();
        live.threads.leave(self.n, Instant::now())
    }
}

impl Drop for ThreadHeld {
    /// Nothing more after [`Self::let_go`]: the time counts from the first.
    fn drop(&mut self) {
        self.leave();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::super::threads::stuck;
    use super::*;

    /// A budget no test reaches.
    const BIG: u64 = 1 << 40;
    /// A session limit no test reaches unless it means to.
    const MANY: usize = 1 << 20;

    const MODES: [MountMode; 4] = [
        MountMode::Ro,
        MountMode::Rw,
        MountMode::Brokered,
        MountMode::Staged,
    ];

    /// A claim with a made-up identity chain derived from the path, as if every path were
    /// distinct on disk.
    fn c(host: &str, mode: MountMode) -> Claim {
        let mut chain = Vec::new();
        let mut p = Some(Path::new(host));
        while let Some(x) = p {
            chain.push((1, fake_ino(x)));
            p = x.parent();
        }
        Claim {
            host: host.into(),
            mode,
            chain,
        }
    }

    fn fake_ino(p: &Path) -> u64 {
        p.as_os_str().len() as u64 * 1000
            + p.as_os_str()
                .as_encoded_bytes()
                .iter()
                .map(|b| u64::from(*b))
                .sum::<u64>()
    }

    /// 6b security review M2: the same directory under two paths (a bind alias).
    #[test]
    fn an_alias_of_a_held_directory_conflicts_by_identity() {
        let held = c("/h/a/d", MountMode::Rw);
        let mut alias = c("/h/b/d/sub", MountMode::Staged);
        // /h/b/d is the same directory as /h/a/d.
        alias.chain[1] = held.chain[0];
        let held = [held];
        assert!(conflict([("s1", held.as_slice())], &[alias.clone()]).is_some());
        // And the other way round: the alias is live, the original path is new.
        let alias_held = [alias];
        assert!(
            conflict(
                [("s1", alias_held.as_slice())],
                &[c("/h/a/d", MountMode::Rw)]
            )
            .is_some()
        );
        // Read-only on both sides never conflicts, aliased or not.
        let mut ro_alias = c("/h/b/d", MountMode::Ro);
        ro_alias.chain[0] = c("/h/a/d", MountMode::Ro).chain[0];
        let held = [c("/h/a/d", MountMode::Staged)];
        assert!(conflict([("s1", held.as_slice())], &[ro_alias]).is_none());
    }

    #[test]
    fn identity_chains_reach_the_root() {
        let dir = std::env::temp_dir();
        let chain = identity_chain(&dir).unwrap();
        let root = std::fs::metadata("/").unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(chain.last(), Some(&(root.dev(), root.ino())));
        assert!(chain.len() >= 2);
    }

    /// The walk opens with `O_PATH` (no read permission needed) and never through a symlink.
    #[test]
    fn identity_chains_need_no_read_permission_and_refuse_a_symlinked_root() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("sp-overlap-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("d");
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&dir, base.join("link")).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o100)).unwrap();
        let chain = identity_chain(&dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = identity_chain(&base.join("link"));
        std::fs::remove_dir_all(&base).unwrap();
        assert!(chain.is_ok(), "search-only dir: {chain:?}");
        assert!(link.is_err(), "symlinked root: {link:?}");
    }

    /// A harness claims only a live session, once; freeing it allows the next
    /// claim. The session's release does not free it: its container may still run.
    #[test]
    fn a_harness_claims_a_live_session_once_until_freed() {
        let s = Sessions::new(BIG, MANY);
        assert_eq!(
            s.claim_harness("a"),
            Err(HarnessClaimError::NotLive("a".into()))
        );
        assert!(!s.has_harness("a"), "a refused claim holds nothing");
        s.reserve("a", Vec::new(), 1).unwrap();
        s.reserve("b", Vec::new(), 1).unwrap();
        s.claim_harness("a").unwrap();
        assert!(s.has_harness("a") && !s.has_harness("b"));
        let second = s.claim_harness("a").unwrap_err();
        assert_eq!(second, HarnessClaimError::Claimed("a".into()));
        assert_eq!(
            second.to_string(),
            "session a already has a harness (sp-h-a)"
        );
        s.claim_harness("b").unwrap();
        s.free_harness("a");
        assert!(!s.has_harness("a") && s.has_harness("b"));
        s.claim_harness("a").unwrap();
        s.release("a");
        assert!(s.has_harness("a") && s.has_harness("b"));
        assert!(matches!(
            s.claim_harness("a"),
            Err(HarnessClaimError::NotLive(_))
        ));
        s.free_harness("a");
        assert!(!s.has_harness("a") && !s.is_live("a"));
        assert!(s.has_harness("b") && s.is_live("b"));
    }

    /// A harness hands in its init as its last step before it starts, only while its session may
    /// have one and holds its claim; whoever shuts the door finds it from then on, until the claim
    /// is freed, and one that comes after the door was shut never starts.
    #[test]
    fn a_harness_starts_only_while_the_door_is_open_and_can_be_ended_from_then_on() {
        let init = || {
            let pidfd = crate::sandbox::observer::open_pidfd(std::process::id()).unwrap();
            Arc::new(HarnessInit::of(pidfd))
        };
        let s = Sessions::new(BIG, MANY);
        let refused = |id: &str| Err(HarnessClaimError::NotLive(id.to_owned()));
        s.reserve("a", Vec::new(), 1).unwrap();
        assert_eq!(s.harness_starts("a", init()), refused("a"), "no claim");
        s.claim_harness("a").unwrap();
        assert!(s.harness_init("a").is_none(), "launching");
        let first = init();
        s.harness_starts("a", Arc::clone(&first)).unwrap();
        assert!(Arc::ptr_eq(&s.harness_init("a").unwrap(), &first));
        assert!(s.admits("a"), "the look shuts nothing");
        assert!(Arc::ptr_eq(&s.shut_harness("a").unwrap(), &first));
        assert!(!s.admits("a"));
        assert_eq!(s.harness_starts("a", init()), refused("a"));
        assert!(Arc::ptr_eq(&s.shut_harness("a").unwrap(), &first), "again");
        s.free_harness("a");
        assert!(s.harness_init("a").is_none() && s.shut_harness("a").is_none());

        // One still launching when the door is shut: there is nothing to end yet, and it never
        // starts.
        s.reserve("b", Vec::new(), 1).unwrap();
        s.claim_harness("b").unwrap();
        assert!(s.shut_harness("b").is_none());
        assert_eq!(s.harness_starts("b", init()), refused("b"));
        assert!(s.harness_init("b").is_none() && s.has_harness("b"));
        assert!(s.shut_harness("c").is_none() && !s.is_live("c"));
    }

    /// An instance claims only a live session, and there is one slot for all of them: a second
    /// claim, by another session or the same one, is refused naming the container it waits
    /// for, until the slot is freed; only its holder's id frees it.
    #[test]
    fn an_instance_claims_a_live_session_and_the_one_slot() {
        let s = Sessions::new(BIG, MANY);
        let not_live = s.claim_instance("a").unwrap_err();
        assert_eq!(not_live, InstanceClaimError::NotLive("a".into()));
        assert_eq!(not_live.to_string(), "session a is not live");
        s.reserve("a", Vec::new(), 1).unwrap();
        s.reserve("b", Vec::new(), 1).unwrap();
        // The refused claim took nothing: the slot is free for a live session.
        s.claim_instance("a").unwrap();
        for id in ["b", "a"] {
            let busy = s.claim_instance(id).unwrap_err();
            assert_eq!(busy, InstanceClaimError::Busy("a".into()), "{id}");
            assert_eq!(
                busy.to_string(),
                "the one model slot is held by session a's instance (container sp-infer-a)"
            );
        }
        s.free_instance("b");
        assert!(s.claim_instance("b").is_err(), "b does not hold the slot");
        s.free_instance("a");
        assert!(s.is_live("a"), "freeing the slot does not end the session");
        s.claim_instance("b").unwrap();
    }

    /// A session whose stop shut the door claims no instance and no harness, and is told whether
    /// it holds one; its own claims stay, and another session is not affected.
    #[test]
    fn a_stopping_session_claims_no_instance_and_no_harness() {
        let s = Arc::new(Sessions::new(BIG, MANY));
        s.reserve("a", Vec::new(), 1).unwrap();
        s.reserve("b", Vec::new(), 1).unwrap();
        assert_eq!(s.shut("a").instance, RoleState::Clear);
        let refused = s.claim_instance("a").unwrap_err();
        assert_eq!(refused, InstanceClaimError::NotLive("a".into()));
        assert!(s.is_live("a") && s.owns(Role::Workspace, "a"));
        let refused = s.claim_harness("a").unwrap_err();
        assert_eq!(refused, HarnessClaimError::NotLive("a".into()));
        assert!(!s.has_harness("a"), "a refused claim holds nothing");
        s.claim_harness("b").unwrap();
        s.claim_instance("b").unwrap();
        assert!(s.admits("b") && !s.admits("a"));
        let left = Beside {
            harness: RoleState::Left,
            instance: RoleState::Left,
        };
        assert_eq!(s.shut("b"), left);
        s.free(Role::Workspace, "b");
        assert_eq!(
            s.shut("b"),
            left,
            "a workspace holds no claim but the session"
        );
        assert_eq!(s.role_state(Role::Workspace, "b"), RoleState::Clear);
        s.free(Role::Harness, "b");
        assert_eq!(s.shut("b").harness, RoleState::Clear);
        assert_eq!(s.shut("b").instance, RoleState::Left);
        s.free(Role::Inference, "b");
        let refused = s.claim_instance("b").unwrap_err();
        assert_eq!(refused, InstanceClaimError::NotLive("b".into()));
        // An id that is not live has no door to shut.
        assert_eq!(s.shut("c").instance, RoleState::Clear);
        assert!(!s.is_live("c") && !s.admits("c"));
    }

    /// The work is counted for each role: one that waits for the harness's sees nothing of the
    /// instance's, and the other way round.
    #[tokio::test(start_paused = true)]
    async fn the_work_on_a_harness_is_not_the_instances() {
        let s = Arc::new(Sessions::new(BIG, MANY));
        s.reserve("a", Vec::new(), 1).unwrap();
        let harness = s.role_work(Role::Harness, "a");
        s.claim_harness("a").unwrap();
        assert_eq!(
            s.shut("a"),
            Beside {
                harness: RoleState::Working,
                instance: RoleState::Clear,
            }
        );
        assert_eq!(s.role_settled(Role::Inference, "a").await, RoleState::Clear);
        let instance = s.role_work(Role::Inference, "a");
        drop(harness);
        assert_eq!(s.role_settled(Role::Harness, "a").await, RoleState::Left);
        assert_eq!(s.role_state(Role::Inference, "a"), RoleState::Working);
        drop(instance);
    }

    /// The slot alone does not say that an instance's work has ended: the work is counted, over
    /// every clone, and what is left is `Left` only when it ended with the slot still held.
    #[test]
    fn an_instance_is_working_until_its_last_guard_is_dropped() {
        let s = Arc::new(Sessions::new(BIG, MANY));
        s.reserve("a", Vec::new(), 1).unwrap();
        let task = s.role_work(Role::Inference, "a");
        assert_eq!(
            s.role_state(Role::Inference, "a"),
            RoleState::Working,
            "no claim"
        );
        assert_eq!(
            s.role_state(Role::Inference, "b"),
            RoleState::Clear,
            "another's"
        );
        s.claim_instance("a").unwrap();
        let handle = task.clone();
        drop(task);
        assert_eq!(
            s.role_state(Role::Inference, "a"),
            RoleState::Working,
            "the clone"
        );
        s.free_instance("a");
        assert_eq!(
            s.role_state(Role::Inference, "a"),
            RoleState::Working,
            "its last entry is still to come"
        );
        drop(handle);
        assert_eq!(s.role_state(Role::Inference, "a"), RoleState::Clear);

        let gave_up = s.role_work(Role::Inference, "a");
        s.claim_instance("a").unwrap();
        s.release("a");
        assert_eq!(s.shut("a").instance, RoleState::Working, "released");
        drop(gave_up);
        assert_eq!(s.role_state(Role::Inference, "a"), RoleState::Left);
        s.free_instance("a");
        assert_eq!(s.role_state(Role::Inference, "a"), RoleState::Clear);
        assert!(s.lock().work.is_empty(), "nothing is kept of ended work");
    }

    #[test]
    fn a_panic_ends_the_work_it_unwinds() {
        let s = Arc::new(Sessions::new(BIG, MANY));
        let work = s.role_work(Role::Inference, "a");
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _work = work;
            panic!("a launch task");
        }));
        assert!(unwound.is_err());
        assert_eq!(s.role_state(Role::Inference, "a"), RoleState::Clear);
    }

    /// The wait ends at the last guard's drop and not before, also for one that began before the
    /// drop; with no work it ends at once.
    #[tokio::test(start_paused = true)]
    async fn the_wait_for_an_instance_ends_with_its_last_work() {
        let s = Arc::new(Sessions::new(BIG, MANY));
        s.reserve("a", Vec::new(), 1).unwrap();
        s.claim_instance("a").unwrap();
        assert_eq!(s.role_settled(Role::Inference, "a").await, RoleState::Left);
        let (one, two, other) = (
            s.role_work(Role::Inference, "a"),
            s.role_work(Role::Inference, "a"),
            s.role_work(Role::Inference, "b"),
        );
        let began = tokio::time::Instant::now();
        let drops = async {
            for work in [one, two] {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                drop(work);
            }
        };
        let (state, ()) = tokio::join!(s.role_settled(Role::Inference, "a"), drops);
        assert_eq!(state, RoleState::Left);
        assert_eq!(began.elapsed().as_secs(), 6);
        drop(other);
    }

    /// A session released while its instance's and its harness's claims are held stays live, so no
    /// sweep takes either, and the slot stays taken; its folders and descriptors are free and
    /// nothing new launches into it. Freeing the second of the two ends it.
    #[test]
    fn a_released_session_stays_live_until_its_instance_and_harness_are_freed() {
        let s = Sessions::new(100, 2);
        s.reserve("a", vec![c("/h/p", MountMode::Rw)], 60).unwrap();
        s.claim_harness("a").unwrap();
        s.claim_instance("a").unwrap();
        s.release("a");
        assert!(s.is_live("a"));
        assert!(s.has_harness("a"));
        assert_eq!(
            s.claim_harness("a"),
            Err(HarnessClaimError::NotLive("a".into()))
        );
        assert_eq!(
            s.reserve("a", vec![], 0),
            Err(ReserveError::Duplicate("a".into()))
        );
        s.reserve("b", vec![c("/h/p", MountMode::Rw)], 100).unwrap();
        assert_eq!(
            s.claim_instance("b"),
            Err(InstanceClaimError::Busy("a".into()))
        );
        assert!(
            matches!(
                s.reserve("c", vec![], 0),
                Err(ReserveError::SessionLimit(_))
            ),
            "it still counts among the live sessions"
        );
        // Released again: no descriptor is freed twice.
        s.release("a");
        assert!(s.is_live("a"));
        s.free_instance("a");
        assert!(s.is_live("a"), "its harness is still claimed");
        s.free_harness("a");
        assert!(!s.is_live("a"));
        assert!(matches!(
            s.reserve("c", vec![], 1),
            Err(ReserveError::FdBudget(_))
        ));
        s.claim_instance("b").unwrap();
    }

    /// An open session owns every role's containers; released, only those of the roles still
    /// claimed, whichever is freed first; with both freed, or never known, none.
    #[test]
    fn a_released_session_owns_only_what_it_still_claims() {
        const ROLES: [Role; 3] = [Role::Workspace, Role::Harness, Role::Inference];
        let s = Sessions::new(BIG, MANY);
        let owned = |id: &str| ROLES.map(|r| s.owns(r, id));
        assert_eq!(owned("a"), [false; 3]);
        s.reserve("a", Vec::new(), 1).unwrap();
        assert_eq!(owned("a"), [true; 3]);
        s.claim_harness("a").unwrap();
        s.claim_instance("a").unwrap();
        assert_eq!(owned("a"), [true; 3]);
        s.release("a");
        assert_eq!(owned("a"), [false, true, true]);
        s.free_harness("a");
        assert_eq!(owned("a"), [false, false, true]);
        s.free_instance("a");
        assert_eq!(owned("a"), [false; 3]);
        s.reserve("b", Vec::new(), 1).unwrap();
        s.claim_harness("b").unwrap();
        s.claim_instance("b").unwrap();
        s.release("b");
        s.free_instance("b");
        assert_eq!(owned("b"), [false, true, false]);
        s.free_harness("b");
        assert_eq!(owned("b"), [false; 3]);
        // A session with no claim left is gone at its release.
        s.reserve("c", Vec::new(), 1).unwrap();
        s.release("c");
        assert!(!s.is_live("c"));
    }

    /// A released session whose instance is gone takes no new one.
    #[test]
    fn a_released_session_claims_no_instance() {
        let s = Sessions::new(BIG, MANY);
        s.reserve("a", Vec::new(), 1).unwrap();
        s.claim_instance("a").unwrap();
        s.release("a");
        s.free_instance("a");
        assert_eq!(
            s.claim_instance("a"),
            Err(InstanceClaimError::NotLive("a".into()))
        );
    }

    /// Path containment alone is a conflict, even with no identity to compare.
    #[test]
    fn nested_paths_conflict_without_identities() {
        let bare = |host: &str| Claim {
            host: host.into(),
            mode: MountMode::Rw,
            chain: Vec::new(),
        };
        for (a, b) in [("/h/p", "/h/p/sub"), ("/h/p/sub", "/h/p")] {
            let held = [bare(a)];
            assert!(
                conflict([("s1", held.as_slice())], &[bare(b)]).is_some(),
                "{a} {b}"
            );
        }
    }

    #[test]
    fn a_session_is_live_from_reserve_to_release() {
        let s = Sessions::new(BIG, MANY);
        assert!(!s.is_live("a"));
        s.reserve("a", vec![], 0).unwrap();
        assert!(s.is_live("a"));
        assert!(!s.is_live("b"));
        s.release("a");
        assert!(!s.is_live("a"));
    }

    /// Each session is counted from its reservation to its release, and a released one for as long
    /// as its harness or its engine is claimed.
    #[test]
    fn the_sessions_held_are_counted_until_nothing_of_them_is_left() {
        let s = Sessions::new(BIG, MANY);
        assert_eq!(s.held(), 0);
        for (id, count) in [("a", 1), ("b", 2), ("c", 3)] {
            s.reserve(id, vec![], 0).unwrap();
            assert_eq!(s.held(), count);
        }
        assert!(s.reserve("a", vec![], 0).is_err());
        assert_eq!(s.held(), 3, "a refused one is not counted");
        s.claim_harness("a").unwrap();
        s.claim_instance("b").unwrap();
        for id in ["a", "b", "c"] {
            s.release(id);
        }
        assert_eq!(s.held(), 2);
        s.free_harness("a");
        assert_eq!(s.held(), 1);
        s.free_instance("b");
        assert_eq!(s.held(), 0);
    }

    #[test]
    fn overlapping_mounts_conflict_exactly_when_either_side_can_write() {
        let shapes = [("/h/p", "/h/p"), ("/h/p", "/h/p/sub"), ("/h/p/sub", "/h/p")];
        for (a, b) in shapes {
            for ma in MODES {
                for mb in MODES {
                    let held = [c(a, ma)];
                    let got = conflict([("s1", held.as_slice())], &[c(b, mb)]);
                    let want = writes(ma) || writes(mb);
                    assert_eq!(got.is_some(), want, "{a} {ma:?} vs {b} {mb:?}");
                }
            }
        }
    }

    #[test]
    fn siblings_and_prefix_lookalikes_never_conflict() {
        for (a, b) in [("/h/p", "/h/q"), ("/h/p", "/h/project"), ("/h/pro", "/h/p")] {
            let held = [c(a, MountMode::Rw)];
            assert!(
                conflict([("s1", held.as_slice())], &[c(b, MountMode::Rw)]).is_none(),
                "{a} vs {b}"
            );
        }
    }

    #[test]
    fn reservations_are_atomic_unique_and_released() {
        let s = Sessions::new(BIG, MANY);
        s.reserve("a", vec![c("/h/p", MountMode::Rw)], 0).unwrap();
        assert_eq!(
            s.reserve("a", vec![], 0),
            Err(ReserveError::Duplicate("a".into()))
        );
        let e = s
            .reserve("b", vec![c("/h/p/x", MountMode::Ro)], 0)
            .unwrap_err();
        assert!(e.to_string().contains("live session a"), "{e}");
        s.reserve("c", vec![c("/h/q", MountMode::Rw)], 0).unwrap();
        s.release("a");
        s.reserve("b", vec![c("/h/p/x", MountMode::Ro)], 0).unwrap();
    }

    #[test]
    fn read_only_and_staged_sessions_may_share() {
        let s = Sessions::new(BIG, MANY);
        s.reserve("a", vec![c("/h/p", MountMode::Staged)], 0)
            .unwrap();
        s.reserve("b", vec![c("/h/p", MountMode::Ro)], 0).unwrap();
        s.reserve("c", vec![c("/h/p/x", MountMode::Staged)], 0)
            .unwrap();
        assert!(
            s.reserve("d", vec![c("/h", MountMode::Brokered)], 0)
                .is_err()
        );
    }

    /// #48: the descriptors are reserved with the claims, in the same lock, and
    /// freed with them.
    #[test]
    fn the_fd_budget_is_reserved_and_released_with_the_claims() {
        let s = Sessions::new(1000, MANY);
        s.reserve("a", vec![c("/h/a", MountMode::Rw)], 600).unwrap();
        assert_eq!(
            s.reserve("b", vec![c("/h/b", MountMode::Rw)], 401),
            Err(ReserveError::FdBudget(FdRefusal {
                needed: 401,
                free: 400,
                limit: 1000
            }))
        );
        assert!(!s.is_live("b"), "a refused session holds nothing");
        s.reserve("b", vec![c("/h/b", MountMode::Rw)], 400).unwrap();
        assert!(s.reserve("c", vec![], 1).is_err());
        s.release("a");
        s.reserve("c", vec![], 600).unwrap();
        // Releasing an unknown id frees nothing.
        s.release("zzz");
        assert!(s.reserve("d", vec![], 1).is_err());
    }

    /// A session's descriptors stay reserved while its thread has not ended, however the session
    /// let go of it, and are free once it has.
    #[test]
    fn a_thread_left_behind_keeps_its_sessions_descriptors() {
        let s = Arc::new(Sessions::new(1000, MANY));
        s.reserve("a", vec![c("/h/a", MountMode::Rw)], 600).unwrap();
        let (runs, held) = s.thread_of("a");
        drop(held);
        s.release("a");
        assert!(!s.is_live("a"));
        s.reserve("b", vec![c("/h/a", MountMode::Rw)], 400).unwrap();
        assert!(s.reserve("c", vec![], 1).is_err());
        assert!(runs.ended().is_some());
        s.reserve("c", vec![], 600).unwrap();
        // One that ends before the release keeps nothing, and neither does its owner after it.
        let (runs, held) = s.thread_of("c");
        assert_eq!(runs.ended(), None);
        drop(held);
        s.release("c");
        s.reserve("d", vec![], 600).unwrap();
    }

    /// With seven threads left behind a session starts, with eight none does. The end of one, a
    /// panic's unwinding included, makes room.
    #[test]
    fn eight_threads_left_behind_refuse_every_session() {
        let s = Arc::new(Sessions::new(BIG, MANY));
        let mut left: Vec<ThreadRuns> = (0..7).map(|_| s.thread_of("old").0).collect();
        s.reserve("a", vec![], 1).unwrap();
        left.push(s.thread_of("old").0);
        let refused = s.reserve("b", vec![], 1);
        assert_eq!(refused, Err(ReserveError::StuckThreads(stuck("old"))));
        assert!(!s.is_live("b"));
        assert_eq!(s.threads_left(), 8);
        left.pop();
        assert_eq!(s.threads_left(), 7);
        s.reserve("b", vec![], 1).unwrap();
    }

    /// A thread that is let go is left behind, and one that had ended by then is not.
    #[test]
    fn letting_go_says_whether_the_thread_is_left_behind() {
        let s = Arc::new(Sessions::new(BIG, MANY));
        let (runs, held) = s.thread_of("a");
        assert!(held.let_go());
        assert_eq!(s.threads_left(), 1);
        assert!(runs.ended().is_some());
        let (runs, held) = s.thread_of("a");
        assert_eq!(runs.ended(), None);
        assert!(!held.let_go());
        assert_eq!(s.threads_left(), 0);
    }

    /// With eight threads left behind no instance launches, into a session that was admitted before
    /// that too, and the slot stays free; with seven one does.
    #[test]
    fn eight_threads_left_behind_refuse_an_instance() {
        let s = Arc::new(Sessions::new(BIG, MANY));
        s.reserve("a", vec![], 1).unwrap();
        let mut left: Vec<ThreadRuns> = (0..8).map(|_| s.thread_of("old").0).collect();
        let why = stuck("old");
        let create = |engine| s.admits_model(1, engine, 1 << 40);
        assert_eq!(create(1), Err(ModelRefusal::StuckThreads(why.clone())));
        let refused = s.claim_instance("a");
        assert_eq!(refused, Err(InstanceClaimError::StuckThreads(why)));
        left.pop();
        assert_eq!(create(1), Ok(()));
        let over = create(1 << 40).unwrap_err();
        assert!(matches!(over, ModelRefusal::HostMemory(_)), "{over}");
        s.claim_instance("a").unwrap();
    }

    #[test]
    fn a_refused_overlap_or_duplicate_takes_no_descriptors() {
        let s = Sessions::new(100, MANY);
        s.reserve("a", vec![c("/h/p", MountMode::Rw)], 50).unwrap();
        assert!(matches!(
            s.reserve("b", vec![c("/h/p/x", MountMode::Ro)], 10),
            Err(ReserveError::Overlap(_))
        ));
        assert!(matches!(
            s.reserve("a", vec![], 10),
            Err(ReserveError::Duplicate(_))
        ));
        s.reserve("c", vec![], 50).unwrap();
    }

    /// The live count is bounded with the claims and descriptors, in the same lock: the session
    /// past the limit is refused before the overlap walk and the descriptor budget, holds
    /// nothing, and a release admits the next. A live id stays a duplicate at the limit.
    #[test]
    fn the_session_limit_is_reserved_and_released_with_the_claims() {
        let s = Sessions::new(100, 3);
        s.reserve("a", vec![c("/h/a", MountMode::Rw)], 10).unwrap();
        s.reserve("b", vec![c("/h/b", MountMode::Rw)], 10).unwrap();
        s.reserve("c", vec![], 10).unwrap();
        let full = Err(ReserveError::SessionLimit(SessionLimit {
            live: 3,
            limit: 3,
        }));
        assert_eq!(s.reserve("d", vec![c("/h/d", MountMode::Rw)], 10), full);
        // Checked first: an overlap or a descriptor count that does not fit is still the limit.
        assert_eq!(s.reserve("d", vec![c("/h/a/x", MountMode::Ro)], 10), full);
        assert_eq!(s.reserve("d", vec![], 1000), full);
        assert!(!s.is_live("d"), "a refused session holds nothing");
        assert_eq!(
            s.reserve("a", vec![], 10),
            Err(ReserveError::Duplicate("a".into()))
        );
        s.release("c");
        // The refusals took no descriptors: 30 were held, c's 10 are free again, so 80 fit.
        s.reserve("d", vec![c("/h/d", MountMode::Rw)], 80).unwrap();
        assert_eq!(s.reserve("e", vec![], 0), full);
        s.release("a");
        s.release("b");
        s.release("d");
        for id in ["e", "f", "g"] {
            s.reserve(id, vec![], 0).unwrap();
        }
    }

    /// The daemon's sessions (what `serve`'s `daemon_choices` builds) admit exactly
    /// `MAX_LIVE_SESSIONS` sessions and share half of the descriptor limit.
    #[test]
    fn rt_ag_18_the_daemons_sessions_hold_the_session_limit_and_half_the_descriptors() {
        let s = Sessions::for_daemon(1 << 20);
        for n in 0..MAX_LIVE_SESSIONS {
            s.reserve(&format!("s{n}"), vec![], 0).unwrap();
        }
        assert_eq!(
            s.reserve("one-more", vec![], 0),
            Err(ReserveError::SessionLimit(SessionLimit {
                live: MAX_LIVE_SESSIONS,
                limit: MAX_LIVE_SESSIONS
            }))
        );
        let s = Sessions::for_daemon(1000);
        s.reserve("a", vec![], 500).unwrap();
        assert!(matches!(
            s.reserve("b", vec![], 1),
            Err(ReserveError::FdBudget(FdRefusal { limit: 500, .. }))
        ));
    }

    #[test]
    fn a_session_limit_of_zero_admits_no_session() {
        let s = Sessions::new(100, 0);
        assert_eq!(
            s.reserve("a", vec![], 0),
            Err(ReserveError::SessionLimit(SessionLimit {
                live: 0,
                limit: 0
            }))
        );
        assert!(!s.is_live("a"));
    }

    #[test]
    fn a_budget_too_small_for_one_session_refuses_it() {
        let s = Sessions::new(10, MANY);
        assert!(matches!(
            s.reserve("a", vec![], 11),
            Err(ReserveError::FdBudget(_))
        ));
        assert_eq!(s.reserve("a", vec![], 10), Ok(()));
    }

    /// Every launch shares the live sessions' lock. A panic while it is held leaves it
    /// poisoned, and the sessions still serve: what is held stays held, a conflicting folder is
    /// still refused, a harness is still claimed, and a release still frees the folder.
    #[test]
    fn a_poisoned_sessions_lock_still_serves() {
        let s = std::sync::Arc::new(Sessions::new(BIG, MANY));
        let held = || vec![c("/w/p", MountMode::Rw)];
        s.reserve("s-1", held(), 1).unwrap();
        let s2 = std::sync::Arc::clone(&s);
        let poisoned = std::thread::spawn(move || {
            let _live = s2.live.lock().unwrap();
            panic!("poison the sessions lock");
        })
        .join();
        assert!(poisoned.is_err());
        assert!(s.live.is_poisoned());
        assert!(s.is_live("s-1"));
        assert!(s.reserve("s-2", held(), 1).is_err(), "the folder is held");
        assert_eq!(s.claim_harness("s-1"), Ok(()));
        assert!(s.has_harness("s-1"));
        s.free_harness("s-1");
        s.release("s-1");
        assert!(!s.is_live("s-1"));
        assert_eq!(s.reserve("s-2", held(), 1), Ok(()));
    }
}
