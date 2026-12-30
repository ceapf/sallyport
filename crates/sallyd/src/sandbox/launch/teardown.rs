//! Teardown: stopping a session, cleaning up after a failed launch, and removing orphans.

use std::sync::Arc;

use sally_core::audit::{Actor, NewEntry};
use sally_core::manifest::AuditLevel;
use serde_json::json;

use super::parts::{
    CleanupTries, Directories, Made, NextTry, Owner, Presence, STOP_RETRIES_AFTER_REMOVAL, Subject,
    abandoned_entry, abandoned_line, cleaned_entry, containers_gone, logs_failed_stop_attempt,
    may_remove, role_containers, stop_failed_entry,
};
use super::start::Held;
use super::{
    Confirmed, LaunchError, Launcher, Progress, RoleRunning, RoleStopError, Running, StopError,
    WorkspaceGone, blocking,
};
use crate::sandbox::commands::rm_args;
use crate::sandbox::ending::{Ending, Stand};
use crate::sandbox::floor_threads::{Floor, READER_GRACE};
use crate::sandbox::harness_exit::HarnessInit;
use crate::sandbox::orphans::{
    Orphan, not_removed, orphans, ps_args, removal_entry, removal_failed_entry,
};
use crate::sandbox::overlap::{Beside, RoleState};
use crate::sandbox::types::{Role, SessionId, SessionPaths};
use crate::sandbox::watchdog::Watchdog;
use crate::tools::ops::STOP_DRAIN;

/// Which orphan sweep runs, named in each `sandbox.orphan_removed` and
/// `sandbox.orphan_remove_failed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sweep {
    /// Once, under the single-instance lock, before `control.sock` is bound.
    Startup,
    /// Every `daemon::sweep::ORPHAN_SWEEP` after that.
    Periodic,
}

impl Sweep {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Periodic => "periodic",
        }
    }
}

impl Launcher {
    /// Removes this installation's session containers and probes that no session of this
    /// launcher owns (`sp-ws-`, `sp-h-`, `sp-infer-` and their `sp-probe-` forms, each
    /// `<scope>[-…]`, labelled with this installation's id: [`crate::sandbox::orphans`]), so
    /// the overlap rule starts from what is really running. A container without that label
    /// (another daemon's, a test run's) is never removed. `sallyd` (`daemon::serve`) calls it
    /// with an empty scope while it holds the single-instance lock (the `flock` on its runtime
    /// directory, `daemon::startup`) and before it binds `control.sock`, then periodically
    /// (`daemon::sweep`): a `podman create` a killed `sallyd` of this installation left running
    /// can make its container after the startup sweep. A workspace launch reserves its id before
    /// it creates anything and keeps it until its container is confirmed gone; an instance and a
    /// harness each keep their session's id through their claim (the model slot, the session's
    /// harness), for that role alone, even once the workspace has stopped; and ids are never
    /// reused. So no sweep removes a launch or a stop in progress. A container that a stop
    /// removes between the listing and the ownership check is no longer listed by the second
    /// look, so it is neither audited nor removed. Audits each removal before it.
    ///
    /// # Errors
    /// [`LaunchError`] if podman cannot list them, a listing line is malformed, or a removal's
    /// entry cannot be written (the sweep ends: fail closed). A removal that fails is audited
    /// (`sandbox.orphan_remove_failed`, after an oplog error line) and the sweep goes on to the
    /// next orphan; the sweep then fails naming the first one not removed.
    pub async fn remove_orphans(
        &self,
        scope: &str,
        sweep: Sweep,
    ) -> Result<Vec<String>, LaunchError> {
        let found = self.list_orphans(scope).await?;
        if found.is_empty() {
            return Ok(Vec::new());
        }
        // Not owned now and still there: an orphan, since a session owns its workspace's and its
        // instance's containers until they are confirmed gone.
        let still = self.list_orphans(scope).await?;
        let listed: Vec<Orphan> = found.into_iter().filter(|o| still.contains(o)).collect();
        let mut removed = Vec::new();
        let mut failed = Vec::new();
        for o in &listed {
            // Before each removal; one that cannot be written ends the sweep (fail closed).
            self.audit(removal_entry(o, sweep.as_str()), AuditLevel::default())
                .await?;
            // By ID: a name re-used since the listing is another container (RT-AG-08b's orphan
            // sweep, `rt_ag_08b_a_failed_orphan_removal_is_audited_and_the_sweep_goes_on`). A
            // plain `rm`, never the stop's removal that thaws: an orphan the disk watchdog left
            // paused stays frozen, so inert, if its removal fails.
            match self.remove_orphan(&o.container).await {
                Ok(()) => removed.push(o.name.clone()),
                Err(e) => {
                    self.orphan_not_removed(o, sweep, &e).await;
                    failed.push(o.name.as_str());
                }
            }
        }
        match failed.first() {
            None => Ok(removed),
            Some(first) => Err(LaunchError::Command {
                verb: "rm",
                msg: not_removed(failed.len(), listed.len(), first),
            }),
        }
    }

    /// One orphan's removal: `rm` by its full ID, once, then whether it is gone. An `rm` that
    /// erred with the container gone counts as removed; one still there, or a check that erred,
    /// is a failure. Never `unpause`, and no retry here: the periodic sweep comes round again.
    async fn remove_orphan(&self, id: &str) -> Result<(), LaunchError> {
        let removed = self.run("rm", rm_args(id)).await;
        match self.container_exists(id).await? {
            false => Ok(()),
            true => Err(removed.err().unwrap_or_else(|| LaunchError::Command {
                verb: "rm",
                msg: format!("{id} still exists"),
            })),
        }
    }

    /// After a failed orphan removal: one oplog error line, then `sandbox.orphan_remove_failed`.
    /// A failed append is one more oplog line; the sweep goes on either way.
    async fn orphan_not_removed(&self, o: &Orphan, sweep: Sweep, e: &LaunchError) {
        let error = e.to_string();
        self.oplog.error(
            "sandbox",
            "orphaned container not removed",
            &[
                ("container", &o.name),
                ("sweep", sweep.as_str()),
                ("error", &error),
            ],
        );
        let entry = removal_failed_entry(o, sweep.as_str(), error);
        if self.audit(entry, AuditLevel::default()).await.is_err() {
            self.oplog.error(
                "sandbox",
                "audit entry not written",
                &[("event", "sandbox.orphan_remove_failed")],
            );
        }
    }

    /// This installation's containers in `scope` that no session owns.
    async fn list_orphans(&self, scope: &str) -> Result<Vec<Orphan>, LaunchError> {
        let out = self.run("ps", ps_args(&self.installation)).await?;
        orphans(&out, &self.installation, scope, |role, id| {
            self.sessions.owns(role, id)
        })
        .map_err(|msg| LaunchError::Command { verb: "ps", msg })
    }

    /// Stops a workspace nobody holds (a launch nobody received, a dropped handle), retrying
    /// until the container is confirmed gone, the pauses backed off and capped, the tries not
    /// (RT-AG-08b). Meanwhile the handle keeps its disk watchdog and egress policy, so the
    /// session stays bounded (RT-AG-09), and its id is among the unconfirmed containers. The
    /// first failure with the container not confirmed gone is audited as `sandbox.stop_failed`,
    /// at a later one if the log refused it (RT-AUD-03); one with it gone is retried a bounded
    /// number of times, and then the claims are released and the scratch removed all the same
    /// ([`Self::release_gone`]). The id stays among the unconfirmed ones while that waits for an
    /// operation in flight (#157). Whichever way it ends, the socket directory goes last, once the
    /// id has left the unconfirmed ones: no container is left to name.
    pub(super) async fn stop_unreceived(&self, mut running: Running) {
        running.owner = Owner::Launcher;
        let id = running.paths.id().as_str().to_owned();
        self.cleanup_begins(Role::Workspace, &id);
        let (mut tries, mut after_removal) = (0_u32, 0_u32);
        let mut reported = Stand::Due;
        loop {
            tries = tries.saturating_add(1);
            // Nobody holds this handle, so it gets no `session.closed`: the token only names the
            // socket directory still to remove.
            let mut e = match self.stop(running).await {
                Ok(gone) => {
                    self.cleanup_confirmed(Role::Workspace, &id);
                    return self.unreceived_sockets_gone(&gone.paths).await;
                }
                Err(e) => e,
            };
            let logs = logs_failed_stop_attempt(tries);
            if logs {
                self.stop_attempt_failed(Role::Workspace, &e.running.name, tries, &e.error);
            }
            // `stop` also fails with the container gone (scratch removal, or a container that
            // went by itself): nothing runs, so no entry. A bounded number of retries remain,
            // which release the claims and remove the scratch once `stop` gets that far. A retry
            // finds the container by name, which is safe: session ids are fresh random ids minted
            // once, so no other workspace ever carries this name.
            if self.presence(&e.running.name, logs).await == Presence::Absent {
                if after_removal >= STOP_RETRIES_AFTER_REMOVAL {
                    // Gone: `stop` never got past asking, could not remove the scratch, or could
                    // not write its entry. Nobody is told of what stays undone from here on, so
                    // the log is. The socket directory goes last.
                    if let Err(error) = self.release_gone(&mut e.running).await {
                        self.oplog.error(
                            "sandbox",
                            "a stopped session's scratch was not removed",
                            &[("session", &id), ("error", &error.to_string())],
                        );
                    }
                    if e.running.stop_audited.is_due() {
                        self.unaudited("sandbox.stop", &id);
                    }
                    e.running.owner = Owner::Ended;
                    self.cleanup_confirmed(Role::Workspace, &id);
                    return self.unreceived_sockets_gone(&e.running.paths).await;
                }
                after_removal += 1;
            } else if reported.is_due() {
                // Present or unknown: the rule of `Presence::audits_a_failed_stop`, as the
                // supervisor applies it through `workspace_may_be_there`. A refused append is tried
                // again at the next failed attempt, as `sandbox.stop` is (RT-AUD-03).
                reported = self
                    .report_workspace_stop_failed(&e.running, tries, &e.error)
                    .await;
            }
            running = e.running;
            tokio::time::sleep(self.stop_pause(tries)).await;
        }
    }

    /// One oplog warning for failed attempt `attempt` (the count so far) of a stop of `role`'s
    /// `container` that nobody holds; [`logs_failed_stop_attempt`] decides which are written.
    fn stop_attempt_failed(&self, role: Role, container: &str, attempt: u32, error: &LaunchError) {
        self.oplog.warn(
            "sandbox",
            "container stop failed",
            &[
                ("role", role.as_str()),
                ("container", container),
                ("attempt", &attempt.to_string()),
                ("detail", &error.to_string()),
            ],
        );
    }

    /// The strict probe of `container` after a failed stop: present, absent or unknown. An
    /// unknown answer's error is an oplog warning when `log` (the failed attempt is logged too,
    /// so the warnings keep the attempts' bound), since the entry carries the stop's error.
    async fn presence(&self, container: &str, log: bool) -> Presence {
        let probe = self.container_exists(container).await;
        if log && let Err(e) = &probe {
            self.oplog.warn(
                "sandbox",
                "container probe failed",
                &[("container", container), ("error", &e.to_string())],
            );
        }
        Presence::of(&probe)
    }

    /// Whether `r`'s container may still be there after a failed round of its session's stop (the
    /// supervisor's, a failed start's discard): the strict probe says present or answers neither
    /// way. `log`: an unknown answer is an oplog warning.
    pub(crate) async fn workspace_may_be_there(&self, r: &Running, log: bool) -> bool {
        self.presence(&r.name, log).await.audits_a_failed_stop()
    }

    /// Whether `r`'s container is gone after a failed [`Self::stop_role`]: removed by that stop
    /// (only an entry is left to write), or not found by the strict probe, by id. Its claim is
    /// freed then, if the stop could not. `log`: an unknown answer is an oplog warning.
    pub(crate) async fn role_is_gone(&self, r: &mut RoleRunning, log: bool) -> bool {
        if !r.removed && self.presence(&r.container, log).await == Presence::Absent {
            self.role_gone(r);
        }
        r.removed
    }

    /// `sandbox.stop_failed` for the stop of a harness or an instance that `attempts` tries of
    /// its owner's stop could not confirm, `error` the last one's, once per stop
    /// (RT-AUD-03): where the entry is then. The caller has found the container not gone
    /// ([`Self::role_is_gone`]).
    pub(crate) async fn report_role_stop_failed(
        &self,
        r: &RoleRunning,
        attempts: u32,
        error: &LaunchError,
    ) -> Stand {
        self.audit_stop_failed(&r.subject, r.role, &r.name, attempts, error, r.level)
            .await
    }

    /// `sandbox.stop_failed` for a workspace stop that `attempts` tries could not confirm,
    /// `error` the last one's, once per stop (RT-AUD-03): where the entry is then. The caller has
    /// found that the container may still be there: the supervisor and a failed start's discard
    /// through [`Self::workspace_may_be_there`], [`Self::stop_unreceived`] by its own probe.
    pub(crate) async fn report_workspace_stop_failed(
        &self,
        r: &Running,
        attempts: u32,
        error: &LaunchError,
    ) -> Stand {
        let subject = Subject(r.paths.id().clone());
        self.audit_stop_failed(&subject, Role::Workspace, &r.name, attempts, error, r.level)
            .await
    }

    /// `sandbox.stop_failed` for a stop of `role`'s `container` that `attempts` tries could not
    /// confirm, `error` the last one's (RT-AUD-03): where the entry is once this has waited for it
    /// within the session's limit, which holds the next round back no longer. A refused append is
    /// the `unaudited` oplog line, and the caller tries again at the stop's next failure; the stop
    /// goes on either way.
    async fn audit_stop_failed(
        &self,
        subject: &Subject,
        role: Role,
        container: &str,
        attempts: u32,
        error: &LaunchError,
        level: AuditLevel,
    ) -> Stand {
        let entry = stop_failed_entry(subject, role, container, attempts, error.to_string());
        let id = subject.id().as_str();
        // The session's own, held by its supervisor or its container's handle until the stop ends.
        let ending = self.ending(id);
        let audited = self.audit_stop(&ending, id, entry, level).await;
        audited.unwrap_or_else(|_| {
            self.unaudited("sandbox.stop_failed", id);
            Stand::Due
        })
    }

    /// Cleanup after a failed launch: the mount-link probe and the container, each by name if
    /// its `create` was attempted (it may exist without a printed id), then the directories this
    /// launch created. What is confirmed gone leaves `p`, so a retry does only what is left.
    pub(super) async fn clean_failed(&self, p: &mut Progress) -> Result<(), LaunchError> {
        if let Some(name) = &p.probe {
            self.remove_container(name, None).await?;
            p.probe = None;
        }
        if let Some(name) = &p.container {
            let floor = p.floor.as_ref().map(Floor::grip);
            self.remove_container(name, floor).await?;
            p.container = None;
        }
        while let Some(d) = p.dirs.first() {
            if !may_remove(d, &p.owned) {
                return Err(LaunchError::Internal(format!(
                    "refusing to remove {}",
                    d.display()
                )));
            }
            self.unshare_rm(d).await?;
            p.dirs.remove(0);
        }
        Ok(())
    }

    /// A failed launch's free-space floor, after a try at its cleanup: the entry of a breach is
    /// asked for, and not waited for, so a log that hangs holds back none of the tries that follow
    /// the launch's refusal. Nothing is watched any more once the container is `gone`.
    pub(super) async fn floor_heard(p: &mut Progress, gone: bool) {
        if gone {
            // Its drop hands over what nobody has taken.
            drop(p.floor.take());
        } else if let Some(floor) = &p.floor {
            floor.hand_late().await;
        }
    }

    /// Before the next entry of a failed launch: a breach of its floor has its own entry first.
    pub(super) async fn floor_written(&self, held: &Held) {
        if held.role == Role::Workspace {
            self.ending(held.subject.id().as_str()).ended().await;
        }
    }

    /// The rest of a failed launch's cleanup, whose first try (in the launch) failed with
    /// `first`; `tries` holds that try and `next` what it decided. Runs in its own task on the
    /// daemon's crash reporter (ARCHITECTURE §3.5). It retries backed off, as the launcher's
    /// [`CleanupSchedule`](super::CleanupSchedule) says, at most
    /// [`CLEANUP_TRIES`](super::CLEANUP_TRIES) tries in all, holding the claim; once the probe
    /// and the container are confirmed gone the directories get at most
    /// [`STOP_RETRIES_AFTER_REMOVAL`] more tries. Then, in this order: `sandbox.cleaned` (with
    /// an oplog error line first when the directories are kept), the claim freed, the session's
    /// forms released. A last try with the probe or the container not confirmed gone writes an
    /// oplog error line and `sandbox.cleanup_abandoned` and releases the forms, but keeps the
    /// claim (a workspace's: its mounts, slot and live id, until `sallyd` exits; a harness's:
    /// its session's harness claim, an instance's: the model slot, each with its session's live
    /// id, until that session's stop has removed the container
    /// ([`Self::take_over`]); RT-AG-08b): no overlapping launch
    /// starts while the container may still run. The next start's orphan sweep removes the
    /// container and probe of every role, never a session's directories ([`abandoned_line`]).
    /// Shutdown waits for none of this
    /// ([`Launcher::unconfirmed_containers`]).
    pub(super) async fn finish_failed(
        &self,
        held: Held,
        made: Made,
        mut p: Progress,
        mut tries: CleanupTries,
        mut next: NextTry,
        first: LaunchError,
    ) {
        let id = held.subject.id().as_str();
        self.oplog.error(
            "sandbox",
            "a failed launch's cleanup is retried",
            &[("session", id), ("error", &first.to_string())],
        );
        let mut last = first;
        loop {
            let pause = match next {
                NextTry::Again(pause) => pause,
                NextTry::Done(directories) => {
                    let attempts = tries.attempts();
                    return self
                        .finish_cleaned(&held, &made, attempts, directories, &last)
                        .await;
                }
                NextTry::Abandoned => {
                    // A workspace may be left running: its floor stays, as its claim does.
                    if let Some(floor) = p.floor.take() {
                        self.crash.spawn("watchdog", floor.keep());
                    }
                    // A container may be left with the model bound in: the model stays in use.
                    self.keep_lease(id, p.lease.take());
                    return self.abandon(&held, &p, tries.attempts(), &last).await;
                }
            };
            tokio::time::sleep(pause).await;
            let result = self.clean_failed(&mut p).await;
            let gone = containers_gone(p.probe.as_deref(), p.container.as_deref());
            if gone {
                // No engine can hold the model any more.
                p.lease = None;
                self.cleanup_confirmed(held.role, id);
            }
            Self::floor_heard(&mut p, gone).await;
            next = tries.record(gone, result.is_ok());
            if let Err(e) = result {
                last = e;
            }
        }
    }

    /// A failed launch's retried cleanup ended with its probe and container confirmed gone, in
    /// this order: an oplog error line when the directories are kept, `sandbox.cleaned` (a
    /// refused append is the `unaudited` line), the claim freed, the session's forms released.
    async fn finish_cleaned(
        &self,
        held: &Held,
        made: &Made,
        attempts: u32,
        directories: Directories,
        last: &LaunchError,
    ) {
        let subject = &held.subject;
        if directories == Directories::Kept {
            self.oplog.error(
                "sandbox",
                "a failed launch's directories not removed",
                &[
                    ("session", subject.id().as_str()),
                    ("error", &last.to_string()),
                ],
            );
        }
        self.floor_written(held).await;
        let entry = cleaned_entry(subject, held.role, made, attempts, directories);
        if self.audit(entry, held.level).await.is_err() {
            self.unaudited("sandbox.cleaned", subject.id().as_str());
        }
        self.unclaim(held);
        self.forget(held).await;
    }

    /// A failed launch's cleanup reached its cap with its probe or container not confirmed
    /// gone: one oplog error line naming them, then `sandbox.cleanup_abandoned` (a refused
    /// append is the `unaudited` line), then the forms released. No unclaim: the claim stays (a
    /// workspace's: its mounts, slot and live id, until `sallyd` exits; a harness's: its
    /// session's harness claim and live id, until that session's stop has removed the container;
    /// an instance's: the model slot and its session's live id, until that session's stop has
    /// removed the container; RT-AG-08b), and the id stays among the unconfirmed containers.
    async fn abandon(&self, held: &Held, p: &Progress, attempts: u32, last: &LaunchError) {
        let subject = &held.subject;
        let left = Made {
            probe: p.probe.clone(),
            container: p.container.clone(),
        };
        let names = [left.probe.as_deref(), left.container.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(",");
        self.oplog.error(
            "sandbox",
            abandoned_line(held.role),
            &[
                ("session", subject.id().as_str()),
                ("containers", &names),
                ("attempts", &attempts.to_string()),
                ("error", &last.to_string()),
            ],
        );
        let directories = if p.dirs.is_empty() {
            Directories::Removed
        } else {
            Directories::Kept
        };
        self.floor_written(held).await;
        let entry = abandoned_entry(
            subject,
            held.role,
            &left,
            attempts,
            directories,
            last.to_string(),
        );
        if self.audit(entry, held.level).await.is_err() {
            self.unaudited("sandbox.cleanup_abandoned", subject.id().as_str());
        }
        self.forget(held).await;
    }

    /// Stops and removes a harness or inference container; its session's directories stay.
    /// Audits `sandbox.stop` {role} first (for an instance, after its engine's end,
    /// `infer.unload`, unless its observer wrote one: `stopped` for a running engine, else the
    /// end the stop found, as the observer would name it; for a harness, after its `harness.exit`,
    /// unless its session's stop wrote it), and frees the claim (the session's
    /// harness, or the model slot) once the container is gone. Both entries are attempted
    /// before the removal; a failed one does not hold it back, and the retry writes it.
    ///
    /// A retry with the returned handle does only what is left: the entry if it failed, the
    /// container (by its id, never its name: a name is reused within a live session
    /// once the claim is free) and the claim only until they are confirmed gone and freed, once.
    ///
    /// # Errors
    /// [`RoleStopError`] carrying the handle back, when the container cannot be confirmed gone
    /// (the claim is kept) or an entry cannot be written.
    pub async fn stop_role(&self, mut r: RoleRunning) -> Result<(), Box<RoleStopError>> {
        let written = self.stop_role_entries(&mut r).await;
        if !r.removed {
            // The harness's last counters, read here and not with the entries: a session's stop
            // makes the try at those before any of its removals begins.
            r.observer.last_reading().await;
            if let Err(error) = self.remove_container(&r.container, None).await {
                return Err(Box::new(RoleStopError { running: r, error }));
            }
            self.role_gone(&mut r);
        }
        match written {
            Ok(()) => {
                r.owner = Owner::Ended;
                Ok(())
            }
            Err(error) => Err(Box::new(RoleStopError { running: r, error })),
        }
    }

    /// One try at the entries of `r`'s stop that are not written yet: an instance's engine end
    /// (`infer.unload`, unless its observer wrote one) or a harness's own (`harness.exit`), then
    /// `sandbox.stop` {role}. Removes nothing. A session's supervisor makes this try before it
    /// begins the workspace's stop, so that the harness's and the instance's `sandbox.stop` come
    /// first although no removal waits for another. It waits for the entries within the session's
    /// limit (`sandbox/limit.rs`); one that is still on its way then is no error, and is not
    /// written again.
    ///
    /// # Errors
    /// The first entry that could not be written; the next try writes what is left.
    pub(crate) async fn stop_role_entries(&self, r: &mut RoleRunning) -> Result<(), LaunchError> {
        let ended = r.observer.stopping().await;
        let entry = r.subject.entry("sandbox.stop", r.role, []);
        let id = r.subject.id().as_str();
        let audited = self
            .audit_once(&mut r.stop_audited, &r.ending, id, entry, r.level)
            .await;
        ended.and(audited)
    }

    /// [`Self::audit_stop`] of `entry`, if `stand` says that it is still to be written.
    async fn audit_once(
        &self,
        stand: &mut Stand,
        ending: &Ending,
        id: &str,
        entry: NewEntry,
        level: AuditLevel,
    ) -> Result<(), LaunchError> {
        if stand.is_due() {
            let handed = self.entrust(ending, id, entry, level);
            // Known before the wait: a stop that is dropped there leaves nothing to write again.
            *stand = handed.stand();
            *stand = handed.within().await?;
        }
        Ok(())
    }

    /// `r`'s container is confirmed gone, once per handle: its model is no longer in use, even
    /// if an entry failed and the handle comes back in a [`RoleStopError`]; a container nobody
    /// holds leaves the unconfirmed ones (a caller's stop was never among them); an instance's
    /// thread is told to end, and counted if it does not (RT-NET-15); and the claim (the session's
    /// harness, or the model slot) is freed.
    fn role_gone(&self, r: &mut RoleRunning) {
        r.removed = true;
        r.lease = None;
        r.way = None;
        let id = r.subject.id().as_str();
        if r.owner == Owner::Launcher {
            self.cleanup_confirmed(r.role, id);
        }
        self.sessions.free(r.role, id);
    }

    /// [`Self::stop_role`] for a container nobody holds (a launch nobody received, a dropped
    /// handle), retried until the container is confirmed gone, the pauses backed off and
    /// capped (RT-AG-08b); its id is among the unconfirmed containers meanwhile, unless an earlier
    /// stop already removed the container. The first failure with the container not confirmed
    /// gone is audited as `sandbox.stop_failed`, at a later one if the log refused it (RT-AUD-03).
    /// A `sandbox.stop` it gave up writing is an oplog line.
    /// TODO(#135): one loop with [`Self::stop_unreceived`].
    pub(super) async fn stop_role_unreceived(&self, mut running: RoleRunning) {
        running.owner = Owner::Launcher;
        let (role, id) = (running.role, running.subject.id().as_str().to_owned());
        if !running.removed {
            self.cleanup_begins(role, &id);
        }
        let (mut tries, mut after_removal) = (0_u32, 0_u32);
        let mut reported = Stand::Due;
        loop {
            tries = tries.saturating_add(1);
            let mut e = match self.stop_role(running).await {
                Ok(()) => return,
                Err(e) => e,
            };
            let logs = logs_failed_stop_attempt(tries);
            if logs {
                self.stop_attempt_failed(role, &e.running.name, tries, &e.error);
            }
            // `stop_role` also fails with the container gone (an entry, or podman failing when
            // asked after the removal): nothing runs any more, so the claim is freed here if the
            // stop could not, there is no `sandbox.stop_failed`, and only a bounded number of
            // retries remain, for an entry still to write. Checked by id.
            if self.role_is_gone(&mut e.running, logs).await {
                if after_removal >= STOP_RETRIES_AFTER_REMOVAL {
                    e.running.give_up_entries();
                    return;
                }
                after_removal += 1;
            } else if reported.is_due() {
                // A refused append is tried again at the next failed attempt (RT-AUD-03).
                reported = self
                    .report_role_stop_failed(&e.running, tries, &e.error)
                    .await;
            }
            running = e.running;
            tokio::time::sleep(self.stop_pause(tries)).await;
        }
    }

    /// Closes the session's operations and tells those in flight to end, stops and removes the
    /// container, waits for the last operation, discards the `.git` overlays and the profiles
    /// (the socket directory goes with [`Launcher::confirm`]), keeps the `staged` upper
    /// directories, and releases the session's mounts. Audits `sandbox.stop` first, once per
    /// stop: a retry with the returned handle whose entry was written does not write another
    /// (RT-AUD-03). On success, the [`WorkspaceGone`] token for [`Launcher::confirm`], and the
    /// handle is ended (its drop does
    /// nothing).
    ///
    /// # Errors
    /// [`StopError`] when the container cannot be confirmed gone: the session keeps its claims
    /// and the error carries the handle back for a retry, owned as it came in. A failure after
    /// that (scratch removal) is reported too, but the session is released; it yields no token
    /// (#157).
    pub async fn stop(&self, mut r: Running) -> Result<WorkspaceGone, Box<StopError>> {
        let sid = r.paths.id().as_str().to_owned();
        // A supervisor closed them already; a stop without one (a launch nobody received, a
        // dropped handle) must not wait below for operations still being admitted.
        r.ops.stop();
        if let Some(w) = &r.watchdog {
            w.last_reading().await;
        }
        let entry = NewEntry::new(Actor::Sallyd, "sandbox.stop")
            .session(&sid)
            .args(json!({"role": "workspace"}));
        let audited = self
            .audit_once(&mut r.stop_audited, &r.ending, &sid, entry, r.level)
            .await;
        // Holding the exec gate waits out a walk in progress (which holds it while the container
        // is frozen) and keeps a new one from freezing the container during removal.
        let gate = Arc::clone(&r.exec_gate);
        let held = self.hold_gate(&gate, &sid).await;
        let floor = r.watchdog.as_ref().map(Watchdog::grip);
        let removed = self.remove_container(&r.name, floor).await;
        drop(held);
        if let Err(error) = removed {
            return Err(Box::new(StopError { running: r, error }));
        }
        let cleaned = self.release_gone(&mut r).await;
        match audited.and(cleaned) {
            Ok(()) => {
                r.owner = Owner::Ended;
                Ok(WorkspaceGone {
                    paths: r.paths.clone(),
                    level: r.level,
                })
            }
            Err(error) => Err(Box::new(StopError { running: r, error })),
        }
    }

    /// The exec gate of `session`, held, for its container's removal. No bound: a write in the
    /// workspace's view that never returns keeps the container and the claims (fails closed). A
    /// wait past [`STOP_DRAIN`] is a warning that says what is waited for, and no more: a disk
    /// measurement holds the gate too, and a healthy one may take longer than that
    /// (`stage::WALK_DEADLINE`).
    async fn hold_gate<'g>(
        &self,
        gate: &'g tokio::sync::Mutex<()>,
        session: &str,
    ) -> tokio::sync::MutexGuard<'g, ()> {
        let mut lock = std::pin::pin!(gate.lock());
        if let Ok(held) = tokio::time::timeout(STOP_DRAIN, &mut lock).await {
            return held;
        }
        self.oplog.warn(
            "sandbox",
            "a session's removal waits for a file operation or a disk measurement to end",
            &[("session", session)],
        );
        lock.await
    }

    /// The end of a session whose container is gone, whichever way the stop learned it. Nothing
    /// is left to watch: the thread that read the free space is told to end and has
    /// [`READER_GRACE`] for it, beside the proxy's end. No client is left for the proxy, whose open
    /// tunnels end with `session-stopped`. Until here a failed stop hands the handle back alive, so the policy
    /// holds while the container may still exist. Then the last operation ends, the scratch goes,
    /// and the folders are released, also when the scratch could not be removed. A second call
    /// does only what is left.
    ///
    /// # Errors
    /// When the scratch could not be removed.
    async fn release_gone(&self, r: &mut Running) -> Result<(), LaunchError> {
        let id = r.paths.id().as_str();
        // The watch is over here, before anything is waited for.
        let reader = r.watchdog.take().map(|w| w.end(READER_GRACE));
        let reader = async {
            if let Some(ended) = reader
                && !ended.await
            {
                self.reader_left(id);
            }
        };
        let egress = r.egress.take();
        let proxy = async {
            if let Some(egress) = egress {
                self.egress_left(id, egress.shutdown().await);
            }
        };
        tokio::join!(reader, proxy);
        self.operations_ended(r).await;
        let cleaned = self.remove_scratch(&r.paths).await;
        self.sessions.release(r.paths.id().as_str());
        cleaned
    }

    /// Waits for the last operation of `r`'s session, whose container is gone, before its folders
    /// are released (RT-AG-08b). The broker writes a brokered mount's folder itself, container
    /// or not: a write inside its blocking call ends before another session may claim that
    /// folder. (One in the workspace's view holds the exec gate, so a removal waits for it.) No
    /// bound: one that never returns keeps the claim (fails closed), and the log says what is
    /// waited for.
    async fn operations_ended(&self, r: &Running) {
        let in_flight = r.ops.drained(STOP_DRAIN).await;
        if in_flight > 0 {
            self.oplog.error(
                "sandbox",
                "a stopped session's folders wait for its operations to end",
                &[
                    ("session", r.paths.id().as_str()),
                    ("in_flight", &in_flight.to_string()),
                ],
            );
            r.ops.idle().await;
        }
    }

    /// Session `id` is stopping: no instance and no harness is launched for it from now on, ever.
    /// What is left of each at this moment.
    pub(crate) fn shut(&self, id: &str) -> Beside {
        self.sessions.shut(id)
    }

    /// Session `id`'s stop begins, its first step: its door shuts, as [`Self::shut`] does, and a
    /// harness that still runs is ended by `sallyd`, whatever ends it from now on (`harness.exit`
    /// says `stopped`). In that order, so that none starts unmarked in between. It touches no
    /// container and does not wait. Also for a harness its supervisor was not handed.
    pub(crate) fn harness_stopping(&self, id: &str) {
        if let Some(harness) = self.sessions.shut_harness(id) {
            harness.stopping();
        }
    }

    /// As [`Self::shut`], with the init of the session's harness, for the session's watchdog: one
    /// still launching never starts, any other is the caller's to kill.
    pub(in crate::sandbox) fn shut_harness(&self, id: &str) -> Option<Arc<HarnessInit>> {
        self.sessions.shut_harness(id)
    }

    /// What is left of session `id`'s `role` now.
    pub(crate) fn role_state(&self, role: Role, id: &str) -> RoleState {
        self.sessions.role_state(role, id)
    }

    /// Resolves once no launch, cleanup, handle, launcher's stop or entry being written of session
    /// `id`'s `role` is left, with what is left then: nothing, or containers an abandoned
    /// cleanup gave up on.
    pub(crate) async fn role_settled(&self, role: Role, id: &str) -> RoleState {
        self.sessions.role_settled(role, id).await
    }

    /// `sandbox.stop_failed` for an abandoned `role` of `session` that `attempts` tries of
    /// [`Self::take_over`] could not confirm gone, `left` the last one's container and error, once
    /// per stop (RT-AUD-03): where the entry is then.
    pub(crate) async fn report_take_over_failed(
        &self,
        role: Role,
        session: &SessionId,
        level: AuditLevel,
        attempts: u32,
        left: &(String, LaunchError),
    ) -> Stand {
        let (container, error) = left;
        let subject = Subject(session.clone());
        self.audit_stop_failed(&subject, role, container, attempts, error, level)
            .await
    }

    /// The end of a session whose workspace is gone: when nothing of an instance or a harness of
    /// it is left either (no container, launch, cleanup, handle or entry still to come), its
    /// socket directory is removed, and the token for [`Launcher::close`] says so.
    ///
    /// A launch asked for the session after this looked is refused, as its door is shut; its
    /// `sandbox.refuse` can then follow `session.closed` (TODO(#156)). The one caller, the start
    /// of a session's model, looks first whether the session is stopping, which leaves the
    /// moment between that look and its launch.
    ///
    /// # Errors
    /// [`LaunchError::Internal`] while an instance or a harness is left, or when the directory
    /// cannot be removed. `gone` stays good for another try.
    pub async fn confirm(&self, gone: &WorkspaceGone) -> Result<Confirmed, LaunchError> {
        let id = gone.paths.id().as_str();
        let clear = || {
            [Role::Harness, Role::Inference].iter().try_for_each(|&r| {
                match self.sessions.role_state(r, id) {
                    RoleState::Clear => Ok(()),
                    left => Err(LaunchError::Internal(format!(
                        "session {id} still has its {} container ({left:?})",
                        r.as_str()
                    ))),
                }
            })
        };
        clear()?;
        self.remove_sockets(&gone.paths).await?;
        // Again, for a refusal asked for meanwhile.
        clear()?;
        Ok(Confirmed {
            id: id.to_owned(),
            level: gone.level,
        })
    }

    /// Removes what an abandoned launch cleanup left of session `id`'s `role`, its instance or its
    /// harness: the probe and the container ([`role_containers`]), by name, each confirmed gone.
    /// Then, in this order: `sandbox.cleaned` (`attempts`: the stop's so far), the claim (the
    /// model slot, the session's harness) freed, an instance's model's kept lease dropped, the id
    /// no longer unconfirmed.
    ///
    /// By name is safe only once the session's door is shut (`Sessions::shut`) and no work on
    /// the role is left: no launch then makes a container of either name, now or
    /// later (ids are never reused). It is refused otherwise.
    ///
    /// # Errors
    /// When it is not the session's to take over, or a container cannot be confirmed gone, that
    /// container's name (the role's own before its probe's) and why: the claim and the lease are
    /// kept, for another try.
    pub(crate) async fn take_over(
        &self,
        role: Role,
        session: &SessionId,
        level: AuditLevel,
        attempts: u32,
    ) -> Result<(), Box<(String, LaunchError)>> {
        let id = session.as_str();
        let [probe, container] = role_containers(role, id);
        self.sessions.shut(id);
        let state = self.sessions.role_state(role, id);
        if state != RoleState::Left {
            let why = format!(
                "no abandoned {} container of session {id} to remove ({state:?})",
                role.as_str()
            );
            return Err(Box::new((container, LaunchError::Internal(why))));
        }
        // Both are tried whatever the first gives, although one launch leaves only one of them:
        // its probe is confirmed gone before its container is made.
        let probe_left = self.remove_container(&probe, None).await.err();
        let left = self.remove_container(&container, None).await.err();
        if let Some(e) = left {
            return Err(Box::new((container, e)));
        }
        if let Some(e) = probe_left {
            return Err(Box::new((probe, e)));
        }
        let made = Made {
            probe: Some(probe),
            container: Some(container),
        };
        let entry = cleaned_entry(
            &Subject(session.clone()),
            role,
            &made,
            attempts,
            Directories::Removed,
        );
        if self.audit(entry, level).await.is_err() {
            self.unaudited("sandbox.cleaned", id);
        }
        self.sessions.free(role, id);
        if role == Role::Inference {
            self.drop_kept_lease(id);
        }
        self.cleanup_confirmed(role, id);
        Ok(())
    }

    /// Removes the session's overlays and profiles. Files in overlay work directories belong to
    /// the container's user namespace, so removal runs through `podman unshare`. Each of the two is
    /// tried, whatever became of the other; the first error is the answer.
    async fn remove_scratch(&self, paths: &SessionPaths) -> Result<(), LaunchError> {
        let data = paths.data_root().to_owned();
        let targets = blocking(move || {
            Ok([data.join("git"), data.join("profiles")]
                .into_iter()
                .filter(|t| {
                    // Only a folder that is not there is passed over.
                    let found = std::fs::symlink_metadata(t);
                    !matches!(found, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                })
                .collect::<Vec<_>>())
        })
        .await?;
        let mut removed = Ok(());
        for t in &targets {
            removed = removed.and(self.unshare_rm(t).await);
        }
        removed
    }

    /// Removes the socket directory of a stopped workspace nobody held, in at most
    /// [`STOP_RETRIES_AFTER_REMOVAL`] more tries, a stop's pause apart; then an oplog line, and the
    /// next start's stale-state step removes it. Nobody held the workspace, so nothing else of the
    /// session was launched: its instance and its harness come once its supervisor has it.
    async fn unreceived_sockets_gone(&self, paths: &SessionPaths) {
        let mut tries = 0;
        while let Err(e) = self.remove_sockets(paths).await {
            tries += 1;
            if tries > STOP_RETRIES_AFTER_REMOVAL {
                self.oplog.error(
                    "sandbox",
                    "a stopped workspace's socket directory not removed",
                    &[("session", paths.id().as_str()), ("error", &e.to_string())],
                );
                return;
            }
            tokio::time::sleep(self.stop_pause(tries)).await;
        }
    }

    /// Removes the session's socket directory.
    async fn remove_sockets(&self, paths: &SessionPaths) -> Result<(), LaunchError> {
        let sockets = paths.socket_root().to_owned();
        blocking(move || match std::fs::remove_dir_all(&sockets) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(LaunchError::Internal(format!("{}: {e}", sockets.display()))),
        })
        .await
    }
}
