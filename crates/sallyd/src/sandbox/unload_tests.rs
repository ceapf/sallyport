use super::super::cgroup::Resource;
use super::super::unwaited::Unwaited;
use super::super::unwaited::tests::Folder;
use super::*;

const LAUNCHED: [(Resource, u64); 2] = [(Resource::Pids, 3), (Resource::Memory, 1)];

#[test]
fn the_seven_reasons_have_their_names() {
    let names: Vec<&str> = UnloadReason::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        names,
        [
            "stopped",
            "exited",
            "oom",
            "killed",
            "deadline",
            "malformed",
            "connect"
        ]
    );
    assert_eq!(UNLOAD_EVENT, "infer.unload");
}

/// A memory kill counted after launch.
const KILLED_ONCE: [(Resource, u64); 2] = [(Resource::Pids, 3), (Resource::Memory, 2)];

#[test]
fn an_end_whose_counters_were_not_read_is_killed() {
    assert_eq!(ended(&LAUNCHED, &LAUNCHED, None), UnloadReason::Killed);
}

#[test]
fn an_unread_end_after_a_counted_memory_kill_is_oom() {
    assert_eq!(ended(&LAUNCHED, &KILLED_ONCE, None), UnloadReason::Oom);
}

#[test]
fn an_end_with_more_oom_kills_than_at_launch_is_oom() {
    assert_eq!(
        ended(&LAUNCHED, &LAUNCHED, Some(&KILLED_ONCE)),
        UnloadReason::Oom
    );
}

#[test]
fn an_end_read_after_a_counted_memory_kill_is_oom() {
    assert_eq!(
        ended(&LAUNCHED, &KILLED_ONCE, Some(&KILLED_ONCE)),
        UnloadReason::Oom
    );
}

#[test]
fn an_end_with_the_launchs_oom_kills_is_exited() {
    assert_eq!(
        ended(&LAUNCHED, &LAUNCHED, Some(&LAUNCHED)),
        UnloadReason::Exited
    );
}

#[test]
fn refused_forks_alone_do_not_make_an_end_oom() {
    let forks = [(Resource::Pids, 9), (Resource::Memory, 1)];
    assert_eq!(ended(&LAUNCHED, &forks, None), UnloadReason::Killed);
    assert_eq!(ended(&LAUNCHED, &forks, Some(&forks)), UnloadReason::Exited);
}

#[test]
fn a_stop_of_a_running_engine_offers_stop_whatever_was_counted() {
    assert_eq!(
        at_stop(&LAUNCHED, &KILLED_ONCE, Some(&KILLED_ONCE), false),
        Offer::Stop
    );
    // A failed reading of a running engine (not a gone cgroup) is still a stop.
    assert_eq!(at_stop(&LAUNCHED, &LAUNCHED, None, false), Offer::Stop);
}

/// What the backend saw, and what it says of the engine: a connection that ended or was refused
/// may be the engine's own end, which is waited for; bytes and time limits need no such wait.
#[test]
fn each_loss_has_its_wait_and_its_reason() {
    let two = Duration::from_secs(2);
    for (loss, wanted) in [
        (Loss::EarlyEnd, (two, UnloadReason::Malformed)),
        (Loss::Connect, (two, UnloadReason::Connect)),
        (Loss::Gone, (two, UnloadReason::Connect)),
        (Loss::Malformed, (Duration::ZERO, UnloadReason::Malformed)),
        (Loss::Deadline, (Duration::ZERO, UnloadReason::Deadline)),
    ] {
        assert_eq!(lost(loss), wanted, "{loss:?}");
    }
}

#[test]
fn a_loss_of_a_running_engine_offers_the_losss_reason() {
    for reason in [UnloadReason::Malformed, UnloadReason::Connect] {
        for after in [Some(&LAUNCHED[..]), None] {
            assert_eq!(
                at_loss(reason, &LAUNCHED, &LAUNCHED, after, false),
                Offer::Lost(reason)
            );
        }
    }
}

#[test]
fn a_loss_of_an_engine_that_ended_offers_that_end() {
    for (after, wanted) in [
        (None, UnloadReason::Killed),
        (Some(&LAUNCHED[..]), UnloadReason::Exited),
        (Some(&KILLED_ONCE[..]), UnloadReason::Oom),
    ] {
        assert_eq!(
            at_loss(UnloadReason::Malformed, &LAUNCHED, &LAUNCHED, after, true),
            Offer::Ended(wanted)
        );
    }
}

/// A loss and an exit, whichever is offered first: one entry, with the first one's reason, and
/// the stop that follows writes nothing more.
#[test]
fn a_loss_racing_an_exit_writes_the_first_one_offered() {
    let (exit, loss) = (
        Offer::Ended(UnloadReason::Exited),
        Offer::Lost(UnloadReason::Deadline),
    );
    for (first, second, wanted) in [
        (exit, loss, UnloadReason::Exited),
        (loss, exit, UnloadReason::Deadline),
    ] {
        let mut once = Once::default();
        assert_eq!(once.offer(first), Some(wanted));
        // Not written yet: the later one does not change it.
        assert_eq!(once.offer(second), Some(wanted));
        assert_eq!(once.offer(Offer::Stop), Some(wanted));
        once.stands(Stand::Written);
        assert_eq!(once.offer(second), None);
        assert_eq!(once.offer(Offer::Stop), None);
    }
}

#[test]
fn a_stop_after_the_engine_ended_offers_that_end() {
    assert_eq!(
        at_stop(&LAUNCHED, &LAUNCHED, None, true),
        Offer::Ended(UnloadReason::Killed)
    );
    assert_eq!(
        at_stop(&LAUNCHED, &LAUNCHED, Some(&LAUNCHED), true),
        Offer::Ended(UnloadReason::Exited)
    );
    assert_eq!(
        at_stop(&LAUNCHED, &LAUNCHED, Some(&KILLED_ONCE), true),
        Offer::Ended(UnloadReason::Oom)
    );
}

#[test]
fn a_stop_with_nothing_seen_writes_stopped() {
    let mut once = Once::default();
    assert_eq!(once.offer(Offer::Stop), Some(UnloadReason::Stopped));
}

#[test]
fn an_end_seen_first_is_written_with_its_own_reason() {
    let mut once = Once::default();
    assert_eq!(
        once.offer(Offer::Ended(UnloadReason::Oom)),
        Some(UnloadReason::Oom)
    );
}

#[test]
fn nothing_is_offered_again_once_written() {
    let mut once = Once::default();
    assert_eq!(
        once.offer(Offer::Ended(UnloadReason::Exited)),
        Some(UnloadReason::Exited)
    );
    once.stands(Stand::Written);
    assert_eq!(once.offer(Offer::Stop), None);
    assert_eq!(once.offer(Offer::Ended(UnloadReason::Killed)), None);

    let mut stopped = Once::default();
    assert_eq!(stopped.offer(Offer::Stop), Some(UnloadReason::Stopped));
    stopped.stands(Stand::Written);
    assert_eq!(stopped.offer(Offer::Ended(UnloadReason::Killed)), None);
}

/// An entry on its way is waited for and not offered again; one that the log refused is due
/// again, with the first reason.
#[test]
fn an_entry_on_its_way_is_offered_again_only_once_refused() {
    let (_folder, notes) = Folder::notes("on-its-way");
    let unwaited = Unwaited::of("s-1", notes);
    for (written, then) in [(true, None), (false, Some(UnloadReason::Exited))] {
        let mut once = Once::default();
        assert!(once.on_its_way().is_none());
        let _ = once.offer(Offer::Ended(UnloadReason::Exited));
        let entry = Entrusted::begin();
        once.stands(Stand::Handed(entry.clone()));
        assert!(once.on_its_way().is_some());
        assert_eq!(once.offer(Offer::Stop), None);
        unwaited.ended(&entry, written).unwrap();
        assert!(once.on_its_way().is_none());
        assert_eq!(once.offer(Offer::Stop), then);
    }
}

#[test]
fn a_reason_is_kept_from_the_first_one_on_written_or_not() {
    let mut once = Once::default();
    assert_eq!(once.kept(), None);
    assert_eq!(once.keep(UnloadReason::Exited), Some(UnloadReason::Exited));
    let exited = Some(UnloadReason::Exited);
    assert_eq!(once.kept(), exited, "its entry not written yet");
    once.stands(Stand::Written);
    assert_eq!(once.kept(), exited);
}

#[test]
fn a_stop_after_an_unwritten_end_writes_the_ends_reason() {
    let mut once = Once::default();
    assert_eq!(
        once.offer(Offer::Ended(UnloadReason::Oom)),
        Some(UnloadReason::Oom)
    );
    // The entry failed: nothing written, so the stop writes the end it saw.
    assert_eq!(once.offer(Offer::Stop), Some(UnloadReason::Oom));
}

#[test]
fn a_later_end_does_not_replace_the_first_one_seen() {
    let mut once = Once::default();
    assert_eq!(
        once.offer(Offer::Ended(UnloadReason::Oom)),
        Some(UnloadReason::Oom)
    );
    assert_eq!(
        once.offer(Offer::Ended(UnloadReason::Killed)),
        Some(UnloadReason::Oom)
    );
}

#[test]
fn a_failed_stop_entry_leaves_stopped_to_write_again() {
    let mut once = Once::default();
    assert_eq!(once.offer(Offer::Stop), Some(UnloadReason::Stopped));
    // Not written: a retry of the stop offers it again, and an end seen meanwhile does not
    // change it (the stop came first).
    assert_eq!(
        once.offer(Offer::Ended(UnloadReason::Killed)),
        Some(UnloadReason::Stopped)
    );
}
