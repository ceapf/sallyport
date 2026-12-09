use super::super::cgroup::Resource;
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

#[test]
fn an_end_whose_counters_were_not_read_is_killed() {
    assert_eq!(ended(&LAUNCHED, None), UnloadReason::Killed);
}

#[test]
fn an_end_with_more_oom_kills_than_at_launch_is_oom() {
    let after = [(Resource::Pids, 3), (Resource::Memory, 2)];
    assert_eq!(ended(&LAUNCHED, Some(&after)), UnloadReason::Oom);
}

#[test]
fn an_end_with_the_launchs_oom_kills_is_exited() {
    assert_eq!(ended(&LAUNCHED, Some(&LAUNCHED)), UnloadReason::Exited);
}

#[test]
fn refused_forks_alone_do_not_make_an_end_oom() {
    let after = [(Resource::Pids, 9), (Resource::Memory, 1)];
    assert_eq!(ended(&LAUNCHED, Some(&after)), UnloadReason::Exited);
}

#[test]
fn a_stop_that_reads_the_counters_offers_stop() {
    assert_eq!(at_stop(&LAUNCHED, false), Offer::Stop);
}

#[test]
fn a_stop_that_finds_the_cgroup_gone_offers_an_unread_end() {
    assert_eq!(at_stop(&LAUNCHED, true), Offer::Ended(UnloadReason::Killed));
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
    once.written();
    assert_eq!(once.offer(Offer::Stop), None);
    assert_eq!(once.offer(Offer::Ended(UnloadReason::Killed)), None);

    let mut stopped = Once::default();
    assert_eq!(stopped.offer(Offer::Stop), Some(UnloadReason::Stopped));
    stopped.written();
    assert_eq!(stopped.offer(Offer::Ended(UnloadReason::Killed)), None);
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
