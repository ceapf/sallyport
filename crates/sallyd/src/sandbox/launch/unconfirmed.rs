//! The launcher's unconfirmed containers (RT-AG-08b): by role and id (a workspace and a harness
//! share their session's id), the containers it is removing and has not confirmed gone. Shared
//! by every launch; the set is reached only through these methods, each of which still serves
//! after a panic elsewhere poisoned it, so a panic never hides what is left.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::sandbox::types::Role;

/// The set itself; its mutex is private to this module, so no use can lock it another way.
#[derive(Debug, Default)]
pub(super) struct Unconfirmed(Mutex<BTreeSet<(&'static str, String)>>);

impl Unconfirmed {
    /// `role`'s container of `id` may be left behind. Idempotent.
    pub(super) fn begin(&self, role: Role, id: &str) {
        self.lock().insert((role.as_str(), id.to_owned()));
    }

    /// `role`'s container of `id` is confirmed gone.
    pub(super) fn confirm(&self, role: Role, id: &str) {
        self.lock().remove(&(role.as_str(), id.to_owned()));
    }

    /// The ids in the set now, sorted, each once.
    pub(super) fn ids(&self) -> Vec<String> {
        let ids: BTreeSet<String> = self.lock().iter().map(|(_, id)| id.clone()).collect();
        ids.into_iter().collect()
    }

    /// The set, poisoned or not.
    fn lock(&self) -> MutexGuard<'_, BTreeSet<(&'static str, String)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// A panic while the set is held leaves it poisoned, and each of the launcher's three uses
    /// still serves: what it holds stays readable, and an id still joins and leaves it.
    #[test]
    fn a_poisoned_set_still_serves_each_use() {
        let set = Arc::new(Unconfirmed::default());
        set.begin(Role::Workspace, "s-1");
        let held = Arc::clone(&set);
        let poisoned = std::thread::spawn(move || {
            let _set = held.0.lock();
            panic!("poison the unconfirmed set");
        })
        .join();
        assert!(poisoned.is_err());
        assert!(set.0.is_poisoned());
        assert_eq!(set.ids(), ["s-1"]);
        set.begin(Role::Harness, "s-2");
        set.begin(Role::Workspace, "s-2");
        set.confirm(Role::Workspace, "s-1");
        assert_eq!(set.ids(), ["s-2"]);
        set.confirm(Role::Harness, "s-2");
        assert_eq!(set.ids(), ["s-2"], "the workspace of s-2 is still there");
        set.confirm(Role::Workspace, "s-2");
        assert!(set.ids().is_empty());
    }
}
