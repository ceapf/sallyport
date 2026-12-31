//! The bound on reading the graphics driver's files. They lie on mounts that Windows serves, and a
//! read there can hang for as long as Windows does. So the two looks of a launch at them, the one
//! that finds the card and the one in the container, each run here: within a limit, and one at a
//! time.
//!
//! A read that hangs cannot be ended. The launch is refused once the limit is over, and the thread
//! stays, with the descriptors it holds, until the read ends. A restart of WSL ends it; that ending
//! `sallyd` does is not known. Until then every further look is refused at once and starts no
//! thread, so there is never more than that one.
//!
//! What reads the files asks for a [`Looking`], which nothing but [`Looks::look`] makes: neither
//! look can be called without the limit.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use super::card::CardError;
use super::launch::{LaunchError, blocking};
use crate::session::INSTANCE_WAIT;

/// The longest that one look may take. Chosen, not measured: about 6 MB/s for the 110 MB that
/// today's driver has.
pub const LOOK_LIMIT: Duration = Duration::from_secs(20);

/// One look that hangs does not outlast a stop's wait for the launch it is part of.
const _: () = assert!(LOOK_LIMIT.as_secs() < INSTANCE_WAIT.as_secs());

/// Says that its holder runs within [`Looks::look`].
#[derive(Debug)]
pub struct Looking(());

/// The looks of one launcher at the driver's files.
#[derive(Debug)]
pub(super) struct Looks {
    limit: Duration,
    /// Held by the look itself, not by who waits for it: free once the reading has really ended.
    one: Arc<Semaphore>,
}

impl Looks {
    /// Looks that may take `limit` each.
    pub(super) fn within(limit: Duration) -> Self {
        Self {
            limit,
            one: Arc::new(Semaphore::new(1)),
        }
    }

    /// Whether a look has not ended yet: at `sallyd`'s end, when no launch is left, one that has
    /// outlasted its limit; after a second signal it may be one still within it.
    pub(super) fn hangs(&self) -> bool {
        self.one.available_permits() == 0
    }

    /// `look`'s answer; it runs off the async runtime.
    ///
    /// # Errors
    /// Its own; [`CardError::Unended`] at once, with `look` never called, while an earlier one
    /// runs; [`CardError::Late`] when it takes longer than the limit.
    pub(super) async fn look<T: Send + 'static>(
        &self,
        look: impl FnOnce(&Looking) -> Result<T, LaunchError> + Send + 'static,
    ) -> Result<T, LaunchError> {
        let Ok(permit) = Arc::clone(&self.one).try_acquire_owned() else {
            return Err(CardError::Unended.into());
        };
        let looked = blocking(move || {
            let _permit = permit;
            look(&Looking(()))
        });
        match tokio::time::timeout(self.limit, looked).await {
            Ok(answer) => answer,
            Err(_) => Err(CardError::Late(self.limit).into()),
        }
    }
}

#[cfg(test)]
#[path = "look_tests.rs"]
mod tests;
