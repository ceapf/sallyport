//! Test-only: how long a runtime kept others waiting. The runtime of an RT-NET-15 test stands for
//! the daemon's one scheduler thread.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The daemon's thread keeps nobody waiting for as long as this.
pub(crate) const HELD: Duration = Duration::from_secs(1);

/// What `work` gives, and the longest that a task of this test's runtime took meanwhile to answer
/// another thread, which wakes it as what the clients of every other session's `net.sock` send
/// wakes a task of the daemon's. No task waits longer than one woken in that way: one that wakes
/// itself would show less, and the future that the runtime was started with least. An answer that
/// takes twice [`HELD`] is not waited for any longer. The other thread is a blocking task, during
/// which a paused clock of the runtime's stands still; it is no part of what is measured.
pub(crate) async fn longest_pause<T>(work: impl Future<Output = T>) -> (T, Duration) {
    let over = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&over);
    let (ask, mut asked) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (answer, answered) = std::sync::mpsc::channel::<()>();
    let outside = tokio::task::spawn_blocking(move || {
        let mut longest = Duration::ZERO;
        while !seen.load(Ordering::SeqCst) && longest < 2 * HELD {
            let at = Instant::now();
            if ask.send(()).is_err() {
                return Duration::MAX;
            }
            let _ = answered.recv_timeout(2 * HELD);
            longest = longest.max(at.elapsed());
        }
        longest
    });
    tokio::spawn(async move {
        while asked.recv().await.is_some() {
            let _ = answer.send(());
        }
    });
    let out = work.await;
    over.store(true, Ordering::SeqCst);
    (out, outside.await.unwrap_or(Duration::MAX))
}
