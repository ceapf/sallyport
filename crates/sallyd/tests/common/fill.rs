//! Host files that keep other processes out of a disk test's figures: a build or a test run that
//! frees space on the same filesystem hides what the session writes (#462).

use std::fs::File;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// The pause between two looks of a [`Held`]; the readings and a growing file come on top.
const STEP: Duration = Duration::from_millis(20);

/// Bytes available to unprivileged users on the filesystem of the test fixtures.
pub fn free_now() -> u64 {
    let s = rustix::fs::statvfs(env!("CARGO_TARGET_TMPDIR")).unwrap();
    s.f_bavail * s.f_frsize
}

/// A host file that takes free space, so that a test's room above the floor does not depend on
/// what other processes freed or took since the floor was set. Removed at the end, also when the
/// test fails.
pub struct Fill {
    path: PathBuf,
    file: File,
}

impl Fill {
    pub fn at(path: PathBuf) -> Fill {
        let file = File::create(&path).unwrap();
        Fill { path, file }
    }

    /// Grows the file until at most `free` bytes are available. It never shrinks.
    pub fn down_to(&self, free: u64) {
        self.grow(free_now().saturating_sub(free));
    }

    fn grow(&self, by: u64) {
        if by > 0 {
            let flags = rustix::fs::FallocateFlags::empty();
            rustix::fs::fallocate(&self.file, flags, self.len(), by).unwrap();
        }
    }

    fn len(&self) -> u64 {
        self.file.metadata().unwrap().len()
    }

    pub fn dev(&self) -> u64 {
        self.file.metadata().unwrap().dev()
    }
}

impl Drop for Fill {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// One look of a [`Held`]: the new lowest sum, and how much the host file takes. The sum is the
/// free space and what the session's files hold, which the session's own writes do not change: it
/// rises only when someone else frees space, and the rise is what the host file takes, down to
/// `stop` free bytes at most. The files are read `before` and `after` the free space, so a write
/// between the readings makes the host file take less, never more than was freed.
pub fn take_back(lowest: u64, before: u64, free: u64, after: u64, stop: u64) -> (u64, u64) {
    let lowest = lowest.min(free + after);
    let freed = (free + before).saturating_sub(lowest);
    (lowest, freed.min(free.saturating_sub(stop)))
}

/// While a session writes, a [`Fill`] takes back what other processes free, and nothing else
/// ([`take_back`]). It runs on a thread of its own: the watchdog under test runs on the test's
/// one-thread runtime, which a blocking `fallocate` would hold up. The thread ends with the
/// value, also when the test fails.
///
/// For a `stage_size` test: what others free is missing from the used space for a moment, until
/// it is taken back. The watchdog can read the used space in that moment, and then the taking
/// back counts as growth and can wake a walk, as any other process's writes can. So under load the
/// session's own growth is not the only thing that wakes a walk, but it is always enough by
/// itself: the moment only lowers what the growth is counted from. A walk measures the session's
/// own directories, and the host file is not in them.
pub struct Held {
    fill: Arc<Fill>,
    files: Arc<Vec<File>>,
    before: u64,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// What a [`Held`] saw by its end: the bytes the session's files hold, and those the host file
/// took meanwhile.
#[derive(Debug)]
pub struct Figures {
    pub written: u64,
    pub taken: u64,
}

impl Held {
    /// Holds from now on. `files` are the session's, on the host, made empty before; they stay
    /// open, so a rename loses none. The sum starts at `from` free bytes, or at what is free now.
    /// The host file never leaves less than `stop` bytes free.
    pub fn start(fill: Fill, files: &[PathBuf], from: Option<u64>, stop: u64) -> Held {
        let files: Vec<File> = files.iter().map(|p| File::open(p).unwrap()).collect();
        for f in &files {
            let m = f.metadata().unwrap();
            assert_eq!(m.len(), 0, "held: the session's file starts empty");
            assert_eq!(m.dev(), fill.dev(), "held: on the host file's filesystem");
        }
        let (fill, files) = (Arc::new(fill), Arc::new(files));
        let ended = Arc::new(AtomicBool::new(false));
        let before = fill.len();
        let mut lowest = from.unwrap_or_else(free_now);
        let thread = {
            let (fill, files, ended) = (Arc::clone(&fill), Arc::clone(&files), Arc::clone(&ended));
            std::thread::spawn(move || {
                while !ended.load(Ordering::Relaxed) {
                    let (w1, free, w2) = (allocated(&files), free_now(), allocated(&files));
                    let (low, take) = take_back(lowest, w1, free, w2, stop);
                    lowest = low;
                    fill.grow(take);
                    std::thread::sleep(STEP);
                }
            })
        };
        Held {
            fill,
            files,
            before,
            stop: ended,
            thread: Some(thread),
        }
    }

    /// Ends the thread and says what it saw. The host file stays until the value is dropped.
    pub fn end(&mut self) -> Figures {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().expect("held: the host file could not grow");
        }
        Figures {
            written: allocated(&self.files),
            taken: self.fill.len() - self.before,
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The bytes the files hold on the disk, as the `stage_size` walk counts them.
fn allocated(files: &[File]) -> u64 {
    files
        .iter()
        .map(|f| f.metadata().unwrap().blocks() * 512)
        .sum()
}
