//! A recording in a folder of its own, for tests: made with a known key, and opened with it.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::thread::JoinHandle;

use sally_core::recording::open;

use super::*;
use crate::egress::scratch::{Scratch, scratch};

/// The session's key of every recording here.
pub(crate) const KEY: [u8; KEY_BYTES] = [7; KEY_BYTES];
/// What stands for its locked copy.
pub(crate) const LOCKED: &[u8] = b"a locked key";

/// What a create would bring.
pub(crate) fn start() -> RecordingStart {
    RecordingStart {
        key: SessionKey::written(|key| {
            *key = KEY;
            Some(())
        })
        .unwrap(),
        locked: LOCKED.to_vec(),
        configured: Digest::parse(&"c".repeat(64)).unwrap(),
    }
}

pub(crate) struct Kept {
    pub(crate) recording: Recording,
    pub(crate) fault: mpsc::Receiver<RecordFault>,
    pub(crate) path: PathBuf,
    said: Said,
    _folder: Scratch,
}

/// The operator's log of a recording.
#[derive(Clone, Default)]
struct Said(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Said {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The recording of session `s-1`, in a folder of its own that is named after `name`.
pub(crate) async fn kept(name: &str) -> Kept {
    static MADE: AtomicUsize = AtomicUsize::new(0);
    let name = format!("{name}-{}", MADE.fetch_add(1, Ordering::Relaxed));
    let folder = scratch("recording-tests", &name);
    let session = folder.join("s-1");
    std::fs::create_dir(&session).unwrap();
    let said = Said::default();
    let log = Oplog::new(said.clone());
    let begun = Recording::begin(session.clone(), "s-1".to_owned(), start(), log).await;
    let (recording, fault) = begun.unwrap();
    Kept {
        recording,
        fault,
        path: session.join(sally_core::recording::FILE_NAME),
        said,
        _folder: folder,
    }
}

impl Kept {
    /// What the operator's log got since this was asked last. It is written by a thread of its own,
    /// in order, so a last line is waited for.
    pub(crate) async fn said(&self) -> String {
        const LAST: &str = "the test reads the log";
        self.recording.0.log.info(LOG, LAST, &[]);
        let read = async {
            let mut said = String::new();
            loop {
                let more = std::mem::take(&mut *self.said.0.lock().unwrap());
                said.push_str(std::str::from_utf8(&more).unwrap());
                if said.contains(LAST) && said.ends_with('\n') {
                    return said;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        let limit = std::time::Duration::from_secs(30);
        tokio::time::timeout(limit, read).await.unwrap()
    }

    /// The file's frames, each whole, in order and opened with [`KEY`].
    pub(crate) fn frames(&self) -> Vec<(Kind, Vec<u8>)> {
        let bytes = std::fs::read(&self.path).unwrap();
        let file = open::Recording::parse(&bytes).unwrap();
        let opener = file.opener(&KEY).unwrap();
        let frames = file.frames().map(Result::unwrap);
        frames
            .map(|f| (f.kind, opener.open(&f).unwrap().to_vec()))
            .collect()
    }

    /// The chain with each frame, as the file has it.
    pub(crate) fn chains(&self) -> Vec<Chain> {
        let bytes = std::fs::read(&self.path).unwrap();
        let file = open::Recording::parse(&bytes).unwrap();
        file.frames().map(|f| f.unwrap().chain).collect()
    }
}

/// While this lives, a frame that is written hangs, and so does the close.
pub(crate) struct Hangs(Option<(std::sync::mpsc::Sender<()>, JoinHandle<()>)>);

impl Drop for Hangs {
    fn drop(&mut self) {
        let (end, thread) = self.0.take().unwrap();
        drop(end);
        thread.join().unwrap();
    }
}

impl Recording {
    /// See [`Hangs`].
    pub(crate) fn hangs(&self) -> Hangs {
        let (end, ended) = std::sync::mpsc::channel();
        let (holds, held) = std::sync::mpsc::channel();
        let recording = self.clone();
        let thread = std::thread::spawn(move || {
            let _open = recording.0.open.lock().unwrap();
            holds.send(()).unwrap();
            let _ = ended.recv();
        });
        held.recv().unwrap();
        Hangs(Some((end, thread)))
    }
}
