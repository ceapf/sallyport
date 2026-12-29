//! `sally`'s part of a recorded session: what its create brings for a manifest that asks for a
//! recording.
//!
//! The public key is read from `config.toml` once, before the launch is asked about. The session's
//! key is locked to that value, and that value's fingerprint is what the create names: a file
//! changed in between starts nothing, because `sallyd` compares the name with its own reading.

use std::fmt::Write as _;
use std::path::Path;

use sally_core::config::{RECORDING_KEY_FIELD, read_config};
use sally_core::manifest::{AuditRecord, Manifest};
use sally_proto::RecordingParams;

use super::keys::{PublicKey, SessionKey};
use super::program::{Program, ProgramError};

/// Finds `sally-keys` ([`Program::beside_sally`]); asked only for a manifest that records.
pub type FindProgram<'a> = &'a dyn Fn() -> Result<Program, ProgramError>;

/// What locks the key of a session that is to be recorded.
#[derive(Debug)]
pub(crate) struct Locks {
    public: PublicKey,
    program: Program,
}

/// What `manifest` needs to be started: `None` when it asks for no recording. `config` is
/// `config.toml`.
///
/// # Errors
/// There is no key, or no program that locks: the message for the user.
pub(crate) fn locks_for(
    manifest: &Manifest,
    config: &Path,
    find: FindProgram<'_>,
) -> Result<Option<Locks>, String> {
    if manifest.audit.record == AuditRecord::None {
        return Ok(None);
    }
    let read = read_config(config).map_err(|e| e.to_string())?;
    let public = read.recording.public_key.as_deref();
    let Some(public) = public.and_then(PublicKey::parse) else {
        return Err(format!(
            "the manifest's audit.record asks for a recording, and {} has no \
             {RECORDING_KEY_FIELD}: make the key with `sally recording setup FILE` first",
            config.display()
        ));
    };
    let program = find().map_err(|e| e.to_string())?;
    program.checked().map_err(|e| e.to_string())?;
    Ok(Some(Locks { public, program }))
}

impl Locks {
    /// The `recording` of a create: a new key for this one session, its copy locked to the public
    /// key, and that key's fingerprint.
    ///
    /// # Errors
    /// The system gave no key, or the program did not lock it: the message for the user.
    pub(crate) fn member(&self) -> Result<RecordingParams, String> {
        let key = SessionKey::generate()?;
        let locked = self
            .program
            .lock(&self.public, &key)
            .map_err(|e| e.to_string())?;
        Ok(RecordingParams {
            key: hex(key.expose()),
            locked: hex(&locked),
            public_key_sha256: self.public.fingerprint().as_hex().to_owned(),
        })
    }
}

/// Lowercase hex, in a text that never grows: no copy of a key is left behind by that.
fn hex(bytes: &[u8]) -> String {
    let text = String::with_capacity(bytes.len().saturating_mul(2));
    bytes.iter().fold(text, |mut text, b| {
        let _ = write!(text, "{b:02x}");
        text
    })
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
