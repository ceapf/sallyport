//! What a `sessions.create` brings for the recording of its session's conversation, and why it is
//! refused over that before anything of the session exists.
//!
//! The client draws the session's key and locks it for the owner of the recordings; `sallyd` cannot
//! see from the locked copy whose key it is for. So the client names the public key it locked to,
//! and `sallyd` compares that with the one its own `config.toml` has, read afresh for this create:
//! two programs that read different files, or one file before and after a change, start nothing.
//! That it is the right copy only the owner's private half shows.

use std::path::Path;

use sally_core::config::{Config, ReadConfigError, read_config, recording_key_fingerprint};
use sally_core::manifest::AuditRecord;
use sally_core::model::hash::Digest;
use sally_core::recording::{KEY_BYTES, MAX_LOCKED};
use sally_proto::RecordingParams;
use zeroize::Zeroize as _;

use super::control::Control;
use super::control_methods::{Done, NotAdmitted, SessionSet, blocking};
use crate::approvals::Client;
use crate::recording::{RecordingStart, SessionKey};

/// The recording of an admitted create.
#[derive(Debug)]
pub struct RecordingCall {
    /// The session's key.
    key: SessionKey,
    /// Its locked copy.
    locked: Vec<u8>,
    /// The SHA-256 of the public key that the client says it locked to.
    public: Digest,
}

/// Why a create is refused over its recording.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(super) enum Refused {
    /// The setting without a model of the library.
    #[error("audit.record: only a session with a model of the library can be recorded")]
    NoModel,
    /// The setting without a session's key.
    #[error("audit.record: the create has no key for the recording")]
    NoKey,
    /// A session's key without the setting.
    #[error("the create has a key for a recording, and the manifest's audit.record asks for none")]
    NotAsked,
    /// `config.toml` could not be read.
    #[error("{0}")]
    Config(String),
    /// `config.toml` has no key.
    #[error("{0}: recording.public_key: there is no key: run `sally recording setup`")]
    NotConfigured(String),
    /// The client locked to another key than the configured one. The fingerprints first: the text
    /// is cut at its end.
    #[error("the client locked to the key {client}, and sallyd's is {configured}, from {path}")]
    KeyDiffers {
        /// The client's.
        client: Digest,
        /// The one in `config.toml`.
        configured: Digest,
        /// That file.
        path: String,
    },
}

impl Refused {
    /// The reason in the refusal and its entry.
    const fn reason(&self) -> &'static str {
        match self {
            Self::NoModel => "recording-needs-model",
            Self::NoKey => "recording-needs-key",
            Self::NotAsked => "recording-not-asked",
            Self::Config(_) => "recording-config",
            Self::NotConfigured(_) => "recording-not-configured",
            Self::KeyDiffers { .. } => "recording-key-differs",
        }
    }
}

/// The bytes that `text` writes as pairs of lowercase hex digits.
fn unhex(text: &str) -> Option<impl Iterator<Item = Option<u8>> + '_> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let bytes = pairs
        .iter()
        .map(move |[high, low]| Some(digit(*high)? << 4 | digit(*low)?));
    rest.is_empty().then_some(bytes)
}

/// The key that `text` is, written straight into its own place.
fn key_of(text: &str) -> Option<SessionKey> {
    if text.len() != 2 * KEY_BYTES {
        return None;
    }
    SessionKey::written(|key| {
        for (to, byte) in key.iter_mut().zip(unhex(text)?) {
            *to = byte?;
        }
        Some(())
    })
}

fn locked_of(text: &str) -> Option<Vec<u8>> {
    if !(2..=2 * MAX_LOCKED).contains(&text.len()) {
        return None;
    }
    unhex(text)?.collect()
}

impl RecordingCall {
    /// The call for `p`, whose key's text is wiped.
    ///
    /// # Errors
    /// [`NotAdmitted::InvalidParams`] for a part that is not in its form.
    pub(super) fn admit(mut p: RecordingParams) -> Result<Self, NotAdmitted> {
        let key = key_of(&p.key);
        p.key.zeroize();
        let call = key.zip(locked_of(&p.locked)).and_then(|(key, locked)| {
            Some(Self {
                key,
                locked,
                public: Digest::parse(&p.public_key_sha256).ok()?,
            })
        });
        call.ok_or(NotAdmitted::InvalidParams)
    }

    /// What `sessions.create`'s refusals and its start go on with, once `config.toml` at `path` was
    /// read as `config`.
    fn matched(
        self,
        config: Result<Config, ReadConfigError>,
        path: &Path,
    ) -> Result<RecordingStart, Refused> {
        let config = config.map_err(|e| Refused::Config(e.to_string()))?;
        let path = path.display().to_string();
        let Some(key) = config.recording.public_key else {
            return Err(Refused::NotConfigured(path));
        };
        let configured = recording_key_fingerprint(&key);
        if configured != self.public {
            return Err(Refused::KeyDiffers {
                client: self.public,
                configured,
                path,
            });
        }
        Ok(RecordingStart {
            key: self.key,
            locked: self.locked,
            configured,
        })
    }
}

/// Whether a create whose manifest says `record` and that brings `call` is to be recorded: the
/// setting and the key come together, and only with a model of the library (`library`).
fn asked(
    record: AuditRecord,
    call: Option<RecordingCall>,
    library: bool,
) -> Result<Option<RecordingCall>, Refused> {
    match (record, call) {
        (AuditRecord::None, None) => Ok(None),
        (AuditRecord::None, Some(_)) => Err(Refused::NotAsked),
        (AuditRecord::Conversation, _) if !library => Err(Refused::NoModel),
        (AuditRecord::Conversation, None) => Err(Refused::NoKey),
        (AuditRecord::Conversation, Some(call)) => Ok(Some(call)),
    }
}

impl<S: SessionSet> Control<S> {
    /// What the recording of a create takes from it, if its manifest, which says `record`, asks for
    /// one; else the create's refusal, recorded. `config.toml` is read here, once, for a create
    /// that is to be recorded and for no other.
    pub(super) async fn recording_of(
        &self,
        record: AuditRecord,
        call: Option<RecordingCall>,
        library: bool,
        client: Client,
    ) -> Result<Option<RecordingStart>, Done> {
        let start = match asked(record, call, library) {
            Ok(None) => return Ok(None),
            Ok(Some(call)) => {
                let path = std::sync::Arc::clone(&self.p.config);
                let matched = blocking(move || call.matched(read_config(&path), &path)).await;
                matched.ok_or(Done::Close)?
            }
            Err(refused) => Err(refused),
        };
        match start {
            Ok(start) => Ok(Some(start)),
            Err(refused) => {
                let (reason, detail) = (refused.reason(), refused.to_string());
                Err(self.refuse_create(reason, &detail, client).await)
            }
        }
    }
}

#[cfg(test)]
#[path = "control_recording_tests.rs"]
mod tests;
