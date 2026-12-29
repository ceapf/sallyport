//! What `sally` itself holds of the keys for recordings: the public half as the text it is in
//! `config.toml`, and a session's key. What is done with them is `sally-keys`' part
//! ([`super::program`]). No command makes a recording yet.

use std::fmt;

use rustix::rand::{GetRandomFlags, getrandom};
use sally_core::config::{is_recording_key, recording_key_fingerprint};
use sally_core::model::hash::Digest;
use sally_core::secrets::Secret;
use zeroize::Zeroizing;

/// The length of a session's key.
pub const SESSION_KEY_BYTES: usize = 32;

/// The public half of the owner's pair, a text in the form of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(String);

impl PublicKey {
    /// `text`, if it has the form of a public key ([`is_recording_key`]).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        is_recording_key(text).then(|| Self(text.to_owned()))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The SHA-256 of the text.
    #[must_use]
    pub fn fingerprint(&self) -> Digest {
        recording_key_fingerprint(&self.0)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The key of one session's recording: 32 random bytes. It cannot be cloned or printed, and is
/// wiped when it is dropped.
#[derive(Debug)]
pub struct SessionKey(Secret<Box<[u8]>>);

impl SessionKey {
    /// A new key, from the system's random bytes.
    ///
    /// # Errors
    /// The system gave none.
    pub fn generate() -> Result<Self, String> {
        let mut key = Zeroizing::new([0; SESSION_KEY_BYTES]);
        // getrandom(2) fills up to 256 bytes in one call once the pool is ready.
        let n = getrandom(&mut key[..], GetRandomFlags::empty())
            .map_err(|e| format!("the system gave no random bytes: {e}"))?;
        if n != SESSION_KEY_BYTES {
            return Err(format!(
                "the system gave {n} of {SESSION_KEY_BYTES} random bytes"
            ));
        }
        Ok(Self::of(&key))
    }

    /// The key that `bytes` are.
    #[must_use]
    pub fn of(bytes: &[u8; SESSION_KEY_BYTES]) -> Self {
        // From the slice straight into the box: no copy on the stack that nothing wipes.
        Self(Secret::new(Box::from(bytes.as_slice())))
    }

    /// The key's bytes, for the pipe to `sally-keys`.
    pub(super) fn expose(&self) -> &[u8] {
        self.0.expose()
    }

    /// Whether `other` is the same key. For a key and its own copy, not for a guess: the time it
    /// takes tells where they differ.
    #[must_use]
    pub fn is(&self, other: &Self) -> bool {
        self.expose() == other.expose()
    }
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
