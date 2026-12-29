//! The owner's key pair, in the `age` library's own default kind, and what it locks. The public
//! half is in `config.toml`, the private half in a file that a passphrase locks. Each session is to
//! have a key of its own, locked to the public half.
//!
//! What holds a private half, a passphrase or a session's key is wiped when it is dropped, as far
//! as the library wipes its own, and none of it is printed.

use std::fmt;
use std::io::Read;
use std::iter;

use age::secrecy::{ExposeSecret, SecretString};
use age::{DecryptError, Decryptor, Identity, pq, scrypt};
use zeroize::Zeroizing;

/// The work that one try of a passphrase costs, as a power of two: 256 MiB of memory and about a
/// second. Fixed, not measured, so that a busy computer does not make a weaker file. No file that
/// asks for more is opened.
pub const WORK: u8 = 18;
/// The length of a session's key.
pub const SESSION_KEY_BYTES: usize = 32;

/// Why a step gave nothing. No text of a file or a key is in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The request is not in the form that the step takes.
    #[error("the request is not in its form")]
    Request,
    /// The passphrase is another one, or the part of the file that it opens was changed.
    #[error("the passphrase does not open the file")]
    Passphrase,
    /// The private half's file is cut, changed, or not one of this kind.
    #[error("the file is no private key for recordings, or not a whole one")]
    File,
    /// The locked session's key is cut, changed, or for another pair.
    #[error("the locked key does not open with this private key")]
    Locked,
    /// The text is no public key of this kind.
    #[error("it is no public key for recordings")]
    Public,
    /// The library could not lock it.
    #[error("it could not be locked")]
    Lock,
}

impl KeyError {
    /// The first byte of the answer, and all of it. Never 0, which is no refusal.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::Passphrase => 2,
            Self::File => 3,
            Self::Locked => 4,
            Self::Public => 5,
            Self::Lock => 6,
        }
    }
}

/// The public half of the owner's pair. What is locked to it opens with the private half alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicHalf(pq::Recipient);

impl PublicHalf {
    /// The key that `config.toml` holds as `text`.
    ///
    /// # Errors
    /// [`KeyError::Public`].
    pub fn parse(text: &str) -> Result<Self, KeyError> {
        text.parse().map(Self).map_err(|_| KeyError::Public)
    }

    /// The session's `key` locked to it. Two of the same key differ.
    ///
    /// # Errors
    /// [`KeyError::Request`]: `key` is not [`SESSION_KEY_BYTES`] long. [`KeyError::Lock`].
    pub fn lock(&self, key: &[u8]) -> Result<Vec<u8>, KeyError> {
        if key.len() != SESSION_KEY_BYTES {
            return Err(KeyError::Request);
        }
        lock(&self.0, key)
    }
}

impl fmt::Display for PublicHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The private half of the owner's pair.
pub struct PrivateHalf(pq::Identity);

impl fmt::Debug for PrivateHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateHalf(<redacted>)")
    }
}

impl PrivateHalf {
    /// A new pair's private half.
    #[must_use]
    pub fn generate() -> Self {
        Self(pq::Identity::generate())
    }

    /// Its public half.
    #[must_use]
    pub fn public(&self) -> PublicHalf {
        PublicHalf(self.0.to_public())
    }

    /// The bytes of its file: an `age` file that `passphrase` opens at the cost of `work`, holding
    /// an `age` identity file with this one key in it.
    ///
    /// # Errors
    /// [`KeyError::Lock`].
    pub fn lock(&self, passphrase: &str, work: u8) -> Result<Vec<u8>, KeyError> {
        let mut to = scrypt::Recipient::new(SecretString::from(passphrase));
        to.set_work_factor(work);
        let key = self.0.to_string();
        let public = self.public();
        let text = Zeroizing::new(format!("# public key: {public}\n{}\n", key.expose_secret()));
        lock(&to, text.as_bytes())
    }

    /// The private half in `bytes`, a file's, as [`PrivateHalf::lock`] made it.
    ///
    /// # Errors
    /// [`KeyError::Passphrase`], [`KeyError::File`].
    pub fn open(bytes: &[u8], passphrase: &str) -> Result<Self, KeyError> {
        let mut with = scrypt::Identity::new(SecretString::from(passphrase));
        with.set_max_work_factor(WORK);
        let text = open(bytes, &with).map_err(|e| match e {
            DecryptError::DecryptionFailed => KeyError::Passphrase,
            _ => KeyError::File,
        })?;
        let text = std::str::from_utf8(&text).map_err(|_| KeyError::File)?;
        let mut keys = text
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        let (Some(key), None) = (keys.next(), keys.next()) else {
            return Err(KeyError::File);
        };
        key.parse().map(Self).map_err(|_| KeyError::File)
    }

    /// The session's key in `locked`, as [`PublicHalf::lock`] made it for this pair.
    ///
    /// # Errors
    /// [`KeyError::Locked`].
    pub fn unlock(&self, locked: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let key = open(locked, &self.0).map_err(|_| KeyError::Locked)?;
        if key.len() == SESSION_KEY_BYTES {
            Ok(key)
        } else {
            Err(KeyError::Locked)
        }
    }
}

/// `plain` locked to `to`.
fn lock(to: &impl age::Recipient, plain: &[u8]) -> Result<Vec<u8>, KeyError> {
    age::encrypt(to, plain).map_err(|_| KeyError::Lock)
}

/// What `with` opens in `locked`, all of it.
fn open(locked: &[u8], with: &dyn Identity) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
    let mut reader = Decryptor::new_buffered(locked)?.decrypt(iter::once(with))?;
    // It is shorter than what locks it, so the buffer never grows and leaves no copy behind.
    let mut plain = Zeroizing::new(Vec::with_capacity(locked.len()));
    reader.read_to_end(&mut plain)?;
    Ok(plain)
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
