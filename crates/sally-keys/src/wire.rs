//! What goes over the two pipes, once in each direction. `sally` has its own copy of these few
//! rules (`recording/program.rs`), so that it links nothing of this crate; `tests/setup.rs` runs
//! the two together.
//!
//! This program first writes [`GREETING`]. The request is its fields, each a length (4 bytes, the
//! highest first) and as many bytes, up to the end of the pipe. The answer is one byte, 0 and then
//! fields in the same form, or the reason of a refusal ([`KeyError::code`]) and nothing after it.

use zeroize::Zeroizing;

use crate::keys::KeyError;

/// What this program says before it reads. The number is that of the form below.
pub const GREETING: &[u8] = b"sally-keys 1\n";
/// The most bytes of a request: more than the longest passphrase, key file and locked key that
/// `sally` gives together (`tests/setup.rs`).
pub const MAX_REQUEST: usize = 20 * 1024;
/// The first byte of an answer that is no refusal.
const DONE: u8 = 0;

/// The bytes of a field's length.
const LENGTH: usize = size_of::<u32>();

/// The `N` fields that `request` is made of.
///
/// # Errors
/// [`KeyError::Request`]: another number of them, or bytes that are none.
pub fn fields<const N: usize>(request: &[u8]) -> Result<[&[u8]; N], KeyError> {
    let mut rest = request;
    let mut found = [&[][..]; N];
    for field in &mut found {
        let (length, after) = rest
            .split_first_chunk::<LENGTH>()
            .ok_or(KeyError::Request)?;
        let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
        (*field, rest) = after.split_at_checked(length).ok_or(KeyError::Request)?;
    }
    if rest.is_empty() {
        Ok(found)
    } else {
        Err(KeyError::Request)
    }
}

/// The bytes of the answer that `done` is.
#[must_use]
pub fn answer(done: &Result<Vec<Zeroizing<Vec<u8>>>, KeyError>) -> Zeroizing<Vec<u8>> {
    let fields = match done {
        Ok(fields) => fields,
        Err(e) => return Zeroizing::new(vec![e.code()]),
    };
    // Its whole room at once: a buffer that grows would leave a copy behind.
    let room = fields.iter().map(|f| LENGTH + f.len()).sum::<usize>() + 1;
    let mut answer = Zeroizing::new(Vec::with_capacity(room));
    answer.push(DONE);
    for field in fields {
        // No field is near the bound of a length: a public half, a file or a key.
        let length = u32::try_from(field.len()).unwrap_or(u32::MAX);
        answer.extend_from_slice(&length.to_be_bytes());
        answer.extend_from_slice(field);
    }
    answer
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
