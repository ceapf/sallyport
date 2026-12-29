//! The image contract number: what the bundled images (workspace, harness and inference) promise
//! the launch (the entry's commands, the image layout, the pinned client set). It is kept once, in
//! `images/contract`, bumped by hand when one of those changes and when a security fix changes what
//! goes into an image, so that an image without the fix is refused, where the two numbers are
//! compared (below), until it is rebuilt (`scripts/image-contract.sh` asks for it in CI). The image
//! build reads that file and labels each image `sallyport.contract=<n>`; this crate reads the same
//! file at compile time as [`IMAGE_CONTRACT`], so no second literal exists. `sallyd` compares the
//! two at every launch of a bundled image, and of any other whose digest `images.lock` names, and
//! refuses the launch `image-mismatch` unless they are the same. An image that only a manifest
//! names is not compared, an old bundled one included (#632).
//!
//! The form is strict on both sides: one decimal without a leading zero, `1` to `4294967295`,
//! then one newline and nothing else.

/// The contract number of `images/contract`. A file not in [`parse`]'s form fails the build of
/// this crate.
pub const IMAGE_CONTRACT: u32 = match parse(include_bytes!("../../../images/contract")) {
    Some(n) => n,
    None => panic!("images/contract: want one decimal from 1 to 4294967295 and one newline"),
};

/// Reads the contract file's bytes: `[1-9][0-9]{0,9}`, at most `u32::MAX`, one newline, nothing
/// else. Any other form, zero included, is `None`.
#[must_use]
pub const fn parse(bytes: &[u8]) -> Option<u32> {
    let [digits @ .., b'\n'] = bytes else {
        return None;
    };
    // No leading zero, so zero itself is refused too; an empty number is refused here.
    let [first, ..] = digits else {
        return None;
    };
    if *first == b'0' {
        return None;
    }
    let mut n: u32 = 0;
    let mut rest = digits;
    while let [d, tail @ ..] = rest {
        if !d.is_ascii_digit() {
            return None;
        }
        // Checked: an eleventh digit, or a ten-digit number above u32::MAX, is refused.
        n = match n.checked_mul(10) {
            Some(m) => match m.checked_add((*d - b'0') as u32) {
                Some(s) => s,
                None => return None,
            },
            None => return None,
        };
        rest = tail;
    }
    Some(n)
}

#[cfg(test)]
#[path = "image_contract_tests.rs"]
mod tests;
