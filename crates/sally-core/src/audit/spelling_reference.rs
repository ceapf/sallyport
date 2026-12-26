//! What the search in `spelling.rs` is held to: every reading of a text, from every place, tried one
//! by one. Slow and plain. For the unit tests and the fuzz targets, which include this file; it
//! calls nothing of the code under test and takes only [`Family`]'s name from it.

use super::Family;

/// The ways to read the end of `tail`: how many bytes, and as which byte. Written from RFC 8259
/// §7, RFC 3986 §2.1 and the form encoding's `+`.
pub fn readings(family: Family, tail: &[u8]) -> Vec<(usize, u8)> {
    let hex = |d: &[u8]| {
        let text = std::str::from_utf8(d).ok()?;
        let digits = text.bytes().all(|b| b.is_ascii_hexdigit());
        digits.then(|| u32::from_str_radix(text, 16).unwrap())
    };
    let n = tail.len();
    let Some(&last) = tail.last() else {
        return vec![];
    };
    let mut out = vec![(1, last)];
    match family {
        Family::Percent => {
            if last == b'+' {
                out.push((1, b' '));
            }
            if n >= 3 && tail[n - 3] == b'%' {
                out.extend(hex(&tail[n - 2..]).map(|v| (3, u8::try_from(v).unwrap())));
            }
        }
        Family::Json => {
            if n >= 2 && tail[n - 2] == b'\\' {
                let short = b"\"\\/bfnrt".iter().position(|b| *b == last);
                out.extend(short.map(|i| (2, b"\"\\/\x08\x0c\n\r\t"[i])));
            }
            if n >= 6 && tail[n - 6..].starts_with(b"\\u") {
                let v = hex(&tail[n - 4..]).filter(|v| *v < 0x80);
                out.extend(v.map(|v| (6, u8::try_from(v).unwrap())));
            }
        }
    }
    out
}

/// Whether each byte of `text` is covered by an occurrence of `secret` in one of `family`'s
/// spellings, and the most lengths of a beginning of `secret`, short of the whole, that end at
/// one place.
pub fn reference(family: Family, secret: &[u8], text: &[u8]) -> (Vec<bool>, usize) {
    let steps: Vec<_> = (0..=text.len())
        .map(|e| readings(family, &text[e.saturating_sub(6)..e]))
        .collect();
    let mut covered = vec![false; text.len()];
    let mut partial = vec![vec![false; secret.len()]; text.len() + 1];
    if secret.is_empty() {
        return (covered, 0);
    }
    for start in 0..text.len() {
        let mut ends = vec![start];
        for (i, c) in secret.iter().enumerate() {
            let mut next = vec![];
            for p in ends {
                for e in p + 1..=(p + 6).min(text.len()) {
                    if steps[e].contains(&(e - p, *c)) && !next.contains(&e) {
                        next.push(e);
                        partial[e][i] = i + 1 < secret.len();
                    }
                }
            }
            ends = next;
        }
        for e in ends {
            covered[start..e].fill(true);
        }
    }
    let count = |p: &Vec<bool>| p.iter().filter(|x| **x).count();
    (covered, partial.iter().map(count).max().unwrap_or(0))
}

/// Whether no byte of `secret` can stand in an escape of `family`: then the text of an escape never
/// matches beside what it stands for, and no search may refuse a text for this secret.
pub fn plain(family: Family, secret: &[u8]) -> bool {
    let escapes: &[u8] = match family {
        Family::Percent => b"%+ ",
        Family::Json => b"\\\"/bfnrtu",
    };
    !secret
        .iter()
        .any(|b| b.is_ascii_hexdigit() || escapes.contains(b))
}

/// Writes `bytes` to `out`, two bits of `how` choosing each byte's spelling (the same bits again
/// after sixteen bytes).
pub fn spell(family: Family, bytes: &[u8], how: u32, out: &mut Vec<u8>) {
    for (i, b) in bytes.iter().enumerate() {
        let text = match (family, how >> (2 * (i % 16)) & 3) {
            (Family::Percent, 1) if *b == b' ' => "+".to_owned(),
            (Family::Percent, 1 | 2) => format!("%{b:02x}"),
            (Family::Percent, 3) => format!("%{b:02X}"),
            (Family::Json, 1) if b"\"\\/".contains(b) => format!("\\{}", char::from(*b)),
            (Family::Json, 1 | 2) => format!("\\u{b:04x}"),
            (Family::Json, 3) => format!("\\u{b:04X}"),
            _ => {
                out.push(*b);
                continue;
            }
        };
        out.extend(text.bytes());
    }
}
