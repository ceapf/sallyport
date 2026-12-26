//! Fuzz target: the intercepted tunnel's response redaction (Task 9a-3; maintainer decision 7
//! read literally).
//!
//! The input gives a secret (mapped onto the store's value rules: printable ASCII, no space at
//! either end), a split pattern and a body; the body gets the secret's forms, and the secret in
//! spellings of its bytes, spliced in at input-chosen places. Invariants: never panics; a session
//! whose forms hold every filler candidate is refused, and only then; the output has the input's
//! length and is the same for the split and for one piece, and so are the counts; a byte no
//! occurrence covers (computed here, independently, for the value in every spelling) is the
//! upstream's own and a covered one is the filler, so the client learns nothing of a covered byte
//! but its run's length; no form and no spelling of the value occurs in the output (literal); the
//! counts equal the covered bytes; a body is refused only where more beginnings of the value end at
//! one place than the search keeps, for every split alike, and what went out before is redacted all
//! the same; header redaction of the same bytes as a value never panics, keeps that length, and
//! leaves no form either.
#![no_main]
#![forbid(unsafe_code)]

use std::sync::Arc;

use hyper::http::header::{HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;
use sally_core::audit::SessionForms;
use sally_core::audit::spelling::{FAMILIES, Family, KEPT};
use sally_core::secrets::Secret;
use sallyd::egress::redact::{FILLERS, Redaction, RedactionError, headers};

#[path = "../../crates/sally-core/src/audit/spelling_reference.rs"]
mod slow;

/// The store's value rules: printable ASCII, no leading or trailing space.
fn secret_from(bytes: &[u8]) -> String {
    let all: String = bytes
        .iter()
        .map(|b| match b {
            0xf0.. => ' ',
            _ => char::from(0x21 + b % 94),
        })
        .collect();
    let mut s = all.trim().to_owned();
    if s.is_empty() {
        s.push('x');
    }
    s
}

/// Every position some occurrence covers, of `value` in any spelling or of a pattern as it is, and
/// the most beginnings of `value` that end at one place.
fn covered(hay: &[u8], value: &[u8], patterns: &[&[u8]]) -> (Vec<bool>, usize) {
    let mut mask = vec![false; hay.len()];
    for p in patterns.iter().filter(|p| !p.is_empty()) {
        for (start, w) in hay.windows(p.len()).enumerate() {
            if w == *p {
                mask[start..start + p.len()].iter_mut().for_each(|m| *m = true);
            }
        }
    }
    let mut most = 0;
    for family in FAMILIES {
        let (spelled, partial) = slow::reference(family, value, hay);
        mask.iter_mut().zip(spelled).for_each(|(m, s)| *m |= s);
        most = most.max(partial);
    }
    (mask, most)
}

fuzz_target!(|data: &[u8]| {
    let Some((&len, rest)) = data.split_first() else {
        return;
    };
    let Some((&seed, rest)) = rest.split_first() else {
        return;
    };
    let n = usize::from(len % 48) + 1;
    let (secret_bytes, rest) = rest.split_at(n.min(rest.len()));
    let secret = secret_from(secret_bytes);
    let value = Secret::new(secret.clone());
    let rendered = format!("Bearer {secret}");
    let session = SessionForms::build([("FUZZ", &value, vec![Secret::new(rendered.clone())])]);
    let mut all: Vec<Vec<u8>> = session
        .secrets()
        .flat_map(|(_, forms)| forms.iter().map(|f| f.expose().as_bytes().to_vec()))
        .collect();
    all.retain(|f| !f.is_empty());
    let r = match Redaction::of(session) {
        Ok(r) => Arc::new(r),
        Err(RedactionError::NoFiller) => {
            assert!(FILLERS.iter().all(|c| all.iter().any(|f| f.contains(c))));
            return;
        }
        Err(e) => panic!("{e}"),
    };
    let filler = r.filler();
    assert!(all.iter().all(|f| !f.contains(&filler)), "the filler is in a form");
    let first_free = FILLERS.iter().find(|c| all.iter().all(|f| !f.contains(c)));
    assert_eq!(first_free, Some(&filler), "not the first free candidate");

    // The body: the rest of the input with forms and spellings spliced in where its bytes say.
    let mut body = Vec::with_capacity(rest.len() * 2);
    for (i, chunk) in rest.chunks(16).enumerate() {
        body.extend_from_slice(chunk);
        let how = chunk.iter().fold(0u32, |h, b| h.rotate_left(5) ^ u32::from(*b));
        match chunk.first() {
            Some(pick) if pick % 5 == 0 => {
                body.extend_from_slice(&all[(usize::from(*pick) + i) % all.len()]);
            }
            Some(pick) if pick % 5 == 1 => {
                slow::spell(Family::Json, secret.as_bytes(), how, &mut body);
            }
            Some(pick) if pick % 5 == 2 => {
                slow::spell(Family::Percent, secret.as_bytes(), how, &mut body);
            }
            _ => {}
        }
    }

    let patterns: Vec<&[u8]> = all.iter().map(Vec::as_slice).collect();
    let (mask, most) = covered(&body, secret.as_bytes(), &patterns);
    let want: Vec<u8> = body
        .iter()
        .zip(&mask)
        .map(|(b, m)| if *m { filler } else { *b })
        .collect();
    let clean = |out: &[u8]| !covered(out, secret.as_bytes(), &patterns).0.contains(&true);

    // Any split gives the same bytes and the same counts, or the same refusal.
    let whole = r.scan(&body);
    let mut s = r.stream();
    let mut out = Vec::with_capacity(body.len());
    let mut at = 0usize;
    let mut k = usize::from(seed) | 1;
    let mut refused = false;
    while at < body.len() && !refused {
        let step = (k % 23).min(body.len() - at);
        match s.push(&body[at..at + step]) {
            Ok(more) => out.extend(more),
            Err(_) => refused = true,
        }
        at += step;
        k = k.wrapping_mul(31).wrapping_add(7);
    }
    out.extend(s.finish());
    assert_eq!(refused, whole.is_err(), "the split decides a refusal");
    assert_eq!(out, want[..out.len()], "not what the occurrences cover");
    assert!(clean(&out), "a form survived");
    match whole {
        Err(_) => {
            assert!(most > KEPT, "refused with {most} beginnings at one place");
            let plain = FAMILIES.iter().all(|f| slow::plain(*f, secret.as_bytes()));
            assert!(!plain, "refused for a value without an escape's characters");
            assert!(out.len() < body.len(), "a refused body went out whole");
        }
        Ok(whole) => {
            assert_eq!(out, whole.bytes);
            assert_eq!(out.len(), body.len());
            assert_eq!(s.tally(), &whole.tally);
            let n_covered = mask.iter().filter(|m| **m).count() as u64;
            assert_eq!(whole.tally.total(), n_covered);
            let named = r.named(&whole.tally);
            assert_eq!(named.is_empty(), n_covered == 0);
            assert!(named.iter().all(|(n, c)| n == "FUZZ" && *c == n_covered));
        }
    }

    // The same bytes as a header value.
    if let Ok(v) = HeaderValue::from_bytes(&body) {
        let mut h = HeaderMap::new();
        h.insert("x-echo", v);
        if let Ok((red, _)) = headers(&r, &h) {
            let got = red.get("x-echo").map(HeaderValue::as_bytes).unwrap_or_default();
            assert_eq!(got.len(), body.len());
            assert!(clean(got), "a form survived in a header");
        }
    }
});
