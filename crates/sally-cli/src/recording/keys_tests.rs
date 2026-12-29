#![allow(clippy::unwrap_used)]

use super::*;

/// Each key is new, and `is` tells two apart.
#[test]
fn no_two_session_keys_are_the_same() {
    let (a, b) = (
        SessionKey::generate().unwrap(),
        SessionKey::generate().unwrap(),
    );
    assert_eq!((a.expose().len(), b.expose().len()), (32, 32));
    assert!(a.is(&a) && !a.is(&b) && !b.is(&a));
    let zeros = |k: &SessionKey| k.expose().iter().filter(|b| **b == 0).count();
    assert!(zeros(&a) < 16 && zeros(&b) < 16);
}

#[test]
fn a_session_key_cannot_be_read_in_debug_output() {
    let key = SessionKey::of(&[0x41; 32]);
    assert_eq!(key.expose(), [0x41; 32]);
    assert_eq!(format!("{key:?}"), "SessionKey(Secret(<redacted>))");
}

/// It cannot be cloned: the first method would be taken if it could.
#[test]
#[allow(clippy::needless_borrow)] // The control is the same expression as what it is one for.
fn a_session_key_cannot_be_cloned() {
    struct Of<T>(std::marker::PhantomData<T>);
    trait Not {
        fn cloned(&self) -> bool {
            false
        }
    }
    impl<T> Not for &Of<T> {}
    impl<T: Clone> Of<T> {
        fn cloned(&self) -> bool {
            true
        }
    }
    assert!(!(&Of::<SessionKey>(std::marker::PhantomData)).cloned());
    // Control: a type that can be.
    assert!((&Of::<PublicKey>(std::marker::PhantomData)).cloned());
}

/// A public key is its text, and its fingerprint is the SHA-256 of that.
#[test]
fn a_public_key_is_a_text_in_its_form() {
    let text = "age1pq1qpzry9x8gf2tvdw0";
    let key = PublicKey::parse(text).unwrap();
    assert_eq!((key.as_str(), key.to_string().as_str()), (text, text));
    assert_eq!(key.fingerprint(), crate::consent::digest(text));
    for bad in ["", "age1pq1", "age1qpzry9", "age1pq1qpzry9\n"] {
        assert_eq!(PublicKey::parse(bad), None, "{bad:?}");
    }
}
