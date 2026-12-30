#![allow(clippy::unwrap_used)]

use super::*;

const PASS: &str = "correct horse battery staple";
/// The least work the library takes, so that a test tries many files.
const LIGHT: u8 = 1;
/// What `sally` takes as a private half's file, and as a locked session's key.
const MAX_FILE_BYTES: usize = sally_cli::recording::program::MAX_FILE_BYTES;
const MAX_LOCKED_BYTES: usize = sally_cli::recording::program::MAX_LOCKED_BYTES;

/// The text of `key` as the library writes it.
fn text(key: &PrivateHalf) -> String {
    key.0.to_string().expose_secret().to_owned()
}

#[test]
fn a_locked_private_half_opens_with_its_passphrase_alone() {
    let key = PrivateHalf::generate();
    let file = key.lock(PASS, LIGHT).unwrap();
    let back = PrivateHalf::open(&file, PASS).unwrap();
    assert_eq!(back.public(), key.public());
    assert_eq!(text(&back), text(&key));
    for wrong in [
        "",
        "correct horse battery stapl",
        "Correct horse battery staple",
    ] {
        let e = PrivateHalf::open(&file, wrong).unwrap_err();
        assert_eq!(e, KeyError::Passphrase, "{wrong:?}");
    }
}

/// The file is one that the library's own tools open, and nothing of the key can be read in it.
#[test]
fn the_file_is_an_age_file_that_shows_nothing_of_the_key() {
    let key = PrivateHalf::generate();
    let file = key.lock(PASS, LIGHT).unwrap();
    assert!(file.starts_with(b"age-encryption.org/v1\n-> scrypt "));
    let held = text(&key);
    let (_, digits) = held.rsplit_once("-1").unwrap();
    for part in [digits, &digits[..12], "SECRET", PASS] {
        let found = file.windows(part.len()).any(|w| w == part.as_bytes());
        assert!(!found, "{part}");
    }
    assert!(file.len() < MAX_FILE_BYTES, "{}", file.len());
    let mut identity = scrypt::Identity::new(SecretString::from(PASS));
    identity.set_max_work_factor(LIGHT);
    let plain = String::from_utf8(age::decrypt(&identity, &file).unwrap()).unwrap();
    let public = key.public();
    assert_eq!(plain, format!("# public key: {public}\n{held}\n"));
    // Two files of one key differ.
    assert_ne!(key.lock(PASS, LIGHT).unwrap(), file);
}

/// Cut, or one bit changed: never opened. At every byte of its head, and along the rest.
#[test]
fn a_cut_or_changed_file_is_not_opened() {
    let key = PrivateHalf::generate();
    let file = key.lock(PASS, LIGHT).unwrap();
    let head = file.windows(4).position(|w| w == b"--- ").unwrap() + 64;
    let rest = (head..file.len()).step_by(61);
    for n in (0..head).chain(rest).chain([file.len() - 1]) {
        let e = PrivateHalf::open(&file[..n], PASS).unwrap_err();
        assert_eq!(e, KeyError::File, "cut to {n}");
        let mut changed = file.clone();
        changed[n] ^= 1;
        let e = PrivateHalf::open(&changed, PASS).unwrap_err();
        let known = [KeyError::File, KeyError::Passphrase].contains(&e);
        assert!(known, "byte {n}: {e}");
    }
    let longer = [&file[..], b"x"].concat();
    assert_eq!(
        PrivateHalf::open(&longer, PASS).unwrap_err(),
        KeyError::File
    );
}

/// A file that the passphrase opens and that does not hold exactly one key; and one that asks for
/// more work than is ever done here is refused before the work.
#[test]
fn a_file_of_another_kind_is_not_opened() {
    let lock = |plain: &[u8], work: u8| {
        let mut to = scrypt::Recipient::new(SecretString::from(PASS));
        to.set_work_factor(work);
        age::encrypt(&to, plain).unwrap()
    };
    let key = text(&PrivateHalf::generate());
    let one = format!("# a note\n\n{key}\n");
    // Control: notes and empty lines are passed over.
    assert!(PrivateHalf::open(&lock(one.as_bytes(), LIGHT), PASS).is_ok());
    for plain in [
        "".as_bytes(),
        b"# a note\n",
        b"\xff\xfe\n",
        format!("{key}\n{key}\n").as_bytes(),
        format!("{key}x\n").as_bytes(),
        key.to_lowercase().as_bytes(),
    ] {
        let e = PrivateHalf::open(&lock(plain, LIGHT), PASS).unwrap_err();
        assert_eq!(e, KeyError::File, "{plain:?}");
    }
    let to_a_key = age::encrypt(&pq::Identity::generate().to_public(), one.as_bytes()).unwrap();
    assert_eq!(
        PrivateHalf::open(&to_a_key, PASS).unwrap_err(),
        KeyError::File
    );
    let light = lock(one.as_bytes(), LIGHT);
    let line_end = light.iter().skip(22).position(|b| *b == b'\n').unwrap() + 22;
    let more = (WORK + 1).to_string();
    let heavy = [&light[..line_end - 1], more.as_bytes(), &light[line_end..]].concat();
    let start = std::time::Instant::now();
    assert_eq!(PrivateHalf::open(&heavy, PASS).unwrap_err(), KeyError::File);
    // At the bound the work is done, and the changed number is what does not open.
    let bound = WORK.to_string();
    let at_bound = [&light[..line_end - 1], bound.as_bytes(), &light[line_end..]].concat();
    let refused = start.elapsed();
    assert_eq!(
        PrivateHalf::open(&at_bound, PASS).unwrap_err(),
        KeyError::Passphrase
    );
    assert!(refused < start.elapsed() - refused, "{refused:?}");
}

#[test]
fn a_session_key_opens_with_the_owners_private_half_alone() {
    let owner = PrivateHalf::generate();
    let key = [0x5a; SESSION_KEY_BYTES];
    let locked = owner.public().lock(&key).unwrap();
    assert!(!locked.windows(8).any(|w| w == &key[..8]));
    assert!(locked.len() < MAX_LOCKED_BYTES, "{}", locked.len());
    assert_eq!(owner.unlock(&locked).unwrap()[..], key);
    assert_ne!(owner.public().lock(&key).unwrap(), locked);
    let other = PrivateHalf::generate();
    assert_eq!(other.unlock(&locked).unwrap_err(), KeyError::Locked);
}

/// A cut or changed locked key, and a locked text of another length, give no key; and only a key
/// is locked.
#[test]
fn a_locked_session_key_is_whole_or_nothing() {
    let owner = PrivateHalf::generate();
    let locked = owner.public().lock(&[7; 32]).unwrap();
    for n in (0..locked.len()).step_by(97).chain([locked.len() - 1]) {
        assert_eq!(owner.unlock(&locked[..n]).unwrap_err(), KeyError::Locked);
        let mut changed = locked.clone();
        changed[n] ^= 1;
        assert_eq!(owner.unlock(&changed).unwrap_err(), KeyError::Locked);
    }
    for len in [0, 31, 33, 4096] {
        let public = owner.public();
        assert_eq!(public.lock(&vec![7; len]), Err(KeyError::Request), "{len}");
        let other = age::encrypt(&public.0, &vec![7; len]).unwrap();
        let e = owner.unlock(&other).unwrap_err();
        assert_eq!(e, KeyError::Locked, "{len}");
    }
}

#[test]
fn a_private_half_cannot_be_read_in_debug_output() {
    let key = PrivateHalf::generate();
    assert_eq!(format!("{key:?}"), "PrivateHalf(<redacted>)");
}

/// It cannot be cloned: the first method would be taken if it could.
#[test]
#[allow(clippy::needless_borrow)] // The control is the same expression as what it is one for.
fn a_private_half_cannot_be_cloned() {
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
    assert!(!(&Of::<PrivateHalf>(std::marker::PhantomData)).cloned());
    // Control: a type that can be.
    assert!((&Of::<PublicHalf>(std::marker::PhantomData)).cloned());
}

/// The public half is read back from its text, and that text has the form that `config.toml` takes.
#[test]
fn a_public_half_is_its_text() {
    let public = PrivateHalf::generate().public();
    let text = public.to_string();
    assert_eq!(PublicHalf::parse(&text).unwrap(), public);
    assert!(sally_core::config::is_recording_key(&text), "{text}");
    for bad in ["", "age1pq1qpzry9x8gf2tvdw0", &text[..text.len() - 1]] {
        assert_eq!(PublicHalf::parse(bad), Err(KeyError::Public));
    }
}

#[test]
fn each_error_says_what_is_wrong() {
    for (e, said) in [
        (KeyError::Request, "the request is not in its form"),
        (KeyError::Passphrase, "the passphrase does not open"),
        (KeyError::File, "the file is no private key"),
        (KeyError::Locked, "the locked key does not open"),
        (KeyError::Public, "it is no public key"),
        (KeyError::Lock, "it could not be locked"),
    ] {
        assert!(e.to_string().starts_with(said), "{e}");
    }
}
