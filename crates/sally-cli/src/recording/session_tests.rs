#![allow(clippy::unwrap_used)]

use super::super::tests::Scratch;
use super::*;
use crate::local::{Files, validated_text};
use crate::testkit::STAND_IN_KEY;

const PLAIN: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
const RECORDED: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n\
                        audit:\n  record: conversation\n";
/// Another text in the form of a public key.
const OTHER_KEY: &str = "age1pq1zzz";

/// What the manifest `text` needs, with the configuration and the program in `s`.
fn locks(text: &str, s: &Scratch) -> Result<Option<Locks>, String> {
    let files = Files {
        store: Path::new("/nonexistent/secrets.toml"),
        config: Path::new("/nonexistent/config.toml"),
    };
    let (read, _) = validated_text(text, files, &mut Vec::new()).unwrap();
    let find = || Ok(s.program());
    locks_for(read.manifest.manifest(), &s.config(), &find)
}

/// Without the setting nothing is looked for: no key, no program.
#[test]
fn a_session_that_is_not_recorded_needs_nothing() {
    let files = Files {
        store: Path::new("/nonexistent/secrets.toml"),
        config: Path::new("/nonexistent/config.toml"),
    };
    let (read, _) = validated_text(PLAIN, files, &mut Vec::new()).unwrap();
    let find = || -> Result<Program, ProgramError> { panic!("asked for the program") };
    let none = locks_for(read.manifest.manifest(), Path::new("/nonexistent"), &find);
    assert!(none.unwrap().is_none());
}

/// The create brings the key, what the program made of it and of the public key, and that public
/// key's fingerprint; and a key of its own each time.
#[test]
fn a_create_brings_a_key_locked_to_the_configured_one() {
    let s = Scratch::new("member");
    s.configure(STAND_IN_KEY);
    let locks = locks(RECORDED, &s).unwrap().unwrap();
    assert_eq!(s.steps(), "", "nothing is started before it is needed");
    let one = locks.member().unwrap();
    assert_eq!(one.key.len(), 64);
    // The stand-in locks a key to itself: it was given this one, for the configured public key.
    assert_eq!(one.locked, one.key);
    let given = s.given("lock");
    let public = given.windows(STAND_IN_KEY.len());
    assert!(public.into_iter().any(|w| w == STAND_IN_KEY.as_bytes()));
    let fingerprint = PublicKey::parse(STAND_IN_KEY).unwrap().fingerprint();
    assert_eq!(one.public_key_sha256, fingerprint.as_hex());
    assert_ne!(locks.member().unwrap().key, one.key);
}

/// The file is read once: a key that replaces the first one before the create is neither locked to
/// nor named, so `sallyd`, which reads the new one, refuses the create.
#[test]
fn a_key_changed_after_it_was_read_is_not_mixed_with_the_first() {
    let s = Scratch::new("changed");
    s.configure(STAND_IN_KEY);
    let locks = locks(RECORDED, &s).unwrap().unwrap();
    s.configure(OTHER_KEY);
    let member = locks.member().unwrap();
    let first = PublicKey::parse(STAND_IN_KEY).unwrap().fingerprint();
    assert_eq!(member.public_key_sha256, first.as_hex());
    let given = s.given("lock");
    assert!(
        given
            .windows(OTHER_KEY.len())
            .all(|w| w != OTHER_KEY.as_bytes())
    );
}

/// Without a key, with a configuration that is refused, or without the program there is no create,
/// and the user is told what to do.
#[test]
fn what_is_missing_is_named() {
    let s = Scratch::new("missing");
    let e = locks(RECORDED, &s).unwrap_err();
    assert!(
        e.contains("recording.public_key") && e.contains("sally recording setup"),
        "{e}"
    );
    s.configure("no key");
    let e = locks(RECORDED, &s).unwrap_err();
    assert!(e.contains("config.toml"), "{e}");
    s.configure(STAND_IN_KEY);
    let find = || Ok(Program::in_folder(Path::new("/nonexistent")));
    let files = Files {
        store: Path::new("/nonexistent/secrets.toml"),
        config: Path::new("/nonexistent/config.toml"),
    };
    let (read, _) = validated_text(RECORDED, files, &mut Vec::new()).unwrap();
    let e = locks_for(read.manifest.manifest(), &s.config(), &find).unwrap_err();
    assert!(e.contains("sally-keys"), "{e}");
}

/// A program that does not answer as it has to gives no create.
#[test]
fn a_key_that_was_not_locked_is_not_sent() {
    let s = Scratch::new("unlocked");
    s.configure(STAND_IN_KEY);
    let locks = locks(RECORDED, &s).unwrap().unwrap();
    s.answering("exit 1");
    locks.member().unwrap_err();
}

#[test]
fn hex_is_two_lowercase_digits_a_byte_and_never_grows() {
    let text = hex(&[0, 0x0f, 0xa9, 0xff]);
    assert_eq!(text, "000fa9ff");
    let key = hex(&[7; 32]);
    assert_eq!((key.len(), key.capacity()), (64, 64));
}
