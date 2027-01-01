//! `sally recording setup` with this program behind it: the two agree on what goes over the pipes,
//! and the pair that is made works. The passphrase costs its full work here.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sally_cli::commands::Out;
use sally_cli::recording::keys::{PublicKey, SessionKey};
use sally_cli::recording::program::{MAX_FILE_BYTES, MAX_LOCKED_BYTES, Program, ProgramError};
use sally_cli::recording::session::locks_for;
use sally_cli::recording::{KeyFile, Setup, setup};
use sally_cli::secrets::TTY_MAX_VALUE_BYTES;
use sally_core::config::read_config;
use sally_core::manifest::parse;

const PASS: &str = "correct horse battery staple";

/// A folder of the user's alone; every folder above it passes the checks of `config.toml`.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("keys-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(d)
    }

    /// A pair made by a setup here: the public half that `config.toml` has, and all that was said.
    fn pair(&self) -> (PublicKey, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut ask = |_: &str| Ok(PASS.to_owned().into());
        let code = setup(
            Setup {
                config: &self.config(),
                key_file: &self.key(),
                ask: &mut ask,
                program: &program(),
            },
            &mut Out {
                out: &mut out,
                err: &mut err,
            },
        );
        let said = String::from_utf8([out, err].concat()).unwrap();
        assert_eq!(code, 0, "{said}");
        let key = read_config(&self.config()).unwrap().recording.public_key;
        (PublicKey::parse(&key.unwrap()).unwrap(), said)
    }

    fn config(&self) -> PathBuf {
        self.0.join("conf/config.toml")
    }

    fn key(&self) -> PathBuf {
        self.0.join("owner.key")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn program() -> Program {
    let own = Path::new(env!("CARGO_BIN_EXE_sally-keys"));
    Program::in_folder(own.parent().unwrap())
}

/// The key in `locked`, opened with the file `path` and `pass`, or what is said of that.
fn open(path: &Path, pass: &str, locked: &[u8]) -> Result<SessionKey, String> {
    let opened = KeyFile::read(path).and_then(|file| file.open(&program(), pass, locked));
    opened.map_err(|e| e.to_string())
}

/// What is locked to the configured key opens with the file and its passphrase, and with no other
/// file or passphrase; nothing of the private half is in the configuration or was said.
#[test]
fn a_pair_that_setup_made_locks_and_opens() {
    let s = Scratch::new("pair");
    let (public, said) = s.pair();
    let key = SessionKey::generate().unwrap();
    let locked = program().lock(&public, &key).unwrap();
    assert!(open(&s.key(), PASS, &locked).unwrap().is(&key));

    let e = open(&s.key(), "another", &locked).unwrap_err();
    let name = s.key().display().to_string();
    assert!(e.starts_with(&format!("{name}: the passphrase")), "{e}");
    let other = Scratch::new("other");
    let (others, _) = other.pair();
    assert_ne!(others, public);
    let e = open(&other.key(), PASS, &locked).unwrap_err();
    assert!(e.starts_with("the locked key was cut or changed"), "{e}");

    let config = std::fs::read_to_string(s.config()).unwrap();
    for text in [&said, &config] {
        assert!(!text.contains("SECRET-KEY") && !text.contains(PASS));
    }
    let file = std::fs::read(s.key()).unwrap();
    assert!(!file.windows(10).any(|w| w == b"SECRET-KEY"));
}

/// What a recorded run's create brings, made by `sally`'s own code with this program: the locked
/// copy opens with the private half whose public half's fingerprint is beside it, and what opens
/// is the key that was sent. Control: another pair's private half does not open it.
#[test]
fn what_a_create_brings_opens_with_the_key_that_it_names() {
    let (s, other) = (Scratch::new("create"), Scratch::new("create-other"));
    let ((public, _), (others, _)) = (s.pair(), other.pair());
    let manifest = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n\
                    audit:\n  record: conversation\n";
    let manifest = parse(manifest).unwrap();
    let find = || Ok(program());
    let locks = locks_for(&manifest, &s.config(), &find).unwrap().unwrap();
    let member = locks.member().unwrap();
    assert_eq!(member.public_key_sha256, public.fingerprint().as_hex());
    assert_ne!(member.public_key_sha256, others.fingerprint().as_hex());

    let bytes = |text: &str| -> Vec<u8> {
        let (pairs, _) = text.as_bytes().as_chunks::<2>();
        let pair = |p: &[u8; 2]| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap();
        pairs.iter().map(pair).collect()
    };
    let locked = bytes(&member.locked);
    let sent = SessionKey::of(&bytes(&member.key).try_into().unwrap());
    let opened = open(&s.key(), PASS, &locked).unwrap();
    assert!(opened.is(&sent));
    let e = open(&other.key(), PASS, &locked).unwrap_err();
    assert!(e.starts_with("the locked key was cut or changed"), "{e}");
}

/// A key file that was cut or changed is refused by its name.
#[test]
fn a_cut_or_changed_key_file_is_refused_by_name() {
    let s = Scratch::new("cut");
    let (public, _) = s.pair();
    let key = SessionKey::generate().unwrap();
    let locked = program().lock(&public, &key).unwrap();
    let whole = std::fs::read(s.key()).unwrap();
    let mut changed = whole.clone();
    *changed.last_mut().unwrap() ^= 1;
    for bytes in [&whole[..whole.len() - 1], &whole[..100], &changed, b"x"] {
        std::fs::write(s.key(), bytes).unwrap();
        let e = open(&s.key(), PASS, &locked).unwrap_err();
        let named = format!("{}: it was cut or changed", s.key().display());
        assert!(e.starts_with(&named), "{e}");
    }
    // Control.
    std::fs::write(s.key(), &whole).unwrap();
    assert!(open(&s.key(), PASS, &locked).is_ok());
}

/// The longest passphrase, key file and locked key that `sally` gives fit into one request: the
/// program reads them, and finds that this file is none.
#[test]
fn the_largest_request_is_read() {
    let pass = "p".repeat(TTY_MAX_VALUE_BYTES);
    let (file, locked) = (vec![b'x'; MAX_FILE_BYTES], vec![b'x'; MAX_LOCKED_BYTES]);
    let e = program().open(&pass, &file, &locked).unwrap_err();
    assert_eq!(e, ProgramError::File);
}

/// A text in the form of a key that is none is found by the program.
#[test]
fn a_text_that_is_no_key_locks_nothing() {
    let none = PublicKey::parse("age1pq1qpzry9x8gf2tvdw0").unwrap();
    let key = SessionKey::generate().unwrap();
    assert_eq!(program().lock(&none, &key), Err(ProgramError::Public));
}
