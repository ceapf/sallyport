#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use super::*;
use crate::testkit::{STAND_IN_KEY, WORKS, keys_program};

const PASS: &str = "correct horse battery staple";
/// What the stand-in makes as the private half's file.
const FILE: &str = "file";

/// A private folder under the target folder: every folder above a `config.toml` is checked, and
/// `/tmp` would fail.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new(tag: &str) -> Self {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/recording-unit");
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let d = base.join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        let s = Self(d);
        set_mode(&base, 0o700);
        set_mode(&s.0, 0o700);
        for folder in ["conf", "bin"] {
            std::fs::create_dir(s.0.join(folder)).unwrap();
            set_mode(&s.0.join(folder), 0o700);
        }
        s.answering(WORKS);
        s
    }

    /// The stand-in for `sally-keys` answers with `answer` from now on.
    pub(crate) fn answering(&self, answer: &str) {
        keys_program(&self.0.join("bin"), answer);
    }

    pub(crate) fn program(&self) -> Program {
        Program::in_folder(&self.0.join("bin"))
    }

    /// What the stand-in was given for `step`, the last time.
    pub(crate) fn given(&self, step: &str) -> Vec<u8> {
        std::fs::read(self.0.join("bin").join(step)).unwrap()
    }

    /// Its configuration has `key`.
    pub(crate) fn configure(&self, key: &str) {
        let text = format!("[recording]\npublic_key = \"{key}\"\n");
        self.put(&self.config(), &text);
    }

    /// The steps the stand-in was started for.
    pub(crate) fn steps(&self) -> String {
        std::fs::read_to_string(self.0.join("bin/args")).unwrap_or_default()
    }

    pub(crate) fn folder(&self) -> &Path {
        &self.0
    }

    pub(crate) fn config(&self) -> PathBuf {
        self.0.join("conf/config.toml")
    }

    fn key(&self) -> PathBuf {
        self.0.join("owner.key")
    }

    fn put(&self, path: &Path, text: &str) {
        std::fs::write(path, text).unwrap();
        set_mode(path, 0o600);
    }

    /// The names in the scratch folder, but for the stand-in's, and in the config's.
    fn names(&self) -> Vec<String> {
        let list = |d: &Path| {
            std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name())
        };
        let mut all: Vec<_> = list(&self.0).chain(list(&self.0.join("conf"))).collect();
        all.sort();
        let all = all.into_iter().map(|n| n.into_string().unwrap());
        all.filter(|n| n != "bin").collect()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        set_mode(&self.0, 0o700);
        set_mode(&self.0.join("conf"), 0o700);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn set_mode(path: &Path, mode: u32) {
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

/// What one setup did: its code, stdout, stderr and the prompts.
struct Did {
    code: u8,
    out: String,
    err: String,
    asked: Vec<String>,
}

/// A setup in `s` whose prompts are answered with `answers`, each after `before` ran.
fn set_up(
    s: &Scratch,
    key_file: &Path,
    answers: &[Result<&str, ValueError>],
    mut before: impl FnMut(),
) -> Did {
    let (mut out, mut err, mut asked) = (Vec::new(), Vec::new(), Vec::new());
    let mut left = answers.iter();
    let mut ask = |prompt: &str| {
        asked.push(prompt.to_owned());
        before();
        match left.next().unwrap() {
            Ok(a) => Ok(Zeroizing::new((*a).to_owned())),
            Err(ValueError::Empty) => Err(ValueError::Empty),
            Err(ValueError::Cancelled) => Err(ValueError::Cancelled),
            Err(ValueError::TooLongForTerminal) => Err(ValueError::TooLongForTerminal),
            Err(e) => Err(ValueError::Terminal(e.to_string())),
        }
    };
    let code = setup(
        Setup {
            config: &s.config(),
            key_file,
            ask: &mut ask,
            program: &s.program(),
        },
        &mut Out {
            out: &mut out,
            err: &mut err,
        },
    );
    Did {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
        asked,
    }
}

fn good(s: &Scratch) -> Did {
    set_up(s, &s.key(), &[Ok(PASS), Ok(PASS)], || {})
}

/// What a setup in `s` that goes well prints.
pub(crate) fn printed_by_setup(s: &Scratch) -> String {
    let did = good(s);
    assert_eq!(did.code, EXIT_OK, "{}", did.err);
    did.out
}

fn configured(s: &Scratch) -> PublicKey {
    let key = read_config(&s.config()).unwrap().recording.public_key;
    PublicKey::parse(&key.unwrap()).unwrap()
}

/// Both halves are there, tried once with a sample, the passphrase was asked twice, what the user
/// must know is said, and neither the passphrase nor the private half is in an output or in the
/// configuration.
#[test]
fn a_setup_leaves_a_pair_that_works() {
    let s = Scratch::new("good");
    s.put(&s.config(), "# mine\n[sandbox]\nruntime = \"crun\"\n");
    let did = good(&s);
    assert_eq!((did.code, did.err.as_str()), (EXIT_OK, ""));
    assert_eq!(did.asked.len(), 2);
    assert_ne!(did.asked[0], did.asked[1]);
    let public = configured(&s);
    assert_eq!(public.as_str(), STAND_IN_KEY);
    assert_eq!(std::fs::read_to_string(s.key()).unwrap(), FILE);
    assert_eq!(s.steps(), "1:make\n1:lock\n1:open\n");
    let mode = std::fs::metadata(s.key()).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);
    let config = std::fs::read_to_string(s.config()).unwrap();
    assert!(config.starts_with("# mine\n[sandbox]\nruntime = \"crun\"\n\n[recording]\n"));
    for said in [
        public.fingerprint().as_hex(),
        &s.key().display().to_string(),
        "keep this file off this computer",
        "a lost key means lost recordings",
        "when its manifest has `audit.record: conversation`",
    ] {
        assert!(did.out.contains(said), "{said}: {}", did.out);
    }
    for text in [&did.out, &did.err, &config] {
        assert!(!text.contains(PASS), "{text}");
    }
    assert_eq!(s.names(), ["conf", "config.toml", "owner.key"]);
}

/// A name that is taken is refused before anything is asked, whatever has it, and not touched.
#[test]
fn a_file_that_exists_is_not_touched() {
    let s = Scratch::new("taken");
    s.put(&s.key(), "mine");
    let link = s.0.join("link");
    std::os::unix::fs::symlink(s.0.join("nowhere"), &link).unwrap();
    for path in [s.key(), s.0.join("conf"), link] {
        let did = set_up(&s, &path, &[], || {});
        assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""));
        let shown = path.display().to_string();
        assert!(
            did.err.contains(&shown) && did.err.contains("exists"),
            "{}",
            did.err
        );
    }
    assert_eq!(std::fs::read_to_string(s.key()).unwrap(), "mine");
    assert_eq!(s.names(), ["conf", "link", "owner.key"]);
}

/// A file that takes the name while the passphrase is typed is not touched either.
#[test]
fn a_file_made_while_the_passphrase_is_typed_is_not_touched() {
    let s = Scratch::new("late");
    let did = set_up(&s, &s.key(), &[Ok(PASS), Ok(PASS)], || {
        s.put(&s.key(), "mine")
    });
    assert_eq!(did.code, EXIT_REFUSED);
    assert!(did.err.contains("exists"), "{}", did.err);
    assert_eq!(std::fs::read_to_string(s.key()).unwrap(), "mine");
    assert_eq!(s.names(), ["conf", "owner.key"]);
}

/// The folder of `config.toml` takes no key file, however it is spelled: a change of `config.toml`
/// replaces what lies there under its new file's name.
#[test]
fn a_file_in_the_folder_of_the_configuration_is_refused() {
    let s = Scratch::new("beside");
    let link = s.0.join("link");
    std::os::unix::fs::symlink(s.0.join("conf"), &link).unwrap();
    for folder in [s.0.join("conf"), s.0.join("bin/../conf"), link.clone()] {
        let did = set_up(&s, &folder.join(".config.toml.new"), &[], || {});
        assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""));
        assert!(did.err.contains("Name a file elsewhere"), "{}", did.err);
    }
    assert_eq!(std::fs::read_dir(s.0.join("conf")).unwrap().count(), 0);
}

/// A private half's file that cannot be removed again is named.
#[test]
fn a_file_that_stays_behind_is_named() {
    let s = Scratch::new("stays");
    let folder = s.0.join("other");
    std::fs::create_dir(&folder).unwrap();
    let key = folder.join("k");
    let closes = format!(
        "{WORKS}\n[ $1 = open ] || exit 0\n/usr/bin/chmod 500 '{}'\nexit 1",
        folder.display()
    );
    s.answering(&closes);
    let did = set_up(&s, &key, &[Ok(PASS), Ok(PASS)], || {});
    set_mode(&folder, 0o700);
    assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""));
    let stays = format!("but {} could not be removed again", key.display());
    assert!(did.err.contains(&stays), "{}", did.err);
    assert!(key.exists());
}

/// A folder that cannot be written, the key's or the configuration's, leaves neither half behind.
#[test]
fn a_folder_that_cannot_be_written_leaves_neither_half() {
    let s = Scratch::new("ro-key");
    let locked = s.0.join("locked");
    std::fs::create_dir(&locked).unwrap();
    set_mode(&locked, 0o500);
    let did = set_up(&s, &locked.join("k"), &[Ok(PASS), Ok(PASS)], || {});
    assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""));
    assert!(
        did.err.contains(&locked.display().to_string()),
        "{}",
        did.err
    );
    assert_eq!(s.names(), ["conf", "locked"]);

    set_mode(&s.0.join("conf"), 0o500);
    let did = good(&s);
    assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""));
    for said in ["config.toml", "nothing was made"] {
        assert!(did.err.contains(said), "{said}: {}", did.err);
    }
    assert!(!did.err.contains("removed again"), "{}", did.err);
    assert_eq!(s.names(), ["conf", "locked"]);
}

/// A configured key stays, and nothing is asked or made; the message says which key it is, where
/// it stands and what another one would mean.
#[test]
fn a_configured_key_is_not_replaced() {
    let s = Scratch::new("set");
    assert_eq!(good(&s).code, EXIT_OK);
    let config = std::fs::read(s.config()).unwrap();
    let public = configured(&s);
    let did = set_up(&s, &s.0.join("second.key"), &[], || {});
    assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""));
    for said in [
        public.fingerprint().as_hex(),
        &s.config().display().to_string(),
        "public_key",
        "open only with the private key of now",
    ] {
        assert!(did.err.contains(said), "{said}: {}", did.err);
    }
    assert_eq!(std::fs::read(s.config()).unwrap(), config);
    assert_eq!(s.names(), ["conf", "config.toml", "owner.key"]);
}

/// A key that another setup configured while the passphrase was typed stays too, and the new
/// private half does not stay without its public one.
#[test]
fn a_key_configured_while_the_passphrase_is_typed_is_not_replaced() {
    let s = Scratch::new("race");
    let other = PublicKey::parse("age1pq1qqqqqq").unwrap();
    let text = with_recording_key("", other.as_str()).unwrap();
    let did = set_up(&s, &s.key(), &[Ok(PASS), Ok(PASS)], || {
        s.put(&s.config(), &text);
    });
    assert_eq!(did.code, EXIT_REFUSED);
    assert!(
        did.err.contains(other.fingerprint().as_hex()),
        "{}",
        did.err
    );
    assert_eq!(configured(&s), other);
    assert_eq!(s.names(), ["conf", "config.toml"]);
}

/// Two passphrases that differ, none, a cancelled prompt and one that is too long make nothing;
/// neither passphrase is shown.
#[test]
fn a_passphrase_is_given_twice_the_same() {
    let s = Scratch::new("pass");
    for (answers, code, said) in [
        (vec![Ok(PASS), Ok("correct horse")], EXIT_REFUSED, "differ"),
        (vec![Err(ValueError::Empty)], EXIT_REFUSED, "no passphrase"),
        (vec![Err(ValueError::Cancelled)], EXIT_REFUSED, "cancelled"),
        (
            vec![Ok(PASS), Err(ValueError::Cancelled)],
            EXIT_REFUSED,
            "cancelled",
        ),
        (
            vec![Err(ValueError::TooLongForTerminal)],
            EXIT_REFUSED,
            "too long",
        ),
        (
            vec![Err(ValueError::Terminal("x".into()))],
            EXIT_FAILED,
            "terminal",
        ),
    ] {
        let did = set_up(&s, &s.key(), &answers, || {});
        assert_eq!((did.code, did.out.as_str()), (code, ""), "{said}");
        assert_eq!(did.asked.len(), answers.len());
        assert!(did.err.contains(said), "{said}: {}", did.err);
        assert!(did.err.contains("nothing was made"), "{}", did.err);
        assert!(!did.err.contains("horse") && !did.err.contains("secrets"));
        assert_eq!(s.names(), ["conf"]);
    }
}

/// A configuration that is not read whole and well is left alone, before anything is asked.
#[test]
fn a_bad_configuration_is_left_alone() {
    let s = Scratch::new("bad");
    for text in ["[sandbx]\n", "[recording]\npublic_key = \"x\"\n"] {
        s.put(&s.config(), text);
        let did = set_up(&s, &s.key(), &[], || {});
        assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""));
        assert!(did.err.contains("config.toml"), "{}", did.err);
        assert_eq!(std::fs::read_to_string(s.config()).unwrap(), text);
    }
    // An empty table: found only when the new text is read.
    s.put(&s.config(), "[recording]\n");
    let did = good(&s);
    assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""));
    assert!(did.err.contains("nothing was made"), "{}", did.err);
    assert_eq!(
        std::fs::read_to_string(s.config()).unwrap(),
        "[recording]\n"
    );
    assert_eq!(s.names(), ["conf", "config.toml"]);
}

/// The pair is tried before the public half is configured: one whose file does not open, that opens
/// something else or that locks nothing is found, and neither half stays.
#[test]
fn a_pair_that_does_not_work_is_found_before_it_is_configured() {
    let s = Scratch::new("tried");
    let made = "case $1 in make) printf \
                '\\000\\000\\000\\000\\027age1pq1qpzry9x8gf2tvdw0\\000\\000\\000\\004file'; exit;; esac";
    let sample = "printf '\\000\\000\\000\\000\\040'; /usr/bin/tail -c 32 \"$d/$1\"";
    let zeros = "printf '\\000\\000\\000\\000\\040'; /usr/bin/head -c 32 /dev/zero";
    let key = s.key().display().to_string();
    for (then, said) in [
        ("printf '\\006'".to_owned(), "it could not be locked"),
        (
            format!("[ $1 = lock ] && {{ {sample}; exit; }}; printf '\\002'"),
            &format!("{key}: the passphrase does not open it"),
        ),
        (
            format!("[ $1 = lock ] && {{ {sample}; exit; }}; printf '\\004'"),
            "the locked key was cut or changed",
        ),
        (
            format!("[ $1 = lock ] && {{ {sample}; exit; }}; {zeros}"),
            "it opens something else",
        ),
    ] {
        s.answering(&format!("{made}\n{then}"));
        let did = good(&s);
        assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""), "{then}");
        let whole = format!("the new key does not work: {said}");
        assert!(did.err.contains(&whole), "{}", did.err);
        assert!(did.err.contains("nothing was made"), "{}", did.err);
        assert_eq!(s.names(), ["conf"], "{then}");
    }
    // Control: the same stand-in, when what it locks opens again.
    s.answering(&format!("{made}\n{sample}"));
    assert_eq!(good(&s).code, EXIT_OK);
}

/// A program that is missing, or that others could have written, is found before anything is asked;
/// one that makes no pair, before a file is there.
#[test]
fn without_the_program_nothing_is_asked_and_nothing_is_made() {
    let s = Scratch::new("program");
    let bin = s.0.join("bin");
    set_mode(&bin, 0o720);
    let did = set_up(&s, &s.key(), &[], || {});
    assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""));
    assert!(did.err.contains("writable by group"), "{}", did.err);
    set_mode(&bin, 0o700);
    std::fs::remove_file(bin.join("sally-keys")).unwrap();
    let did = set_up(&s, &s.key(), &[], || {});
    assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""));
    for said in ["sally-keys", "does not exist", "nothing was made"] {
        assert!(did.err.contains(said), "{said}: {}", did.err);
    }
    assert_eq!(s.steps(), "");
    s.answering("exit 1");
    let did = good(&s);
    assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""));
    assert!(
        did.err.contains("it failed; nothing was made"),
        "{}",
        did.err
    );
    assert_eq!(s.names(), ["conf"]);
}

/// The `Debug` of a key file names it and says that more was left out: none of its bytes are there,
/// as text or as numbers.
#[test]
fn a_key_files_bytes_are_not_in_its_debug() {
    let s = Scratch::new("debug");
    std::fs::write(s.key(), "zzzz").unwrap();
    let read = KeyFile::read(&s.key()).unwrap();
    assert_eq!(read.bytes, b"zzzz", "control");
    let name = s.key().display().to_string();
    let want = format!("KeyFile {{ name: {name:?}, .. }}");
    assert_eq!(format!("{read:?}"), want);
}

/// What is wrong with the key file is said with its name, and what is wrong with something else
/// without it. A missing file, one that is no regular file and one that is too large are refused
/// before the program is started. The exit code is 1 for what does not fit together, and 2 for what
/// was not found out.
#[test]
fn a_key_file_that_does_not_open_is_refused_by_name() {
    let s = Scratch::new("open");
    let open = |path: &Path| KeyFile::read(path)?.open(&s.program(), PASS, &[7; 32]);
    let refused = |path: &Path, code: u8| {
        let e = open(path).unwrap_err();
        assert_eq!(e.exit_code(), code, "{e}");
        let e = e.to_string();
        let (name, why) = e.split_once(": ").unwrap();
        assert_eq!(name, path.display().to_string());
        why.to_owned()
    };
    let unread = |path: &Path| refused(path, EXIT_FAILED);
    let link = s.0.join("link");
    std::os::unix::fs::symlink(s.key(), &link).unwrap();
    assert_eq!(unread(&link), "a symlink is not followed");
    assert_eq!(unread(&s.0.join("conf")), "not a regular file");
    // A pipe that nobody writes to is not waited for.
    let pipe = s.0.join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    assert_eq!(unread(&pipe), "not a regular file");
    assert!(unread(&s.0.join("none")).contains("No such file"));
    std::fs::write(s.key(), vec![b'x'; MAX_FILE_BYTES + 1]).unwrap();
    assert_eq!(unread(&s.key()), "is larger than 8192 bytes");
    assert_eq!(s.steps(), "");
    // Control: one byte less goes to the program whole.
    std::fs::write(s.key(), vec![b'x'; MAX_FILE_BYTES]).unwrap();
    assert!(open(&s.key()).is_ok());
    let given = std::fs::read(s.0.join("bin/open")).unwrap();
    assert_eq!(given.iter().filter(|b| **b == b'x').count(), MAX_FILE_BYTES);
    s.answering("printf '\\002'");
    assert!(refused(&s.key(), EXIT_REFUSED).starts_with("the passphrase does not open it"));
    s.answering("printf '\\003'");
    assert!(refused(&s.key(), EXIT_REFUSED).starts_with("it was cut or changed"));
    for (answer, code, why) in [
        (
            "printf '\\004'",
            EXIT_REFUSED,
            "the locked key was cut or changed",
        ),
        (
            "printf '\\001'",
            EXIT_FAILED,
            "sally-keys did not take the request",
        ),
        ("exit 1", EXIT_FAILED, "sally-keys did not answer"),
    ] {
        s.answering(answer);
        let e = open(&s.key()).unwrap_err();
        assert!(e.to_string().starts_with(why), "{e}");
        assert_eq!(e.exit_code(), code, "{e}");
    }
}

/// The pair is made, but what the user must know could not be shown: no success.
#[test]
fn a_setup_whose_words_are_not_taken_has_failed() {
    let s = Scratch::new("full");
    let mut err = Vec::new();
    let mut ask = |_: &str| Ok(Zeroizing::new(PASS.to_owned()));
    let code = setup(
        Setup {
            config: &s.config(),
            key_file: &s.key(),
            ask: &mut ask,
            program: &s.program(),
        },
        &mut Out {
            out: &mut crate::testkit::Full(10),
            err: &mut err,
        },
    );
    assert_eq!(code, EXIT_FAILED);
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains("the pair is made and configured"), "{err}");
    assert_eq!(s.names(), ["conf", "config.toml", "owner.key"]);
}

/// Only 0600 is private enough for the private half, locked or not. The judgement alone: no test
/// has a file system that keeps no modes.
#[test]
fn a_file_system_that_keeps_no_modes_is_refused() {
    assert!(is_private(0o100_600));
    for mode in [
        0o100_644, 0o100_700, 0o100_640, 0o100_604, 0o100_400, 0o104_600,
    ] {
        assert!(!is_private(mode), "{mode:o}");
    }
}
