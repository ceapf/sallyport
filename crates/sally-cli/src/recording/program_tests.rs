#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use super::*;
use crate::testkit::{STAND_IN_KEY, WORKS, keys_program, script};

/// A folder of the user's alone under the target folder: every folder above the program is checked,
/// and `/tmp` would fail.
struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Self {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/keys-program-unit");
        std::fs::create_dir_all(&base).unwrap();
        mode(&base, 0o700);
        let base = std::fs::canonicalize(&base).unwrap();
        let d = base.join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        mode(&d, 0o700);
        Self(d)
    }

    /// The program here, answering with `answer`.
    fn answering(&self, answer: &str) -> Program {
        keys_program(&self.0, answer);
        Program::in_folder(&self.0)
    }

    fn given(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.join(name)).unwrap()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn public() -> PublicKey {
    PublicKey::parse(STAND_IN_KEY).unwrap()
}

/// Each step's request and answer, to the byte; the program has the step's name as its one argument
/// and nothing in its environment.
#[test]
fn each_step_goes_over_the_pipes_alone() {
    let f = Folder::new("steps");
    let p = f.answering(WORKS);
    let pair = p.make("a pass").unwrap();
    assert_eq!((pair.public, &pair.file[..]), (public(), &b"file"[..]));
    assert_eq!(f.given("make"), b"\0\0\0\x06a pass");
    let key = SessionKey::of(&[0x41; 32]);
    let locked = p.lock(&public(), &key).unwrap();
    assert_eq!(locked, [0x41; 32], "the stand-in gives back what it got");
    let mut asked = b"\0\0\0\x17age1pq1qpzry9x8gf2tvdw0\0\0\0\x20".to_vec();
    asked.extend([0x41; 32]);
    assert_eq!(f.given("lock"), asked);
    assert!(p.open("a pass", b"file", &locked).unwrap().is(&key));
    let mut asked = b"\0\0\0\x06a pass\0\0\0\x04file\0\0\0\x20".to_vec();
    asked.extend([0x41; 32]);
    assert_eq!(f.given("open"), asked);
    assert_eq!(f.given("args"), b"1:make\n1:lock\n1:open\n");
    assert_eq!(f.given("env"), b"");
}

/// A refusal is its byte alone, and every other answer is none.
#[test]
fn an_answer_that_is_not_in_its_form_is_none() {
    let f = Folder::new("form");
    let key = SessionKey::of(&[7; 32]);
    let form = "its answer is not in its form";
    for (answer, why) in [
        ("printf '\\002'", ProgramError::Passphrase),
        ("printf '\\003'", ProgramError::File),
        ("printf '\\004'", ProgramError::Locked),
        ("printf '\\005'", ProgramError::Public),
        ("printf '\\006'", ProgramError::Lock),
        ("printf '\\001'", ProgramError::Request),
        ("printf '\\007'", ProgramError::NoAnswer(form)),
        ("printf '\\002x'", ProgramError::NoAnswer(form)),
        ("", ProgramError::NoAnswer(form)),
        ("printf '\\000'", ProgramError::NoAnswer(form)),
        (
            "printf '\\000\\000\\000\\001'",
            ProgramError::NoAnswer(form),
        ),
        (
            "printf '\\000\\000\\000\\000\\002x'",
            ProgramError::NoAnswer(form),
        ),
        (
            "printf '\\000\\377\\377\\377\\377x'",
            ProgramError::NoAnswer(form),
        ),
        (
            "printf '\\000\\000\\000\\000\\001xy'",
            ProgramError::NoAnswer(form),
        ),
        (
            "printf '\\000\\000\\000\\000\\001x'; exit 1",
            ProgramError::NoAnswer("it failed"),
        ),
        ("exit 1", ProgramError::NoAnswer("it failed")),
        ("kill -9 $$", ProgramError::NoAnswer("it failed")),
    ] {
        let e = f.answering(answer).lock(&public(), &key).unwrap_err();
        assert_eq!(e, why, "{answer}");
    }
    // Control.
    let p = f.answering("printf '\\000\\000\\000\\000\\001x'");
    assert_eq!(p.lock(&public(), &key).unwrap(), b"x");
}

/// Each part of an answer has a length that fits it, and the whole answer has a bound; both are
/// exact.
#[test]
fn a_part_that_does_not_fit_is_refused() {
    let f = Folder::new("fits");
    let key = SessionKey::of(&[7; 32]);
    let some = |n: usize| {
        let [a, b, c, d] = u32::try_from(n).unwrap().to_be_bytes();
        format!(
            "printf '\\{a:03o}\\{b:03o}\\{c:03o}\\{d:03o}'; /usr/bin/head -c {n} /dev/zero | \
             /usr/bin/tr '\\000' x; "
        )
    };
    let no_fit = ProgramError::NoAnswer("a part of its answer has no fitting length");
    let lock = |n| {
        let p = f.answering(&format!("printf '\\000'; {}", some(n)));
        p.lock(&public(), &key)
    };
    assert_eq!(lock(4096).unwrap(), [b'x'; 4096]);
    for n in [0, 4097, MAX_ANSWER - 5] {
        assert_eq!(lock(n).unwrap_err(), no_fit, "{n}");
    }
    let long = ProgramError::NoAnswer("its answer is too long");
    for n in [MAX_ANSWER - 4, MAX_ANSWER * 20] {
        assert_eq!(lock(n).unwrap_err(), long, "{n}");
    }

    let make = |key: &str, n| {
        let len = key.len();
        let key = format!("printf '\\000\\000\\000\\000\\{len:03o}{key}'");
        f.answering(&format!("{key}; {}", some(n))).make("p")
    };
    assert_eq!(make(STAND_IN_KEY, 8192).unwrap().file.len(), 8192);
    for n in [0, 8193] {
        assert_eq!(make(STAND_IN_KEY, n).unwrap_err(), no_fit, "{n}");
    }
    let none = ProgramError::NoAnswer("its public key is none");
    for key in ["", "age1pq1", "age1qpzry9"] {
        assert_eq!(make(key, 4).unwrap_err(), none, "{key:?}");
    }

    let length = ProgramError::NoAnswer("its key has not the length of one");
    for n in [0, 31, 33] {
        let p = f.answering(&format!("printf '\\000'; {}", some(n)));
        assert_eq!(p.open("p", b"f", b"l").unwrap_err(), length, "{n}");
    }
}

/// A locked key that is longer than any is refused without the program; the bound is exact.
#[test]
fn a_locked_key_has_a_bound() {
    let f = Folder::new("locked");
    let p = f.answering(WORKS);
    let open = |n: usize| p.open("p", b"f", &vec![b'x'; n]);
    assert_eq!(
        open(MAX_LOCKED_BYTES + 1).unwrap_err(),
        ProgramError::Locked
    );
    assert!(!f.0.join("args").exists());
    assert!(open(MAX_LOCKED_BYTES).is_ok());
}

/// A program that does not greet is given nothing, and one that would run on is ended.
#[test]
fn a_program_that_is_another_one_is_given_nothing() {
    let f = Folder::new("greet");
    let other = ProgramError::NoAnswer("it is another program or version");
    for says in ["printf 'sally-keys 1'", "exec >&-"] {
        script(&f.0, &format!("{says}\nexec 1>&-\n"));
        let e = Program::in_folder(&f.0).make("a pass").unwrap_err();
        assert_eq!(e, other, "{says}");
    }
    // This one looks for a second whether it was given anything, and only then greets, wrongly.
    let looks =
        "/usr/bin/timeout 1 /usr/bin/head -c 1 >\"${0%/*}/got\"\nprintf 'sally-keys 2\\n'\n";
    script(&f.0, looks);
    let e = Program::in_folder(&f.0).make("a pass").unwrap_err();
    assert_eq!(e, other);
    assert_eq!(std::fs::read(f.0.join("got")).unwrap(), b"");
    let stays = "echo $$ >\"${0%/*}/pid\"\nprintf 'something else\\n'\nexec /bin/sleep 60\n";
    script(&f.0, stays);
    let start = Instant::now();
    let e = Program::in_folder(&f.0).make("a pass").unwrap_err();
    assert_eq!(e, other);
    assert!(start.elapsed() < Duration::from_secs(20), "it was ended");
    let pid = String::from_utf8(f.given("pid")).unwrap();
    let process = Path::new("/proc").join(pid.trim());
    assert!(!process.exists(), "it was ended and waited for");
}

/// A request's buffer has its whole room at once: one that grows would leave a secret behind.
#[test]
fn a_requests_buffer_never_grows() {
    let asked = request(&[b"a passphrase", b"", b"file"]);
    assert_eq!(asked.len(), 3 * LENGTH + 16);
    assert_eq!(asked.capacity(), asked.len());
}

/// A program that answers without having read its request has answered.
#[test]
fn a_request_that_is_not_read_does_not_hide_the_answer() {
    let f = Folder::new("early");
    script(&f.0, "exec <&-\nprintf 'sally-keys 1\\n'\nprintf '\\003'\n");
    let e = Program::in_folder(&f.0).make("a pass").unwrap_err();
    assert_eq!(e, ProgramError::File);
}

/// Missing, no program, writable by others, in a folder that others can write, or a link to one
/// elsewhere: not started, and the path is named.
#[test]
fn a_program_that_others_could_have_written_is_not_started() {
    let f = Folder::new("trust");
    let p = Program::in_folder(&f.0);
    let path = f.0.join(NAME);
    let refused = |why: &str| {
        let ProgramError::NotStarted(said) = p.make("a pass").unwrap_err() else {
            panic!("{why}: started");
        };
        assert!(said.starts_with("sally-keys: "), "{said}");
        assert!(said.contains(&f.0.display().to_string()), "{said}");
        assert!(said.contains(why), "{said}");
        assert_eq!(p.checked().unwrap_err(), ProgramError::NotStarted(said));
        assert!(!f.0.join("args").exists(), "{why}: started");
    };
    refused("does not exist");
    std::fs::create_dir(&path).unwrap();
    refused("is not a regular file");
    std::fs::remove_dir(&path).unwrap();
    keys_program(&f.0, WORKS);
    mode(&path, 0o600);
    refused("is not executable");
    for open in [0o720, 0o702] {
        mode(&path, open);
        refused("is writable by group or others");
    }
    mode(&path, 0o700);
    for open in [0o720, 0o702] {
        mode(&f.0, open);
        refused("directory is writable by group or others");
    }
    mode(&f.0, 0o700);
    let elsewhere = f.0.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    mode(&elsewhere, 0o700);
    std::fs::rename(&path, elsewhere.join(NAME)).unwrap();
    std::os::unix::fs::symlink(elsewhere.join(NAME), &path).unwrap();
    refused("is a link");
    assert!(!elsewhere.join("args").exists());
    // Control: the program itself, also when the folder is named by way of a link.
    std::fs::remove_file(&path).unwrap();
    std::fs::rename(elsewhere.join(NAME), &path).unwrap();
    assert_eq!(p.checked().unwrap(), path);
    let by_link = f.0.join("by-link");
    std::os::unix::fs::symlink(&f.0, &by_link).unwrap();
    assert_eq!(Program::in_folder(&by_link).checked().unwrap(), path);
    assert!(p.make("a pass").is_ok());
}

/// `sally` looks in the folder of its own executable: here the test's.
#[test]
fn the_program_is_beside_the_executable() {
    let own = std::env::current_exe().unwrap();
    let p = Program::beside_sally().unwrap();
    assert_eq!(p.folder, own.parent().unwrap());
}

#[test]
fn each_error_says_what_is_wrong() {
    for (e, said) in [
        (ProgramError::NotStarted("x: y".into()), "x: y"),
        (ProgramError::NoAnswer("z"), "sally-keys did not answer: z"),
        (ProgramError::Request, "sally-keys did not take the request"),
        (ProgramError::Passphrase, "the passphrase does not open it"),
        (ProgramError::File, "it was cut or changed"),
        (ProgramError::Locked, "the locked key was cut or changed"),
        (ProgramError::Public, "the public key is no key"),
        (ProgramError::Lock, "it could not be locked"),
    ] {
        assert!(e.to_string().starts_with(said), "{e}");
    }
}
