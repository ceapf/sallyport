#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::{Bundled, EngineCommit, IMAGES_LOCK, LockError, MAX_LOCK_BYTES, parse_lock, read_lock};
use crate::sandbox::ImageRef;

fn hex(c: char, n: usize) -> String {
    std::iter::repeat_n(c, n).collect()
}

fn img(key: &str, c: char) -> String {
    format!("localhost/sallyport-{key}@sha256:{}", hex(c, 64))
}

/// The four lines of a full lock, as the image build writes them.
fn full() -> String {
    format!(
        "workspace={}\nharness={}\ninference={}\nengine_commit={}\n",
        img("workspace", 'a'),
        img("harness", 'b'),
        img("inference", 'c'),
        hex('d', 40)
    )
}

/// The control first: a full lock gives every entry, each exactly as written.
#[test]
fn a_full_lock_names_every_default_and_the_engine_commit() {
    let b = parse_lock(full().as_bytes()).unwrap();
    assert_eq!(
        b,
        Bundled {
            workspace: Some(ImageRef::parse(&img("workspace", 'a')).unwrap()),
            harness: Some(ImageRef::parse(&img("harness", 'b')).unwrap()),
            inference: Some(ImageRef::parse(&img("inference", 'c')).unwrap()),
            inference_gpu: None,
            engine_commit: Some(EngineCommit(hex('d', 40))),
        }
    );
    assert_eq!(b.engine_commit.unwrap().as_str(), hex('d', 40));
}

/// The image for the graphics card has a line of its own, wherever it stands. The lock names its
/// digest like the others', and it is no default of any role: the engine on the processor is still
/// the other image's, and without that one there is none. The engine on the card is this image's
/// alone, with the lock's one engine commit.
#[test]
fn the_card_s_image_is_named_and_is_no_role_s_default() {
    let card = format!("inference-gpu={}\n", img("inference-gpu", 'e'));
    let digest = format!("sha256:{}", hex('e', 64));
    let plain = parse_lock(full().as_bytes()).unwrap();
    assert!(!plain.names(&digest));
    assert_eq!(plain.card_engine(), None);
    for text in [full() + &card, card.clone() + &full()] {
        let b = parse_lock(text.as_bytes()).unwrap();
        assert!(b.names(&digest));
        assert_eq!(b.engine(), plain.engine());
        assert_eq!(
            (&b.workspace, &b.harness),
            (&plain.workspace, &plain.harness)
        );
        let engine = b.card_engine().unwrap();
        assert_eq!(engine.image().as_str(), img("inference-gpu", 'e'));
        assert_eq!(engine.commit().unwrap().as_str(), hex('d', 40));
    }
    let alone = parse_lock(card.as_bytes()).unwrap();
    assert!(alone.names(&digest));
    assert_eq!(alone.engine(), None);
    assert_eq!(alone.card_engine().unwrap().commit(), None);
}

/// The inference image and its engine's commit are handed out together, as one lock names them:
/// no image, nothing; an image beside no commit says so.
#[test]
fn the_engine_image_carries_the_commit_its_own_lock_names() {
    let engine = parse_lock(full().as_bytes()).unwrap().engine().unwrap();
    assert_eq!(engine.image().as_str(), img("inference", 'c'));
    assert_eq!(engine.commit().unwrap().as_str(), hex('d', 40));

    let text = format!("inference={}\n", img("inference", 'e'));
    let engine = parse_lock(text.as_bytes()).unwrap().engine().unwrap();
    assert_eq!(engine.image().as_str(), img("inference", 'e'));
    assert_eq!(engine.commit(), None);

    let text = format!("engine_commit={}\n", hex('d', 40));
    assert_eq!(parse_lock(text.as_bytes()).unwrap().engine(), None);
}

/// The image build's first lock has only the workspace and harness: the others stay absent,
/// in any order of lines.
#[test]
fn an_entry_left_out_is_absent() {
    let text = format!(
        "harness={}\nworkspace={}\n",
        img("harness", 'b'),
        img("workspace", 'a')
    );
    let b = parse_lock(text.as_bytes()).unwrap();
    assert_eq!(
        b.workspace,
        Some(ImageRef::parse(&img("workspace", 'a')).unwrap())
    );
    assert_eq!(
        b.harness,
        Some(ImageRef::parse(&img("harness", 'b')).unwrap())
    );
    assert_eq!((b.inference, b.engine_commit), (None, None));
    let one = format!("engine_commit={}\n", hex('0', 40));
    assert_eq!(
        parse_lock(one.as_bytes()).unwrap(),
        Bundled {
            engine_commit: Some(EngineCommit(hex('0', 40))),
            ..Bundled::default()
        }
    );
}

#[test]
fn the_text_s_shape_is_strict() {
    let w = format!("workspace={}", img("workspace", 'a'));
    let cases: Vec<(Vec<u8>, LockError)> = vec![
        (b"\xff\n".to_vec(), LockError::NotText),
        (Vec::new(), LockError::Empty),
        (w.clone().into_bytes(), LockError::NoNewline),
        (b"\n".to_vec(), LockError::Blank(1)),
        (format!("{w}\n\n").into_bytes(), LockError::Blank(2)),
        (format!("\n{w}\n").into_bytes(), LockError::Blank(1)),
        (
            format!("{w}\nworkspace\n").into_bytes(),
            LockError::NotPair(2),
        ),
        (b"# images\n".to_vec(), LockError::NotPair(1)),
        (format!("#{w}\n").into_bytes(), LockError::UnknownKey(1)),
        (format!(" {w}\n").into_bytes(), LockError::UnknownKey(1)),
        (
            format!("{w}\nWorkspace=x\n").into_bytes(),
            LockError::UnknownKey(2),
        ),
        (
            format!("{w}\nshim=x\n").into_bytes(),
            LockError::UnknownKey(2),
        ),
        (
            format!("{w}\n{w}\n").into_bytes(),
            LockError::Twice(2, "workspace"),
        ),
    ];
    for (text, want) in cases {
        assert_eq!(parse_lock(&text), Err(want), "{text:?}");
    }
}

/// Each key once: a second line of any key refuses, naming the key and its line.
#[test]
fn every_key_is_given_at_most_once() {
    let whole = format!("{}inference-gpu={}\n", full(), img("inference-gpu", 'e'));
    for line in whole.lines() {
        let text = format!("{whole}{line}\n");
        let key = line.split_once('=').unwrap().0;
        match parse_lock(text.as_bytes()) {
            Err(LockError::Twice(6, k)) => assert_eq!(k, key),
            other => panic!("{key}: {other:?}"),
        }
    }
}

/// An image value is exactly its own role's local name with a full lowercase digest; anything
/// else is a bad file, never another image.
#[test]
fn an_image_entry_is_exactly_its_role_s_local_reference() {
    for (key, other) in [
        ("workspace", "harness"),
        ("harness", "workspace"),
        ("inference", "inference-gpu"),
        ("inference-gpu", "inference"),
    ] {
        let digest = hex('a', 64);
        for value in [
            img(other, 'a'),
            format!("localhost/sallyport-{key}@sha256:{}", hex('A', 64)),
            format!("localhost/sallyport-{key}@sha256:{}", hex('a', 63)),
            format!("localhost/sallyport-{key}@sha256:{}", hex('a', 65)),
            format!("localhost/sallyport-{key}@sha256:{}g", hex('a', 63)),
            format!("localhost/sallyport-{key}:latest"),
            format!("localhost/sallyport-{key}@sha512:{digest}"),
            format!("docker.io/sallyport-{key}@sha256:{digest}"),
            format!("localhost/sallyport-{key}x@sha256:{digest}"),
            format!("localhost/other-{key}@sha256:{digest}"),
            format!("localhost/sallyport-{key}@sha256:{digest} "),
            format!("localhost/sallyport-{key}@sha256:{digest}\r"),
            format!("dir:localhost/sallyport-{key}@sha256:{digest}"),
            format!("sallyport-{key}@sha256:{digest}"),
            String::new(),
        ] {
            let text = format!("{key}={value}\n");
            assert_eq!(
                parse_lock(text.as_bytes()),
                Err(LockError::BadImage(1, key)),
                "{value}"
            );
        }
    }
}

#[test]
fn the_engine_commit_is_forty_lowercase_hex_digits() {
    for value in [
        hex('a', 39),
        hex('a', 41),
        hex('A', 40),
        format!("{}g", hex('a', 39)),
        format!("{} ", hex('a', 39)),
        String::new(),
        hex('a', 64),
    ] {
        let text = format!("engine_commit={value}\n");
        assert_eq!(
            parse_lock(text.as_bytes()),
            Err(LockError::BadCommit(1)),
            "{value}"
        );
    }
    for value in [hex('0', 40), hex('9', 40), hex('f', 40), hex('a', 40)] {
        let text = format!("engine_commit={value}\n");
        assert!(parse_lock(text.as_bytes()).is_ok(), "{value}");
    }
}

#[test]
fn each_refusal_names_its_line_and_check() {
    let cases = [
        (LockError::NotText, "is not UTF-8 text"),
        (LockError::Empty, "has no entries"),
        (
            LockError::NoNewline,
            "the last line does not end in a newline",
        ),
        (LockError::Blank(3), "line 3: blank"),
        (LockError::NotPair(2), "line 2: not KEY=value"),
        (LockError::UnknownKey(4), "line 4: unknown key"),
        (
            LockError::Twice(5, "harness"),
            "line 5: harness given twice",
        ),
        (
            LockError::BadImage(1, "inference"),
            "line 1: inference is not localhost/sallyport-inference@sha256:<64 lowercase hex>",
        ),
        (
            LockError::BadCommit(2),
            "line 2: engine_commit is not 40 lowercase hex digits",
        ),
    ];
    for (e, text) in cases {
        assert_eq!(e.to_string(), text);
    }
}

// ---- reading the file ---------------------------------------------------------------------------

/// A private state directory under the target folder (not /tmp: a folder above the lock that
/// others can write is refused), removed on drop.
struct State(PathBuf);

impl State {
    fn new(tag: &str) -> Self {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/bundled-unit");
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        // 0700 whatever the umask: a folder others can write is refused.
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let d = base.join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(d)
    }

    fn lock(&self, text: &str) -> PathBuf {
        let p = self.0.join(IMAGES_LOCK);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    }

    fn refusal(&self) -> String {
        let e = read_lock(&self.0).unwrap_err();
        assert_eq!(e.path, self.0.join(IMAGES_LOCK).display().to_string());
        e.msg
    }
}

impl Drop for State {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// No lock is no bundled image: every entry absent. So is a missing state directory.
#[test]
fn no_lock_is_no_bundled_image() {
    let s = State::new("none");
    assert_eq!(read_lock(&s.0).unwrap(), Bundled::default());
    assert_eq!(read_lock(&s.0.join("missing")).unwrap(), Bundled::default());
}

/// The control: the lock as the install step leaves it (0600, the user's, one link) is read.
#[test]
fn the_installed_lock_is_read() {
    let s = State::new("ok");
    s.lock(&full());
    assert_eq!(
        read_lock(&s.0).unwrap(),
        parse_lock(full().as_bytes()).unwrap()
    );
}

/// Red first, beside the config's: a group-writable lock, a lock with a second hard link and a
/// lock reached through a linked parent folder are each refused, naming the check.
#[test]
fn a_lock_someone_else_could_change_is_refused() {
    let s = State::new("gw");
    let p = s.lock(&full());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o620)).unwrap();
    assert_eq!(s.refusal(), "is writable by group or others");

    let s = State::new("hl");
    let p = s.lock(&full());
    std::fs::hard_link(&p, s.0.join("other")).unwrap();
    assert_eq!(s.refusal(), "has more than one hard link");

    let s = State::new("lf");
    let real = s.0.join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(real.join(IMAGES_LOCK), full()).unwrap();
    std::fs::set_permissions(
        real.join(IMAGES_LOCK),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let via = s.0.join("via");
    std::os::unix::fs::symlink(&real, &via).unwrap();
    assert_eq!(
        read_lock(&real).unwrap(),
        parse_lock(full().as_bytes()).unwrap()
    );
    let e = read_lock(&via).unwrap_err();
    assert_eq!(
        e.msg,
        format!("{}: a symlink is not followed", via.display())
    );

    let s = State::new("ln");
    let target = s.0.join("elsewhere");
    std::fs::write(&target, full()).unwrap();
    std::os::unix::fs::symlink(&target, s.0.join(IMAGES_LOCK)).unwrap();
    assert_eq!(s.refusal(), "a symlink is not followed");
}

/// A bad text names the file and the line; the size bound is exact.
#[test]
fn a_bad_lock_names_the_file_and_the_line() {
    let s = State::new("bad");
    s.lock(&format!("{}shim=x\n", full()));
    assert_eq!(s.refusal(), "line 5: unknown key");
    let line = format!("engine_commit={}\n", hex('a', 40));
    let pad = usize::try_from(MAX_LOCK_BYTES).unwrap() - line.len();
    s.lock(&format!("{line}{}", "#".repeat(pad)));
    // At the bound the text is read (and refused for its shape, not its size).
    assert_eq!(s.refusal(), "the last line does not end in a newline");
    s.lock(&format!("{line}{}", "#".repeat(pad + 1)));
    assert_eq!(
        s.refusal(),
        format!("is larger than {MAX_LOCK_BYTES} bytes")
    );
}
