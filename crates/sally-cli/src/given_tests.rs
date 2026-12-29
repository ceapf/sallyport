use std::path::PathBuf;

use super::*;
use crate::testkit::same_on_terminals;

const MAX: usize = 8;

/// A folder of its own for one test, gone with it.
struct Folder(PathBuf);

impl Folder {
    fn make(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("sc-given-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the file `path` gives, and what is printed.
fn text(path: &Path) -> (Result<Option<String>, u8>, String) {
    let mut err = Vec::new();
    let got = Given::File(path).text(MAX, &mut err);
    let got = got.map(|t| t.map(Cow::into_owned));
    (got, String::from_utf8(err).unwrap())
}

#[test]
fn a_file_is_taken_byte_for_byte_up_to_the_bound() {
    let d = Folder::make("bytes");
    for whole in ["1234567\n", "\n", "", "\u{e9}\r\n\0"] {
        let (got, err) = text(&d.write("t", whole.as_bytes()));
        assert_eq!((got, err.as_str()), (Ok(Some(whole.to_owned())), ""));
    }
}

#[test]
fn a_longer_file_and_one_that_is_no_text_give_none() {
    let d = Folder::make("none");
    for bytes in [&b"123456789"[..], &[b'x'; 4096], b"\xff", b"1234567\xc3"] {
        assert_eq!(text(&d.write("t", bytes)), (Ok(None), String::new()));
    }
    // Cut behind the bound inside a character: not told as text that is shorter.
    let wide = "1234567\u{e9}";
    assert_eq!(wide.len(), MAX + 1);
    assert_eq!(text(&d.write("t", wide.as_bytes())).0, Ok(None));
}

#[test]
fn a_file_that_cannot_be_read_is_named_with_the_reason() {
    let d = Folder::make("unread");
    let file = d.write("t", b"quartz");
    let link = d.0.join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let pipe = d.0.join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    let cases = [
        (d.0.join("no\nsuch"), "No such file"),
        (d.0.clone(), "not a regular file"),
        (link, "a link is not followed"),
        (pipe, "not a regular file"),
    ];
    for (path, why) in cases {
        let (got, err) = text(&path);
        assert_eq!(got, Err(EXIT_FAILED), "{err}");
        assert!(err.starts_with("sally: ") && err.contains(why), "{err}");
        // The path is escaped: one line, whatever its name.
        assert_eq!(err.lines().count(), 1, "{err}");
        assert!(!err.contains("quartz"), "{err}");
        // A path can be a name that somebody else chose: it begins no row of its own.
        let (_, [_, rows]) = same_on_terminals(|o| {
            let _ = Given::File(&path).text(MAX, o.err);
        });
        assert!(rows.contains("\n  : "), "{rows}");
    }
    // Control: the file itself, by a folder that is a link.
    let folder = d.0.join("folder");
    std::os::unix::fs::symlink(&d.0, &folder).unwrap();
    assert_eq!(text(&folder.join("t")).0, Ok(Some("quartz".to_owned())));
}

#[test]
fn a_command_line_gives_the_one_it_has() {
    let file = Path::new("f");
    let one = |typed, file| match Given::one_of(typed, file) {
        Given::Typed(text) => format!("typed {text}"),
        Given::File(path) => format!("file {}", path.display()),
    };
    assert_eq!(one(Some("t"), None), "typed t");
    assert_eq!(one(None, Some(file)), "file f");
    assert_eq!(one(None, None), "typed ");
}

#[test]
fn a_typed_text_is_given_as_it_is() {
    let mut err = Vec::new();
    let long = "x".repeat(MAX + 1);
    let got = Given::Typed(&long).text(MAX, &mut err);
    assert_eq!(got.unwrap().as_deref(), Some(long.as_str()));
    assert!(err.is_empty());
}
