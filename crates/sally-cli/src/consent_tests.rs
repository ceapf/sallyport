#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::cell::Cell;
use std::io::Cursor;

use sally_core::manifest::{HostEnv, load};

use super::*;
use crate::approve::Size;
use crate::testkit::{Full, on_screen, rejoined, same_on_terminals};

/// A terminal that does not tell its size.
fn no_size() -> Size {
    Size {
        columns: 0,
        rows: 0,
    }
}

const HEAD: &str = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";

const RISKY: &str = "tools:\n  builtin: [shell]\n  shell: allow\n  \
                     destructive_requires_approval: false\n  acknowledge_unapproved: [shell]\n";

fn validated(body: &str) -> Validated {
    let names = std::collections::BTreeSet::<String>::new();
    load(&format!("{HEAD}{body}"), &validated_env(), &names).unwrap()
}

/// Host facts with the temp folder as home.
fn validated_env() -> HostEnv {
    HostEnv {
        home: std::env::temp_dir(),
        other_homes: Vec::new(),
        xdg_config_home: None,
        xdg_data_home: None,
        xdg_state_home: None,
        configured_binaries: Vec::new(),
        refused_fs_kinds: Vec::new(),
        xdg_runtime_dir: None,
        podman_storage: Vec::new(),
        env_dirs: Vec::new(),
        nproc: 8,
        mem_bytes: 16 << 30,
    }
}

/// Asks on a terminal whose input is `typed`: (the answer, what was shown, how many times
/// typed-ahead input was discarded).
fn ask(typed: &[u8]) -> (bool, String, usize) {
    let (answer, shown, flushes, _) = ask_flushing(typed, true);
    (answer, shown, flushes)
}

/// [`ask`] on a terminal whose typed-ahead input can be discarded (`flush_ok`) or not; also how
/// many bytes of `typed` were read. The question has no block above it.
fn ask_flushing(typed: &[u8], flush_ok: bool) -> (bool, String, usize, u64) {
    let mut input = Cursor::new(typed.to_vec());
    let mut output = Vec::new();
    let flushes = Cell::new(0);
    let mut flush = || {
        flushes.set(flushes.get() + 1);
        if flush_ok {
            Ok(())
        } else {
            Err(std::io::Error::other("tcflush failed"))
        }
    };
    let mut size = no_size;
    let answer = {
        let mut t = Tty {
            input: &mut input,
            output: &mut output,
            quiet: &mut || Ok(()),
            flush: &mut flush,
            size: &mut size,
        };
        super::ask(&[], &mut t, &mut Vec::new()).is_ok()
    };
    let read = input.position();
    (answer, on_screen(&output), flushes.get(), read)
}

/// A launch whose terminal cannot turn echo and the signal keys off, or cannot be set back, is
/// refused with the reason, and does not read the `yes` that is there. In the first case it shows
/// nothing of its block.
#[test]
fn a_launch_is_refused_on_a_terminal_that_cannot_be_set() {
    let set = |works: bool| {
        if works {
            return Ok(());
        }
        Err(std::io::Error::other("tcsetattr failed"))
    };
    for quiet_works in [false, true] {
        let mut input = Cursor::new(b"yes\n".to_vec());
        let (mut output, mut err, flushes) = (Vec::new(), Vec::new(), Cell::new(0));
        let came = {
            let mut t = Tty {
                input: &mut input,
                output: &mut output,
                quiet: &mut || set(quiet_works),
                flush: &mut || {
                    flushes.set(flushes.get() + 1);
                    set(false)
                },
                size: &mut no_size,
            };
            super::ask(&["a line".to_owned()], &mut t, &mut err)
        };
        assert_eq!((came, input.position()), (Err(EXIT_REFUSED), 0));
        let shown = if quiet_works {
            format!("a line\n{QUESTION}")
        } else {
            String::new()
        };
        assert_eq!(on_screen(&output), shown);
        assert_eq!(flushes.get(), usize::from(quiet_works));
        let says = if quiet_works {
            "sally: the terminal could not be made ready for the answer: tcsetattr failed; not \
             started; what was typed or pasted may reach the shell\n"
        } else {
            "sally: the terminal could not be set for the question: tcsetattr failed; not started\n"
        };
        assert_eq!(String::from_utf8(err).unwrap(), says);
    }
}

#[test]
fn a_terminal_that_cannot_discard_typed_ahead_input_is_not_read() {
    let (answer, shown, _, read) = ask_flushing(b"yes\n", false);
    assert!(!answer);
    assert_eq!(shown, QUESTION);
    assert_eq!(read, 0, "nothing typed ahead is read");
}

#[test]
fn only_yes_typed_after_the_question_starts() {
    for (typed, want) in [
        (&b"yes\n"[..], true),
        (b"  yes \n", true),
        (b"Yes\n", false),
        (b"y\n", false),
        (b"yes please\n", false),
        (b"no\n", false),
        (b"\n", false),
        (b"", false),
        // The end of input before a newline is not an answer.
        (b"yes", false),
        (b"\xffyes\n", false),
    ] {
        let (answer, shown, flushes) = ask(typed);
        assert_eq!(answer, want, "{typed:?}");
        assert_eq!(shown, QUESTION);
        // Typed-ahead input is discarded before the read, and what is left after any answer
        // but `yes`.
        assert_eq!(flushes, if want { 1 } else { 2 }, "{typed:?}");
    }
}

#[test]
fn an_answer_longer_than_the_bound_refuses() {
    let at = usize::try_from(MAX_ANSWER).unwrap();
    // `yes` padded with spaces to exactly the bound, then its newline: read whole.
    let fits = format!("yes{}\n", " ".repeat(at - 3));
    assert!(ask(fits.as_bytes()).0);
    let over = format!("yes{}\n", " ".repeat(at - 2));
    assert!(!ask(over.as_bytes()).0);
}

#[test]
fn the_block_is_the_summary_then_the_warnings_then_the_acknowledged_risks() {
    let v = validated(RISKY);
    let lines = block(&v).unwrap();
    let summary_lines: Vec<String> = summary(&v.manifest)
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let rest = besides_summary(&v);
    let above = summary_lines.len() + rest.len();
    let last = vec![recap(&v.manifest, above)];
    assert_eq!(lines, [summary_lines, rest.clone(), last].concat());
    // The recap is the last line and counts every line before it.
    assert_eq!(
        lines.last().unwrap(),
        &format!(
            "Recap: {} lines above; writable mounts 0 of 0, allowed host rules 0, credential \
             grants 0, MCP servers started at launch 0, tools that run unasked 1.",
            lines.len() - 1
        )
    );
    assert_eq!(rest.len(), 2, "{rest:?}");
    assert_eq!(rest[0], v.warnings[0].to_string());
    assert_eq!(rest[1], "acknowledged: tools.acknowledge_unapproved: shell");
    assert!(besides_summary(&validated("")).is_empty());
}

/// A manifest showing a brokered mount's approve glob, a grant's injection format and an MCP
/// server's argument, validated with a home under the build's target folder (`/tmp` is
/// denylisted as a mount), its folder removed on drop.
fn showing(tag: &str, glob: &str, format: &str, arg: &str) -> (Validated, Gone) {
    let home = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("sc-con-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(home.join("p")).unwrap();
    let gone = Gone(home.clone());
    let mut env = validated_env();
    env.home = std::fs::canonicalize(&home).unwrap();
    let names: std::collections::BTreeSet<String> =
        std::iter::once("GITHUB_TOKEN".to_owned()).collect();
    let body = format!(
        "{HEAD}filesystem:\n  mounts:\n    - host: \"~/p\"\n      guest: /workspace/p\n      \
         mode: brokered\n      approve:\n        writes: [\"{glob}\"]\nnetwork:\n  mode: proxy\n  \
         allow:\n    - host: api.github.com\nsecrets:\n  - name: GITHUB_TOKEN\n    inject: {{host: \
         api.github.com, header: Authorization, format: \"{format}\"}}\ntools:\n  builtin: \
         [fs_write]\n  mcp:\n    - {{name: x, command: [srv, \"{arg}\"]}}\n"
    );
    let v = load(&body, &env, &names).unwrap_or_else(|e| panic!("{tag}: {e:#?}"));
    (v, gone)
}

/// RT-MAN-05: each field the summary quotes refuses the block when it holds a direction override
/// (a glob), a direction isolate (the injection format) or a terminal control (an MCP argument),
/// naming the line and the escape; letters outside ASCII and invisible characters (zero-width
/// joiners, U+FE0F, the soft hyphen, the no-break space, U+3000) in the same fields are shown
/// escaped and accepted.
#[test]
fn a_refused_character_in_any_quoted_field_withholds_the_block() {
    let plain = ("drafts/*.md", "Bearer {value}", "clear");
    let (v, _gone) = showing("plain", plain.0, plain.1, plain.2);
    assert!(block(&v).is_ok(), "{:?}", block(&v));
    let (v, _gone) = showing(
        "letters",
        "caf\\u00e9/*.md",
        "Bearer\\u00e9 {value}",
        "\\u00e9t\\u00e9",
    );
    let shown = block(&v).unwrap();
    // Escaped text changes no count: the recap reads as the plain twin's.
    let (plain_v, _plain_gone) = showing("plain-recap", plain.0, plain.1, plain.2);
    assert_eq!(shown.last(), block(&plain_v).unwrap().last());
    let lines = shown.join("\n");
    for escaped in [
        "\"caf\\u{e9}/*.md\"",
        "\"Bearer\\u{e9} {value}\"",
        "\"\\u{e9}t\\u{e9}\"",
    ] {
        assert!(lines.contains(escaped), "{escaped}: {lines}");
    }
    let (v, _gone) = showing(
        "invisible",
        "dr\\u200dafts\\ufe0f/*.md",
        "Bearer\\u200b {value}\\u00ad",
        "\\u00a0\\u3000",
    );
    let shown = block(&v).unwrap_or_else(|e| panic!("invisible characters refused: {e}"));
    assert_eq!(shown.last(), block(&plain_v).unwrap().last());
    let lines = shown.join("\n");
    for escaped in [
        "\"dr\\u{200d}afts\\u{fe0f}/*.md\"",
        "\"Bearer\\u{200b} {value}\\u{ad}\"",
        "\"\\u{a0}\\u{3000}\"",
    ] {
        assert!(lines.contains(escaped), "{escaped}: {lines}");
    }
    for (tag, glob, format, arg, escape) in [
        ("glob", "dr\\u202eafts/*.md", plain.1, plain.2, "\\u{202e}"),
        (
            "format",
            plain.0,
            "Bearer\\u2066 {value}",
            plain.2,
            "\\u{2066}",
        ),
        ("arg", plain.0, plain.1, "\\e[2J", "\\x1b"),
    ] {
        let (v, _gone) = showing(tag, glob, format, arg);
        let dirty = block(&v).unwrap_err();
        assert!(
            dirty.contains(&format!("it holds {escape}:")),
            "{tag}: {dirty}"
        );
        assert!(
            dirty.chars().all(|c| c.is_ascii_graphic() || c == ' '),
            "{tag}: {dirty:?}"
        );
    }
    // A search path's value is shown, so a direction override in it refuses the block; the same
    // override in a value that is not shown does not.
    let mcp_env = |env: &str| {
        validated(&format!(
            "tools:\n  mcp:\n    - {{name: x, command: [srv], env: {env}}}\n"
        ))
    };
    assert!(block(&mcp_env("{PATH: /usr/bin}")).is_ok());
    let dirty = block(&mcp_env("{PATH: \"/usr/\\u202ebin\"}")).unwrap_err();
    assert!(dirty.contains("it holds \\u{202e}:"), "{dirty}");
    assert!(block(&mcp_env("{LOG_LEVEL: \"a\\u202eb\"}")).is_ok());
}

/// The reason a refused line gives holds for every refusal the reader makes: a control, a
/// direction control, a byte that is not UTF-8 and an escape no escaper writes.
#[test]
fn a_refused_line_gives_a_reason_true_of_every_refusal() {
    let reason = "a control, a direction control, a byte that is not UTF-8 or an escape no \
                  escaper writes, which a launch never shows";
    for (line, escape) in [
        ("path \"/h/\\x1b\"", "\\x1b"),
        ("path \"/h/\\u{2066}\"", "\\u{2066}"),
        ("path \"/h/\\xff\"", "\\xff"),
        ("path \"/h/\\q\"", "\\q"),
    ] {
        assert_eq!(
            shown(line),
            Err(format!("{line} (it holds {escape}: {reason})")),
            "{line}"
        );
    }
}

/// A line that fails the clean-check withholds the block and is named, escaped: the first one.
#[test]
fn a_line_that_cannot_be_shown_withholds_the_block_and_is_named() {
    let mut v = validated(RISKY);
    assert!(block(&v).is_ok());
    v.warnings[0].message.push_str("caf\u{e9}\u{1b}[2J");
    let dirty = block(&v).unwrap_err();
    assert!(
        dirty.contains("caf") && dirty.contains(&v.warnings[0].path),
        "{dirty}"
    );
    assert!(dirty.ends_with(" (not printable ASCII)"), "{dirty}");
    assert!(
        dirty.chars().all(|c| c.is_ascii_graphic() || c == ' '),
        "{dirty:?}"
    );
}

#[test]
fn the_consent_rule() {
    use Verdict::{Ask, ByHash, Mismatch, NeedsFlag};
    for (on_terminal, matches, want) in [
        (true, None, Ask),
        (false, None, NeedsFlag),
        (true, Some(true), ByHash),
        (false, Some(true), ByHash),
        (true, Some(false), Mismatch),
        (false, Some(false), Mismatch),
    ] {
        assert_eq!(
            decide(on_terminal, matches),
            want,
            "{on_terminal} {matches:?}"
        );
    }
}

/// A manifest file of its own for `test`, holding `body` after the header: (its path, its text).
/// The folder is removed when the guard drops, a failing test included.
fn manifest_file(test: &str, body: &str) -> (std::path::PathBuf, String, Gone) {
    // Under the target folder, not /tmp: the config beside the manifest is a trusted file, and a
    // folder above it that others can write is refused.
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/cli-unit");
    std::fs::create_dir_all(&base).unwrap();
    let base = std::fs::canonicalize(&base).unwrap();
    let dir = base.join(format!("sally-consent-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 0700 whatever the umask: a folder others can write is refused.
    for d in [&base, &dir] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = dir.join("m.yaml");
    let text = format!("{HEAD}{body}");
    std::fs::write(&path, &text).unwrap();
    (path, text, Gone(dir))
}

/// A folder removed on drop.
struct Gone(std::path::PathBuf);

impl Drop for Gone {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// [`launch_text`] off a terminal: the result and what `err` holds.
fn launch_off(path: &Path, accept: Option<&str>) -> (Result<String, u8>, String) {
    let mut err = Vec::new();
    let r = launch_to(path, accept, &mut err);
    (r, String::from_utf8(err).unwrap())
}

/// [`launch_text`] with no terminal to ask on, its lines written on `err`.
fn launch_to(path: &Path, accept: Option<&str>, err: &mut dyn Sink) -> Result<String, u8> {
    let store = path.with_file_name("no-store");
    let config = path.with_file_name("no-config.toml");
    let g = Gate {
        files: Files {
            store: &store,
            config: &config,
        },
        accept,
        terminal: None,
    };
    launch_text(path, g, err)
}

/// What a launch says on standard error, its block when a value is given and each reason of a
/// refusal that can quote the manifest or a path, is broken into marked rows when that is a
/// terminal, and is the same as elsewhere.
#[test]
fn what_a_launch_says_on_standard_error_is_broken_into_marked_rows_on_a_terminal() {
    let (risky, text, _gone) = manifest_file("rows", RISKY);
    let dir = risky.parent().unwrap().to_owned();
    let mount = |name: &str, host: &str, mode: &str| {
        let text = format!(
            "{HEAD}filesystem:\n  mounts:\n    - {{host: \"{host}\", guest: /workspace/p, mode: \
             {mode}}}\n"
        );
        let path = dir.join(name);
        std::fs::write(&path, &text).unwrap();
        (path, digest(&text).as_hex().to_owned())
    };
    let (own, name) = (dir.to_str().unwrap(), dir.file_name().unwrap());
    let marked = "a\u{202e}b";
    for folder in ["p", marked] {
        std::fs::create_dir(dir.join(folder)).unwrap();
    }
    let (inside, _) = mount("inside.yaml", own, "rw");
    let (hidden, _) = mount("hidden.yaml", &format!("{own}/{marked}"), "ro");
    let around = format!("{own}/../{}/p", name.to_str().unwrap());
    let (elsewhere, by_hash) = mount("elsewhere.yaml", &around, "ro");
    let large = dir.join("large.yaml");
    std::fs::write(
        &large,
        "#".repeat(sally_core::manifest::MAX_MANIFEST_BYTES + 1),
    )
    .unwrap();
    let absent = dir.join("absent.yaml");
    let right = digest(&text).as_hex().to_owned();
    for (path, accept, says) in [
        (&risky, Some(right.as_str()), "\nRecap: 8 lines above; "),
        (&inside, None, "sally: "),
        (&hidden, None, "text that cannot be shown, first: "),
        (&elsewhere, Some(&by_hash), "\nsally: filesystem.mounts[0]."),
        (&large, None, "larger than "),
        (&absent, None, "sally: "),
    ] {
        let ([_, whole], [_, rows]) = same_on_terminals(|o| {
            let started = launch_to(path, accept, o.err);
            assert_eq!(started.is_ok(), *path == risky, "{}", path.display());
        });
        assert!(whole.contains(says), "{says}: {whole}");
        assert!(rows.contains("\n  : "), "{says}: {rows}");
    }
}

#[test]
fn off_a_terminal_a_given_hash_must_name_the_text_read() {
    let (risky, risky_text, _risky) = manifest_file("off-risky", RISKY);
    let (quiet, quiet_text, _quiet) = manifest_file("off-quiet", "");
    let right = digest(&risky_text).as_hex().to_owned();
    let wrong = digest(&quiet_text).as_hex().to_owned();

    assert_eq!(launch_off(&risky, Some(&right)).0, Ok(risky_text.clone()));
    let (r, err) = launch_off(&risky, Some(&wrong));
    assert_eq!(r, Err(EXIT_REFUSED));
    assert!(
        err.contains("not the text --accept-manifest names"),
        "{err}"
    );
    let (r, err) = launch_off(&risky, None);
    assert_eq!(r, Err(EXIT_REFUSED));
    assert!(err.contains("a launch needs --accept-manifest"), "{err}");
    // The block is on stderr whatever the outcome; the hash of the text read never is.
    assert!(err.contains("acknowledged: "), "{err}");
    assert!(!err.contains(&right), "{err}");

    // A manifest with no warning needs the flag too: refused without it or with a wrong one,
    // sent with its own hash, its summary on stderr.
    let (r, err) = launch_off(&quiet, None);
    assert_eq!(r, Err(EXIT_REFUSED));
    assert!(err.contains("a launch needs --accept-manifest"), "{err}");
    assert!(err.starts_with("This agent:"), "{err}");
    assert_eq!(launch_off(&quiet, Some(&right)).0, Err(EXIT_REFUSED));
    let quiet_hash = digest(&quiet_text).as_hex().to_owned();
    assert_eq!(
        launch_off(&quiet, Some(&quiet_hash)).0,
        Ok(quiet_text.clone())
    );

    // A malformed value fails before anything is read, and is never echoed.
    let upper = right.to_ascii_uppercase();
    let (r, err) = launch_off(&risky, Some(&upper));
    assert_eq!(r, Err(EXIT_FAILED));
    assert!(
        !err.contains(&upper) && !err.contains("acknowledged"),
        "{err}"
    );
    // A manifest that cannot be read fails.
    let gone = risky.with_file_name("gone.yaml");
    assert_eq!(launch_off(&gone, None).0, Err(EXIT_FAILED));
}

/// [`launch_text`] on a terminal that does not tell its size and whose input is `typed`: the
/// result, what the terminal shows with its broken lines whole again, and how many times
/// typed-ahead input was discarded.
fn launch_on(
    path: &Path,
    accept: Option<&str>,
    typed: &[u8],
) -> (Result<String, u8>, String, usize) {
    let (r, shown, flushes, _) = launch_on_wide(path, accept, typed, 0);
    (r, rejoined(&shown), flushes)
}

/// [`launch_on`] a terminal of `columns`: the result, the rows it shows, the discards, and what
/// `err` holds.
fn launch_on_wide(
    path: &Path,
    accept: Option<&str>,
    typed: &[u8],
    columns: u16,
) -> (Result<String, u8>, String, usize, String) {
    let store = path.with_file_name("no-store");
    let config = path.with_file_name("no-config.toml");
    let mut input = Cursor::new(typed.to_vec());
    let mut output = Vec::new();
    let flushes = Cell::new(0);
    let mut flush = || {
        flushes.set(flushes.get() + 1);
        Ok(())
    };
    let mut err = Vec::new();
    let mut size = || Size { columns, rows: 24 };
    let r = {
        let mut t = Tty {
            input: &mut input,
            output: &mut output,
            quiet: &mut || Ok(()),
            flush: &mut flush,
            size: &mut size,
        };
        let g = Gate {
            files: Files {
                store: &store,
                config: &config,
            },
            accept,
            terminal: Some(&mut t),
        };
        launch_text(path, g, &mut err)
    };
    let (shown, err) = (on_screen(&output), String::from_utf8(err).unwrap());
    (r, shown, flushes.get(), err)
}

/// A terminal that is too narrow for the marked rows would break them itself, so no block is shown
/// there and nothing is asked. Where nothing is asked, by the hash, its width does not matter.
/// Control: the narrowest one that holds them, and one that does not tell its size, are asked on,
/// and no row there is one that the narrowest would break.
#[test]
fn a_question_needs_a_terminal_that_holds_the_rows_above_it() {
    let (risky, text, _gone) = manifest_file("thin", RISKY);
    let right = digest(&text).as_hex().to_owned();
    for columns in [1, 39] {
        let (r, shown, discards, err) = launch_on_wide(&risky, None, b"yes\n", columns);
        assert_eq!(r, Err(EXIT_REFUSED), "{columns}");
        assert_eq!((shown.as_str(), discards), ("", 0), "{columns}");
        let says = "sally: the terminal is narrower than 40 columns; not started\n";
        assert_eq!(err, says, "{columns}");
        let by_hash = launch_on_wide(&risky, Some(&right), b"", columns);
        assert_eq!(by_hash.0, Ok(text.clone()), "{columns}: {}", by_hash.3);
    }
    for columns in [40, 0] {
        let (r, shown, _, err) = launch_on_wide(&risky, None, b"yes\n", columns);
        assert_eq!(r, Ok(text.clone()), "{columns}: {err}");
        let rows = shown.strip_suffix(QUESTION).unwrap();
        assert!(rows.lines().all(|l| l.len() < 40), "{columns}: {rows}");
        assert!(rows.contains("\n  : "), "{columns}: {rows}");
    }
    // A wider one has longer rows: it is that terminal's own width that counts.
    let (_, shown, _, _) = launch_on_wide(&risky, None, b"no\n", 60);
    let longest = shown.strip_suffix(QUESTION).unwrap().lines().map(str::len);
    assert_eq!(longest.max(), Some(59), "{shown}");
}

/// A launch is refused when its terminal does not take the block, or the question below it, whole,
/// and a `yes` that is there is not read: from a file, and `sally`'s own. The reason says which
/// it was. Control: with room for both, the `yes` starts it.
#[test]
fn a_launch_that_the_terminal_does_not_show_whole_is_refused() {
    let (path, text, _gone) = manifest_file("full", RISKY);
    // With the way back to the first column, which does not show.
    let whole = "\r".len() + launch_on_wide(&path, None, b"no\n", 0).1.len();
    let block = whole - QUESTION.len();
    let taken = "sally: the terminal did not take what the launch grants: ";
    for (space, says) in [
        (block - 1, Some(taken)),
        (block, Some("sally: not started\n")),
        (whole - 1, Some("sally: not started\n")),
        (whole, None),
    ] {
        for own in [false, true] {
            let store = path.with_file_name("no-store");
            let config = path.with_file_name("no-config.toml");
            let files = Files {
                store: &store,
                config: &config,
            };
            let mut input = Cursor::new(b"yes\n".to_vec());
            let mut puts_back = 0;
            let mut terminal = Tty {
                input: &mut input,
                output: &mut Full(space),
                quiet: &mut || Ok(()),
                flush: &mut || {
                    puts_back += 1;
                    Ok(())
                },
                size: &mut no_size,
            };
            let mut err = Vec::new();
            let came = if own {
                own_launch(&text, &[], files, &mut terminal, &mut err)
            } else {
                let g = Gate {
                    files,
                    accept: None,
                    terminal: Some(&mut terminal),
                };
                launch_text(&path, g, &mut err).map(|_| ())
            };
            let err = String::from_utf8(err).unwrap();
            let at = format!("{space} of {whole}, own: {own}: {err}");
            let refused = says.map_or(Ok(()), |_| Err(EXIT_REFUSED));
            assert_eq!(came, refused, "{at}");
            assert!(err.starts_with(says.unwrap_or_default()), "{at}");
            // One reason: nothing is asked behind a block that was not taken.
            assert_eq!(err.lines().count(), usize::from(says.is_some()), "{at}");
            let read = if says.is_none() { 4 } else { 0 };
            assert_eq!(input.position(), read, "{at}");
            assert_eq!(puts_back, 1, "the settings, once: {at}");
        }
    }
}

#[test]
fn on_a_terminal_every_manifest_is_asked_unless_the_hash_is_given() {
    let (risky, risky_text, _risky) = manifest_file("on-risky", RISKY);
    let (quiet, quiet_text, _quiet) = manifest_file("on-quiet", "");
    let right = digest(&risky_text).as_hex().to_owned();

    // A manifest with no warning is asked too.
    let (r, shown, _) = launch_on(&quiet, None, b"no\n");
    assert_eq!(r, Err(EXIT_REFUSED));
    assert!(
        shown.starts_with("This agent:") && shown.ends_with(QUESTION),
        "{shown}"
    );
    assert_eq!(launch_on(&quiet, None, b"yes\n").0, Ok(quiet_text));

    let (r, shown, _) = launch_on(&risky, None, b"yes\n");
    assert_eq!(r, Ok(risky_text.clone()));
    assert!(
        shown.contains("acknowledged: ") && shown.ends_with(QUESTION),
        "{shown}"
    );
    // The line just above the question is the recap.
    let before = shown.strip_suffix(QUESTION).unwrap();
    let last = before
        .strip_suffix('\n')
        .unwrap()
        .rsplit('\n')
        .next()
        .unwrap();
    assert!(
        last.starts_with("Recap: ") && last.ends_with("tools that run unasked 1."),
        "{shown}"
    );
    // The right hash replaces the question: nothing is shown on the terminal or read from it.
    let (r, shown, flushes) = launch_on(&risky, Some(&right), b"no\n");
    assert_eq!(r, Ok(risky_text));
    assert_eq!((shown.as_str(), flushes), ("", 0), "nothing asked");
    // A wrong hash refuses, and is never asked instead.
    let wrong = digest("another text").as_hex().to_owned();
    let (r, shown, flushes) = launch_on(&risky, Some(&wrong), b"yes\n");
    assert_eq!(r, Err(EXIT_REFUSED));
    assert_eq!((shown.as_str(), flushes), ("", 0), "nothing asked");
}

/// The value that accepts a run, as `sha256sum` prints it for the four lines; another text, model
/// or templates gives another; and the bytes it is taken over are no manifest, so it is never the
/// hash of one.
#[test]
fn the_accept_value_is_over_the_text_the_model_and_its_templates() {
    let hex = |pair: &str| Digest::parse(&pair.repeat(32)).unwrap();
    let (model, templates) = (hex("ab"), hex("cd"));
    let value = accept_value("x", &model, &templates);
    assert_eq!(
        value.as_hex(),
        "fdee47da18993510caf1e5293ab078745b4463ef75e8b8676838a15d15306b18"
    );
    for other in [
        accept_value("y", &model, &templates),
        accept_value("x", &hex("ac"), &templates),
        accept_value("x", &model, &hex("ce")),
        accept_value("x", &templates, &model),
        digest("x"),
    ] {
        assert_ne!(other, value);
    }
    let bytes = accept_bytes(HEAD, &model, &templates);
    assert_eq!(digest(&bytes), accept_value(HEAD, &model, &templates));
    let names = std::collections::BTreeSet::<String>::new();
    assert!(load(&bytes, &validated_env(), &names).is_err());
    assert!(load(HEAD, &validated_env(), &names).is_ok(), "control");
}

#[test]
fn the_digest_is_the_sha256_of_the_text() {
    assert_eq!(
        digest("").as_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_ne!(digest("a"), digest("a\n"));
}
