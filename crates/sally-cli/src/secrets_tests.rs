#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use sally_core::secrets::SHORT_SECRET_BYTES;

use super::*;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("sc-sec-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(d)
    }

    fn store(&self) -> PathBuf {
        self.0.join("secrets.toml")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_core_limit_is_one_unless_the_hard_limit_is_zero() {
    for hard in [None, Some(u64::MAX), Some(2), Some(1)] {
        assert_eq!(core_limit(hard), 1, "{hard:?}");
    }
    assert_eq!(core_limit(Some(0)), 0);
}

/// Runs `f` with fresh writers; returns its code, stdout and stderr.
fn run(f: impl FnOnce(&mut Out<'_>) -> u8) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = f(&mut Out {
        out: &mut out,
        err: &mut err,
    });
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn value(len: usize) -> String {
    "v".repeat(len)
}

fn piped(bytes: &[u8]) -> Result<String, ValueError> {
    read_piped(&mut &bytes[..]).map(|v| v.to_string())
}

#[test]
fn a_piped_value_loses_exactly_one_trailing_newline() {
    assert_eq!(piped(b"abc\n").unwrap(), "abc");
    assert_eq!(piped(b"abc").unwrap(), "abc");
    assert_eq!(piped(b"abc\n\n").unwrap(), "abc\n");
    assert_eq!(piped(b"a\nb").unwrap(), "a\nb");
}

#[test]
fn a_piped_value_is_bounded_non_empty_and_utf8() {
    let max = value(MAX_VALUE_BYTES);
    assert_eq!(piped(max.as_bytes()).unwrap(), max);
    assert_eq!(piped(format!("{max}\n").as_bytes()).unwrap(), max);
    let over = value(MAX_VALUE_BYTES + 1);
    assert_eq!(piped(over.as_bytes()), Err(ValueError::TooLong));
    assert_eq!(
        piped(format!("{over}\n").as_bytes()),
        Err(ValueError::TooLong)
    );
    let far = value(MAX_VALUE_BYTES * 3);
    assert_eq!(piped(far.as_bytes()), Err(ValueError::TooLong));
    assert_eq!(piped(b""), Err(ValueError::Empty));
    assert_eq!(piped(b"\n"), Err(ValueError::Empty));
    assert_eq!(piped(b"\xff\xfe"), Err(ValueError::NotUtf8));
}

#[test]
fn a_terminal_line_ends_at_its_newline_or_eof() {
    let mut r = &b"first\nsecond\nlast"[..];
    assert_eq!(read_line(&mut r, None).unwrap().as_str(), "first");
    assert_eq!(read_line(&mut r, None).unwrap().as_str(), "second");
    assert_eq!(read_line(&mut r, None).unwrap().as_str(), "last");
    assert_eq!(read_line(&mut r, None), Err(ValueError::Empty));
}

/// A reader that plays a script of results, then reports EOF.
struct Script(std::collections::VecDeque<std::io::Result<u8>>);

impl Read for Script {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.pop_front() {
            None => Ok(0),
            Some(Ok(b)) => {
                buf[0] = b;
                Ok(1)
            }
            Some(Err(e)) => Err(e),
        }
    }
}

#[test]
fn an_interrupted_read_is_retried_and_a_failed_one_is_an_error() {
    use std::io::{Error, ErrorKind};
    let mut r = Script(
        [
            Ok(b'o'),
            Err(Error::from(ErrorKind::Interrupted)),
            Ok(b'k'),
            Ok(b'\n'),
        ]
        .into(),
    );
    assert_eq!(read_line(&mut r, None).unwrap().as_str(), "ok");
    let mut r = Script([Ok(b'o'), Err(Error::other("gone"))].into());
    assert_eq!(
        read_line(&mut r, None),
        Err(ValueError::Read("gone".into()))
    );
}

#[test]
fn a_terminal_line_stops_at_the_cancel_byte() {
    let mut r = &b"part\x03ial\n"[..];
    assert_eq!(read_line(&mut r, Some(3)), Err(ValueError::Cancelled));
    let mut r = &b"part\x03ial\n"[..];
    assert!(read_line(&mut r, None).is_ok(), "no cancel byte, no cancel");
}

#[test]
fn a_terminal_line_is_capped_below_the_kernel_line() {
    let at = format!("{}\n", value(TTY_MAX_VALUE_BYTES));
    assert_eq!(read_line(&mut at.as_bytes(), None).unwrap().len(), 4094);
    let over = format!("{}\n", value(TTY_MAX_VALUE_BYTES + 1));
    assert_eq!(
        read_line(&mut over.as_bytes(), None),
        Err(ValueError::TooLongForTerminal)
    );
}

#[test]
fn value_errors_exit_2_only_when_nothing_could_be_read() {
    for e in [
        ValueError::Terminal(String::new()),
        ValueError::Read(String::new()),
    ] {
        assert_eq!(e.exit_code(), EXIT_FAILED, "{e:?}");
    }
    for e in [
        ValueError::TooLong,
        ValueError::NotUtf8,
        ValueError::Empty,
        ValueError::Cancelled,
        ValueError::TooLongForTerminal,
    ] {
        assert_eq!(e.exit_code(), EXIT_REFUSED, "{e:?}");
    }
}

#[test]
fn set_stores_the_value_quietly() {
    let s = Scratch::new("set");
    let secret = value(SHORT_SECRET_BYTES + 8);
    let given = secret.clone();
    let mut read = move || Ok(Zeroizing::new(given.clone()));
    let (code, out, err) = run(|o| set(&s.store(), "API_KEY", &mut read, o));
    assert_eq!(code, EXIT_OK);
    assert_eq!(out, "");
    assert_eq!(err, "");
    let store = SecretStore::open(&s.store()).unwrap();
    assert_eq!(store.get("API_KEY").unwrap().expose(), &secret);
    assert!(s.0.join("secrets.lock").exists(), "set takes the lock");
}

#[test]
fn a_short_value_is_stored_with_a_warning() {
    let s = Scratch::new("short");
    let mut read = || Ok(Zeroizing::new("abc".to_owned()));
    let (code, _, err) = run(|o| set(&s.store(), "SHORT", &mut read, o));
    assert_eq!(code, EXIT_OK);
    assert!(err.starts_with("warning: the value is short"), "{err}");
    assert!(!err.contains("abc") && !err.contains("SHORT"), "{err}");
}

/// One line, the same for every value: it shows neither the value nor a part of it.
#[test]
fn a_value_that_looks_like_escaped_text_is_stored_with_a_warning() {
    let s = Scratch::new("escaped");
    let warning = "warning: the value looks like escaped text, as in a URL or a JSON string; if it \
                   was copied from one, set it again unescaped; if it is right as it is, keep it: \
                   in rare cases such a value causes a log text to be withheld or a response to be \
                   refused or cut short\n";
    let secret = value(SHORT_SECRET_BYTES + 8);
    for (value, want) in [
        (format!("{secret}%2F"), warning),
        (format!("{secret}\\/"), warning),
        (format!("{secret}/+%"), ""),
    ] {
        let mut read = || Ok(Zeroizing::new(value.clone()));
        let (code, out, err) = run(|o| set(&s.store(), "ESCAPED", &mut read, o));
        assert_eq!((code, out.as_str(), err.as_str()), (EXIT_OK, "", want));
        let store = SecretStore::open(&s.store()).unwrap();
        assert_eq!(store.get("ESCAPED").unwrap().expose(), &value);
    }
    let mut read = || Ok(Zeroizing::new("a%2F".to_owned()));
    let (code, _, err) = run(|o| set(&s.store(), "BOTH", &mut read, o));
    assert_eq!(code, EXIT_OK);
    assert!(err.starts_with("warning: the value is short"), "{err}");
    assert!(err.ends_with(warning) && err.lines().count() == 2, "{err}");
}

#[test]
fn an_illegal_name_is_a_usage_error_before_any_value_is_read() {
    let s = Scratch::new("name");
    let mut asked = false;
    let mut read = || {
        asked = true;
        Ok(Zeroizing::new(value(32)))
    };
    let (code, _, err) = run(|o| set(&s.store(), "lower", &mut read, o));
    assert_eq!(code, EXIT_FAILED);
    assert!(!asked);
    assert!(!err.contains("lower"), "{err}");
    assert!(err.ends_with(&format!("{ARGV_WARNING}\n")), "{err}");
    assert!(!s.store().exists());
    let (code, _, err) = run(|o| rm(&s.store(), "lower", o));
    assert_eq!(code, EXIT_FAILED);
    assert!(!err.contains("lower"), "{err}");
    assert!(err.ends_with(&format!("{ARGV_WARNING}\n")), "{err}");
}

/// A pseudo-terminal: (controller, terminal). The approver's terminal tests use it too.
pub(crate) fn pty() -> (std::fs::File, std::fs::File) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use std::os::unix::fs::OpenOptionsExt;
    let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&controller).unwrap();
    unlockpt(&controller).unwrap();
    let name = ptsname(&controller, Vec::new()).unwrap();
    let terminal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOCTTY.bits().cast_signed())
        .open(name.to_str().unwrap())
        .unwrap();
    (std::fs::File::from(controller), terminal)
}

/// Types `typed` on the controller when the prompt is written, that is after echo is off, and
/// records the terminal's settings at that moment.
struct TypeAfterPrompt {
    controller: std::fs::File,
    terminal: std::fs::File,
    typed: Vec<u8>,
    prompt: Vec<u8>,
    during: Option<rustix::termios::Termios>,
}

impl Write for TypeAfterPrompt {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.prompt.is_empty() {
            self.during = rustix::termios::tcgetattr(&self.terminal).ok();
            self.controller.write_all(&self.typed)?;
        }
        self.prompt.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What one prompt on a fresh pty did.
struct Typed {
    got: Result<String, ValueError>,
    before: rustix::termios::Termios,
    during: rustix::termios::Termios,
    after: rustix::termios::Termios,
    /// What the terminal displayed.
    shown: Vec<u8>,
    /// Input still unread after the prompt returned.
    left: Vec<u8>,
}

/// `read_terminal` on a fresh pty with `typed` typed at the prompt; bounded at 10 s so a
/// terminal that never ends the line fails the test instead of hanging it.
fn type_at_prompt(typed: &[u8]) -> Typed {
    type_ahead_then_at_prompt(b"", typed)
}

/// As [`type_at_prompt`], with `ahead` (whole lines) typed and queued before the prompt.
fn type_ahead_then_at_prompt(ahead: &[u8], typed: &[u8]) -> Typed {
    let (ahead, typed) = (ahead.to_vec(), typed.to_vec());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use rustix::termios::tcgetattr;
        let (mut controller, terminal) = pty();
        let before = tcgetattr(&terminal).unwrap();
        controller.write_all(&ahead).unwrap();
        let queued = std::time::Instant::now();
        // The line buffer holds 4095 bytes at most; more waits behind it, uncounted.
        while rustix::io::ioctl_fionread(&terminal).unwrap() < ahead.len().min(4095) as u64 {
            assert!(queued.elapsed().as_secs() < 2, "type-ahead never queued");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut err = TypeAfterPrompt {
            controller: controller.try_clone().unwrap(),
            terminal: terminal.try_clone().unwrap(),
            typed,
            prompt: Vec::new(),
            during: None,
        };
        let got = read_terminal(&terminal, "value: ", &mut err).map(|v| v.to_string());
        assert!(err.prompt.starts_with(b"value: "), "{:?}", err.prompt);
        let after = tcgetattr(&terminal).unwrap();
        rustix::fs::fcntl_setfl(&terminal, rustix::fs::OFlags::NONBLOCK).unwrap();
        // What waits behind a full line buffer comes a moment later, by a worker of the kernel's.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut left = Vec::new();
        let _ = (&terminal).read_to_end(&mut left);
        // Closing every handle on the terminal ends the controller's stream (EIO) once what
        // is buffered has been read.
        drop((terminal, err.terminal));
        let mut shown = Vec::new();
        let mut chunk = [0_u8; 256];
        while let Ok(n @ 1..) = controller.read(&mut chunk) {
            shown.extend_from_slice(&chunk[..n]);
        }
        let during = err.during.unwrap();
        let _ = tx.send(Typed {
            got,
            before,
            during,
            after,
            shown,
            left,
        });
    });
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the prompt did not return within 10 s")
}

fn shown_contains(t: &Typed, needle: &[u8]) -> bool {
    t.shown.windows(needle.len()).any(|w| w == needle)
}

/// Everything the prompt changed is back: echo, signals, the line-end character.
fn restored(t: &Typed) {
    use rustix::termios::{LocalModes, SpecialCodeIndex};
    let modes = t.after.local_modes;
    assert!(modes.contains(LocalModes::ECHO), "echo was not restored");
    assert!(modes.contains(LocalModes::ICANON | LocalModes::ISIG));
    let veol = SpecialCodeIndex::VEOL;
    assert_eq!(t.after.special_codes[veol], t.before.special_codes[veol]);
}

#[test]
fn a_terminal_value_is_read_without_echo_or_signals_and_all_comes_back() {
    use rustix::termios::{LocalModes, SpecialCodeIndex};
    let t = type_at_prompt(b"s3cret-typed-value\n");
    assert_eq!(t.got.as_deref(), Ok("s3cret-typed-value"));
    assert!(!shown_contains(&t, b"s3cret"), "echoed: {:?}", t.shown);
    assert!(!t.during.local_modes.contains(LocalModes::ECHO));
    assert!(!t.during.local_modes.contains(LocalModes::ISIG));
    assert!(t.during.local_modes.contains(LocalModes::ICANON));
    let intr = t.before.special_codes[SpecialCodeIndex::VINTR];
    assert_ne!(intr, 0);
    assert_eq!(t.during.special_codes[SpecialCodeIndex::VEOL], intr);
    restored(&t);
}

/// Ctrl-C cancels the prompt (no signal), shows nothing, and restores all.
#[test]
fn ctrl_c_at_the_prompt_cancels_and_restores_echo() {
    let t = type_at_prompt(b"partial\x03");
    assert_eq!(t.got, Err(ValueError::Cancelled));
    assert!(!shown_contains(&t, b"partial"), "echoed: {:?}", t.shown);
    restored(&t);
}

/// Re-review LOW-3: what was typed before the prompt (shown, echo on) is discarded, never taken
/// as the value.
#[test]
fn input_typed_before_the_prompt_is_not_the_value() {
    let t = type_ahead_then_at_prompt(b"typed-ahead\n", b"the-real-value\n");
    assert_eq!(t.got.as_deref(), Ok("the-real-value"));
    restored(&t);
}

/// So is what waits behind a line buffer that is full before the prompt.
#[test]
fn a_long_paste_before_the_prompt_is_not_the_value() {
    for before in [4095, 6000] {
        let ahead = format!("{}typed-ahead\n", "\n".repeat(before));
        let t = type_ahead_then_at_prompt(ahead.as_bytes(), b"the-real-value\n");
        assert_eq!(t.got.as_deref(), Ok("the-real-value"), "{before}");
        restored(&t);
    }
}

#[test]
fn an_empty_line_is_refused_and_echo_comes_back() {
    let t = type_at_prompt(b"\n");
    assert_eq!(t.got, Err(ValueError::Empty));
    restored(&t);
}

/// The rest of a multi-line paste is discarded, never left for the shell to read and echo.
#[test]
fn the_rest_of_a_pasted_block_is_discarded() {
    let t = type_at_prompt(b"first-line\nsecond-line\n");
    assert_eq!(t.got.as_deref(), Ok("first-line"));
    assert!(t.left.is_empty(), "left for the shell: {:?}", t.left);
    restored(&t);
}

/// So is the rest of a paste that is longer than the kernel's line buffer (4095 bytes): what waits
/// behind the full buffer is neither shown nor left for the shell.
#[test]
fn the_rest_of_a_pasted_block_longer_than_the_line_buffer_is_discarded() {
    // At most 8192 bytes: a pty takes some 11700 before the one who types has to wait.
    for lines in [80, 100, 128] {
        let t = type_at_prompt(format!("{}\n", "k".repeat(63)).repeat(lines).as_bytes());
        assert_eq!(t.got, Ok("k".repeat(63)), "{lines}");
        assert!(!shown_contains(&t, b"kk"), "{lines}: shown");
        assert_eq!(t.left.len(), 0, "{lines}: left for the shell");
        restored(&t);
    }
}

/// 64 KiB, more than a pseudo-terminal holds, of lines of 64 bytes.
fn long_paste() -> Vec<u8> {
    format!("{}\n", "k".repeat(63)).repeat(1024).into_bytes()
}

/// Writes `text` to `controller` in pieces of `piece` bytes from a thread of its own, since the
/// terminal takes only a part of it before something reads or discards.
fn paste(
    controller: &std::fs::File,
    text: Vec<u8>,
    piece: usize,
) -> std::thread::JoinHandle<std::io::Result<()>> {
    let mut controller = controller.try_clone().unwrap();
    std::thread::spawn(move || {
        text.chunks(piece)
            .try_for_each(|part| controller.write_all(part))
    })
}

/// Pastes `text` in pieces of `piece` bytes once the prompt is written. From a second thread: with
/// a paste still in the terminal there is no room for it.
struct PasteAfterPrompt<'a> {
    controller: &'a std::fs::File,
    text: Vec<u8>,
    piece: usize,
    pasted: Option<std::thread::JoinHandle<std::io::Result<()>>>,
}

impl Write for PasteAfterPrompt<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let (controller, text, piece) = (self.controller, &self.text, self.piece);
        self.pasted
            .get_or_insert_with(|| paste(controller, text.clone(), piece));
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A longer wait for quiet than `sally`'s own, for a test whose pasting thread may pause on a busy
/// machine.
const PATIENT: Drain = Drain {
    quiet: std::time::Duration::from_millis(400),
    ..DRAIN
};

/// A paste that is still arriving when `sally` starts is discarded to its end before the prompt is
/// written: none of its lines is the value.
#[test]
fn a_paste_still_arriving_before_the_prompt_is_not_the_value() {
    for piece in [65_536, 1000] {
        let (controller, terminal) = pty();
        let before = rustix::termios::tcgetattr(&terminal).unwrap();
        let pasted = paste(&controller, long_paste(), piece);
        let mut err = PasteAfterPrompt {
            controller: &controller,
            text: b"the-real-value\n".to_vec(),
            piece,
            pasted: None,
        };
        let got = read_terminal_within(&terminal, "value: ", &mut err, PATIENT);
        assert_eq!(got.unwrap().as_str(), "the-real-value", "{piece}");
        pasted.join().unwrap().unwrap();
        let after = rustix::termios::tcgetattr(&terminal).unwrap();
        assert_eq!(after.local_modes, before.local_modes, "{piece}");
    }
}

/// Of a paste made at the prompt the first line is the value, and all the rest is discarded, also
/// what the terminal had no room for: none of it is shown, and none is left for the shell.
#[test]
fn the_rest_of_a_paste_longer_than_the_terminal_holds_is_discarded() {
    for piece in [65_536, 1000] {
        let (controller, terminal) = pty();
        let before = rustix::termios::tcgetattr(&terminal).unwrap();
        let mut err = PasteAfterPrompt {
            controller: &controller,
            text: long_paste(),
            piece,
            pasted: None,
        };
        let got = read_terminal_within(&terminal, "value: ", &mut err, PATIENT);
        assert_eq!(got.unwrap().as_str(), "k".repeat(63), "{piece}");
        // Whatever is still to come would be here by then.
        std::thread::sleep(std::time::Duration::from_millis(100));
        let left = rustix::io::ioctl_fionread(&terminal).unwrap();
        assert_eq!(left, 0, "{piece}: left for the shell");
        err.pasted.unwrap().join().unwrap().unwrap();
        // The controller has something to read only if the terminal showed something.
        let shown = rustix::io::ioctl_fionread(&controller).unwrap();
        assert_eq!(shown, 0, "{piece}: shown");
        let after = rustix::termios::tcgetattr(&terminal).unwrap();
        assert_eq!(after.local_modes, before.local_modes, "{piece}");
    }
}

/// For the tests that type for longer than the longest wait. The wait for quiet is longer still: on a
/// busy machine the typing may pause.
const SHORT: Drain = Drain {
    quiet: std::time::Duration::from_secs(1),
    most: std::time::Duration::from_millis(400),
};

/// A stretch without a newline that takes longer to arrive than the wait, and a line behind it: all
/// of it is discarded. With line mode left on, the terminal would tell of nothing until that line
/// ends, and it would be read as the answer. The same with the signal keys left on, which the
/// stretch is made of here, and on a terminal set to tell of no less than 255 bytes at once.
#[test]
fn a_long_stretch_without_a_newline_is_discarded_to_its_end() {
    use rustix::termios::{tcgetattr, tcsetattr};
    let (mut controller, terminal) = pty();
    let mut before = tcgetattr(&terminal).unwrap();
    before.special_codes[SpecialCodeIndex::VMIN] = 255;
    let suspend = before.special_codes[SpecialCodeIndex::VSUSP];
    assert_ne!(suspend, 0);
    tcsetattr(&terminal, OptionalActions::Now, &before).unwrap();
    let quiet = Quiet::set(&terminal, |m| m.local_modes.remove(LocalModes::ECHO)).unwrap();
    let typing = std::thread::spawn(move || {
        for _ in 0..24 {
            controller.write_all(&[suspend; 3]).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        controller.write_all(b"\nyes\n").unwrap();
        controller
    });
    quiet.back_within(PATIENT).unwrap();
    let left = rustix::io::ioctl_fionread(&terminal).unwrap();
    assert!(typing.is_finished(), "it did not wait for the end");
    let controller = typing.join().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let after = rustix::io::ioctl_fionread(&terminal).unwrap();
    assert_eq!((left, after), (0, 0));
    assert_eq!(rustix::io::ioctl_fionread(&controller).unwrap(), 0, "shown");
    let modes = rustix::termios::tcgetattr(&terminal).unwrap().local_modes;
    assert_eq!(modes, before.local_modes);
}

/// A terminal that is let go of, as on the way out of a panic, has its settings back at once, and
/// all that has arrived is discarded, also what waits behind a full line buffer.
#[test]
fn letting_go_of_a_quiet_terminal_discards_all_that_has_arrived() {
    let (mut controller, terminal) = pty();
    let before = rustix::termios::tcgetattr(&terminal).unwrap();
    let waits = || rustix::io::ioctl_fionread(&terminal).unwrap();
    let quiet = Quiet::set(&terminal, |m| m.local_modes.remove(LocalModes::ECHO)).unwrap();
    let early = format!("{}early\n", "\n".repeat(6000));
    controller.write_all(early.as_bytes()).unwrap();
    let began = std::time::Instant::now();
    while waits() < 4095 {
        assert!(began.elapsed().as_secs() < 10, "nothing was typed");
    }
    drop(quiet);
    // What waited behind the buffer would come a moment later, by a worker of the kernel's.
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(waits(), 0);
    let after = rustix::termios::tcgetattr(&terminal).unwrap();
    assert_eq!(after.local_modes, before.local_modes);
}

/// Input that never stops, before the prompt and at it: an error after the longest wait, the
/// settings are back, and there is no value; before the prompt, that is not even written.
#[test]
fn input_that_never_stops_is_an_error_and_no_value() {
    /// Begins to type without an end once the prompt is written.
    struct TypeOnAfterPrompt<'a>(&'a mut Option<std::fs::File>, Vec<u8>);
    impl Write for TypeOnAfterPrompt<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if let Some(controller) = self.0.take() {
                type_on(controller);
            }
            self.1.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    /// Nobody waits for it: it may still wait for room when the test ends.
    fn type_on(mut controller: std::fs::File) {
        std::thread::spawn(move || while controller.write_all(b"a line\n").is_ok() {});
    }
    for at_the_prompt in [false, true] {
        let (controller, terminal) = pty();
        let before = rustix::termios::tcgetattr(&terminal).unwrap();
        let mut later = Some(controller);
        if !at_the_prompt {
            type_on(later.take().unwrap());
        }
        let mut err = TypeOnAfterPrompt(&mut later, Vec::new());
        let began = std::time::Instant::now();
        let got = read_terminal_within(&terminal, "value: ", &mut err, SHORT);
        let took = began.elapsed();
        assert_eq!(
            got,
            Err(ValueError::Unquiet("input kept coming".to_owned()))
        );
        assert!(took >= SHORT.most && took < DRAIN.most, "{took:?}");
        assert_eq!(err.1.is_empty(), !at_the_prompt);
        let modes = rustix::termios::tcgetattr(&terminal).unwrap().local_modes;
        assert_eq!(modes, before.local_modes, "{at_the_prompt}");
    }
    let said = ValueError::Unquiet("input kept coming".to_owned());
    assert_eq!(said.exit_code(), crate::EXIT_FAILED);
    assert!(said.to_string().contains("may reach the shell"), "{said}");
}

/// What the wait for quiet does with each outcome: a signal in it is no quiet, an error ends it, and
/// the time goes on counting through all of them.
#[test]
fn the_wait_for_quiet_goes_by_what_came() {
    use std::cell::{Cell, RefCell};
    let step = SHORT.most / 4;
    let run = |script: &[Result<bool, Errno>], discard: Result<(), Errno>| {
        let (at, discards) = (Cell::new(0), Cell::new(0));
        let asked = RefCell::new(Vec::new());
        let got = until_quiet(
            SHORT,
            || step * at.get(),
            |time| {
                asked.borrow_mut().push(time);
                let n = at.replace(at.get() + 1);
                script[n as usize]
            },
            || {
                discards.set(discards.get() + 1);
                discard
            },
        );
        assert!(asked.borrow().iter().all(|t| *t == SHORT.quiet));
        (got.map_err(|e| e.to_string()), at.get(), discards.get())
    };
    let io = |e: Errno| std::io::Error::from(e).to_string();
    let kept = || Err("input kept coming".to_owned());
    let intr = Err(Errno::INTR);
    assert_eq!(run(&[Ok(false)], Ok(())), (Ok(()), 1, 0));
    assert_eq!(run(&[Ok(true), Ok(false)], Ok(())), (Ok(()), 2, 1));
    assert_eq!(run(&[intr, Ok(true), Ok(false)], Ok(())), (Ok(()), 3, 1));
    assert_eq!(run(&[Ok(true); 5], Ok(())), (kept(), 4, 4));
    assert_eq!(run(&[intr; 5], Ok(())), (kept(), 4, 0));
    let failed = (Err(io(Errno::NOMEM)), 1, 0);
    assert_eq!(run(&[Err(Errno::NOMEM)], Ok(())), failed);
    let failed = (Err(io(Errno::IO)), 1, 1);
    assert_eq!(run(&[Ok(true)], Err(Errno::IO)), failed);
}

/// Probed: the kernel keeps 4095 bytes of a longer line, so 4094 is the most
/// the prompt accepts; longer is refused, never stored cut.
#[test]
fn the_prompt_takes_4094_bytes_and_refuses_more() {
    let at = type_at_prompt(format!("{}\n", "k".repeat(4094)).as_bytes());
    assert_eq!(at.got, Ok("k".repeat(4094)));
    for len in [4095, 5000, 8192] {
        let t = type_at_prompt(format!("{}\n", "k".repeat(len)).as_bytes());
        assert_eq!(t.got, Err(ValueError::TooLongForTerminal), "{len}");
        assert!(
            t.left.is_empty(),
            "{len}: left for the shell: {} bytes",
            t.left.len()
        );
        restored(&t);
    }
}

#[test]
fn a_file_that_is_not_a_terminal_reads_nothing_and_prompts_nothing() {
    let s = Scratch::new("notty");
    let f = s.0.join("f");
    std::fs::write(&f, "typed\n").unwrap();
    let file = std::fs::File::open(&f).unwrap();
    let mut err = Vec::new();
    let got = read_terminal(&file, "value: ", &mut err);
    assert!(matches!(got, Err(ValueError::Terminal(_))), "{got:?}");
    assert!(err.is_empty());
}

#[test]
fn a_command_line_naming_secrets_in_any_case_is_matched() {
    let args = |a: &[&str]| -> Vec<std::ffi::OsString> { a.iter().map(Into::into).collect() };
    assert!(names_secrets(&args(&["secrets", "set", "A", "B"])));
    assert!(names_secrets(&args(&["--x", "Secret"])));
    assert!(names_secrets(&args(&["session", "my-SECRET.toml"])));
    assert!(names_secrets(&args(&["secret"])));
    // A value typed after the pull's flag, which takes none.
    assert!(names_secrets(&args(&[
        "models",
        "pull",
        "--use-hub-token",
        "x"
    ])));
    assert!(names_secrets(&args(&["--Token=x"])));
    assert!(!names_secrets(&args(&["models", "pull", "tok", "en"])));
    assert!(!names_secrets(&args(&[
        "secre",
        "t",
        "session",
        "secr\u{e9}t"
    ])));
    assert!(!names_secrets(&args(&[])));
}

#[test]
fn the_argv_warning_names_history_rotation_and_both_ways_in() {
    for needle in ["shell history", "rotate", "sally secrets set NAME", "stdin"] {
        assert!(ARGV_WARNING.contains(needle), "{needle}");
    }
}

#[test]
fn a_value_that_was_not_given_is_refused() {
    let s = Scratch::new("refuse");
    let mut read = || Err(ValueError::Empty);
    let (code, _, err) = run(|o| set(&s.store(), "A", &mut read, o));
    assert_eq!(
        (code, err.as_str()),
        (EXIT_REFUSED, "sally: no value was given\n")
    );
    assert!(!s.store().exists());
}

/// A terminal or stdin that cannot be read fails (2), nothing stored.
#[test]
fn a_value_that_could_not_be_read_fails() {
    let s = Scratch::new("readfail");
    let mut read = || Err(ValueError::Read("broken pipe".into()));
    let (code, _, err) = run(|o| set(&s.store(), "A", &mut read, o));
    assert_eq!(
        (code, err.as_str()),
        (EXIT_FAILED, "sally: stdin: broken pipe\n")
    );
    assert!(!s.store().exists());
}

#[test]
fn a_value_the_store_refuses_is_refused_without_echo() {
    let s = Scratch::new("refuse-store");
    // The store refuses a value with a control character.
    let mut read = || Ok(Zeroizing::new(format!("{}\u{7}", value(32))));
    let (code, _, err) = run(|o| set(&s.store(), "A", &mut read, o));
    assert_eq!(code, EXIT_REFUSED, "{err}");
    assert!(!err.contains("vvvv"), "{err}");
    assert!(!s.store().exists());
}

#[test]
fn a_store_that_cannot_be_used_fails() {
    let s = Scratch::new("perm");
    std::fs::set_permissions(&s.0, std::fs::Permissions::from_mode(0o770)).unwrap();
    let mut read = || Ok(Zeroizing::new(value(32)));
    let (code, _, err) = run(|o| set(&s.store(), "A", &mut read, o));
    assert_eq!(code, EXIT_FAILED, "{err}");
    assert_eq!(run(|o| list(&s.store(), o)).0, EXIT_FAILED);
    assert_eq!(run(|o| rm(&s.store(), "A", o)).0, EXIT_FAILED);
}

/// Another writer's lock outlasting the wait fails the command (2) with the store's message.
#[test]
fn a_held_lock_fails_with_its_message_and_no_name() {
    let e = SecretsError::LockHeld {
        path: "/s/secrets.lock".into(),
        waited: std::time::Duration::from_secs(10),
    };
    let (code, out, err) = run(|o| store_error(o, &e));
    assert_eq!((code, out.as_str()), (EXIT_FAILED, ""));
    assert_eq!(err, format!("sally: {e}\n"));
    assert!(err.contains("nothing changed"), "{err}");
}

#[test]
fn list_prints_names_and_rm_removes_one() {
    let s = Scratch::new("list");
    for name in ["B_KEY", "A_KEY"] {
        let mut read = || Ok(Zeroizing::new(value(32)));
        assert_eq!(run(|o| set(&s.store(), name, &mut read, o)).0, EXIT_OK);
    }
    assert_eq!(
        run(|o| list(&s.store(), o)),
        (EXIT_OK, "A_KEY\nB_KEY\n".into(), String::new())
    );
    assert_eq!(run(|o| rm(&s.store(), "A_KEY", o)).0, EXIT_OK);
    assert_eq!(run(|o| list(&s.store(), o)).1, "B_KEY\n");
}

#[test]
fn removing_an_absent_name_saves_nothing() {
    let s = Scratch::new("absent");
    let (code, _, err) = run(|o| rm(&s.store(), "NOPE", o));
    assert_eq!(
        (code, err.as_str()),
        (EXIT_REFUSED, "sally: no secret by that name\n")
    );
    assert!(!s.store().exists());
    assert_eq!(
        run(|o| list(&s.store(), o)),
        (EXIT_OK, String::new(), String::new())
    );
}
