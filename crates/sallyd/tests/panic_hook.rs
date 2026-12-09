//! `sallyd`'s panic hook (`daemon::serve::panic_hook`): one oplog line per panic, in any
//! thread, whose message is masked by the oplog's redactor and capped (a value over the oplog's
//! cap cut, a payload over the crash reporter's bound withheld whole). The launcher's tests read
//! a fixture oplog that no hook feeds; this is the line they leave out. A test binary of its own:
//! the hook is process-wide.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sally_core::audit::Redactor;
use sallyd::daemon::crash::MAX_HELD;
use sallyd::daemon::serve::panic_hook;
use sallyd::oplog::{MAX_LINE, MAX_VALUE, Oplog};

/// The oplog's output, readable by the test.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A value the oplog's redactor masks; made at run time, and of no real credential's shape.
fn secret() -> String {
    format!("sallyhook{}", "c0ffee".repeat(4))
}

/// Panics with `msg` on a thread of its own and waits for it.
fn panic_on_a_thread(msg: String) {
    let ended = std::thread::spawn(move || std::panic::panic_any(msg)).join();
    assert!(ended.is_err(), "the thread did not panic");
}

/// Three panics on other threads: one carrying a secret, one over the oplog's value cap, one
/// over the crash reporter's bound. Each leaves exactly one line, in order, naming this file:
/// the secret masked, the long one cut to the cap, the longest withheld whole. Control: the
/// same probes see the lines' messages, and the secret's name in its place.
#[test]
fn each_panic_leaves_one_oplog_line_masked_and_capped() {
    let lines = Lines::default();
    let log = Oplog::new(lines.clone());
    log.set_redactor(Arc::new(Redactor::new([("HOOK_TOKEN", secret().as_str())])));
    let before = std::panic::take_hook();
    panic_hook(log.clone());
    panic_on_a_thread(format!("masked {} here", secret()));
    let long = "v".repeat(MAX_VALUE * 2);
    panic_on_a_thread(format!("cut {long}"));
    panic_on_a_thread("w".repeat(MAX_HELD + 1));
    std::panic::set_hook(before);
    assert!(log.flush(Duration::from_secs(10)));
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    let panics: Vec<&str> = text
        .lines()
        .filter(|l| l.contains(" panic \"a task panicked\" "))
        .collect();
    assert_eq!(panics.len(), 3, "{text}");
    for l in &panics {
        assert!(
            l.contains(" at=\"crates/sallyd/tests/panic_hook.rs:"),
            "{l}"
        );
        assert!(l.len() < MAX_LINE, "{}", l.len());
    }
    let (masked, cut, withheld) = (panics[0], panics[1], panics[2]);
    assert!(
        masked.contains(" payload=\"masked [REDACTED:HOOK_TOKEN] here\""),
        "control: the message, masked: {masked}"
    );
    assert!(!text.contains(&secret()), "the secret reached the oplog");
    assert!(cut.contains(" payload=\"cut vvv"), "control: {cut}");
    assert!(!cut.contains(&long), "the long message was not cut");
    // "cut " and the run: the first MAX_VALUE bytes shown, the rest counted.
    let dropped = "cut ".len() + long.len() - MAX_VALUE;
    let field = cut.split(" payload=\"").nth(1).unwrap();
    assert_eq!(
        field,
        format!("cut {}...(+{dropped} bytes)\"", "v".repeat(MAX_VALUE - 4)),
        "the cut payload"
    );
    assert!(
        withheld.contains(&format!(
            " payload=\"panic payload of {} bytes withheld\"",
            MAX_HELD + 1
        )),
        "{withheld}"
    );
    assert!(!withheld.contains("www"), "{withheld}");
}
