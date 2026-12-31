//! The `sally` binary on a recorded terminal: a pseudo-terminal that is its controlling terminal
//! and its stdin, and when a test gives it a width, its stdout too.

use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::termios::LocalModes;

use super::{Fake, stderr};

/// The question asked on a terminal.
pub const QUESTION: &str = "Start a session with this manifest? Type yes to start: ";

/// What `screen` says, each line of `sally`'s own that was broken there put together again.
#[allow(dead_code)] // Not every test binary that includes this module reads whole lines.
pub fn rejoined(screen: &str) -> String {
    screen.replace("\r\n  : ", "")
}

/// How long a step may take before the test gives up on it.
pub const WAIT: Duration = Duration::from_secs(20);

/// A home folder for the binary, holding the folder `p` the manifests mount. It lives under the
/// build's own temporary folder: a mount under `/tmp` or `$XDG_RUNTIME_DIR` is denylisted.
pub struct Home(pub PathBuf);

impl Home {
    pub fn new(tag: &str) -> Self {
        let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("sc-h-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("p")).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(d)
    }

    pub fn join(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    pub fn write(&self, rel: &str, text: &str) -> PathBuf {
        let p = self.join(rel);
        std::fs::write(&p, text).unwrap();
        p
    }

    /// `c` with this home's `$HOME` and XDG folders.
    pub fn apply<'c>(&self, c: &'c mut Command) -> &'c mut Command {
        c.env("HOME", &self.0)
            .env("XDG_CONFIG_HOME", self.0.join(".config"))
            .env("XDG_DATA_HOME", self.0.join(".local/share"))
            .env("XDG_STATE_HOME", self.0.join(".local/state"))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A pseudo-terminal: (controller, terminal).
fn pty() -> (std::fs::File, std::fs::File) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    // Closed in the run: a run that held it would keep its own terminal open once the test is gone.
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let controller = openpt(flags).unwrap();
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

/// A child that is killed and waited for when it is let go of before its end was seen, as a test
/// that fails does. `None` once its output was taken.
struct Running(Option<Child>);

impl Running {
    fn child(&mut self) -> &mut Child {
        self.0.as_mut().unwrap()
    }

    fn id(&self) -> u32 {
        self.0.as_ref().unwrap().id()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The rows that a terminal of `columns` shows once `written` was written on it: a carriage return
/// goes back to the first column, what comes next stands over what was there, and a full row goes on
/// in the next one.
#[allow(dead_code)] // Not every test binary that includes this module looks at the rows.
pub fn rows_shown(written: &str, columns: usize) -> Vec<String> {
    let mut rows: Vec<Vec<char>> = vec![Vec::new()];
    let mut column = 0;
    for c in written.chars() {
        if c == '\n' || (c != '\r' && column == columns) {
            rows.push(Vec::new());
            column = 0;
        }
        match c {
            '\n' => {}
            '\r' => column = 0,
            c => {
                let row = rows.last_mut().unwrap();
                if column == row.len() {
                    row.push(c);
                } else {
                    row[column] = c;
                }
                column += 1;
            }
        }
    }
    if rows.last().is_some_and(Vec::is_empty) {
        rows.pop();
    }
    rows.iter().map(|row| row.iter().collect()).collect()
}

/// A run of the binary whose stdin is a terminal that is also its controlling terminal
/// (`setsid --ctty`), with `ahead` already waiting in the terminal's input before it starts.
pub struct OnTerminal {
    child: Running,
    controller: std::fs::File,
    screen: Arc<Mutex<Vec<u8>>>,
    /// Copies the terminal's output into `screen`; it ends once the run's end closes the
    /// terminal's last descriptor.
    reader: std::thread::JoinHandle<()>,
}

impl OnTerminal {
    /// The binary with `args`; with `columns` its stdout is the terminal too, that wide.
    pub fn spawn(f: &Fake, h: &Home, args: &[String], ahead: &str, columns: Option<u16>) -> Self {
        Self::run(f, h, &[env!("CARGO_BIN_EXE_sally")], args, ahead, columns)
    }

    /// The binary with `args`, its stdout and its stderr both the terminal, `columns` wide.
    #[allow(dead_code)] // Not every test binary that includes this module draws on both.
    pub fn spawn_on_both(f: &Fake, h: &Home, args: &[String], ahead: &str, columns: u16) -> Self {
        let bin = env!("CARGO_BIN_EXE_sally");
        let run = ["sh", "-c", "exec \"$@\" 2>&1", "sh", bin];
        Self::run(f, h, &run, args, ahead, Some(columns))
    }

    /// `program` with `args`, a copy of the binary elsewhere.
    #[allow(dead_code)] // Not every test binary that includes this module runs a copy.
    pub fn spawn_copy(f: &Fake, h: &Home, program: &[&str], args: &[String]) -> Self {
        Self::run(f, h, program, args, "", None)
    }

    /// The binary with `args`, its stderr alone the terminal, `columns` wide; its stdout goes
    /// nowhere, as in `sally … > file`.
    #[allow(dead_code)] // Not every test binary that includes this module draws on one of them.
    pub fn spawn_on_err(f: &Fake, h: &Home, args: &[String], ahead: &str, columns: u16) -> Self {
        let bin = env!("CARGO_BIN_EXE_sally");
        let run = ["sh", "-c", "exec \"$@\" 2>&1 >/dev/null", "sh", bin];
        Self::run(f, h, &run, args, ahead, Some(columns))
    }

    /// The binary with `args` and an empty stdin; the terminal is its controlling one all the same.
    #[allow(dead_code)] // Not every test binary that includes this module takes stdin away.
    pub fn spawn_without_stdin(f: &Fake, h: &Home, args: &[String], ahead: &str) -> Self {
        let bin = env!("CARGO_BIN_EXE_sally");
        // The terminal stays open as another descriptor: closed by its last holder, it would end
        // the copier before the run writes to it.
        let run = ["sh", "-c", "exec \"$@\" 3<&0 </dev/null", "sh", bin];
        Self::run(f, h, &run, args, ahead, None)
    }

    /// `program` with `args`, a copy of the binary elsewhere, its stdout the terminal too, `columns`
    /// wide.
    #[allow(dead_code)] // Not every test binary that includes this module draws from a copy.
    pub fn spawn_copy_on(f: &Fake, h: &Home, program: &str, args: &[String], columns: u16) -> Self {
        Self::run(f, h, &[program], args, "", Some(columns))
    }

    /// The binary with `args` as `"$@"` of the shell script `script`, whose stdin, stdout and stderr
    /// are the terminal.
    #[allow(dead_code)] // Not every test binary that includes this module runs a shell.
    pub fn spawn_in_shell(f: &Fake, h: &Home, script: &str, args: &[String]) -> Self {
        let bin = env!("CARGO_BIN_EXE_sally");
        let script = format!("exec 2>&1; {script}");
        Self::run(f, h, &["sh", "-c", &script, "sh", bin], args, "", Some(80))
    }

    /// The terminal itself, for what another program writes there.
    #[allow(dead_code)] // Not every test binary that includes this module writes there itself.
    pub fn terminal(&self) -> std::fs::File {
        let name = rustix::pty::ptsname(&self.controller, Vec::new()).unwrap();
        let mut open = std::fs::OpenOptions::new();
        open.write(true)
            .custom_flags(rustix::fs::OFlags::NOCTTY.bits().cast_signed());
        open.open(name.to_str().unwrap()).unwrap()
    }

    /// The end that types, for a thread that types more than the terminal has room for.
    #[allow(dead_code)] // Not every test binary that includes this module types that much.
    pub fn controller(&self) -> std::fs::File {
        self.controller.try_clone().unwrap()
    }

    /// `program`, whose last word is the binary, with `args`.
    fn run(
        f: &Fake,
        h: &Home,
        program: &[&str],
        args: &[String],
        ahead: &str,
        columns: Option<u16>,
    ) -> Self {
        let (mut controller, terminal) = pty();
        controller.write_all(ahead.as_bytes()).unwrap();
        let out = columns.map(|ws_col| {
            let size = rustix::termios::Winsize {
                ws_row: 24,
                ws_col,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            rustix::termios::tcsetwinsize(&terminal, size).unwrap();
            terminal.try_clone().unwrap()
        });
        let mut c = Command::new("setsid");
        c.arg("--ctty")
            .arg("--wait")
            .args(program)
            .args(args)
            .env("XDG_RUNTIME_DIR", &f.runtime)
            .stdin(terminal)
            .stdout(out.map_or_else(Stdio::piped, Stdio::from))
            .stderr(Stdio::piped());
        let child = Running(Some(h.apply(&mut c).spawn().unwrap()));
        // It holds the terminal open: the copier below sees the end once only the run is left.
        drop(c);
        let screen: Arc<Mutex<Vec<u8>>> = Arc::default();
        let (mut reader, shown) = (controller.try_clone().unwrap(), Arc::clone(&screen));
        let copier = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok(n @ 1..) = reader.read(&mut buf) {
                shown.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        Self {
            child,
            controller,
            screen,
            reader: copier,
        }
    }

    /// What the terminal showed so far.
    fn screen(&self) -> String {
        String::from_utf8_lossy(&self.screen.lock().unwrap()).into_owned()
    }

    /// Waits until the question of a launch is on the terminal and is read.
    pub fn asked(&self) -> String {
        self.asks(QUESTION)
    }

    /// Waits until `question` is on the terminal and is read: what is typed before that is
    /// discarded.
    pub fn asks(&self, question: &str) -> String {
        let screen = self.shows(question);
        self.modes_once("reading the answer", |m| m.contains(LocalModes::ISIG));
        screen
    }

    /// Waits until `text` is on the terminal; what it showed by then.
    pub fn shows(&self, text: &str) -> String {
        let end = Instant::now() + WAIT;
        loop {
            let s = self.screen();
            if s.contains(text) {
                return s;
            }
            assert!(Instant::now() < end, "no {text:?} on the terminal: {s:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The binary's process (`setsid` becomes the binary: the child leads no process group, so it
    /// does not fork). After [`Self::spawn_in_shell`] it is the shell's.
    #[allow(dead_code)] // Not every test binary that includes this module asks.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The largest core dump the run may leave, soft and hard, as the kernel has it now.
    #[allow(dead_code)] // Not every test binary that includes this module asks.
    pub fn core_limits(&self) -> [String; 2] {
        let limits = std::fs::read_to_string(format!("/proc/{}/limits", self.pid())).unwrap();
        let line = limits
            .lines()
            .find_map(|l| l.strip_prefix("Max core file size"));
        let mut words = line.unwrap().split_whitespace().map(ToOwned::to_owned);
        [words.next().unwrap(), words.next().unwrap()]
    }

    pub fn answer(&mut self, line: &str) {
        self.controller.write_all(line.as_bytes()).unwrap();
    }

    /// The terminal's local modes (echo, line editing, signal keys) as they are now, also once the
    /// run has ended.
    #[allow(dead_code)] // Not every test binary that includes this module asks.
    pub fn modes(&self) -> LocalModes {
        rustix::termios::tcgetattr(&self.controller)
            .unwrap()
            .local_modes
    }

    /// Waits until the terminal's local modes are as `are` says; those it had then.
    #[allow(dead_code)] // Not every test binary that includes this module asks.
    pub fn modes_once(&self, what: &str, are: impl Fn(LocalModes) -> bool) -> LocalModes {
        let end = Instant::now() + WAIT;
        loop {
            let now = self.modes();
            if are(now) {
                return now;
            }
            let screen = self.screen();
            assert!(Instant::now() < end, "not {what}: {now:?}, {screen:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Whether the run goes on.
    #[allow(dead_code)] // Not every test binary that includes this module asks.
    pub fn runs(&mut self) -> bool {
        self.child.child().try_wait().unwrap().is_none()
    }

    /// The signal that ends the run, or `None` if it ends by itself.
    #[allow(dead_code)] // Not every test binary that includes this module sends one.
    pub fn ended_by(&mut self) -> Option<i32> {
        let end = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.child().try_wait().unwrap() {
                return status.signal();
            }
            assert!(Instant::now() < end, "it goes on: {:?}", self.screen());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// What the terminal showed, for a run that has ended: everything it wrote is on the screen once
    /// the copier has seen the terminal close (bounded: a copier still running after the wait leaves
    /// the screen as read).
    pub fn whole_screen(&self) -> String {
        let end = Instant::now() + WAIT;
        while !self.reader.is_finished() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        self.screen()
    }

    /// The exit code and stderr, once the run ends.
    pub fn end(self) -> (Option<i32>, String) {
        let (code, err, _) = self.end_seen();
        (code, err)
    }

    /// [`end`](Self::end), and what the terminal showed by then.
    pub fn end_seen(mut self) -> (Option<i32>, String, String) {
        let end = Instant::now() + WAIT;
        while self.child.child().try_wait().unwrap().is_none() {
            assert!(
                Instant::now() < end,
                "the run did not end: {:?}",
                self.screen()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let screen = self.whole_screen();
        let o = self.child.0.take().unwrap().wait_with_output().unwrap();
        (o.status.code(), stderr(&o), screen)
    }
}
