//! Task 12: the `sallyd` binary's startup, single instance and shutdown.
//!
//! Each test runs the real binary with a private `$HOME`, `$XDG_*` directories and so a private,
//! empty podman store: its `remove_orphans` never sees another test's (or the user's)
//! containers. Podman starts a pause process for the private runtime directory; it is killed
//! when the test ends.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

mod common;
use common::container::{podman, test_runtime};
use sally_core::config::{PODMAN_PATH_FIELD, RUNTIME_PATH_FIELD};

static N: AtomicU32 = AtomicU32::new(0);

/// A private environment for one `sallyd`.
struct Env {
    root: PathBuf,
}

impl Env {
    fn new() -> Self {
        let n = N.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("d-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["home", "run", "data", "config/sallyport"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let root = std::fs::canonicalize(&root).unwrap();
        // Modes set whatever the umask: config.toml and images.lock are trusted files, refused
        // under a folder others can write.
        for (d, mode) in [
            ("", 0o755),
            ("run", 0o700),
            ("data", 0o755),
            ("config", 0o755),
            ("config/sallyport", 0o700),
        ] {
            std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let config = root.join("config/sallyport/config.toml");
        std::fs::write(
            &config,
            format!(
                "[sandbox]\nruntime_path = \"{}\"\n",
                test_runtime().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self { root }
    }

    fn state(&self) -> PathBuf {
        self.root.join("run/sallyport")
    }

    fn sallyd(&self) -> Command {
        self.command(Command::new(env!("CARGO_BIN_EXE_sallyd")))
    }

    /// `c` (`sallyd`, or a tracer that runs it) with the private environment.
    fn command(&self, mut c: Command) -> Command {
        c.env_clear()
            .env("HOME", self.root.join("home"))
            .env("XDG_RUNTIME_DIR", self.root.join("run"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        c
    }

    /// Starts `sallyd` and waits until `control.sock` exists.
    fn start(&self) -> Guard {
        self.serving(Guard::spawn(self.sallyd()))
    }

    /// `child`, a `sallyd` of this environment, once `control.sock` exists.
    fn serving(&self, child: Guard) -> Guard {
        self.served_or_ended(child)
            .unwrap_or_else(|(status, stderr)| panic!("sallyd exited {status}: {stderr}"))
    }

    /// `child`, a `sallyd` of this environment, once `control.sock` exists; or how it ended, and
    /// its stderr, when it ended first.
    fn served_or_ended(
        &self,
        mut child: Guard,
    ) -> Result<Guard, (std::process::ExitStatus, String)> {
        let sock = self.state().join("control.sock");
        let end = Instant::now() + Duration::from_secs(60);
        while !sock.exists() {
            if let Some(status) = child.try_wait() {
                return Err((status, child.stderr()));
            }
            assert!(Instant::now() < end, "control.sock never appeared");
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(child)
    }

    /// `sallyd`'s data folder, made as `sallyd` makes it (0700).
    fn make_data_folder(&self) -> PathBuf {
        let data = self.root.join("data/sallyport");
        make_folder(&data);
        data
    }
}

/// The folder `path`, new, 0700.
fn make_folder(path: &Path) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// The file `path` holding `text`, 0600, as the install step leaves `images.lock`.
fn write_lock(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A child process (`sallyd`, or strace running it) that a failed assertion cannot leak: on drop
/// its own children and then it are killed and reaped, so no `sallyd` keeps its lock.
struct Guard(Option<Child>);

impl Guard {
    fn spawn(mut c: Command) -> Self {
        Self(Some(c.spawn().unwrap()))
    }

    fn child(&mut self) -> &mut Child {
        self.0.as_mut().unwrap()
    }

    fn id(&mut self) -> u32 {
        self.child().id()
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child().try_wait().unwrap()
    }

    /// Waits for the exit; its status and stderr.
    fn finish(mut self) -> std::process::Output {
        self.0.take().unwrap().wait_with_output().unwrap()
    }

    fn stderr(self) -> String {
        String::from_utf8_lossy(&self.finish().stderr).into_owned()
    }

    /// Its stderr line by line as it is written, to the end; `finish` then has none of it.
    fn log_lines(&mut self) -> std::sync::mpsc::Receiver<String> {
        use std::io::BufRead;
        let log = std::io::BufReader::new(self.child().stderr.take().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in log.lines().map_while(Result::ok) {
                // Read on when nobody listens: a full pipe would hold the daemon.
                let _ = tx.send(line);
            }
        });
        rx
    }

    /// The pids of its direct children.
    fn children(&mut self) -> Vec<i32> {
        let id = self.id();
        std::fs::read_to_string(format!("/proc/{id}/task/{id}/children"))
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|p| p.parse().ok())
            .collect()
    }

    fn signal(&mut self, s: rustix::process::Signal) {
        signal(i32::try_from(self.id()).unwrap(), s);
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.0.is_none() {
            return;
        }
        // A tracee outlives a killed strace: its children go first.
        for p in self.children() {
            signal(p, rustix::process::Signal::KILL);
        }
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn signal(pid: i32, s: rustix::process::Signal) {
    if let Some(p) = rustix::process::Pid::from_raw(pid) {
        let _ = rustix::process::kill_process(p, s);
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // The real podman, not a test's wrapper that refuses `rm`, and before the store goes: the
        // conmon of a container that never started waits for its start for good.
        if self.root.join("data/containers").exists() {
            let mut rm = Command::new("podman");
            rm.args(["rm", "--all", "--force", "--time", "0"]);
            let _ = self.command(rm).output();
        }
        let pid = self.root.join("run/libpod/tmp/pause.pid");
        if let Some(pid) = std::fs::read_to_string(pid)
            .ok()
            .and_then(|p| p.trim().parse::<i32>().ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
        let end = Instant::now() + MONITORS_END;
        let mut left = monitors_of(&self.root);
        while !left.is_empty() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
            left = monitors_of(&self.root);
        }
        let _ = podman(&["unshare", "rm", "-rf", "--", self.root.to_str().unwrap()]);
        // A second panic would end the test binary and hide the first.
        if !std::thread::panicking() {
            assert!(left.is_empty(), "conmon left behind: {left:?}");
        }
    }
}

/// How long the `conmon` of a removed container may take to end, on a slow machine too.
const MONITORS_END: Duration = Duration::from_secs(20);

/// The pids of the `conmon`s whose files are under `root`.
fn monitors_of(root: &Path) -> Vec<i32> {
    let under = format!("{}/", root.display());
    let of_root = |pid: &i32| {
        let line = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let line = String::from_utf8_lossy(&line);
        let program = line.split('\0').next().unwrap_or_default();
        program.ends_with("conmon") && line.contains(&under)
    };
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .filter(of_root)
        .collect()
}

fn terminate(child: &mut Guard) {
    child.signal(rustix::process::Signal::TERM);
}

/// The value of `field:` in `/proc/<pid>/status`.
fn status_field(pid: u32, field: &str) -> String {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    status
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{field}:")))
        .unwrap()
        .trim()
        .to_owned()
}

/// One `sallyd` per user. A second one exits non-zero naming the lock; the first keeps
/// serving and stops cleanly on SIGTERM, closing `control.sock`.
#[test]
fn a_second_sallyd_exits_already_running() {
    let env = Env::new();
    let mut first = env.start();
    let second = env.sallyd().output().unwrap();
    assert!(!second.status.success());
    let err = String::from_utf8_lossy(&second.stderr);
    assert!(err.contains("already running"), "{err}");
    assert!(env.state().join("control.sock").exists());
    terminate(&mut first);
    let out = first.finish();
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    assert!(log.contains("\"stopped\""), "{log}");
    assert!(!env.state().join("control.sock").exists());
}

/// RT-FS-15 through the CLI against the real daemon: a session's kept stage
/// (one stopped before this `sallyd` started) is listed through `control.sock` by the CLI's own
/// code, its sandbox-chosen names escaped: the exact bytes `sally session changes` prints.
/// Also the control socket's wiring in `serve`: the sessions directory, an unknown session,
/// a rejected manifest. Controls: `sallyd`'s path escaping (`control_methods::change`) for the
/// bytes; the CLI's clean-check has its own test (sally-cli `tests/cli.rs`).
#[test]
fn rt_fs_15_a_kept_stage_is_listed_escaped_through_the_cli() {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::DirBuilderExt as _;
    let env = Env::new();
    let data = env.root.join("data/sallyport");
    let upper = data.join("sessions/s-kept/stage/0/upper");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&upper)
        .unwrap();
    std::fs::write(
        upper.join(std::ffi::OsStr::from_bytes(b"a\n\x1b[2J\xff")),
        b"x",
    )
    .unwrap();
    std::fs::write(upper.join("ok.txt"), b"x").unwrap();
    let mut d = env.start();
    let kept = || std::fs::read_dir(&upper).unwrap().count();
    assert_eq!(kept(), 2, "startup left the kept stage alone (SI-11)");
    let mut c = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut o = sally_cli::commands::Out {
        out: &mut out,
        err: &mut err,
    };
    let code = sally_cli::commands::session_changes(&mut c, "s-kept", &mut o);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "written mounts[0] a\\x0a\\x1b[2J\\xff\nwritten mounts[0] ok.txt\n",
        "{}",
        String::from_utf8_lossy(&err)
    );
    assert_eq!(code, sally_cli::EXIT_OK);
    assert_eq!(kept(), 2, "listing changed nothing");
    let mut o = sally_cli::commands::Out {
        out: &mut Vec::new(),
        err: &mut err,
    };
    assert_eq!(
        sally_cli::commands::session_changes(&mut c, "s-gone", &mut o),
        sally_cli::EXIT_REFUSED
    );
    assert_eq!(
        sally_cli::commands::session_list(&mut c, &mut o),
        sally_cli::EXIT_OK
    );
    let refused = c.call(
        "sessions.create",
        serde_json::json!({"manifest": "bogus: 1\n"}),
    );
    assert!(
        matches!(&refused, Err(sally_cli::client::Error::Refused(d)) if d.reason == "manifest-invalid"),
        "{refused:?}"
    );
    let err = String::from_utf8(err).unwrap();
    assert_eq!(err, "sally: refused: unknown-session\n");
    drop(c);
    terminate(&mut d);
    let out = d.finish();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let audit = std::fs::read_to_string(
        std::fs::read_dir(data.join("audit"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .expect("the audit log"),
    )
    .unwrap();
    for event in ["rpc.request", "session.refuse", "manifest.refuse"] {
        assert!(audit.contains(&format!("\"{event}\"")), "{event}: {audit}");
    }
}

/// RT-AG-08b (from a security re-review): `serve` starts the periodic orphan sweep, at its
/// production period, after it serves; and the installation id whose label the sweep matches is
/// kept 0600 in this daemon's own (private) state directory. That the running sweep matches that
/// id is not shown here: nothing in the log names it. Control: by hand, the `crash.spawn` of the
/// sweep taken out of `serve` fails it.
#[test]
fn rt_ag_08b_the_daemon_starts_its_orphan_sweep_with_its_own_installation_id() {
    let env = Env::new();
    let mut d = env.start();
    // `start` returned once control.sock exists, which serve binds after the id is created.
    let id_file = env.root.join("data/sallyport/installation");
    // The sweep's first line is written as soon as its task runs, before its first period.
    let started = "\"orphan sweep started\"";
    let lines = d.log_lines();
    let end = Instant::now() + Duration::from_secs(30);
    let mut log = String::new();
    while !log.contains(started) {
        let left = end.saturating_duration_since(Instant::now());
        let line = lines
            .recv_timeout(left)
            .unwrap_or_else(|e| panic!("the orphan sweep was never started ({e}): {log}"));
        log.push_str(&line);
        log.push('\n');
    }
    terminate(&mut d);
    let out = d.finish();
    let rest: Vec<String> = lines.iter().collect();
    assert!(out.status.success(), "{log}{rest:?}");
    let serving = log.find("\"serving\"").expect("serving");
    let sweep = log.find(started).unwrap();
    assert!(serving < sweep, "{log}");
    let line = log[sweep..].lines().next().unwrap();
    assert!(line.contains("period_secs=\"60\""), "{line}");
    let meta = std::fs::metadata(&id_file).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let id = std::fs::read_to_string(&id_file).unwrap();
    assert!(
        sallyd::sandbox::Installation::parse(id.trim_end()).is_ok(),
        "{id:?}"
    );
}

/// Security review M3: SIGHUP and SIGQUIT stop `sallyd` as SIGTERM does (cleanly, `control.sock`
/// removed), never by their default action.
#[test]
fn hangup_and_quit_stop_cleanly() {
    for (sig, name) in [
        (rustix::process::Signal::HUP, "SIGHUP"),
        (rustix::process::Signal::QUIT, "SIGQUIT"),
    ] {
        let env = Env::new();
        let mut d = env.start();
        d.signal(sig);
        let out = d.finish();
        let log = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{name}: {log}");
        assert!(log.contains(&format!("why=\"{name}\"")), "{log}");
        assert!(log.contains("\"stopped\""), "{log}");
        assert!(!env.state().join("control.sock").exists());
    }
}

/// The startup hardening, on the running daemon: umask 077, no core dumps, not dumpable (the
/// entries under its `/proc/<pid>` belong to root; the directory itself keeps the task's owner),
/// the locked directory 0700, and `control.sock` 0600, bound through `/proc/self/fd` although
/// the process is not dumpable.
#[test]
fn the_running_daemon_is_hardened() {
    let env = Env::new();
    let mut child = env.start();
    let pid = child.id();
    assert_eq!(status_field(pid, "Umask"), "0077");
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let core = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap();
    let cols: Vec<&str> = core.split_whitespace().collect();
    // Not 0: a host whose crashes go to a program ignores that, and podman inherits the limit.
    assert_eq!(cols.get(4..6), Some(&["1", "1"][..]), "{core}");
    let me = rustix::process::getuid().as_raw();
    assert_eq!(std::fs::metadata(format!("/proc/{pid}")).unwrap().uid(), me);
    assert_eq!(
        std::fs::symlink_metadata(format!("/proc/{pid}/fd"))
            .unwrap()
            .uid(),
        0
    );
    let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&env.state()), 0o700);
    assert_eq!(mode(&env.state().join("control.sock")), 0o600);
    terminate(&mut child);
    assert!(child.finish().status.success());
}

/// Started where no process may have a core limit above 0, `sallyd` cannot give podman the 1 that
/// keeps a crash from leaving a dump (RT-FS-27). It refuses the start, says why and how to raise
/// the limit, and makes nothing. The control: the same start under a hard limit of 1.
#[test]
fn a_hard_core_limit_of_zero_refuses_the_start() {
    let under = |limit: &str| {
        let env = Env::new();
        let mut c = Command::new("prlimit");
        c.arg(format!("--core={limit}"))
            .arg(env!("CARGO_BIN_EXE_sallyd"));
        let child = Guard::spawn(env.command(c));
        let end = env.served_or_ended(child);
        (env, end)
    };
    let (env, end) = under("0:0");
    let (status, stderr) = end.err().expect("sallyd serves under a hard limit of 0");
    assert_eq!(status.code(), Some(1), "{stderr}");
    for part in ["hard limit", "core", "limits.conf", "LimitCORE"] {
        assert!(stderr.contains(part), "no {part:?} in {stderr}");
    }
    assert!(!env.state().exists());
    let (_env, end) = under("0:1");
    let mut child = end.unwrap_or_else(|(status, err)| panic!("the control: {status}: {err}"));
    terminate(&mut child);
    assert!(child.finish().status.success());
}

/// Whether `wanted` is in the writable memory of the process `pid`, as another process of the same
/// user finds it: in the regions that `maps` lists, each read through `mem`.
fn in_memory(pid: u32, wanted: &[u8]) -> std::io::Result<bool> {
    use std::os::unix::fs::FileExt as _;
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let mem = std::fs::File::open(format!("/proc/{pid}/mem"))?;
    let regions = maps.lines().filter_map(|l| {
        let (range, rest) = l.split_once(' ')?;
        let (from, to) = range.split_once('-')?;
        let number = |text| u64::from_str_radix(text, 16).ok();
        rest.starts_with("rw")
            .then_some((number(from)?, number(to)?))
    });
    for (from, to) in regions {
        let mut held = vec![0; usize::try_from(to - from).unwrap()];
        // A region that is gone by now has nothing.
        if mem.read_exact_at(&mut held, from).is_ok()
            && held.windows(wanted.len()).any(|w| w == wanted)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The key of a recording that a client is sending cannot be read from `sallyd`'s memory by another
/// process of the user: the create's frame is there but for its end, so `sallyd` holds the key as
/// it came. Control: the same reader finds it in a process that is not hardened and that was given
/// the same bytes.
#[test]
fn rt_aud_08_a_recordings_key_cannot_be_read_from_sallyd() {
    use std::io::{BufRead as _, Read as _, Write as _};
    let env = Env::new();
    let mut child = env.start();
    let key = "5a17".repeat(16);
    let params = serde_json::json!({
        "manifest": "",
        "recording": {"key": key, "locked": "00", "public_key_sha256": "0".repeat(64)},
    });
    let frame = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "sessions.create", "params": params,
    })
    .to_string();
    let sock = env.state().join("control.sock");
    let mut client = std::os::unix::net::UnixStream::connect(sock).unwrap();
    // In one write behind a whole request: once that is answered, `sallyd` has read both.
    let first = r#"{"jsonrpc": "2.0", "id": 0, "method": "sessions.list", "params": {}}"#;
    client
        .write_all(format!("{first}\n{frame}").as_bytes())
        .unwrap();
    let mut from_sallyd = std::io::BufReader::new(client.try_clone().unwrap());
    let mut reply = String::new();
    from_sallyd.read_line(&mut reply).unwrap();
    assert!(reply.contains("result"), "{reply}");
    let refused = in_memory(child.id(), key.as_bytes()).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);

    let mut plain = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut given = plain.stdin.take().unwrap();
    given.write_all(frame.as_bytes()).unwrap();
    let mut back = vec![0; frame.len()];
    let from = plain.stdout.as_mut().unwrap();
    from.read_exact(&mut back).unwrap();
    let found = in_memory(plain.id(), key.as_bytes());
    drop(given);
    plain.wait().unwrap();
    assert!(found.unwrap(), "control: the reader finds nothing");

    // It was a frame that `sallyd` takes: with its end it is answered, as a create.
    client.write_all(b"\n").unwrap();
    reply.clear();
    from_sallyd.read_line(&mut reply).unwrap();
    assert!(reply.contains("manifest-invalid"), "{reply}");
    terminate(&mut child);
    assert!(child.finish().status.success());
}

/// One `execve` of `sallyd`'s own, as strace writes it.
#[derive(Debug)]
struct Start {
    /// Its arguments, the name first, as one text.
    argv: String,
    env: Vec<String>,
}

/// What the first thread of a `sallyd` did, of the calls [`TRACED`].
#[derive(Debug)]
struct Trace {
    /// Its `execve`s, oldest first.
    starts: Vec<Start>,
    /// The names of the other calls before the last `execve`, and after it.
    before: Vec<String>,
    after: Vec<String>,
}

/// The calls that start a program, a thread or a child, take a lock, or make or bind a socket.
const TRACED: &str = "trace=execve,clone,clone3,flock,socket,socketpair,bind";

/// The trace of a start with `vars` added to the private environment and two arguments, which
/// `sallyd` does not read. It is started through a link, so that its name is not its binary's path.
fn starts_with(vars: &[(&str, &str)]) -> Trace {
    let env = Env::new();
    let trace = env.root.join("trace");
    let link = env.root.join("named-sallyd");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_sallyd"), &link).unwrap();
    let mut strace = Command::new("strace");
    // No `-f`: `sallyd`'s own process only.
    strace
        .args(["-qq", "-v", "-s", "4096", "-e", TRACED, "-e"])
        .args(["signal=none", "-o"])
        .arg(&trace)
        .arg(&link)
        .args(["one", "two words"]);
    let mut c = env.command(strace);
    c.envs(vars.iter().copied());
    let mut tracer = Guard::spawn(c);
    let sock = env.state().join("control.sock");
    let end = Instant::now() + Duration::from_secs(60);
    while !sock.exists() {
        if let Some(status) = tracer.try_wait() {
            panic!("sallyd exited {status}: {}", tracer.stderr());
        }
        assert!(Instant::now() < end, "control.sock never appeared");
        std::thread::sleep(Duration::from_millis(50));
    }
    let sallyd = *tracer.children().first().expect("strace runs sallyd");
    signal(sallyd, rustix::process::Signal::TERM);
    let _ = tracer.finish();
    let trace = std::fs::read_to_string(&trace).unwrap();
    let lines: Vec<&str> = trace.lines().collect();
    let is_exec = |l: &&str| l.starts_with("execve(\"");
    let last = lines.iter().rposition(is_exec).expect("an execve");
    let calls = |lines: &[&str]| {
        lines
            .iter()
            .filter(|l| !is_exec(l))
            .map(|l| l.split('(').next().unwrap_or_default().to_owned())
            .collect()
    };
    let starts = lines
        .iter()
        .filter(|l| is_exec(l))
        .map(|l| {
            let (call, vars) = l.rsplit_once(", [").expect("the environment");
            let (vars, _) = vars.rsplit_once(']').expect("the environment's end");
            let (_, argv) = call.split_once(", [").expect("the arguments");
            Start {
                argv: argv.to_owned(),
                env: vars
                    .split(", ")
                    .map(|v| v.trim_matches('"').to_owned())
                    .collect(),
            }
        })
        .collect();
    Trace {
        starts,
        before: calls(&lines[..last]),
        after: calls(&lines[last..]),
    }
}

/// How the names of the allocator's variables and of the mark of a restart begin.
const ALLOCATOR_NAMES: [&str; 3] = ["MALLOC_", "GLIBC_TUNABLES", "SALLYD_RESTARTED"];

/// The variables of the allocator in `env`, and the mark of a restart.
fn allocator_vars(env: &[String]) -> Vec<&str> {
    let mut vars: Vec<&str> = env.iter().map(String::as_str).collect();
    vars.retain(|v| ALLOCATOR_NAMES.iter().any(|o| v.starts_with(o)));
    vars.sort_unstable();
    vars
}

/// The `sallyd` that serves has its allocator settings and none of glibc's variables that would
/// override them, started with none of them or with all; the bound on a chat body's memory rests on
/// them (RT-INF-03). It starts itself again for that, once, with its arguments and the rest of its
/// environment kept, before it has started a thread, taken a lock or made a socket. Controls:
/// in-test, one started with the settings does not start itself again, and the trace shows a thread
/// or child, the lock and a bound socket once the restarted one goes on.
#[test]
fn sallyd_serves_with_its_own_allocator_settings() {
    let own = ["MALLOC_MMAP_THRESHOLD_=131072", "SALLYD_RESTARTED=1"];
    let hostile = [
        ("GLIBC_TUNABLES", "glibc.malloc.mmap_threshold=33554432"),
        ("MALLOC_MMAP_MAX_", "0"),
        ("MALLOC_MMAP_THRESHOLD_", "33554432"),
        ("MALLOC_TOP_PAD_", "1048576"),
        ("MALLOC_TRIM_THRESHOLD_", "33554432"),
    ];
    let threshold = [("MALLOC_MMAP_THRESHOLD_", "131072")];
    let [plain, set, right] = std::thread::scope(|s| {
        [&[][..], &hostile, &threshold]
            .map(|vars| s.spawn(move || starts_with(vars)))
            .map(|t| t.join().unwrap())
    });
    for (trace, before) in [(&plain, 0), (&set, hostile.len())] {
        assert_eq!(trace.before, [""; 0], "called before the restart");
        for call in [&["clone", "clone3"][..], &["flock"], &["socket"], &["bind"]] {
            assert!(
                call.iter().any(|c| trace.after.iter().any(|a| a == c)),
                "control: no {call:?} after the restart in {:?}",
                trace.after
            );
        }
        let starts = &trace.starts;
        assert_eq!(starts.len(), 2, "{starts:?}");
        let [first, again] = [&starts[0], &starts[1]];
        assert_eq!(allocator_vars(&first.env).len(), before, "control");
        assert_eq!(allocator_vars(&again.env), own);
        assert!(
            first
                .argv
                .ends_with(r#"/named-sallyd", "one", "two words"]"#),
            "control: {first:?}"
        );
        assert_eq!(again.argv, first.argv);
        let rest = |env: &[String]| {
            let ours: Vec<String> = allocator_vars(env)
                .iter()
                .map(|v| (*v).to_owned())
                .collect();
            let mut rest = env.to_vec();
            rest.retain(|v| !ours.contains(v));
            rest.sort_unstable();
            rest
        };
        assert_eq!(rest(&again.env), rest(&first.env));
    }
    assert_eq!(right.starts.len(), 1, "control: {right:?}");
    assert_eq!(allocator_vars(&right.starts[0].env), own[..1]);
}

/// A `sallyd` that cannot get its allocator settings never serves: one that has started itself
/// again and still lacks them, and one whose binary is gone when it is to start again. Each
/// refuses the start by name and makes nothing in the runtime directory. Control:
/// `sallyd_serves_with_its_own_allocator_settings`.
#[test]
fn a_sallyd_without_its_allocator_settings_refuses_the_start() {
    let env = Env::new();
    let refused = |c: Command, why: &str| {
        let mut child = Guard::spawn(c);
        // One that was not refused would serve, and never end by itself.
        let end = Instant::now() + Duration::from_secs(20);
        while child.try_wait().is_none() {
            assert!(
                Instant::now() < end,
                "sallyd still runs, not refused: {why}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let out = child.finish();
        let log = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{log}");
        assert!(log.contains(why), "{log}");
        assert!(!env.state().exists(), "{log}");
    };
    let mut again = env.sallyd();
    again.env("SALLYD_RESTARTED", "1");
    refused(again, "MALLOC_MMAP_THRESHOLD_ is still wrong");
    // Its file has no name any more; this test's descriptor still starts it.
    let copy = env.root.join("sallyd");
    std::fs::copy(env!("CARGO_BIN_EXE_sallyd"), &copy).unwrap();
    let open = std::fs::File::open(&copy).unwrap();
    std::fs::remove_file(&copy).unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&open);
    let nameless = format!("/proc/{}/fd/{fd}", std::process::id());
    refused(
        env.command(Command::new(nameless)),
        "could not start itself again",
    );
}

/// A stale `control.sock` and stale session socket directories from a previous `sallyd`
/// are removed under the lock before the new socket is bound; the sessions' data under the data
/// root stays.
#[test]
fn stale_sockets_are_removed_at_startup() {
    let env = Env::new();
    std::fs::create_dir_all(env.state().join("sessions/old/harness")).unwrap();
    std::fs::set_permissions(env.state(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(env.state().join("control.sock"), b"stale").unwrap();
    let data = env.root.join("data/sallyport");
    std::fs::create_dir_all(data.join("sessions/old/stage/0/upper")).unwrap();
    std::fs::write(data.join("sessions/old/stage/0/upper/kept"), b"k").unwrap();
    for d in [data.clone(), data.join("sessions")] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    // `start` returns once control.sock exists; the stale file is a regular file, so wait for a
    // socket.
    let mut child = Guard::spawn(env.sallyd());
    let sock = env.state().join("control.sock");
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        use std::os::unix::fs::FileTypeExt;
        if std::fs::symlink_metadata(&sock).is_ok_and(|m| m.file_type().is_socket()) {
            break;
        }
        if let Some(status) = child.try_wait() {
            panic!("sallyd exited {status}: {}", child.stderr());
        }
        assert!(Instant::now() < end, "control.sock never became a socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!env.state().join("sessions").exists());
    assert!(data.join("sessions/old/stage/0/upper/kept").exists());
    terminate(&mut child);
    assert!(child.finish().status.success());
}

/// A stop that went on without its entries, of a `sallyd` that ended before they were written:
/// the next start writes `session.unaudited_stop` from the note it left, in the session's name,
/// and removes the note. The start after that writes none. A file there that is not a note
/// refuses the start and is named, and nothing is bound.
#[test]
fn a_start_writes_the_entry_of_a_stop_that_went_on_without_its_own() {
    let env = Env::new();
    let folder = env.state().join("unaudited");
    make_folder(&env.state());
    make_folder(&folder);
    let args = r#""event":"sandbox.stop","reason":"timeout","at":"2026-12-26T04:05:06.007Z""#;
    std::fs::write(folder.join("s-1"), format!(r#"{{"session":"s-1",{args}}}"#)).unwrap();
    let audit = env.root.join("data/sallyport/audit");
    let written = || {
        let logs = std::fs::read_dir(&audit)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .map(|p| std::fs::read_to_string(p).unwrap());
        String::from_iter(logs)
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|e| e["event"] == "session.unaudited_stop")
            .collect::<Vec<_>>()
    };
    for start in ["with the note", "without it"] {
        let mut child = env.start();
        let entries = written();
        assert_eq!(entries.len(), 1, "{start}: {entries:?}");
        assert_eq!(entries[0]["session"], "s-1");
        assert_eq!(entries[0]["actor"], "sallyd");
        let want: serde_json::Value = serde_json::from_str(&format!("{{{args}}}")).unwrap();
        assert_eq!(entries[0]["args"], want);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0, "{start}");
        terminate(&mut child);
        assert!(child.finish().status.success());
    }
    std::fs::write(folder.join("s-2"), b"{}").unwrap();
    let out = env.sallyd().output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unaudited/s-2"), "{err}");
    assert!(!env.state().join("control.sock").exists());
    assert!(folder.join("s-2").exists());
}

/// The runtime directory check at startup: a runtime directory others can enter is refused, and
/// nothing is bound.
#[test]
fn a_loose_state_directory_refuses_start() {
    let env = Env::new();
    std::fs::create_dir(env.state()).unwrap();
    std::fs::set_permissions(env.state(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = env.sallyd().output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("0700"), "{err}");
    assert!(!env.state().join("control.sock").exists());
}

/// `images.lock` is read at start through the reader of trusted files. A lock another could have
/// changed (its mode, its links, its folder) and a malformed one each refuse the start, each
/// fault alone in an environment of its own: the error names the file or the folder and the
/// check, and nothing is bound. No well-formed lock is as long as the bound, so the case of the
/// size, and that of the FIFO, which holds no text, rest on the check that is named. The size is
/// checked at two places (before and after the read) and the digits at two (the lock's parser and
/// the image reference's): each of those cases holds the two together. Control, first: the user's
/// own lock at 0600 starts `sallyd`.
#[test]
fn rt_sup_09_a_bad_images_lock_refuses_start() {
    /// `sallyport-<role>` with a digest of `digits`, as one line of the lock.
    fn line(key: &str, role: &str, digits: &str) -> String {
        format!("{key}=localhost/sallyport-{role}@sha256:{digits}\n")
    }
    let good = line("workspace", "workspace", &"a".repeat(64));

    let env = Env::new();
    write_lock(&env.make_data_folder().join("images.lock"), &good);
    let mut daemon = env
        .served_or_ended(Guard::spawn(env.sallyd()))
        .unwrap_or_else(|(status, stderr)| panic!("control: sallyd exited {status}: {stderr}"));
    terminate(&mut daemon);
    let out = daemon.finish();
    assert!(
        out.status.success(),
        "control: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // `sallyd`'s start in `env` is refused, with the lock's path and `why`.
    let refused = |fault: &str, env: &Env, why: &str| {
        let lock = env.root.join("data/sallyport/images.lock");
        let Err((status, stderr)) = env.served_or_ended(Guard::spawn(env.sallyd())) else {
            panic!("{fault}: sallyd started");
        };
        assert!(!status.success(), "{fault}: {status}");
        assert!(
            stderr.contains(&format!("{}: {why}", lock.display())),
            "{fault}: {stderr}"
        );
        assert!(!env.state().join("control.sock").exists(), "{fault}");
    };

    let bad_image = "line 1: workspace is not \
                     localhost/sallyport-workspace@sha256:<64 lowercase hex>";
    for (fault, text, mode, why) in [
        (
            "writable by group",
            good.clone(),
            0o620,
            "is writable by group or others",
        ),
        (
            "one byte past the bound",
            "a".repeat(4097),
            0o600,
            "is larger than 4096 bytes",
        ),
        (
            "an unknown key",
            format!("{good}shim=x\n"),
            0o600,
            "line 2: unknown key",
        ),
        (
            "a key twice",
            good.repeat(2),
            0o600,
            "line 2: workspace given twice",
        ),
        (
            "another role's image",
            line("workspace", "harness", &"a".repeat(64)),
            0o600,
            bad_image,
        ),
        (
            "a digest of 63 digits",
            line("workspace", "workspace", &"a".repeat(63)),
            0o600,
            bad_image,
        ),
        (
            "a digest in upper case",
            line("workspace", "workspace", &"A".repeat(64)),
            0o600,
            bad_image,
        ),
    ] {
        let env = Env::new();
        let lock = env.make_data_folder().join("images.lock");
        write_lock(&lock, &text);
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(mode)).unwrap();
        refused(fault, &env, why);
    }

    let env = Env::new();
    let lock = env.make_data_folder().join("images.lock");
    write_lock(&lock, &good);
    std::fs::hard_link(&lock, env.root.join("second-name")).unwrap();
    refused("a second hard link", &env, "has more than one hard link");

    let env = Env::new();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        env.make_data_folder().join("images.lock").as_path(),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    refused("a FIFO in the lock's place", &env, "not a regular file");

    let env = Env::new();
    let target = env.root.join("elsewhere");
    write_lock(&target, &good);
    std::os::unix::fs::symlink(&target, env.make_data_folder().join("images.lock")).unwrap();
    refused(
        "a link in the lock's place",
        &env,
        "a symlink is not followed",
    );

    let env = Env::new();
    let real = env.root.join("elsewhere");
    make_folder(&real);
    write_lock(&real.join("images.lock"), &good);
    let folder = env.root.join("data/sallyport");
    std::os::unix::fs::symlink(&real, &folder).unwrap();
    refused(
        "a link in the folder's place",
        &env,
        &format!("{}: a symlink is not followed", folder.display()),
    );

    for (fault, with_lock) in [
        ("a folder writable by group", true),
        ("a folder writable by group, with no lock", false),
    ] {
        let env = Env::new();
        let folder = env.make_data_folder();
        if with_lock {
            write_lock(&folder.join("images.lock"), &good);
        }
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o770)).unwrap();
        refused(
            fault,
            &env,
            &format!(
                "{}: folder is writable by group or others",
                folder.display()
            ),
        );
    }
}

/// The launch's default workspace image is the lock's, through the running daemon. Control,
/// first: with a lock whose workspace digest is not in the local store, a manifest that names no
/// image gets past the default and is refused `digest-mismatch`, the image check before create.
/// With the lock removed `sallyd` still starts, and the same manifest is refused
/// `no-default-image`: a missing lock is never a default. That no pull happens rests on
/// `--pull=never` in the argv (its own tests), not on this one.
#[test]
fn rt_sup_09_the_lock_names_the_default_workspace_image_and_an_absent_digest_is_refused() {
    let env = Env::new();
    let manifest = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
    let refused = |env: &Env| {
        let mut d = env.start();
        let mut c = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
        let r = c.call("sessions.create", serde_json::json!({"manifest": manifest}));
        drop(c);
        terminate(&mut d);
        let out = d.finish();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        match r {
            Err(sally_cli::client::Error::Refused(d)) => d.reason,
            other => panic!("{other:?}"),
        }
    };
    let lock = env.make_data_folder().join("images.lock");
    write_lock(
        &lock,
        &format!(
            "workspace=localhost/sallyport-workspace@sha256:{}\n",
            "f".repeat(64)
        ),
    );
    assert_eq!(refused(&env), "digest-mismatch", "control");
    std::fs::remove_file(&lock).unwrap();
    assert_eq!(refused(&env), "no-default-image");
}

/// A trace line that could be (or prepare) an outbound connection: an IP socket, a connect to a
/// non-loopback address, or a connect whose address strace could not read. A non-dumpable
/// `sallyd` cannot have its memory read, so its addresses show as pointers: what cannot be shown
/// to be loopback counts. `socket()` arguments are plain integers and always decode. A decoded
/// Unix or netlink address (podman's helpers ask the kernel over netlink) stays on the machine.
fn outbound(line: &str) -> bool {
    if line.contains("socket(AF_INET") {
        return true;
    }
    if !line.contains("connect(") {
        return false;
    }
    if line.contains("sa_family=AF_UNIX") || line.contains("sa_family=AF_NETLINK") {
        return false;
    }
    let loopback = ["inet_addr(\"127.", "\"::1\"", "\"::ffff:127."];
    !(line.contains("AF_INET") && loopback.iter().any(|l| line.contains(l)))
}

#[test]
fn only_unix_and_loopback_lines_pass_the_trace_filter() {
    let unix = r#"7 connect(5, {sa_family=AF_UNIX, sun_path="/x"}, 110) = 0"#;
    let unix_socket = "7 socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0) = 5";
    let netlink = "7 connect(5, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12) = 0";
    let lo4 = r#"7 connect(5, {sa_family=AF_INET, sin_port=htons(1), sin_addr=inet_addr("127.0.0.1")}, 16) = 0"#;
    let lo6 = r#"7 connect(5, {sa_family=AF_INET6, sin6_port=htons(1), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = 0"#;
    let out4 = r#"7 connect(5, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.1")}, 16) = 0"#;
    let out6 = r#"7 connect(5, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr), sin6_scope_id=0}, 28) = 0"#;
    let unread = "7 connect(11, 0x7fff45e25100, 16) = 0";
    let ip4 = "7 socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, IPPROTO_IP) = 5";
    let ip6 = "7 socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP) = 5";
    for l in [unix, unix_socket, netlink, lo4, lo6] {
        assert!(!outbound(l), "{l}");
    }
    for l in [out4, out6, unread, ip4, ip6] {
        assert!(outbound(l), "{l}");
    }
}

/// The call on a line of an `strace -f -o` trace if `pid` made it. strace writes the pid at the
/// line's start and fills one of fewer than five digits up with blanks.
fn call_of(line: &str, pid: i32) -> Option<&str> {
    let (by, call) = line.split_once(' ')?;
    (by.parse() == Ok(pid)).then(|| call.trim_start())
}

#[test]
fn a_trace_line_is_its_pids_whatever_the_pids_length() {
    let bind = "bind(12, 0x7ffcbfc18f40, 31)      = 0";
    // As strace 6.8 writes them, with a short pid and with a long one.
    assert_eq!(call_of(&format!("5885  {bind}"), 5885), Some(bind));
    assert_eq!(call_of(&format!("4     {bind}"), 4), Some(bind));
    assert_eq!(call_of(&format!("424664 {bind}"), 424_664), Some(bind));
    // Another process's line, also when one pid begins with the other.
    assert_eq!(call_of(&format!("5885  {bind}"), 588), None);
    assert_eq!(call_of(&format!("58851 {bind}"), 5885), None);
    assert_eq!(call_of(&format!("6266  {bind}"), 5885), None);
}

/// The entries of `dir`, by name.
fn entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// On a data home podman has never used, `sallyd` starts, stops and starts again, and podman
/// leaves its private `hooks/`, `config/` and `home/` empty after each start (#377). Nothing
/// runs podman on that data home before the first start, which would set up the store and hide
/// the fault. Control: podman with exactly the daemon's environment and its generated
/// `containers.conf` without the `[network]` table, on a second data home it has never used,
/// leaves `config/cni/net.d/cni.lock` from the same storage read: podman probes the CNI
/// directory while it chooses a backend unless the backend is named.
#[test]
fn a_first_start_on_a_new_data_home_leaves_the_private_podman_dirs_empty() {
    let env = Env::new();
    let podman_state = env.root.join("data/sallyport/podman");
    for round in 1..=2 {
        let mut d = env.start();
        for dir in ["hooks", "config", "home"] {
            let left = entries(&podman_state.join(dir));
            assert!(left.is_empty(), "start {round}: {dir}/ holds {left:?}");
        }
        terminate(&mut d);
        let out = d.finish();
        assert!(
            out.status.success(),
            "start {round}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let generated = std::fs::read_to_string(podman_state.join("containers.conf")).unwrap();
    let (without, table) = generated.split_once("\n[network]\n").unwrap();
    assert_eq!(table, "network_backend = \"netavark\"\n", "{generated}");

    let ctl = Env::new();
    let state = ctl.root.join("podman");
    for d in ["", "home", "config", "hooks"] {
        std::fs::create_dir_all(state.join(d)).unwrap();
        std::fs::set_permissions(state.join(d), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(state.join("containers.conf"), without).unwrap();
    let host = sallyd::sandbox::PodmanHost {
        home: ctl.root.join("home"),
        xdg_runtime_dir: ctl.root.join("run"),
        xdg_data_home: Some(ctl.root.join("data")),
    };
    let read = Command::new(trusted_podman())
        .env_clear()
        .envs(sallyd::sandbox::Podman::env(&host, &state))
        .current_dir(&state)
        .args(sallyd::sandbox::storage::READ_ARGS)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        read.status.success(),
        "{}",
        String::from_utf8_lossy(&read.stderr)
    );
    assert!(
        state.join("config/cni/net.d/cni.lock").exists(),
        "control: config/ holds {:?}",
        entries(&state.join("config"))
    );
}

/// Traced processes run setuid helpers without their privilege, so podman could not create its
/// user namespace (`newuidmap`); an untraced podman creates the pause process first, and the
/// traced ones join it.
fn make_pause(env: &Env) {
    let mut pause = Command::new("podman");
    pause.args(["unshare", "true"]);
    let made = env.command(pause).output().unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
}

/// RT-NET-11 (SI-12): `sallyd` with no sessions and no downloads, traced for 60 s with every
/// process it starts (`strace -f`), makes no connect() to a non-loopback address. The trace must
/// show the `control.sock` bind, or it did not follow `sallyd`.
#[test]
fn rt_net_11_an_idle_sallyd_connects_nowhere() {
    let env = Env::new();
    make_pause(&env);
    let trace = env.root.join("trace");
    let mut strace = Command::new("strace");
    strace
        .args([
            "-f",
            "-qq",
            "-e",
            "trace=socket,connect,bind",
            "-e",
            "signal=none",
            "-o",
        ])
        .arg(&trace)
        .arg(env!("CARGO_BIN_EXE_sallyd"));
    let mut tracer = Guard::spawn(env.command(strace));
    let started = Instant::now();
    let sock = env.state().join("control.sock");
    while !sock.exists() {
        if let Some(status) = tracer.try_wait() {
            panic!("strace exited {status}: {}", tracer.stderr());
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "control.sock never appeared"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_secs(60).saturating_sub(started.elapsed()));
    // sallyd is strace's one child; SIGTERM goes to it, and strace exits with it.
    let sallyd = *tracer.children().first().expect("strace runs sallyd");
    signal(sallyd, rustix::process::Signal::TERM);
    let out = tracer.finish();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&trace).unwrap();
    // sallyd's own bind of control.sock (its address is unreadable: the process is not
    // dumpable), from its main thread's pid.
    let own = |l: &str, call: &str| call_of(l, sallyd).is_some_and(|c| c.starts_with(call));
    assert!(
        text.lines().any(|l| own(l, "bind(") && l.ends_with("= 0")),
        "the trace did not follow sallyd:\n{text}"
    );
    // Control (analogue, #122): the trace shows sallyd's own socket() with its family decoded,
    // which the filter's first clause (any AF_INET/AF_INET6 socket fails) depends on.
    // A finished call that returned a descriptor: an `<unfinished ...>` line has
    // no " = ", `= ?` and `= -1 …` do not start with a digit. A call split across lines resumes
    // on a line that does not begin with it, so it never counts: that fails the control, never
    // passes it.
    let succeeded = |l: &str| {
        l.rsplit_once(" = ")
            .is_some_and(|(_, result)| result.starts_with(|c: char| c.is_ascii_digit()))
    };
    assert!(
        text.lines()
            .any(|l| own(l, "socket(AF_UNIX") && succeeded(l)),
        "control: no socket(AF_UNIX) of sallyd in the trace:\n{text}"
    );
    let bad: Vec<&str> = text.lines().filter(|l| outbound(l)).collect();
    assert!(bad.is_empty(), "outbound connects: {bad:#?}");
}

/// RT-SUP-04: the variables Podman (or its libraries) may honour for
/// configuration, storage, registries, auth and remote use, and the XDG variables. Coverage, not
/// the defence: the defence is that podman's environment is an allowlist (`Podman::env` after
/// `env_clear`), asserted as "envp equals the allowlist". Some may not be honoured by Podman
/// 4.9.3; they are listed anyway. `HOME`, `XDG_CONFIG_HOME` and `CONTAINERS_CONF` are hostile too
/// and asserted replaced; `XDG_RUNTIME_DIR` and `XDG_DATA_HOME` are passed by value by design.
const HOSTILE_VARS: [&str; 29] = [
    "CONTAINERS_CONF",
    "CONTAINERS_CONF_OVERRIDE",
    "CONTAINERS_STORAGE_CONF",
    "CONTAINERS_REGISTRIES_CONF",
    "REGISTRIES_CONFIG_PATH",
    "CONTAINERS_SHORT_NAME_ALIAS_CONF",
    "REGISTRY_AUTH_FILE",
    "DOCKER_CONFIG",
    "CONTAINER_HOST",
    "CONTAINER_CONNECTION",
    "CONTAINER_SSHKEY",
    "CONTAINER_PASSPHRASE",
    "PODMAN_CONNECTIONS_CONF",
    "DOCKER_HOST",
    "STORAGE_DRIVER",
    "STORAGE_OPTS",
    "PODMAN_USERNS",
    "TMPDIR",
    "NOTIFY_SOCKET",
    "http_proxy",
    "https_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "XDG_CONFIG_DIRS",
    "XDG_DATA_DIRS",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
];

/// A containers.conf that, if any podman read it, would make every podman call remote (and
/// fail, refusing `sallyd`'s start at `remove_orphans`) and add a host mount.
const HOSTILE_CONF: &str = "[engine]\nremote = true\n[containers]\nvolumes = [\"/:/hostile\"]\n";

/// The hostile environment: each variable of [`HOSTILE_VARS`] with a value containing
/// "hostile" (files written where a value names one), plus `HOME` and `XDG_CONFIG_HOME` (which
/// `sallyd` needs for itself) with hostile podman files planted where podman would look.
fn hostile_env(env: &Env) -> Vec<(String, String)> {
    let dir = env.root.join("hostile");
    std::fs::create_dir_all(dir.join("TMPDIR")).unwrap();
    for conf in [
        env.root.join("home/.config/containers"),
        env.root.join("config/containers"),
    ] {
        std::fs::create_dir_all(&conf).unwrap();
        for f in ["containers.conf", "storage.conf", "registries.conf"] {
            std::fs::write(conf.join(f), HOSTILE_CONF).unwrap();
        }
        std::fs::write(conf.join("mounts.conf"), "/:/run/secrets/hostile\n").unwrap();
    }
    let mut vars: Vec<(String, String)> = HOSTILE_VARS
        .iter()
        .map(|&v| {
            let value = match v {
                "CONTAINER_HOST" | "DOCKER_HOST" => {
                    format!("unix://{}/{v}.sock", dir.display())
                }
                "NO_PROXY" => "hostile.invalid".to_owned(),
                _ if v.ends_with("_proxy") || v.ends_with("_PROXY") => {
                    "http://hostile.invalid:1".to_owned()
                }
                "STORAGE_DRIVER" | "STORAGE_OPTS" | "PODMAN_USERNS" => "hostile".to_owned(),
                _ => {
                    let p = dir.join(v);
                    if !p.exists() {
                        std::fs::write(&p, HOSTILE_CONF).unwrap();
                    }
                    p.display().to_string()
                }
            };
            (v.to_owned(), value)
        })
        .collect();
    vars.push(("HOME".into(), env.root.join("home").display().to_string()));
    vars.push((
        "XDG_CONFIG_HOME".into(),
        env.root.join("config").display().to_string(),
    ));
    vars
}

/// The names of the `hostile` variables whose value occurs in `text`: the one scan used on
/// podman's environment and argv and, as its control, on `sallyd`'s own.
fn hostile_values_in<'a>(text: &str, hostile: &'a [(String, String)]) -> Vec<&'a str> {
    hostile
        .iter()
        .filter(|(_, v)| text.contains(v.as_str()))
        .map(|(k, _)| k.as_str())
        .collect()
}

/// One child process: its executable, its environment and its argv (NUL-separated, joined by
/// spaces).
struct Seen {
    exe: PathBuf,
    env: Vec<String>,
    argv: String,
}

/// One raw reading of a process: its executable link, then its environment, then its argv,
/// each as `/proc` gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Raw {
    exe: PathBuf,
    env: Vec<u8>,
    argv: Vec<u8>,
}

/// Reads `pid` once, in the order of [`Raw`]; `None` when any part fails.
fn raw(pid: i32) -> Option<Raw> {
    Some(Raw {
        exe: std::fs::read_link(format!("/proc/{pid}/exe")).ok()?,
        env: std::fs::read(format!("/proc/{pid}/environ")).ok()?,
        argv: std::fs::read(format!("/proc/{pid}/cmdline")).ok()?,
    })
}

/// How long strace holds each new process after its `execve`, in microseconds, so its `/proc`
/// entries can be read. It counts inside `sandbox::VERSION_TIMEOUT` for a version probe.
const EXEC_HOLD_US: u64 = 1_000_000;

/// Why a process's reading was not kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Dropped {
    /// A part of either reading failed: the process was gone. A process that exits during the
    /// reads usually ends here, as its `exe` link fails once it is a zombie; one that exits
    /// after the second `exe` read gives `Unstable` instead.
    Gone,
    /// The two readings differ, or name another executable than the one the process was picked
    /// by: it exec'd or exited between them.
    Unstable,
    /// Two agreeing readings with an empty argv: the process is inside `execve`, before its new
    /// image has its arguments (read in kernel source, not observed). A zombie gives `Gone`.
    NoArgv,
}

/// The reading of two back-to-back raw readings of a process picked by its executable `picked`
/// that counts (#187): both whole, byte-identical, naming `picked`, with a
/// non-empty argv. A process that exits during the reads gives none: a read opened before the
/// exit returns 0 bytes `Ok`, but a later `exe` read fails, or the two readings differ. Nor does
/// one caught inside `execve`
/// before its new image has its arguments. Read in kernel source and not observed (PROBE_NOTES):
/// later in `execve` there is a short stretch where `cmdline` holds the arguments and `environ`
/// is still empty; two agreeing readings there keep an empty environment and fail rt_sup_04's
/// environment `assert_eq` (a false red, never a pass). The environment's content is never a
/// criterion, so a process that really runs with an empty environment is kept and fails that
/// `assert_eq` too.
fn reading(picked: &Path, first: Option<Raw>, second: Option<Raw>) -> Result<Raw, Dropped> {
    let (Some(first), Some(second)) = (first, second) else {
        return Err(Dropped::Gone);
    };
    if first != second || first.exe != picked {
        return Err(Dropped::Unstable);
    }
    if first.argv.is_empty() {
        return Err(Dropped::NoArgv);
    }
    Ok(first)
}

#[test]
fn a_process_reading_counts_only_when_stable_and_past_exec() {
    let full = Raw {
        exe: PathBuf::from("/usr/bin/podman"),
        env: b"PATH=/usr/bin\0HOME=/h\0".to_vec(),
        argv: b"podman\0info\0".to_vec(),
    };
    let no_env = Raw {
        env: Vec::new(),
        ..full.clone()
    };
    let empty = Raw {
        env: Vec::new(),
        argv: Vec::new(),
        ..full.clone()
    };
    let no_argv = Raw {
        argv: Vec::new(),
        ..full.clone()
    };
    let other_env = Raw {
        env: b"PATH=/bin\0".to_vec(),
        ..full.clone()
    };
    let other_argv = Raw {
        argv: b"podman\0ps\0".to_vec(),
        ..full.clone()
    };
    let other_exe = Raw {
        exe: PathBuf::from("/usr/bin/crun"),
        ..full.clone()
    };
    let other_exe_no_argv = Raw {
        argv: Vec::new(),
        ..other_exe.clone()
    };
    let some = |r: &Raw| Some(r.clone());
    let cases = [
        (some(&full), some(&full), Ok(full.clone())),
        // A real empty environment is kept, so the equality sees it.
        (some(&no_env), some(&no_env), Ok(no_env.clone())),
        (some(&empty), some(&empty), Err(Dropped::NoArgv)),
        (some(&no_argv), some(&no_argv), Err(Dropped::NoArgv)),
        (some(&full), None, Err(Dropped::Gone)),
        (None, some(&full), Err(Dropped::Gone)),
        (some(&full), some(&other_env), Err(Dropped::Unstable)),
        (some(&full), some(&other_argv), Err(Dropped::Unstable)),
        (some(&full), some(&other_exe), Err(Dropped::Unstable)),
        // Agreeing readings of an executable other than the one the process was picked by,
        // checked before the argv.
        (some(&other_exe), some(&other_exe), Err(Dropped::Unstable)),
        (
            some(&other_exe_no_argv),
            some(&other_exe_no_argv),
            Err(Dropped::Unstable),
        ),
        // Differing readings are Unstable before an empty argv is looked at.
        (some(&no_argv), some(&full), Err(Dropped::Unstable)),
        (None, None, Err(Dropped::Gone)),
    ];
    let wrong: Vec<String> = cases
        .into_iter()
        .enumerate()
        .filter_map(|(n, (first, second, want))| {
            let got = reading(&full.exe, first, second);
            (got != want).then(|| format!("case {n}: got {got:?}, want {want:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The children of `parent` whose executable is one of `exes` (podman, and the runtime whose
/// `--version` `sallyd` records at start), read from `/proc` (they, unlike `sallyd`, are
/// dumpable). Each is read twice and kept only under [`reading`]'s rule, also naming the
/// executable it was picked by; otherwise the reason it was dropped. A dropped process is read
/// again at the next poll, and one never read fails the test (every exec must be read).
fn known_children(parent: i32, exes: &[&Path]) -> Vec<(i32, Result<Seen, Dropped>)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let ppid = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("PPid:"))
                    .and_then(|p| p.trim().parse::<i32>().ok())
            });
        if ppid != Some(parent) {
            continue;
        }
        let Some(exe) = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .filter(|x| exes.contains(&x.as_path()))
        else {
            continue;
        };
        let split = |b: &[u8]| -> Vec<String> {
            b.split(|&c| c == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect()
        };
        let kept = reading(&exe, raw(pid), raw(pid)).map(|r| Seen {
            exe: r.exe,
            env: split(&r.env),
            argv: split(&r.argv).join(" "),
        });
        out.push((pid, kept));
    }
    out
}

/// The pids in an `strace -f` trace that exec'd with their arguments unreadable (`execve(0x…`):
/// the children of the non-dumpable `sallyd`. strace splits a call that another
/// process's event interrupts into `… <unfinished ...>` and `<pid> <... execve resumed>) = …`;
/// such an exec counts unless it resumed with `= -1`, and one never resumed in the trace counts
/// too (fail-closed). A resumed line counts only for a blind exec it finishes, so a split exec
/// with readable arguments (podman's own children) never does. A split exec that resumed `= ?`
/// (killed inside `execve`) counts, an unsplit one does not (the old filter, kept verbatim):
/// either way its new image never ran. A pid that exec'd blind twice is listed twice.
fn blind_execs(trace: &str) -> Vec<i32> {
    let pid = |l: &str| l.split_whitespace().next()?.parse::<i32>().ok();
    let mut pending = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for l in trace.lines() {
        if l.contains(" execve(0x") && l.contains(") = 0") {
            out.extend(pid(l));
        } else if l.contains(" execve(0x") && l.contains("<unfinished") {
            pending.extend(pid(l));
        } else if l.contains("<... execve resumed>")
            && let Some(p) = pid(l)
            // Clears the pid whatever the result, before the `= -1` check.
            && pending.remove(&p)
            && !l.contains("= -1")
        {
            out.push(p);
        }
    }
    out.extend(pending);
    out
}

#[test]
fn a_blind_exec_counts_whether_or_not_strace_splits_its_line() {
    // Copied from two `strace -f -qq -v -s 65536 -e trace=execve -e inject=execve:delay_exit=…
    // -e signal=none` (strace 6.8) captures of 40 concurrent execs; only the pids are changed.
    // The blind lines come from a non-dumpable parent, the readable ones from a dumpable
    // `env -i` parent.
    let ok = |p: i32| {
        format!("{p} execve(0x722fb53fda90, 0x722fb5220f10, 0x7fff91e0fd30) = 0 (DELAYED)")
    };
    let fail = |p: i32| {
        format!(
            "{p} execve(0x722fb52965d0, 0x722fb5378580, 0x7fff91e0fd30) = -1 ENOENT (No such \
             file or directory) (DELAYED)"
        )
    };
    let unfinished = |p: i32| {
        format!("{p} execve(0x722fb53fda90, 0x722fb5220f10, 0x7fff91e0fd30 <unfinished ...>")
    };
    let resumed_ok = |p: i32| format!("{p} <... execve resumed>)           = 0 (DELAYED)");
    let resumed_fail = |p: i32| {
        format!(
            "{p} <... execve resumed>)           = -1 ENOENT (No such file or directory) \
             (DELAYED)"
        )
    };
    let readable = |p: i32| {
        format!(
            "{p} execve(\"/bin/true\", [\"true\", \"--version\"], [\"PATH=/usr/bin\", \
             \"LC_CTYPE=C.UTF-8\"] <unfinished ...>"
        )
    };
    let readable_ok = |p: i32| {
        format!(
            "{p} execve(\"/bin/true\", [\"true\", \"--version\"], [\"PATH=/usr/bin\", \
             \"LC_CTYPE=C.UTF-8\"]) = 0 (DELAYED)"
        )
    };
    let cases: Vec<(&str, Vec<String>, Vec<i32>)> = vec![
        ("unsplit ok", vec![ok(11)], vec![11]),
        // sallyd's own execve, and podman's children, have readable arguments.
        ("readable unsplit ok", vec![readable_ok(20)], vec![]),
        ("unsplit -1", vec![fail(12)], vec![]),
        ("split ok", vec![unfinished(13), resumed_ok(13)], vec![13]),
        ("split -1", vec![unfinished(14), resumed_fail(14)], vec![]),
        // Fail-closed: an exec whose result the trace never shows must have been read.
        ("split never resumed", vec![unfinished(15)], vec![15]),
        (
            "interleaved",
            vec![
                unfinished(16),
                unfinished(17),
                resumed_fail(17),
                resumed_ok(16),
            ],
            vec![16],
        ),
        // Podman's own children exec with readable arguments: not sallyd's.
        (
            "readable split ok",
            vec![readable(18), resumed_ok(18)],
            vec![],
        ),
        ("resumed, nothing pending", vec![resumed_ok(19)], vec![]),
    ];
    let wrong: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, lines, want)| {
            let got = blind_execs(&lines.join("\n"));
            (got != want).then(|| format!("{name}: got {got:?}, want {want:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The podman `sallyd`'s system search finds, as `/proc/<pid>/exe` shows it.
fn trusted_podman() -> PathBuf {
    let p = sallyd::sandbox::resolve_podman(None).unwrap();
    std::fs::canonicalize(p.path()).unwrap()
}

/// A user-owned `podman` in `<root>/hostile-bin` that marks `<root>/podman-ran` when run, then
/// runs the real one. It passes the root-or-user checks (asserted, whatever the umask), so a
/// `PATH` lookup under that rule would run it rather than skip it.
fn user_podman(env: &Env) -> (PathBuf, PathBuf) {
    let bin = env.root.join("hostile-bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let canary = env.root.join("podman-ran");
    assert!(
        !canary.display().to_string().contains('\''),
        "single-quoted in the script"
    );
    let script = format!(
        "#!/bin/sh\ntouch '{}'\nexec /usr/bin/podman \"$@\"\n",
        canary.display()
    );
    std::fs::write(bin.join("podman"), script).unwrap();
    std::fs::set_permissions(bin.join("podman"), std::fs::Permissions::from_mode(0o755)).unwrap();
    sally_core::config::check_trusted_binary(&bin.join("podman"), "decoy").unwrap();
    (bin, canary)
}

/// RT-SUP-04: with every variable of [`HOSTILE_VARS`],
/// `HOME` and `XDG_CONFIG_HOME` hostile in `sallyd`'s own environment, `sallyd` starts (a
/// podman that read the hostile `containers.conf` would go remote and fail `remove_orphans`),
/// and every podman it runs is the resolved trusted binary with exactly the allowlisted
/// environment and no hostile value in its environment or argv (`sallyd` itself keeps them through
/// its restart, so podman's parent has them all). `PATH` is never consulted:
/// a user-owned `podman` first on it never runs, and every podman seen is
/// the system search's root-owned binary (this fails if `sallyd` looks at `PATH`).
/// strace holds each new process for [`EXEC_HOLD_US`] after `execve` so `/proc/<pid>/environ`
/// can be read. A reading counts only when it is stable and past `execve`, and every exec'd pid
/// must have one (#187). The control: the same scan finds every hostile value
/// in each of `sallyd`'s own two `execve`s.
#[test]
fn rt_sup_04_hostile_variables_in_sallyd_s_environment_never_reach_podman() {
    let env = Env::new();
    make_pause(&env);
    let hostile = hostile_env(&env);
    let (bin, canary) = user_podman(&env);
    let podman = trusted_podman();
    let runtime = std::fs::canonicalize(test_runtime()).unwrap();
    let trace = env.root.join("trace");
    let mut strace = Command::new("strace");
    strace
        .args(["-f", "-qq", "-v", "-s", "65536", "-e", "trace=execve", "-e"])
        .arg(format!("inject=execve:delay_exit={EXEC_HOLD_US}"))
        .args(["-e", "signal=none", "-o"])
        .arg(&trace)
        .arg(env!("CARGO_BIN_EXE_sallyd"));
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    // Control, in-test (first): a `PATH` lookup with the same `PATH` runs the decoy, and the
    // same canary shows it.
    let mut lookup = env.command(Command::new("podman"));
    let status = lookup.env("PATH", &path).arg("--version").status().unwrap();
    assert!(status.success(), "control: the decoy podman failed");
    assert!(canary.exists(), "control: a PATH lookup left no canary");
    std::fs::remove_file(&canary).unwrap();
    let mut c = env.command(strace);
    c.envs(hostile.iter().map(|(k, v)| (k, v)))
        .env("PATH", path);
    let mut tracer = Guard::spawn(c);
    let sock = env.state().join("control.sock");
    let end = Instant::now() + Duration::from_secs(120);
    let mut seen = std::collections::BTreeMap::new();
    let mut dropped = std::collections::BTreeMap::<i32, std::collections::BTreeSet<Dropped>>::new();
    // The longest poll gap is reported, not asserted: a missed process fails as exec'd unread.
    let mut gap = Duration::ZERO;
    let mut last: Option<Instant> = None;
    let mut done: Option<Instant> = None;
    // Until two seconds after control.sock appeared (startup's podman calls are over).
    while done.is_none_or(|d| d.elapsed() < Duration::from_secs(2)) {
        if let Some(status) = tracer.try_wait() {
            panic!("strace exited {status}: {}", tracer.stderr());
        }
        assert!(Instant::now() < end, "control.sock never appeared");
        if let Some(&sallyd) = tracer.children().first() {
            if let Some(at) = last {
                gap = gap.max(at.elapsed());
            }
            last = Some(Instant::now());
            for (pid, kept) in known_children(sallyd, &[&podman, &runtime]) {
                match kept {
                    Ok(s) => {
                        seen.entry(pid).or_insert(s);
                    }
                    // A drop counts only before the pid's first kept reading.
                    Err(why) if !seen.contains_key(&pid) => {
                        dropped.entry(pid).or_default().insert(why);
                    }
                    Err(_) => {}
                }
            }
        }
        if done.is_none() && sock.exists() {
            done = Some(Instant::now());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let sallyd = *tracer.children().first().expect("strace runs sallyd");
    signal(sallyd, rustix::process::Signal::TERM);
    let _ = tracer.finish();
    let later = dropped.keys().filter(|p| seen.contains_key(p)).count();
    let diag = format!(
        "hold {EXEC_HOLD_US} us, longest poll gap {gap:?}, dropped readings {dropped:?} \
         ({later} of those pids read later)"
    );
    let unfinished = std::fs::read_to_string(&trace).map_or_else(
        |e| format!("unreadable: {e}"),
        |t| {
            t.lines()
                .filter(|l| l.contains("execve(") && l.contains("<unfinished"))
                .count()
                .to_string()
        },
    );
    eprintln!(
        "rt_sup_04 observer: {diag}; execve lines split <unfinished (blind or readable): \
         {unfinished}"
    );
    // Checked first, so a `sallyd` that consults `PATH` fails here.
    assert!(!canary.exists(), "the podman first on PATH was run");
    assert!(
        seen.values().any(|s| s.exe == podman),
        "no podman process was seen"
    );
    // The runtime's `--version` at start, with `PATH` alone.
    assert!(
        seen.values().any(|s| s.exe == runtime),
        "the runtime's version probe was not seen; {diag}"
    );
    let runtime_want: std::collections::BTreeMap<String, String> = [(
        "PATH".to_owned(),
        sallyd::sandbox::PODMAN_PATH_VAR.to_owned(),
    )]
    .into_iter()
    .collect();
    let state = env.root.join("data/sallyport/podman");
    let want: std::collections::BTreeMap<String, String> = [
        ("HOME", state.join("home").display().to_string()),
        (
            "CONTAINERS_CONF",
            state.join("containers.conf").display().to_string(),
        ),
        (
            "XDG_CONFIG_HOME",
            state.join("config").display().to_string(),
        ),
        ("PATH", sallyd::sandbox::PODMAN_PATH_VAR.to_owned()),
        (
            "XDG_RUNTIME_DIR",
            env.root.join("run").display().to_string(),
        ),
        ("XDG_DATA_HOME", env.root.join("data").display().to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    for s in seen.values() {
        let got: std::collections::BTreeMap<String, String> = s
            .env
            .iter()
            .map(|kv| {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                (k.to_owned(), v.to_owned())
            })
            .collect();
        let want = if s.exe == runtime {
            &runtime_want
        } else {
            &want
        };
        assert_eq!(&got, want, "{}", s.argv);
        let text = format!("{}\n{}", s.env.join("\n"), s.argv);
        assert_eq!(
            hostile_values_in(&text, &hostile),
            Vec::<&str>::new(),
            "{text}"
        );
    }
    let text = std::fs::read_to_string(&trace).unwrap();
    // Every process sallyd started was read: a child of the non-dumpable sallyd execs with its
    // arguments unreadable (`execve(0x…`), and each such successful exec, its line split or not,
    // is one seen above.
    let blind = blind_execs(&text);
    assert!(
        !blind.is_empty(),
        "no exec by sallyd's children in the trace"
    );
    for pid in &blind {
        assert!(
            seen.contains_key(pid),
            "pid {pid} exec'd unread: {blind:?}; {diag}"
        );
    }
    // The control: sallyd's own execves (made by strace and by its restart, before sallyd hardens)
    // show them all, the restarted one, podman's parent, too.
    let own: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("execve(") && l.contains(env!("CARGO_BIN_EXE_sallyd")))
        .collect();
    assert_eq!(own.len(), 2, "sallyd's own execves: {own:?}");
    // The second one's allocator settings are not in any podman's environment above either.
    for var in ["MALLOC_MMAP_THRESHOLD_=131072", "SALLYD_RESTARTED=1"] {
        assert!(own[1].contains(&format!("\"{var}\"")), "{var}: {}", own[1]);
    }
    for own in own {
        assert_eq!(
            hostile_values_in(own, &hostile).len(),
            hostile.len(),
            "{own}"
        );
    }
}

/// The version token `<name> --version` prints on its first line.
fn version_of(bin: &Path, name: &str) -> String {
    let out = Command::new(bin).arg("--version").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let first = text.lines().next().unwrap();
    first
        .strip_prefix(&format!("{name} version "))
        .unwrap_or_else(|| panic!("{first}"))
        .to_owned()
}

/// A daemon's oplog line at `level` with message `msg`.
fn oplog_line<'a>(log: &'a str, level: &str, msg: &str) -> Option<&'a str> {
    log.lines()
        .find(|l| l.contains(&format!(" {level} ")) && l.contains(&format!("\"{msg}\"")))
}

/// With no `sandbox.podman_path`, the start line names the root-owned
/// podman the system search found, its version, the source `system`, and the runtime with its
/// version; there is no warning.
#[test]
fn the_daemon_records_the_system_podman_and_the_runtime_at_start() {
    let env = Env::new();
    let mut d = env.start();
    terminate(&mut d);
    let out = d.finish();
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    let line = oplog_line(&log, "info", "podman resolved").unwrap_or_else(|| panic!("{log}"));
    let podman = trusted_podman();
    let runtime = std::fs::canonicalize(test_runtime()).unwrap();
    for want in [
        format!("path=\"{}\"", podman.display()),
        format!("version=\"{}\"", version_of(&podman, "podman")),
        "source=\"system\"".to_owned(),
        format!("runtime=\"{}\"", runtime.display()),
        format!("runtime_version=\"{}\"", version_of(&runtime, "crun")),
    ] {
        assert!(line.contains(&want), "{want}: {line}");
    }
    assert!(!log.contains("podman runs only because"), "{log}");
}

/// RT-SUP-04: a podman the user owns runs only when `sandbox.podman_path` names
/// it, and the daemon says so: the start line names the setting as the source, and a warning
/// says why the system search would not have accepted it.
#[test]
fn rt_sup_04_a_configured_user_owned_podman_runs_and_the_daemon_says_so() {
    let env = Env::new();
    let (bin, canary) = user_podman(&env);
    let configured = std::fs::canonicalize(bin.join("podman")).unwrap();
    std::fs::write(
        env.root.join("config/sallyport/config.toml"),
        format!(
            "[sandbox]\nruntime_path = \"{}\"\npodman_path = \"{}\"\n",
            test_runtime().display(),
            configured.display()
        ),
    )
    .unwrap();
    let mut d = env.start();
    terminate(&mut d);
    let out = d.finish();
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    assert!(canary.exists(), "the configured podman never ran");
    let path = format!("path=\"{}\"", configured.display());
    let line = oplog_line(&log, "info", "podman resolved").unwrap_or_else(|| panic!("{log}"));
    assert!(line.contains(&path), "{line}");
    assert!(line.contains("source=\"sandbox.podman_path\""), "{line}");
    let warn = oplog_line(
        &log,
        "warn",
        "podman runs only because sandbox.podman_path names it",
    )
    .unwrap_or_else(|| panic!("{log}"));
    assert!(warn.contains(&path), "{warn}");
    assert!(warn.contains("why=\"not owned by root\""), "{warn}");
}

/// RT-FS-05 through the running daemon: `sandbox.runtime_path` names a link
/// `~/tools/crun/crun` to a user-owned runtime `~/build/out/crun-1` (a script that runs the test
/// runtime). `sessions.create` of a manifest mounting `~/build/out` is refused
/// `manifest-invalid`, its error `denylisted` naming the setting; a sibling folder passes
/// validation (the manifest names no image, so it is refused `no-default-image` and nothing
/// launches). The link is then repointed to `~/build2/crun-2` while `sallyd` runs:
/// `~/build/out`, which holds the file it runs, is still refused, so is `~/build2`, where the
/// setting resolves now, and the sibling still passes. `sandbox.podman_path` names a user-owned
/// podman `~/podbin/podman` (a script that runs the system podman), and a mount of `~/podbin` is
/// refused naming that setting. Fails if `serve` builds its facts from a default config: no
/// rule names `sandbox.podman_path`, as a podman has no fallback (the runtime's refusals alone
/// cannot show this, since `hold_running` names the runtime from the path start checked, which
/// serve reads from its own config). Fails too if `serve` does not hold the runtime it resolved
/// at start (the mount loads after the repoint); podman is not a link here, so its hold is
/// unit-tested in `sandbox/binaries_tests.rs`.
// TODO(#392): a leg with the setting unset, the default runtime's path made a link.
#[test]
fn rt_fs_05_the_daemon_refuses_a_mount_of_the_folder_of_the_runtime_it_runs() {
    let env = Env::new();
    let home = env.root.join("home");
    for d in ["tools/crun", "build/out", "build2", "elsewhere", "podbin"] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    for d in [
        "",
        "tools",
        "tools/crun",
        "build",
        "build/out",
        "build2",
        "podbin",
    ] {
        std::fs::set_permissions(home.join(d), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let system = trusted_podman();
    assert!(
        !system.display().to_string().contains('\''),
        "single-quoted"
    );
    let podman = home.join("podbin/podman");
    std::fs::write(
        &podman,
        format!("#!/bin/sh\nexec '{}' \"$@\"\n", system.display()),
    )
    .unwrap();
    std::fs::set_permissions(&podman, std::fs::Permissions::from_mode(0o755)).unwrap();
    sally_core::config::check_trusted_binary(&podman, PODMAN_PATH_FIELD).unwrap();
    let real = test_runtime();
    assert!(!real.display().to_string().contains('\''), "single-quoted");
    let script = format!("#!/bin/sh\nexec '{}' \"$@\"\n", real.display());
    for f in ["build/out/crun-1", "build2/crun-2"] {
        std::fs::write(home.join(f), &script).unwrap();
        std::fs::set_permissions(home.join(f), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let link = home.join("tools/crun/crun");
    std::os::unix::fs::symlink(home.join("build/out/crun-1"), &link).unwrap();
    sally_core::config::check_runtime_binary(&link).unwrap();
    std::fs::write(
        env.root.join("config/sallyport/config.toml"),
        format!(
            "[sandbox]\nruntime_path = \"{}\"\npodman_path = \"{}\"\n",
            link.display(),
            podman.display()
        ),
    )
    .unwrap();
    let mut d = env.start();
    let mut c = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
    let mut create = |host: &str| {
        let manifest = format!(
            "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\nfilesystem:\n  \
             mounts:\n    - {{host: \"{host}\", guest: /workspace/x, mode: rw}}\n"
        );
        c.call("sessions.create", serde_json::json!({"manifest": manifest}))
    };
    let denylisted_naming = |r: &Result<serde_json::Value, sally_cli::client::Error>,
                             setting: &str| {
        matches!(r, Err(sally_cli::client::Error::Refused(d))
            if d.reason == "manifest-invalid"
                && d.errors.iter().any(|e| e.contains("denylisted") && e.contains(setting)))
    };
    let denylisted = |r: &Result<serde_json::Value, sally_cli::client::Error>| {
        denylisted_naming(r, RUNTIME_PATH_FIELD)
    };
    let r = create("~/build/out");
    assert!(denylisted(&r), "the runtime's folder: {r:?}");
    let r = create("~/podbin");
    assert!(
        denylisted_naming(&r, PODMAN_PATH_FIELD),
        "podman's folder: {r:?}"
    );
    let sibling = create("~/elsewhere");
    assert!(
        matches!(&sibling, Err(sally_cli::client::Error::Refused(d)) if d.reason == "no-default-image"),
        "the sibling passes validation: {sibling:?}"
    );
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(home.join("build2/crun-2"), &link).unwrap();
    let r = create("~/build/out");
    assert!(denylisted(&r), "after the repoint: {r:?}");
    let r = create("~/build2");
    assert!(denylisted(&r), "where the setting resolves now: {r:?}");
    let sibling = create("~/elsewhere");
    assert!(
        matches!(&sibling, Err(sally_cli::client::Error::Refused(d)) if d.reason == "no-default-image"),
        "the sibling still passes validation: {sibling:?}"
    );
    drop(c);
    terminate(&mut d);
    let out = d.finish();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `sallyd` holds a create that asks for the graphics card to the `[gpu]` of the `config.toml` it
/// read at start: a model that the list does not name is `gpu-model`, and the one it names gets as
/// far as the inference image, which is not installed here. With default settings both would be
/// `gpu-unsupported`.
#[test]
fn a_create_for_the_card_is_held_to_the_config_read_at_start() {
    let env = Env::new();
    let (listed, other) = ("a".repeat(64), "b".repeat(64));
    let config = env.root.join("config/sallyport/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    let list = |model: &str| {
        let gpu = format!("\n[gpu]\nmemory = \"4GiB\"\nmodels = [\"{model}\"]\n");
        std::fs::write(&config, format!("{text}{gpu}")).unwrap();
    };
    list(&listed);
    let mut d = env.start();
    // Read once: what the file says from now on counts from the next start.
    list(&other);
    let mut c = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
    for (digest, why) in [(&other, "gpu-model"), (&listed, "no-default-image")] {
        let manifest = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n  \
                        gpu_layers: all\n";
        let model = serde_json::json!({
            "kind": "library", "digest": digest, "templates": "c".repeat(64),
        });
        let p = serde_json::json!({"manifest": manifest, "model": model});
        let r = c.call("sessions.create", p);
        assert!(
            matches!(&r, Err(sally_cli::client::Error::Refused(d)) if d.reason == why),
            "{why}: {r:?}"
        );
    }
    drop(c);
    terminate(&mut d);
    let out = d.finish();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
}

/// `sallyd` takes each kind of engine from its own line of `images.lock`: with the card's image
/// alone there, a create for the card gets as far as the library, which has no such model, and one
/// for the processor has no image. With the processor's alone it is the other way round.
#[test]
fn each_kind_of_engine_has_its_own_line_of_the_lock() {
    let digest = "a".repeat(64);
    for (role, card, processor) in [
        ("inference-gpu", "not_found", "no-default-image"),
        ("inference", "no-default-image", "not_found"),
    ] {
        let env = Env::new();
        let config = env.root.join("config/sallyport/config.toml");
        let text = std::fs::read_to_string(&config).unwrap();
        let gpu = format!("\n[gpu]\nmemory = \"4GiB\"\nmodels = [\"{digest}\"]\n");
        std::fs::write(&config, format!("{text}{gpu}")).unwrap();
        let image = format!("localhost/sallyport-{role}@sha256:{}", "b".repeat(64));
        let lock = format!("{role}={image}\nengine_commit={}\n", "c".repeat(40));
        write_lock(&env.make_data_folder().join("images.lock"), &lock);
        let mut d = env.start();
        let mut c = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
        for (layers, why) in [("all", card), ("auto", processor)] {
            let manifest = format!(
                "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n  \
                 gpu_layers: {layers}\n"
            );
            let model = serde_json::json!({
                "kind": "library", "digest": digest, "templates": "d".repeat(64),
            });
            let p = serde_json::json!({"manifest": manifest, "model": model});
            let r = c.call("sessions.create", p);
            assert!(
                matches!(&r, Err(sally_cli::client::Error::Refused(d)) if d.reason == why),
                "{role} alone, {layers}: {r:?}"
            );
        }
        drop(c);
        terminate(&mut d);
        let out = d.finish();
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{role}: {said}");
    }
}

/// The test image, loaded into `env`'s private podman store (the one `sallyd` uses there), as
/// `localhost/<name>@sha256:…` with the digest that store gives it.
fn load_test_image(env: &Env) -> String {
    load_image(env, common::container::test_image_tag())
}

/// The image `tag` in `env`'s private store, as [`load_test_image`] says.
fn load_image(env: &Env, tag: &str) -> String {
    let archive = env.root.join("test-image.tar");
    let saved = podman(&[
        "save",
        "--format",
        "oci-archive",
        "-o",
        archive.to_str().unwrap(),
        tag,
    ]);
    assert!(
        saved.status.success(),
        "{}",
        String::from_utf8_lossy(&saved.stderr)
    );
    private_podman(env, &["load", "-q", "-i", archive.to_str().unwrap()]);
    let inspect = ["image", "inspect", "--format", "{{.Digest}}", tag];
    let digest = private_podman(env, &inspect);
    let name = tag.split_once(':').unwrap().0;
    format!("{name}@{}", digest.trim())
}

/// What `podman args` prints with `env`'s private store.
fn private_podman(env: &Env, args: &[&str]) -> String {
    let mut c = Command::new("podman");
    c.args(args);
    let out = env.command(c).stdout(Stdio::piped()).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// The running daemon hands its launches the lock it read: an image without the contract label is
/// refused `image-mismatch` as the lock's default, and by a manifest that names its digest under
/// another name (RT-SUP-08 has the roles). Control: without a lock the same manifest starts its
/// session, so nothing but the lock refuses it.
#[test]
fn the_daemon_checks_the_contract_of_an_image_its_lock_names() {
    let env = Env::new();
    let bus = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap()).join("bus");
    std::os::unix::fs::symlink(bus, env.root.join("run/bus")).unwrap();
    let tag = common::container::image_without_labels_tag();
    let image = load_image(&env, &tag);
    let bundled = "localhost/sallyport-workspace";
    private_podman(&env, &["tag", &tag, &format!("{bundled}:test")]);
    let default = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
    let named = plain_manifest(&image);
    // Each manifest's refusal, or `None` for a session that started, from one daemon.
    let outcomes = |manifests: &[&str]| -> Vec<Option<String>> {
        let mut d = env.start();
        let mut c = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
        let create = |m: &&str| match c.call("sessions.create", serde_json::json!({"manifest": m}))
        {
            Ok(_) => None,
            Err(sally_cli::client::Error::Refused(d)) => Some(d.reason),
            Err(other) => panic!("{other:?}"),
        };
        let out = manifests.iter().map(create).collect();
        drop(c);
        terminate(&mut d);
        let ended = d.finish();
        assert!(
            ended.status.success(),
            "{}",
            String::from_utf8_lossy(&ended.stderr)
        );
        out
    };
    assert_eq!(
        outcomes(&[&named]),
        [None],
        "control: no lock, no label needed"
    );
    let data = env.root.join("data/sallyport");
    std::fs::create_dir_all(&data).unwrap();
    let lock = data.join("images.lock");
    let digest = image.split_once('@').unwrap().1;
    std::fs::write(&lock, format!("workspace={bundled}@{digest}\n")).unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let refused = Some("image-mismatch".to_owned());
    assert_eq!(outcomes(&[default, &named]), [refused.clone(), refused]);
}

/// #99: `serve` reads the secrets store `sally secrets` writes, at the path the
/// CLI computes (`Paths::secrets_file`, here through the CLI's own `secrets::set` and `rm`),
/// afresh at each `sessions.create`. With no store a grant is refused at validation; once the
/// name is stored, the session starts and its egress writes the session CA files (with the old
/// value-less source the launch was refused `secret-missing`: the control for the wiring);
/// after `rm` the next create is refused again, and after another `set` it starts. No outbound
/// connection: the session is created and stopped, nothing is dialled. The store is written
/// in-process; that the `sally` binary writes it at this same path is
/// sally-cli's `set_stores_under_xdg_config_home_when_it_is_set` (tests/secrets_argv.rs).
#[test]
fn the_daemon_validates_and_injects_from_the_store_the_cli_writes() {
    let env = Env::new();
    // The private runtime directory has no user bus, so podman would fall back to cgroupfs and
    // the launch's config check refuses the container (no `cgroupsPath`); the user's own bus
    // lets podman use the systemd cgroup manager, as it does for the user.
    let bus = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap()).join("bus");
    std::os::unix::fs::symlink(bus, env.root.join("run/bus")).unwrap();
    let image = load_test_image(&env);
    let paths = sally_core::paths::Paths::from_lookup(|k| {
        let sub = match k {
            "HOME" => "home",
            "XDG_RUNTIME_DIR" => "run",
            "XDG_DATA_HOME" => "data",
            "XDG_CONFIG_HOME" => "config",
            _ => return None,
        };
        Some(env.root.join(sub).into_os_string())
    })
    .unwrap();
    let store = paths.secrets_file();
    std::fs::set_permissions(
        store.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let value = format!("sp-daemon-{}", "t".repeat(24));
    let mut err = Vec::new();
    let set = |err: &mut Vec<u8>| {
        let mut read = || Ok(zeroize::Zeroizing::new(value.clone()));
        let mut o = sally_cli::commands::Out {
            out: &mut Vec::new(),
            err,
        };
        sally_cli::secrets::set(&store, "GH_TOKEN", &mut read, &mut o)
    };
    let manifest = format!(
        "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n\
         runtime:\n  image: {image}\nnetwork:\n  mode: proxy\n  allow:\n    - host: api.mock.test\n\
         secrets:\n  - name: GH_TOKEN\n    inject: {{host: api.mock.test, header: Authorization, \
         format: \"Bearer {{value}}\"}}\n"
    );
    let mut d = env.start();
    let mut c = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
    let create = |c: &mut sally_cli::client::Client| {
        c.call("sessions.create", serde_json::json!({"manifest": manifest}))
    };
    let missing = |r: &Result<serde_json::Value, sally_cli::client::Error>| {
        matches!(r, Err(sally_cli::client::Error::Refused(d))
            if d.reason == "manifest-invalid"
                && d.errors.iter().any(|e| e.contains("secret-missing")))
    };
    let r = create(&mut c);
    assert!(missing(&r), "no store yet: {r:?}");
    assert_eq!(
        set(&mut err),
        sally_cli::EXIT_OK,
        "{}",
        String::from_utf8_lossy(&err)
    );
    let started = |c: &mut sally_cli::client::Client, r: Result<serde_json::Value, _>| {
        let s = r.unwrap_or_else(|e| panic!("stored, so it starts: {e:?}"));
        let id = s["id"].as_str().unwrap().to_owned();
        let ca = env
            .state()
            .join(format!("sessions/{id}/workspace/session-ca.pem"));
        assert!(
            ca.exists(),
            "the egress wrote the session CA: {}",
            ca.display()
        );
        c.call("sessions.stop", serde_json::json!({"id": id}))
            .unwrap();
    };
    let r = create(&mut c);
    started(&mut c, r);
    let mut o = sally_cli::commands::Out {
        out: &mut Vec::new(),
        err: &mut err,
    };
    assert_eq!(
        sally_cli::secrets::rm(&store, "GH_TOKEN", &mut o),
        sally_cli::EXIT_OK
    );
    let r = create(&mut c);
    assert!(missing(&r), "removed, so refused: {r:?}");
    assert_eq!(set(&mut err), sally_cli::EXIT_OK);
    let r = create(&mut c);
    started(&mut c, r);
    // The redactors `serve` wires (Rust review M3, security review M2): a command that carries
    // the value, run in a session that holds it, is audited redacted in the daemon's own log.
    let file = env.root.join("m.yaml");
    std::fs::write(&file, &manifest).unwrap();
    let argv = ["sh".to_owned(), "-c".to_owned(), format!("true {value}")];
    let (mut run_out, mut run_err) = (Vec::new(), Vec::new());
    let code = sally_cli::run::sandbox_run(
        &mut c,
        &std::fs::read_to_string(&file).unwrap(),
        &argv,
        std::io::empty(),
        sally_cli::streams::Sizes::default(),
        &mut sally_cli::commands::Out {
            out: &mut run_out,
            err: &mut run_err,
        },
    );
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&run_err));
    drop(c);
    terminate(&mut d);
    let out = d.finish();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !files_holding(&paths.audit(), b"[REDACTED:GH_TOKEN]").is_empty(),
        "control: the command's argv reached the audit log"
    );
    // Everything Sallyport writes. Podman's own storage is left out: the value here is this
    // test's own argv, which podman's records of the exec may hold, not an injected secret, and
    // its layer files belong to the mapped ids.
    let held: Vec<PathBuf> = [
        "home",
        "run/sallyport",
        "data/sallyport",
        "config/sallyport",
    ]
    .iter()
    .flat_map(|d| files_holding(&env.root.join(d), value.as_bytes()))
    .collect();
    assert_eq!(held, std::slice::from_ref(&store));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(&value));
}

/// A private environment whose `sallyd` runs a podman wrapper named by `sandbox.podman_path`:
/// `start` fails while `<root>/start-fails` exists (a launch fails with its container
/// created), and `rm` of a workspace container (its last argument `sp-ws-…`) fails while
/// `<root>/rm-fails` exists. Anything else runs the trusted podman. Returns the environment and
/// a manifest for the test image.
fn failing_launch_env() -> (Env, String) {
    let env = Env::new();
    let bus = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap()).join("bus");
    std::os::unix::fs::symlink(bus, env.root.join("run/bus")).unwrap();
    let image = load_test_image(&env);
    let (root, real) = (env.root.display().to_string(), trusted_podman());
    assert!(!root.contains('\''), "single-quoted in the script");
    let script = format!(
        "#!/bin/sh\n\
         for a in \"$@\"; do last=\"$a\"; done\n\
         if [ \"$3\" = start ] && [ -e '{root}/start-fails' ]; then\n\
         echo 'start refused by the test' >&2; exit 125\n\
         fi\n\
         if [ \"$1\" = rm ] && [ -e '{root}/rm-fails' ]; then\n\
         case \"$last\" in sp-ws-*) echo 'rm refused by the test' >&2; exit 125;; esac\n\
         fi\n\
         exec '{}' \"$@\"\n",
        real.display()
    );
    use_podman_wrapper(&env, &script);
    (env, plain_manifest(&image))
}

/// A manifest for `image` with nothing else granted.
fn plain_manifest(image: &str) -> String {
    format!(
        "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n\
         runtime:\n  image: {image}\n"
    )
}

/// Writes `script` as `<root>/wrap-bin/podman` and names it in `env`'s `sandbox.podman_path`,
/// beside the test runtime, so the next `sallyd` started there runs it as its podman.
fn use_podman_wrapper(env: &Env, script: &str) {
    let bin = env.root.join("wrap-bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let wrapper = bin.join("podman");
    std::fs::write(&wrapper, script).unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        env.root.join("config/sallyport/config.toml"),
        format!(
            "[sandbox]\nruntime_path = \"{}\"\npodman_path = \"{}\"\n",
            test_runtime().display(),
            std::fs::canonicalize(&wrapper).unwrap().display()
        ),
    )
    .unwrap();
}

/// The allocator settings `sallyd` runs with (RT-INF-03) stay its own: no podman call of a start
/// and of a whole session has one of them in its environment or its arguments, and neither has the
/// first process of the session's workspace container or a command run in it. `sallyd` is started
/// with both variables set, so it holds them for certain. Controls, in-test: the calls that launch
/// and run are among those read, and both environments in the container were printed. The
/// container's half fails only when an argument names a setting, or when podman holds one and
/// passes its environment on.
#[test]
fn no_podman_call_and_no_workspace_container_gets_the_allocator_settings() {
    let s = with_podman_s_calls(
        "tr '\\0' '\\n' <\"/proc/$$/environ\"",
        &[
            ("MALLOC_MMAP_THRESHOLD_", "131072"),
            ("SALLYD_RESTARTED", "1"),
        ],
        "tr '\\0' '\\n' </proc/1/environ && echo between && env",
    );
    s.passed();
    // Anywhere in the text: an argument that names one counts too.
    let ours = |text: &str| {
        let held = ALLOCATOR_NAMES.into_iter().filter(|n| text.contains(n));
        held.collect::<Vec<_>>().join(" ")
    };
    let printed = &s.printed;
    let (first, run) = printed.split_once("between\n").expect("both environments");
    for text in [first, run] {
        assert!(text.lines().any(|l| l.starts_with("PATH=")), "{printed}");
        assert_eq!(ours(text), "", "in the container: {printed}");
    }
    for text in &s.calls {
        assert!(text.lines().any(|l| l.starts_with("PATH=")), "{text}");
        assert_eq!(ours(text), "", "in a podman call: {text}");
    }
    s.launched_and_ran();
}

/// One `sally sandbox run` through the real `sallyd`, whose podman is a wrapper that writes down
/// each call ([`with_podman_s_calls`]).
struct WithCalls {
    /// Kept until the test has said what failed: its end looks for what a run left behind.
    _env: Env,
    /// The command's exit code, its stdout, and what `sally` said.
    code: u8,
    printed: String,
    said: String,
    /// How `sallyd` ended.
    ended: Output,
    /// One text for each podman call: its arguments, each on a line after `arg `, then what the
    /// wrapper was told to write.
    calls: Vec<String>,
}

impl WithCalls {
    fn passed(&self) {
        assert_eq!(self.code, 0, "{}", self.said);
        assert!(
            self.ended.status.success(),
            "{}",
            String::from_utf8_lossy(&self.ended.stderr)
        );
    }

    /// The control: the calls that launch and run are among those written down.
    fn launched_and_ran(&self) {
        for call in ["arg create", "arg init", "arg start", "arg exec"] {
            assert!(
                self.calls.iter().any(|t| t.lines().any(|l| l == call)),
                "control: no call has `{call}` among {}",
                self.calls.len()
            );
        }
    }
}

/// Runs `script` with `sh` in a workspace, through a `sallyd` started with `vars` and a podman
/// that first writes down its arguments and what the shell command `also` prints.
fn with_podman_s_calls(also: &str, vars: &[(&str, &str)], script: &str) -> WithCalls {
    let env = Env::new();
    let bus = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap()).join("bus");
    std::os::unix::fs::symlink(bus, env.root.join("run/bus")).unwrap();
    let image = load_test_image(&env);
    let calls = env.root.join("calls");
    std::fs::create_dir(&calls).unwrap();
    let (dir, real) = (calls.display().to_string(), trusted_podman());
    assert!(!dir.contains('\''), "single-quoted in the script");
    // One file for each call, by its pid.
    use_podman_wrapper(
        &env,
        &format!(
            "#!/bin/sh\n\
             {{ printf 'arg %s\\n' \"$@\"; {also}; }} >>'{dir}/'\"$$\" || exit 125\n\
             exec '{}' \"$@\"\n",
            real.display()
        ),
    );
    let mut c = env.sallyd();
    c.envs(vars.iter().copied());
    let mut d = env.serving(Guard::spawn(c));
    let mut client = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
    let argv = ["sh", "-c", script].map(str::to_owned);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = sally_cli::run::sandbox_run(
        &mut client,
        &plain_manifest(&image),
        &argv,
        std::io::empty(),
        sally_cli::streams::Sizes::default(),
        &mut sally_cli::commands::Out {
            out: &mut out,
            err: &mut err,
        },
    );
    drop(client);
    terminate(&mut d);
    WithCalls {
        code,
        printed: String::from_utf8(out).unwrap(),
        said: String::from_utf8_lossy(&err).into_owned(),
        ended: d.finish(),
        calls: std::fs::read_dir(&calls)
            .unwrap()
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
            .collect(),
        _env: env,
    }
}

/// RT-FS-27: podman, which holds a harness's task and passes a container's output on, has the
/// containers' core limit too, from `sallyd`: 1, soft and hard, in every call of a start and of a
/// whole session. With 0 it could not give a container its 1, since nobody without rights raises a
/// hard limit, and no session would start. Controls, in-test: the limit that `sallyd` was started
/// with is another one, the calls that launch and run are among those read, and the command in the
/// container has printed the same limit.
#[test]
fn rt_fs_27_podman_gets_the_same_limit() {
    let read = |of: &str| format!("grep 'Max core file size' /proc/{of}/limits");
    let limits = |text: &str| -> Vec<String> {
        let line = text.lines().find(|l| l.starts_with("Max core file size"));
        let line = line.unwrap_or_else(|| panic!("no limit in {text}"));
        let values = line.split_whitespace().skip(4).take(2);
        values.map(str::to_owned).collect()
    };
    let own = limits(&std::fs::read_to_string("/proc/self/limits").unwrap());
    assert_ne!(own, ["1", "1"], "control: the test's own limit");
    let s = with_podman_s_calls(&read("$$"), &[], &read("self"));
    for text in &s.calls {
        assert_eq!(limits(text), ["1", "1"], "a podman call: {text}");
    }
    s.passed();
    s.launched_and_ran();
    assert_eq!(limits(&s.printed), ["1", "1"], "in the container");
}

/// How long a workspace's probe asks a close to linger, and how long `control.sock` may take
/// meanwhile.
const LINGER_S: u64 = 10;
const ANSWER: Duration = Duration::from_secs(2);

/// A `sallyd` with two sessions, to whose first one's `net.sock` a socket was just sent
/// ([`pass_a_socket`]).
struct Passing {
    client: sally_cli::client::Client,
    d: Guard,
    ids: [String; 2],
    /// The probe that sent it, and what else it prints.
    probe: Guard,
    lines: std::sync::mpsc::Receiver<String>,
    /// What the kernel said to the option that makes a close linger.
    asked: String,
    env: Env,
}

/// What [`while_a_socket_is_passed`] saw.
struct Passed {
    /// As in [`Passing`].
    asked: String,
    /// What `net.sock` answered the request that came with the socket, and how long after it was
    /// sent.
    reply: (String, Duration),
    /// The longest that `control.sock` took to list the sessions.
    slowest: Duration,
}

/// Runs what `pass` makes of the first session's id: the probe's `pass`, which sends a socket to
/// `net.sock` with a request.
fn pass_a_socket(pass: impl FnOnce(&Env, &str) -> Command) -> Passing {
    pass_a_socket_to(Env::start, pass)
}

/// [`pass_a_socket`] to the `sallyd` that `start` starts.
fn pass_a_socket_to(
    start: impl FnOnce(&Env) -> Guard,
    pass: impl FnOnce(&Env, &str) -> Command,
) -> Passing {
    use std::io::BufRead as _;
    let env = Env::new();
    let bus = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap()).join("bus");
    std::os::unix::fs::symlink(bus, env.root.join("run/bus")).unwrap();
    let image = load_test_image(&env);
    let d = start(&env);
    let mut client = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
    let proxied = format!(
        "{}network:\n  mode: proxy\n  allow:\n    - host: api.mock.test\n",
        plain_manifest(&image)
    );
    let ids = [proxied, plain_manifest(&image)].map(|manifest| {
        let created = client
            .call("sessions.create", serde_json::json!({"manifest": manifest}))
            .unwrap();
        created["id"].as_str().unwrap().to_owned()
    });

    let mut probe = Guard::spawn({
        let mut c = env.command(pass(&env, &ids[0]));
        c.stdout(Stdio::piped());
        c
    });
    let printed = std::io::BufReader::new(probe.child().stdout.take().unwrap());
    let (said, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in printed.lines().map_while(Result::ok) {
            let _ = said.send(line);
        }
    });
    let line = || lines.recv_timeout(Duration::from_secs(60)).unwrap();
    let (asked, passed) = (line(), line());
    assert_eq!(passed, "passed", "{asked}");
    Passing {
        client,
        d,
        ids,
        probe,
        lines,
        asked,
        env,
    }
}

/// [`pass_a_socket`], and meanwhile `control.sock` is asked for the sessions, which it has to
/// list, until that request is answered and a second more. Then both sessions and `sallyd` stop.
fn while_a_socket_is_passed(pass: impl FnOnce(&Env, &str) -> Command) -> Passed {
    let Passing {
        mut client,
        mut d,
        ids,
        probe,
        lines,
        asked,
        env: _env,
    } = pass_a_socket(pass);
    let sent = Instant::now();
    let (mut reply, mut slowest) = (None, Duration::ZERO);
    let end = Instant::now() + Duration::from_secs(3 * LINGER_S);
    let mut last = end;
    while Instant::now() < last {
        let asked = Instant::now();
        let list = client
            .call("sessions.list", serde_json::json!({}))
            .unwrap()
            .to_string();
        slowest = slowest.max(asked.elapsed());
        assert!(ids.iter().all(|id| list.contains(id.as_str())), "{list}");
        if reply.is_none() {
            reply = lines.try_recv().ok().map(|text| (text, sent.elapsed()));
            if reply.is_some() {
                last = Instant::now() + Duration::from_secs(1);
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let reply = reply.expect("control: net.sock answers the request");
    assert!(reply.0.starts_with("reply HTTP/1.1 4"), "{}", reply.0);
    drop(probe);
    for id in &ids {
        client
            .call("sessions.stop", serde_json::json!({"id": id}))
            .unwrap();
    }
    drop(client);
    terminate(&mut d);
    let ended = d.finish();
    let stderr = String::from_utf8_lossy(&ended.stderr);
    assert!(ended.status.success(), "{stderr}");
    Passed {
        asked,
        reply,
        slowest,
    }
}

/// RT-NET-14 on the real binary: a workspace asks for a lingering close on a socket of its own
/// and sends that socket to `net.sock` with a request. The option is refused (ENOSYS), and
/// `control.sock` lists both sessions within [`ANSWER`] all the while. Controls, in-test:
/// `net.sock` answered the request, so `sallyd` had read what came with it; and the list is asked
/// for until that answer is there and a second more.
#[test]
fn rt_net_14_control_sock_answers_while_a_workspace_passes_a_socket() {
    let passed = while_a_socket_is_passed(|_, id| {
        let mut exec = Command::new("podman");
        exec.args(["exec", &format!("sp-ws-{id}")]);
        exec.args([common::container::PROBE, "pass", "/run/sallyport/net.sock"]);
        exec.arg(LINGER_S.to_string());
        exec
    });
    // The option's answer is asserted last: on a profile that lets it by, the times come first.
    let (asked, slowest) = (passed.asked, passed.slowest);
    assert!(slowest < ANSWER, "control.sock took {slowest:?}: {asked}");
    assert_eq!(asked, "linger errno=38");
}

/// RT-NET-15 on the real binary: `net.sock` waits 6 s for a close, made on the host and so past no
/// filter, and `control.sock` lists both sessions within [`ANSWER`] all the while. Controls,
/// in-test: the kernel took the option that makes a close wait, and the request is answered only
/// once that time is over, so its read waited for that close. (The time is below the proxy's limit
/// for a request's head, so that there is an answer.)
#[test]
fn rt_net_15_control_sock_answers_while_net_sock_waits_for_a_close() {
    let linger = Duration::from_secs(6);
    let passed = while_a_socket_is_passed(|env, id| pass_from_the_host(env, id, linger.as_secs()));
    let (reply, after) = passed.reply;
    assert!(
        passed.slowest < ANSWER,
        "control.sock took {:?}",
        passed.slowest
    );
    assert_eq!(passed.asked, "linger ok", "control: the option is set");
    // Timed from the moment that this test read "passed", which may be a little late.
    assert!(
        after + Duration::from_secs(1) >= linger,
        "control: {reply} after {after:?}"
    );
}

/// The probe's `pass` on the host, past no filter, with a close that lingers for `seconds`.
fn pass_from_the_host(env: &Env, id: &str, seconds: u64) -> Command {
    let probe = env.root.join("probe");
    common::container::probe_binary(&probe);
    let mut run = Command::new(probe);
    run.args(["pass", "net.sock", &seconds.to_string()]);
    run.current_dir(env.state().join(format!("sessions/{id}/workspace")));
    run
}

/// What `sallyd`'s log says at its end of the threads that ended sessions left behind.
const LEFT_BEHIND: &str =
    "threads of ended sessions wait for the kernel: this process may stay until they end";

/// A `sallyd` that is told to stop while a thread of `net.sock` waits for a close says in its log
/// that it leaves one, and stops cleanly otherwise. Such a wait ends with the process, so the exit
/// does not last as long as it.
#[test]
fn a_stop_with_a_thread_left_behind_says_so() {
    let linger = Duration::from_secs(60);
    let mut passing = pass_a_socket(|env, id| pass_from_the_host(env, id, linger.as_secs()));
    let asked = Instant::now();
    drop(passing.client);
    terminate(&mut passing.d);
    let ended = passing.d.finish();
    let took = asked.elapsed();
    let log = String::from_utf8_lossy(&ended.stderr);
    println!("the stop took {took:?}");
    assert_eq!(passing.asked, "linger ok", "control: the option is set");
    let line = oplog_line(&log, "warn", LEFT_BEHIND);
    assert!(line.is_some_and(|l| l.contains("threads=\"1\"")), "{log}");
    assert!(ended.status.success(), "{log}");
    assert!(took < linger, "the stop took {took:?}");
}

/// Set for the process that [`a_thread_left_behind_does_not_hold_up_the_next_start`] runs: this
/// test binary, as a `sallyd` that stays. Its value is the folder of that `sallyd`'s [`Env`].
const STAYS: &str = "SALLYPORT_TEST_SALLYD_STAYS";

/// How long that process stays at most, if nobody is left to end it, and how long its thread waits.
const STAYS_FOR: Duration = Duration::from_secs(300);

/// The start of the line that process prints once `sallyd`'s life in it is over.
const OVER: &str = "sallyd's life is over: ";

/// `sallyd`'s life in this process, which then stays as one does that has a thread no signal ends.
/// Only in the test's own folder `root`: never as the `sallyd` of who runs the tests.
fn a_sallyd_that_stays(root: &Path) -> ! {
    assert!(
        root.starts_with(std::fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap()),
        "not a test's folder: {}",
        root.display()
    );
    for (name, sub) in [
        ("HOME", "home"),
        ("XDG_RUNTIME_DIR", "run"),
        ("XDG_DATA_HOME", "data"),
        ("XDG_CONFIG_HOME", "config"),
    ] {
        assert_eq!(
            std::env::var_os(name),
            Some(root.join(sub).into()),
            "{name}"
        );
    }
    let log = sallyd::oplog::Oplog::stderr();
    let ran = sallyd::daemon::serve::run(&log);
    log.flush(Duration::from_secs(2));
    // Unlike the log's lines it is no line of the daemon's own.
    eprintln!("{OVER}{ran:?}");
    std::thread::sleep(STAYS_FOR);
    std::process::exit(1)
}

/// The names of the threads of process `pid`.
fn threads_of(pid: u32) -> Vec<String> {
    let tasks = std::fs::read_dir(format!("/proc/{pid}/task")).unwrap();
    tasks
        .filter_map(|t| std::fs::read_to_string(t.ok()?.path().join("comm")).ok())
        .map(|name| name.trim().to_owned())
        .collect()
}

/// A thread left behind may keep its process after `sallyd`'s end, and does not keep the next
/// `sallyd` from starting: it has neither of `sallyd`'s locks, which both go at this end. Shown with
/// a thread of `net.sock`. Controls, in-test: the log says that one thread was left, the process is
/// still there, and so is that thread, when the next one has started.
#[test]
fn a_thread_left_behind_does_not_hold_up_the_next_start() {
    if let Some(root) = std::env::var_os(STAYS) {
        a_sallyd_that_stays(Path::new(&root));
    }
    let stays = |env: &Env| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args([
            "--exact",
            "a_thread_left_behind_does_not_hold_up_the_next_start",
            "--nocapture",
            "--test-threads=1",
        ]);
        let mut c = env.command(c);
        c.env(STAYS, &env.root);
        env.serving(Guard::spawn(c))
    };
    let mut passing = pass_a_socket_to(stays, |env, id| {
        pass_from_the_host(env, id, STAYS_FOR.as_secs())
    });
    assert_eq!(passing.asked, "linger ok", "control: the option is set");
    drop(passing.client);
    let lines = passing.d.log_lines();
    terminate(&mut passing.d);
    let mut log = String::new();
    while !log.contains(OVER) {
        let line = lines
            .recv_timeout(Duration::from_secs(60))
            .unwrap_or_else(|e| panic!("{e}: {log}"));
        log.push_str(&line);
        log.push('\n');
    }
    assert!(log.contains(&format!("{OVER}Ok(())")), "{log}");
    let left = oplog_line(&log, "warn", LEFT_BEHIND);
    assert!(
        left.is_some_and(|l| l.contains("threads=\"1\"")),
        "control: {log}"
    );

    let mut next = passing.env.start();
    assert!(passing.d.try_wait().is_none(), "control: it is there");
    let names = threads_of(passing.d.id());
    assert!(
        names.iter().any(|n| n == "net.sock"),
        "control: its thread is there: {names:?}"
    );
    terminate(&mut next);
    let ended = next.finish();
    let log = String::from_utf8_lossy(&ended.stderr);
    assert!(ended.status.success(), "{log}");
}

/// The failed launch's session id, from the oplog line its retried cleanup writes, in `log`
/// (`sallyd`'s stderr, read once it has exited).
fn retried_id(log: &str) -> String {
    let line = oplog_line(log, "error", "a failed launch's cleanup is retried")
        .unwrap_or_else(|| panic!("no retried cleanup: {log}"));
    let at = line.find("session=\"").unwrap() + "session=\"".len();
    line[at..].split('"').next().unwrap().to_owned()
}

/// #239, the case its fix must cover: a launch fails, its cleanup cannot remove its container,
/// then `sallyd` is stopped. Shutdown does not report a clean stop: it exits non-zero, and one
/// oplog line names the failed launch. It waits for no retry: the exit comes within a few
/// seconds, while the cleanup still has minutes of pauses ahead. The twin below is the allow
/// case. Control, by hand: without the launcher's set of unconfirmed containers (or without
/// shutdown reading it), this exits 0 with "stopped".
#[test]
fn a_shutdown_with_a_failed_launch_s_container_left_is_not_clean() {
    let (env, manifest) = failing_launch_env();
    std::fs::write(env.root.join("start-fails"), b"").unwrap();
    std::fs::write(env.root.join("rm-fails"), b"").unwrap();
    let mut d = env.start();
    let mut c = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
    let r = c.call("sessions.create", serde_json::json!({"manifest": manifest}));
    assert!(r.is_err(), "the launch was meant to fail: {r:?}");
    drop(c);
    let asked = Instant::now();
    terminate(&mut d);
    let out = d.finish();
    let took = asked.elapsed();
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a clean stop reported: {log}");
    assert!(
        took < Duration::from_secs(15),
        "shutdown waited {took:?}: {log}"
    );
    let id = retried_id(&log);
    let line = oplog_line(&log, "error", UNCONFIRMED_LINE).unwrap_or_else(|| panic!("{log}"));
    assert!(line.contains(&format!("ids=\"{id}\"")), "{line}");
    assert!(oplog_line(&log, "info", "stopped").is_none(), "{log}");
}

/// The allow twin: the failed launch's cleanup succeeds at its first retry (its
/// `sandbox.cleaned` is in the audit log) before `sallyd` is stopped, so shutdown is clean:
/// exit 0 and "stopped", with no failed-launch line.
#[test]
fn a_shutdown_after_a_failed_launch_s_cleanup_finished_is_clean() {
    let (env, manifest) = failing_launch_env();
    let paths = sally_core::paths::Paths::from_lookup(|k| {
        let sub = match k {
            "HOME" => "home",
            "XDG_RUNTIME_DIR" => "run",
            "XDG_DATA_HOME" => "data",
            "XDG_CONFIG_HOME" => "config",
            _ => return None,
        };
        Some(env.root.join(sub).into_os_string())
    })
    .unwrap();
    std::fs::write(env.root.join("start-fails"), b"").unwrap();
    std::fs::write(env.root.join("rm-fails"), b"").unwrap();
    let mut d = env.start();
    let mut c = sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
    let r = c.call("sessions.create", serde_json::json!({"manifest": manifest}));
    assert!(r.is_err(), "the launch was meant to fail: {r:?}");
    drop(c);
    std::fs::remove_file(env.root.join("rm-fails")).unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    while files_holding(&paths.audit(), b"sandbox.cleaned").is_empty() {
        assert!(Instant::now() < end, "no sandbox.cleaned");
        std::thread::sleep(Duration::from_millis(100));
    }
    terminate(&mut d);
    let out = d.finish();
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    assert!(oplog_line(&log, "info", "stopped").is_some(), "{log}");
    assert!(
        oplog_line(&log, "error", UNCONFIRMED_LINE).is_none(),
        "{log}"
    );
}

/// Shutdown's oplog line naming the containers the launcher is removing and has not confirmed
/// gone (a failed launch's, or one nobody holds).
const UNCONFIRMED_LINE: &str = "containers the launcher is removing not confirmed gone";

/// RT-SUP-06 through the daemon: `serve` reads hermetic podman's storage roots at start, adds
/// them to the mount denylist of every validation, and hands the storage check to the launcher.
/// With `sandbox.podman_path` naming a wrapper that moves the graph root to `<root>/moved-store`
/// (outside the data home), a manifest mounting that folder is refused `manifest-invalid` as
/// container storage, and a plain manifest is refused `storage-root` naming the folder; the start
/// line names the moved root. Control, first, in the same environment with the trusted podman:
/// the manifest mounting the folder starts, and is stopped.
#[test]
fn rt_sup_06_the_daemon_refuses_a_mount_of_and_a_launch_on_a_moved_store() {
    let env = Env::new();
    let bus = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap()).join("bus");
    std::os::unix::fs::symlink(bus, env.root.join("run/bus")).unwrap();
    let image = load_test_image(&env);
    let store = env.root.join("moved-store");
    std::fs::create_dir(&store).unwrap();
    let plain = plain_manifest(&image);
    let mounted = format!(
        "{plain}filesystem:\n  mounts:\n    - {{host: \"{}\", guest: /workspace/s, mode: ro}}\n",
        store.display()
    );
    let create = |c: &mut sally_cli::client::Client, m: &str| {
        c.call("sessions.create", serde_json::json!({"manifest": m}))
    };
    let connect = || sally_cli::client::Client::connect(&env.state().join("control.sock")).unwrap();
    let stop = |mut d: Guard| {
        terminate(&mut d);
        let out = d.finish();
        let log = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{log}");
        log
    };
    let d = env.start();
    let mut c = connect();
    let s = create(&mut c, &mounted)
        .unwrap_or_else(|e| panic!("control: it starts on the trusted podman: {e:?}"));
    c.call("sessions.stop", serde_json::json!({"id": s["id"]}))
        .unwrap();
    drop(c);
    stop(d);

    let (shown, real) = (store.display().to_string(), trusted_podman());
    assert!(!shown.contains('\''), "single-quoted in the script");
    use_podman_wrapper(
        &env,
        &format!(
            "#!/bin/sh\nexec '{}' --root '{shown}' \"$@\"\n",
            real.display()
        ),
    );
    let d = env.start();
    let mut c = connect();
    let r = create(&mut c, &mounted);
    assert!(
        matches!(&r, Err(sally_cli::client::Error::Refused(d))
            if d.reason == "manifest-invalid"
                && d.errors.iter().any(|e| e.contains("container storage is never mountable"))),
        "{r:?}"
    );
    let r = create(&mut c, &plain);
    assert!(
        matches!(&r, Err(sally_cli::client::Error::Refused(d))
            if d.reason == "storage-root"
                && d.detail.as_deref().is_some_and(|t| t.contains(&shown))),
        "{r:?}"
    );
    drop(c);
    let log = stop(d);
    let line = oplog_line(&log, "info", "podman resolved").unwrap_or_else(|| panic!("{log}"));
    assert!(line.contains(&format!("graph_root=\"{shown}\"")), "{line}");
    assert!(
        oplog_line(&log, "error", "every launch is refused").is_some(),
        "{log}"
    );
}

/// Every regular file under `dir` (symlinks not followed) whose bytes hold `needle`. A
/// directory or file it cannot read fails the test, naming it: unread is not clean.
fn files_holding(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
    for e in entries {
        let path = e.unwrap().path();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        if meta.is_dir() {
            found.extend(files_holding(&path, needle));
        } else if meta.is_file() {
            let bytes = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            if bytes.windows(needle.len()).any(|w| w == needle) {
                found.push(path);
            }
        }
    }
    found
}
