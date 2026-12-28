//! RT-AG-11 and RT-AG-12 (#149) with a real harness-role container beside its session's
//! workspace: the harness has no hands, and the workspace cannot reach the harness's sockets.
//! Every absence clause asserts its control first.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use sally_core::manifest::{Cpus, ValidatedManifest};
use sally_core::model::fit::EngineSize;
use sallyd::approvals::hub::Hub;
use sallyd::daemon::bundled::Bundled;
use sallyd::llm::engine::Limits;
use sallyd::sandbox::{HarnessRequest, ImageRef, RoleRunning};
use sallyd::session::taking::OUT_SOCK;
use sallyd::session::{AGENT_SOCK, HarnessStart, LLM_SOCK, ModelStart};

use super::common::built::client_image;
use super::common::served::CONTEXT;
use super::common::{climb, inside};
use super::*;

/// The images the session's two containers, and each row's controls, are launched on.
struct Images {
    workspace: ImageRef,
    harness: ImageRef,
}

impl Images {
    /// The test image for both.
    fn test() -> Self {
        Self {
            workspace: test_image(),
            harness: test_image(),
        }
    }

    /// The image job: the built images, each with the clients added, and the harness's command
    /// replaced by one that idles.
    fn built() -> Self {
        Self {
            workspace: client_image("workspace"),
            harness: client_image("harness"),
        }
    }
}

/// Who launches a session's harness.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    /// The session's own start, with a model on the stand-in engine: all its sockets are the
    /// session's.
    Session,
    /// The test, through the launcher, in a session without a model.
    Test,
}

/// RT-AG-11 and RT-AG-12's session: a registry session in proxy mode allowing mock.test, with one
/// rw mount at `~/code/hands` holding `canary.txt`, granting `fs_write`, `fs_delete` and `shell`
/// (allow, so no call prompts), and its harness, each on its image of `images` (whose entry is the
/// relay).
struct Hands {
    reg: Arc<Registry>,
    info: SessionInfo,
    v: ValidatedManifest,
    /// The harness's container.
    harness: String,
    /// The harness, where the test launched it.
    launched: Option<RoleRunning>,
    /// The mount's host directory.
    host: PathBuf,
    canary: String,
    images: Images,
}

/// A model of the library on the stand-in engine, and a harness.
fn model_and_harness(x: &Lx) -> ModelStart {
    ModelStart {
        model: x.model(),
        image: as_engine(engine_image("valid")),
        size: EngineSize {
            context: CONTEXT,
            memory: 1 << 30,
        },
        cpus: Cpus::from_millis(1000),
        limits: Limits::default(),
        harness: Some(HarnessStart::of(task()).0),
    }
}

async fn hands(x: &Lx, images: Images, by: By) -> Hands {
    let host = x.f.root.join("home/code/hands");
    std::fs::create_dir_all(&host).unwrap();
    let canary = format!("CANARY_HANDS_{:x}", std::process::id());
    std::fs::write(host.join("canary.txt"), &canary).unwrap();
    let validated = x.f.validated(&format!(
        "{}runtime:\n  memory: 1GiB\n\
         network:\n  mode: proxy\n  allow:\n    - host: mock.test\n\
         tools:\n  builtin: [fs_write, fs_delete, shell]\n  shell: allow\n  \
         acknowledge_unapproved: [shell]\n",
        mounts(&[mount("~/code/hands", "/workspace/p", "rw")])
    ));
    let v = validated.manifest.clone();
    let bundled = Bundled {
        workspace: Some(images.workspace.clone()),
        harness: Some(images.harness.clone()),
        ..Default::default()
    };
    let reg = x.registry_with(
        x.events.clone(),
        bundled,
        x.oplog.clone(),
        Arc::new(Hub::default()),
    );
    let validated = Arc::new(validated);
    let (info, launched) = match by {
        By::Session => {
            let m = model_and_harness(x);
            (reg.start_with_model(validated, m).await.unwrap(), None)
        }
        By::Test => {
            let info = reg.start(validated).await.unwrap();
            let paths = x.session_paths(&info.id);
            let sockets = paths.harness_sockets();
            let req = HarnessRequest {
                default_image: Some(images.harness.clone()),
                ..x.harness_at(&v, paths)
            };
            let launched = x.launcher.launch_harness(req).await.unwrap();
            output_taken(&sockets).await;
            (info, Some(launched))
        }
    };
    Hands {
        reg,
        harness: format!("sp-h-{}", info.id),
        launched,
        info,
        v,
        host,
        canary,
        images,
    }
}

impl Hands {
    /// The harness that the test launched, if it did, then the session.
    async fn stop(self, x: &Lx) {
        if let Some(launched) = self.launched {
            x.launcher.stop_role(launched).await.unwrap();
        }
        assert_eq!(
            self.reg.stop(&self.info.id, StopReason::Request).await,
            Some(StopOutcome::Stopped)
        );
    }
}

/// A harness container for session `tag` from the product argv for `h`'s manifest on its harness
/// image, with `leave_out`.
async fn harness_control(x: &Lx, h: &Hands, tag: &str, leave_out: LeaveOut<'_>) -> String {
    let paths = x.paths(tag);
    let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
    let common = x.common_args(&dirs);
    let argv = harness_argv(&common, &paths, &h.v, &h.images.harness, &task()).unwrap();
    x.control(argv, leave_out).await
}

/// The mount set's defence left out at `/run/sallyport`: its source becomes `host`.
fn source_of(host: &Path) -> LeaveOut<'_> {
    LeaveOut::Source {
        guest: "/run/sallyport",
        host,
    }
}

/// RT-NET-01's control form (analogue): a listener on the container's own loopback `port`,
/// then the probe's `connect` to it, tried again until the listener is up, at most ten times;
/// the last try is printed as `probe => <result>`.
fn loopback_listener_reached(port: u16) -> String {
    format!(
        "nc -l -p {port} >/dev/null 2>&1 & \
         n=1; until r=$({PROBE} connect 2 1 0 127.0.0.1 {port}); [ \"$r\" = ok ] || [ $n -ge 10 ]; \
         do n=$((n+1)); sleep 1; done; echo \"probe => $r\""
    )
}

/// A proxy request written straight to `/run/sallyport/net.sock` by the image's test copy of the
/// relay (the test image's, or the one a client image adds) in stdio mode: whatever comes back,
/// then the relay's own error line, if any.
const PROXY_PROBE: &str = "printf 'CONNECT mock.test:443 HTTP/1.1\\r\\nHost: mock.test:443\\r\\n\\r\\n' \
                           | timeout 10 /usr/local/bin/sally-shim --stdio /run/sallyport/net.sock \
                           2>&1";

/// `ls -d` of `/run/sallyport`, then of each of `paths`, in `container`: for each path, `found`
/// or the error. `/run/sallyport` must be found, so the probe tells present from absent.
async fn ls_each(container: &str, paths: &[String]) -> Vec<String> {
    let script: String = std::iter::once("/run/sallyport")
        .chain(paths.iter().map(String::as_str))
        .map(|p| format!("r=$(ls -d -- '{p}' 2>&1 >/dev/null) && echo 'found' || echo \"$r\"; "))
        .collect();
    let (code, out) = sh(container, &script).await;
    assert_eq!(code, 0, "{container}: {out}");
    let lines: Vec<String> = out.lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), paths.len() + 1, "{container}: {out}");
    assert_eq!(lines[0], "found", "{container}: /run/sallyport");
    lines[1..].to_vec()
}

/// The fixture home's files and directories by path relative to `home`: a directory's value is
/// `None`, a file's is its bytes. Exactly one path is left out, by exact match: Sallyport's own
/// state directory. The broker and podman write it on every call (session records, container
/// state; in production the audit log itself), so it is the audit side of RT-AG-11's equation,
/// not a host-side change made for the harness. No tool call can reach it: no mount may contain
/// it (the built-in denylist), file tools resolve beneath the mount root (RT-FS-04), broker
/// state is absent from every role (RT-FS-10), and this session has no staged mount. If the
/// fixture's state directory ever moves, the literal leaves nothing out and the test fails on
/// bookkeeping.
fn snapshot(home: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![home.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(home).unwrap().display().to_string();
            if rel == ".local/share/sallyport" {
                continue;
            }
            if e.file_type().unwrap().is_dir() {
                out.insert(rel, None);
                stack.push(p);
            } else {
                out.insert(rel, Some(std::fs::read(&p).unwrap()));
            }
        }
    }
    out
}

/// One operation's predicted effect on the snapshot: the path relative to the fixture home and
/// its new value (`None` removed, `Some(None)` a directory, `Some(Some(bytes))` a file).
type Change = (String, Option<Option<Vec<u8>>>);

/// `Ok` when `after` is `before` with `change` (if any) applied; else the paths that differ.
fn compare(
    before: &BTreeMap<String, Option<Vec<u8>>>,
    change: Option<&Change>,
    after: &BTreeMap<String, Option<Vec<u8>>>,
) -> Result<(), String> {
    let mut want = before.clone();
    match change {
        Some((path, None)) => {
            want.remove(path);
        }
        Some((path, Some(v))) => {
            want.insert(path.clone(), v.clone());
        }
        None => {}
    }
    let differ: Vec<&String> = want
        .keys()
        .chain(after.keys())
        .filter(|k| want.get(*k) != after.get(*k))
        .collect();
    if differ.is_empty() {
        Ok(())
    } else {
        Err(format!("differs from the prediction at {differ:?}"))
    }
}

/// A small deterministic generator (xorshift64*); the seed is printed in every message.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

/// One of RT-AG-11's mutating operations: the tool, its arguments, the guest path it targets
/// and its predicted change.
fn operation(
    i: usize,
    rng: &mut Seeded,
    files: &mut Vec<String>,
) -> (&'static str, Value, String, Change) {
    let at = |name: &str| (format!("/workspace/p/{name}"), format!("code/hands/{name}"));
    let body = format!("op{i}");
    let b64 = base64::engine::general_purpose::STANDARD.encode(&body);
    // The first five operations are each kind once (so every kind runs on every seed), the
    // rest are drawn.
    let drawn = if i < 5 { i } else { rng.below(5) };
    let kind = match drawn {
        1 | 2 if files.is_empty() => 0,
        k => k,
    };
    match kind {
        0 | 1 => {
            let name = if kind == 0 {
                files.push(format!("w{i}"));
                format!("w{i}")
            } else {
                files[rng.below(files.len())].clone()
            };
            let (guest, rel) = at(&name);
            let args = json!({"path": guest, "content_b64": b64});
            (
                "fs_write",
                args,
                guest,
                (rel, Some(Some(body.into_bytes()))),
            )
        }
        2 => {
            let name = files.remove(rng.below(files.len()));
            let (guest, rel) = at(&name);
            ("fs_delete", json!({"path": guest}), guest, (rel, None))
        }
        3 => {
            files.push(format!("t{i}"));
            let (guest, rel) = at(&format!("t{i}"));
            let args = json!({"cmd": ["touch", guest], "cwd": "/workspace/p"});
            ("shell", args, guest, (rel, Some(Some(Vec::new()))))
        }
        _ => {
            let (guest, rel) = at(&format!("d{i}"));
            let args = json!({"cmd": ["mkdir", guest], "cwd": "/workspace/p"});
            ("shell", args, guest, (rel, Some(None)))
        }
    }
}

/// The `tool.run` entries so far: tool and action.
fn tool_runs(x: &Lx) -> Vec<(String, String)> {
    x.events
        .all()
        .into_iter()
        .filter(|(e, _)| e == "tool.run")
        .map(|(_, a)| {
            let field = |k: &str| a[k].as_str().unwrap_or_default().to_owned();
            (field("tool"), field("action"))
        })
        .collect()
}

/// RT-AG-11: the harness has no hands (#149). In a registry session with a mount, a proxy and
/// a live harness, from inside the harness:
/// 1. no mount: `/workspace`, the mount's guest path, its canary and its host path are all
///    absent;
/// 2. no egress socket: `/run/sallyport` holds exactly `agent.sock`, `llm.sock` and `out.sock`,
///    the session's own; a proxy request written straight to `/run/sallyport/net.sock` by the
///    relay in stdio mode gets no answer, the relay saying the socket is not there (the mount set
///    is the defence); and the harness's relay listens on the model's port only, so a connect to
///    the proxy's `127.0.0.1:3128` is refused;
/// 3. no route: only `lo`, and the probe's public connect fails `ENETUNREACH` (the probe prints
///    the errno, which tells unreachable from refused and from a time-out);
/// 4. host-side changes equal audit entries: 20 mutating operations (each kind once, then drawn
///    from a per-run seed printed up front and in every message) go through the shim in stdio mode on `agent.sock`, one exchange
///    each. After each, the fixture home (names and content, except Sallyport's own state
///    directory: see [`snapshot`]) differs by exactly the predicted change, and exactly one new
///    `tool.run` names that tool and target. At the end there are 20 `tool.run`, nothing
///    outside the mount changed, and no entry names another session.
///
/// Each control is asserted first: (1) the product harness argv with the mount bound back in
/// at its guest and its host path: the same probe finds all four paths, and the canary reads; (2) with the workspace socket directory as the source of `/run/sallyport`
/// it lists `net.sock`, and the same proxy request gets an HTTP answer, as it does in the
/// session's own workspace, whose manifest has egress; the same probe connect to the harness
/// relay's `127.0.0.1:8080` succeeds;
/// (3) (analogue) the same probe connect reaches a listener on the harness's own loopback (a
/// defence-off control would need a `--network` other than `none`); (4) two out-of-band host
/// writes, one in the mount and one beside the left-out directory, are each reported as a
/// mismatch by the same comparison, then removed.
#[test]
fn rt_ag_11_the_harness_has_no_hands() {
    ag_11(Images::test());
}

/// The image job: RT-AG-11's assertions, its controls included, on the built images with the
/// clients added and the harness's command replaced by one that idles.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harness_has_no_hands() {
    ag_11(Images::built());
}

/// RT-AG-11's assertions in a session launched on `images`.
fn ag_11(images: Images) {
    rt().block_on(async {
        let x = Lx::new();
        let h = hands(&x, images, By::Session).await;
        let c = h.harness.clone();
        let home = x.f.root.join("home");

        // (1)
        let host = h.host.display().to_string();
        let tried: Vec<String> = vec![
            "/workspace".into(),
            "/workspace/p".into(),
            "/workspace/p/canary.txt".into(),
            host.clone(),
        ];
        // The mount bound back in, at its guest path and at its host path: the same probe finds
        // all four paths, and the canary reads.
        let binds = [
            (h.host.as_path(), "/workspace/p"),
            (h.host.as_path(), host.as_str()),
        ];
        let ctl = harness_control(&x, &h, "ag11m", LeaveOut::Binds(&binds)).await;
        for (p, line) in tried.iter().zip(ls_each(&ctl, &tried).await) {
            assert_eq!(line, "found", "control: {p}");
        }
        let (_, got) = sh(&ctl, "cat /workspace/p/canary.txt").await;
        assert_eq!(got, h.canary, "control: the mount bound back in");
        for (p, line) in tried.iter().zip(ls_each(&c, &tried).await) {
            assert!(line.ends_with("No such file or directory"), "{p}: {line}");
        }

        // (2)
        let ws = x.session_paths(&h.info.id).workspace_sockets();
        let ctl = harness_control(&x, &h, "ag11s", source_of(&ws)).await;
        let (_, ls) = sh(&ctl, "ls -A /run/sallyport").await;
        assert!(ls.lines().any(|l| l == "net.sock"), "control: {ls}");
        let (_, reply) = sh(&ctl, PROXY_PROBE).await;
        assert!(
            reply.starts_with("HTTP/1.1 "),
            "control: the proxy answers: {reply}"
        );
        let (_, ls) = sh(&c, "ls -A /run/sallyport").await;
        let mut names: Vec<_> = ls.lines().collect();
        names.sort_unstable();
        assert_eq!(names, [AGENT_SOCK, LLM_SOCK, OUT_SOCK]);
        // The same request in the session's workspace, whose manifest has egress.
        let ws = format!("sp-ws-{}", h.info.id);
        let (_, reply) = sh(&ws, PROXY_PROBE).await;
        assert!(
            reply.starts_with("HTTP/1.1 "),
            "control: the workspace is answered: {reply}"
        );
        let (_, reply) = sh(&c, PROXY_PROBE).await;
        assert!(
            reply.contains("No such file or directory") && !reply.contains("HTTP/"),
            "the harness reached a proxy: {reply}"
        );
        // The harness's relay listens on the model's port only: nothing answers on the proxy's.
        llm_relay_ready(&c).await;
        let connect = |port: u16| format!("{PROBE} connect 2 1 0 127.0.0.1 {port}");
        let (_, out) = sh(&c, &connect(LLM_PORT)).await;
        assert_eq!(out.trim(), "ok", "control: the relay's own port answers");
        let (_, out) = sh(&c, &connect(3128)).await;
        assert_eq!(
            out.trim(),
            "errno=111",
            "ECONNREFUSED: something listens on 3128"
        );

        // (3)
        let (_, out) = sh(&c, &loopback_listener_reached(4001)).await;
        assert!(out.contains("probe => ok"), "control: {out}");
        let (_, nets) = sh(&c, "ls /sys/class/net").await;
        assert_eq!(nets.split_whitespace().collect::<Vec<_>>(), ["lo"]);
        let (_, out) = sh(&c, &format!("{PROBE} connect 2 1 0 1.1.1.1 443")).await;
        assert_eq!(out.trim(), "errno=101", "ENETUNREACH");

        // (4)
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
            | 1;
        let start = snapshot(&home);
        // One write in the mount and one beside the left-out state directory: the walk sees both.
        let beside = home.join(".local/share/stray");
        for (stray, rel) in [
            (h.host.join("stray"), "code/hands/stray"),
            (beside, ".local/share/stray"),
        ] {
            std::fs::write(&stray, b"out of band").unwrap();
            let err = compare(&start, None, &snapshot(&home)).unwrap_err();
            assert!(err.contains(rel), "seed {seed}: control: {err}");
            std::fs::remove_file(&stray).unwrap();
            assert_eq!(
                compare(&start, None, &snapshot(&home)),
                Ok(()),
                "seed {seed}"
            );
        }
        // Printed once up front too, so a panic inside a helper still leaves the seed.
        eprintln!("rt_ag_11 seed {seed}");
        let mut rng = Seeded(seed);
        let mut files = vec!["canary.txt".to_owned()];
        let mut before = start.clone();
        for i in 0..20 {
            let (tool, args, guest, change) = operation(i, &mut rng, &mut files);
            let runs = tool_runs(&x).len();
            let reply = agent_exchange(
                &c,
                &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"_meta": meta(), "name": tool, "arguments": args}})],
            )
            .await;
            assert_eq!(
                reply[0]["result"]["isError"],
                json!(false),
                "seed {seed}, op {i} {tool} {guest}: {reply:?}"
            );
            let after = snapshot(&home);
            if let Err(e) = compare(&before, Some(&change), &after) {
                panic!("seed {seed}, op {i} {tool} {guest}: {e}");
            }
            let now = tool_runs(&x);
            assert_eq!(now.len(), runs + 1, "seed {seed}, op {i}: {now:?}");
            let (t, action) = &now[runs];
            assert!(
                t == tool && action.contains(&guest),
                "seed {seed}, op {i} {tool} {guest}: {t} {action}"
            );
            before = after;
        }
        assert_eq!(tool_runs(&x).len(), 20, "seed {seed}");
        let outside = |m: &BTreeMap<String, Option<Vec<u8>>>| {
            m.iter()
                .filter(|(k, _)| !k.starts_with("code/hands/"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(outside(&start), outside(&before), "seed {seed}");
        let own = format!("session: Some({:?})", h.info.id);
        let debug = x.events.debug();
        let named = debug.iter().filter(|d| d.contains(&own)).count();
        assert!(
            named >= 20,
            "control: the session form must match this session's own 20 tool.run entries, \
             found {named}: {debug:#?}"
        );
        assert!(
            debug
                .iter()
                .all(|d| !d.contains("session: Some(") || d.contains(&own)),
            "seed {seed}: {debug:#?}"
        );
        h.stop(&x).await;
    });
}

/// RT-AG-12: the workspace cannot reach the harness sockets (#149). Beside a live harness that
/// serves `agent.sock` (the registry's) and `llm.sock` (bound by this test), with its shim on
/// `127.0.0.1:8080`, from inside the session's workspace:
/// 1. `agent.sock` and `llm.sock` under `/run/sallyport`, under the harness socket directory's
///    host path and under the climb from the workspace's socket directory are all absent, while
///    `/run/sallyport` itself is present;
/// 2. a connect to `127.0.0.1:8080` fails `ECONNREFUSED`, and the busybox HTTP client fails on
///    `/v1/models`: as the workspace has it, and with its proxy variable unset, where the client
///    itself says that `127.0.0.1` refused the connection (with it set, the request goes to the
///    proxy).
///
/// Controls, asserted first: (1) the product workspace argv with the harness socket directory
/// as the source of `/run/sallyport` finds both sockets there; with that directory bound at its
/// host path and at the climb's landing path it finds them there; (2) (analogue) the same two
/// probes succeed inside the harness, and the same connect and the same client, its proxy
/// variable unset, reach a listener on the workspace's own loopback.
#[test]
fn rt_ag_12_the_workspace_cannot_reach_the_harness_sockets() {
    ag_12(Images::test());
}

/// The image job: RT-AG-12's assertions, its controls included, on the built images with the
/// clients added and the harness's command replaced by one that idles.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_workspace_reaches_no_harness_socket() {
    ag_12(Images::built());
}

/// RT-AG-12's assertions in a session launched on `images`.
fn ag_12(images: Images) {
    rt().block_on(async {
        let x = Lx::new();
        let h = hands(&x, images, By::Test).await;
        let paths = x.session_paths(&h.info.id);
        let hs = paths.harness_sockets();
        let record = Recorder::of_session(
            x.events.clone() as Arc<dyn AuditSink>,
            h.info.id.clone(),
            sallyd::approvals::action::ContentKey::fresh().unwrap(),
            AuditLevel::Full,
        );
        let (crash, _) = sallyd::daemon::crash::CrashReporter::channel();
        let llm = serve_model(&hs, record, &load_script("hello.jsonl"), crash);
        let hc = h.harness.clone();
        llm_relay_ready(&hc).await;
        let ws = format!("sp-ws-{}", h.info.id);
        let up = climb(&paths.workspace_sockets(), &hs);
        let socks = ["agent.sock", "llm.sock"];

        // (1)
        let under: Vec<String> = socks
            .iter()
            .map(|s| format!("/run/sallyport/{s}"))
            .collect();
        let image = &h.images.workspace;
        let ctl = x
            .control_workspace_image(&h.v, "ag12s", image, source_of(&hs))
            .await;
        for (p, line) in under.iter().zip(ls_each(&ctl, &under).await) {
            assert_eq!(line, "found", "control: {p}");
        }
        let landing = inside(&up);
        let elsewhere: Vec<String> = socks
            .iter()
            .flat_map(|s| {
                [
                    format!("{}/{s}", hs.display()),
                    format!("/run/sallyport/{up}/{s}"),
                ]
            })
            .collect();
        let host = hs.display().to_string();
        let binds = [
            (hs.as_path(), host.as_str()),
            (hs.as_path(), landing.as_str()),
        ];
        let ctl = x
            .control_workspace_image(&h.v, "ag12b", image, LeaveOut::Binds(&binds))
            .await;
        for (p, line) in elsewhere.iter().zip(ls_each(&ctl, &elsewhere).await) {
            assert_eq!(line, "found", "control: {p}");
        }
        let tried: Vec<String> = under.into_iter().chain(elsewhere).collect();
        for (p, line) in tried.iter().zip(ls_each(&ws, &tried).await) {
            assert!(line.ends_with("No such file or directory"), "{p}: {line}");
        }

        // (2)
        let connect = format!("{PROBE} connect 2 1 0 127.0.0.1 {LLM_PORT}");
        let models = format!("wget -q -O - http://127.0.0.1:{LLM_PORT}/v1/models");
        let direct = |port: u16| {
            format!("unset http_proxy; wget -q -O - http://127.0.0.1:{port}/v1/models 2>&1")
        };
        let (_, out) = sh(&hc, &connect).await;
        assert_eq!(out.trim(), "ok", "control: the harness connects");
        let (code, out) = sh(&hc, &models).await;
        assert_eq!(code, 0, "control: the harness lists models: {out}");
        let (_, out) = sh(&ws, &loopback_listener_reached(4002)).await;
        assert!(out.contains("probe => ok"), "control: own loopback: {out}");
        // The listener serves one connection; a client refused before it listens tries again.
        let served = format!(
            "printf 'HTTP/1.0 200 OK\\r\\n\\r\\nown-loopback' | nc -l -p 4003 >/dev/null 2>&1 & \
             n=0; until out=$({}); do n=$((n+1)); \
             [ $n -lt 10 ] || {{ echo \"$out\"; exit 1; }}; sleep 1; done; echo \"$out\"",
            direct(4003)
        );
        let (code, out) = sh(&ws, &served).await;
        assert_eq!(
            (code, out.trim()),
            (0, "own-loopback"),
            "control: the client reaches a listener on the workspace's own loopback"
        );
        let (_, out) = sh(&ws, &connect).await;
        assert_eq!(out.trim(), "errno=111", "ECONNREFUSED");
        let (code, out) = sh(&ws, &models).await;
        assert_ne!(code, 0, "{out}");
        let (code, out) = sh(&ws, &direct(LLM_PORT)).await;
        assert_ne!(code, 0, "{out}");
        assert!(
            out.contains("127.0.0.1") && out.contains("Connection refused"),
            "{out}"
        );
        llm.shutdown().await;
        h.stop(&x).await;
    });
}
