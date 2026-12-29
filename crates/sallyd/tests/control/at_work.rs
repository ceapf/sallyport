//! The rows of a harness container beside the shipped command while it works: the built image by the
//! digest that ships, with no layer more, its program in the middle of its task. The model asks for
//! a command that waits for a person, so the program has both its clients open and is held there as
//! long as the test looks. The image has no client the other rows' probes call, but it has Python,
//! and [`LOOK`] is one script of it.
//!
//! The other rows of the image job run on an image whose command idles (`common/built.rs`), since
//! they have the harness make requests that the shipped program does not.

use super::agent_rows::{PROXY_TO_MOCK, Run, asks_for_its_shell, begin, folder, speaking, touch};
use super::*;
use common::served::within;

/// What a process in the harness's container sees, as one line of JSON. Each connect is its errno,
/// 0 when it is taken; each path its mode and owner, or nothing when it is not there.
const LOOK: &str = r#"
import json, os, socket, stat, sys
def line(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().decode().replace("\0", " ").strip()
    except OSError:
        return ""
def tcp(host, port):
    with socket.socket() as s:
        s.settimeout(10)
        return s.connect_ex((host, port))
def at(path):
    try:
        s = os.lstat(path)
    except FileNotFoundError:
        return None
    return [stat.filemode(s.st_mode), s.st_uid]
folder = "/run/sallyport"
pids = [p for p in os.listdir("/proc") if p.isdigit() and int(p) != os.getpid()]
print(json.dumps({
    "init": line(1),
    "programs": sorted(line(p) for p in pids if "python" in line(p)),
    "sockets": {n: at(f"{folder}/{n}") for n in os.listdir(folder)},
    "paths": [at(p) for p in sys.argv[1:]],
    "model": tcp("127.0.0.1", 8080),
    "proxy": tcp("127.0.0.1", 3128),
    "outside": tcp("1.1.1.1", 443),
    "links": [name for _, name in socket.if_nameindex()],
}))
"#;

/// A session whose harness, the shipped one, waits at the prompt of its first call, and that
/// prompt. Its manifest has a mount and a proxy, so there is something for the harness not to have.
async fn at_work() -> (Run, Value) {
    let c = speaking();
    folder(&c, "ag15");
    let body = format!("{}{PROXY_TO_MOCK}", asks_for_its_shell());
    let mut run = begin(c, &body, vec![touch()]).await;
    let prompt = run.desk.next().await;
    (run, prompt)
}

/// What [`LOOK`] sees in the harness of `run`, with `paths`.
async fn look(run: &Run, paths: &[&str]) -> Value {
    let name = format!("sp-h-{}", run.id);
    let args = ["python3", "-I", "-c", LOOK].into_iter();
    let args: Vec<String> = args
        .chain(paths.iter().copied())
        .map(str::to_owned)
        .collect();
    let seen = tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        exec_in(&name, &args)
    });
    let (code, out) = seen.await.unwrap();
    assert_eq!(code, 0, "{out}");
    serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"))
}

/// The harness was still at its call when the test had looked: approved now, it goes on to its end.
async fn went_on(mut run: Run, prompt: &Value) {
    assert_eq!(run.all("tool.pending").len(), 1);
    run.desk.answer(prompt, "approve").await;
    run.done().await;
}

/// RT-FS-09's last clause beside the shipped command: the container's first process is the init
/// running the relay, and the one program besides is the image's harness, which runs as the
/// relay's child and not in its place.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harness_works_below_its_relay() {
    rt().block_on(async {
        let (run, prompt) = at_work().await;
        let seen = look(&run, &[]).await;
        assert_eq!(
            seen["init"],
            "/run/podman-init -- /opt/sallyport/sally-shim run --listen \
             127.0.0.1:8080=/run/sallyport/llm.sock -- /opt/sallyport/harness"
        );
        let program = "/usr/local/bin/python3 -I /opt/sallyport/harness";
        assert_eq!(seen["programs"], json!([program]), "{seen}");
        went_on(run, &prompt).await;
    });
}

/// RT-FS-10's list and RT-AG-11's absences beside the shipped command. Its folder holds its three
/// sockets alone, each its own at 0600; the workspace, the mount, by its guest and its host path,
/// and the proxy's socket are not there; its relay listens for the model and nothing listens on the
/// proxy's port; there is no route out. Control: in-test, the same look finds the harness's own
/// folder, and the same connect is taken on the model's port.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harness_at_work_has_its_sockets_and_nothing_more() {
    rt().block_on(async {
        let (run, prompt) = at_work().await;
        let host = run.c.x.f.root.join("home/code/ag15");
        assert!(host.exists());
        let paths = [
            "/opt/sallyport",
            "/workspace",
            "/workspace/p",
            host.to_str().unwrap(),
            "/run/sallyport/net.sock",
        ];
        let seen = look(&run, &paths).await;
        let own = json!(["srw-------", ids().uid]);
        let sockets = json!({"agent.sock": own, "llm.sock": own, "out.sock": own});
        assert_eq!(seen["sockets"], sockets, "{seen}");
        let found: Vec<bool> = seen["paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| !p.is_null())
            .collect();
        assert_eq!(found, [true, false, false, false, false], "{seen}");
        assert_eq!(seen["model"], 0, "control: the relay listens: {seen}");
        assert_eq!(seen["proxy"], 111, "ECONNREFUSED: {seen}");
        assert_eq!(seen["outside"], 101, "ENETUNREACH: {seen}");
        assert_eq!(seen["links"], json!(["lo"]), "{seen}");
        went_on(run, &prompt).await;
    });
}

/// RT-AG-12 beside the shipped command: the session's workspace has none of the harness's three
/// sockets, and nothing answers it on the port of the harness's relay. Control: in-test, all three
/// are in the harness's folder and its relay takes the same connect there.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_workspace_does_not_reach_the_built_harness_at_work() {
    rt().block_on(async {
        let (run, prompt) = at_work().await;
        let sockets = ["agent", "llm", "out"].map(|s| format!("/run/sallyport/{s}.sock"));
        let seen = look(&run, &sockets.each_ref().map(String::as_str)).await;
        let there = seen["paths"].as_array().unwrap();
        assert!(there.iter().all(|p| !p.is_null()), "control: {seen}");
        assert_eq!(seen["model"], 0, "control: {seen}");

        let workspace = format!("sp-ws-{}", run.id);
        let script = format!(
            "ls -A /run/sallyport; echo; {PROBE} connect 2 1 0 127.0.0.1 {}",
            8080
        );
        let (code, out) = within(&workspace, &script).await;
        let (listed, connect) = out.split_once("\n\n").unwrap_or_else(|| panic!("{out}"));
        let listed: Vec<&str> = listed.lines().collect();
        assert!(listed.contains(&"net.sock"), "control: {out}");
        let own = |n: &&str| ["agent.sock", "llm.sock", "out.sock"].contains(n);
        assert!(!listed.iter().any(own), "{out}");
        assert_eq!(connect.trim(), "errno=111", "ECONNREFUSED, status {code}");
        went_on(run, &prompt).await;
    });
}
