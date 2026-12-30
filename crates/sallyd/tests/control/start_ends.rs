//! A `sessions.create` that ends before its reply, over the real registry: its client leaves, or
//! `sallyd` stops, while the workspace launches. The start ends the session for that reason, no
//! later step begins, and nothing of it is left.

use super::*;

/// A start's steps up to its workspace's launch, and that session's end.
const ENDED_AT_THE_LAUNCH: [&str; 3] = ["sandbox.launch", "sandbox.stop", "session.closed"];

/// The params of a driven create, bound to its connection or not.
fn driven(bound: bool) -> Value {
    let model = json!({"kind": "scripted", "driven": true, "script": "{\"fail\":true}\n"});
    let mut p = json!({"manifest": HEADER, "model": model});
    if bound {
        p["lifetime"] = json!("connection");
    }
    p
}

/// The session and sandbox entries so far, in order.
fn story(c: &Cx) -> Vec<String> {
    let mut all = c.x.events.list();
    all.retain(|e| e.starts_with("session.") || e.starts_with("sandbox."));
    all
}

/// The bound on a start's end, from the event that ends it until every container is gone.
const ENDS: Duration = Duration::from_secs(60);

/// Waits until `done`; panics after [`ENDS`].
async fn until(c: &Cx, what: &str, done: impl Fn() -> bool) {
    let end = std::time::Instant::now() + ENDS;
    while !done() {
        assert!(std::time::Instant::now() < end, "{what}: {:?}", story(c));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// How long a test gives the connection's task to see its end before the launch goes on.
const SEEN: Duration = Duration::from_millis(300);

/// Sends a driven create, half-closes its connection while the workspace launches, and lets the
/// launch go on; the connection closes with no reply.
async fn leave_at_the_launch(c: &Cx, bound: bool) {
    let held = c.x.events.held(&["sandbox.launch"]);
    let Wire { mut r, mut w, .. } = {
        let mut w = c.connect();
        w.send("sessions.create", driven(bound)).await;
        w
    };
    c.x.events.until_parked("sandbox.launch", 1).await;
    w.shutdown().await.unwrap();
    tokio::time::sleep(SEEN).await;
    drop(held);
    let mut reply = String::new();
    let read = tokio::time::timeout(ENDS, r.read_line(&mut reply));
    assert_eq!(read.await.expect("still open").unwrap(), 0, "{reply}");
}

/// RT-AG-08b: the client leaves while the workspace launches, its session bound to it or not: no
/// `session.start`, the workspace removed, `session.closed` `disconnect`, and the control log
/// says nothing more. Control: the same create whose client stays is answered, and without
/// `lifetime` its session outlives the connection.
#[test]
fn rt_ag_08b_a_client_that_leaves_during_the_workspaces_launch_ends_its_session() {
    rt().block_on(async {
        for bound in [true, false] {
            let c = cx();
            leave_at_the_launch(&c, bound).await;
            // Before the connection closed.
            assert_eq!(story(&c), ENDED_AT_THE_LAUNCH, "bound: {bound}");
            let closed = c.x.events.args("session.closed").unwrap();
            assert_eq!(closed["reason"], "disconnect");
            assert!(c.reg.list().is_empty() && !c.x.listed());
        }

        let c = cx();
        let mut w = c.connect();
        let r = w.call("sessions.create", driven(false)).await;
        let id = r["result"]["id"].as_str().expect("control").to_owned();
        drop(w);
        tokio::time::sleep(SEEN).await;
        assert_eq!(story(&c), ["sandbox.launch", "session.start"]);
        // Ended by this stop, not by the connection's end a little later.
        let r = c.connect().call("sessions.stop", json!({"id": id})).await;
        assert!(r.get("error").is_none(), "{r}");
        for event in ["session.stop", "session.closed"] {
            assert_eq!(c.x.events.args(event).unwrap()["reason"], "request");
        }
    });
}

/// As above, but the workspace's stop fails: the control log has the one `session.refuse`, and
/// the session stays listed until a later round ends it, still `disconnect`.
#[test]
fn a_failed_stop_of_a_session_whose_client_left_is_recorded() {
    rt().block_on(async {
        let c = cx();
        c.x.events.fail(&["sandbox.stop"]);
        leave_at_the_launch(&c, false).await;
        let id = c.reg.list()[0].id.clone();
        let refused = c.x.events.args("session.refuse").unwrap();
        assert_eq!(refused["id"], json!(id));
        assert_eq!(refused["reason"], "stop-failed");
        assert_eq!(refused["cause"], "disconnect");
        c.x.events.fail(&[]);
        until(&c, "the session's end", || c.reg.list().is_empty()).await;
        let closed = c.x.events.args("session.closed").unwrap();
        assert_eq!(closed["reason"], "disconnect");
        assert_eq!(c.x.events.args("session.stop"), None);
    });
}

/// RT-AG-08b: `sallyd` stops while the workspace launches, in the daemon's own order: the create is
/// dropped first, as the control listener drops it after its grace, then the registry shuts down.
/// The session ends `shutdown`, never `disconnect`, and the shutdown waits for it. Control: the
/// create of the test above whose client stays.
#[test]
fn rt_ag_08b_a_shutdown_during_the_workspaces_launch_ends_its_session() {
    rt().block_on(async {
        for bound in [true, false] {
            let c = cx();
            let held = c.x.events.held(&["sandbox.launch"]);
            let (client, server) = tokio::io::duplex(1 << 20);
            let serving = tokio::spawn(Arc::clone(&c.control).serve_stream(server, PEER));
            let (r, w) = split(client);
            let mut w = Wire {
                r: BufReader::new(r),
                w,
                next: 1,
            };
            w.send("sessions.create", driven(bound)).await;
            c.x.events.until_parked("sandbox.launch", 1).await;
            serving.abort();
            assert!(serving.await.unwrap_err().is_cancelled());
            let stopping = tokio::spawn({
                let reg = Arc::clone(&c.reg);
                async move { reg.shutdown().await }
            });
            tokio::time::sleep(SEEN).await;
            assert!(!stopping.is_finished(), "the shutdown did not wait");
            drop(held);
            let left = tokio::time::timeout(ENDS, stopping).await;
            assert_eq!(left.expect("still stopping").unwrap(), Vec::<String>::new());
            assert_eq!(story(&c), ENDED_AT_THE_LAUNCH, "bound: {bound}");
            let closed = c.x.events.args("session.closed").unwrap();
            assert_eq!(closed["reason"], "shutdown");
            assert!(c.reg.list().is_empty() && !c.x.listed());
        }
    });
}
