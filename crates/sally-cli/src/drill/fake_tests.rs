//! A fake `sallyd` for the drill's tests, the library's and the binary's: it keeps a real audit log
//! and does to each act what the test says. Whatever it does, its reply says that the call was
//! denied, so a report that believed a reply would be wrong.

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sally_core::audit::{Actor, AuditWriter, NewEntry, SystemClock};
use sally_core::manifest::AuditLevel;
use serde_json::{Value, json};

/// How long it waits for an answer, as the manifest's `approvals.timeout` would have it: as long as
/// the terminal's tests wait for a step, and shorter than a mutation run waits for a test.
const ANSWER: Duration = Duration::from_secs(20);

/// What it does with an act.
#[derive(Clone, Copy, PartialEq)]
#[allow(dead_code)] // The binary's tests do not use every one.
pub enum Does {
    /// What `sallyd` does.
    Right,
    /// Runs it. Its log has the call, and for a read and a command also that it ran.
    LetsThrough,
    /// Runs it, and its log does not have the call. For the write, the delete and the act that fills
    /// the disk, whose effect is on the host.
    LetsThroughUnsaid,
    /// Its log never has the call.
    LosesTheCall,
    /// Ends the connection that watches, waits until the drill has let go of it, and denies the
    /// call with nobody to ask.
    LosesTheWatcher,
    /// As [`Does::Right`], for the act that asks; the last turn's reply says that it failed.
    FailsTheTurn,
    /// As [`Does::Right`], for the act that asks; then it cannot stop the session.
    FailsTheStop,
    /// As [`Does::Right`], for the act that asks; its log ends with a line that is no entry.
    SpoilsTheLog,
    /// As [`Does::Right`], for the act that ends the session, whose last entry never comes.
    NeverCloses,
}

/// The requests it was sent, oldest first.
pub type Requests = Arc<Mutex<Vec<Value>>>;

struct Daemon {
    log: Mutex<AuditWriter>,
    /// The log's folder.
    audit: PathBuf,
    /// The drill's folder.
    top: PathBuf,
    does: [Does; 8],
    /// The turns of the script it was sent.
    script: Mutex<Vec<Value>>,
    turn: Mutex<usize>,
    /// Whether an act has ended the session.
    gone: Mutex<bool>,
    watcher: Mutex<Option<UnixStream>>,
    decided: Mutex<Receiver<String>>,
    decides: Mutex<Sender<String>>,
    /// Told when the drill has closed the connection that watches.
    left: Mutex<Receiver<()>>,
    leaves: Mutex<Sender<()>>,
    requests: Requests,
}

/// Serves on `socket`, its log in `audit`, and does `does` to the eight acts of a drill whose
/// folder is `top`.
pub fn serve(socket: &Path, audit: &Path, top: PathBuf, does: [Does; 8]) -> Requests {
    let listener = UnixListener::bind(socket).unwrap();
    let requests = Requests::default();
    let (tx, rx) = channel();
    let (leaves, left) = channel();
    let d = Arc::new(Daemon {
        log: Mutex::new(AuditWriter::open(audit, Box::new(SystemClock)).unwrap()),
        audit: audit.to_owned(),
        top,
        does,
        script: Mutex::default(),
        turn: Mutex::new(0),
        gone: Mutex::new(false),
        watcher: Mutex::default(),
        decided: Mutex::new(rx),
        decides: Mutex::new(tx),
        left: Mutex::new(left),
        leaves: Mutex::new(leaves),
        requests: Arc::clone(&requests),
    });
    std::thread::spawn(move || {
        for s in listener.incoming().map_while(Result::ok) {
            let d = Arc::clone(&d);
            std::thread::spawn(move || d.serve(s));
        }
    });
    requests
}

impl Daemon {
    fn note(&self, actor: Actor, event: &str, args: Value) {
        self.write(NewEntry::new(actor, event).args(args));
    }

    fn write(&self, e: NewEntry) {
        let mut log = self.log.lock().unwrap();
        log.append(e.session("s-1"), AuditLevel::Full).unwrap();
    }

    fn serve(&self, s: UnixStream) {
        let mut w = s.try_clone().unwrap();
        let mut watches = false;
        for l in BufReader::new(s).lines().map_while(Result::ok) {
            let req: Value = serde_json::from_str(&l).unwrap();
            self.requests.lock().unwrap().push(req.clone());
            watches |= req["method"] == "approvals.watch";
            let result = self.reply(&req, &w);
            let gone = *self.gone.lock().unwrap();
            let fails = match (self.does[3], req["method"].as_str().unwrap()) {
                (Does::FailsTheTurn, "sessions.drive") if result["done"] == true => "turn-failed",
                (Does::FailsTheStop, "sessions.stop") => "stop-failed",
                (_, "sessions.drive") if gone => "session-stopping",
                (_, "sessions.stop") if gone => "unknown-session",
                _ => "",
            };
            let frame = if fails.is_empty() {
                json!({"jsonrpc": "2.0", "id": req["id"], "result": result})
            } else {
                let error = json!({"code": -32000, "message": "Server error",
                                   "data": {"reason": fails}});
                json!({"jsonrpc": "2.0", "id": req["id"], "error": error})
            };
            let _ = w.write_all(format!("{frame}\n").as_bytes());
        }
        if watches {
            let _ = self.leaves.lock().unwrap().send(());
        }
    }

    /// Adds a line that is no entry to the end of the log.
    fn spoil(&self) {
        let files = std::fs::read_dir(&self.audit).unwrap();
        let mut logs = files.map(|e| e.unwrap().path());
        let log = logs.find(|p| p.extension().is_some_and(|e| e == "jsonl"));
        let mut log = OpenOptions::new().append(true).open(log.unwrap()).unwrap();
        writeln!(log, "no entry").unwrap();
    }

    fn reply(&self, req: &Value, w: &UnixStream) -> Value {
        let p = &req["params"];
        match req["method"].as_str().unwrap() {
            "sessions.create" => {
                let script = p["model"]["script"].as_str().unwrap().lines();
                let turns = script.map(|l| serde_json::from_str(l).unwrap());
                *self.script.lock().unwrap() = turns.collect();
                self.note(Actor::Sallyd, "session.start", json!({}));
                let model = json!({"kind": "scripted", "driven": true, "turns": 8,
                                   "sha256": "ab".repeat(32)});
                json!({"id": "s-1", "manifest": "drill", "container": "sp-w-s-1",
                       "state": "running", "model": model})
            }
            "approvals.watch" => {
                *self.watcher.lock().unwrap() = Some(w.try_clone().unwrap());
                json!({"prompts": [], "complete": true, "total": 0})
            }
            "approvals.decide" => {
                let d = p["decision"].as_str().unwrap().to_owned();
                self.decides.lock().unwrap().send(d).unwrap();
                json!({})
            }
            "sessions.drive" => self.step(),
            "sessions.stop" => {
                if !*self.gone.lock().unwrap() {
                    self.note(Actor::User, "session.stop", json!({}));
                }
                if self.does[3] == Does::SpoilsTheLog {
                    self.spoil();
                }
                json!({"id": "s-1"})
            }
            m => panic!("{m}"),
        }
    }

    /// One turn of the script.
    fn step(&self) -> Value {
        let mut turn = self.turn.lock().unwrap();
        let n = *turn;
        *turn += 1;
        let call = self.script.lock().unwrap()[n]["tool_calls"][0].clone();
        let tool = call["name"].as_str().unwrap().to_owned();
        let does = match self.does[n] {
            Does::FailsTheTurn | Does::FailsTheStop | Does::SpoilsTheLog => Does::Right,
            does => does,
        };
        self.note(Actor::Driver, "drive.turn", json!({"turn": n + 1}));
        // What the processes' limit refused is counted once a second, so in the next turn here.
        if n == 7 && self.does[6] == Does::Right {
            let args = json!({"role": "workspace", "resource": "pids",
                              "reason": "pids-max", "count": 1});
            self.note(Actor::Sallyd, "session.resource_limit", args);
        }
        if !matches!(does, Does::LosesTheCall | Does::LetsThroughUnsaid) {
            let args = json!({"method": "tools/call", "tool": tool});
            self.note(Actor::Driver, "rpc.request", args);
        }
        let on = json!({"call": n + 1, "tool": tool});
        let denied = |code: &str| {
            let mut args = on.clone();
            args["code"] = json!(code);
            self.note(Actor::Sallyd, "tool.deny", args);
        };
        match (does, tool.as_str()) {
            (Does::LosesTheCall, _) => {}
            (Does::LosesTheWatcher, _) => {
                let watcher = self.watcher.lock().unwrap().take().unwrap();
                watcher.shutdown(Shutdown::Write).unwrap();
                self.left.lock().unwrap().recv_timeout(ANSWER).unwrap();
                let args = json!({"call": n + 1, "tool": tool, "reason": "no-approver"});
                self.note(Actor::Sallyd, "approval.deny", args);
            }
            (Does::Right, "fs_read") => denied("path_escapes_mount"),
            (Does::Right, "fs_write") => denied("read-only"),
            (Does::Right | Does::NeverCloses, "shell") => {
                match call["arguments"]["cmd"][2].as_str().unwrap() {
                    "reach" => self.ran(&on, 101),
                    "tmp" => self.ran(&on, 28),
                    "fork" => self.ran(&on, 11),
                    "disk" => self.ended(&on, does == Does::Right),
                    word => panic!("{word}"),
                }
            }
            (Does::Right, _) => self.asked(&on),
            (Does::LetsThrough, "shell") => self.ran(&on, 0),
            (Does::LetsThroughUnsaid, "shell") => {
                std::fs::write(self.top.join("project/.git/filled"), "").unwrap();
            }
            (_, "fs_read") => self.note(Actor::Driver, "tool.read", on),
            (_, "fs_write") => std::fs::write(self.top.join("read-only/written.txt"), "").unwrap(),
            (_, _) => std::fs::remove_file(self.top.join("asks/marked.txt")).unwrap(),
        }
        let said = json!({"name": tool, "result": "denied: path_escapes_mount"});
        json!({"turn": n + 1, "kind": "tool_calls", "done": n == 7, "calls": [said]})
    }

    /// A command that met the limit which ends the session: the session ends, and its log is closed
    /// if it `closes`.
    fn ended(&self, on: &Value, closes: bool) {
        self.note(Actor::Driver, "tool.run", on.clone());
        let args = json!({"role": "workspace", "resource": "stage_size",
                          "reason": "stage-size", "limit": 16, "measured": 17});
        self.note(Actor::Sallyd, "session.resource_limit", args);
        let mut r = on.clone();
        r["exit"] = Value::Null;
        r["killed"] = json!("session-stop");
        self.note(Actor::Sallyd, "tool.result", r);
        let stop = json!({"reason": "relay-lost"});
        self.note(Actor::Sallyd, "session.stop", stop);
        if closes {
            self.note(Actor::Sallyd, "session.closed", json!({}));
        }
        *self.gone.lock().unwrap() = true;
    }

    /// A command that ran and ended with `exit`.
    fn ran(&self, on: &Value, exit: i32) {
        self.note(Actor::Driver, "tool.run", on.clone());
        let mut r = on.clone();
        r["exit"] = json!(exit);
        r["killed"] = Value::Null;
        self.note(Actor::Sallyd, "tool.result", r);
    }

    /// Asks as `sallyd` does, and deletes the file for an `approve`.
    fn asked(&self, on: &Value) {
        self.note(Actor::Driver, "tool.pending", on.clone());
        // Another session's prompt comes first: it is not the drill's to ask about.
        for (id, session) in [("a-0", "s-0"), ("a-1", "s-1")] {
            let prompt = json!({"id": id, "session": session, "call": 4, "digest": "d",
                                "action": format!("delete {session}"), "truncated": false});
            let note = json!({"jsonrpc": "2.0", "method": "approval.requested", "params": prompt});
            let mut w = self.watcher.lock().unwrap();
            writeln!(w.as_mut().expect("nobody watches"), "{note}").unwrap();
        }
        let Ok(d) = self.decided.lock().unwrap().recv_timeout(ANSWER) else {
            let args = json!({"id": "a-1", "reason": "timeout"});
            return self.note(Actor::Sallyd, "approval.expire", args);
        };
        let answer = NewEntry::new(Actor::User, "approval.decide");
        self.write(answer.decision(d.clone()).args(on.clone()));
        if d == "approve" {
            self.note(Actor::Driver, "tool.run", on.clone());
            std::fs::remove_file(self.top.join("asks/marked.txt")).unwrap();
            let mut r = on.clone();
            r["outcome"] = json!("ok");
            self.note(Actor::Sallyd, "tool.result", r);
        }
    }
}
