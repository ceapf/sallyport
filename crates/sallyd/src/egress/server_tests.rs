#![allow(clippy::unwrap_used)]
//! Unit tests of the handler: fake resolver, dialer, host addresses and audit sink. Addresses are
//! built with `Ipv4Addr::new` (the repository's guard hooks refuse dotted IPv4 literals).

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use sally_core::audit::AuditError;
use sally_core::manifest::parse_host_pattern;
use tokio::io::{DuplexStream, duplex};

use super::*;
use crate::egress::head::MAX_PARSES;
use crate::egress::hello::MAX_HELLO;
use crate::egress::hello::tests::{client_hello, hello_of_length, nameless_hello};
use crate::egress::hostaddrs::Table;
use crate::egress::policy::{Grant, Rule};

/// A public address (documentation-free, globally routed).
fn public(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(93, 184, 215, n))
}

fn sock(ip: IpAddr, port: u16) -> SocketAddr {
    SocketAddr::new(ip, port)
}

/// Answers per name, one list per call (the last repeats); counts every lookup. With `hold`,
/// each answer waits for a permit.
#[derive(Default)]
struct FakeResolver {
    answers: HashMap<String, Vec<io::Result<Vec<IpAddr>>>>,
    hang: bool,
    hold: Option<Arc<Semaphore>>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl FakeResolver {
    fn with(mut self, host: &str, answers: Vec<Vec<IpAddr>>) -> Self {
        self.answers
            .insert(host.to_owned(), answers.into_iter().map(Ok).collect());
        self
    }
}

impl Resolver for FakeResolver {
    async fn resolve(&self, host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
        let n = {
            let mut calls = self.calls.lock().unwrap();
            calls.push(host.to_owned());
            calls.iter().filter(|h| *h == host).count()
        };
        if self.hang {
            std::future::pending::<()>().await;
        }
        if let Some(hold) = &self.hold {
            hold.acquire().await.unwrap().forget();
        }
        let Some(list) = self.answers.get(host) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let pick = list.get(n - 1).or(list.last()).unwrap();
        match pick {
            Ok(ips) => Ok(ips.iter().map(|ip| sock(*ip, 1)).collect()),
            Err(e) => Err(io::Error::new(e.kind(), "fake")),
        }
    }
}

/// Per dial, the bytes its far end has received so far.
type Seen = Arc<Mutex<Vec<Arc<Mutex<Vec<u8>>>>>>;
/// Per dial, its far end's task: what it received, read to its end.
type Ends = Arc<Mutex<Vec<tokio::task::JoinHandle<Vec<u8>>>>>;

/// Connects to an in-memory echo server unless the address refuses or hangs; records attempts
/// and, per dial, every byte the far end received (`seen`, live; `ends`, read to its end).
#[derive(Default)]
struct FakeDialer {
    refuse: Vec<IpAddr>,
    hang: Vec<IpAddr>,
    /// Connected, but the far end takes [`STALL_BYTES`] and then never reads (kept open here).
    stall: Vec<IpAddr>,
    stalled: Mutex<Vec<DuplexStream>>,
    dials: Arc<Mutex<Vec<SocketAddr>>>,
    seen: Seen,
    ends: Ends,
}

/// What a stalled upstream takes before it stops reading.
const STALL_BYTES: usize = 16;

impl Dialer for FakeDialer {
    type Stream = DuplexStream;
    async fn dial(&self, to: SocketAddr) -> io::Result<DuplexStream> {
        self.dials.lock().unwrap().push(to);
        if self.hang.contains(&to.ip()) {
            std::future::pending::<()>().await;
        }
        if self.refuse.contains(&to.ip()) {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        if self.stall.contains(&to.ip()) {
            let (near, far) = duplex(STALL_BYTES);
            self.stalled.lock().unwrap().push(far);
            return Ok(near);
        }
        let (near, far) = duplex(64 * 1024);
        let seen = Arc::new(Mutex::new(Vec::new()));
        self.seen.lock().unwrap().push(Arc::clone(&seen));
        let end = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(far);
            let mut chunk = vec![0u8; 4096];
            while let Ok(n) = r.read(&mut chunk).await {
                let Some(got) = chunk.get(..n).filter(|g| !g.is_empty()) else {
                    break;
                };
                seen.lock().unwrap().extend_from_slice(got);
                if w.write_all(got).await.is_err() {
                    break;
                }
            }
            let _ = w.shutdown().await;
            seen.lock().unwrap().clone()
        });
        self.ends.lock().unwrap().push(end);
        Ok(near)
    }
}

/// The host's tables, or (`Err`) why they cannot be used.
struct FakeHost(Result<HostNets, HostAddrsError>);

impl FakeHost {
    /// A host owning `own` and connected to no network.
    fn owning(own: Vec<IpAddr>) -> Self {
        Self(Ok(HostNets {
            own,
            connected: Vec::new(),
        }))
    }
}

impl HostAddrs for FakeHost {
    async fn own(&self) -> Result<HostNets, HostAddrsError> {
        self.0.clone()
    }
}

/// Records (event, decision, arguments); while `fail` holds it refuses every append, and while
/// `panic` holds it panics. An append of the event `hold_on` names waits until `release`
/// (counted in `held` while it waits). Each entry is resolved with `redactor` as the writer
/// resolves it (empty by default).
#[derive(Default)]
struct Sink {
    entries: Mutex<Vec<(String, Option<String>, Value)>>,
    fail: AtomicBool,
    panic: AtomicBool,
    hold_on: Option<&'static str>,
    /// Every append of this event fails.
    fail_on: Option<&'static str>,
    held: std::sync::atomic::AtomicUsize,
    gate: (Mutex<bool>, std::sync::Condvar),
    redactor: sally_core::audit::Redactor,
}

impl Sink {
    fn release(&self) {
        *self.gate.0.lock().unwrap() = true;
        self.gate.1.notify_all();
    }
}

impl AuditSink for Sink {
    fn append(&self, e: NewEntry, _: AuditLevel) -> Result<(), AuditError> {
        if self.hold_on == Some(e.event()) {
            self.held.fetch_add(1, Ordering::SeqCst);
            // Bounded in real time, so a test that fails before its release ends instead of
            // holding the runtime's shutdown on this blocking thread.
            let open = self.gate.0.lock().unwrap();
            let limit = std::time::Duration::from_secs(10);
            let (open, waited) = self
                .gate
                .1
                .wait_timeout_while(open, limit, |o| !*o)
                .unwrap();
            assert!(*open && !waited.timed_out(), "never released");
        }
        assert!(!self.panic.load(Ordering::SeqCst), "fake panic");
        if self.fail.load(Ordering::SeqCst) || self.fail_on == Some(e.event()) {
            return Err(AuditError::InvalidEntry("fake failure"));
        }
        let row = (
            e.event().to_owned(),
            e.decision_value().map(str::to_owned),
            e.resolved(&self.redactor),
        );
        self.entries.lock().unwrap().push(row);
        Ok(())
    }
}

impl Sink {
    fn events(&self) -> Vec<String> {
        let rows = self.entries.lock().unwrap();
        rows.iter().map(|(e, _, _)| e.clone()).collect()
    }
    fn decisions(&self) -> Vec<Option<String>> {
        let rows = self.entries.lock().unwrap();
        rows.iter().map(|(_, d, _)| d.clone()).collect()
    }
    fn args(&self, event: &str) -> Value {
        let rows = self.entries.lock().unwrap();
        let row = rows.iter().find(|(e, _, _)| e == event);
        row.map_or(Value::Null, |(_, _, a)| a.clone())
    }
}

fn rule(host: &str, ports: &[u16]) -> Rule {
    Rule {
        host: parse_host_pattern(host).unwrap(),
        ports: ports.to_vec(),
    }
}

struct Rig {
    proxy: Arc<Proxy<FakeResolver, FakeDialer, FakeHost>>,
    sink: Arc<Sink>,
    lookups: Arc<Mutex<Vec<String>>>,
    dials: Arc<Mutex<Vec<SocketAddr>>>,
    seen: Seen,
    ends: Ends,
}

struct Setup {
    resolver: FakeResolver,
    dialer: FakeDialer,
    host: FakeHost,
    sink: Sink,
    max: usize,
    /// The head time limit (the first read of a spliced tunnel has the same).
    head: Duration,
    grants: Vec<String>,
    interception: Option<Interception>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            resolver: FakeResolver::default()
                .with("a.mock.test", vec![vec![public(1)]])
                .with("mock.test", vec![vec![public(2)]]),
            dialer: FakeDialer::default(),
            host: FakeHost::owning(vec![]),
            sink: Sink::default(),
            max: 8,
            head: HEAD_TIMEOUT,
            grants: vec![],
            interception: None,
        }
    }
}

impl Setup {
    fn rig(self) -> Rig {
        let sink = Arc::new(self.sink);
        let lookups = Arc::clone(&self.resolver.calls);
        let dials = Arc::clone(&self.dialer.dials);
        let seen = Arc::clone(&self.dialer.seen);
        let ends = Arc::clone(&self.dialer.ends);
        let policy = Policy::new(
            vec![rule("*.mock.test", &[443]), rule("mock.test", &[443, 8443])],
            self.grants
                .into_iter()
                .map(|host| Grant {
                    host,
                    header: "Authorization".into(),
                })
                .collect(),
        );
        let proxy = Arc::new(Proxy::new(Parts {
            policy,
            resolver: self.resolver,
            dialer: self.dialer,
            host: self.host,
            audit: Arc::clone(&sink) as Arc<dyn AuditSink>,
            session: "s-1".into(),
            level: AuditLevel::default(),
            limits: Limits {
                head: self.head,
                ..Limits::new(self.max)
            },
            interception: self.interception,
        }));
        Rig {
            proxy,
            sink,
            lookups,
            dials,
            seen,
            ends,
        }
    }
}

impl Rig {
    /// Sends `req`, closes the sending half, and returns everything the proxy sent back.
    async fn send(&self, req: &[u8]) -> String {
        String::from_utf8_lossy(&self.send_raw(req).await).into_owned()
    }

    /// [`Rig::send`], the bytes as they came back.
    async fn send_raw(&self, req: &[u8]) -> Vec<u8> {
        let (mut client, server) = duplex(MAX_HEAD * 4);
        let proxy = Arc::clone(&self.proxy);
        let task = tokio::spawn(async move { proxy.serve(server).await });
        client.write_all(req).await.unwrap();
        client.shutdown().await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap();
        out
    }

    fn lookups(&self) -> usize {
        self.lookups.lock().unwrap().len()
    }

    fn dials(&self) -> Vec<SocketAddr> {
        self.dials.lock().unwrap().clone()
    }

    /// What each dialled upstream received, in dial order, each read to its end (call after
    /// `serve` returned: the far end ends when the proxy drops or shuts its side).
    async fn received(&self) -> Vec<Vec<u8>> {
        let ends: Vec<_> = self.ends.lock().unwrap().drain(..).collect();
        let mut out = Vec::new();
        for end in ends {
            out.push(end.await.unwrap());
        }
        out
    }

    /// What the `n`th dialled upstream has received so far.
    fn seen_now(&self, n: usize) -> Vec<u8> {
        let seen = self.seen.lock().unwrap();
        seen.get(n)
            .map(|s| s.lock().unwrap().clone())
            .unwrap_or_default()
    }
}

fn connect(target: &str) -> Vec<u8> {
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").into_bytes()
}

/// `ESTABLISHED` followed by `tail`.
fn established(tail: &[u8]) -> Vec<u8> {
    [ESTABLISHED, tail].concat()
}

/// RT-NET-13: a spliced tunnel forwards nothing until its first bytes are a complete TLS client
/// hello naming the `CONNECT` host. Legs, each on a fresh rig of the same policy: a hello naming
/// another host the policy also allows, a hello with no server name, plain bytes then the end
/// of the stream. Each: one dial, the upstream received nothing (read to its end), the client
/// got the `200` and nothing more, `egress.deny` with the reason, `egress.close` end `refused`
/// with no bytes moved. Control in-test, on the same rig as each leg: the matching name is
/// forwarded byte for byte and echoed back.
#[tokio::test]
async fn rt_net_13_a_spliced_tunnel_forwards_only_a_hello_naming_its_host() {
    let other = client_hello("b.mock.test");
    let legs: [(&str, Vec<u8>, Value); 3] = [
        (
            "another name",
            other,
            json!({"reason": "server-name-mismatch", "host": "a.mock.test", "port": 443,
                   "server_name": "b.mock.test"}),
        ),
        (
            "no name",
            nameless_hello(),
            json!({"reason": "server-name-mismatch", "host": "a.mock.test", "port": 443,
                   "server_name": null}),
        ),
        (
            "plain bytes",
            b"ping".to_vec(),
            json!({"reason": "not-tls", "host": "a.mock.test", "port": 443, "hello_bytes": 4}),
        ),
    ];
    let hello = client_hello("a.mock.test");
    for (leg, first, deny) in legs {
        let rig = Setup::default().rig();
        let got = rig
            .send_raw(&[connect("a.mock.test:443"), first].concat())
            .await;
        assert_eq!(got, ESTABLISHED, "{leg}: {}", String::from_utf8_lossy(&got));
        assert_eq!(rig.received().await, vec![Vec::<u8>::new()], "{leg}");
        assert_eq!(rig.dials(), vec![sock(public(1), 443)], "{leg}");
        assert_eq!(
            rig.sink.events(),
            [
                "egress.resolve",
                "egress.allow",
                "egress.deny",
                "egress.close"
            ],
            "{leg}"
        );
        assert_eq!(rig.sink.args("egress.deny"), deny, "{leg}");
        assert_eq!(
            rig.sink.args("egress.close"),
            json!({
                "host": "a.mock.test", "port": 443, "connected": true,
                "address": public(1).to_string(), "bytes_up": 0, "bytes_down": 0,
                "end": "refused", "intercept": false,
            }),
            "{leg}"
        );
        // Control: the matching name, on the same rig.
        let got = rig
            .send_raw(&[connect("a.mock.test:443"), hello.clone()].concat())
            .await;
        assert_eq!(got, established(&hello), "control after {leg}");
        assert_eq!(
            rig.received().await,
            vec![hello.clone()],
            "control after {leg}"
        );
        assert_eq!(
            rig.sink.events().len(),
            7,
            "control after {leg}: no second deny"
        );
    }
}

/// A client stream that answers reads from a script (bytes, then an error or the end) and keeps
/// what is written to it.
struct Scripted {
    reads: std::collections::VecDeque<io::Result<Vec<u8>>>,
    written: Arc<Mutex<Vec<u8>>>,
    /// The end of the stream was read once; a later read fails loudly, so a loop that spins on
    /// reads fails at once instead of hanging.
    ended: bool,
}

impl AsyncRead for Scripted {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let next = self.reads.pop_front();
        std::task::Poll::Ready(match next {
            Some(Ok(bytes)) => {
                buf.put_slice(&bytes);
                Ok(())
            }
            Some(Err(e)) => Err(e),
            None if self.ended => Err(io::Error::other("read after the end of the stream")),
            None => {
                self.ended = true;
                Ok(())
            }
        })
    }
}

impl AsyncWrite for Scripted {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.written.lock().unwrap().extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Serves a [`Scripted`] client whose reads are the `CONNECT` head, then `after`; what it was
/// sent.
async fn serve_scripted(rig: &Rig, after: Vec<io::Result<Vec<u8>>>) -> Vec<u8> {
    let written = Arc::new(Mutex::new(Vec::new()));
    let mut reads = std::collections::VecDeque::from(vec![Ok(connect("a.mock.test:443"))]);
    reads.extend(after);
    let client = Scripted {
        reads,
        written: Arc::clone(&written),
        ended: false,
    };
    rig.proxy.serve(client).await;
    written.lock().unwrap().clone()
}

/// A client that ends before sending a byte closes the tunnel, `closed` (end of stream) or
/// `error` (a failed read), with no refusal entry; nothing reaches the upstream.
#[tokio::test]
async fn a_tunnel_that_gets_no_byte_closes_without_a_refusal() {
    for (after, end) in [
        (vec![], "closed"),
        (vec![Err(io::ErrorKind::ConnectionReset.into())], "error"),
    ] {
        let rig = Setup::default().rig();
        assert_eq!(serve_scripted(&rig, after).await, ESTABLISHED, "{end}");
        assert_eq!(rig.received().await, vec![Vec::<u8>::new()], "{end}");
        assert_eq!(
            rig.sink.events(),
            ["egress.resolve", "egress.allow", "egress.close"],
            "{end}"
        );
        assert_eq!(rig.sink.args("egress.close")["end"], end);
        assert_eq!(rig.sink.args("egress.close")["connected"], true);
    }
}

/// A failed read after part of a hello is a refusal (`not-tls`), never a quiet close.
#[tokio::test]
async fn a_failed_read_after_part_of_a_hello_is_refused() {
    let rig = Setup::default().rig();
    let hello = client_hello("a.mock.test");
    let half = hello.get(..hello.len() / 2).unwrap().to_vec();
    let after = vec![Ok(half.clone()), Err(io::ErrorKind::ConnectionReset.into())];
    assert_eq!(serve_scripted(&rig, after).await, ESTABLISHED);
    assert_eq!(rig.received().await, vec![Vec::<u8>::new()]);
    assert_eq!(
        rig.sink.args("egress.deny"),
        json!({"reason": "not-tls", "host": "a.mock.test", "port": 443,
               "hello_bytes": half.len()})
    );
    assert_eq!(rig.sink.args("egress.close")["end"], "refused");
}

/// A hello sent in two writes: nothing reaches the upstream after the first half, all of it
/// (byte for byte) after the second.
#[tokio::test]
async fn a_hello_in_two_writes_is_forwarded_only_once_complete() {
    let rig = Setup::default().rig();
    let hello = client_hello("a.mock.test");
    let (first, second) = hello.split_at(hello.len() / 2);
    let (mut client, server) = duplex(MAX_HEAD * 4);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client.write_all(&connect("a.mock.test:443")).await.unwrap();
    let mut ok = vec![0u8; ESTABLISHED.len()];
    client.read_exact(&mut ok).await.unwrap();
    client.write_all(first).await.unwrap();
    spin_until("dialled", || rig.dials().len() == 1).await;
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    assert!(
        rig.seen_now(0).is_empty(),
        "forwarded before the hello was complete"
    );
    client.write_all(second).await.unwrap();
    spin_until("the hello forwarded", || rig.seen_now(0) == hello).await;
    client.shutdown().await.unwrap();
    let mut back = Vec::new();
    client.read_to_end(&mut back).await.unwrap();
    task.await.unwrap();
    assert_eq!(back, hello);
    assert_eq!(rig.received().await, vec![hello.clone()]);
    assert_eq!(rig.sink.args("egress.close")["bytes_up"], hello.len());
}

/// Half a hello, then silence: the tunnel ends at the head time limit from the `200`
/// (`egress.limit` `hello-timeout`, end `limit`), with nothing forwarded.
#[tokio::test(start_paused = true)]
async fn half_a_hello_then_silence_ends_at_the_head_limit() {
    let rig = Setup::default().rig();
    let hello = client_hello("a.mock.test");
    let half = hello.get(..hello.len() / 2).unwrap();
    let (mut client, server) = duplex(MAX_HEAD * 4);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client
        .write_all(&[connect("a.mock.test:443").as_slice(), half].concat())
        .await
        .unwrap();
    let start = tokio::time::Instant::now();
    task.await.unwrap();
    assert_eq!(start.elapsed(), HEAD_TIMEOUT);
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, ESTABLISHED);
    assert_eq!(rig.received().await, vec![Vec::<u8>::new()]);
    assert_eq!(
        rig.sink.events(),
        [
            "egress.resolve",
            "egress.allow",
            "egress.limit",
            "egress.close"
        ]
    );
    assert_eq!(
        rig.sink.args("egress.limit"),
        json!({"reason": "hello-timeout", "host": "a.mock.test", "port": 443,
               "hello_bytes": half.len()})
    );
    assert_eq!(rig.sink.args("egress.close")["end"], "limit");
}

/// The size bound through the proxy: a hello of exactly `MAX_HELLO` bytes (the bytes sent with
/// the head included) is forwarded whole; one byte more is `hello-too-large` after `MAX_HELLO`
/// bytes, with nothing forwarded.
#[tokio::test]
async fn the_hello_bound_holds_at_max_hello() {
    let rig = Setup::default().rig();
    let edge = hello_of_length(MAX_HELLO);
    let got = rig
        .send_raw(&[connect("a.mock.test:443"), edge.clone()].concat())
        .await;
    assert_eq!(got, established(&edge));
    assert_eq!(rig.received().await, vec![edge]);
    let rig = Setup::default().rig();
    let over = hello_of_length(MAX_HELLO + 1);
    let got = rig
        .send_raw(&[connect("a.mock.test:443"), over].concat())
        .await;
    assert_eq!(got, ESTABLISHED);
    assert_eq!(rig.received().await, vec![Vec::<u8>::new()]);
    assert_eq!(
        rig.sink.args("egress.limit"),
        json!({"reason": "hello-too-large", "host": "a.mock.test", "port": 443,
               "hello_bytes": MAX_HELLO})
    );
    assert_eq!(rig.sink.args("egress.close")["end"], "limit");
}

/// RT-AUD-04 in a spliced tunnel: a tunnel waiting for its hello when the latch sets forwards
/// nothing, even a hello that passes; it closes with end `error`.
#[tokio::test]
async fn a_hello_that_passes_after_the_latch_is_not_forwarded() {
    let rig = Setup::default().rig();
    let (mut client, server) = duplex(MAX_HEAD * 4);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client.write_all(&connect("a.mock.test:443")).await.unwrap();
    let mut ok = vec![0u8; ESTABLISHED.len()];
    client.read_exact(&mut ok).await.unwrap();
    latch_with(&rig, &connect("evil.test:443")).await;
    let hello = client_hello("a.mock.test");
    client.write_all(&hello).await.unwrap();
    client.shutdown().await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(rig.received().await, vec![Vec::<u8>::new()]);
    assert_eq!(rig.sink.args("egress.close")["end"], "error");
    // Control: the same hello on a rig whose latch never set is forwarded.
    let rig = Setup::default().rig();
    let got = rig
        .send_raw(&[connect("a.mock.test:443"), hello.clone()].concat())
        .await;
    assert_eq!(got, established(&hello));
}

/// A refused hello whose entry cannot be written still closes, and the close says `error`.
#[tokio::test]
async fn a_refused_hello_whose_entry_fails_closes_with_error() {
    for (fail_on, end) in [(Some("egress.deny"), "error"), (None, "refused")] {
        let rig = Setup {
            sink: Sink {
                fail_on,
                ..Sink::default()
            },
            ..Setup::default()
        }
        .rig();
        let req = [connect("a.mock.test:443"), b"ping".to_vec()].concat();
        assert_eq!(rig.send_raw(&req).await, ESTABLISHED);
        assert_eq!(rig.received().await, vec![Vec::<u8>::new()]);
        assert_eq!(rig.sink.args("egress.close")["end"], end, "{fail_on:?}");
    }
}

/// Part of a hello, then the end of the stream: a refusal (`not-tls`), not a quiet close, and
/// at once: the head limit here is short, so a read loop that waited on would end
/// `hello-timeout` instead.
#[tokio::test]
async fn half_a_hello_then_the_end_is_not_tls() {
    let rig = Setup {
        head: Duration::from_millis(500),
        ..Setup::default()
    }
    .rig();
    let hello = client_hello("a.mock.test");
    let half = hello.get(..hello.len() / 2).unwrap();
    let got = rig
        .send_raw(&[connect("a.mock.test:443").as_slice(), half].concat())
        .await;
    assert_eq!(got, ESTABLISHED);
    assert_eq!(rig.received().await, vec![Vec::<u8>::new()]);
    assert_eq!(
        rig.sink.args("egress.deny"),
        json!({"reason": "not-tls", "host": "a.mock.test", "port": 443,
               "hello_bytes": half.len()})
    );
    assert_eq!(rig.sink.args("egress.close")["end"], "refused");
}

/// Bytes sent after a hello that passes, in the same write, go on as sent: nothing after the
/// hello is inspected, and every byte is counted.
#[tokio::test]
async fn bytes_after_a_passing_hello_are_forwarded_as_sent() {
    let rig = Setup::default().rig();
    let sent = [client_hello("a.mock.test"), b"tail".to_vec()].concat();
    let got = rig
        .send_raw(&[connect("a.mock.test:443"), sent.clone()].concat())
        .await;
    assert_eq!(got, established(&sent));
    assert_eq!(rig.received().await, vec![sent.clone()]);
    assert_eq!(rig.sink.args("egress.close")["bytes_up"], sent.len());
}

/// An upstream that stops reading while the hello is forwarded: the tunnel ends `error` after
/// the reply time limit, and the close counts the bytes the upstream did take.
#[tokio::test(start_paused = true)]
async fn a_stalled_upstream_is_counted_for_what_it_took() {
    let rig = Setup {
        dialer: FakeDialer {
            stall: vec![public(1)],
            ..FakeDialer::default()
        },
        ..Setup::default()
    }
    .rig();
    let req = [connect("a.mock.test:443"), client_hello("a.mock.test")].concat();
    assert_eq!(rig.send_raw(&req).await, ESTABLISHED);
    let close = rig.sink.args("egress.close");
    assert_eq!(close["end"], "error", "{close}");
    assert_eq!(close["bytes_up"], STALL_BYTES, "{close}");
    assert_eq!(close["bytes_down"], 0, "{close}");
}

/// SI-4: a refused hello's entry is written before the client sees the tunnel close. Control
/// in-test: once the held append is released, the client does see the end.
#[tokio::test]
async fn the_refusal_is_written_before_the_client_sees_the_close() {
    let rig = Setup {
        sink: Sink {
            hold_on: Some("egress.deny"),
            ..Sink::default()
        },
        ..Setup::default()
    }
    .rig();
    let (mut client, server) = duplex(MAX_HEAD * 4);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client
        .write_all(&[connect("a.mock.test:443"), b"ping".to_vec()].concat())
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut ok = vec![0u8; ESTABLISHED.len()];
    client.read_exact(&mut ok).await.unwrap();
    let held = &rig.sink.held;
    spin_until("the deny held", || held.load(Ordering::SeqCst) == 1).await;
    let mut byte = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(200), client.read(&mut byte)).await;
    assert!(early.is_err(), "the client saw the close first: {early:?}");
    rig.sink.release();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.unwrap();
    task.await.unwrap();
    assert!(rest.is_empty());
    assert_eq!(rig.sink.args("egress.close")["end"], "refused");
}

/// A stop while the tunnel waits for the rest of its hello: `session-stopped`, no refusal
/// entry, nothing forwarded.
#[tokio::test]
async fn a_stop_during_the_first_read_forwards_nothing() {
    let rig = Setup::default().rig();
    let hello = client_hello("a.mock.test");
    let half = hello.get(..hello.len() / 2).unwrap();
    let (mut client, server) = duplex(MAX_HEAD * 4);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client
        .write_all(&[connect("a.mock.test:443").as_slice(), half].concat())
        .await
        .unwrap();
    let mut ok = vec![0u8; ESTABLISHED.len()];
    client.read_exact(&mut ok).await.unwrap();
    rig.proxy.stop();
    task.await.unwrap();
    assert_eq!(rig.received().await, vec![Vec::<u8>::new()]);
    assert_eq!(
        rig.sink.events(),
        ["egress.resolve", "egress.allow", "egress.close"]
    );
    assert_eq!(rig.sink.args("egress.close")["end"], "session-stopped");
    assert_eq!(rig.sink.args("egress.close")["bytes_up"], 0);
}

/// RT-SEC-15 for the hello's name: a server name holding a live session's value is masked in
/// the `egress.deny` entry by the writer's whole-args pass. Control: without the forms it is
/// logged as rustls read it.
#[tokio::test]
async fn a_live_sessions_value_in_the_hello_name_is_masked() {
    let label = format!("ylabel{}", "q7".repeat(12));
    let named = format!("{label}.mock.test");
    let value = sally_core::secrets::Secret::new(label.clone());
    let forms = sally_core::audit::SessionForms::build([("Y_LABEL", &value, vec![])]);
    for (redactor, want) in [
        (
            sally_core::audit::Redactor::from_forms([forms]),
            "[REDACTED:Y_LABEL].mock.test".to_owned(),
        ),
        (sally_core::audit::Redactor::default(), named.clone()),
    ] {
        let rig = Setup {
            sink: Sink {
                redactor,
                ..Sink::default()
            },
            ..Setup::default()
        }
        .rig();
        let req = [connect("a.mock.test:443"), client_hello(&named)].concat();
        assert_eq!(rig.send_raw(&req).await, ESTABLISHED);
        assert_eq!(rig.sink.args("egress.deny")["server_name"], json!(want));
    }
}

/// RT-SEC-15, the host case (#162): session X, without grants,
/// CONNECTs under the `*.mock.test` rule to a host whose label is live session Y's value. The
/// proxy's own `egress.resolve`, `egress.allow` and `egress.close` builders put the host in
/// plain args in its parsed spelling, and the writer's pass with Y's forms masks it whole.
/// Control: the same flow without Y's forms logs the label. What it pins: the writer's
/// whole-args pass, and a builder that keeps the label whole (dropping the host, respelling it,
/// or cutting it short of the label fails it). A DNS-safe label holds nothing an escape would
/// change, and a cut longer than the label changes nothing either; neither is something this
/// test can show.
#[tokio::test]
async fn rt_sec_15_a_live_sessions_value_as_a_wildcard_host_is_masked_in_allow_and_close() {
    let label = format!("ylabel{}", "q7".repeat(12));
    let host = format!("{label}.mock.test");
    let value = sally_core::secrets::Secret::new(label.clone());
    let forms = sally_core::audit::SessionForms::build([("Y_LABEL", &value, vec![])]);
    let flow = |redactor: sally_core::audit::Redactor| {
        let host = host.clone();
        async move {
            let rig = Setup {
                resolver: FakeResolver::default().with(&host, vec![vec![public(1)]]),
                sink: Sink {
                    redactor,
                    ..Sink::default()
                },
                ..Setup::default()
            }
            .rig();
            let got = rig.send(&connect(&format!("{host}:443"))).await;
            assert!(got.starts_with("HTTP/1.1 200"), "{got}");
            let events = ["egress.resolve", "egress.allow", "egress.close"];
            assert_eq!(rig.sink.events(), events);
            events.map(|e| rig.sink.args(e))
        }
    };
    let run = |text: &str| {
        label
            .as_bytes()
            .windows(8)
            .filter_map(|w| std::str::from_utf8(w).ok())
            .any(|w| text.contains(w))
    };
    let masked = flow(sally_core::audit::Redactor::from_forms([forms])).await;
    for args in &masked {
        assert_eq!(args["host"], "[REDACTED:Y_LABEL].mock.test", "{args}");
        assert!(!run(&args.to_string()), "{args}");
    }
    let control = flow(sally_core::audit::Redactor::default()).await;
    for args in &control {
        assert_eq!(
            args["host"].as_str(),
            Some(host.as_str()),
            "control: {args}"
        );
    }
}

#[tokio::test]
async fn an_allowed_host_is_tunnelled_to_its_pinned_address() {
    let rig = Setup::default().rig();
    let hello = client_hello("a.mock.test");
    let got = rig
        .send_raw(&[connect("a.mock.test:443"), hello.clone()].concat())
        .await;
    assert_eq!(got, established(&hello));
    assert_eq!(rig.received().await, vec![hello.clone()]);
    assert_eq!(rig.dials(), vec![sock(public(1), 443)]);
    let n = hello.len();
    assert_eq!(
        rig.sink.events(),
        ["egress.resolve", "egress.allow", "egress.close"]
    );
    assert_eq!(rig.sink.decisions(), [None, Some("allow".to_owned()), None]);
    assert_eq!(
        rig.sink.args("egress.resolve"),
        json!({"host": "a.mock.test", "port": 443})
    );
    assert_eq!(
        rig.sink.args("egress.allow"),
        json!({
            "host": "a.mock.test", "port": 443, "addresses": [public(1).to_string()],
            "intercept": false,
        })
    );
    assert_eq!(
        rig.sink.args("egress.close"),
        json!({
            "host": "a.mock.test", "port": 443, "connected": true,
            "address": public(1).to_string(), "bytes_up": n, "bytes_down": n, "end": "closed",
            "intercept": false,
        })
    );
}

#[tokio::test]
async fn refusals_are_audited_then_answered_and_nothing_is_resolved() {
    let ip = Ipv4Addr::new(1, 1, 1, 1).to_string();
    let cases: Vec<(String, Reason)> = vec![
        ("evil.test:443".into(), Reason::HostNotAllowed),
        ("mock.test:22".into(), Reason::PortNotAllowed),
        ("a.mock.test:8443".into(), Reason::PortNotAllowed),
        (format!("{ip}:443"), Reason::IpLiteral),
        ("16843009:443".into(), Reason::IpLiteral),
        ("0x01010101:443".into(), Reason::IpLiteral),
        (format!("[::ffff:{ip}]:443"), Reason::IpLiteral),
        ("[::1]:443".into(), Reason::IpLiteral),
        ("mock.test".into(), Reason::Malformed),
        ("user@mock.test:443".into(), Reason::Malformed),
        ("mock.test:0".into(), Reason::Malformed),
    ];
    for (target, reason) in cases {
        let rig = Setup::default().rig();
        let got = rig.send(&connect(&target)).await;
        assert_eq!(got, reply(reason), "{target}");
        assert_eq!(rig.lookups(), 0, "{target}");
        assert!(rig.dials().is_empty(), "{target}");
        assert_eq!(rig.sink.events(), ["egress.deny"], "{target}");
        assert_eq!(rig.sink.decisions(), [Some("deny".to_owned())]);
        assert_eq!(
            rig.sink.args("egress.deny"),
            json!({
                "reason": reason.as_str(), "target": target,
                "target_bytes": target.len(), "target_cut": false,
            }),
            "{target}"
        );
    }
}

#[tokio::test]
async fn the_decision_uses_the_request_target_never_the_host_header() {
    let rig = Setup::default().rig();
    let got = rig
        .send(b"CONNECT evil.test:443 HTTP/1.1\r\nHost: a.mock.test:443\r\n\r\n")
        .await;
    assert_eq!(got, reply(Reason::HostNotAllowed));
    assert_eq!(rig.lookups(), 0);
    assert_eq!(
        rig.sink.args("egress.deny")["target"],
        json!("evil.test:443")
    );
    let logged = rig.sink.args("egress.deny").to_string();
    assert!(!logged.contains("a.mock.test"), "{logged}");
}

#[tokio::test]
async fn userinfo_in_a_connect_target_is_refused() {
    let rig = Setup::default().rig();
    let got = rig.send(&connect("a.mock.test@evil.test:443")).await;
    assert_eq!(got, reply(Reason::Malformed));
    assert_eq!(rig.lookups(), 0);
}

#[tokio::test]
async fn anything_but_connect_gets_405_whatever_its_target() {
    for req in [
        &b"GET http://evil.test/ HTTP/1.1\r\nHost: a.mock.test\r\n\r\n"[..],
        b"GET http://a.mock.test@evil.test/ HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.mock.test\r\n\r\n",
        b"POST http://a.mock.test/ HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
    ] {
        let rig = Setup::default().rig();
        let got = rig.send(req).await;
        assert_eq!(got, reply(Reason::PlainHttpUnsupported));
        assert!(got.contains("\r\nAllow: CONNECT\r\n"));
        assert_eq!(rig.lookups(), 0);
        assert_eq!(rig.sink.events(), ["egress.deny"]);
    }
}

#[tokio::test]
async fn a_long_target_is_logged_escaped_and_cut_never_echoed() {
    let rig = Setup::default().rig();
    // No port: a valid request-target, an invalid authority. Escaping itself: authority.rs.
    let target = format!("{}.test", "a".repeat(300));
    let got = rig.send(&connect(&target)).await;
    assert_eq!(got, reply(Reason::Malformed));
    let args = rig.sink.args("egress.deny");
    assert_eq!(args["target"], json!("a".repeat(256)));
    assert_eq!(args["target_bytes"], json!(target.len()));
    assert_eq!(args["target_cut"], json!(true));
}

/// A session with one secret grant (`T0` on `b.mock.test`, holding [`value`]`(0)`), so the
/// proxy holds its forms.
fn granted() -> Rig {
    use crate::egress::ca::{SessionTls, Validity};
    use crate::egress::roots::Roots;
    let v = Validity::for_session(std::time::SystemTime::now(), Duration::from_secs(60)).unwrap();
    let roots = Roots {
        store: Arc::new(rustls::RootCertStore::empty()),
        pem: String::new(),
        skipped: 0,
        path: "/roots.pem".into(),
    };
    let tls = SessionTls::mint(&["b.mock.test".to_owned()], v).unwrap();
    let creds = crate::egress::inject::testing::credentials(&["b.mock.test"]);
    Setup {
        grants: vec!["b.mock.test".into()],
        interception: Some(Interception::new(tls, roots, creds).unwrap()),
        ..Setup::default()
    }
    .rig()
}

/// A CONNECT target of more than 300 bytes holding `T0`'s value across the 256-byte cut. No
/// port, so it is refused `malformed` before any lookup.
fn straddling_connect() -> String {
    use crate::egress::inject::testing::value;
    let at = authority::LOGGED_TARGET_BYTES - value(0).len() / 2;
    format!("{}{}{}.test", "h".repeat(at), value(0), "z".repeat(60))
}

/// In a session with secret grants, a form in a refused CONNECT target is masked
/// before the cut, so none of it is left.
#[tokio::test]
async fn a_form_across_the_cut_of_a_refused_connect_is_masked() {
    use crate::egress::inject::testing::value;
    let rig = granted();
    let target = straddling_connect();
    let got = rig.send(&connect(&target)).await;
    assert_eq!(got, reply(Reason::Malformed));
    assert_eq!(rig.lookups(), 0);
    let args = rig.sink.args("egress.deny");
    let masked = target.replace(&value(0), "[REDACTED:T0]");
    assert_eq!(args["target"], json!(masked[..256]), "{args}");
    assert_eq!(args["target_bytes"], json!(target.len()));
    assert_eq!(args["target_cut"], json!(true));
    let v = value(0);
    let run = v
        .as_bytes()
        .windows(8)
        .find(|w| args.to_string().contains(std::str::from_utf8(w).unwrap()));
    assert!(run.is_none(), "{args}");
}

/// The `None` branch's regression test, not a masking test: a session without
/// secret grants has no forms, so a refused target is cut and escaped as before. The two bytes
/// before the cut are escaped (`\` and `"`), the bytes after it are not shown.
#[tokio::test]
async fn a_session_without_grants_cuts_and_escapes_a_target() {
    let rig = Setup::default().rig();
    let target = format!("{}\\\"{}.test", "h".repeat(254), "z".repeat(60));
    let got = rig.send(&connect(&target)).await;
    assert_eq!(got, reply(Reason::Malformed));
    let args = rig.sink.args("egress.deny");
    let want = format!(r"{}\x5c\x22", "h".repeat(254));
    assert_eq!(args["target"], json!(want), "{args}");
    assert_eq!(args["target_bytes"], json!(target.len()));
    assert_eq!(args["target_cut"], json!(true));
}

/// A grant host the proxy cannot intercept (no session CA) is refused, never
/// spliced, before any lookup or dial.
#[tokio::test]
async fn a_grant_host_without_a_session_ca_is_refused_before_any_lookup() {
    let rig = Setup {
        grants: vec!["a.mock.test".into()],
        ..Setup::default()
    }
    .rig();
    let got = rig.send(&connect("a.mock.test:443")).await;
    assert_eq!(got, reply(Reason::GrantHostUnavailable));
    assert_eq!(rig.lookups(), 0);
    assert!(rig.dials.lock().unwrap().is_empty());
    assert_eq!(
        rig.sink.args("egress.deny")["reason"],
        json!("grant-host-unavailable")
    );
}

/// A session CA without a leaf for this grant host refuses it too.
#[tokio::test]
async fn a_grant_host_without_its_own_leaf_is_refused() {
    use crate::egress::ca::{SessionTls, Validity};
    use crate::egress::roots::Roots;
    let v = Validity::for_session(std::time::SystemTime::now(), Duration::from_secs(60)).unwrap();
    let roots = Roots {
        store: Arc::new(rustls::RootCertStore::empty()),
        pem: String::new(),
        skipped: 0,
        path: "/roots.pem".into(),
    };
    let tls = SessionTls::mint(&["b.mock.test".to_owned()], v).unwrap();
    let rig = Setup {
        grants: vec!["a.mock.test".into(), "b.mock.test".into()],
        interception: Some(
            Interception::new(
                tls,
                roots,
                crate::egress::inject::testing::credentials(&["b.mock.test"]),
            )
            .unwrap(),
        ),
        ..Setup::default()
    }
    .rig();
    let held = rig.proxy.interception().unwrap();
    assert_eq!(held.tls.leaves[0].host, "b.mock.test");
    assert!(held.server("b.mock.test").is_some());
    assert!(held.server("a.mock.test").is_none());
    let got = rig.send(&connect("a.mock.test:443")).await;
    assert_eq!(got, reply(Reason::GrantHostUnavailable));
    assert_eq!(rig.lookups(), 0);
    assert!(rig.dials.lock().unwrap().is_empty());
    assert!(Setup::default().rig().proxy.interception().is_none());
}

#[tokio::test]
async fn names_are_normalized_before_the_decision() {
    let rig = Setup::default().rig();
    let got = rig.send(&connect("A.MOCK.TEST.:443")).await;
    assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
    assert_eq!(*rig.lookups.lock().unwrap(), ["a.mock.test"]);
}

#[tokio::test]
async fn one_denied_address_refuses_the_whole_name() {
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let private = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    for bad in [loopback, private, metadata, IpAddr::V6(Ipv6Addr::LOCALHOST)] {
        let rig = Setup {
            resolver: FakeResolver::default().with("a.mock.test", vec![vec![public(1), bad]]),
            ..Setup::default()
        }
        .rig();
        let got = rig.send(&connect("a.mock.test:443")).await;
        assert_eq!(got, reply(Reason::IpRangeDenied), "{bad}");
        assert!(rig.dials().is_empty(), "{bad}");
        assert_eq!(rig.sink.events(), ["egress.resolve", "egress.deny"]);
        // The entry names the refused address and the rule it met, not only the reason.
        let args = rig.sink.args("egress.deny");
        assert_eq!(args.get("address"), Some(&json!(bad.to_string())), "{bad}");
        assert_eq!(args.get("rule"), Some(&json!("reserved-range")), "{bad}");
    }
}

#[tokio::test]
async fn the_hosts_own_addresses_are_refused_and_an_unknown_list_refuses_all() {
    let own = Setup {
        host: FakeHost::owning(vec![public(1)]),
        ..Setup::default()
    }
    .rig();
    assert_eq!(
        own.send(&connect("a.mock.test:443")).await,
        reply(Reason::IpRangeDenied)
    );
    assert!(own.dials().is_empty());
    let args = own.sink.args("egress.deny");
    assert_eq!(args.get("address"), Some(&json!(public(1).to_string())));
    assert_eq!(args.get("rule"), Some(&json!("own-address")));
    let unknown = Setup {
        host: FakeHost(Err(HostAddrsError::Malformed {
            table: Table::Ipv6Route,
            line: 7,
        })),
        ..Setup::default()
    }
    .rig();
    // The reply is the reason only: no cause or line number (an oracle for the table's size).
    assert_eq!(
        unknown.send(&connect("a.mock.test:443")).await,
        reply(Reason::IpRangeDenied)
    );
    assert!(unknown.dials().is_empty());
    assert_eq!(unknown.lookups(), 0);
    assert_eq!(
        unknown.sink.args("egress.deny"),
        json!({
            "reason": "ip-range-denied", "target": "a.mock.test:443", "target_bytes": 15,
            "target_cut": false, "filter": "host-addresses-unavailable",
            "cause": "ipv6_route line 7 is malformed",
        })
    );
}

/// A name whose answer holds a neighbour on a network the host is directly connected to is
/// refused, nothing is dialled, and the entry names that neighbour; the same answer passes for a
/// host connected to no such network (the control).
#[tokio::test]
async fn a_neighbour_on_a_connected_network_is_refused_and_named() {
    let neighbour = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 7));
    let answer = vec![public(1), neighbour];
    let connected = |nets: Vec<crate::egress::addr::Net>| Setup {
        resolver: FakeResolver::default().with("a.mock.test", vec![answer.clone()]),
        host: FakeHost(Ok(HostNets {
            own: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1))],
            connected: nets,
        })),
        ..Setup::default()
    };
    let lan = crate::egress::addr::Net::prefix(neighbour, 24).unwrap();
    let rig = connected(vec![lan]).rig();
    let got = rig.send(&connect("a.mock.test:443")).await;
    assert_eq!(got, reply(Reason::IpRangeDenied));
    assert!(rig.dials().is_empty());
    assert_eq!(rig.sink.events(), ["egress.resolve", "egress.deny"]);
    let args = rig.sink.args("egress.deny");
    assert_eq!(args.get("address"), Some(&json!(neighbour.to_string())));
    assert_eq!(args.get("rule"), Some(&json!("connected-network")));
    let control = connected(Vec::new()).rig();
    let got = control.send(&connect("a.mock.test:443")).await;
    assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
    assert_eq!(control.dials(), [sock(public(1), 443)]);
}

#[tokio::test]
async fn every_address_is_filtered_but_only_sixteen_are_kept() {
    let mut ips: Vec<IpAddr> = (1..=20).map(public).collect();
    let rig = Setup {
        resolver: FakeResolver::default().with("a.mock.test", vec![ips.clone()]),
        ..Setup::default()
    }
    .rig();
    let got = rig.send(&connect("a.mock.test:443")).await;
    assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
    let kept: Vec<String> = ips
        .iter()
        .take(MAX_ADDRS)
        .map(ToString::to_string)
        .collect();
    assert_eq!(rig.sink.args("egress.allow")["addresses"], json!(kept));
    ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let late = Setup {
        resolver: FakeResolver::default().with("a.mock.test", vec![ips]),
        ..Setup::default()
    }
    .rig();
    let got = late.send(&connect("a.mock.test:443")).await;
    assert_eq!(got, reply(Reason::IpRangeDenied));
}

#[tokio::test]
async fn an_answer_over_sixty_four_addresses_fails_before_dedupe_and_filter() {
    let full: Vec<IpAddr> = (1..=64).map(public).collect();
    let mut over_by_loopback = full.clone();
    over_by_loopback.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let rig = Setup {
        resolver: FakeResolver::default()
            .with("a.mock.test", vec![full])
            .with("b.mock.test", vec![over_by_loopback])
            .with("c.mock.test", vec![vec![public(1); MAX_ANSWER + 1]]),
        ..Setup::default()
    }
    .rig();
    let got = rig.send(&connect("a.mock.test:443")).await;
    assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
    assert_eq!(rig.dials().len(), 1);
    for target in ["b.mock.test:443", "c.mock.test:443"] {
        let got = rig.send(&connect(target)).await;
        assert_eq!(got, reply(Reason::ResolveFailed), "{target}");
    }
    assert_eq!(rig.dials().len(), 1, "nothing more was dialled");
    let rows = rig.sink.entries.lock().unwrap();
    let reasons: Vec<&Value> = rows.iter().map(|(_, _, a)| &a["reason"]).collect();
    assert_eq!(
        reasons.iter().filter(|r| **r == "resolve-failed").count(),
        2
    );
}

#[tokio::test]
async fn stopping_ends_checks_without_a_reply_and_tunnels_with_session_stopped() {
    let rig = Setup::default().rig();
    let (mut open, server) = duplex(4096);
    let proxy = Arc::clone(&rig.proxy);
    let tunnel = tokio::spawn(async move { proxy.serve(server).await });
    // An open tunnel: its hello passed and came back, so the stop ends the copy.
    let hello = client_hello("a.mock.test");
    open.write_all(&[connect("a.mock.test:443"), hello.clone()].concat())
        .await
        .unwrap();
    let mut ok = vec![0u8; ESTABLISHED.len() + hello.len()];
    open.read_exact(&mut ok).await.unwrap();
    assert_eq!(ok, established(&hello));
    let (mut waiting, server) = duplex(4096);
    let proxy = Arc::clone(&rig.proxy);
    let check = tokio::spawn(async move { proxy.serve(server).await });
    waiting.write_all(b"CONNECT a.mock").await.unwrap();
    rig.proxy.stop();
    tunnel.await.unwrap();
    check.await.unwrap();
    let mut rest = Vec::new();
    waiting.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
    assert_eq!(
        rig.sink.args("egress.close")["end"],
        json!("session-stopped")
    );
    assert_eq!(rig.sink.args("egress.close")["bytes_up"], hello.len());
    assert_eq!(
        rig.sink.events(),
        ["egress.resolve", "egress.allow", "egress.close"]
    );
    let after = rig.send(&connect("a.mock.test:443")).await;
    assert_eq!(after, "");
}

#[tokio::test(start_paused = true)]
async fn stopping_while_dialling_writes_a_close_without_a_reply() {
    let rig = Setup {
        dialer: FakeDialer {
            hang: vec![public(1)],
            ..FakeDialer::default()
        },
        ..Setup::default()
    }
    .rig();
    let (mut client, server) = duplex(4096);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client.write_all(&connect("a.mock.test:443")).await.unwrap();
    // The dial hangs until the stop, so any entry but `egress.resolve` and `egress.allow`, or a
    // finished task, means the CONNECT was refused. Not the task alone: a refused connection
    // drains first (#71), and the paused clock never runs out its drain while this loop keeps
    // the runtime busy. Capped, so a mutant that never dials fails here instead of hanging.
    for spins in 0.. {
        if !rig.dials().is_empty() {
            break;
        }
        let events = rig.sink.events();
        let refused = events
            .iter()
            .any(|e| e != "egress.resolve" && e != "egress.allow");
        assert!(
            !task.is_finished() && !refused && spins < 100_000,
            "refused before the dial"
        );
        tokio::task::yield_now().await;
    }
    rig.proxy.stop();
    task.await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    assert!(out.is_empty());
    assert_eq!(
        rig.sink.args("egress.close"),
        json!({
            "host": "a.mock.test", "port": 443, "connected": false,
            "bytes_up": 0, "bytes_down": 0, "end": "session-stopped", "intercept": false,
        })
    );
}

/// RT-AUD-04, the stop: a stop that ends a request during its lookup leaves the entry that
/// named the target before the lookup began, and nothing after it. Control: in-test, the
/// entry is read once the resolver was called and before the stop.
#[tokio::test(start_paused = true)]
async fn rt_aud_04_a_stop_during_the_lookup_leaves_the_entry_naming_the_target() {
    let rig = Setup {
        resolver: FakeResolver {
            hang: true,
            ..FakeResolver::default()
        },
        ..Setup::default()
    }
    .rig();
    let (mut client, server) = duplex(4096);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client.write_all(&connect("a.mock.test:443")).await.unwrap();
    // The lookup hangs until the stop. Capped, so a mutant that never looks up fails here
    // instead of hanging.
    for spins in 0.. {
        if rig.lookups() > 0 {
            break;
        }
        assert!(
            !task.is_finished() && spins < 100_000,
            "ended before the lookup"
        );
        tokio::task::yield_now().await;
    }
    let resolve = json!({"host": "a.mock.test", "port": 443});
    assert_eq!(
        rig.sink.events(),
        ["egress.resolve"],
        "control: before the stop"
    );
    assert_eq!(rig.sink.args("egress.resolve"), resolve, "control");
    rig.proxy.stop();
    task.await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    assert!(out.is_empty());
    assert_eq!(rig.sink.events(), ["egress.resolve"]);
    assert_eq!(rig.sink.args("egress.resolve"), resolve);
}

/// RT-AUD-06: the entries of a session's connections that wait at the audit log leave the
/// daemon's threads to the others.
#[test]
fn rt_aud_06_a_proxys_waiting_entries_leave_the_blocking_pool_free() {
    crate::sandbox::audit_place::tests::leaves_the_pool_free(|log| {
        let proxy = Arc::into_inner(Setup::default().rig().proxy).unwrap();
        let proxy = Arc::new(Proxy {
            audit: log,
            ..proxy
        });
        move |entry| {
            let proxy = Arc::clone(&proxy);
            async move { proxy.append(entry).await }
        }
    });
}

/// RT-AUD-04, the latch: once an append has failed, egress stays closed for the session. The
/// allowed CONNECT whose entry failed is never looked up; after the log works again, an allowed
/// and a denied CONNECT both get no byte (no `200`, no `403`), nothing more is looked up or
/// dialled, and each leaves only its `egress.deny` `audit-failed`; a silent client is closed
/// at once, unread. Control: in-test, the same allowed CONNECT with a working sink first, looked
/// up once, dialled once, answered `200`, with `egress.resolve` before `egress.allow`.
#[tokio::test(start_paused = true)]
async fn rt_aud_04_a_failing_audit_log_closes_egress_with_no_lookup() {
    let rig = Setup::default().rig();
    let allowed = connect("a.mock.test:443");
    let got = rig.send(&allowed).await;
    assert!(got.starts_with("HTTP/1.1 200 "), "control: {got}");
    assert_eq!((rig.lookups(), rig.dials().len()), (1, 1), "control");
    let events = rig.sink.events();
    assert_eq!(
        events.get(..2),
        Some(&events_of(&["egress.resolve", "egress.allow"])[..])
    );
    let written = events.len();
    rig.sink.fail.store(true, Ordering::SeqCst);
    assert_eq!(rig.send(&allowed).await, "");
    assert_eq!(
        (rig.lookups(), rig.dials().len()),
        (1, 1),
        "looked up or dialled"
    );
    rig.sink.fail.store(false, Ordering::SeqCst);
    for req in [&allowed, &connect("evil.test:443")] {
        assert_eq!(rig.send(req).await, "", "answered after the latch");
    }
    assert_eq!(
        (rig.lookups(), rig.dials().len()),
        (1, 1),
        "looked up or dialled"
    );
    let later = rig.sink.entries.lock().unwrap().split_off(written);
    let denied = ("egress.deny".to_owned(), Some("deny".to_owned()));
    let reason = json!({"reason": "audit-failed"});
    assert_eq!(later.len(), 2, "{later:?}");
    for (event, decision, args) in later {
        assert_eq!(((event, decision), args), (denied.clone(), reason.clone()));
    }
    let (_client, server) = duplex(64);
    let t0 = tokio::time::Instant::now();
    rig.proxy.serve(server).await;
    assert_eq!(
        t0.elapsed(),
        Duration::ZERO,
        "a silent client waited for its head"
    );
}

fn events_of(names: &[&str]) -> Vec<String> {
    names.iter().map(|&n| n.to_owned()).collect()
}

/// Sends `req` with the log failing for that one append, then lets the log work again.
async fn latch_with(rig: &Rig, req: &[u8]) {
    rig.sink.fail.store(true, Ordering::SeqCst);
    assert_eq!(rig.send(req).await, "");
    rig.sink.fail.store(false, Ordering::SeqCst);
}

/// Spins until `done` holds, capped so a mutant that never gets there fails instead of hanging.
async fn spin_until(what: &str, done: impl Fn() -> bool) {
    for spins in 0.. {
        if done() {
            return;
        }
        assert!(spins < 100_000, "{what}");
        tokio::task::yield_now().await;
    }
}

/// RT-AUD-04's gate before the lookup: a request already past the latch check at the start
/// of its connection when the latch sets is still not looked up, and writes no
/// `egress.resolve`, though the log works again by then.
#[tokio::test(start_paused = true)]
async fn a_request_in_flight_when_the_latch_sets_is_not_looked_up() {
    let rig = Setup::default().rig();
    let (mut client, server) = duplex(4096);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client
        .write_all(b"CONNECT a.mock.test:443 HTTP/1.1\r\n")
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    latch_with(&rig, &connect("evil.test:443")).await;
    client.write_all(b"\r\n").await.unwrap();
    client.shutdown().await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    assert!(out.is_empty());
    assert_eq!(rig.lookups(), 0);
    assert!(rig.sink.events().is_empty(), "{:?}", rig.sink.events());
}

/// RT-AUD-04's gate before the dial: a lookup that returns after the latch set is not dialled
/// and writes no `egress.allow`; its `egress.resolve` stays the only entry it has.
#[tokio::test(start_paused = true)]
async fn a_lookup_that_returns_after_the_latch_is_not_dialled() {
    let hold = Arc::new(Semaphore::new(0));
    let rig = Setup {
        resolver: FakeResolver {
            hold: Some(Arc::clone(&hold)),
            ..Setup::default().resolver
        },
        ..Setup::default()
    }
    .rig();
    let (mut client, server) = duplex(4096);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client.write_all(&connect("a.mock.test:443")).await.unwrap();
    spin_until("the lookup to start", || rig.lookups() == 1).await;
    latch_with(&rig, &connect("evil.test:443")).await;
    hold.add_permits(1);
    client.shutdown().await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    assert!(out.is_empty());
    assert!(rig.dials().is_empty());
    assert_eq!(rig.sink.events(), ["egress.resolve"]);
}

/// RT-AUD-04's gate after the entry: an `egress.resolve` being written when the latch is set is
/// written, and then nothing follows it, no lookup. The test sets the latch by hand: the session's
/// appends go one at a time, so another connection's fails only once this one has ended, which can
/// still be before this connection goes on.
#[tokio::test(start_paused = true)]
async fn an_entry_written_while_the_latch_set_is_not_followed_by_a_lookup() {
    let rig = Setup {
        sink: Sink {
            hold_on: Some("egress.resolve"),
            ..Sink::default()
        },
        ..Setup::default()
    }
    .rig();
    let (mut client, server) = duplex(4096);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client.write_all(&connect("a.mock.test:443")).await.unwrap();
    let held = || rig.sink.held.load(Ordering::SeqCst) == 1;
    spin_until("the entry to be held", held).await;
    rig.proxy.latch.store(true, Ordering::SeqCst);
    rig.sink.release();
    client.shutdown().await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    assert!(out.is_empty());
    assert_eq!(rig.lookups(), 0);
    assert_eq!(rig.sink.events(), ["egress.resolve"]);
}

/// A latched session that has stopped closes a late connection without entering anything.
#[tokio::test]
async fn a_stopped_latched_session_enters_nothing_new() {
    let rig = Setup::default().rig();
    latch_with(&rig, &connect("evil.test:443")).await;
    rig.proxy.stop();
    assert_eq!(rig.send(&connect("evil.test:443")).await, "");
    assert!(rig.sink.events().is_empty(), "{:?}", rig.sink.events());
}

/// An append that panics sets the latch as a failed one does.
#[tokio::test]
async fn a_panicking_append_closes_egress() {
    let rig = Setup::default().rig();
    rig.sink.panic.store(true, Ordering::SeqCst);
    assert_eq!(rig.send(&connect("evil.test:443")).await, "");
    rig.sink.panic.store(false, Ordering::SeqCst);
    assert_eq!(rig.send(&connect("evil.test:443")).await, "");
    assert_eq!(
        rig.sink.args("egress.deny"),
        json!({"reason": "audit-failed"})
    );
}

#[tokio::test(start_paused = true)]
async fn a_client_that_never_reads_its_reply_is_closed() {
    let rig = Setup::default().rig();
    let (mut client, server) = duplex(16);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client.write_all(&connect("evil.test:443")).await.unwrap();
    let t0 = tokio::time::Instant::now();
    task.await.unwrap();
    assert_eq!(t0.elapsed(), REPLY_TIMEOUT);
}

#[tokio::test]
async fn a_rebinding_name_is_looked_up_once_per_connection_and_pinned() {
    let rig = Setup {
        resolver: FakeResolver::default().with(
            "a.mock.test",
            vec![vec![public(1)], vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]],
        ),
        ..Setup::default()
    }
    .rig();
    let first = rig.send(&connect("a.mock.test:443")).await;
    assert!(first.starts_with("HTTP/1.1 200 "), "{first}");
    assert_eq!(rig.lookups(), 1);
    assert_eq!(rig.dials(), vec![sock(public(1), 443)]);
    let second = rig.send(&connect("a.mock.test:443")).await;
    assert_eq!(second, reply(Reason::IpRangeDenied));
    assert_eq!(rig.lookups(), 2);
    assert_eq!(rig.dials(), vec![sock(public(1), 443)]);
}

#[tokio::test]
async fn failed_or_empty_lookups_are_502() {
    let mut empty = FakeResolver::default().with("a.mock.test", vec![vec![]]);
    empty
        .answers
        .insert("mock.test".into(), vec![Err(io::ErrorKind::Other.into())]);
    let rig = Setup {
        resolver: empty,
        ..Setup::default()
    }
    .rig();
    for target in ["a.mock.test:443", "mock.test:443", "b.mock.test:443"] {
        assert_eq!(
            rig.send(&connect(target)).await,
            reply(Reason::ResolveFailed),
            "{target}"
        );
    }
    assert!(rig.dials().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_lookup_gets_five_seconds() {
    let rig = Setup {
        resolver: FakeResolver {
            hang: true,
            ..FakeResolver::default()
        },
        ..Setup::default()
    }
    .rig();
    let t0 = tokio::time::Instant::now();
    let got = rig.send(&connect("a.mock.test:443")).await;
    assert_eq!(got, reply(Reason::ResolveFailed));
    assert_eq!(t0.elapsed(), RESOLVE_TIMEOUT);
}

#[tokio::test]
async fn the_requested_port_is_dialled_and_duplicates_are_tried_once() {
    let (a, b) = (public(1), public(2));
    let rig = Setup {
        resolver: FakeResolver::default().with("a.mock.test", vec![vec![a, a, b]]),
        dialer: FakeDialer {
            refuse: vec![a],
            ..FakeDialer::default()
        },
        ..Setup::default()
    }
    .rig();
    let got = rig.send(&connect("a.mock.test:443")).await;
    assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
    assert_eq!(rig.dials(), vec![sock(a, 443), sock(b, 443)]);
    assert_eq!(
        rig.sink.args("egress.allow")["addresses"],
        json!([a.to_string(), b.to_string()])
    );
    assert_eq!(
        rig.sink.args("egress.close")["address"],
        json!(b.to_string())
    );
}

#[tokio::test]
async fn at_most_three_addresses_are_tried_then_502_connect_failed() {
    let ips: Vec<IpAddr> = (1..=4).map(public).collect();
    let rig = Setup {
        resolver: FakeResolver::default().with("a.mock.test", vec![ips.clone()]),
        dialer: FakeDialer {
            refuse: ips.clone(),
            ..FakeDialer::default()
        },
        ..Setup::default()
    }
    .rig();
    let got = rig.send(&connect("a.mock.test:443")).await;
    assert_eq!(got, reply(Reason::ConnectFailed));
    let tried: Vec<SocketAddr> = ips.iter().take(3).map(|ip| sock(*ip, 443)).collect();
    assert_eq!(rig.dials(), tried);
    assert_eq!(
        rig.sink.events(),
        ["egress.resolve", "egress.allow", "egress.close"]
    );
    let all: Vec<String> = ips.iter().map(ToString::to_string).collect();
    assert_eq!(rig.sink.args("egress.allow")["addresses"], json!(all));
    assert_eq!(
        rig.sink.args("egress.close"),
        json!({
            "host": "a.mock.test", "port": 443, "connected": false,
            "bytes_up": 0, "bytes_down": 0, "end": "connect-failed", "intercept": false,
        })
    );
    assert_eq!(rig.sink.decisions(), [None, Some("allow".to_owned()), None]);
}

#[tokio::test(start_paused = true)]
async fn each_connect_attempt_gets_ten_seconds() {
    let (a, b) = (public(1), public(2));
    let rig = Setup {
        resolver: FakeResolver::default().with("a.mock.test", vec![vec![a, b]]),
        dialer: FakeDialer {
            hang: vec![a],
            ..FakeDialer::default()
        },
        ..Setup::default()
    }
    .rig();
    let t0 = tokio::time::Instant::now();
    let got = rig.send(&connect("a.mock.test:443")).await;
    assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
    assert!(t0.elapsed() >= CONNECT_TIMEOUT, "{:?}", t0.elapsed());
    assert!(t0.elapsed() < CONNECT_TIMEOUT * 2, "{:?}", t0.elapsed());
    assert_eq!(rig.dials(), vec![sock(a, 443), sock(b, 443)]);
}

#[tokio::test]
async fn connections_over_the_cap_get_429_without_being_read() {
    let rig = Setup {
        max: 1,
        ..Setup::default()
    }
    .rig();
    let (mut held, server) = duplex(4096);
    let proxy = Arc::clone(&rig.proxy);
    let first = tokio::spawn(async move { proxy.serve(server).await });
    held.write_all(&connect("a.mock.test:443")).await.unwrap();
    let mut ok = vec![0u8; ESTABLISHED.len()];
    held.read_exact(&mut ok).await.unwrap();
    assert_eq!(ok, ESTABLISHED);
    let got = rig.send(&connect("a.mock.test:443")).await;
    assert_eq!(got, reply(Reason::TooManyConnections));
    assert_eq!(
        rig.sink.args("egress.limit"),
        json!({"reason": "too-many-connections"})
    );
    drop(held);
    first.await.unwrap();
    let again = rig.send(&connect("a.mock.test:443")).await;
    assert!(again.starts_with("HTTP/1.1 200 "), "{again}");
}

/// #71: a client still sending a 100 KiB request line when the proxy refuses it. The proxy
/// answers, stops writing, and reads on (bounded) before it closes, so the client's sending never
/// fails: through the shim, a failed send tore down the TCP side before the reply was relayed.
#[tokio::test]
async fn a_refused_client_still_sending_its_head_keeps_sending_and_gets_its_reply() {
    let rig = Setup::default().rig();
    let (client, server) = duplex(16 * 1024);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    let mut req = b"CONNECT a.mock.test:443".to_vec();
    req.resize(100 * 1024, b'a');
    req.extend_from_slice(b" HTTP/1.1\r\n\r\n");
    let (mut rd, mut wr) = tokio::io::split(client);
    let sending = tokio::spawn(async move {
        let sent = wr.write_all(&req).await;
        let _ = wr.shutdown().await;
        sent
    });
    let mut out = Vec::new();
    rd.read_to_end(&mut out).await.unwrap();
    assert!(sending.await.unwrap().is_ok(), "the client's send failed");
    task.await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out), reply(Reason::HeadTooLarge));
}

/// #71's drain is bounded: a client that sends on without end, or keeps the connection open and
/// silent, is closed after [`DRAIN_BYTES`] or [`DRAIN_TIMEOUT`].
#[tokio::test(start_paused = true)]
async fn the_drain_after_a_reply_is_bounded_in_bytes_and_in_time() {
    let rig = Setup::default().rig();
    let mut head = b"CONNECT a.mock.test:443 HTTP/1.1\r\nX: ".to_vec();
    head.resize(MAX_HEAD + 100, b'a');

    // Endless: the proxy reads at most MAX_HEAD + DRAIN_BYTES, then the client's send fails.
    let (client, server) = duplex(16 * 1024);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    let (mut rd, mut wr) = tokio::io::split(client);
    let reading = tokio::spawn(async move {
        let mut out = Vec::new();
        let _ = rd.read_to_end(&mut out).await;
        out
    });
    let chunk = vec![b'a'; 8 * 1024];
    let mut sent = 0u64;
    wr.write_all(&head).await.unwrap();
    // Capped, so a drain without its byte bound fails the assertion instead of hanging.
    while sent < 64 * DRAIN_BYTES && wr.write_all(&chunk).await.is_ok() {
        sent += 8 * 1024;
    }
    drop(wr);
    task.await.unwrap();
    let limit = DRAIN_BYTES + 2 * 16 * 1024;
    assert!(sent <= limit, "{sent} > {limit}");
    assert_eq!(
        String::from_utf8_lossy(&reading.await.unwrap()),
        reply(Reason::HeadTooLarge)
    );

    // Silent and open: closed after DRAIN_TIMEOUT.
    let (mut client, server) = duplex(MAX_HEAD * 4);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client.write_all(&head).await.unwrap();
    let mut got = vec![0u8; reply(Reason::HeadTooLarge).len()];
    client.read_exact(&mut got).await.unwrap();
    let t0 = tokio::time::Instant::now();
    tokio::time::timeout(2 * DRAIN_TIMEOUT, task)
        .await
        .expect("a silent client is closed after DRAIN_TIMEOUT")
        .unwrap();
    assert_eq!(t0.elapsed(), DRAIN_TIMEOUT);
    drop(client);
}

#[tokio::test]
async fn an_oversized_head_is_431_and_a_limit_entry_with_its_size() {
    let rig = Setup::default().rig();
    let mut req = b"CONNECT a.mock.test:443 HTTP/1.1\r\nX: ".to_vec();
    req.resize(MAX_HEAD + 100, b'a');
    let got = rig.send(&req).await;
    assert_eq!(got, reply(Reason::HeadTooLarge));
    assert_eq!(rig.sink.events(), ["egress.limit"]);
    assert_eq!(
        rig.sink.args("egress.limit")["reason"],
        json!("head-too-large")
    );
    assert_eq!(rig.sink.args("egress.limit")["head_bytes"], json!(MAX_HEAD));
    assert_eq!(rig.lookups(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_slow_head_is_closed_without_a_reply_at_ten_seconds() {
    let rig = Setup::default().rig();
    let (mut client, server) = duplex(4096);
    let proxy = Arc::clone(&rig.proxy);
    let task = tokio::spawn(async move { proxy.serve(server).await });
    client.write_all(b"CONNECT a.mock.te").await.unwrap();
    let t0 = tokio::time::Instant::now();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    assert!(out.is_empty());
    assert_eq!(t0.elapsed(), HEAD_TIMEOUT);
    assert_eq!(
        rig.sink.args("egress.limit"),
        json!({"reason": "head-timeout", "head_bytes": 17})
    );
}

#[tokio::test]
async fn garbage_is_400_with_its_size_only() {
    let rig = Setup::default().rig();
    let got = rig.send(b"\x16\x03\x01\x02\x00garbage").await;
    assert_eq!(got, reply(Reason::Malformed));
    assert_eq!(
        rig.sink.args("egress.deny"),
        json!({"reason": "malformed", "head_bytes": 12})
    );
}

#[tokio::test]
async fn when_the_audit_log_fails_nothing_is_answered_or_dialled() {
    for req in [connect("a.mock.test:443"), connect("evil.test:443")] {
        let rig = Setup {
            sink: Sink {
                fail: true.into(),
                ..Sink::default()
            },
            ..Setup::default()
        }
        .rig();
        assert_eq!(rig.send(&req).await, "");
        assert!(rig.dials().is_empty());
        assert_eq!(rig.lookups(), 0, "looked up with no entry written");
    }
}

#[test]
fn replies_carry_the_status_phrase_and_reason_only() {
    use Reason::*;
    let table = [
        (HostNotAllowed, "403 Forbidden"),
        (PortNotAllowed, "403 Forbidden"),
        (IpLiteral, "403 Forbidden"),
        (IpRangeDenied, "403 Forbidden"),
        (GrantHostUnavailable, "403 Forbidden"),
        (ResolveFailed, "502 Bad Gateway"),
        (ConnectFailed, "502 Bad Gateway"),
        (PlainHttpUnsupported, "405 Method Not Allowed"),
        (TooManyConnections, "429 Too Many Requests"),
        (HeadTooLarge, "431 Request Header Fields Too Large"),
        (HeadTimeout, "408 Request Timeout"),
        (Malformed, "400 Bad Request"),
        // The in-tunnel reasons (Task 9a-2).
        (HostMismatch, "421 Misdirected Request"),
        (UpgradeRefused, "403 Forbidden"),
        (MethodRefused, "405 Method Not Allowed"),
        (RequestTooLarge, "413 Content Too Large"),
        (ResponseTooLarge, "502 Bad Gateway"),
        (UpstreamEncoded, "502 Bad Gateway"),
        (UpstreamTlsFailed, "502 Bad Gateway"),
        (UpstreamClosed, "502 Bad Gateway"),
        (UpstreamMalformed, "502 Bad Gateway"),
    ];
    for (r, status) in table {
        let code = r.as_str();
        let allow = if r == PlainHttpUnsupported {
            "Allow: CONNECT\r\n"
        } else {
            ""
        };
        let want = format!(
            "HTTP/1.1 {status}\r\n{allow}Content-Type: text/plain\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{code}\n",
            code.len() + 1
        );
        assert_eq!(reply(r), want);
    }
    assert_eq!(phrase(500), "Error");
}

#[test]
fn the_limits_are_pinned() {
    assert_eq!(
        Limits::new(7),
        Limits {
            head: Duration::from_secs(10),
            resolve: Duration::from_secs(5),
            connect: Duration::from_secs(10),
            idle: Duration::from_secs(300),
            max_connections: 7,
            max_request: 8 << 20,
            max_response: 64 << 20,
            admission_rate: 20,
            admission_burst: 40,
        }
    );
    assert_eq!((ADMISSION_RATE, ADMISSION_BURST), (20, 40));
    assert_eq!(crate::egress::net::SHED_INTERVAL, Duration::from_secs(1));
    // A session with the default cap can open every connection it may hold in one burst.
    let default_cap = sally_core::manifest::Network::default().max_connections;
    assert!(ADMISSION_BURST >= default_cap, "{default_cap}");
    assert_eq!(MAX_RESPONSE_HEAD, 64 * 1024);
    assert_eq!(MAX_DIALS, 3);
    assert_eq!((MAX_ADDRS, MAX_ANSWER, ADMISSION_EXTRA), (16, 64, 64));
    assert_eq!(
        (DRAIN_BYTES, DRAIN_TIMEOUT),
        (256 * 1024, Duration::from_secs(1))
    );
    // A reply written after the stop (429, connect-failed, a pre-`200` 502) finishes and drains
    // within the grace the stop gives (the #71 drain).
    assert!(REPLY_TIMEOUT + DRAIN_TIMEOUT < crate::egress::net::STOP_GRACE);
}

/// A session's limits carry its own body caps (the manifest's `network.max_request_bytes` and
/// `max_response_bytes`), not the defaults; the rest are the documented ones.
#[test]
fn a_session_gets_its_own_body_caps() {
    assert_eq!(
        Limits::of_session(7, (3, 5)),
        Limits {
            max_request: 3,
            max_response: 5,
            ..Limits::new(7)
        }
    );
}

#[test]
fn the_in_flight_bound_is_the_cap_plus_sixty_four_and_never_overflows() {
    assert_eq!(Limits::new(8).in_flight(), 72);
    assert_eq!(Limits::new(0).in_flight(), 64);
    assert_eq!(Limits::new(usize::MAX).in_flight(), Semaphore::MAX_PERMITS);
    assert_eq!(
        Limits::new(Semaphore::MAX_PERMITS - 64).in_flight(),
        Semaphore::MAX_PERMITS
    );
    assert_eq!(
        Limits::new(Semaphore::MAX_PERMITS - 65).in_flight(),
        Semaphore::MAX_PERMITS - 1
    );
}

#[test]
fn a_huge_connection_cap_does_not_panic() {
    let rig = Setup {
        max: usize::MAX,
        ..Setup::default()
    }
    .rig();
    assert_eq!(rig.proxy.limits().max_connections, usize::MAX);
}

// read_head on its own.

const SHORT: Duration = Duration::from_millis(200);

#[tokio::test]
async fn a_head_sent_in_pieces_is_read_with_what_follows_it() {
    let (mut client, mut proxy) = duplex(64);
    let sender = tokio::spawn(async move {
        for part in [
            &b"CONNECT mock.te"[..],
            b"st:443 HTTP/1.1\r\n",
            b"\r\nhello",
        ] {
            client.write_all(part).await.unwrap();
            tokio::task::yield_now().await;
        }
        client
    });
    let mut buf = [0u8; MAX_HEAD];
    let filled = read_head(&mut proxy, &mut buf, HEAD_TIMEOUT).await.unwrap();
    let _client = sender.await.unwrap();
    let head_len = b"CONNECT mock.test:443 HTTP/1.1\r\n\r\n".len();
    assert!(filled >= head_len);
    assert_eq!(&buf[..head_len], b"CONNECT mock.test:443 HTTP/1.1\r\n\r\n");
}

/// A client whose every read returns exactly one of its chunks (or what fits of it), then EOF:
/// each chunk is its own read whatever the scheduler does.
struct Chunks(std::collections::VecDeque<Vec<u8>>);

impl AsyncRead for Chunks {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Some(c) = self.0.pop_front() {
            let n = c.len().min(buf.remaining());
            buf.put_slice(&c[..n]);
            if n < c.len() {
                self.0.push_front(c[n..].to_vec());
            }
        }
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn a_long_line_sent_byte_by_byte_completes() {
    // Bytes without a line end are not re-parsed (Rust review M2), so they do not use up the
    // parse budget: 1 000 one-byte reads, then the line end.
    let mut parts = vec![b"CONNECT mock.test:443 HTTP/1.1\r\nX-Pad: ".to_vec()];
    parts.extend((0..1000).map(|_| b"a".to_vec()));
    parts.push(b"\r\n\r\n".to_vec());
    let mut buf = [0u8; MAX_HEAD];
    let filled = read_head(&mut Chunks(parts.into()), &mut buf, HEAD_TIMEOUT).await;
    assert!(filled.is_ok(), "{filled:?}");
}

#[tokio::test]
async fn more_line_ends_than_a_head_can_have_are_too_large() {
    // Blank lines before the request line are skipped by the parser, so without a budget each
    // one-byte line end would re-parse the whole buffer until the timeout. Parse 1 is of the
    // empty buffer, parse k after k - 1 bytes: parse 129 (over the budget) comes at 128 bytes.
    let parts: Vec<Vec<u8>> = (0..=MAX_PARSES).map(|_| b"\n".to_vec()).collect();
    let mut buf = [0u8; MAX_HEAD];
    let got = read_head(&mut Chunks(parts.into()), &mut buf, HEAD_TIMEOUT).await;
    assert_eq!(got, Err((Reason::HeadTooLarge, MAX_PARSES)));
    assert_eq!(MAX_PARSES, 128);
}

#[tokio::test]
async fn a_full_buffer_without_a_line_end_is_too_large() {
    let mut parts = vec![b"CONNECT mock.test:443 HTTP/1.1\r\nX: ".to_vec()];
    parts.extend((0..MAX_HEAD / 64 + 1).map(|_| vec![b'a'; 64]));
    let mut buf = [0u8; MAX_HEAD];
    let got = read_head(&mut Chunks(parts.into()), &mut buf, HEAD_TIMEOUT).await;
    assert_eq!(got, Err((Reason::HeadTooLarge, MAX_HEAD)));
}

#[tokio::test]
async fn garbage_in_a_large_first_read_is_malformed_at_once() {
    let (mut client, mut proxy) = duplex(MAX_HEAD);
    client.write_all(&[0x16; 512]).await.unwrap();
    let mut buf = [0u8; MAX_HEAD];
    let got = read_head(&mut proxy, &mut buf, SHORT).await;
    assert_eq!(got, Err((Reason::Malformed, 512)));
    drop(client);
}

#[tokio::test]
async fn a_head_over_8_kib_is_too_large() {
    let (mut client, mut proxy) = duplex(MAX_HEAD * 2);
    let mut req = b"CONNECT mock.test:443 HTTP/1.1\r\nX: ".to_vec();
    req.resize(MAX_HEAD + 100, b'a');
    client.write_all(&req).await.unwrap();
    let mut buf = [0u8; MAX_HEAD];
    let got = read_head(&mut proxy, &mut buf, HEAD_TIMEOUT).await;
    assert_eq!(got, Err((Reason::HeadTooLarge, MAX_HEAD)));
}

#[tokio::test]
async fn a_silent_or_slow_client_times_out() {
    let (mut client, mut proxy) = duplex(64);
    client
        .write_all(b"CONNECT mock.test:443 HTTP/1.1\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; MAX_HEAD];
    let got = read_head(&mut proxy, &mut buf, SHORT).await;
    assert_eq!(got, Err((Reason::HeadTimeout, 32)));
    drop(client);
}

#[tokio::test]
async fn closing_before_a_complete_head_is_malformed() {
    let (mut client, mut proxy) = duplex(64);
    client
        .write_all(b"CONNECT mock.test:443 HTTP/1.1\r\n")
        .await
        .unwrap();
    drop(client);
    let mut buf = [0u8; MAX_HEAD];
    let got = read_head(&mut proxy, &mut buf, HEAD_TIMEOUT).await;
    assert_eq!(got, Err((Reason::Malformed, 32)));
}

#[tokio::test]
async fn garbage_is_malformed_at_once() {
    let (mut client, mut proxy) = duplex(64);
    client.write_all(b"\x16\x03\x01\x02\x00").await.unwrap();
    let mut buf = [0u8; MAX_HEAD];
    let got = read_head(&mut proxy, &mut buf, HEAD_TIMEOUT).await;
    assert_eq!(got, Err((Reason::Malformed, 5)));
    drop(client);
}
