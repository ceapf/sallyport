//! Tests of the session listener, the resolver, the dialer and the host's own addresses.
use super::*;
use std::net::{IpAddr, Ipv4Addr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

#[path = "net_linger_tests.rs"]
mod linger;

#[tokio::test]
async fn the_hosts_own_addresses_include_loopback() {
    let host = ProcHostAddrs::default().own().await.unwrap();
    assert!(
        host.own.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "{} addresses",
        host.own.len()
    );
}

#[tokio::test]
async fn unreadable_or_oversized_proc_files_fail_and_a_missing_inet6_is_none() {
    let dir = scratch("proc");
    let fib = dir.join("fib");
    let lo = Ipv4Addr::LOCALHOST;
    std::fs::write(&fib, format!("|-- {lo}\n   /32 host LOCAL\n")).unwrap();
    let p = |f: &Path, v6: &Path| ProcHostAddrs {
        fib_trie: f.to_owned(),
        if_inet6: v6.to_owned(),
        ipv6_route: v6.to_owned(),
    };
    let missing = dir.join("missing");
    assert_eq!(p(&fib, &missing).read().unwrap().own, [IpAddr::V4(lo)]);
    let unreadable = |table, kind| Err(HostAddrsError::Unreadable { table, kind });
    assert_eq!(
        p(&missing, &missing).read(),
        unreadable(Table::FibTrie, io::ErrorKind::NotFound)
    );
    // A directory is not NotFound: it refuses, it does not turn IPv6 off.
    let is_dir = io::ErrorKind::IsADirectory;
    assert_eq!(p(&fib, &dir).read(), unreadable(Table::IfInet6, is_dir));
    let empty = dir.join("empty");
    std::fs::write(&empty, "").unwrap();
    let half = |a: &Path, r: &Path| ProcHostAddrs {
        fib_trie: fib.clone(),
        if_inet6: a.to_owned(),
        ipv6_route: r.to_owned(),
    };
    assert!(half(&empty, &empty).read().is_ok());
    let v6_half = Err(HostAddrsError::Ipv6Half);
    assert_eq!(half(&empty, &missing).read(), v6_half, "routes missing");
    assert_eq!(half(&missing, &empty).read(), v6_half, "addresses missing");
    let routes_dir = half(&empty, &dir).read();
    assert_eq!(routes_dir, unreadable(Table::Ipv6Route, is_dir));
    // A valid table of `size` bytes: the padding is the route line's indent, so only the size
    // decides between the two files.
    let sized = |size: usize| {
        let (head, tail) = (format!("|-- {lo}\n"), "/32 host LOCAL\n");
        format!("{head}{}{tail}", " ".repeat(size - head.len() - tail.len()))
    };
    let max = usize::try_from(MAX_PROC_BYTES).unwrap();
    let big = dir.join("big");
    std::fs::write(&big, sized(max + 1)).unwrap();
    let too_large = Err(HostAddrsError::TooLarge {
        table: Table::FibTrie,
    });
    assert_eq!(p(&big, &missing).read(), too_large);
    // Each table has its own bound.
    assert_eq!(
        half(&empty, &big).read(),
        Err(HostAddrsError::TooLarge {
            table: Table::Ipv6Route
        })
    );
    let exact = dir.join("exact");
    std::fs::write(&exact, sized(max)).unwrap();
    assert!(p(&exact, &missing).read().is_ok());
    assert_eq!(MAX_PROC_BYTES, 1 << 20, "the documented 1 MiB");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A host on a public IPv4 /24 and a public IPv6 /64 (route lines with no gateway): a neighbour
/// inside either network is refused, in every spelling that carries it; an address just outside
/// passes. Addresses assembled at runtime (the guard hooks refuse dotted IPv4 literals).
#[tokio::test]
async fn a_neighbour_on_a_connected_network_is_denied() {
    let dir = scratch("connected");
    let (any, lo) = (Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST);
    let net = Ipv4Addr::new(93, 184, 216, 0);
    let (me, peer) = (
        Ipv4Addr::new(93, 184, 216, 1),
        Ipv4Addr::new(93, 184, 216, 7),
    );
    let fib = dir.join("fib");
    std::fs::write(
        &fib,
        format!(
            "Main:\n  +-- {any}/0 3 0 5\n     |-- {any}\n        /0 universe UNICAST\n     \
             |-- {lo}\n        /32 host LOCAL\n     +-- {net}/24 2 0 2\n        |-- {net}\n           \
             /24 link UNICAST\n        |-- {me}\n           /32 host LOCAL\n"
        ),
    )
    .unwrap();
    let inet6 = dir.join("inet6");
    std::fs::write(
        &inet6,
        "26064700001000000000000000000001 02 40 00 80     eth0\n\
         00000000000000000000000000000001 01 80 10 80       lo\n",
    )
    .unwrap();
    let route6 = dir.join("route6");
    std::fs::write(
        &route6,
        "26064700001000000000000000000000 40 00000000000000000000000000000000 00 \
         00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n",
    )
    .unwrap();
    let host = ProcHostAddrs {
        fib_trie: fib,
        if_inet6: inet6,
        ipv6_route: route6,
    };
    let own = host.read().unwrap();
    let denied = |ip: IpAddr| crate::egress::addr::denied_by(ip, &own).is_some();
    for ip in [
        IpAddr::V4(peer),
        IpAddr::V6(peer.to_ipv6_mapped()),
        "2606:4700:10::7".parse().unwrap(),
        "2606:4700:10::ffff:ffff".parse().unwrap(),
    ] {
        assert!(denied(ip), "{ip} is on a connected network");
    }
    for ip in [
        IpAddr::V4(Ipv4Addr::new(93, 184, 217, 7)),
        "2606:4700:11::7".parse().unwrap(),
    ] {
        assert!(!denied(ip), "{ip} is outside every connected network");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_dialer_connects_to_a_loopback_listener_and_reports_refusal() {
    // Test-only listener on an ephemeral loopback port.
    let l = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = l.local_addr().unwrap();
    let accept = tokio::spawn(async move { l.accept().await.unwrap().0 });
    let mut s = TcpDialer.dial(addr).await.unwrap();
    assert!(s.nodelay().unwrap());
    let mut peer = accept.await.unwrap();
    s.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    peer.read_exact(&mut b).await.unwrap();
    drop((s, peer));
    let closed = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
    assert!(TcpDialer.dial(closed).await.is_err());
}

#[test]
fn getaddrinfo_answers_localhost_from_the_hosts_file() {
    // Hermetic: glibc answers the relative name `localhost` from /etc/hosts ("files" comes
    // first). The absolute `localhost.` is not matched there and would go to DNS, so this test
    // never asks for it (docs/dev/PROBE_NOTES.md).
    // Fail loudly rather than send a query where that does not hold.
    let nss = std::fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default();
    let hosts_line = nss.lines().find(|l| l.trim_start().starts_with("hosts:"));
    let first = hosts_line.and_then(|l| l.split_whitespace().nth(1));
    assert_eq!(first, Some("files"), "nsswitch hosts must list files first");
    let hosts = std::fs::read_to_string("/etc/hosts").unwrap();
    assert!(
        hosts.lines().any(|l| {
            let l = l.split('#').next().unwrap_or_default();
            l.split_whitespace().skip(1).any(|n| n == "localhost")
        }),
        "/etc/hosts must name localhost"
    );
    let got = getaddrinfo("localhost", 443).unwrap();
    assert!(!got.is_empty());
    assert!(
        got.iter().all(|a| a.ip().is_loopback() && a.port() == 443),
        "{got:?}"
    );
}

#[test]
fn names_are_looked_up_absolute() {
    assert_eq!(absolute("a.mock.test"), "a.mock.test.");
}

/// Opens its gate on drop.
struct Opener(Arc<Gate>);
impl Drop for Opener {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// A blocking-call seam: counts entries and holds each call until opened.
#[derive(Default)]
struct Gate {
    open: std::sync::Mutex<bool>,
    cv: std::sync::Condvar,
    entered: std::sync::atomic::AtomicUsize,
}

impl Gate {
    fn pass(&self) {
        self.entered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let open = self.open.lock().unwrap();
        drop(self.cv.wait_while(open, |o| !*o).unwrap());
    }
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }
    /// Whoever comes from now on waits for the next release.
    fn close(&self) {
        *self.open.lock().unwrap() = false;
    }
    /// A gate that opens when the returned guard drops, so a failing assertion releases the
    /// parked blocking threads instead of hanging the runtime's shutdown (Rust re-review M1).
    fn shut() -> (Arc<Self>, Opener) {
        let g = Arc::new(Self::default());
        (Arc::clone(&g), Opener(g))
    }
    fn entered(&self) -> usize {
        self.entered.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Polls `f` every 10 ms for up to 10 s.
async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..1000 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn public(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 215, 1)), port)
}

/// A resolver over a seam that waits at `gate` (if any) and answers [`public`].
fn gated(
    slots: usize,
    gate: Option<Arc<Gate>>,
    names: Arc<std::sync::Mutex<Vec<String>>>,
) -> SystemResolver {
    SystemResolver::new(
        Arc::new(Semaphore::new(slots)),
        Arc::new(move |name: &str, port| {
            names.lock().unwrap().push(format!("{name}:{port}"));
            if let Some(g) = &gate {
                g.pass();
            }
            Ok(vec![public(port)])
        }),
    )
}

#[tokio::test]
async fn the_resolver_looks_up_the_absolute_name_in_a_slot() {
    let names = Arc::default();
    let r = gated(1, None, Arc::clone(&names));
    assert_eq!(r.resolve("a.mock.test", 443).await.unwrap(), [public(443)]);
    assert_eq!(*names.lock().unwrap(), ["a.mock.test.:443"]);
    assert_eq!(r.slots.available_permits(), 1, "the slot is returned");
    assert!(format!("{r:?}").contains("free_slots: 1"));
    assert_eq!(
        SystemResolver::default().slots.available_permits(),
        MAX_LOOKUPS
    );
    assert_eq!(MAX_LOOKUPS, 64);
}

#[tokio::test]
async fn with_no_free_slot_a_lookup_fails_at_once_without_a_call() {
    let names = Arc::default();
    let r = gated(0, None, Arc::clone(&names));
    let got = tokio::time::timeout(Duration::from_secs(1), r.resolve("a.mock.test", 443))
        .await
        .expect("fails at once, never queues");
    assert_eq!(got.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    assert!(names.lock().unwrap().is_empty(), "nothing was spawned");
}

#[tokio::test]
async fn a_slot_stays_taken_until_the_lookup_returns_even_after_a_timeout() {
    let (gate, _open) = Gate::shut();
    let r = gated(2, Some(Arc::clone(&gate)), Arc::default());
    let gave_up =
        tokio::time::timeout(Duration::from_millis(50), r.resolve("a.mock.test", 443)).await;
    assert!(gave_up.is_err(), "the caller timed out");
    until("the lookup to start", || gate.entered() == 1).await;
    assert_eq!(
        r.slots.available_permits(),
        1,
        "still held by the stuck call"
    );
    gate.release();
    until("the slot to come back", || r.slots.available_permits() == 2).await;
}

#[tokio::test]
async fn audit_entries_are_written_while_every_lookup_slot_is_stuck() {
    let (gate, _open) = Gate::shut();
    let resolver = Arc::new(gated(MAX_LOOKUPS, Some(Arc::clone(&gate)), Arc::default()));
    let stuck: Vec<_> = (0..MAX_LOOKUPS)
        .map(|_| {
            let r = Arc::clone(&resolver);
            tokio::spawn(async move { r.resolve("slow.mock.test", 443).await })
        })
        .collect();
    until("every slot to be stuck", || gate.entered() == MAX_LOOKUPS).await;
    let dir = scratch("stuck");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends::default());
    let handle = start(Arc::clone(&resolver), Arc::clone(&audit), 4, &sock);
    let got = tokio::time::timeout(Duration::from_secs(5), async {
        (
            exchange(&sock, "a.mock.test:443").await,
            exchange(&sock, "evil.test:443").await,
        )
    })
    .await
    .expect("refusals are audited and answered while lookups hang");
    assert!(got.0.starts_with("HTTP/1.1 502 "), "{}", got.0);
    assert!(got.1.starts_with("HTTP/1.1 403 "), "{}", got.1);
    assert_eq!(
        audit.rows(),
        [
            "egress.resolve ",
            "egress.deny resolve-failed",
            "egress.deny host-not-allowed"
        ]
    );
    assert_eq!(gate.entered(), MAX_LOOKUPS, "no 65th lookup was made");
    gate.release();
    for t in stuck {
        assert_eq!(t.await.unwrap().unwrap(), [public(443)]);
    }
    assert_eq!(handle.shutdown().await.entries, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn past_the_in_flight_bound_nothing_more_is_accepted_until_one_ends() {
    let dir = scratch("inflight");
    let sock = dir.join("net.sock");
    let (gate, _open) = Gate::shut();
    let audit = Arc::new(Ends {
        gate: Some(Arc::clone(&gate)),
        ..Ends::default()
    });
    // Cap 0: every connection is a 429 whose audit append waits, one of them at the gate and the
    // others for their place, holding its in-flight slot. The bound is 0 + 64.
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 0, &sock);
    let bound = Limits::new(0).in_flight();
    let waiting = waiting(&handle);
    let clients = connect_paced(&sock, bound + 1).await;
    until("the bound to fill", || waiting() == bound).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(waiting(), bound, "connection bound+1 is not accepted");
    assert_eq!(gate.entered(), 1, "one append of the session at a time");
    gate.release();
    until("the last one to be served", || {
        audit.rows().len() == bound + 1
    })
    .await;
    assert!(
        audit
            .rows()
            .iter()
            .all(|r| r == "egress.limit too-many-connections")
    );
    assert_eq!(handle.shutdown().await.entries, 0);
    drop(clients);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// RT-AUD-02, `net.sock` leg: a flood of connections cannot grow the audit log
/// faster than the admission rate. Each session admits [`ADMISSION_BURST`] connections back to
/// back and [`ADMISSION_RATE`] per second after; the rest are closed unread, without an entry
/// each, and one `egress.shed` per [`SHED_INTERVAL`] says how many.
#[tokio::test(start_paused = true)]
async fn rt_aud_02_a_connection_flood_on_net_sock_is_closed_and_counted() {
    use super::super::server::{ADMISSION_BURST, ADMISSION_RATE};
    // The flood runs at a stopped clock and its bound comes from the constants, so it holds for
    // any rate: pin the row's numbers.
    assert_eq!(
        (ADMISSION_RATE, ADMISSION_BURST),
        (20, 40),
        "the RT-AUD-02 row: 20/s, burst 40"
    );
    let dir = scratch("flood");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends::default());
    let frozen = freeze();
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 32, &sock);
    let refused = "evil.test:443";

    let out = bounded("the control", exchange(&sock, refused)).await;
    assert!(
        out.starts_with("HTTP/1.1 403 "),
        "control: a refused CONNECT within the rate is answered: {out}"
    );
    assert_eq!(
        audit.rows(),
        ["egress.deny host-not-allowed"],
        "control: and has its entry"
    );
    // The control took one slot of the burst; one second at the rate gives it back.
    tokio::time::advance(Duration::from_secs(1)).await;

    let started = tokio::time::Instant::now();
    let before = audit.rows().len();
    let (mut answered, mut closed) = (0usize, 0usize);
    for _ in 0..1000 {
        match flood_exchange(&sock, refused).await {
            Some(out) if out.starts_with("HTTP/1.1 403 ") => answered += 1,
            None => closed += 1,
            Some(out) => panic!("neither a 403 nor closed unread: {out:?}"),
        }
        let rows = audit.rows().len() - before;
        let elapsed = started.elapsed().as_secs_f64();
        let bound = f64::from(ADMISSION_BURST) + f64::from(ADMISSION_RATE) * elapsed;
        assert!(rows as f64 <= bound, "{rows} entries after {elapsed} s");
    }
    assert_eq!(started.elapsed(), Duration::ZERO, "the clock stood still");
    assert_eq!(answered, ADMISSION_BURST as usize, "the burst is answered");
    let rows = audit.rows();
    let new = rows.get(before..).unwrap();
    assert_eq!(new.len(), answered, "one entry per answered connection");
    assert!(
        new.iter().all(|r| r == "egress.deny host-not-allowed"),
        "no entry per closed connection, no count yet: {new:?}"
    );

    tokio::time::advance(SHED_INTERVAL).await;
    let shed = format!("egress.shed rate closed={closed} window_ms=1000");
    settle("the count entry", || audit.rows().len() > before + answered).await;
    assert_eq!(audit.rows().get(before + answered..).unwrap(), [shed]);
    assert_eq!(answered + closed, 1000);

    let out = bounded("the exchange after", exchange(&sock, refused)).await;
    assert!(
        out.starts_with("HTTP/1.1 403 "),
        "closing is not a latch: {out}"
    );
    frozen.thaw().await;
    assert_eq!(handle.shutdown().await.entries, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// RT-AG-19, `net.sock` leg: a client whose process has not the uid that the session's clients have
/// is closed before a byte of it is read, though it sent none, with one entry that names its uid.
/// Past the admission rate it is closed and counted like any other, so refusals grow the log no
/// faster. Control, in-test: the same settings with the test's own uid answer.
#[tokio::test(start_paused = true)]
async fn rt_ag_19_a_client_of_another_uid_is_refused_unread() {
    use super::super::server::ADMISSION_BURST;
    let dir = scratch("uid");
    let own = Clients::own().uid;
    let frozen = freeze();
    for (name, uid) in [("own.sock", own), ("other.sock", own.wrapping_add(1))] {
        let sock = dir.join(name);
        let audit = Arc::new(Ends::default());
        let crash = CrashReporter::channel().0;
        let mut s = session(Arc::clone(&audit), 32, None, crash);
        s.clients.uid = uid;
        let handle = start_session(Arc::new(OnePublic), &sock, s);
        if uid == own {
            let out = bounded("the control", exchange(&sock, "evil.test:443")).await;
            assert!(out.starts_with("HTTP/1.1 403 "), "control: {out}");
            assert_eq!(audit.rows(), ["egress.deny host-not-allowed"], "control");
        } else {
            let mut silent = UnixStream::connect(&sock).await.unwrap();
            let mut got = Vec::new();
            bounded("the refusal", silent.read_to_end(&mut got))
                .await
                .unwrap();
            assert!(got.is_empty(), "no reply: {got:?}");
            let refused = format!("egress.deny peer-uid uid={own}");
            assert_eq!(audit.rows(), std::slice::from_ref(&refused));
            // One that had sent something is told that it was not read: the kernel ends its stream
            // with an error for that, and not with an end. (Sent with no wait after the connect:
            // the loop that refuses runs here.)
            let mut early = std::os::unix::net::UnixStream::connect(&sock).unwrap();
            std::io::Write::write_all(&mut early, b"GET / HTTP/1.1\r\n\r\n").unwrap();
            early.set_nonblocking(true).unwrap();
            let mut early = UnixStream::from_std(early).unwrap();
            let end = bounded("its refusal", early.read(&mut [0u8; 4])).await;
            assert_eq!(end.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
            let burst = ADMISSION_BURST as usize;
            assert_eq!(flood(&sock, burst + 9).await, (0, burst + 9));
            settle("the entries", || audit.rows().len() == burst).await;
            assert!(audit.rows().iter().all(|r| *r == refused));
        }
        let _ = tokio::time::timeout(REAL_LIMIT, handle.shutdown()).await;
    }
    frozen.thaw().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// No connection closed, no `egress.shed`: not per interval, not at the stop.
#[tokio::test(start_paused = true)]
async fn within_the_rate_nothing_is_counted() {
    use super::super::server::ADMISSION_BURST;
    let dir = scratch("noshed");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends::default());
    let frozen = freeze();
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 32, &sock);
    let burst = ADMISSION_BURST as usize;
    assert_eq!(flood(&sock, burst).await, (burst, 0));
    tokio::time::advance(SHED_INTERVAL * 2).await;
    frozen.thaw().await;
    assert_eq!(handle.shutdown().await.entries, 0);
    let rows = audit.rows();
    assert_eq!(rows.len(), burst);
    assert!(
        rows.iter().all(|r| r == "egress.deny host-not-allowed"),
        "{rows:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A stop in the middle of an interval writes its count, with the window so far.
#[tokio::test(start_paused = true)]
async fn a_stop_writes_the_count_of_an_unfinished_interval() {
    use super::super::server::ADMISSION_BURST;
    let dir = scratch("stopshed");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends::default());
    let frozen = freeze();
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 32, &sock);
    let burst = ADMISSION_BURST as usize;
    assert_eq!(flood(&sock, burst + 5).await, (burst, 5));
    tokio::time::advance(Duration::from_millis(300)).await;
    // Still frozen, so the window is exact; bounded in real time instead.
    bounded("the stop", handle.shutdown()).await;
    frozen.thaw().await;
    assert_eq!(
        audit.rows().last().map(String::as_str),
        Some("egress.shed rate closed=5 window_ms=300")
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A dropped handle is cut off and not stopped in order: the count it owes is lost, and never
/// written as a stop writes it. Sixteen times, since an accept task that takes whichever it sees
/// first of the two would pass once in two.
#[tokio::test(start_paused = true)]
async fn a_dropped_handle_writes_no_count() {
    use super::super::server::ADMISSION_BURST;
    let dir = scratch("dropshed");
    let frozen = freeze();
    let burst = ADMISSION_BURST as usize;
    for round in 0..16 {
        let sock = dir.join(format!("net-{round}.sock"));
        let audit = Arc::new(Ends::default());
        let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 32, &sock);
        assert_eq!(flood(&sock, burst + 1).await, (burst, 1));
        drop(handle);
        settle("the proxy to go", || Arc::strong_count(&audit) == 1).await;
        let shed = |r: &String| r.starts_with("egress.shed");
        assert!(!audit.rows().iter().any(shed), "round {round}");
    }
    frozen.thaw().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A count whose entry could not be written is kept, window and all, and goes into the next
/// entry one interval later. The failed entry also closes egress (RT-AUD-04): the connections
/// admitted after it get no answer, each with its `egress.deny` `audit-failed`, and the count
/// stays the over-rate closes only.
#[tokio::test(start_paused = true)]
async fn a_failed_count_entry_carries_its_count_into_the_next() {
    use super::super::server::{ADMISSION_BURST, ADMISSION_RATE};
    use std::sync::atomic::Ordering::SeqCst;
    let dir = scratch("failshed");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends {
        fail_sheds: 1.into(),
        ..Ends::default()
    });
    let frozen = freeze();
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 32, &sock);
    let (burst, rate) = (ADMISSION_BURST as usize, ADMISSION_RATE as usize);
    assert_eq!(flood(&sock, burst + 5).await, (burst, 5));
    tokio::time::advance(SHED_INTERVAL).await;
    settle("the first try", || audit.shed_tries.load(SeqCst) == 1).await;
    assert!(!audit.rows().iter().any(|r| r.starts_with("egress.shed")));
    // One interval gave the rate back: `rate` more are admitted and closed unanswered by the
    // latch, 5 more closed over the rate.
    let latched = |a: &Ends| {
        let rows = a.rows();
        rows.iter()
            .filter(|r| *r == "egress.deny audit-failed")
            .count()
    };
    assert_eq!(latched(&audit), 0);
    assert_eq!(flood(&sock, rate + 5).await, (0, rate + 5));
    assert_eq!(latched(&audit), rate);
    tokio::time::advance(SHED_INTERVAL).await;
    // Its row, not the try: the sink counts a try before it writes the row.
    settle("the second try's entry", || {
        audit.rows().iter().any(|r| r.starts_with("egress.shed"))
    })
    .await;
    assert_eq!(audit.shed_tries.load(SeqCst), 2);
    assert_eq!(
        audit.rows().last().map(String::as_str),
        Some("egress.shed rate closed=10 window_ms=2000")
    );
    frozen.thaw().await;
    assert_eq!(handle.shutdown().await.entries, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The next try of a count entry comes one interval after the failed one ended, and not after it
/// began: with a log that takes longer than the interval and then fails, the loop still takes
/// clients between the tries. The client's own entry shows when it was taken.
#[tokio::test(start_paused = true)]
async fn a_slow_failed_count_entry_leaves_an_interval_for_the_clients() {
    use super::super::server::ADMISSION_BURST;
    let dir = scratch("slowshed");
    let sock = dir.join("net.sock");
    let (gate, _open) = Gate::shut();
    gate.release();
    let audit = Arc::new(Ends {
        gate: Some(Arc::clone(&gate)),
        fail_sheds: 1.into(),
        ..Ends::default()
    });
    let frozen = freeze();
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 32, &sock);
    let burst = ADMISSION_BURST as usize;
    assert_eq!(flood(&sock, burst + 5).await, (burst, 5));
    gate.close();
    let before = gate.entered();
    tokio::time::advance(SHED_INTERVAL).await;
    settle("the first try", || gate.entered() > before).await;
    // It takes two intervals, and a client comes meanwhile.
    let client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    tokio::time::advance(SHED_INTERVAL * 2).await;
    gate.release();
    let has = |row: &str| audit.rows().iter().any(|r| r.starts_with(row));
    settle("the client's entry", || has("egress.deny audit-failed")).await;
    assert!(!has("egress.shed"), "no try before the client");
    tokio::time::advance(SHED_INTERVAL).await;
    settle("the second try's entry", || has("egress.shed")).await;
    assert_eq!(
        audit.rows().last().map(String::as_str),
        Some("egress.shed rate closed=5 window_ms=4000")
    );
    frozen.thaw().await;
    drop(client);
    assert_eq!(handle.shutdown().await.entries, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// RT-AUD-04: after a failed append (here the count entry) a client is closed before a byte of it is
/// read, however early it sent them and however long its own entry takes. The kernel ends its stream
/// with an error for that, and not with an end.
#[tokio::test(start_paused = true)]
async fn a_client_after_the_latch_is_closed_unread() {
    use super::super::server::ADMISSION_BURST;
    use std::sync::atomic::Ordering::SeqCst;
    let dir = scratch("latchunread");
    let sock = dir.join("net.sock");
    let (gate, _open) = Gate::shut();
    gate.release();
    let audit = Arc::new(Ends {
        gate: Some(Arc::clone(&gate)),
        fail_sheds: 1.into(),
        ..Ends::default()
    });
    let frozen = freeze();
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 32, &sock);
    let burst = ADMISSION_BURST as usize;
    assert_eq!(flood(&sock, burst + 5).await, (burst, 5));
    tokio::time::advance(SHED_INTERVAL).await;
    settle("the failed count entry", || {
        audit.shed_tries.load(SeqCst) == 1
    })
    .await;
    gate.close();
    let before = gate.entered();
    let mut early = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    std::io::Write::write_all(&mut early, b"CONNECT a.mock.test:443 HTTP/1.1\r\n\r\n").unwrap();
    early.set_nonblocking(true).unwrap();
    let mut early = UnixStream::from_std(early).unwrap();
    settle("its entry to be asked for", || gate.entered() > before).await;
    // Time for the clients' thread to read it, if it may.
    std::thread::sleep(Duration::from_millis(50));
    gate.release();
    let end = bounded("its close", early.read(&mut [0u8; 4])).await;
    assert_eq!(end.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(
        audit.rows().last().map(String::as_str),
        Some("egress.deny audit-failed")
    );
    frozen.thaw().await;
    assert_eq!(handle.shutdown().await.entries, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// RT-AUD-04 for broker-originated connections: after a failed append (here the count entry),
/// a connector's connection is closed unread like an accepted one, and its `egress.deny`
/// `audit-failed` carries its origin.
#[tokio::test(start_paused = true)]
async fn a_connectors_connection_after_the_latch_gets_no_byte_and_a_tagged_deny() {
    use super::super::server::ADMISSION_BURST;
    use std::sync::atomic::Ordering::SeqCst;
    let dir = scratch("latchlocal");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends {
        fail_sheds: 1.into(),
        ..Ends::default()
    });
    let roots = super::super::roots::Roots {
        store: Arc::new(rustls::RootCertStore::empty()),
        pem: String::new(),
        skipped: 0,
        path: "/test-roots.pem".into(),
    };
    let frozen = freeze();
    let handle = start_with(
        Arc::new(OnePublic),
        Arc::clone(&audit),
        32,
        &sock,
        Some(roots),
    );
    let burst = ADMISSION_BURST as usize;
    assert_eq!(flood(&sock, burst + 5).await, (burst, 5));
    tokio::time::advance(SHED_INTERVAL).await;
    settle("the failed count entry", || {
        audit.shed_tries.load(SeqCst) == 1
    })
    .await;
    let mut open = handle
        .connector()
        .unwrap()
        .open(serde_json::json!({"tool": "fetch", "call": 7}))
        .unwrap();
    let mut out = String::new();
    bounded("the closed connection", async {
        let _ = open
            .write_all(b"CONNECT a.mock.test:443 HTTP/1.1\r\n\r\n")
            .await;
        open.read_to_string(&mut out).await.unwrap();
    })
    .await;
    assert!(out.is_empty(), "{out}");
    let tag = r#" origin={"call":7,"tool":"fetch"}"#;
    assert_eq!(
        audit.rows().last(),
        Some(&format!("egress.deny audit-failed{tag}"))
    );
    frozen.thaw().await;
    assert_eq!(handle.shutdown().await.entries, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Broker-originated connections never cross `net.sock`; with the session's
/// burst spent they are still served, and they are not in the count.
#[tokio::test(start_paused = true)]
async fn a_connectors_connections_are_served_and_uncounted_while_the_rate_is_spent() {
    use super::super::server::ADMISSION_BURST;
    let dir = scratch("localshed");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends::default());
    let frozen = freeze();
    let roots = super::super::roots::Roots {
        store: Arc::new(rustls::RootCertStore::empty()),
        pem: String::new(),
        skipped: 0,
        path: "/test-roots.pem".into(),
    };
    let handle = start_with(
        Arc::new(OnePublic),
        Arc::clone(&audit),
        32,
        &sock,
        Some(roots),
    );
    let burst = ADMISSION_BURST as usize;
    assert_eq!(flood(&sock, burst + 3).await, (burst, 3));
    let mut local = handle
        .connector()
        .unwrap()
        .open(serde_json::json!({"call": 1}))
        .unwrap();
    let out = bounded("the connector's exchange", async {
        local
            .write_all(b"CONNECT evil.test:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        local.read_to_string(&mut out).await.unwrap();
        out
    })
    .await;
    assert!(out.starts_with("HTTP/1.1 403 "), "served: {out}");
    tokio::time::advance(SHED_INTERVAL).await;
    settle("the count entry", || {
        audit.rows().iter().any(|r| r.starts_with("egress.shed"))
    })
    .await;
    let rows = audit.rows();
    assert_eq!(
        rows.iter().filter(|r| r.contains("origin=")).count(),
        1,
        "{rows:?}"
    );
    assert_eq!(
        rows.last().map(String::as_str),
        Some("egress.shed rate closed=3 window_ms=1000")
    );
    frozen.thaw().await;
    assert_eq!(handle.shutdown().await.entries, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The count's timer comes before accepting: with connections waiting on the listener when the
/// interval ends, its entry counts the closes of that interval, not the waiting ones.
#[tokio::test(start_paused = true)]
async fn the_count_is_written_before_waiting_connections_are_accepted() {
    use super::super::server::ADMISSION_BURST;
    let dir = scratch("shedfirst");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends::default());
    let frozen = freeze();
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 32, &sock);
    let burst = ADMISSION_BURST as usize;
    assert_eq!(flood(&sock, burst + 10).await, (burst, 10));
    // Queued without yielding, so the accept loop sees them only once the interval has ended:
    // that second gives back 20 connections, and the other 40 would be closed.
    let waiting: Vec<_> = (0..60)
        .map(|_| std::os::unix::net::UnixStream::connect(&sock).unwrap())
        .collect();
    tokio::time::advance(SHED_INTERVAL).await;
    let shed = || {
        audit
            .rows()
            .into_iter()
            .find(|r| r.starts_with("egress.shed"))
    };
    settle("the count entry", || shed().is_some()).await;
    assert_eq!(
        shed().as_deref(),
        Some("egress.shed rate closed=10 window_ms=1000"),
        "the interval's closes, before any waiting connection"
    );
    frozen.thaw().await;
    assert_eq!(handle.shutdown().await.entries, 0);
    drop(waiting);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The interval ends by the clock: one client that the socket's thread has handed over already,
/// when the clock moves and before the runtime's driver runs, is taken after the count's entry. Its
/// own entry, for a uid that is not the session's, shows when it was taken.
#[tokio::test(start_paused = true)]
async fn a_client_handed_over_before_the_timer_fires_comes_after_the_count() {
    use super::super::server::ADMISSION_BURST;
    let dir = scratch("shedclock");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends::default());
    let frozen = freeze();
    let mut s = session(Arc::clone(&audit), 32, None, CrashReporter::channel().0);
    s.clients.uid = Clients::own().uid.wrapping_add(1);
    let handle = start_session(Arc::new(OnePublic), &sock, s);
    let burst = ADMISSION_BURST as usize;
    assert_eq!(flood(&sock, burst + 1).await, (0, burst + 1));
    settle("the burst's entries", || audit.rows().len() == burst).await;
    // The loop does not run while this thread sleeps; the socket's own thread does.
    let last = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    tokio::time::advance(SHED_INTERVAL).await;
    settle("both entries", || audit.rows().len() == burst + 2).await;
    let rows = audit.rows();
    assert_eq!(
        rows[burst], "egress.shed rate closed=1 window_ms=1000",
        "the count before the client: {rows:?}"
    );
    assert!(
        rows[burst + 1].starts_with("egress.deny peer-uid"),
        "{rows:?}"
    );
    frozen.thaw().await;
    assert_eq!(handle.shutdown().await.entries, 0);
    drop(last);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The rate comes before the 429: a flood against a full cap is answered 429, each with its
/// entry, only within the burst; the rest is closed unread and counted.
#[tokio::test(start_paused = true)]
async fn past_the_cap_the_rate_closes_before_the_429() {
    use super::super::server::ADMISSION_BURST;
    let dir = scratch("capshed");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends::default());
    let frozen = freeze();
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 1, &sock);
    // Takes the one live slot (and one connection of the burst), and sends nothing. Accepted
    // first and its task spawned first, so on this current-thread runtime it holds the slot
    // before any flood connection asks (if not, the flood's 403 fails the test loudly).
    let held = UnixStream::connect(&sock).await.unwrap();
    let (mut answered, mut closed) = (0usize, 0usize);
    for _ in 0..100 {
        match flood_exchange(&sock, "evil.test:443").await {
            Some(out) if out.starts_with("HTTP/1.1 429 ") => answered += 1,
            None => closed += 1,
            Some(out) => panic!("neither a 429 nor closed unread: {out:?}"),
        }
    }
    let within = ADMISSION_BURST as usize - 1;
    assert_eq!((answered, closed), (within, 100 - within));
    let rows = audit.rows();
    assert_eq!(rows.len(), within, "one entry per 429: {rows:?}");
    assert!(
        rows.iter()
            .all(|r| r == "egress.limit too-many-connections"),
        "{rows:?}"
    );
    tokio::time::advance(SHED_INTERVAL).await;
    settle("the count entry", || audit.rows().len() > within).await;
    assert_eq!(
        audit.rows().last().cloned(),
        Some(format!("egress.shed rate closed={closed} window_ms=1000"))
    );
    frozen.thaw().await;
    drop(held);
    assert_eq!(handle.shutdown().await.entries, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Holds a paused clock still while it lives: tokio does not auto-advance time while a
/// blocking task runs, so waiting on real socket IO cannot move it; only `advance` does.
struct Frozen {
    hold: std::sync::mpsc::Sender<()>,
    task: tokio::task::JoinHandle<Option<()>>,
}

fn freeze() -> Frozen {
    let (hold, held) = std::sync::mpsc::channel::<()>();
    let task = tokio::task::spawn_blocking(move || held.recv().ok());
    Frozen { hold, task }
}

impl Frozen {
    /// Lets time auto-advance again.
    async fn thaw(self) {
        drop(self.hold);
        self.task.await.unwrap();
    }
}

/// `n` refused CONNECTs one after another: how many were answered 403 and how many closed
/// unread.
async fn flood(sock: &Path, n: usize) -> (usize, usize) {
    let mut answered = 0;
    for _ in 0..n {
        match flood_exchange(sock, "evil.test:443").await {
            Some(out) if out.starts_with("HTTP/1.1 403 ") => answered += 1,
            None => {}
            Some(out) => panic!("neither a 403 nor closed unread: {out:?}"),
        }
    }
    (answered, n - answered)
}

/// A CONNECT to `target`: its whole answer, or `None` when the connection was closed unread
/// (nothing came back, or the write or read met the closed end). Bounded in real time.
async fn flood_exchange(sock: &Path, target: &str) -> Option<String> {
    bounded("a flood exchange", async {
        let mut s = UnixStream::connect(sock).await.unwrap();
        let closed = |e: io::Error| {
            assert!(
                matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ),
                "{e}"
            );
        };
        if let Err(e) = s
            .write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes())
            .await
        {
            closed(e);
            return None;
        }
        let mut out = String::new();
        match s.read_to_string(&mut out).await {
            Ok(_) if out.is_empty() => None,
            Ok(_) => Some(out),
            Err(e) => {
                closed(e);
                None
            }
        }
    })
    .await
}

/// Connects `n` clients no faster than the admission rate lets in: half the burst at once, then
/// one per `1 s / ADMISSION_RATE` with a margin, so none is closed over the rate (a test that needs
/// more than a burst of admitted connections is paced; its assertions are unchanged). The burst is
/// spent as the listener's thread takes the clients: the other half is for one that begins late.
async fn connect_paced(sock: &Path, n: usize) -> Vec<UnixStream> {
    use super::super::server::{ADMISSION_BURST, ADMISSION_RATE};
    let step = Duration::from_secs(1) / ADMISSION_RATE + Duration::from_millis(10);
    let mut clients = Vec::new();
    for i in 0..n {
        if i >= ADMISSION_BURST as usize / 2 {
            tokio::time::sleep(step).await;
        }
        clients.push(UnixStream::connect(sock).await.unwrap());
    }
    clients
}

/// How long a frozen-clock test waits on the server in real time before it fails.
const REAL_LIMIT: Duration = Duration::from_secs(10);

/// Waits up to [`REAL_LIMIT`] of real time for `f`, without moving a paused clock.
async fn settle(what: &str, f: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + REAL_LIMIT;
    while !f() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(1)))
            .await
            .unwrap();
    }
}

/// Awaits `fut` for at most [`REAL_LIMIT`] of real time, without moving a paused clock: while
/// [`Frozen`] holds the clock no server timeout can fire, so a server that stops answering fails
/// the test instead of hanging it. The watchdog is a blocking task, which holds the clock too.
async fn bounded<T>(what: &str, fut: impl Future<Output = T>) -> T {
    let (done, wait) = std::sync::mpsc::channel::<()>();
    let mut watchdog = tokio::task::spawn_blocking(move || wait.recv_timeout(REAL_LIMIT));
    tokio::pin!(fut);
    tokio::select! {
        biased;
        out = &mut fut => {
            drop(done);
            let _ = watchdog.await;
            out
        }
        _ = &mut watchdog => panic!("{what}: no end after {REAL_LIMIT:?} of real time"),
    }
}

#[tokio::test]
async fn dropping_the_handle_aborts_every_connection() {
    let dir = scratch("drop");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends::default());
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 4, &sock);
    let mut open = UnixStream::connect(&sock).await.unwrap();
    open.write_all(b"CONNECT a.mock.test:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut ok = vec![0u8; super::super::server::ESTABLISHED.len()];
    open.read_exact(&mut ok).await.unwrap();
    drop(handle);
    let mut rest = Vec::new();
    // The tunnel waits for its client hello (RT-NET-13); left alone it would end at the 10 s
    // head limit, so an end within 5 s is the abort's.
    tokio::time::timeout(Duration::from_secs(5), open.read_to_end(&mut rest))
        .await
        .expect("the tunnel was aborted")
        .unwrap();
    assert!(rest.is_empty());
    until("the listener to go", || {
        std::os::unix::net::UnixStream::connect(&sock).is_err()
    })
    .await;
    // The proxy and every connection task hold the sink: once they are gone, a graceful
    // stop (what a dropped handle without the cut gets) would have written its close.
    until("the proxy to go", || Arc::strong_count(&audit) == 1).await;
    assert_eq!(
        audit.rows(),
        ["egress.resolve ", "egress.allow "],
        "aborted: no close entry"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A connector's connections are served by the session's accept
/// loop like accepted ones, every entry of theirs carries the origin and no other does, and a
/// stop ends them with their close entry; afterwards the connector is refused.
#[tokio::test]
async fn a_connectors_connections_are_served_tagged_and_stop_with_the_session() {
    let dir = scratch("local");
    let sock = dir.join("net.sock");
    assert!(
        start(Arc::new(OnePublic), Arc::default(), 4, &sock)
            .connector()
            .is_none(),
        "no fetch, no connector"
    );
    std::fs::remove_file(&sock).unwrap();
    let audit = Arc::new(Ends::default());
    let roots = super::super::roots::Roots {
        store: Arc::new(rustls::RootCertStore::empty()),
        pem: String::new(),
        skipped: 0,
        path: "/test-roots.pem".into(),
    };
    let handle = start_with(
        Arc::new(OnePublic),
        Arc::clone(&audit),
        4,
        &sock,
        Some(roots),
    );
    let c = handle.connector().unwrap();
    let origin = || serde_json::json!({"tool": "fetch", "call": 1});
    let mut denied = c.open(origin()).unwrap();
    denied
        .write_all(b"CONNECT evil.test:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    denied.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 403 "), "{out}");
    assert!(
        exchange(&sock, "evil.test:443")
            .await
            .starts_with("HTTP/1.1 403 ")
    );
    let mut open = c.open(origin()).unwrap();
    open.write_all(b"CONNECT a.mock.test:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut ok = vec![0u8; super::super::server::ESTABLISHED.len()];
    open.read_exact(&mut ok).await.unwrap();
    // A tunnel waiting for its client hello (RT-NET-13) when the listener stops; the stop of a
    // tunnel whose hello passed is `server_tests::stopping_ends_checks_…`.
    assert_eq!(handle.shutdown().await.entries, 0);
    let tag = r#" origin={"call":1,"tool":"fetch"}"#;
    assert_eq!(
        audit.rows(),
        [
            format!("egress.deny host-not-allowed{tag}"),
            "egress.deny host-not-allowed".to_owned(),
            format!("egress.resolve {tag}"),
            format!("egress.allow {tag}"),
            format!("egress.close session-stopped{tag}"),
        ]
    );
    let refused = c.open(origin()).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::BrokenPipe);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Rust review M2 / security review L2: with one in-flight slot left, a queued
/// broker-originated connection gets it; no slot is held back for an `accept` that waits.
#[tokio::test]
async fn the_last_free_slot_serves_a_queued_connector_connection() {
    let dir = scratch("lastslot");
    let sock = dir.join("net.sock");
    let (gate, _open) = Gate::shut();
    let audit = Arc::new(Ends {
        gate: Some(Arc::clone(&gate)),
        ..Ends::default()
    });
    let roots = super::super::roots::Roots {
        store: Arc::new(rustls::RootCertStore::empty()),
        pem: String::new(),
        skipped: 0,
        path: "/test-roots.pem".into(),
    };
    // Cap 0: each connection is a 429 whose append waits at the gate, holding its slot.
    let handle = start_with(
        Arc::new(OnePublic),
        Arc::clone(&audit),
        0,
        &sock,
        Some(roots),
    );
    let bound = Limits::new(0).in_flight();
    let waiting = waiting(&handle);
    let clients = connect_paced(&sock, bound - 1).await;
    until("all but one slot to fill", || waiting() == bound - 1).await;
    let local = handle
        .connector()
        .unwrap()
        .open(serde_json::json!({"call": 1}))
        .unwrap();
    until("the connector's connection to be served", || {
        waiting() == bound
    })
    .await;
    gate.release();
    until("every entry", || audit.rows().len() == bound).await;
    assert!(audit.rows().iter().any(|r| r.contains("origin=")));
    assert_eq!(handle.shutdown().await.entries, 0);
    drop((clients, local));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Security re-review L (#75 part 2): a connector connection still queued for a slot when
/// the handle is dropped (the abort path) is never served: its stream reads its end, it
/// never reaches an entry, and the connector is refused from then on.
#[tokio::test]
async fn dropping_the_handle_ends_a_queued_connector_connection_unserved() {
    let dir = scratch("dropq");
    let sock = dir.join("net.sock");
    let (gate, _open) = Gate::shut();
    let audit = Arc::new(Ends {
        gate: Some(Arc::clone(&gate)),
        ..Ends::default()
    });
    let roots = super::super::roots::Roots {
        store: Arc::new(rustls::RootCertStore::empty()),
        pem: String::new(),
        skipped: 0,
        path: "/test-roots.pem".into(),
    };
    // Cap 0: each connection is a 429 whose append waits at the gate, holding its slot.
    let handle = start_with(
        Arc::new(OnePublic),
        Arc::clone(&audit),
        0,
        &sock,
        Some(roots),
    );
    let bound = Limits::new(0).in_flight();
    let place = handle.place.clone();
    let waiting = waiting(&handle);
    let clients = connect_paced(&sock, bound).await;
    until("every slot to fill", || waiting() == bound).await;
    drop(waiting);
    let c = handle.connector().unwrap();
    let mut queued = c.open(serde_json::json!({"call": 1})).unwrap();
    drop(handle);
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), queued.read_to_end(&mut rest))
        .await
        .expect("the queued connection outlived the handle")
        .unwrap();
    assert!(rest.is_empty(), "{rest:?}");
    let refused = c.open(serde_json::json!({"call": 2})).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::BrokenPipe);
    gate.release();
    until("every entry to be written", || place.asked() == 0).await;
    // The log is this test's alone once no connection is left that could ask for another.
    until("the proxy to be gone", || Arc::strong_count(&audit) == 1).await;
    let rows = audit.rows();
    assert_eq!(rows.len(), bound, "the queued connection was served");
    assert!(!rows.iter().any(|r| r.contains("origin=")));
    drop(clients);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A listener whose `n` connections each wait for their entry at a shut gate, asked to stop, with
/// the clock at the moment its wait for them ends. The clock stands still.
async fn stopped_with_entries_waiting(name: &str, n: usize) -> Stopped {
    let dir = scratch(name);
    let sock = dir.join("n.sock");
    let (gate, open) = Gate::shut();
    let audit = Arc::new(Ends {
        gate: Some(gate),
        ..Ends::default()
    });
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 0, &sock);
    let waiting = waiting(&handle);
    let clients = connect_paced(&sock, n).await;
    until("the entries to wait", || waiting() == n).await;
    tokio::time::pause();
    let stopping = tokio::spawn(handle.shutdown());
    pass(STOP_GRACE).await;
    std::fs::remove_dir_all(&dir).unwrap();
    Stopped {
        audit,
        open,
        stopping,
        _clients: clients,
    }
}

struct Stopped {
    audit: Arc<Ends>,
    open: Opener,
    stopping: tokio::task::JoinHandle<Left>,
    _clients: Vec<UnixStream>,
}

/// Lets `time` pass on the paused clock, and every task that waits for no more than that run.
async fn pass(time: Duration) {
    // A task that has not run yet has not set its timer.
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(time + Duration::from_millis(1)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// RT-AUD-03: past its grace a stop still waits for the entries its connections asked for, so what
/// the session's end writes next comes after them.
#[tokio::test]
async fn a_stop_waits_for_the_entries_that_wait_for_the_log() {
    let s = stopped_with_entries_waiting("stop-waits", 5).await;
    pass(ENTRY_GRACE - Duration::from_secs(1)).await;
    assert!(!s.stopping.is_finished(), "the stop went on without them");
    assert_eq!(s.audit.rows().len(), 0);
    // The clock stands still while an entry is written, so the wait's last second is long enough.
    drop(s.open);
    assert_eq!(s.stopping.await.unwrap().entries, 0);
    assert_eq!(s.audit.rows().len(), 5);
}

/// A log that takes no entry does not hold a stop for ever: it ends after the second wait and says
/// how many entries it left behind, and they are written once the log takes them.
#[tokio::test]
async fn a_stop_says_how_many_entries_still_wait() {
    let s = stopped_with_entries_waiting("stop-leaves", 5).await;
    pass(ENTRY_GRACE).await;
    // The listener's thread ends in real time. The clock stands still meanwhile, since this task is
    // always ready, so a limit that has not passed yet does not pass here either.
    let real = std::time::Instant::now();
    while !s.stopping.is_finished() {
        assert!(real.elapsed().as_secs() < 10, "the stop has no end");
        tokio::task::yield_now().await;
    }
    assert_eq!(s.stopping.await.unwrap().entries, 5);
    assert_eq!(s.audit.rows().len(), 0);
    tokio::time::resume();
    drop(s.open);
    until("the entries to be written", || s.audit.rows().len() == 5).await;
}

/// How many connections of `handle` wait for their entry: each has one append that has been asked
/// for and has not ended.
fn waiting(handle: &EgressHandle) -> impl Fn() -> usize + use<> {
    let place = handle.place.clone();
    move || place.asked()
}

/// Starts a listener at `sock` that allows `a.mock.test:443` only.
fn start<R: Resolver>(
    resolver: Arc<R>,
    audit: Arc<Ends>,
    max_connections: usize,
    sock: &Path,
) -> EgressHandle {
    start_with(resolver, audit, max_connections, sock, None)
}

/// [`start`]; with `roots`, a session that grants `fetch`.
fn start_with<R: Resolver>(
    resolver: Arc<R>,
    audit: Arc<Ends>,
    max_connections: usize,
    sock: &Path,
    roots: Option<super::super::roots::Roots>,
) -> EgressHandle {
    // Nobody reads the reports.
    let crash = CrashReporter::channel().0;
    start_reporting(resolver, audit, max_connections, sock, roots, crash)
}

/// [`start_with`]; a panic of the accept loop goes to `crash`.
fn start_reporting<R: Resolver>(
    resolver: Arc<R>,
    audit: Arc<Ends>,
    max_connections: usize,
    sock: &Path,
    roots: Option<super::super::roots::Roots>,
    crash: CrashReporter,
) -> EgressHandle {
    let s = session(audit, max_connections, roots, crash);
    start_session(resolver, sock, s)
}

/// Starts the listener of `s` at `sock`.
fn start_session<R: Resolver>(resolver: Arc<R>, sock: &Path, s: SessionEgress) -> EgressHandle {
    let starter = Egress {
        resolver,
        dialer: Arc::new(Echo),
        host: Arc::new(NoneOwned),
        roots: BundleFiles::default(),
        secrets: Arc::new(crate::egress::inject::testing::Fixed::default()),
    };
    starter.start(sock, s).unwrap()
}

/// The settings of a session that allows `a.mock.test:443` only.
fn session(
    audit: Arc<Ends>,
    max_connections: usize,
    roots: Option<super::super::roots::Roots>,
    crash: CrashReporter,
) -> SessionEgress {
    let rule = super::super::policy::Rule {
        host: sally_core::manifest::parse_host_pattern("a.mock.test").unwrap(),
        ports: vec![443],
    };
    SessionEgress {
        policy: Policy::new(vec![rule], vec![]),
        max_connections,
        body_caps: (1 << 20, 1 << 20),
        session: "s-1".into(),
        level: AuditLevel::default(),
        audit: audit as Arc<dyn AuditSink>,
        crash,
        clients: Clients::own(),
        ca: false,
        timeout: Duration::from_secs(60),
        grants: Vec::new(),
        interception: None,
        fetch: roots.is_some(),
        roots,
    }
}

/// Sends a CONNECT to `target` and reads the whole answer.
async fn exchange(sock: &Path, target: &str) -> String {
    let mut s = UnixStream::connect(sock).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[test]
fn bind_makes_an_owner_only_socket() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = scratch("bind");
    let sock = dir.join("net.sock");
    let _l = rt.block_on(async { bind(&sock) }).unwrap();
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(
        rt.block_on(async { bind(&sock) }).is_err(),
        "an existing path is refused"
    );
    let deep = dir.join("d".repeat(120));
    std::fs::create_dir_all(&deep).unwrap();
    let long = deep.join("net.sock");
    assert!(long.as_os_str().len() > 108);
    let _l2 = rt.block_on(async { bind(&long) }).unwrap();
    let ft = std::fs::metadata(&long).unwrap().file_type();
    assert!(std::os::unix::fs::FileTypeExt::is_socket(&ft));
    assert!(rt.block_on(async { bind(Path::new("/")) }).is_err());
    // The link points at an empty directory, so following it would succeed.
    let target = dir.join("target");
    std::fs::create_dir(&target).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(
        rt.block_on(async { bind(&link.join("net.sock")) }).is_err(),
        "a symlinked parent is refused"
    );
    assert!(!target.join("net.sock").exists());
    // Write and search but no read: an O_PATH open works where a plain O_RDONLY one would
    // fail with EACCES (root ignores the mode, so the check needs a non-root user).
    if !rustix::process::geteuid().is_root() {
        let wx = dir.join("wx");
        std::fs::create_dir(&wx).unwrap();
        std::fs::set_permissions(&wx, std::fs::Permissions::from_mode(0o300)).unwrap();
        let got = rt.block_on(async { bind(&wx.join("net.sock")) });
        std::fs::set_permissions(&wx, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(got.is_ok(), "a parent without read permission: {got:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A resolver that panics as it goes. The accept loop holds the last handle to the proxy, and so
/// to its resolver, once no connection is left.
struct Falls;
impl Resolver for Falls {
    async fn resolve(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
        Ok(Vec::new())
    }
}
impl Drop for Falls {
    fn drop(&mut self) {
        panic!("loop bug");
    }
}

/// A panic of the accept loop's own task is one crash, named after the socket, and it is there
/// once the shutdown has returned (that a report comes before its task's end is seen is a test of
/// `daemon/crash.rs`). Control: a loop that ends as it should reports none.
#[tokio::test]
async fn a_panicking_accept_loop_is_reported_as_a_crash() {
    let dir = scratch("loop-panics");
    for panics in [false, true] {
        let sock = dir.join(format!("net-{panics}.sock"));
        let (crash, mut crashes) = CrashReporter::channel();
        let handle = if panics {
            start_reporting(Arc::new(Falls), Arc::default(), 4, &sock, None, crash)
        } else {
            start_reporting(Arc::new(OnePublic), Arc::default(), 4, &sock, None, crash)
        };
        assert_eq!(handle.shutdown().await.entries, 0, "no entry waits");
        let told = crashes.try_recv().ok().map(|c| (c.task, c.payload));
        let wanted = panics.then(|| (NET_SOCK, "loop bug".to_owned()));
        assert_eq!(told, wanted);
        let more = tokio::time::timeout(Duration::from_secs(5), crashes.recv());
        assert_eq!(more.await.unwrap(), None, "one report, then no reporter");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With the thread gone no client comes any more, and the session's fetches are still served. The
/// loop learns it once and waits on: it does not ask the closed channel for as long as it lives.
#[tokio::test]
async fn a_fetch_is_served_after_the_thread_is_gone() {
    let audit = Arc::new(Ends::default());
    let s = session(Arc::clone(&audit), 4, None, CrashReporter::channel().0);
    let proxy = Arc::new(Proxy::new(Parts {
        policy: s.policy,
        resolver: OnePublic,
        dialer: Echo,
        host: NoneOwned,
        audit: s.audit,
        session: s.session,
        level: s.level,
        limits: Limits::of_session(s.max_connections, s.body_caps),
        interception: None,
    }));
    let from = Accepting {
        callers: mpsc::channel(1).1,
        uid: s.clients.uid,
    };
    let (tx, rx) = mpsc::channel::<Opened>(LOCAL_QUEUE);
    let (_stop, stopping) = watch::channel(false);
    let mut conns = JoinSet::new();
    let served = accept_loop(from, proxy, rx, stopping, &mut conns);
    tokio::pin!(served);
    let mut polls = 0;
    let served = std::future::poll_fn(|cx| {
        polls += 1;
        served.as_mut().poll(cx)
    });
    let fetched = async {
        let (mut ours, theirs) = tokio::io::duplex(1024);
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send((theirs, serde_json::json!({"call": 1})))
            .await
            .unwrap();
        ours.write_all(b"CONNECT evil.test:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        ours.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 403 "), "{out}");
    };
    tokio::select! {
        () = served => panic!("the loop ended"),
        fetched = tokio::time::timeout(REAL_LIMIT, fetched) => fetched.expect("not served"),
    }
    // One for each turn of the task that both run in, which wakes for a handful of things.
    assert!(polls < 50, "{polls} turns");
}

struct OnePublic;
impl Resolver for OnePublic {
    async fn resolve(&self, _: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 215, 1)),
            port,
        )])
    }
}
struct Echo;
impl Dialer for Echo {
    type Stream = tokio::io::DuplexStream;
    async fn dial(&self, _: SocketAddr) -> io::Result<Self::Stream> {
        let (near, mut far) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(&mut far);
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        Ok(near)
    }
}
struct NoneOwned;
impl HostAddrs for NoneOwned {
    async fn own(&self) -> Result<HostNets, HostAddrsError> {
        Ok(HostNets::default())
    }
}
/// Records "event end-or-reason" per entry; with a gate, each append waits there first. The
/// first `fail_sheds` `egress.shed` appends fail; `shed_tries` counts them all.
#[derive(Default)]
struct Ends {
    rows: std::sync::Mutex<Vec<String>>,
    gate: Option<Arc<Gate>>,
    fail_sheds: std::sync::atomic::AtomicUsize,
    shed_tries: std::sync::atomic::AtomicUsize,
}
impl Ends {
    fn rows(&self) -> Vec<String> {
        self.rows.lock().unwrap().clone()
    }
}
impl AuditSink for Ends {
    fn append(
        &self,
        e: sally_core::audit::NewEntry,
        _: AuditLevel,
    ) -> Result<(), sally_core::audit::AuditError> {
        if let Some(g) = &self.gate {
            g.pass();
        }
        if e.event() == "egress.shed" {
            use std::sync::atomic::Ordering::SeqCst;
            self.shed_tries.fetch_add(1, SeqCst);
            let fail = self
                .fail_sheds
                .try_update(SeqCst, SeqCst, |n| n.checked_sub(1));
            if fail.is_ok() {
                return Err(sally_core::audit::AuditError::Io {
                    path: "test".into(),
                    source: io::Error::other("refused"),
                });
            }
        }
        let a = e.resolved(&sally_core::audit::Redactor::default());
        let why = a["end"]
            .as_str()
            .or(a["reason"].as_str())
            .unwrap_or_default();
        let origin = a
            .get("origin")
            .map_or_else(String::new, |o| format!(" origin={o}"));
        let shed = if e.event() == "egress.shed" {
            format!(" closed={} window_ms={}", a["closed"], a["window_ms"])
        } else {
            String::new()
        };
        let uid = a
            .get("uid")
            .map_or_else(String::new, |uid| format!(" uid={uid}"));
        self.rows
            .lock()
            .unwrap()
            .push(format!("{} {why}{origin}{shed}{uid}", e.event()));
        Ok(())
    }
}

#[tokio::test]
async fn the_listener_serves_each_connection_and_stops_in_order() {
    let dir = scratch("serve");
    let sock = dir.join("net.sock");
    let audit = Arc::new(Ends::default());
    let handle = start(Arc::new(OnePublic), Arc::clone(&audit), 4, &sock);
    let mut denied = tokio::net::UnixStream::connect(&sock).await.unwrap();
    denied
        .write_all(b"CONNECT evil.test:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    denied.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 403 "), "{out}");
    let mut open = tokio::net::UnixStream::connect(&sock).await.unwrap();
    open.write_all(b"CONNECT a.mock.test:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut ok = vec![0u8; super::super::server::ESTABLISHED.len()];
    open.read_exact(&mut ok).await.unwrap();
    // A tunnel waiting for its client hello (RT-NET-13) when the listener stops; the stop of a
    // tunnel whose hello passed is `server_tests::stopping_ends_checks_…`.
    assert_eq!(handle.shutdown().await.entries, 0);
    assert_eq!(
        audit.rows(),
        [
            "egress.deny host-not-allowed",
            "egress.resolve ",
            "egress.allow ",
            "egress.close session-stopped"
        ]
    );
    let mut rest = Vec::new();
    open.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
    assert!(tokio::net::UnixStream::connect(&sock).await.is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

fn scratch(tag: &str) -> crate::egress::scratch::Scratch {
    crate::egress::scratch::scratch_for_sockets("net", tag)
}
