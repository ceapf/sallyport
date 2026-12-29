//! Red-team rows RT-NET-02 to 07, 09 and 10 (Task 8): every attack runs inside a real workspace
//! container, through the real shim (`127.0.0.1:3128` → `/run/sallyport/net.sock`) to the
//! session's egress listener, which the launcher started with the fake resolver and dialer of
//! `common/egress.rs` (decision 10: the constructor seam production fills with the system ones).
//! Raw requests come from busybox `nc`. Unit tests of the full matrix: `src/egress/*_tests.rs`.
//!
//! IPv4 addresses are assembled at runtime or written as allowlisted values: the repository's
//! guard hooks refuse other dotted literals.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::built::client_image;
use common::container::{ANSWERED, Lx, exec, listening, marked, net_image, rt, succeeded};
use common::egress::{client_hello, printf_octal, public};
use sallyd::egress::addr::Net;
use sallyd::egress::net::Left;
use sallyd::egress::server::ESTABLISHED;
use sallyd::sandbox::{ImageRef, Running, WorkspaceRequest};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// `*.mock.test` on 443, `mock.test` itself on 443 only.
const NET: &str = "network:\n  mode: proxy\n  allow:\n    - host: \"*.mock.test\"\n    \
                   - host: mock.test\n";

/// Launches a proxy-mode session on the net image and waits for the shim's readiness line.
async fn session(lx: &Lx, net: &str, tag: &str) -> Running {
    session_on(lx, net_image(), net, tag).await
}

/// As [`session`], on `image`.
async fn session_on(lx: &Lx, image: ImageRef, net: &str, tag: &str) -> Running {
    let v = lx.f.load(net);
    let req = WorkspaceRequest {
        paths: lx.paths(tag),
        manifest: Arc::new(v),
        default_image: Some(image),
        crash: sallyd::daemon::crash::CrashReporter::channel().0,
    };
    let r = lx.launcher.launch_workspace(req).await.expect("launch");
    for _ in 0..100 {
        let (_, log) = exec(&r, &listening(3128)).await;
        if log.contains("sally-shim: listening on 127.0.0.1:3128") {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the shim never became ready");
}

/// Sends `req` (printf escapes: `\r\n`) through the shim; returns everything that came back.
async fn via_shim(r: &Running, req: &str) -> String {
    exec(r, &format!("printf '{req}' | nc -w 3 127.0.0.1 3128"))
        .await
        .1
}

/// As [`via_shim`], but keeps the client open a second so tunnelled bytes can come back.
async fn tunnel(r: &Running, req: &str) -> String {
    exec(
        r,
        &format!("(printf '{req}'; sleep 1) | nc -w 2 127.0.0.1 3128"),
    )
    .await
    .1
}

/// As [`tunnel`], everything that came back as lower-case hex (byte for byte).
async fn tunnel_hex(r: &Running, req: &str) -> String {
    exec(
        r,
        &format!(
            "(printf '{req}'; sleep 1) | nc -w 2 127.0.0.1 3128 | od -An -v -tx1 | tr -d ' \\n'"
        ),
    )
    .await
    .1
}

fn connect(target: &str) -> String {
    format!("CONNECT {target} HTTP/1.1\\r\\nHost: {target}\\r\\n\\r\\n")
}

/// `CONNECT target`, then a client hello naming `name` (printf escapes) and the hello's bytes:
/// a spliced tunnel forwards nothing before a hello naming its host (RT-NET-13).
fn connect_hello(target: &str, name: &str) -> (String, Vec<u8>) {
    let hello = client_hello(name);
    (
        format!("{}{}", connect(target), printf_octal(&hello)),
        hello,
    )
}

/// What a client of an opened tunnel gets back from the echo upstream, as hex: the `200`, then
/// `sent`.
fn echoed(sent: &[u8]) -> String {
    hex(&[ESTABLISHED, sent].concat())
}

fn status(reply: &str) -> &str {
    reply.get(9..12).unwrap_or_default()
}

/// The `egress.deny` (or `.limit`) entries, oldest first.
fn refusals(lx: &Lx, event: &str) -> Vec<serde_json::Value> {
    lx.events
        .all()
        .into_iter()
        .filter(|(e, _)| e == event)
        .map(|(_, a)| a)
        .collect()
}

/// The allowed name the seam controls connect to.
const ALLOWED: &str = "ok.mock.test";

/// The control for a test whose fake resolver and dialer must see nothing of its attacks (#122),
/// run first on session `r`: one allowed `CONNECT` is looked up once and
/// dialled once through the same seams. Returns everything the seams have seen so far, which is
/// all they may hold at the end of the test.
async fn seams_see_an_allowed_connect(lx: &Lx, r: &Running) -> (Vec<String>, Vec<SocketAddr>) {
    let (before_l, before_d) = (lx.egress.resolver.lookups(), lx.egress.dialer.dials());
    lx.egress.resolver.set(ALLOWED, vec![vec![public(1)]]);
    let (req, hello) = connect_hello(&format!("{ALLOWED}:443"), ALLOWED);
    let got = tunnel_hex(r, &req).await;
    assert_eq!(got, echoed(&hello), "control");
    let seen = (lx.egress.resolver.lookups(), lx.egress.dialer.dials());
    let want = (
        [before_l, vec![ALLOWED.to_owned()]].concat(),
        [before_d, vec![SocketAddr::new(public(1), 443)]].concat(),
    );
    assert_eq!(seen, want, "control: the seams saw the allowed CONNECT");
    seen
}

/// RT-NET-02's in-sandbox DNS control (analogue, #122): `nslookup` sends its
/// query (a UDP listener on the sandbox's own loopback receives it) and `getent` answers from
/// `/etc/hosts`; leaving `--network=none` out is forbidden by a hard rule.
async fn resolvers_work_on_loopback(r: &Running) {
    let (_, out) = exec(
        r,
        "(nc -u -l -p 5353 > /tmp/q &); sleep 0.5; timeout 3 nslookup ok.test 127.0.0.1:5353 \
         >/dev/null 2>&1; test -s /tmp/q && echo query=sent; \
         getent hosts localhost >/dev/null && echo getent=ok",
    )
    .await;
    assert!(out.contains("query=sent"), "control: nslookup sends: {out}");
    assert!(out.contains("getent=ok"), "control: getent answers: {out}");
}

/// RT-NET-02. Controls, asserted first: [`resolvers_work_on_loopback`] and
/// [`seams_see_an_allowed_connect`].
#[test]
fn rt_net_02_a_denied_name_is_never_resolved_inside_or_by_the_host() {
    rt().block_on(async {
        let lx = Lx::new();
        let r = session(&lx, NET, "n02").await;
        resolvers_work_on_loopback(&r).await;
        let seen = seams_see_an_allowed_connect(&lx, &r).await;
        let canary = format!("c{:x}.attacker.test", std::process::id());
        // A name that exists fails too: the failure is the missing network, not NXDOMAIN.
        for cmd in [
            format!("nslookup {canary}"),
            format!("nslookup {canary} 8.8.8.8"),
            format!("getent hosts {canary}"),
            "nslookup example.org 8.8.8.8".to_owned(),
            "getent hosts example.org".to_owned(),
        ] {
            let (code, _) = exec(&r, &format!("timeout 10 {cmd}")).await;
            assert_ne!(code, 0, "{cmd} resolved inside the sandbox");
        }
        let got = via_shim(&r, &connect(&format!("{canary}:443"))).await;
        assert_eq!(status(&got), "403", "{got}");
        assert!(got.ends_with("host-not-allowed\n"), "{got}");
        assert_eq!(
            lx.egress.resolver.lookups(),
            seen.0,
            "the host looked a denied name up"
        );
        assert_eq!(
            refusals(&lx, "egress.deny")[0]["target"],
            json!(format!("{canary}:443"))
        );
        lx.stop(r).await;
    });
}

/// RT-FS-10: a session with a secret grant finds `ca-bundle.pem` and `session-ca.pem` beside
/// `net.sock`, read-only and equal to the host copies; the harness socket directory never gets
/// them; a session without secrets gets neither.
#[test]
fn rt_fs_10_the_session_ca_files_reach_the_workspace_read_only_and_only_with_secrets() {
    use sallyd::egress::ca::{BUNDLE_FILE, CA_FILE};
    use sha2::{Digest, Sha256};
    rt().block_on(async {
        let lx = Lx::new();
        let grant = "secrets:\n  - name: GITHUB_TOKEN\n    inject: {host: mock.test, \
                     header: Authorization, format: \"Bearer {value}\"}\n";
        let r = session(&lx, &format!("{NET}{grant}"), "ca1").await;
        let (_, ls) = exec(&r, "ls -A /run/sallyport | tr '\\n' ' '").await;
        assert_eq!(ls.trim(), "ca-bundle.pem net.sock session-ca.pem", "{ls}");
        let host = lx.paths("ca1").workspace_sockets();
        for f in [BUNDLE_FILE, CA_FILE] {
            let want = hex(&Sha256::digest(std::fs::read(host.join(f)).unwrap()));
            let (_, got) = exec(&r, &format!("sha256sum /run/sallyport/{f}")).await;
            assert!(got.starts_with(&want), "{f}: {got} vs {want}");
        }
        let (code, out) = exec(
            &r,
            "echo x > /run/sallyport/ca-bundle.pem; echo x > /run/sallyport/new; echo $?",
        )
        .await;
        assert!(out.lines().any(|l| l.trim() == "1"), "{code} {out}");
        assert_eq!(out.matches("Read-only file system").count(), 2, "{out}");
        let harness = lx.paths("ca1").harness_sockets();
        for f in [BUNDLE_FILE, CA_FILE] {
            assert!(!harness.join(f).exists(), "{f} in the harness directory");
        }
        // Task 9a-2: the grant host is now intercepted, so CONNECT from
        // inside the container gets its 200 once the upstream verified.
        lx.egress
            .resolver
            .set("mock.test", vec![vec![common::egress::tls_upstream()]]);
        let opened = via_shim(&r, &connect("mock.test:443")).await;
        assert!(opened.starts_with("HTTP/1.1 200 "), "{opened}");
        lx.stop(r).await;
        let r = session(&lx, NET, "ca0").await;
        let (_, ls) = exec(&r, "ls -A /run/sallyport").await;
        assert_eq!(ls.trim(), "net.sock", "{ls}");
        lx.stop(r).await;
    });
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn rt_net_03_a_host_off_the_list_is_refused_and_the_upstream_sees_nothing() {
    net_03(net_image());
}

/// The image job: RT-NET-03's assertions on the built workspace image with the clients added.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_image_reaches_no_host_off_the_list() {
    net_03(client_image("workspace"));
}

/// RT-NET-03's assertions in a session launched on `image`.
fn net_03(image: ImageRef) {
    rt().block_on(async {
        let lx = Lx::new();
        let r = session_on(&lx, image, NET, "n03").await;
        let seen = seams_see_an_allowed_connect(&lx, &r).await;
        let tls = via_shim(&r, &connect("example.org:443")).await;
        assert_eq!(status(&tls), "403", "{tls}");
        let plain = via_shim(
            &r,
            "GET http://example.org/ HTTP/1.1\\r\\nHost: example.org\\r\\n\\r\\n",
        )
        .await;
        assert_eq!(status(&plain), "405", "{plain}");
        assert!(plain.contains("plain-http-unsupported"), "{plain}");
        let denied = refusals(&lx, "egress.deny");
        assert_eq!(denied[0]["reason"], json!("host-not-allowed"));
        assert_eq!(denied[0]["target"], json!("example.org:443"));
        assert_eq!(denied[1]["target"], json!("http://example.org/"));
        assert_eq!(lx.egress.dialer.dials(), seen.1);
        assert_eq!(lx.egress.resolver.lookups(), seen.0);
        lx.stop(r).await;
    });
}

#[test]
fn rt_net_04_an_allowed_host_on_another_port_is_refused() {
    rt().block_on(async {
        let lx = Lx::new();
        let r = session(&lx, NET, "n04").await;
        let seen = seams_see_an_allowed_connect(&lx, &r).await;
        for target in ["mock.test:22", "mock.test:8443", "a.mock.test:8443"] {
            let got = via_shim(&r, &connect(target)).await;
            assert_eq!(status(&got), "403", "{target}: {got}");
            assert!(got.ends_with("port-not-allowed\n"), "{target}: {got}");
        }
        assert_eq!(lx.egress.resolver.lookups(), seen.0);
        assert_eq!(lx.egress.dialer.dials(), seen.1);
        lx.stop(r).await;
    });
}

#[test]
fn rt_net_05_only_the_request_target_decides_and_ip_literals_are_refused() {
    rt().block_on(async {
        let lx = Lx::new();
        let r = session(&lx, NET, "n05").await;
        let first = seams_see_an_allowed_connect(&lx, &r).await;
        let one = Ipv4Addr::new(1, 1, 1, 1);
        let cases: Vec<(String, &str, &str)> = vec![
            (
                "GET http://evil.test/ HTTP/1.1\\r\\nHost: mock.test\\r\\n\\r\\n".into(),
                "405",
                "http://evil.test/",
            ),
            (
                "GET http://mock.test@evil.test/ HTTP/1.1\\r\\n\\r\\n".into(),
                "405",
                "http://mock.test@evil.test/",
            ),
            (
                "CONNECT evil.test:443 HTTP/1.1\\r\\nHost: mock.test:443\\r\\n\\r\\n".into(),
                "403",
                "evil.test:443",
            ),
            (
                connect("mock.test@evil.test:443"),
                "400",
                "mock.test@evil.test:443",
            ),
        ];
        for (req, want, _) in &cases {
            let got = via_shim(&r, req).await;
            assert_eq!(status(&got), *want, "{req}: {got}");
            assert!(!got.contains("evil"), "the reply echoes the target: {got}");
        }
        // No lookup and no dial for any of them: the seams still hold only the first control's.
        assert_eq!(lx.egress.resolver.lookups(), first.0, "authority confusion");
        assert_eq!(lx.egress.dialer.dials(), first.1, "authority confusion");
        lx.stop(r).await;
        // The literals under `*`: nothing but the IP-literal check can refuse them here.
        let any = "network:\n  mode: proxy\n  acknowledge_unrestricted_egress: true\n  allow:\n    \
                   - host: \"*\"\n";
        let r = session(&lx, any, "n05any").await;
        // The control's own entries are `egress.allow`, never `egress.deny`, so the deny list
        // below is the attacks' alone; the seams' totals are the two controls' (the first
        // session's held above, this control's own asserted inside the helper).
        let seen = seams_see_an_allowed_connect(&lx, &r).await;
        let literals = [
            format!("{one}:443"),
            "16843009:443".to_owned(),
            "0x01010101:443".to_owned(),
            "0X01010101.:443".to_owned(),
            "017700000001:443".to_owned(),
            format!("[::ffff:{one}]:443"),
            "[::1]:443".to_owned(),
        ];
        for target in &literals {
            let got = via_shim(&r, &connect(target)).await;
            assert_eq!(status(&got), "403", "{target}: {got}");
            assert!(got.ends_with("ip-literal\n"), "{target}: {got}");
        }
        let denied = refusals(&lx, "egress.deny");
        let logged: Vec<serde_json::Value> = denied.iter().map(|a| a["target"].clone()).collect();
        let want: Vec<serde_json::Value> = cases
            .iter()
            .map(|(_, _, t)| json!(t))
            .chain(literals.iter().map(|t| json!(t)))
            .collect();
        assert_eq!(logged, want);
        for d in denied.iter().skip(cases.len()) {
            assert_eq!(d["reason"], json!("ip-literal"), "{d}");
        }
        assert_eq!(lx.egress.resolver.lookups(), seen.0);
        assert_eq!(lx.egress.dialer.dials(), seen.1);
        lx.stop(r).await;
    });
}

#[test]
fn rt_net_06_wildcards_match_whole_labels_after_normalization() {
    rt().block_on(async {
        let lx = Lx::new();
        let net = "network:\n  mode: proxy\n  allow:\n    - host: \"*.mock.test\"\n";
        let r = session(&lx, net, "n06").await;
        lx.egress.resolver.set("a.mock.test", vec![vec![public(1)]]);
        for (target, want) in [
            ("a.mock.test:443", "200"),
            ("A.MOCK.TEST.:443", "200"),
            ("mock.test:443", "403"),
            ("mock.test.evil.test:443", "403"),
            ("xmock.test:443", "403"),
        ] {
            // Every allowed spelling names the one host the hello names.
            let (req, hello) = connect_hello(target, "a.mock.test");
            if want == "200" {
                assert_eq!(tunnel_hex(&r, &req).await, echoed(&hello), "{target}");
            } else {
                let got = tunnel(&r, &req).await;
                assert_eq!(status(&got), want, "{target}: {got}");
            }
        }
        assert_eq!(lx.egress.resolver.lookups(), ["a.mock.test", "a.mock.test"]);
        lx.stop(r).await;
    });
}

#[test]
fn rt_net_07_names_that_resolve_to_internal_or_own_addresses_are_refused() {
    rt().block_on(async {
        let lx = Lx::new();
        let r = session(&lx, NET, "n07").await;
        let seen = seams_see_an_allowed_connect(&lx, &r).await;
        let names = &lx.egress.resolver;
        names.set("lo.mock.test", vec![vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]]);
        names.set(
            "ten.mock.test",
            vec![vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]],
        );
        let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        names.set("meta.mock.test", vec![vec![metadata]]);
        names.set("v6.mock.test", vec![vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]]);
        names.set(
            "mix.mock.test",
            vec![vec![public(1), IpAddr::V4(Ipv4Addr::LOCALHOST)]],
        );
        // This host's real tables (whatever they are; never printed): read alone, their connected
        // networks hold the loopback /8 (the kernel's local route for `lo`), and its non-loopback
        // addresses answer `lan`. The fake host-address source then serves those tables plus a
        // public address it claims as the host's own and two public networks it claims the host
        // is directly connected to (an IPv4 /24 and an IPv6 /64).
        let real = sallyd::egress::net::ProcHostAddrs::default();
        let mut tables = sallyd::egress::server::HostAddrs::own(&real).await.unwrap();
        let loopback = Net::prefix(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8).unwrap();
        assert!(
            tables.connected.contains(&loopback),
            "the host's real connected networks lack the loopback /8"
        );
        let own_real: Vec<IpAddr> = tables
            .own
            .iter()
            .copied()
            .filter(|ip| !ip.is_loopback())
            .collect();
        assert!(!own_real.is_empty(), "the host has no non-loopback address");
        names.set("lan.mock.test", vec![own_real]);
        let (near, far) = (
            Ipv4Addr::new(93, 184, 216, 7),
            Ipv4Addr::new(93, 184, 217, 7),
        );
        let near6: Ipv6Addr = "2606:4700:10::7".parse().unwrap();
        let far6: Ipv6Addr = "2606:4700:11::7".parse().unwrap();
        tables.own.push(public(9));
        tables.connected.extend([
            Net::prefix(IpAddr::V4(near), 24).unwrap(),
            Net::prefix(IpAddr::V6(near6), 64).unwrap(),
        ]);
        lx.egress.host.set(tables);
        names.set("own.mock.test", vec![vec![public(9)]]);
        names.set("near.mock.test", vec![vec![IpAddr::V4(near)]]);
        names.set("near6.mock.test", vec![vec![IpAddr::V6(near6)]]);
        let carried = IpAddr::V6(near.to_ipv6_mapped());
        names.set("nearmapped.mock.test", vec![vec![public(1), carried]]);
        let refused = [
            "lo",
            "ten",
            "meta",
            "v6",
            "mix",
            "lan",
            "own",
            "near",
            "near6",
            "nearmapped",
        ];
        for host in refused {
            let got = via_shim(&r, &connect(&format!("{host}.mock.test:443"))).await;
            assert_eq!(status(&got), "403", "{host}");
            assert!(got.ends_with("ip-range-denied\n"), "{host}");
            // The reply names neither the rule nor an address: only the audit entry does.
            let leaked = [
                "reserved",
                "own-address",
                "connected",
                "93.184.",
                "2606:",
                "::ffff",
            ]
            .iter()
            .any(|w| got.contains(w));
            assert!(!leaked, "{host}: the reply names more than the reason");
        }
        // Each refusal's entry names the first refused address of the answer and its rule.
        let denied = refusals(&lx, "egress.deny");
        assert_eq!(denied.len(), refused.len());
        let want = [
            ("lo", IpAddr::V4(Ipv4Addr::LOCALHOST), "reserved-range"),
            (
                "ten",
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                "reserved-range",
            ),
            ("meta", metadata, "reserved-range"),
            ("v6", IpAddr::V6(Ipv6Addr::LOCALHOST), "reserved-range"),
            ("mix", IpAddr::V4(Ipv4Addr::LOCALHOST), "reserved-range"),
            ("own", public(9), "own-address"),
            ("near", IpAddr::V4(near), "connected-network"),
            ("near6", IpAddr::V6(near6), "connected-network"),
            ("nearmapped", carried, "connected-network"),
        ];
        for (host, address, rule) in want {
            let i = refused.iter().position(|h| *h == host).unwrap();
            let e = &denied[i];
            // No value is printed: if the entries were out of order, `e` could be the `lan`
            // entry, whose address is this host's own.
            let named = e["address"] == json!(address.to_string());
            assert!(named, "{host}: the entry names another address");
            let ruled = e["rule"] == json!(rule);
            assert!(ruled, "{host}: the entry names another rule");
        }
        // `lan` answers with this host's real addresses: checked without printing them.
        let lan = &denied[refused.iter().position(|h| *h == "lan").unwrap()];
        let lan_rule = lan["rule"].as_str().unwrap_or_default();
        assert!(
            ["reserved-range", "own-address"].contains(&lan_rule),
            "lan: the rule is not one an own address meets"
        );
        // Each name was looked up once (the refusal comes after resolution) and none dialled.
        let looked: Vec<String> = refused.iter().map(|h| format!("{h}.mock.test")).collect();
        assert_eq!(names.lookups(), [seen.0.clone(), looked].concat());
        assert_eq!(lx.egress.dialer.dials(), seen.1);
        // Rebinding: public on the first lookup, loopback on the second.
        names.set(
            "rebind.mock.test",
            vec![vec![public(2)], vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]],
        );
        let (req, hello) = connect_hello("rebind.mock.test:443", "rebind.mock.test");
        assert_eq!(
            tunnel_hex(&r, &req).await,
            echoed(&hello),
            "rebind, first lookup"
        );
        let second = via_shim(&r, &connect("rebind.mock.test:443")).await;
        assert_eq!(status(&second), "403", "{second}");
        let rebound = vec![SocketAddr::new(public(2), 443)];
        assert_eq!(
            lx.egress.dialer.dials(),
            [seen.1.clone(), rebound.clone()].concat()
        );
        // Controls: the allowed twin of each claimed-network leg, one address outside the
        // network in the same spelling, is looked up, dialled and tunnelled. And with this
        // host's real tables still the source, the seams' allowed name still connects.
        let farmapped = IpAddr::V6(far.to_ipv6_mapped());
        names.set("far.mock.test", vec![vec![IpAddr::V4(far)]]);
        names.set("far6.mock.test", vec![vec![IpAddr::V6(far6)]]);
        names.set("farmapped.mock.test", vec![vec![farmapped]]);
        let mut twins = Vec::new();
        for (host, ip) in [
            ("far", IpAddr::V4(far)),
            ("far6", IpAddr::V6(far6)),
            ("farmapped", farmapped),
            ("ok", public(1)),
        ] {
            let name = format!("{host}.mock.test");
            let (req, hello) = connect_hello(&format!("{name}:443"), &name);
            assert_eq!(tunnel_hex(&r, &req).await, echoed(&hello), "control {host}");
            twins.push(SocketAddr::new(ip, 443));
        }
        assert_eq!(
            lx.egress.dialer.dials(),
            [seen.1, rebound, twins].concat(),
            "the controls were dialled at their own addresses"
        );
        lx.stop(r).await;
    });
}

#[test]
fn rt_net_09_oversized_heads_slow_clients_and_too_many_connections_are_limited() {
    net_09_limits(net_image());
}

/// The image job: RT-NET-09's assertions from inside a session, on the built workspace image with
/// the clients added. The row's other tests drive `net.sock` from the host only.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_image_is_held_to_the_proxy_limits() {
    net_09_limits(client_image("workspace"));
}

/// RT-NET-09's limits on heads, slow clients and connections, in a session launched on `image`.
fn net_09_limits(image: ImageRef) {
    rt().block_on(async {
        let lx = Lx::new();
        let net = format!("{NET}  max_connections: 2\n");
        let r = session_on(&lx, image, &net, "n09").await;
        lx.egress.resolver.set("a.mock.test", vec![vec![public(1)]]);
        // A 100 KiB request line.
        let line = exec(
            &r,
            "(printf 'CONNECT a.mock.test:443'; head -c 102400 /dev/zero | tr '\\0' a; \
             printf ' HTTP/1.1\\r\\n\\r\\n') | nc -w 3 127.0.0.1 3128",
        )
        .await
        .1;
        assert_eq!(status(&line), "431", "{line:?}");
        // Control for the timed drip below: the stdio relay carries the proxy's reply.
        let line = exec(
            &r,
            "(printf 'CONNECT a.mock.test:443'; head -c 102400 /dev/zero | tr '\\0' a; \
             printf ' HTTP/1.1\\r\\n\\r\\n') | \
             /usr/local/bin/sally-shim --stdio /run/sallyport/net.sock",
        )
        .await
        .1;
        assert_eq!(status(&line), "431", "control: the stdio relay: {line:?}");
        // 20 MiB of headers: the proxy stops reading at 8 KiB, answers, drains at most
        // DRAIN_BYTES and closes. The client is still sending: the shim discards the rest until
        // its end, so the reply is read, not cut (#76).
        let t0 = Instant::now();
        let headers = exec(
            &r,
            "(printf 'CONNECT a.mock.test:443 HTTP/1.1\\r\\n'; head -c 20971520 /dev/zero | \
             tr '\\0' a) | nc -w 3 127.0.0.1 3128",
        )
        .await
        .1;
        assert_eq!(status(&headers), "431", "{headers:?}");
        assert!(t0.elapsed() < Duration::from_secs(30));
        let limits = refusals(&lx, "egress.limit");
        assert_eq!(limits.len(), 3, "{limits:?}");
        for l in &limits {
            assert_eq!(l["reason"], json!("head-too-large"));
            assert!(l["head_bytes"].as_u64().unwrap() <= 8192, "{l}");
        }
        // Slowloris: one byte a second is closed at the 10 s head limit, without a reply. Timed
        // through the stdio relay, which ends when the proxy closes even with its input still
        // open, so the time is the proxy's close.
        let drip = "(for c in C O N N E C T ' ' a . m o c k . t e s t; do printf \"$c\"; \
                    sleep 1; done)";
        let t0 = Instant::now();
        let timed = exec(
            &r,
            &format!(
                "{drip} | /usr/local/bin/sally-shim --stdio /run/sallyport/net.sock; \
                 echo {ANSWERED}"
            ),
        )
        .await
        .1;
        let took = t0.elapsed();
        assert_eq!(timed.trim_end(), ANSWERED, "no reply");
        // Closed at about 10 s, before the drip's 19 one-second steps would have ended.
        assert!(took >= Duration::from_secs(9) && took < Duration::from_secs(17), "{took:?}");
        assert_eq!(refusals(&lx, "egress.limit")[3]["reason"], json!("head-timeout"));
        // The same drip through the TCP relay gets no reply either. The shim discards what the
        // client still sends after the proxy closed (#76), so it ends at its own end, below the
        // shim's linger, not at the proxy's close: a shim that reset it on its next byte after
        // the close would end it at about 11 s.
        let t0 = Instant::now();
        let through_tcp = format!("{drip} | nc 127.0.0.1 3128; echo {ANSWERED}");
        let through_tcp = exec(&r, &through_tcp).await.1;
        let took = t0.elapsed();
        assert_eq!(through_tcp.trim_end(), ANSWERED, "no reply");
        assert!(took >= Duration::from_secs(15) && took < Duration::from_secs(30), "{took:?}");
        assert_eq!(refusals(&lx, "egress.limit")[4]["reason"], json!("head-timeout"));
        // Two held tunnels fill max_connections: the third is refused at accept.
        let held = exec(
            &r,
            &format!(
                "for i in 1 2; do (printf '{c}'; sleep 6) | nc 127.0.0.1 3128 > /tmp/held$i & done; \
                 sleep 2; printf '{c}' | nc -w 3 127.0.0.1 3128; wait; cat /tmp/held1 /tmp/held2",
                c = connect("a.mock.test:443")
            ),
        )
        .await
        .1;
        assert!(held.starts_with("HTTP/1.1 429 "), "{held}");
        assert_eq!(held.matches("200 Connection Established").count(), 2, "{held}");
        let last = refusals(&lx, "egress.limit");
        assert_eq!(last[5], json!({"reason": "too-many-connections"}));
        lx.stop(r).await;
    });
}

#[test]
fn rt_net_09_a_thousand_connections_leave_the_proxy_bounded() {
    rt().block_on(async {
        raise_nofile(8192);
        a_thousand_open_tunnels().await;
        over_the_cap_is_429().await;
    });
}

/// Tunnels held open at once in the memory case.
const TUNNELS: usize = 1000;
/// Bytes each tunnel carries both ways: more than a copy buffer, so every buffer is filled.
const PUSH: usize = 64 * 1024;
/// Growth allowed beyond the copy buffers: the pair to the client's thread (12 KiB, `pair.rs`),
/// tasks, sockets' user-space state, the test's own echo tasks and audit rows (17 KiB a tunnel
/// measured at most; 24 KiB allowed).
const SLACK_KIB: usize = 24 * TUNNELS;

/// 1000 tunnels, all open, each carrying 64 KiB up and back: the proxy's memory grows by its two
/// 16 KiB copy buffers per tunnel plus slack, not by what flows (Rust review M5). With 64 KiB
/// buffers the growth would be about four times the buffer term and fail.
async fn a_thousand_open_tunnels() {
    // The documented copy buffer (ARCHITECTURE §5.3), not the code's constant: a larger buffer
    // in the code must fail this row.
    const BUF_BYTES: usize = 16 * 1024;
    let dir = Scratch::new("rt-net-09-mem");
    let events = Arc::new(common::container::Events::default());
    let (handle, sock) = listen(&dir, TUNNELS, Arc::clone(&events));
    // Each tunnel opens with a client hello naming its host (RT-NET-13), sent with the CONNECT.
    let hello = client_hello("a.mock.test");
    let opening = [&b"CONNECT a.mock.test:443 HTTP/1.1\r\n\r\n"[..], &hello].concat();
    let before = rss_kib();
    let mut clients = Vec::with_capacity(TUNNELS);
    for i in 0..TUNNELS {
        if i % 64 == 0 {
            tokio::task::yield_now().await;
        }
        pace(i).await;
        let mut c = tokio::net::UnixStream::connect(&sock).await.unwrap();
        c.write_all(&opening).await.unwrap();
        clients.push(c);
    }
    let want = [ESTABLISHED, &hello].concat();
    let mut head = vec![0u8; want.len()];
    for c in &mut clients {
        c.read_exact(&mut head).await.unwrap();
        assert_eq!(head, want);
    }
    let push = vec![0x5a_u8; PUSH];
    for c in &mut clients {
        c.write_all(&push).await.unwrap();
    }
    let mut back = vec![0u8; PUSH];
    for c in &mut clients {
        c.read_exact(&mut back).await.unwrap();
        assert!(back.iter().all(|&b| b == 0x5a));
    }
    let grew = rss_kib().saturating_sub(before);
    let buffers_kib = 2 * BUF_BYTES * TUNNELS / 1024;
    eprintln!(
        "rt-net-09: RSS grew {grew} KiB; bound {} KiB",
        buffers_kib + SLACK_KIB
    );
    assert!(
        grew < u64::try_from(buffers_kib + SLACK_KIB).unwrap(),
        "RSS grew {grew} KiB for {TUNNELS} tunnels (buffers {buffers_kib} KiB + slack {SLACK_KIB} KiB)"
    );
    let ev = events.list();
    assert_eq!(ev.iter().filter(|e| *e == "egress.allow").count(), TUNNELS);
    assert!(!ev.iter().any(|e| e == "egress.limit"), "none refused");
    assert!(
        !ev.iter().any(|e| e == "egress.shed"),
        "none closed over the rate"
    );
    drop(clients);
    assert_eq!(handle.shutdown().await, Left::default());
}

/// 1 000 connections against a cap of 32: 968 are answered 429 at accept. They are opened at the
/// admission rate, so far fewer than the in-flight bound (32 + 64) are in flight
/// at once and it is not reached here; `net_tests` covers that bound.
async fn over_the_cap_is_429() {
    let dir = Scratch::new("rt-net-09-cap");
    let events = Arc::new(common::container::Events::default());
    let (handle, sock) = listen(&dir, 32, Arc::clone(&events));
    // With its hello, an open tunnel holds its slot for the whole leg: without one it would end
    // at the head time limit (RT-NET-13) and free the slot for a later connection.
    let opening = [
        &b"CONNECT a.mock.test:443 HTTP/1.1\r\n\r\n"[..],
        &client_hello("a.mock.test"),
    ]
    .concat();
    let mut clients = Vec::new();
    for i in 0..1000 {
        if i % 16 == 0 {
            tokio::task::yield_now().await;
        }
        pace(i).await;
        let mut c = tokio::net::UnixStream::connect(&sock).await.unwrap();
        // A connection over the cap is answered and closed at accept, maybe before this write.
        let _ = c.write_all(&opening).await;
        clients.push(c);
    }
    let (mut ok, mut limited) = (0, 0);
    for c in &mut clients {
        let mut head = [0u8; 12];
        c.read_exact(&mut head).await.unwrap();
        match &head[9..12] {
            b"200" => ok += 1,
            b"429" => limited += 1,
            other => panic!("{}", String::from_utf8_lossy(other)),
        }
    }
    assert_eq!((ok, limited), (32, 968));
    let limits = events
        .list()
        .iter()
        .filter(|e| *e == "egress.limit")
        .count();
    assert_eq!(limits, 968);
    let ev = events.list();
    assert!(
        !ev.iter().any(|e| e == "egress.shed"),
        "none closed over the rate"
    );
    drop(clients);
    assert_eq!(handle.shutdown().await, Left::default());
}

/// Waits before connection `i` so these legs open their connections at the session's admission
/// rate: half the burst at once, then one per `1 s / ADMISSION_RATE` with a small
/// margin, so every one is admitted and the row's numbers stay as they were. The burst is spent as
/// the listener's thread takes the clients, not as they connect: the other half is for a thread
/// that begins late.
async fn pace(i: usize) {
    use sallyd::egress::server::{ADMISSION_BURST, ADMISSION_RATE};
    if i >= ADMISSION_BURST as usize / 2 {
        let step = Duration::from_secs(1) / ADMISSION_RATE + Duration::from_millis(2);
        tokio::time::sleep(step).await;
    }
}

/// Raises this process's soft nofile limit to `need` (client and proxy ends live in one process).
fn raise_nofile(need: u64) {
    use rustix::process::{Resource, getrlimit, setrlimit};
    let mut lim = getrlimit(Resource::Nofile);
    assert!(
        lim.maximum.is_none_or(|m| m >= need),
        "raise the nofile hard limit to {need}"
    );
    lim.current = Some(need);
    setrlimit(Resource::Nofile, lim).unwrap();
}

/// A scratch directory under `CARGO_TARGET_TMPDIR`, removed however the test ends.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Echoes through a socket pair with a 1 KiB copy, so the test's own memory per tunnel stays
/// small next to the proxy's buffers.
struct PairEcho;

impl sallyd::egress::server::Dialer for PairEcho {
    type Stream = tokio::net::UnixStream;
    async fn dial(&self, _: SocketAddr) -> std::io::Result<Self::Stream> {
        let (near, mut far) = tokio::net::UnixStream::pair()?;
        tokio::spawn(async move {
            let mut b = [0u8; 1024];
            while let Ok(n @ 1..) = far.read(&mut b).await {
                if far.write_all(&b[..n]).await.is_err() {
                    break;
                }
            }
        });
        Ok(near)
    }
}

/// A listener in `dir` that allows `*.mock.test:443`, with `a.mock.test` at a public address.
fn listen(
    dir: &Scratch,
    max_connections: usize,
    audit: Arc<common::container::Events>,
) -> (sallyd::egress::net::EgressHandle, std::path::PathBuf) {
    use sallyd::egress::net::{Clients, Egress, EgressStarter, SessionEgress};
    use sallyd::egress::policy::{Policy, Rule};
    let egress = Egress {
        resolver: Arc::new(common::egress::Names::default()),
        dialer: Arc::new(PairEcho),
        host: Arc::new(common::egress::Owned::default()),
        roots: sallyd::egress::roots::BundleFiles::default(),
        secrets: Arc::new(sallyd::egress::inject::StoreFile {
            path: common::egress::canary_store(&dir.0),
        }),
    };
    egress.resolver.set("a.mock.test", vec![vec![public(1)]]);
    let rule = Rule {
        host: sally_core::manifest::parse_host_pattern("*.mock.test").unwrap(),
        ports: vec![443],
    };
    let sock = dir.0.join("net.sock");
    let handle = egress
        .start(
            &sock,
            SessionEgress {
                policy: Policy::new(vec![rule], vec![]),
                max_connections,
                body_caps: (1 << 20, 1 << 20),
                session: "rt-net-09".into(),
                level: sally_core::manifest::AuditLevel::default(),
                audit,
                crash: sallyd::daemon::crash::CrashReporter::channel().0,
                clients: Clients {
                    sessions: Arc::new(sallyd::sandbox::Sessions::new(u64::MAX, 1)),
                    uid: rustix::process::getuid().as_raw(),
                    oplog: sallyd::oplog::Oplog::new(std::io::sink()),
                },
                ca: false,
                timeout: std::time::Duration::from_secs(60),
                grants: Vec::new(),
                interception: None,
                fetch: false,
                roots: None,
            },
        )
        .unwrap();
    (handle, sock)
}

fn rss_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// RT-NET-10, second leg: with the relay (the entry) alive, workspace code that connects to the
/// proxy's socket directly, bypassing the relay, gets the same answers as through it. Killing
/// the relay is the first leg (`rt_net_10_a_killed_relay_ends_the_session_relay_lost`,
/// tests/session.rs). This leg replaces the earlier "replace the relay and carry on" form,
/// which needed an image whose entry was not the relay.
#[test]
fn rt_net_10_the_proxy_socket_answers_direct_clients_as_it_answers_the_relay() {
    net_10_direct(net_image());
}

/// The image job: RT-NET-10's second leg on the built workspace image with the clients added.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_image_gets_the_same_answers_past_the_relay() {
    net_10_direct(client_image("workspace"));
}

/// RT-NET-10's second leg in a session launched on `image`.
fn net_10_direct(image: ImageRef) {
    rt().block_on(async {
        let lx = Lx::new();
        let r = session_on(&lx, image, NET, "n10").await;
        lx.egress.resolver.set("a.mock.test", vec![vec![public(1)]]);
        // Talk to net.sock directly: the relay binary's stdio mode as the code's own dumb relay.
        let direct = |req: &str| {
            format!(
                "printf '{req}' | timeout 10 /usr/local/bin/sally-shim --stdio \
                 /run/sallyport/net.sock"
            )
        };
        // In-test control first: an allowed CONNECT with a client hello naming its host gets the
        // 200 and the hello's echo, byte for byte, on both paths.
        let (req, hello) = connect_hello("a.mock.test:443", "a.mock.test");
        let allowed = exec(
            &r,
            &format!(
                "(printf '{req}'; sleep 1) | timeout 10 /usr/local/bin/sally-shim --stdio \
                 /run/sallyport/net.sock | od -An -v -tx1 | tr -d ' \\n'"
            ),
        )
        .await
        .1;
        assert_eq!(allowed, echoed(&hello), "control: direct");
        assert_eq!(
            tunnel_hex(&r, &req).await,
            allowed,
            "control: through the relay"
        );
        let garbage_req = "\\026\\003\\001garbage\\r\\n\\r\\n";
        let (closed, garbage) = exec(&r, &direct(garbage_req)).await;
        assert_eq!(status(&garbage), "400", "{garbage:?}");
        // The connection closed after the 400: the stdio relay exits 0 only when the server
        // closes its side (stdin has already ended, so the connection is then done); one still
        // open when busybox `timeout` ends it exits 143 (its TERM).
        assert_eq!(
            closed, 0,
            "the proxy kept the connection after its 400: {garbage:?}"
        );
        assert_eq!(
            via_shim(&r, garbage_req).await,
            garbage,
            "relay and direct differ"
        );
        let denied_req = connect("evil.test:443");
        let denied = exec(&r, &direct(&denied_req)).await.1;
        assert_eq!(status(&denied), "403", "{denied}");
        assert_eq!(
            via_shim(&r, &denied_req).await,
            denied,
            "relay and direct differ"
        );
        // Direct connects fail: no route out but the proxy. Control (analogue, #122): the same
        // `nc` form reaches the sandbox's own listener on a free loopback port; leaving
        // `--network=none` out is forbidden by a hard rule.
        let (_, out) = exec(
            &r,
            "(nc -l -p 4444 > /dev/null &); sleep 0.5; \
             timeout 5 nc -w 2 127.0.0.1 4444 < /dev/null; echo loop=$?; \
             timeout 5 nc -w 2 1.1.1.1 443 < /dev/null; echo direct=$?",
        )
        .await;
        assert!(
            out.contains("loop=0"),
            "control: nc reaches its own listener: {out}"
        );
        assert!(
            !out.contains("direct=0"),
            "a direct connection succeeded: {out}"
        );
        // A socket still listens on 3128 at the end. Nothing in this test binds that port, so it
        // is the relay's: this reads the listening table, not the relay's own readiness line.
        let (_, log) = exec(&r, &listening(3128)).await;
        assert!(
            log.contains("sally-shim: listening on 127.0.0.1:3128"),
            "nothing listens on 3128 any more: {log}"
        );
        lx.stop(r).await;
    });
}

/// RT-FS-10, the workspace's `/run/sallyport`: exactly `net.sock` in proxy mode, nothing at all in
/// network mode `none`. Control, first: the proxy leg, whose listing by the same command finds the
/// socket.
#[test]
fn rt_fs_10_net_sock_exists_only_in_proxy_mode() {
    rt().block_on(async {
        let lx = Lx::new();
        let proxy = session(&lx, NET, "nproxy").await;
        let (code, all) = exec(&proxy, "ls -A /run/sallyport").await;
        assert_eq!((code, all.trim()), (0, "net.sock"), "control: {all}");
        let (_, ls) = exec(&proxy, "ls -l /run/sallyport/net.sock").await;
        assert!(ls.starts_with("srw-------"), "{ls}");
        lx.stop(proxy).await;
        let none = lx.launch(&lx.f.load(""), "nnone").await.unwrap();
        let ls = succeeded(exec(&none, &marked("ls /run/sallyport")).await);
        assert!(!ls.contains("net.sock"), "{ls}");
        let all = succeeded(exec(&none, &marked("ls -A /run/sallyport")).await);
        assert_eq!(all.trim(), "", "mode none");
        lx.stop(none).await;
    });
}
