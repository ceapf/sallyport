//! Fake network side of the egress proxy for container tests (Task 8 decision 10): the launcher
//! gets them through `LauncherParts::egress`, the same constructor seam production fills with the
//! system resolver and TCP dialer. No test-only code path exists in `sallyd`.
//!
//! The upstream is an in-process echo server: no packet leaves the host. Addresses are built with
//! `Ipv4Addr::new` (the guard hooks refuse dotted IPv4 literals).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sallyd::egress::addr::HostNets;
use sallyd::egress::hostaddrs::HostAddrsError;
use sallyd::egress::net::Egress;
use sallyd::egress::server::{Dialer, HostAddrs, Resolver};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream};

/// A globally routed address for fake answers.
pub fn public(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(93, 184, 215, n))
}

/// Answers per name, one list per lookup (the last repeats); records every lookup.
#[derive(Default)]
pub struct Names {
    answers: Mutex<HashMap<String, Vec<Vec<IpAddr>>>>,
    lookups: Mutex<Vec<String>>,
}

impl Names {
    /// Sets the answers for `host`, one list per lookup.
    pub fn set(&self, host: &str, answers: Vec<Vec<IpAddr>>) {
        self.answers
            .lock()
            .unwrap()
            .insert(host.to_owned(), answers);
    }

    /// Every name looked up so far, in order.
    pub fn lookups(&self) -> Vec<String> {
        self.lookups.lock().unwrap().clone()
    }
}

impl Resolver for Names {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let n = {
            let mut l = self.lookups.lock().unwrap();
            l.push(host.to_owned());
            l.iter().filter(|h| *h == host).count()
        };
        let answers = self.answers.lock().unwrap();
        let list = answers.get(host).ok_or(io::ErrorKind::NotFound)?;
        let pick = list.get(n - 1).or(list.last()).cloned().unwrap_or_default();
        Ok(pick
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }
}

/// The address a name must resolve to for its upstream to speak TLS (Task 9a-2).
pub fn tls_upstream() -> IpAddr {
    public(200)
}

/// Connects every pinned address to an in-process server: [`tls_upstream`] to a TLS mock HTTP
/// server presenting [`Pki::server`], any other to an echo server. Records the attempts, the
/// request heads the TLS server received (each as soon as it is whole, before its body) and the
/// complete requests.
pub struct Upstream {
    dials: Mutex<Vec<SocketAddr>>,
    heads: Arc<Mutex<Vec<String>>>,
    seen: Arc<Mutex<Vec<String>>>,
    /// The test PKI the TLS server uses.
    pub pki: Pki,
}

impl Upstream {
    /// Every address dialled so far, in order.
    pub fn dials(&self) -> Vec<SocketAddr> {
        self.dials.lock().unwrap().clone()
    }

    /// Every request head the TLS server received, in order, each recorded as soon as its blank
    /// line arrived: a head whose body never came, or came only in part, is here too.
    pub fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }

    /// Every request (head and body) the TLS server received, in order.
    pub fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

impl Dialer for Upstream {
    type Stream = DuplexStream;
    async fn dial(&self, to: SocketAddr) -> io::Result<DuplexStream> {
        self.dials.lock().unwrap().push(to);
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        if to.ip() == tls_upstream() {
            let cfg = Arc::clone(&self.pki.server);
            let log = Log {
                heads: Arc::clone(&self.heads),
                seen: Arc::clone(&self.seen),
            };
            tokio::spawn(serve_tls(far, cfg, log));
            return Ok(near);
        }
        tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(&mut far);
            let _ = tokio::io::copy(&mut r, &mut w).await;
            let _ = w.shutdown().await;
        });
        Ok(near)
    }
}

/// A test CA and one leaf for `mock.test`, `*.mock.test`, `mock2.test`, `mock3.test` and the
/// hosts `manifests/examples/coding-agent.yaml` allows (the M1 Acceptance line 1 test), as an
/// upstream would have; the CA is the only certificate in the roots file the starter loads.
pub struct Pki {
    /// The CA certificate (PEM), as written to the roots file.
    pub ca_pem: String,
    /// The leaf the TLS upstream presents.
    pub leaf: CertificateDer<'static>,
    /// Its server configuration.
    pub server: Arc<rustls::ServerConfig>,
}

impl Pki {
    fn new() -> Self {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(DnType::CommonName, "Test upstream CA");
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let names = [
            "mock.test",
            "*.mock.test",
            "mock2.test",
            "mock3.test",
            "api.github.com",
            "github.com",
            "pypi.org",
            "files.pythonhosted.org",
        ]
        .map(str::to_owned);
        let leaf = CertificateParams::new(names.to_vec())
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let server =
            rustls::ServerConfig::builder_with_provider(sallyd::egress::server::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf.der().clone()], key)
                .unwrap();
        Self {
            ca_pem: ca_cert.pem(),
            leaf: leaf.der().clone(),
            server: Arc::new(server),
        }
    }
}

/// The TLS mock HTTP server: one request at a time; `/echo-headers` returns the request it got
/// as its body and the request's `Authorization` value in an `X-Echo-Authorization` header
/// (RT-SEC-06), `/redirect` a 302 to `https://mock2.test/echo-headers`, `/echo-gzip` a
/// gzip-encoded body, `/echo-delta` a `226 IM Used` without an `IM` header and `/echo-im` a
/// `200` with `IM: gzip` (each body `DELTA`, RT-SEC-06b: one route per half of the check),
/// `/echo-forms` the encodings of `GIT_TOKEN` chunked ([`echo_forms`],
/// RT-SEC-12), `/echo-name` the last word of the request's `Authorization` value in a response
/// header's name (`X-<word>: 1`, body `NAMED`; RT-SEC-06; only for a credential of HTTP token
/// characters: one holding `/`, `+` or `=`, as a `Basic` blob may, makes a head hyper refuses,
/// a 502 for another reason), `/len/<n>` a body of `n` bytes `b`
/// (RT-NET-09's response cap), anything else `ok`.
async fn serve_tls(far: DuplexStream, cfg: Arc<rustls::ServerConfig>, log: Log) {
    let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(cfg).accept(far).await else {
        return;
    };
    let mut buf = Vec::new();
    while let Some(req) = read_request(&mut tls, &mut buf, &log.heads).await {
        log.seen.lock().unwrap().push(req.clone());
        let path = req.split(' ').nth(1).unwrap_or("/");
        if path == "/echo-forms" {
            if echo_forms(&mut tls, &req).await.is_err() {
                return;
            }
            continue;
        }
        let (status, extra, body) = match path {
            "/echo-headers" => {
                let auth = authorization(&req)
                    .map(|v| format!("X-Echo-Authorization: {v}\r\n"))
                    .unwrap_or_default();
                ("200 OK", auth, req.clone())
            }
            "/redirect" => (
                "302 Found",
                "Location: https://mock2.test/echo-headers\r\n".into(),
                String::new(),
            ),
            "/echo-gzip" => (
                "200 OK",
                "Content-Encoding: gzip\r\n".into(),
                "GZIPPED".into(),
            ),
            "/echo-delta" => ("226 IM Used", String::new(), "DELTA".into()),
            "/echo-im" => ("200 OK", "IM: gzip\r\n".into(), "DELTA".into()),
            "/echo-name" => {
                let token = authorization(&req)
                    .and_then(|v| v.split(' ').next_back())
                    .unwrap_or("none");
                ("200 OK", format!("X-{token}: 1\r\n"), "NAMED".into())
            }
            p if p.starts_with("/len/") => {
                let n = p
                    .strip_prefix("/len/")
                    .and_then(|n| n.parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(1 << 24);
                ("200 OK", String::new(), "b".repeat(n))
            }
            _ => ("200 OK", String::new(), "ok".into()),
        };
        let resp = format!(
            "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if tls.write_all(resp.as_bytes()).await.is_err() || tls.flush().await.is_err() {
            return;
        }
    }
}

/// The value of the first `Authorization` line of the request head `req`, trimmed.
fn authorization(req: &str) -> Option<&str> {
    req.split("\r\n").find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case("authorization").then(|| v.trim())
    })
}

/// The size of each chunk `/echo-forms` sends (RT-SEC-12: every form is split across chunks).
pub const FORMS_CHUNK: usize = 5;

/// RT-SEC-12's `/echo-forms`: [`super::forms::echo_body`] for `GIT_TOKEN`'s canary and the
/// `Basic` credential the request carried, chunked in [`FORMS_CHUNK`]-byte chunks, each written
/// and flushed on its own.
async fn echo_forms<S: AsyncWriteExt + Unpin>(tls: &mut S, req: &str) -> io::Result<()> {
    let blob = authorization(req)
        .and_then(|v| v.strip_prefix("Basic "))
        .unwrap_or_default();
    let body = super::forms::echo_body(&canary("GIT_TOKEN"), blob, req);
    tls.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await?;
    for chunk in body.as_bytes().chunks(FORMS_CHUNK) {
        tls.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
            .await?;
        tls.write_all(chunk).await?;
        tls.write_all(b"\r\n").await?;
        tls.flush().await?;
    }
    tls.write_all(b"0\r\n\r\n").await?;
    tls.flush().await
}

/// What the TLS mock server records, shared with its [`Upstream`].
struct Log {
    /// Each request head, pushed as soon as it is whole.
    heads: Arc<Mutex<Vec<String>>>,
    /// Each complete request.
    seen: Arc<Mutex<Vec<String>>>,
}

/// One request (head, and a `Content-Length` body) from `s`. Its head is pushed to `heads` as
/// soon as it is whole, before any of the body is waited for.
async fn read_request<S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut Vec<u8>,
    heads: &Mutex<Vec<String>>,
) -> Option<String> {
    let mut recorded = false;
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let raw = String::from_utf8_lossy(&buf[..end + 4]);
            if !recorded {
                heads.lock().unwrap().push(raw.clone().into_owned());
                recorded = true;
            }
            let head = raw.to_ascii_lowercase();
            let n = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |v| v.trim().parse::<usize>().unwrap_or(0));
            if buf.len() >= end + 4 + n {
                let req: Vec<u8> = buf.drain(..end + 4 + n).collect();
                return Some(String::from_utf8_lossy(&req).into_owned());
            }
        }
        let mut chunk = [0u8; 4096];
        match s.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// The host's own addresses and connected networks, as the test sets them.
#[derive(Default)]
pub struct Owned(Mutex<HostNets>);

impl Owned {
    /// Replaces the tables.
    pub fn set(&self, host: HostNets) {
        *self.0.lock().unwrap() = host;
    }
}

impl HostAddrs for Owned {
    async fn own(&self) -> Result<HostNets, HostAddrsError> {
        Ok(self.0.lock().unwrap().clone())
    }
}

/// The fake network side every fixture's starter ([`Starter`]) runs.
pub type FakeEgress = Egress<Names, Upstream, Owned>;

/// The starter the fixtures hand the launcher: the fake, a switch that makes the next `start`
/// panic, and a park for the next `prepare`. `start` runs on the launch task itself (not off
/// the runtime), so the panic unwinds that task before `podman create`, as a bug there would;
/// `prepare` runs off the runtime, so a parked one holds the launch without holding the
/// runtime's thread.
pub struct Starter {
    /// What every call goes to while the switch is off.
    pub fake: Arc<FakeEgress>,
    /// Set: the next `start` runs this, then panics.
    panic_next: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Set: the next `prepare` says so on the first, then waits on the second.
    park: Mutex<Option<Park>>,
    /// How many times `start` (which binds `net.sock`) was called.
    starts: std::sync::atomic::AtomicUsize,
}

/// A parked `prepare`'s two ends: it says so on the first, then waits on the second.
type Park = (
    tokio::sync::oneshot::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);

/// The text the switched `start` panics with.
#[allow(dead_code)] // Only the unwound-launch tests look for it.
pub const START_PANIC: &str = "test: the egress start panics on the launch task";

/// The longest a parked `prepare` waits, and a test waits for one to park.
const PREPARE_BOUND: std::time::Duration = std::time::Duration::from_secs(60);

/// A `prepare` parked by [`Starter::park_next_prepare`]. Dropped, it lets the `prepare` go on.
#[allow(dead_code)] // Only the unwound-launch tests park.
pub struct Parked {
    reached: tokio::sync::oneshot::Receiver<()>,
    _release: std::sync::mpsc::Sender<()>,
}

#[allow(dead_code)] // Only the unwound-launch tests park.
impl Parked {
    /// Waits, within a bound, until the `prepare` is parked.
    pub async fn reached(&mut self) {
        tokio::time::timeout(PREPARE_BOUND, &mut self.reached)
            .await
            .expect("the prepare never parked")
            .expect("the starter dropped the park");
    }
}

impl Starter {
    /// Over `fake`, nothing switched or parked.
    pub fn over(fake: Arc<FakeEgress>) -> Arc<Self> {
        Arc::new(Self {
            fake,
            panic_next: Mutex::new(None),
            park: Mutex::new(None),
            starts: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// How many times the launcher called `start`, the step that binds `net.sock`.
    #[allow(dead_code)] // Only RT-SEC-16 counts them.
    pub fn starts(&self) -> usize {
        self.starts.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The next `start` runs `before`, then panics with [`START_PANIC`]; later ones run the
    /// fake again.
    #[allow(dead_code)] // Only the unwound-launch tests switch it on.
    pub fn panic_next_start(&self, before: impl FnOnce() + Send + 'static) {
        *self.panic_next.lock().unwrap() = Some(Box::new(before));
    }

    /// The next `prepare` parks until the returned [`Parked`] is dropped (or a bound passes).
    #[allow(dead_code)] // Only the unwound-launch tests park.
    pub fn park_next_prepare(&self) -> Parked {
        let (said, reached) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        *self.park.lock().unwrap() = Some((said, wait));
        Parked {
            reached,
            _release: release,
        }
    }
}

impl sallyd::egress::net::EgressStarter for Starter {
    fn prepare(
        &self,
        dir: &Path,
        s: sallyd::egress::net::SessionEgress,
    ) -> Result<sallyd::egress::net::SessionEgress, sallyd::egress::net::EgressError> {
        let park = self.park.lock().unwrap().take();
        if let Some((said, wait)) = park {
            let _ = said.send(());
            let _ = wait.recv_timeout(PREPARE_BOUND);
        }
        self.fake.prepare(dir, s)
    }

    fn start(
        &self,
        sock: &Path,
        s: sallyd::egress::net::SessionEgress,
    ) -> io::Result<sallyd::egress::net::EgressHandle> {
        self.starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let switched = self.panic_next.lock().unwrap().take();
        if let Some(before) = switched {
            before();
            panic!("{START_PANIC}");
        }
        self.fake.start(sock, s)
    }
}

/// The secrets the fixtures' store holds (the names the test manifests grant).
pub const STORED: [&str; 4] = ["GITHUB_TOKEN", "MOCK3_TOKEN", "GIT_TOKEN", "HOST_TOKEN"];

/// The canary value the fixtures' store holds for `name`: assembled at runtime, so no
/// credential-shaped literal is in the tree; `CANARY` makes it easy to grep for (RT-SEC-07),
/// except `HOST_TOKEN`'s, which must be lower-case (below): a search for it names it.
/// `GIT_TOKEN`'s also holds characters a percent-encoder escapes (`/ + ? & = %` and a space),
/// so each percent spelling differs from the raw value; `!()`, which
/// one keep-set leaves alone, so that spelling differs from the others (not `'`: the
/// container searches single-quote each form, `search::fixed_patterns`); and `"` and `\`, so its
/// JSON-string spelling differs from the raw value. None of the canaries holds `*`, so a
/// session's filler is `*`. `HOST_TOKEN`'s is a lower-case DNS label
/// (33 bytes of `a-z0-9`, a letter first): the only form that can stand in a CONNECT host,
/// which `sallyd` logs lower-cased (#160).
pub fn canary(name: &str) -> String {
    if name == "HOST_TOKEN" {
        return format!("sallycanaryhost{}", "c0ffee".repeat(3));
    }
    let base = format!("SALLY_CANARY_{name}_{}", "c0ffee".repeat(4));
    if name == "GIT_TOKEN" {
        format!("{base}/a+b c?d&e=f%g!h(i)j\"k\\l")
    } else {
        base
    }
}

/// The production secrets store file, 0600 in a 0700 directory of its own (`egress-secrets`,
/// so no test that makes its own `secrets` directory collides), holding [`canary`] for each of
/// [`STORED`] (container tests use the production source).
pub fn canary_store(dir: &Path) -> std::path::PathBuf {
    let sub = dir.join("egress-secrets");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = sub.join("secrets.toml");
    let mut store = sally_core::secrets::SecretStore::empty(path.clone());
    for name in STORED {
        store.set(name, canary(name)).unwrap();
    }
    store.save().unwrap();
    path
}

/// A starter with no names, the echo and TLS upstreams, no own addresses, as trust roots the
/// test CA only: written to `dir/upstream-ca.pem` (0644, owned by the test user, the owner the
/// starter is built to require; production passes the system bundle and uid 0), and as secrets
/// source the production store file at [`canary_store`].
pub fn fake_egress(dir: &Path) -> Arc<FakeEgress> {
    fake_egress_owned(dir, rustix::process::getuid().as_raw())
}

/// Where [`fake_egress`] writes the trust roots file under `dir`.
pub fn roots_path(dir: &Path) -> std::path::PathBuf {
    dir.join("upstream-ca.pem")
}

/// [`fake_egress`], with the trust roots file required to be owned by `owner` (RT-SEC-16: a
/// file owned by another user than the one required is refused).
pub fn fake_egress_owned(dir: &Path, owner: u32) -> Arc<FakeEgress> {
    let pki = Pki::new();
    let roots = roots_path(dir);
    std::fs::write(&roots, &pki.ca_pem).unwrap();
    std::fs::set_permissions(&roots, std::fs::Permissions::from_mode(0o644)).unwrap();
    let secrets = canary_store(dir);
    Arc::new(Egress {
        resolver: Arc::new(Names::default()),
        dialer: Arc::new(Upstream {
            dials: Mutex::default(),
            heads: Arc::default(),
            seen: Arc::default(),
            pki,
        }),
        host: Arc::new(Owned::default()),
        roots: sallyd::egress::roots::BundleFiles {
            paths: vec![roots],
            owner,
        },
        secrets: Arc::new(sallyd::egress::inject::StoreFile { path: secrets }),
    })
}

/// A TLS client's first flight (one client hello) naming `name`, built at run time: what a
/// spliced tunnel must see first (RT-NET-13).
pub fn client_hello(name: &str) -> Vec<u8> {
    let cfg =
        rustls::ClientConfig::builder_with_provider(sallyd::egress::server::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).unwrap();
    }
    out
}

/// `bytes` as `printf` octal escapes (`\ooo` each), for a shell's single-quoted format.
pub fn printf_octal(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:03o}")).collect()
}
