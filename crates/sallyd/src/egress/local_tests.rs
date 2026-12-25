//! Broker-originated connections (#75), without containers.

#![allow(clippy::unwrap_used)]

use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use rustls::RootCertStore;
use sally_core::audit::Actor;
use serde_json::json;

use super::*;
use crate::egress::ca::{SessionTls, Validity};
use crate::egress::inject::testing::credentials;

#[derive(Default)]
struct Rows(Mutex<Vec<Value>>);

impl AuditSink for Rows {
    fn append(&self, e: NewEntry, _: AuditLevel) -> Result<(), AuditError> {
        self.0
            .lock()
            .unwrap()
            .push(e.resolved(&sally_core::audit::Redactor::default()));
        Ok(())
    }
}

fn entry(args: Option<Value>) -> NewEntry {
    let e = NewEntry::new(Actor::Sallyd, "egress.allow");
    match args {
        Some(a) => e.args(a),
        None => e,
    }
}

#[tokio::test]
async fn entries_of_a_broker_originated_connection_carry_its_origin_and_no_others_do() {
    let rows = Arc::new(Rows::default());
    let inner: Arc<dyn AuditSink> = rows.clone();
    let origin = json!({"tool": "fetch", "call": 7});
    ORIGIN
        .scope(origin.clone(), async {
            let s = sink(&inner);
            s.append(
                entry(Some(json!({"host": "a.mock.test"}))),
                AuditLevel::default(),
            )
            .unwrap();
            s.append(entry(None), AuditLevel::default()).unwrap();
            s.append(entry(Some(json!(["kept"]))), AuditLevel::default())
                .unwrap();
        })
        .await;
    let plain = sink(&inner);
    assert!(
        Arc::ptr_eq(&plain, &inner),
        "an accepted connection's sink is the proxy's own"
    );
    plain
        .append(
            entry(Some(json!({"host": "b.mock.test"}))),
            AuditLevel::default(),
        )
        .unwrap();
    assert_eq!(
        *rows.0.lock().unwrap(),
        vec![
            json!({"host": "a.mock.test", "origin": origin}),
            json!({"origin": origin}),
            json!({"args": ["kept"], "origin": origin}),
            json!({"host": "b.mock.test"}),
        ]
    );
}

fn roots() -> Roots {
    Roots {
        store: Arc::new(RootCertStore::empty()),
        pem: String::new(),
        skipped: 0,
        path: "/test-roots.pem".into(),
    }
}

fn interception(hosts: &[&str]) -> Interception {
    let v = Validity::for_session(SystemTime::now(), Duration::from_secs(600)).unwrap();
    let owned: Vec<String> = hosts.iter().map(|h| (*h).to_owned()).collect();
    let tls = SessionTls::mint(&owned, v).unwrap();
    Interception::new(tls, roots(), credentials(hosts)).unwrap()
}

#[test]
fn a_session_without_roots_has_no_client_tls() {
    assert!(ClientTls::of(None, None).unwrap().is_none());
}

#[test]
fn without_a_session_ca_every_host_is_verified_against_the_upstream_roots() {
    let t = ClientTls::of(None, Some(&roots())).unwrap().unwrap();
    assert!(t.session_ca.is_none());
    assert!(Arc::ptr_eq(&t.choose("a.mock.test"), &t.upstream));
    assert_eq!(t.upstream.alpn_protocols, vec![b"http/1.1".to_vec()]);
}

#[test]
fn a_leaf_host_trusts_the_session_ca_only_and_any_other_host_the_proxys_upstream_config() {
    let i = interception(&["a.mock.test", "b.mock.test"]);
    // Roots given beside an interception are not used: the interception's own are.
    let t = ClientTls::of(Some(&i), Some(&roots())).unwrap().unwrap();
    assert!(
        Arc::ptr_eq(&t.upstream, i.upstream()),
        "one upstream configuration"
    );
    let (ca, hosts) = t.session_ca.clone().unwrap();
    assert_eq!(hosts, ["a.mock.test", "b.mock.test"]);
    for leaf in ["a.mock.test", "b.mock.test"] {
        assert!(Arc::ptr_eq(&t.choose(leaf), &ca), "{leaf}");
    }
    for other in ["c.mock.test", "x.a.mock.test", "mock.test", ""] {
        assert!(Arc::ptr_eq(&t.choose(other), i.upstream()), "{other}");
    }
    assert!(!Arc::ptr_eq(&ca, i.upstream()));
    assert_eq!(ca.alpn_protocols, vec![b"http/1.1".to_vec()]);
}

/// An upstream CA in the session's trust roots, and a server for `name` whose leaf it signed.
fn upstream_root_and_server(name: &str) -> (Roots, Arc<rustls::ServerConfig>) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let server =
        rustls::ServerConfig::builder_with_provider(crate::egress::server::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key)
            .unwrap();
    let mut store = RootCertStore::empty();
    store.add(ca_cert.der().clone()).unwrap();
    let roots = Roots {
        store: Arc::new(store),
        ..roots()
    };
    (roots, Arc::new(server))
}

/// A TLS handshake for `name` between `client` and `server`: `Ok` when it completes, else the
/// client's rustls error.
async fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<rustls::ServerConfig>,
    name: &str,
) -> Result<(), rustls::Error> {
    let (c, s) = tokio::io::duplex(64 * 1024);
    let accept = tokio::spawn(async move {
        tokio_rustls::TlsAcceptor::from(server)
            .accept(s)
            .await
            .is_ok()
    });
    let name = rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap();
    let connect = tokio_rustls::TlsConnector::from(client).connect(name, c);
    let out = tokio::time::timeout(Duration::from_secs(10), connect)
        .await
        .expect("the handshake ends");
    let _ = tokio::time::timeout(Duration::from_secs(10), accept).await;
    match out {
        Ok(_) => Ok(()),
        Err(e) => Err(e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            .cloned()
            .unwrap_or_else(|| panic!("not a rustls error: {e}"))),
    }
}

/// The client a leaf host is reached with trusts the session CA and nothing else: a leaf an
/// upstream root in the session's trust roots signed fails the handshake (never a union of the
/// two; the pointer test above cannot see one). Controls:
/// the same configuration completes against the session's own leaf, and the upstream
/// configuration completes against the upstream leaf, so the root really verifies it.
#[tokio::test]
async fn a_leaf_hosts_client_refuses_a_leaf_an_upstream_root_signed() {
    let (upstream_roots, upstream_server) = upstream_root_and_server("a.mock.test");
    let v = Validity::for_session(SystemTime::now(), Duration::from_secs(600)).unwrap();
    let tls = SessionTls::mint(&["a.mock.test".to_owned()], v).unwrap();
    let i = Interception::new(tls, upstream_roots, credentials(&["a.mock.test"])).unwrap();
    let t = ClientTls::of(Some(&i), None).unwrap().unwrap();
    let session_server = i.server("a.mock.test").unwrap();

    assert_eq!(
        handshake(t.choose("a.mock.test"), session_server, "a.mock.test").await,
        Ok(()),
        "control: the session's own leaf verifies"
    );
    assert_eq!(
        handshake(
            t.choose("c.mock.test"),
            Arc::clone(&upstream_server),
            "a.mock.test"
        )
        .await,
        Ok(()),
        "control: the upstream root verifies its leaf"
    );
    assert_eq!(
        handshake(t.choose("a.mock.test"), upstream_server, "a.mock.test").await,
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        )),
        "a leaf host's client must not trust the upstream roots"
    );
}

#[tokio::test]
async fn open_hands_the_proxys_half_and_the_origin_to_the_accept_loop() {
    let (tx, mut rx) = mpsc::channel::<Opened>(1);
    let grants = HostGrants {
        headers: vec!["x-key".into()],
        names: vec!["secret:K".into()],
    };
    let reach = Reach {
        tls: ClientTls::of(None, Some(&roots())).unwrap().unwrap(),
        grants: vec![("a.mock.test".into(), grants.clone())],
    };
    let c = Local::new(tx, reach);
    assert_eq!(c.grants("a.mock.test"), grants);
    assert_eq!(c.grants("b.mock.test"), HostGrants::default());
    let mut ours = c.open(json!({"call": 1})).unwrap();
    // The queue is full: the next one is refused, not queued.
    let full = c.open(json!({"call": 2})).unwrap_err();
    assert_eq!(full.kind(), io::ErrorKind::WouldBlock);
    let (mut theirs, origin) = rx.recv().await.unwrap();
    assert_eq!(origin, json!({"call": 1}));
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    ours.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    theirs.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    drop(rx);
    let closed = c.open(json!({"call": 3})).unwrap_err();
    assert_eq!(closed.kind(), io::ErrorKind::BrokenPipe);
    assert!(Arc::ptr_eq(
        &c.client_tls("a.mock.test"),
        &c.reach.tls.upstream
    ));
}

#[test]
fn host_grants_name_each_grant_hosts_headers_and_credentials_once() {
    use crate::egress::policy::Grant;
    let spec = |name: &str, host: &str, header: &str| Spec {
        name: name.into(),
        host: host.into(),
        header: header.into(),
        format: "{value}".into(),
        basic_user: None,
    };
    let specs = [
        spec("A", "a.mock.test", "X-Key"),
        spec("B", "b.mock.test", "Authorization"),
        spec("C", "a.mock.test", "X-Other"),
        spec("A", "a.mock.test", "X-Key"),
    ];
    let grants = specs
        .iter()
        .map(|s| Grant {
            host: s.host.clone(),
            header: s.header.clone(),
        })
        .collect();
    let policy = Policy::new(vec![], grants);
    let got = host_grants(&policy, &specs);
    let g = |headers: &[&str], names: &[&str]| HostGrants {
        headers: headers.iter().map(|s| (*s).to_owned()).collect(),
        names: names.iter().map(|s| (*s).to_owned()).collect(),
    };
    assert_eq!(
        got,
        vec![
            (
                "a.mock.test".to_owned(),
                g(&["x-key", "x-other"], &["secret:A", "secret:C"])
            ),
            (
                "b.mock.test".to_owned(),
                g(&["authorization"], &["secret:B"])
            ),
        ]
    );
}
