//! [`EgressStarter::prepare`]: the session CA, its files and the trust roots (Task 9a-1), and
//! the credentials from the secrets store (Task 9a-3).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::os::unix::fs::PermissionsExt;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};
use sally_core::audit::NewEntry;
use sally_core::manifest::{AuditLevel, parse_host_pattern};

use super::super::addr::HostNets;
use super::super::ca::{BUNDLE_FILE, CA_FILE, GRACE};
use super::super::hostaddrs::HostAddrsError;
use super::super::inject::StoreFile;
use super::super::policy::{Grant, Rule};
use super::super::server::{Dialer, HostAddrs, Resolver};
use super::*;

struct Nothing;

impl Resolver for Nothing {
    async fn resolve(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
        Err(io::ErrorKind::NotFound.into())
    }
}

impl Dialer for Nothing {
    type Stream = tokio::io::DuplexStream;
    async fn dial(&self, _: SocketAddr) -> io::Result<Self::Stream> {
        Err(io::ErrorKind::ConnectionRefused.into())
    }
}

impl HostAddrs for Nothing {
    async fn own(&self) -> Result<HostNets, HostAddrsError> {
        Ok(HostNets::default())
    }
}

struct Sink;

impl AuditSink for Sink {
    fn append(&self, _: NewEntry, _: AuditLevel) -> Result<(), sally_core::audit::AuditError> {
        Ok(())
    }
}

fn scratch(tag: &str) -> crate::egress::scratch::Scratch {
    crate::egress::scratch::scratch("net-ca-unit", tag)
}

/// The settings carry the CA condition and the timeout the manifest gives.
#[test]
fn session_settings_carry_the_ca_condition_and_the_timeout() {
    use sally_core::manifest::{HostEnv, load};
    let dir = scratch("settings");
    let env = HostEnv {
        home: dir.to_path_buf(),
        other_homes: Vec::new(),
        xdg_config_home: None,
        xdg_data_home: None,
        xdg_state_home: None,
        configured_binaries: Vec::new(),
        refused_fs_kinds: Vec::new(),
        xdg_runtime_dir: None,
        podman_storage: Vec::new(),
        env_dirs: Vec::new(),
        nproc: 8,
        mem_bytes: 16 << 30,
    };
    let head = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n\
                runtime:\n  timeout: 90m\nnetwork:\n  mode: proxy\n  allow:\n    - host: a.mock.test\n    - host: b.mock.test\n  \
                max_request_bytes: 3KiB\n  max_response_bytes: 5KiB\n";
    let grant = "secrets:\n  - name: GITHUB_TOKEN\n    inject: {host: a.mock.test, \
                 header: Authorization, format: \"Bearer {value}\"}\n  \
                 - name: GITHUB_TOKEN\n    inject: {host: b.mock.test, header: Authorization, \
                 format: \"Basic {basic}\", basic_user: x-access-token}\n";
    let names: std::collections::BTreeSet<String> = ["GITHUB_TOKEN".to_owned()].into();
    for (body, ca) in [(format!("{head}{grant}"), true), (head.to_owned(), false)] {
        let v = load(&body, &env, &names).unwrap().manifest;
        let crash = CrashReporter::channel().0;
        let s = SessionEgress::from_manifest(&v, "s-x", Arc::new(Sink), crash, Clients::own());
        assert_eq!(s.ca, ca, "{body}");
        assert_eq!(s.ca, ca::wanted(v.manifest()));
        assert_eq!(s.timeout, Duration::from_secs(90 * 60));
        // The manifest's body caps, request then response (MANIFEST_SPEC §3; 9b security
        // review L1); `Limits::of_session` takes them from here.
        assert_eq!(s.body_caps, (3 * 1024, 5 * 1024));
        assert!(s.interception.is_none());
        // Task 9a-3: the grants as the proxy needs them, names and text only.
        let want = if ca {
            vec![
                Spec {
                    name: "GITHUB_TOKEN".into(),
                    host: "a.mock.test".into(),
                    header: "Authorization".into(),
                    format: "Bearer {value}".into(),
                    basic_user: None,
                },
                Spec {
                    name: "GITHUB_TOKEN".into(),
                    host: "b.mock.test".into(),
                    header: "Authorization".into(),
                    format: "Basic {basic}".into(),
                    basic_user: Some("x-access-token".into()),
                },
            ]
        } else {
            Vec::new()
        };
        assert_eq!(s.grants, want, "{body}");
    }
}

/// A roots file owned by this user, holding one self-signed CA.
fn roots_file(dir: &Path) -> (BundleFiles, String) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "test root");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let pem = p.self_signed(&key).unwrap().pem();
    let f = dir.join("roots.pem");
    std::fs::write(&f, &pem).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    let files = BundleFiles {
        paths: vec![f],
        owner: rustix::process::getuid().as_raw(),
    };
    (files, pem)
}

/// The value grant `i` holds in the test store, assembled at runtime.
fn value(i: usize) -> String {
    format!("store-{i}-{}", "s".repeat(24))
}

/// A 0600 secrets store in `dir/store/` holding `G0` .. `G{n-1}` (the production format and
/// checks).
fn store(dir: &Path, n: usize) -> PathBuf {
    let sub = dir.join("store");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = sub.join("secrets.toml");
    let mut s = sally_core::secrets::SecretStore::empty(path.clone());
    for i in 0..n {
        s.set(&format!("G{i}"), value(i)).unwrap();
    }
    s.save().unwrap();
    path
}

/// The production starter over `roots` and the secrets store at `secrets`.
fn starter_with(roots: BundleFiles, secrets: PathBuf) -> Egress<Nothing, Nothing, Nothing> {
    Egress {
        resolver: Arc::new(Nothing),
        dialer: Arc::new(Nothing),
        host: Arc::new(Nothing),
        roots,
        secrets: Arc::new(StoreFile { path: secrets }),
    }
}

/// A starter whose store in `dir` holds a value for each of the first eight grants.
fn starter(dir: &Path, roots: BundleFiles) -> Egress<Nothing, Nothing, Nothing> {
    starter_with(roots, store(dir, 8))
}

/// Grant `i` of `grants`: secret `G{i}`, header `X-Key-{i}`, `Bearer {value}`.
fn spec(i: usize, host: &str) -> Spec {
    Spec {
        name: format!("G{i}"),
        host: host.to_owned(),
        header: format!("X-Key-{i}"),
        format: "Bearer {value}".into(),
        basic_user: None,
    }
}

fn session(ca: bool, grants: &[&str]) -> SessionEgress {
    session_of(
        ca,
        grants.iter().enumerate().map(|(i, h)| spec(i, h)).collect(),
    )
}

fn session_of(ca: bool, specs: Vec<Spec>) -> SessionEgress {
    let rule = Rule {
        host: parse_host_pattern("*.mock.test").unwrap(),
        ports: vec![443],
    };
    SessionEgress {
        policy: Policy::new(
            vec![rule],
            specs
                .iter()
                .map(|g| Grant {
                    host: g.host.clone(),
                    header: g.header.clone(),
                })
                .collect(),
        ),
        max_connections: 4,
        body_caps: (1 << 20, 1 << 20),
        session: "s-ca".into(),
        level: AuditLevel::default(),
        audit: Arc::new(Sink),
        crash: CrashReporter::channel().0,
        clients: Clients::own(),
        ca,
        timeout: Duration::from_secs(3600),
        grants: specs,
        interception: None,
        fetch: false,
        roots: None,
    }
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_session_without_a_ca_passes_through_and_nothing_is_read_or_written() {
    let dir = scratch("none");
    let missing = BundleFiles {
        paths: vec![dir.join("no-roots.pem")],
        owner: 0,
    };
    // A store the starter would refuse (0644): a session without a CA never opens it.
    let st = scratch("none-store");
    let path = store(&st, 1);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let s = starter_with(missing, path)
        .prepare(&dir, session(false, &[]))
        .unwrap();
    assert!(s.interception.is_none());
    assert!(s.roots.is_none());
    assert!(entries(&dir).is_empty());
}

/// A session that grants `fetch` gets its upstream trust roots without a
/// CA (no CA, no file, no secret read), and without roots it is refused.
#[test]
fn a_fetch_session_without_a_ca_gets_its_roots_only_and_none_refuses_it() {
    let dir = scratch("fetch");
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).unwrap();
    let (roots, root_pem) = roots_file(&dir);
    let st = scratch("fetch-store");
    let path = store(&st, 1);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let fetch = SessionEgress {
        fetch: true,
        ..session(false, &[])
    };
    let s = starter_with(roots, path.clone())
        .prepare(&ws, fetch)
        .unwrap();
    assert!(s.interception.is_none());
    assert_eq!(s.roots.as_ref().unwrap().pem, root_pem);
    assert!(entries(&ws).is_empty());
    let missing = BundleFiles {
        paths: vec![dir.join("no-roots.pem")],
        owner: 0,
    };
    let refused = starter_with(missing, path).prepare(
        &ws,
        SessionEgress {
            fetch: true,
            ..session(false, &[])
        },
    );
    assert!(matches!(refused, Err(EgressError::Roots(_))));
}

#[test]
fn a_session_with_a_ca_gets_its_files_leaves_and_roots() {
    let dir = scratch("ca");
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).unwrap();
    let (roots, root_pem) = roots_file(&dir);
    let before = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let grants = ["b.mock.test", "a.mock.test", "b.mock.test"];
    let s = starter(&dir, roots)
        .prepare(&ws, session(true, &grants))
        .unwrap();
    let i = s.interception.as_ref().unwrap();
    let hosts: Vec<&str> = i.tls.leaves.iter().map(|l| l.host.as_str()).collect();
    assert_eq!(hosts, ["a.mock.test", "b.mock.test"]);
    // Task 9a-3: the credentials hold each grant's value from the store, and nothing more.
    let c = i.credentials();
    assert_eq!(c.hosts(), ["b.mock.test", "a.mock.test"]);
    assert_eq!(c.prepare("b.mock.test").names(), ["secret:G0", "secret:G2"]);
    let mut h = hyper::http::HeaderMap::new();
    c.prepare("a.mock.test").apply(&mut h);
    assert_eq!(
        h.get("x-key-1").unwrap(),
        format!("Bearer {}", value(1)).as_str()
    );
    let first = |i| c.redaction().scan(value(i).as_bytes()).unwrap().first;
    assert_eq!((first(2), first(3)), (Some(0), None));
    assert_eq!(i.roots.store.len(), 1);
    assert_eq!(i.roots.pem, root_pem);
    let v = i.tls.validity;
    // The certificates begin a minute before the session does.
    let start = u64::try_from(v.not_before).unwrap() + 60;
    assert!(
        start >= before && start <= before + 5,
        "{start} vs {before}"
    );
    let span = u64::try_from(v.not_after - v.not_before).unwrap();
    assert_eq!(span, 3600 + GRACE.as_secs() + 60);
    assert_eq!(entries(&ws), [BUNDLE_FILE, CA_FILE]);
    let bundle = std::fs::read_to_string(ws.join(BUNDLE_FILE)).unwrap();
    assert_eq!(bundle, format!("{root_pem}{}", i.tls.ca_pem));
    assert_eq!(
        std::fs::read_to_string(ws.join(CA_FILE)).unwrap(),
        i.tls.ca_pem
    );
}

/// What a session's `sandbox.launch` entry records of its trust roots (`trust_roots`): the file
/// they came from, the anchors the verifier holds and the certificates it could not use. A grant
/// session and a fetch-only one both load roots and both report them once prepared; a session
/// that loads none reports none.
#[test]
fn a_session_that_loads_roots_reports_their_path_anchors_and_skipped() {
    let dir = scratch("facts");
    let (roots, root_pem) = roots_file(&dir);
    let f = roots.paths[0].clone();
    // One usable root, then two certificates the verifier cannot use (each a DER SEQUENCE holding
    // one INTEGER, not a certificate): the two counts differ, so a swap of them shows.
    let junk = "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n";
    std::fs::write(&f, format!("{root_pem}{junk}{junk}")).unwrap();
    let want = serde_json::json!({
        "path": f.display().to_string(),
        "anchors": 1,
        "skipped": 2,
    });
    let fetch_only = SessionEgress {
        fetch: true,
        ..session(false, &[])
    };
    for (tag, s, reported) in [
        ("grant", session(true, &["a.mock.test"]), Some(&want)),
        ("fetch", fetch_only, Some(&want)),
        ("none", session(false, &[]), None),
    ] {
        assert_eq!(s.trust_roots(), None, "{tag}: before its roots are loaded");
        let ws = dir.join(tag);
        std::fs::create_dir(&ws).unwrap();
        let s = starter(&dir, roots.clone()).prepare(&ws, s).unwrap();
        assert_eq!(s.trust_roots().as_ref(), reported, "{tag}");
    }
}

#[test]
fn without_trust_roots_the_session_is_refused_before_anything_is_written() {
    let dir = scratch("noroots");
    let missing = BundleFiles {
        paths: vec![dir.join("no-roots.pem")],
        owner: 0,
    };
    let st = scratch("noroots-store");
    let e = starter(&st, missing)
        .prepare(&dir, session(true, &["a.mock.test"]))
        .err()
        .unwrap();
    assert!(matches!(e, EgressError::Roots(_)), "{e}");
    assert!(entries(&dir).is_empty());
}

/// MANIFEST_SPEC §3 `secrets[].name`: a grant whose secret left the store refuses
/// the session by name, before the trust roots are read or anything is written.
#[test]
fn a_secret_missing_from_the_store_refuses_the_session_before_anything_else() {
    let dir = scratch("missing");
    let missing_roots = BundleFiles {
        paths: vec![dir.join("no-roots.pem")],
        owner: 0,
    };
    let st = scratch("missing-store");
    let e = starter_with(missing_roots, store(&st, 1))
        .prepare(&dir, session(true, &["a.mock.test", "b.mock.test"]))
        .err()
        .unwrap();
    assert!(
        matches!(&e, EgressError::Credentials(CredentialsError::Missing(n)) if n == "G1"),
        "{e}"
    );
    assert!(entries(&dir).is_empty());
    // Allow: with both values in the store the same session passes this step.
    let (roots, _) = roots_file(&st);
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).unwrap();
    assert!(
        starter_with(roots, store(&st, 2))
            .prepare(&ws, session(true, &["a.mock.test", "b.mock.test"]))
            .is_ok()
    );
}

/// A store that cannot be read (here: mode 0644) refuses the session.
#[test]
fn an_unreadable_store_refuses_the_session() {
    let dir = scratch("badstore");
    let path = store(&dir, 1);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (roots, _) = roots_file(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).unwrap();
    let e = starter_with(roots, path)
        .prepare(&ws, session(true, &["a.mock.test"]))
        .err()
        .unwrap();
    assert!(matches!(e, EgressError::Store(_)), "{e}");
    assert!(!e.to_string().contains(&value(0)));
    assert!(entries(&ws).is_empty());
}

/// Task 9b (#80): a session with a `{basic}` grant prepares from the store and
/// injects the grant's blob; a `{basic}` grant without its user is a credentials refusal.
#[test]
fn a_basic_grant_prepares_and_injects_its_blob() {
    let dir = scratch("basic");
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).unwrap();
    let (roots, _) = roots_file(&dir);
    let mut specs = vec![spec(0, "a.mock.test"), spec(1, "b.mock.test")];
    specs[1].format = "Basic {basic}".into();
    specs[1].basic_user = Some("x-access-token".into());
    let s = starter(&dir, roots)
        .prepare(&ws, session_of(true, specs.clone()))
        .unwrap();
    let c = s.interception.as_ref().unwrap().credentials();
    let mut h = hyper::http::HeaderMap::new();
    c.prepare("b.mock.test").apply(&mut h);
    let blob = sally_core::audit::basic_credential("x-access-token", &value(1));
    assert_eq!(
        h.get("x-key-1").unwrap(),
        format!("Basic {}", blob.expose()).as_str()
    );
    specs[1].basic_user = None;
    let (roots, _) = roots_file(&dir);
    let other = dir.join("ws2");
    std::fs::create_dir(&other).unwrap();
    let e = starter(&dir, roots)
        .prepare(&other, session_of(true, specs))
        .err()
        .unwrap();
    assert!(
        matches!(&e, EgressError::Credentials(CredentialsError::Format(n)) if n == "G1"),
        "{e}"
    );
    assert!(entries(&other).is_empty());
}

/// Decision 5: the credentials live with the session's proxy and are gone (their
/// `Secret`s wiped on drop) once the listener has shut down.
#[tokio::test]
async fn the_credentials_are_dropped_when_the_session_listener_shuts_down() {
    let dir = scratch("weak");
    let (roots, _) = roots_file(&dir);
    let s = starter(&dir, roots)
        .prepare(&dir, session(true, &["a.mock.test"]))
        .unwrap();
    let weak = Arc::downgrade(s.interception.as_ref().unwrap().credentials());
    let sock = dir.join("n.sock");
    let (roots, _) = roots_file(&dir);
    let handle = starter(&dir, roots).start(&sock, s).unwrap();
    assert!(weak.upgrade().is_some(), "held while the session runs");
    assert_eq!(handle.shutdown().await, Left::default());
    assert!(
        weak.upgrade().is_none(),
        "the credentials outlived the session"
    );
}

/// Each secret is asked for once, whatever the number of its grants, and only the grants'.
#[test]
fn the_source_is_asked_for_the_grants_names_once_each() {
    #[derive(Debug, Default)]
    struct Asked(std::sync::Mutex<Vec<Vec<String>>>);
    impl SecretSource for Asked {
        fn load(
            &self,
            names: &[String],
        ) -> Result<
            Vec<(String, sally_core::secrets::Secret<String>)>,
            sally_core::secrets::SecretsError,
        > {
            self.0.lock().unwrap().push(names.to_vec());
            Ok(names
                .iter()
                .map(|n| {
                    (
                        n.clone(),
                        sally_core::secrets::Secret::new(format!("{n}-{}", "q".repeat(20))),
                    )
                })
                .collect())
        }
    }
    let dir = scratch("asked");
    let (roots, _) = roots_file(&dir);
    let asked = Arc::new(Asked::default());
    let starter = Egress {
        resolver: Arc::new(Nothing),
        dialer: Arc::new(Nothing),
        host: Arc::new(Nothing),
        roots,
        secrets: Arc::clone(&asked) as Arc<dyn SecretSource>,
    };
    let mut specs = vec![spec(0, "a.mock.test"), spec(1, "b.mock.test")];
    specs[1].name = "G0".into();
    starter.prepare(&dir, session_of(true, specs)).unwrap();
    assert_eq!(*asked.0.lock().unwrap(), [vec!["G0".to_owned()]]);
}

#[test]
fn a_planted_file_refuses_the_session() {
    let dir = scratch("planted");
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).unwrap();
    std::fs::write(ws.join(CA_FILE), "planted").unwrap();
    let (roots, _) = roots_file(&dir);
    let e = starter(&dir, roots)
        .prepare(&ws, session(true, &["a.mock.test"]))
        .err()
        .unwrap();
    assert!(matches!(e, EgressError::Files(_)), "{e}");
    assert_eq!(
        std::fs::read_to_string(ws.join(CA_FILE)).unwrap(),
        "planted"
    );
}

/// Security review L6: the interception is built before the CA files are written, so a session
/// whose leaves and credentials name different hosts leaves no file behind.
#[test]
fn a_refused_interception_writes_no_file() {
    let dir = scratch("unmatched");
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).unwrap();
    let (roots, _) = roots_file(&dir);
    let mut s = session(true, &["a.mock.test", "b.mock.test"]);
    s.grants.truncate(1);
    let e = starter(&dir, roots).prepare(&ws, s).err().unwrap();
    assert!(matches!(e, EgressError::Ca(CaError::Unmatched)), "{e}");
    assert!(entries(&ws).is_empty());
}

#[test]
fn a_session_flagged_for_a_ca_without_grant_hosts_is_refused() {
    let dir = scratch("nohosts");
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).unwrap();
    let (roots, _) = roots_file(&dir);
    let e = starter(&dir, roots)
        .prepare(&ws, session(true, &[]))
        .err()
        .unwrap();
    assert!(matches!(e, EgressError::Ca(CaError::NoHosts)), "{e}");
    assert!(entries(&ws).is_empty());
}
