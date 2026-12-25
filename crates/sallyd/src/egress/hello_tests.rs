#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
//! Unit tests of the client-hello check, no I/O. Hellos are built at test time by a rustls
//! client; the edge cases patch them at run time (no byte fixture).

use std::sync::Arc;

use super::*;

const HOST: &str = "a.mock.test";

fn config(sni: bool) -> Arc<rustls::ClientConfig> {
    let mut cfg =
        rustls::ClientConfig::builder_with_provider(crate::egress::server::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
    cfg.enable_sni = sni;
    Arc::new(cfg)
}

fn first_flight(
    cfg: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
) -> Vec<u8> {
    let mut conn = rustls::ClientConnection::new(cfg, name).unwrap();
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).unwrap();
    }
    out
}

/// The first flight of a TLS client (one client hello) naming `name`.
pub(crate) fn client_hello(name: &str) -> Vec<u8> {
    let name = rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap();
    first_flight(config(true), name)
}

/// A client hello with no server name extension at all.
pub(crate) fn nameless_hello() -> Vec<u8> {
    let name = rustls::pki_types::ServerName::try_from(HOST.to_owned()).unwrap();
    first_flight(config(false), name)
}

/// A client hello for an IP address (rustls sends no server name for one).
fn ip_hello() -> Vec<u8> {
    let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 215, 1));
    first_flight(
        config(true),
        rustls::pki_types::ServerName::IpAddress(ip.into()),
    )
}

/// `hello` with the one occurrence of `from` replaced by `to` (same length).
fn patched(hello: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let at: Vec<usize> = hello
        .windows(from.len())
        .enumerate()
        .filter(|(_, w)| *w == from)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 1, "one occurrence");
    let mut out = hello.to_vec();
    out[at[0]..at[0] + to.len()].copy_from_slice(to);
    out
}

fn be16(b: &[u8], at: usize) -> usize {
    usize::from(b[at]) << 8 | usize::from(b[at + 1])
}

/// A client hello for [`HOST`] whose wire form (record headers included) is exactly `total`
/// bytes: a padding extension (type 21) is added to the handshake message, which is then cut
/// into records of at most 16 KiB payload.
pub(crate) fn hello_of_length(total: usize) -> Vec<u8> {
    let wire = client_hello(HOST);
    assert_eq!(wire[0], 0x16, "one handshake record");
    let msg = &wire[5..];
    assert_eq!(be16(&wire, 3), msg.len(), "the whole hello in one record");
    let body = &msg[4..];
    // version (2), random (32), session id, cipher suites, compression, then the extensions.
    let mut at = 34;
    at += 1 + usize::from(body[at]);
    at += 2 + be16(body, at);
    at += 1 + usize::from(body[at]);
    let ext_len = be16(body, at);
    assert_eq!(at + 2 + ext_len, body.len(), "extensions end the hello");
    let records = total.div_ceil(5 + 16 * 1024);
    let msg_len = total - 5 * records;
    let pad = msg_len - msg.len() - 4;
    let mut new_body = body[..at].to_vec();
    new_body.extend_from_slice(&u16::try_from(ext_len + 4 + pad).unwrap().to_be_bytes());
    new_body.extend_from_slice(&body[at + 2..]);
    new_body.extend_from_slice(&[0, 21]);
    new_body.extend_from_slice(&u16::try_from(pad).unwrap().to_be_bytes());
    new_body.resize(new_body.len() + pad, 0);
    let len = u32::try_from(new_body.len()).unwrap().to_be_bytes();
    let mut new_msg = vec![1, len[1], len[2], len[3]];
    new_msg.extend_from_slice(&new_body);
    assert_eq!(new_msg.len(), msg_len);
    let mut out = Vec::with_capacity(total);
    for part in new_msg.chunks(16 * 1024) {
        out.extend_from_slice(&[0x16, 3, 1]);
        out.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
        out.extend_from_slice(part);
    }
    assert_eq!(out.len(), total);
    out
}

#[test]
fn a_hello_naming_the_host_passes() {
    assert_eq!(check(&client_hello(HOST), HOST), Verdict::Pass);
}

#[test]
fn a_hello_naming_another_host_is_a_mismatch_naming_it() {
    assert_eq!(
        check(&client_hello("b.mock.test"), HOST),
        Verdict::Refuse(Refused::ServerNameMismatch(Some("b.mock.test".into())))
    );
}

#[test]
fn no_server_name_and_an_ip_are_mismatches_without_a_name() {
    let none = Verdict::Refuse(Refused::ServerNameMismatch(None));
    assert_eq!(check(&nameless_hello(), HOST), none);
    assert_eq!(check(&ip_hello(), HOST), none);
}

/// Pins what the documents say: the name is compared as rustls reads it. If a dependency bump
/// changes either, this fails and the documents are revisited.
#[test]
fn rustls_reads_the_name_lower_cased_and_without_one_trailing_dot() {
    let upper = patched(&client_hello(HOST), HOST.as_bytes(), b"A.MOCK.TEST");
    assert_eq!(check(&upper, HOST), Verdict::Pass);
    let dotted = patched(
        &client_hello("a.mock.testx"),
        b"a.mock.testx",
        b"a.mock.test.",
    );
    assert_eq!(check(&dotted, HOST), Verdict::Pass);
}

#[test]
fn plain_bytes_are_not_tls() {
    for plain in [
        &b"GET / HTTP/1.1\r\nHost: a.mock.test\r\n\r\n"[..],
        b"SSH-2.0-x\r\n",
    ] {
        assert_eq!(
            check(plain, HOST),
            Verdict::Refuse(Refused::NotTls),
            "{plain:?}"
        );
    }
}

#[test]
fn too_few_bytes_to_judge_want_more() {
    assert_eq!(check(b"", HOST), Verdict::More);
    let hello = client_hello(HOST);
    assert_eq!(check(&hello[..hello.len() - 1], HOST), Verdict::More);
}

#[test]
fn a_hello_fed_in_any_two_pieces_passes_only_at_its_last_byte() {
    let hello = client_hello(HOST);
    for cut in 0..hello.len() {
        let mut c = Check::start();
        assert_eq!(c.feed(&hello[..cut], HOST), Verdict::More, "cut {cut}");
        assert_eq!(c.feed(&hello[cut..], HOST), Verdict::Pass, "cut {cut}");
    }
}

#[test]
fn a_spent_check_refuses_every_later_feed() {
    let hello = client_hello(HOST);
    let mut c = Check::start();
    assert_eq!(c.feed(&hello, HOST), Verdict::Pass);
    assert_eq!(c.feed(&hello, HOST), Verdict::Refuse(Refused::NotTls));
    let mut c = Check::start();
    assert_eq!(
        c.feed(b"GET / HTTP/1.1\r\n\r\n", HOST),
        Verdict::Refuse(Refused::NotTls)
    );
    assert_eq!(c.feed(&hello, HOST), Verdict::Refuse(Refused::NotTls));
}

#[test]
fn a_hello_of_exactly_max_hello_passes_and_one_byte_more_is_too_large() {
    let edge = hello_of_length(MAX_HELLO);
    assert_eq!(check(&edge, HOST), Verdict::Pass);
    let mut c = Check::start();
    let (a, b) = edge.split_at(MAX_HELLO / 2);
    assert_eq!(c.feed(a, HOST), Verdict::More);
    assert_eq!(c.feed(b, HOST), Verdict::Pass);
    let over = hello_of_length(MAX_HELLO + 1);
    assert_eq!(check(&over, HOST), Verdict::Refuse(Refused::HelloTooLarge));
    let mut c = Check::start();
    assert_eq!(c.feed(&over[..MAX_HELLO - 1], HOST), Verdict::More);
    assert_eq!(
        c.feed(&over[MAX_HELLO - 1..], HOST),
        Verdict::Refuse(Refused::HelloTooLarge)
    );
}

/// The guard against a read that takes nothing (rustls always takes a byte of a non-empty
/// slice, so `feed` cannot reach it): at the limit, none taken is `None`; one over, one byte.
#[test]
fn a_read_that_took_nothing_is_no_progress() {
    assert_eq!(progress(5, 5), None);
    assert_eq!(progress(5, 4), Some(1));
    assert_eq!(progress(4096, 0), Some(4096));
    assert_eq!(
        progress(0, 1),
        None,
        "more left than before is no progress either"
    );
}

#[test]
fn the_four_refusals_have_their_wire_forms_and_classes() {
    let table = [
        (Refused::NotTls, "not-tls", false),
        (
            Refused::ServerNameMismatch(None),
            "server-name-mismatch",
            false,
        ),
        (Refused::HelloTooLarge, "hello-too-large", true),
        (Refused::HelloTimeout, "hello-timeout", true),
    ];
    for (r, wire, limit) in table {
        assert_eq!(r.as_str(), wire);
        assert_eq!(r.is_limit(), limit, "{wire}");
    }
}
