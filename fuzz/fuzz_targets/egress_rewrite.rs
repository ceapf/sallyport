//! Fuzz target: arbitrary bytes, parsed as an HTTP/1.x head, through the intercepted tunnel's
//! request and response rewriting (Task 9a-2) and its `Host` check.
//!
//! Invariants: never panics. An accepted request head carries exactly one `Host`, equal to the
//! one rebuilt from the CONNECT authority; no dropped header survives (hop-by-hop, `Proxy-*`,
//! `Accept-Encoding`, `Expect`, the grant header, anything `Connection` names); never both
//! framing headers (in fact neither: the proxy's client frames the body); never `TRACE` or
//! `CONNECT`. An accepted response head has no hop-by-hop header, no `Proxy-*` and no framing
//! header but at most one `Content-Length`, and its input was never framed two ways (`Content-
//! Length` beside `Transfer-Encoding`, or a `Content-Length` other than one decimal value). What
//! the proxy reads from a response head's bytes, whether they name both framing headers, is the
//! answer of one pass over them, however they are cut; both names, or no answer, are refused.
#![no_main]
#![forbid(unsafe_code)]

use hyper::http::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::http::{Method, StatusCode, Uri, Version};
use libfuzzer_sys::fuzz_target;
use sallyd::egress::authority::{self, Authority};
use sallyd::egress::response_head::{HeadWatch, Names};
use sallyd::egress::rewrite;

mod oracle;

const GRANT: &str = "authorization";

fn headers(parsed: &[httparse::Header<'_>]) -> Option<HeaderMap> {
    let mut map = HeaderMap::new();
    for h in parsed {
        let name = HeaderName::from_bytes(h.name.as_bytes()).ok()?;
        let value = HeaderValue::from_bytes(h.value).ok()?;
        map.append(name, value);
    }
    Some(map)
}

fn connection_names(h: &HeaderMap) -> Vec<String> {
    h.get_all("connection")
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .map(|t| String::from_utf8_lossy(t.trim_ascii()).to_ascii_lowercase())
        .filter(|t| !t.is_empty() && t != "host")
        .collect()
}

fn check_request(data: &[u8], connect: &Authority) {
    let mut slots = [httparse::EMPTY_HEADER; 100];
    let mut req = httparse::Request::new(&mut slots);
    let Ok(httparse::Status::Complete(_)) = req.parse(data) else {
        return;
    };
    let (Some(method), Some(path), Some(minor)) = (req.method, req.path, req.version) else {
        return;
    };
    let Ok(method) = Method::from_bytes(method.as_bytes()) else {
        return;
    };
    let Ok(uri) = path.parse::<Uri>() else {
        return;
    };
    let Some(input) = headers(req.headers) else {
        return;
    };
    let version = if minor == 1 { Version::HTTP_11 } else { Version::HTTP_10 };
    let Ok(out) = rewrite::request(&method, version, &uri, &input, connect, &[GRANT.to_owned()])
    else {
        return;
    };
    let m = method.as_str();
    assert!(
        !m.eq_ignore_ascii_case("TRACE") && !m.eq_ignore_ascii_case("CONNECT"),
        "{m} accepted"
    );
    let hosts: Vec<_> = out.headers.get_all("host").iter().collect();
    assert_eq!(hosts.len(), 1, "not exactly one Host");
    assert_eq!(hosts[0].as_bytes(), authority::upstream_host(connect).as_bytes());
    for name in out.headers.keys() {
        let n = name.as_str();
        assert!(
            ![
                "connection", "keep-alive", "te", "trailer", "expect", "accept-encoding",
                "upgrade", "transfer-encoding", "content-length", "http2-settings", GRANT,
            ]
            .contains(&n),
            "{n} survived"
        );
        assert!(!n.starts_with("proxy-"), "{n} survived");
    }
    for named in connection_names(&input) {
        assert!(!out.headers.contains_key(named.as_str()), "{named} (named by Connection) survived");
    }
}

fn check_response(data: &[u8]) {
    let mut slots = [httparse::EMPTY_HEADER; 100];
    let mut resp = httparse::Response::new(&mut slots);
    let Ok(httparse::Status::Complete(_)) = resp.parse(data) else {
        return;
    };
    let Some(Ok(status)) = resp.code.map(StatusCode::from_u16) else {
        return;
    };
    let Some(input) = headers(resp.headers) else {
        return;
    };
    // Without an answer from the head's bytes, or with both names in them, nothing passes, though
    // the parsed head shows one framing only.
    for seen in [None, Some(Names::Both)] {
        assert!(rewrite::response(status, &input, seen).is_err(), "{seen:?} accepted");
    }
    let Ok(out) = rewrite::response(status, &input, Some(Names::NotBoth)) else {
        return;
    };
    assert_ne!(status, StatusCode::SWITCHING_PROTOCOLS);
    let lengths: Vec<_> = input.get_all("content-length").iter().collect();
    assert!(lengths.len() <= 1, "{} Content-Length accepted", lengths.len());
    if let Some(cl) = lengths.first() {
        assert!(!input.contains_key("transfer-encoding"), "Content-Length beside Transfer-Encoding");
        let b = cl.as_bytes();
        assert!(!b.is_empty() && b.iter().all(u8::is_ascii_digit), "Content-Length {cl:?} accepted");
    }
    assert!(out.get_all("content-length").iter().count() <= 1);
    for name in out.keys() {
        let n = name.as_str();
        assert!(
            !["connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade"].contains(&n),
            "{n} survived"
        );
        assert!(!n.starts_with("proxy-"), "{n} survived");
    }
    for named in connection_names(&input) {
        assert!(!out.contains_key(named.as_str()), "{named} (named by Connection) survived");
    }
}

/// The bound on a head here: small, so that inputs get past it.
const HEAD: usize = 512;

/// Which framing names the final head in `data` has, read in one pass over all of it.
fn names_at_once(mut data: &[u8]) -> Option<Names> {
    loop {
        let mut slots = [httparse::EMPTY_HEADER; 100];
        let mut head = httparse::Response::new(&mut slots);
        let Ok(httparse::Status::Complete(len)) = head.parse(data) else {
            return None;
        };
        if len > HEAD {
            return None;
        }
        let code = head.code?;
        if code != 101 && (100..200).contains(&code) {
            data = data.get(len..)?;
            continue;
        }
        let has = |name: &str| head.headers.iter().any(|h| h.name.to_ascii_lowercase() == name);
        let both = has("transfer-encoding") && has("content-length");
        return Some(if both { Names::Both } else { Names::NotBoth });
    }
}

/// The reader of a response head gives the one-pass answer, wherever the reads end.
fn check_names(data: &[u8]) {
    let wanted = names_at_once(data);
    let last = data.last().map_or(0, |b| usize::from(*b));
    for step in [data.len().max(1), 1 + last % 61, 1] {
        let watch = HeadWatch::idle(HEAD);
        watch.arm();
        for piece in data.chunks(step) {
            watch.push(piece);
        }
        assert_eq!(watch.names(), wanted, "in pieces of {step}");
    }
}

fuzz_target!(|data: &[u8]| {
    let connect = Authority {
        host: "api.mock.test".to_owned(),
        port: if data.first().is_some_and(|b| b & 1 == 1) { 8443 } else { 443 },
    };
    check_request(data, &connect);
    check_response(data);
    check_names(data);
    // The Host check on its own: never panics; an accepted value names the authority (the same
    // host after normalization, and the port rule), never a longer name.
    if authority::host_header(data, &connect).is_ok() {
        assert!(
            oracle::names_authority(data, &connect.host, connect.port),
            "accepted Host names another authority"
        );
    }
});
