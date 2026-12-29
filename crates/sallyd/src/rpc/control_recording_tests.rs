#![allow(clippy::unwrap_used)]

use serde_json::{Map, Value, json};

use super::super::control_create::CreateCall;
use super::*;

const KEY: &str = "00ff10a90000000000000000000000000000000000000000000000000000007f";
/// Two texts in the form of a public key.
const PUBLIC: [&str; 2] = ["age1pq1abc", "age1pq1abd"];

fn params() -> RecordingParams {
    RecordingParams {
        key: KEY.to_owned(),
        locked: "0aff".to_owned(),
        public_key_sha256: recording_key_fingerprint(PUBLIC[0]).as_hex().to_owned(),
    }
}

fn call() -> RecordingCall {
    RecordingCall::admit(params()).unwrap()
}

fn config(key: Option<&str>) -> Config {
    let mut config = Config::default();
    config.recording.public_key = key.map(ToOwned::to_owned);
    config
}

#[test]
fn a_recording_is_admitted_as_its_bytes() {
    let call = call();
    let mut want = [0; KEY_BYTES];
    want[..4].copy_from_slice(&[0, 0xff, 0x10, 0xa9]);
    want[31] = 0x7f;
    assert_eq!(*call.key.expose(), want);
    assert_eq!(call.locked, [0x0a, 0xff]);
    assert_eq!(call.public, recording_key_fingerprint(PUBLIC[0]));
    // Its longest and its shortest locked copy.
    for bytes in [1, MAX_LOCKED] {
        let locked = "0a".repeat(bytes);
        let call = RecordingCall::admit(RecordingParams { locked, ..params() });
        assert_eq!(call.unwrap().locked, vec![0x0a; bytes]);
    }
}

/// A part that is not in its form is `invalid-params`, whichever it is.
#[test]
fn a_part_out_of_its_form_is_refused() {
    let digits = |n: usize| "a".repeat(n);
    let refused = |p: RecordingParams| {
        let refused = RecordingCall::admit(p).map(|_| ());
        assert!(matches!(refused, Err(NotAdmitted::InvalidParams)));
    };
    for key in [
        String::new(),
        digits(62),
        digits(63),
        digits(65),
        digits(66),
        digits(63) + "A",
        digits(63) + "g",
        "/".repeat(64),
        ":".repeat(64),
        "`".repeat(64),
    ] {
        refused(RecordingParams { key, ..params() });
    }
    for locked in [
        String::new(),
        digits(1),
        digits(3),
        "0G".to_owned(),
        digits(2 * MAX_LOCKED + 2),
    ] {
        refused(RecordingParams { locked, ..params() });
    }
    for public_key_sha256 in [String::new(), digits(63), digits(65), digits(63) + "A"] {
        refused(RecordingParams {
            public_key_sha256,
            ..params()
        });
    }
}

/// The whole create: each part of `recording` is required, no other is taken, nor an array of them;
/// null is none. The request's entry says that there was a key, and has no part of it.
#[test]
fn a_create_takes_a_recording_in_its_one_form() {
    let create = |recording: Option<Value>| {
        let mut m = Map::new();
        m.insert("manifest".into(), "x".into());
        m.extend(recording.map(|r| ("recording".to_owned(), r)));
        CreateCall::admit(m)
    };
    let whole = json!(params());
    let args = |call: &CreateCall| {
        let mut m = Map::new();
        call.request_args(&mut m);
        Value::Object(m)
    };
    let kept = create(Some(whole.clone())).unwrap();
    assert!(kept.recording.is_some());
    assert_eq!(args(&kept)["recording_key"], true);
    for part in ["key", "locked", "public_key_sha256"] {
        let text = whole[part].as_str().unwrap();
        assert!(!args(&kept).to_string().contains(text), "{part}");
        let mut less = whole.clone();
        less.as_object_mut().unwrap().remove(part);
        assert!(create(Some(less)).is_err(), "{part}");
        let mut null = whole.clone();
        null[part] = Value::Null;
        assert!(create(Some(null)).is_err(), "{part}");
    }
    let mut more = whole.clone();
    more["more"] = 1.into();
    assert!(create(Some(more)).is_err());
    let array: Vec<_> = whole.as_object().unwrap().values().cloned().collect();
    assert!(create(Some(array.into())).is_err());
    for none in [None, Some(Value::Null)] {
        let plain = create(none).unwrap();
        assert!(plain.recording.is_none());
        assert_eq!(args(&plain).get("recording_key"), None);
    }
}

/// The setting and the key come together, with a model of the library.
#[test]
fn a_recording_needs_its_setting_its_key_and_a_model() {
    use AuditRecord::{Conversation, None as Off};

    assert!(matches!(asked(Off, None, true), Ok(None)));
    assert!(matches!(asked(Off, None, false), Ok(None)));
    assert!(matches!(
        asked(Conversation, Some(call()), true),
        Ok(Some(_))
    ));
    let refused = |record, call, library| asked(record, call, library).unwrap_err();
    for library in [true, false] {
        let e = refused(Off, Some(call()), library);
        assert_eq!((e.reason(), e), ("recording-not-asked", Refused::NotAsked));
    }
    let e = refused(Conversation, None, true);
    assert_eq!((e.reason(), e), ("recording-needs-key", Refused::NoKey));
    for call in [None, Some(call())] {
        let e = refused(Conversation, call, false);
        assert_eq!((e.reason(), e), ("recording-needs-model", Refused::NoModel));
    }
}

/// The key that the client names has to be the configured one, which is what the session logs.
#[test]
fn the_clients_key_is_the_configured_one_or_the_create_is_refused() {
    let path = Path::new("/c/config.toml");
    let start = call().matched(Ok(config(Some(PUBLIC[0]))), path).unwrap();
    assert_eq!(start.configured, recording_key_fingerprint(PUBLIC[0]));
    assert_eq!(start.locked, [0x0a, 0xff]);
    assert_eq!(start.key.expose(), call().key.expose());

    let e = call().matched(Ok(config(Some(PUBLIC[1]))), path);
    let e = e.unwrap_err();
    assert_eq!(e.reason(), "recording-key-differs");
    let [client, configured] = PUBLIC.map(recording_key_fingerprint);
    assert_eq!(
        e.to_string(),
        format!(
            "the client locked to the key {client}, and sallyd's is {configured}, from {}",
            path.display()
        )
    );

    let e = call().matched(Ok(config(None)), path).unwrap_err();
    assert_eq!(e.reason(), "recording-not-configured");
    assert!(e.to_string().starts_with("/c/config.toml: "), "{e}");

    let unread = ReadConfigError {
        path: "/c/config.toml".into(),
        msg: "is not UTF-8 text".into(),
    };
    let e = call().matched(Err(unread), path).unwrap_err();
    assert_eq!(e.reason(), "recording-config");
    assert_eq!(e.to_string(), "/c/config.toml: is not UTF-8 text");
}

#[test]
fn nothing_prints_the_key() {
    let (params, call) = (format!("{:?}", params()), format!("{:?}", call()));
    assert!(
        !params.contains(KEY) && !params.contains("0aff"),
        "{params}"
    );
    assert!(
        call.contains("redacted") && !call.contains("255, 16"),
        "{call}"
    );
}
