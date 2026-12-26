#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;

use super::*;
use crate::audit::Redactor;
use crate::audit::declared::{Piece, collides};
use crate::text::Quote;

const BIG: usize = 5_000;

/// Every style, each at the cap's size.
const STYLES: [Style; 6] = [
    Style::Hex { max: 4096 },
    Style::HexCounted { max: 4096 },
    Style::Text {
        max: 4096,
        quote: Quote::None,
    },
    Style::Text {
        max: 4096,
        quote: Quote::Hex,
    },
    Style::Text {
        max: 4096,
        quote: Quote::Backslash,
    },
    Style::Plain { max: 4096 },
];

fn styled(key: &'static str, raw: &str, style: Style, cut_key: Option<&'static str>) -> Declared {
    Declared {
        key,
        shape: Shape::Styled {
            raw: Arc::from(raw),
            style,
            cut_key,
        },
    }
}

fn plain(key: &'static str, raw: &str) -> Declared {
    styled(key, raw, Style::Plain { max: 4096 }, None)
}

fn list(key: &'static str, raws: &[&str], style: Style) -> Declared {
    Declared {
        key,
        shape: Shape::List {
            raws: raws.iter().map(|&r| Arc::from(r)).collect(),
            style,
        },
    }
}

fn pieces(key: &'static str, raw: &str, max: usize) -> Declared {
    Declared {
        key,
        shape: Shape::Pieces {
            pieces: vec![Piece::Literal("run ".into()), Piece::Raw(Arc::from(raw))],
            max,
        },
    }
}

/// [`stored`] under `r` alone.
fn store_with(args: &Value, texts: &[Declared], r: &Redactor) -> Stored {
    stored(args, texts, &r.with_own(&[]), &Map::new())
}

fn store(args: &Value, texts: &[Declared]) -> Stored {
    store_with(args, texts, &Redactor::default())
}

/// The stored args fit, `args_sha256` hashes them, and `fitted` names the whole args.
fn check_fitted(s: &Stored, args: &Value, texts: &[Declared]) {
    let line = serialized(&s.args);
    assert!(line.len() <= MAX_ARGS_BYTES, "{} bytes", line.len());
    assert_eq!(s.sha256, sha256_hex(line.as_bytes()));
    let whole = serialized(&super::super::declared::resolve(
        args,
        texts,
        &Redactor::default().with_own(&[]),
    ));
    assert!(whole.len() > MAX_ARGS_BYTES);
    assert_eq!(s.args[FITTED_KEY]["bytes"], whole.len());
    assert_eq!(s.args[FITTED_KEY]["sha256"], sha256_hex(whole.as_bytes()));
}

/// At the cap the args are stored as resolved, with no `fitted`; one byte more and they are
/// fitted.
#[test]
fn args_at_the_cap_are_stored_as_resolved() {
    for (n, fitted) in [(MAX_ARGS_BYTES - 8, false), (MAX_ARGS_BYTES - 7, true)] {
        let args = json!({ "a": "x".repeat(n) });
        let s = store(&args, &[]);
        let whole = serialized(&args);
        assert_eq!(whole.len(), n + 8);
        assert_eq!(s.args.get(FITTED_KEY).is_some(), fitted, "{n}");
        if fitted {
            check_fitted(&s, &args, &[]);
        } else {
            assert_eq!(s.args, args);
            assert_eq!(s.sha256, sha256_hex(whole.as_bytes()));
        }
    }
}

/// Two long texts share what the cap leaves equally; the daemon's args stay whole; the cut flag
/// says the text was cut.
#[test]
fn two_long_texts_share_the_cap_equally() {
    let args = json!({ "container": "c", "reason": "start-failed" });
    let texts = [
        styled(
            "detail",
            &"d".repeat(BIG),
            Style::Plain { max: 4096 },
            Some("detail_cut"),
        ),
        plain("cleanup", &"e".repeat(BIG)),
    ];
    let s = store(&args, &texts);
    check_fitted(&s, &args, &texts);
    assert_eq!(s.args["container"], "c");
    assert_eq!(s.args["reason"], "start-failed");
    assert_eq!(s.args["detail_cut"], true);
    let (d, e) = (
        s.args["detail"].as_str().unwrap(),
        s.args["cleanup"].as_str().unwrap(),
    );
    assert!(d.starts_with("ddd") && e.starts_with("eee"), "{d} {e}");
    assert!(d.len().abs_diff(e.len()) <= 2, "{} {}", d.len(), e.len());
    assert!(
        serialized(&s.args).len() > MAX_ARGS_BYTES - 8,
        "the cap is used"
    );
}

/// A text under its share keeps all of it, and passes what it does not use to the next.
#[test]
fn a_short_text_passes_its_unused_share_on() {
    let args = json!({ "container": "c" });
    let short = "s".repeat(100);
    let texts = [plain("long", &"l".repeat(BIG)), plain("short", &short)];
    let s = store(&args, &texts);
    check_fitted(&s, &args, &texts);
    assert_eq!(s.args["short"], short.as_str());
    let long = s.args["long"].as_str().unwrap();
    assert!(long.len() > MAX_ARGS_BYTES - 400, "{}", long.len());
}

/// A text of control bytes, six JSON bytes each, is fitted by the bytes the line holds, in
/// every style.
#[test]
fn control_bytes_are_fitted_by_their_json_size() {
    let raw = "\u{1}".repeat(3_000);
    for style in STYLES {
        let args = json!({ "container": "c" });
        let texts = [styled("detail", &raw, style, None)];
        let s = store(&args, &texts);
        check_fitted(&s, &args, &texts);
        assert_eq!(s.args["container"], "c", "{style:?}");
        assert!(s.args["detail"].as_str().is_some(), "{style:?}");
    }
}

/// A form of a secret where the fit's cut falls is masked before the cut, in every style and
/// shape: no 8-byte run of the value is stored.
#[test]
fn a_form_where_the_fit_cuts_is_never_split() {
    let value = "zq8wv7xr6ty5ps4n";
    let r = Redactor::new([("S", value)]);
    for lead in (1_000..4_200).step_by(97) {
        let raw = format!("{}{value}{}", "a".repeat(lead), "b".repeat(BIG));
        let mut shapes: Vec<Declared> = STYLES
            .iter()
            .map(|&st| styled("t", &raw, st, Some("t_cut")))
            .collect();
        shapes.push(list("t", &[&raw, "k"], Style::Hex { max: 4096 }));
        shapes.push(pieces("t", &raw, 4096));
        for d in shapes {
            let s = store_with(&json!({ "container": "c" }), &[d], &r);
            let line = serialized(&s.args);
            assert!(line.len() <= MAX_ARGS_BYTES);
            for run in value.as_bytes().windows(8) {
                let run = std::str::from_utf8(run).unwrap();
                assert!(!line.contains(run), "{lead}: {run} in {line}");
            }
        }
    }
}

/// A cut is measured as it is stored, after the whole-args pass: a text whose escaping spells a
/// form (a quote shown as `\x22` before the rest of a secret) grows under the pass, and the fit
/// still keeps the daemon's args instead of falling back to the whole-args marker.
#[test]
fn a_cut_is_measured_after_the_whole_args_pass() {
    let rest = "ab12cd34ef56gh78";
    let value = format!("x22{rest}");
    let name = "A_LONG_SECRET_NAME_SO_ITS_MARKER_OUTGROWS_THE_FORM";
    let r = Redactor::new([(name, value.as_str())]);
    let raw = format!("\"{rest}").repeat(400);
    assert!(!raw.contains(&value));
    let style = Style::Text {
        max: 4096,
        quote: Quote::Hex,
    };
    let texts = [styled("t", &raw, style, Some("t_cut"))];
    let s = store_with(&json!({ "container": "c" }), &texts, &r);
    let line = serialized(&s.args);
    assert!(line.len() <= MAX_ARGS_BYTES, "{} bytes", line.len());
    assert_eq!(s.args["container"], "c", "{line}");
    assert!(s.args.get(FITTED_KEY).is_some(), "{line}");
    let t = s.args["t"].as_str().unwrap();
    assert!(t.contains(&format!("[REDACTED:{name}]")), "{line}");
    // The whole value, not 8-byte runs of it: the masked text held no form, so the cut may end
    // in part of a spelling the escape made (`\x22` and the rest), which no guarantee covers.
    assert!(!t.contains(&value), "{line}");
    assert_eq!(s.args["t_cut"], true);
}

/// The fitted args go through the whole-args pass: a live secret in an undeclared value and in
/// an undeclared key of a fitted entry is masked like a declared text's.
#[test]
fn a_fitted_entrys_undeclared_args_are_masked() {
    let value = "zq8wv7xr6ty5ps4n";
    let r = Redactor::new([("S", value)]);
    let args = json!({ "host": format!("{value}.h.test"), value: "a key", "container": "c" });
    let texts = [plain("detail", &"d".repeat(BIG))];
    let s = store_with(&args, &texts, &r);
    let line = serialized(&s.args);
    assert!(s.args.get(FITTED_KEY).is_some(), "{line}");
    assert!(line.len() <= MAX_ARGS_BYTES);
    for run in value.as_bytes().windows(8) {
        let run = std::str::from_utf8(run).unwrap();
        assert!(!line.contains(run), "{run} in {line}");
    }
    assert_eq!(s.args["host"], "[REDACTED:S].h.test");
    assert_eq!(s.args["[REDACTED:S]"], "a key");
}

/// A list keeps its length and order; each element is fitted on its own.
#[test]
fn a_list_keeps_its_length_and_order() {
    let args = json!({ "container": "c" });
    let texts = [list(
        "keys",
        &[&"a".repeat(BIG), "b", &"c".repeat(BIG)],
        Style::HexCounted { max: 4096 },
    )];
    let s = store(&args, &texts);
    check_fitted(&s, &args, &texts);
    let keys = s.args["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 3);
    assert!(keys[0].as_str().unwrap().starts_with("aaa"));
    assert_eq!(keys[1], "b");
    assert!(keys[2].as_str().unwrap().starts_with("ccc"));
}

/// A composite text is cut by its own cut, with its tail naming the whole masked text.
#[test]
fn a_composite_text_is_cut_with_its_own_tail() {
    let args = json!({ "container": "c" });
    let raw = "p".repeat(BIG);
    let texts = [pieces("action", &raw, BIG * 2)];
    let s = store(&args, &texts);
    check_fitted(&s, &args, &texts);
    let shown = s.args["action"].as_str().unwrap();
    let whole = format!("run {raw}");
    let sha = sha256_hex(whole.as_bytes());
    assert!(shown.starts_with("run ppp"), "{shown}");
    assert!(shown.ends_with(&format!("sha256 {sha})")), "{shown}");
}

/// When the daemon's own args leave no room, the largest undeclared value is replaced by a
/// marker of its own; its key and the other args stay, and the declared text is still a
/// string.
#[test]
fn an_oversized_undeclared_value_gets_a_marker_of_its_own() {
    let body = "y".repeat(BIG);
    let args = json!({ "body": body, "container": "c", "extra": "z".repeat(3_000) });
    let texts = [plain("detail", &"d".repeat(BIG))];
    let s = store(&args, &texts);
    check_fitted(&s, &args, &texts);
    assert_eq!(s.args["body"]["truncated"], true);
    assert_eq!(
        s.args["body"]["bytes"],
        serialized(&Value::from(body)).len()
    );
    assert_eq!(s.args["container"], "c");
    assert_eq!(
        s.args["extra"],
        "z".repeat(3_000).as_str(),
        "only the largest is replaced"
    );
    assert!(s.args["detail"].as_str().is_some());
}

/// The whole args become the marker only when the keys alone overflow, or the args are not an
/// object; `args_sha256` is then of the whole args.
#[test]
fn the_whole_marker_only_when_nothing_else_fits() {
    let many: Map<String, Value> = (0..1_000)
        .map(|i| (format!("key{i:05}"), Value::from("x")))
        .collect();
    for args in [Value::Object(many), Value::from("w".repeat(BIG))] {
        let s = store(&args, &[]);
        let whole = serialized(&args);
        assert_eq!(s.args, truncation_marker(whole.len()));
        assert_eq!(s.sha256, sha256_hex(whole.as_bytes()));
    }
}

/// Null args with an over-cap declared text are fitted as an object of the texts, never the
/// whole marker.
#[test]
fn null_args_with_a_long_text_are_fitted() {
    let texts = [plain("detail", &"d".repeat(BIG))];
    let s = store(&Value::Null, &texts);
    check_fitted(&s, &Value::Null, &texts);
    assert!(s.args["detail"].as_str().unwrap().starts_with("ddd"));
}

/// A value is replaced by its marker only when it is longer. The one size at which a value is
/// as long as its marker is 29 bytes: replacing such a value changes no size, so whether the
/// args fit is the same, and every later candidate is no longer than its own marker. So `>`
/// and `>=` there store the same args.
#[test]
fn a_value_as_long_as_its_marker_is_the_only_tie() {
    let ties: Vec<usize> = (0..100_000)
        .filter(|&n| serialized(&truncation_marker(n)).len() == n)
        .collect();
    assert_eq!(ties, [29]);
    let shorter = (0..100_000).filter(|&n| n < serialized(&truncation_marker(n)).len());
    assert_eq!(shorter.max(), Some(28));
}

/// No builder may use the writer's own key, as an arg or as a declared text.
#[test]
fn the_fitted_key_is_refused_from_a_builder() {
    assert!(collides(&json!({ "fitted": 1 }), &[]));
    assert!(collides(&Value::Null, &[plain("fitted", "x")]));
    assert!(collides(
        &Value::Null,
        &[styled("t", "x", Style::Plain { max: 1 }, Some("fitted"))]
    ));
    assert!(!collides(&json!({ "fitted_not": 1 }), &[plain("t", "x")]));
}
