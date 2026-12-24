//! Strict JSON for untrusted peers: `serde_json` keeps the last of two equal keys, so a peer
//! could show one value to a reader and another to the broker. This parse refuses an object
//! that repeats a key, at any depth (Task 7).
//!
//! [`read_within`] is the way in that takes [`Bounds`]: the size, the depth and the counts are
//! checked on the raw bytes, so nothing is built of an input past any of them. The harness's chat
//! body goes through it; an engine's reply will (TODO(#309)). [`parse`] is for callers that bound
//! their input themselves; a frame of `agent.sock` is one, its size and depth bounded and its
//! values not counted (TODO(#464)).

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use super::message::too_deep;

/// Parses `bytes` as one JSON value, refusing duplicate keys. Depth is bounded by the caller
/// before this runs.
///
/// # Errors
/// The parse error (malformed JSON, trailing bytes, or a repeated key).
pub fn parse(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    read::<Strict>(bytes).map(|Strict(v)| v)
}

/// One `T` and nothing after it.
fn read<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let v = T::deserialize(&mut de)?;
    de.end()?;
    Ok(v)
}

/// What one JSON text of a peer may hold; each is the largest accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Bytes.
    pub bytes: usize,
    /// Containers open at once. The parser has a limit of its own: more than 127 are
    /// [`Refused::Malformed`] whatever this says.
    pub depth: usize,
    /// [`Counts::nodes`].
    pub nodes: usize,
    /// [`Counts::objects`].
    pub objects: usize,
}

/// Why [`read_within`] refused a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// Over [`Bounds::bytes`].
    #[error("too large")]
    TooLarge,
    /// Over [`Bounds::depth`].
    #[error("nested too deep")]
    TooDeep,
    /// Over [`Bounds::nodes`] or [`Bounds::objects`].
    #[error("too many values")]
    TooMany,
    /// Not one JSON text, a repeated key, or not what the reader takes.
    #[error("malformed")]
    Malformed,
}

/// A type that keeps this module's rules when it is read: it refuses a repeated key and bad UTF-8
/// at any depth, in what it does not name too. [`read_within`] takes no other.
///
/// A derived `Deserialize` does not: what it does not name goes to serde's own skip, which
/// accepts both, and `Value` or a map keeps the last of two equal keys. So a type gets this only
/// with a visitor written by hand that refuses a repeat of every key and reads what it does not
/// name as [`Skip`], and with tests for a repeated unnamed key, and for a repeat and bad UTF-8
/// inside an unnamed member.
pub trait StrictRead: DeserializeOwned {}

impl StrictRead for Strict {}

impl StrictRead for Skip {}

/// Reads one `T` from `bytes` once their raw form is within `bounds`. `T` decides what is built:
/// [`Strict`] everything, [`Skip`] nothing. Tried by RT-INF-03 for a chat's body, and by
/// RT-INF-08 for an engine's reply and what is skipped in it.
///
/// # Errors
/// The first bound passed, or [`Refused::Malformed`]; the parser's own error, which may quote
/// the peer's text, is left out.
pub fn read_within<T: StrictRead>(bytes: &[u8], bounds: Bounds) -> Result<T, Refused> {
    if bytes.len() > bounds.bytes {
        return Err(Refused::TooLarge);
    }
    if too_deep(bytes, bounds.depth) {
        return Err(Refused::TooDeep);
    }
    let counts = count(bytes);
    if counts.nodes > bounds.nodes || counts.objects > bounds.objects {
        return Err(Refused::TooMany);
    }
    read(bytes).map_err(|_| Refused::Malformed)
}

/// What [`count`] found in a text's raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// Commas, `[` and `{` outside strings. Every value but the first of each array or object
    /// follows a comma, and every array and object opens once, so this is the count of values
    /// give or take one per container.
    pub nodes: usize,
    /// `{` outside strings: the objects.
    pub objects: usize,
}

/// The [`Counts`] of `bytes`. Malformed input may count wrongly; the parser refuses it
/// afterwards anyway.
#[must_use]
pub fn count(bytes: &[u8]) -> Counts {
    let mut nodes = 0usize;
    let mut objects = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b',' | b'[' => nodes = nodes.saturating_add(1),
            b'{' => {
                nodes = nodes.saturating_add(1);
                objects = objects.saturating_add(1);
            }
            _ => {}
        }
    }
    Counts { nodes, objects }
}

/// A value read under the strict rules and not built: a repeated key in it, at any depth, is
/// refused as in [`Strict`]. It holds the keys of the objects still open, and nothing after; the
/// parser itself holds one string at a time, when that has an escape in it.
// TODO(#309): the engine's reply reader is its caller.
#[cfg_attr(not(test), expect(dead_code, reason = "no engine reply is read yet"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Skip;

impl<'de> Deserialize<'de> for Skip {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(SkipVisitor)
    }
}

#[cfg_attr(not(test), expect(dead_code, reason = "no engine reply is read yet"))]
struct SkipVisitor;

impl<'de> Visitor<'de> for SkipVisitor {
    type Value = Skip;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON without repeated keys")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_str<E>(self, _: &str) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_unit<E>(self) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Skip, A::Error> {
        while let Some(Skip) = seq.next_element()? {}
        Ok(Skip)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Skip, A::Error> {
        let mut keys = HashSet::new();
        while let Some(k) = map.next_key::<String>()? {
            if !keys.insert(k) {
                return Err(de::Error::custom("repeated key"));
            }
            let Skip = map.next_value()?;
        }
        Ok(Skip)
    }
}

/// A [`Value`] that refused duplicate keys while it was built.
#[derive(Debug, Clone, PartialEq)]
pub struct Strict(pub Value);

impl<'de> de::Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON without repeated keys")
    }

    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }

    fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
        Ok(Value::Number(n.into()))
    }

    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(Value::Number(n.into()))
    }

    fn visit_f64<E: de::Error>(self, n: f64) -> Result<Value, E> {
        Number::from_f64(n)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number out of range"))
    }

    fn visit_str<E>(self, s: &str) -> Result<Value, E> {
        Ok(Value::String(s.to_owned()))
    }

    fn visit_string<E>(self, s: String) -> Result<Value, E> {
        Ok(Value::String(s))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom("repeated key"));
            }
            let Strict(v) = map.next_value()?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    /// What the visitor says it expects, as serde shows it in an error.
    struct Expecting;

    impl fmt::Display for Expecting {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            StrictVisitor.expecting(f)
        }
    }

    /// Proof of the `visit_unit` mutation exclusion (rule (i), `.cargo/mutants.toml`): the value
    /// it returns is `Value::default()`, so `Ok(Default::default())` is the same function.
    #[test]
    fn null_parses_to_the_default_value() {
        assert_eq!(parse(b"null").unwrap(), Value::Null);
        assert_eq!(Value::default(), Value::Null);
    }

    #[test]
    fn the_visitor_names_what_it_expects_and_takes_owned_strings() {
        assert_eq!(Expecting.to_string(), "JSON without repeated keys");
        // serde_json hands a slice's strings over borrowed; an owned one is kept as is.
        let v = StrictVisitor.visit_string::<serde_json::Error>("owned".to_owned());
        assert_eq!(v.unwrap(), json!("owned"));
    }

    #[test]
    fn values_parse_like_serde_json() {
        let text = r#"{"a":[1,-2,3.5,"s",true,false,null,{"b":{}}],"c":18446744073709551615}"#;
        assert_eq!(
            parse(text.as_bytes()).unwrap(),
            serde_json::from_str::<Value>(text).unwrap()
        );
        assert_eq!(parse(b" 3 ").unwrap(), json!(3));
    }

    #[test]
    fn a_repeated_key_is_refused_at_any_depth() {
        assert!(parse(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse(br#"{"x":[{"a":1,"b":{"c":1,"c":1}}]}"#).is_err());
        // Escapes that spell the same key are the same key (a backslash-u escape of `a`).
        let escaped = [&br#"{"a":1,""#[..], b"\\", br#"u0061":2}"#].concat();
        assert!(parse(&escaped).is_err());
        assert!(parse(br#"{"a":1,"A":2}"#).is_ok());
    }

    #[test]
    fn trailing_bytes_and_bad_utf8_are_refused() {
        assert!(parse(b"{} {}").is_err());
        assert!(parse(b"\"\xff\"").is_err());
        assert!(parse(b"").is_err());
    }

    /// Room for the edge cases below; each test narrows one bound.
    const WIDE: Bounds = Bounds {
        bytes: 1000,
        depth: 10,
        nodes: 100,
        objects: 10,
    };

    /// `text` read whole and read by a skip: the two agree on every refusal.
    fn both(text: &[u8], bounds: Bounds) -> Result<Value, Refused> {
        let built = read_within::<Strict>(text, bounds).map(|Strict(v)| v);
        let skipped = read_within::<Skip>(text, bounds);
        assert_eq!(built.clone().map(|_| Skip), skipped);
        built
    }

    /// Each bound at its edge is accepted, and one past it is refused by its own name.
    #[test]
    fn each_bound_holds_at_its_edge() {
        let text = br#"[{"a":1},{"b":[2]}]"#;
        let v = json!([{"a": 1}, {"b": [2]}]);
        // 19 bytes, three containers deep, five nodes (three `[`/`,`, two `{`), two objects.
        let exact = Bounds {
            bytes: 19,
            depth: 3,
            nodes: 5,
            objects: 2,
        };
        assert_eq!(both(text, exact), Ok(v));
        for (narrow, why) in [
            (Bounds { bytes: 18, ..exact }, Refused::TooLarge),
            (Bounds { depth: 2, ..exact }, Refused::TooDeep),
            (Bounds { nodes: 4, ..exact }, Refused::TooMany),
            (
                Bounds {
                    objects: 1,
                    ..exact
                },
                Refused::TooMany,
            ),
        ] {
            assert_eq!(both(text, narrow), Err(why), "{narrow:?}");
        }
    }

    /// The bounds come before the parse: a text past one of them is refused by the bound's name
    /// although it is not JSON either.
    #[test]
    fn a_bound_is_checked_before_the_text_is_parsed() {
        let bad = b"[[[[ ,,,, {{{{ no json";
        for (narrow, why) in [
            (Bounds { bytes: 5, ..WIDE }, Refused::TooLarge),
            (Bounds { depth: 3, ..WIDE }, Refused::TooDeep),
            (Bounds { nodes: 3, ..WIDE }, Refused::TooMany),
            (Bounds { objects: 3, ..WIDE }, Refused::TooMany),
            (WIDE, Refused::Malformed),
        ] {
            assert_eq!(both(bad, narrow), Err(why), "{narrow:?}");
        }
    }

    /// A text past several bounds is refused by the first of size, depth and counts.
    #[test]
    fn the_first_bound_passed_gives_the_reason() {
        let text = br#"[[[{"a":1},{"b":2}]]]"#;
        let none = Bounds {
            bytes: 0,
            depth: 0,
            nodes: 0,
            objects: 0,
        };
        let sized = Bounds {
            bytes: text.len(),
            ..none
        };
        let deep = Bounds { depth: 4, ..sized };
        for (bounds, why) in [
            (none, Refused::TooLarge),
            (sized, Refused::TooDeep),
            (deep, Refused::TooMany),
        ] {
            assert_eq!(both(text, bounds), Err(why), "{bounds:?}");
        }
    }

    /// The parser's own limit on open containers holds under a wider bound.
    #[test]
    fn a_wider_depth_than_the_parsers_is_malformed_past_it() {
        let nested = |n: usize| ["[".repeat(n), "]".repeat(n)].concat();
        let wide = Bounds {
            nodes: 1000,
            depth: 500,
            ..WIDE
        };
        assert!(both(nested(127).as_bytes(), wide).is_ok());
        assert_eq!(both(nested(128).as_bytes(), wide), Err(Refused::Malformed));
    }

    /// An escaped backslash does not escape the quote after it: what follows the string counts.
    #[test]
    fn a_string_that_ends_in_a_backslash_ends() {
        let counts = Counts {
            nodes: 4,
            objects: 1,
        };
        assert_eq!(count(br#"["\\",[{}]]"#), counts);
    }

    /// Brackets, braces and commas inside strings, past an escaped quote too, count for nothing.
    #[test]
    fn a_strings_contents_are_not_counted() {
        let quoted = br#"{"messages":[{"role":"user","content":"[{,:,}]\",[{"}]}"#;
        assert_eq!(
            count(quoted),
            Counts {
                nodes: 4,
                objects: 2
            }
        );
    }

    /// A skipped value keeps the strict rules: every kind of value passes, and a repeated key at
    /// any depth, bad UTF-8, a number out of range and trailing bytes are refused.
    #[test]
    fn a_skip_is_as_strict_as_a_build() {
        let every =
            r#"{"a":[1,-2,3.5,"s","\n",true,false,null,{"b":{}}],"c":18446744073709551615}"#;
        assert!(both(every.as_bytes(), WIDE).is_ok());
        // Integers past 64 bits, each way, are read as floats.
        assert!(both(b"[18446744073709551616,-9223372036854775809]", WIDE).is_ok());
        let escaped = [&br#"{"a":1,""#[..], b"\\", br#"u0061":2}"#].concat();
        for bad in [
            &br#"{"a":1,"a":2}"#[..],
            br#"{"x":[{"a":1,"b":{"c":1,"c":1}}]}"#,
            &escaped,
            b"\"\xff\"",
            b"1e999",
            b"{} {}",
            b"[1,]",
            b"",
        ] {
            assert_eq!(both(bad, WIDE), Err(Refused::Malformed), "{bad:?}");
        }
        // The same key in two objects, one closed or one inside the other, is no repeat.
        assert!(both(br#"[{"a":{"a":1}},{"a":2}]"#, WIDE).is_ok());
    }

    #[test]
    fn the_skip_names_what_it_expects() {
        struct Shown;
        impl fmt::Display for Shown {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                SkipVisitor.expecting(f)
            }
        }
        assert_eq!(Shown.to_string(), "JSON without repeated keys");
    }
}
