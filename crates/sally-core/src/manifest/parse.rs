//! YAML → [`Manifest`] with hard resource limits (RT-MAN-01).
//!
//! Manifests use a deliberately small YAML subset: one document, no anchors/aliases/merge keys,
//! no duplicate keys. Everything outside that subset is a `syntax` error, which removes the
//! alias-bomb class entirely instead of budgeting it.
#![deny(clippy::indexing_slicing)]

use serde_saphyr::{Budget, DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy, Options};

use super::diag::{Code, Rejected};
use super::types::Manifest;

/// Maximum manifest size in bytes. Real manifests are a few KiB.
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// Parser limits. Values are far above any legitimate manifest and far below anything that
/// costs measurable time or memory.
fn options() -> Options {
    let mut budget = Budget::default();
    budget.max_events = 50_000;
    budget.max_aliases = 0;
    budget.max_anchors = 0;
    budget.max_depth = 16;
    budget.max_documents = 1;
    budget.max_nodes = 20_000;
    budget.max_reader_input_bytes = Some(MAX_MANIFEST_BYTES);

    let mut opts = Options::default();
    opts.budget = Some(budget);
    opts.duplicate_keys = DuplicateKeyPolicy::Error;
    opts.merge_keys = MergeKeyPolicy::Error;
    opts.with_snippet = false;
    // What you see is what you get: no YAML 1.1 `yes`/`on` booleans, no numbers or booleans
    // where a string is expected, no custom tags, and `!!binary` never decodes into a string.
    opts.strict_booleans = true;
    opts.no_schema = true;
    opts.reject_unsupported_tags = true;
    opts.reject_tagged_field_names = true;
    opts.ignore_binary_tag_for_string = true;
    opts.non_finite_float_policy = NonFiniteFloatPolicy::Reject;
    opts
}

/// Parses manifest bytes. Checks size and UTF-8 before handing anything to the YAML parser.
///
/// # Errors
/// [`Rejected`] with exactly one error: `too-large`, `syntax`, or `schema` (with field path).
pub fn parse_bytes(bytes: &[u8]) -> Result<Manifest, Rejected> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(Rejected::single(
            "",
            Code::TooLarge,
            format!(
                "manifest is {} bytes; the limit is {MAX_MANIFEST_BYTES}",
                bytes.len()
            ),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| Rejected::single("", Code::Syntax, format!("not UTF-8: {e}")))?;
    parse(text)
}

/// Parses manifest text.
///
/// # Errors
/// [`Rejected`] with exactly one error: `too-large`, `syntax`, or `schema` (with field path).
pub fn parse(text: &str) -> Result<Manifest, Rejected> {
    if text.len() > MAX_MANIFEST_BYTES {
        return Err(Rejected::single(
            "",
            Code::TooLarge,
            format!(
                "manifest is {} bytes; the limit is {MAX_MANIFEST_BYTES}",
                text.len()
            ),
        ));
    }
    // serde_path_to_error knows the field path of a schema error; serde-saphyr's own error
    // knows the line/column. The closure smuggles the path out alongside the parser error.
    let mut schema_path: Option<String> = None;
    let result = serde_saphyr::with_deserializer_from_str_with_options(text, options(), |de| {
        serde_path_to_error::deserialize::<_, Manifest>(de).map_err(|e| {
            schema_path = Some(shown_path(e.path()));
            e.into_inner()
        })
    });
    result.map_err(|e| {
        let code = if is_syntax_error(&e) {
            Code::Syntax
        } else {
            Code::Schema
        };
        // An unknown segment is shown as "?"; any deeper path is kept even for syntax errors (a
        // duplicate key is more useful as `runtime.pids` than as nothing).
        let path = schema_path
            .map(|p| p.trim_end_matches(".?").trim_end_matches('?').to_owned())
            .unwrap_or_default();
        Rejected::single(path, code, said(&e))
    })
}

/// The path a schema error names, `a.b[0].c`, with a map key that is not a plain name (ASCII
/// letters, digits, `_`, `-`) shown as `<key>`: a key the manifest gave that failed its check is
/// never echoed (RT-SEC-08, #195). A plain key that looks like a token is masked by the
/// diagnostic like any path segment.
fn shown_path(p: &serde_path_to_error::Path) -> String {
    use serde_path_to_error::Segment;
    let plain = |k: &str| {
        !k.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    let mut out = String::new();
    for s in p.iter() {
        let name = match s {
            Segment::Seq { index } => {
                out.push_str(&format!("[{index}]"));
                continue;
            }
            Segment::Map { key } if plain(key) => key.as_str(),
            // No manifest field is an externally tagged enum, so an enum segment is never a
            // field's name: it is shown as a key.
            Segment::Map { .. } | Segment::Enum { .. } => "<key>",
            Segment::Unknown => "?",
        };
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(name);
    }
    out
}

/// What a diagnostic says of `e`, without any text of the manifest it carries (RT-SEC-08,
/// #195): a value, a field or a key the schema refused is named by the path, and the message
/// gives the reason and what the schema expected. A YAML-level error that carries no manifest
/// text is shown whole; any other kind, one a later serde-saphyr adds included, by a fixed
/// sentence. The location is kept.
fn said(e: &serde_saphyr::Error) -> String {
    use serde_saphyr::Error as E;
    let what = match e {
        E::SerdeInvalidType { expected, .. } => format!("wrong type, expected {expected}"),
        E::SerdeInvalidValue { expected, .. } => format!("invalid value, expected {expected}"),
        E::SerdeUnknownVariant { expected, .. } => {
            format!("unknown value, expected one of {}", expected.join(", "))
        }
        E::SerdeUnknownField { expected, .. } => {
            format!("unknown field, expected one of {}", expected.join(", "))
        }
        E::DuplicateMappingKey { .. } => "duplicate mapping key".to_owned(),
        E::UnsupportedTag { .. } => "unsupported tag".to_owned(),
        E::QuotingRequired { .. } => "must be quoted".to_owned(),
        // No manifest text in these: the parser's own messages, limits and fixed names.
        E::ExternalMessage { .. }
        | E::Unexpected { .. }
        | E::Eof { .. }
        | E::MultipleDocuments { .. }
        | E::MergeKeyNotAllowed { .. }
        | E::MergeValueNotMapOrSeqOfMaps { .. }
        | E::UnexpectedSequenceEnd { .. }
        | E::UnexpectedMappingEnd { .. }
        | E::UnexpectedContainerEndWhileSkippingNode { .. }
        | E::UnexpectedContainerEndWhileReadingKeyNode { .. }
        | E::ContainerEndMismatch { .. }
        | E::InvalidUtf8Input
        | E::UnknownAnchor { .. }
        | E::AliasReplayCounterOverflow { .. }
        | E::AliasReplayLimitExceeded { .. }
        | E::AliasExpansionLimitExceeded { .. }
        | E::AliasReplayStackDepthExceeded { .. }
        | E::FoldedBlockScalarMustIndentContent { .. }
        | E::IndentationError { .. }
        | E::Budget { .. }
        | E::InvalidScalar { .. }
        | E::InvalidBooleanStrict { .. }
        | E::SerdeMissingField { .. }
        | E::NullIntoString { .. } => return e.to_string(),
        // The code still tells syntax from schema.
        _ => "cannot be read here".to_owned(),
    };
    match e.location() {
        Some(l) => format!("{what} at line {}, column {}", l.line(), l.column()),
        None => what,
    }
}

/// YAML-level and resource-budget failures. Everything else, including any variant a future
/// serde-saphyr adds, counts as a schema error so it keeps its field path.
fn is_syntax_error(e: &serde_saphyr::Error) -> bool {
    use serde_saphyr::Error as E;
    matches!(
        e,
        E::ExternalMessage { .. }
            | E::Eof { .. }
            | E::MultipleDocuments { .. }
            | E::MergeKeyNotAllowed { .. }
            | E::MergeValueNotMapOrSeqOfMaps { .. }
            | E::UnexpectedSequenceEnd { .. }
            | E::UnexpectedMappingEnd { .. }
            | E::UnexpectedContainerEndWhileSkippingNode { .. }
            | E::UnexpectedContainerEndWhileReadingKeyNode { .. }
            | E::ContainerEndMismatch { .. }
            | E::InvalidUtf8Input
            | E::DuplicateMappingKey { .. }
            | E::UnknownAnchor { .. }
            | E::AliasError { .. }
            | E::AliasReplayCounterOverflow { .. }
            | E::AliasReplayLimitExceeded { .. }
            | E::AliasExpansionLimitExceeded { .. }
            | E::AliasReplayStackDepthExceeded { .. }
            | E::FoldedBlockScalarMustIndentContent { .. }
            | E::IndentationError { .. }
            | E::Budget { .. }
            | E::IOError { .. }
            | E::UnsupportedTag { .. }
            | E::TaggedStructFieldName { .. }
    )
}

/// Serializes a manifest to canonical YAML. Parsing the output yields an equal [`Manifest`].
///
/// # Errors
/// Only if the serializer fails, which indicates a bug.
pub fn to_yaml(m: &Manifest) -> Result<String, serde_saphyr::ser::Error> {
    serde_saphyr::to_string(m)
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde::de::IgnoredAny;

    use super::{Code, MAX_MANIFEST_BYTES, options, parse};

    /// `text` read under the manifest's options into a type that takes any YAML, so only the
    /// options' own limits can refuse it: through [`super::parse`] a deep or aliased value meets
    /// the manifest's schema first (an unknown field, or a list where a string goes), which
    /// would refuse it whatever the limits said. The error's text when refused.
    fn untyped(text: &str) -> Result<(), String> {
        serde_saphyr::with_deserializer_from_str_with_options(text, options(), |de| {
            IgnoredAny::deserialize(de)
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// `n` sequences nested in one mapping value: depth `n + 1`.
    fn sequences(n: usize) -> String {
        format!("x: {}{}\n", "[".repeat(n), "]".repeat(n))
    }

    /// `n` mappings nested by indentation: depth `n`.
    fn mappings(n: usize) -> String {
        (0..n).map(|i| format!("{}a:\n", " ".repeat(i))).collect()
    }

    /// RT-MAN-01, the nesting clause, refused by its own limit: one level past depth 16, in
    /// sequences or mappings, the options refuse with the depth breach. (Far past it, the
    /// scanner's own recursion limit may answer first; `rt_man_01_deep_nesting_is_refused`
    /// holds that case through `parse`.) Control: return value, in-test: the same builders at
    /// depth 16, through the same read, are accepted.
    #[test]
    fn rt_man_01_nesting_past_the_depth_limit_is_refused_by_it() {
        for (what, text) in [("sequences", sequences(15)), ("mappings", mappings(16))] {
            assert_eq!(untyped(&text), Ok(()), "control: {what} at depth 16");
        }
        for (what, text) in [("sequences", sequences(16)), ("mappings", mappings(17))] {
            let e = untyped(&text).expect_err(what);
            assert!(e.contains("budget breached: Depth"), "{what}: {e}");
        }
    }

    /// RT-MAN-01, the alias clause, refused by its own limit: a billion-laughs ladder is refused
    /// at its first anchor. Control: return value, in-test: the same ladder with each alias
    /// written out as the list it names, through the same read, is accepted.
    #[test]
    fn rt_man_01_an_alias_ladder_is_refused_by_the_anchor_limit() {
        let ten = |item: &str| format!("[{}]", [item; 10].join(", "));
        let a = ten("x");
        let b = ten(&a);
        let written = format!("a: {a}\nb: {b}\nc: {}\n", ten(&b));
        assert_eq!(untyped(&written), Ok(()), "control: the ladder written out");
        let ladder = format!("a: &a {a}\nb: &b {}\nc: {}\n", ten("*a"), ten("*b"));
        let e = untyped(&ladder).expect_err("the ladder");
        assert!(e.contains("budget breached: Anchors"), "{e}");
    }

    /// RT-MAN-01, the node and document limits, each refused by its own error on input the
    /// schema would otherwise read: a flat list one node past the limit, and a second document.
    /// Through `parse`, the same list in `filesystem.deny` is a `syntax` error. Control: return
    /// value, in-test: the list at the limit, and the first document alone, are accepted.
    #[test]
    fn rt_man_01_the_node_and_document_limits_answer_with_their_own_errors() {
        // The sequence is a node too: 19 999 items are 20 000 nodes.
        let list = |n: usize| format!("[{}]\n", vec!["a"; n].join(", "));
        assert_eq!(untyped(&list(19_999)), Ok(()), "control: at the node limit");
        let e = untyped(&list(20_000)).expect_err("one node past the limit");
        assert!(e.contains("budget breached: Nodes"), "{e}");
        let header = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
        let deny = |n: usize| format!("{header}filesystem:\n  deny: {}", list(n));
        let e = parse(&deny(20_000)).expect_err("the node limit through parse");
        assert_eq!(
            e.errors.first().map(|d| d.code),
            Some(Code::Syntax),
            "{e:?}"
        );
        assert!(parse(&deny(100)).is_ok(), "control: a short list");
        assert_eq!(untyped("a: 1\n"), Ok(()), "control: one document");
        let e = untyped("a: 1\n---\nb: 2\n").expect_err("a second document");
        assert!(e.contains("budget breached: Documents"), "{e}");
    }

    /// RT-SEC-08: a schema or syntax error names the field by its path and says the reason and
    /// what the schema expected, never the value, field or key the manifest gave (#195). A
    /// map key that is not a plain name is `<key>` in the path; a plain one is kept.
    #[test]
    fn a_schema_error_names_the_field_and_the_reason_only() {
        let header = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
        let env = |entries: &str| {
            format!("tools:\n  mcp:\n    - {{name: a, command: [x], env: {{{entries}}}}}\n")
        };
        let mode =
            "filesystem:\n  mounts:\n    - {host: ~/a, guest: /workspace/a, mode: \"x y\"}\n";
        for (body, path, starts) in [
            (
                "runtime:\n  cpus: {a: 1}\n".to_owned(),
                "runtime.cpus",
                "wrong type, expected ",
            ),
            // The parser's own structural message, which holds no manifest text.
            (
                "tools:\n  builtin: x\n".to_owned(),
                "tools.builtin",
                "expected sequence start at line ",
            ),
            (
                "runtime:\n  memory: \"x y\"\n".to_owned(),
                "runtime.memory",
                "invalid value, expected ",
            ),
            (
                "network:\n  acknowledge_unrestricted_egress: \"x y\"\n".to_owned(),
                "network.acknowledge_unrestricted_egress",
                "invalid boolean (strict mode expects true/false) at line ",
            ),
            (
                "runtime:\n  pids: \"x y\"\n".to_owned(),
                "runtime.pids",
                "invalid u32 at line ",
            ),
            (
                mode.to_owned(),
                "filesystem.mounts[0].mode",
                "unknown value, expected one of ro, ",
            ),
            (
                "\"x y\": 1\n".to_owned(),
                "<key>",
                "unknown field, expected one of apiVersion, ",
            ),
            (
                env("\"x y\": [1]"),
                "tools.mcp[0].env.<key>",
                "expected string scalar",
            ),
            (
                env("\"\": [1]"),
                "tools.mcp[0].env.<key>",
                "expected string scalar",
            ),
            (
                env("Ab-9_c: [1]"),
                "tools.mcp[0].env.Ab-9_c",
                "expected string scalar",
            ),
            (
                env("\"x y\": \"1\", \"x y\": \"2\""),
                "tools.mcp[0].env",
                "duplicate mapping key at line ",
            ),
            (
                "description: !foo x\n".to_owned(),
                "",
                "unsupported tag at line ",
            ),
            (
                "description: 123\n".to_owned(),
                "description",
                "must be quoted at line ",
            ),
            // A kind with no wording of its own: the fixed sentence.
            (
                "runtime:\n  cpus: .nan\n".to_owned(),
                "runtime.cpus",
                "cannot be read here at line ",
            ),
        ] {
            let e = parse(&format!("{header}{body}")).expect_err(path);
            let d = e.errors.first().expect("one error");
            assert_eq!(d.path, path, "{body}: {d:?}");
            assert!(d.message.starts_with(starts), "{body}: {d:?}");
            assert!(
                !d.message.contains("x y") && !d.message.contains("foo"),
                "{d:?}"
            );
        }
    }

    /// RT-MAN-01's budgets, pinned. The event limit cannot answer first (a node gives at most
    /// two events, so 50 000 events need more than the 20 000 nodes allowed), and the reader's
    /// byte limit equals the size check `parse` makes before reading; each is a second line.
    #[test]
    fn rt_man_01_the_budgets_are_pinned() {
        let b = options().budget.expect("a budget");
        assert_eq!(
            (b.max_events, b.max_aliases, b.max_anchors, b.max_depth),
            (50_000, 0, 0, 16)
        );
        assert_eq!((b.max_documents, b.max_nodes), (1, 20_000));
        assert_eq!(b.max_reader_input_bytes, Some(MAX_MANIFEST_BYTES));
        assert_eq!(MAX_MANIFEST_BYTES, 256 * 1024);
    }
}
