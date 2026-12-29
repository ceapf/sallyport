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
    // What goes on under a key stands further in than the key: a line at the key's own column
    // reads as a setting, so it is never part of a quoted text or of a `[…]` or `{…}`.
    opts.strict_indentation = true;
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
        E::UnsupportedTag { .. } | E::RoboticsTagDisabled { .. } => "unsupported tag".to_owned(),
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
            | E::RoboticsTagDisabled { .. }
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
    use serde_saphyr::budget::BudgetBreach;

    use super::super::types::ShellPolicy;
    use super::{Code, MAX_MANIFEST_BYTES, options, parse};

    /// `text` read under the manifest's options into a type that takes any YAML, so only the
    /// options' own limits can refuse it: through [`super::parse`] a deep or aliased value meets
    /// the manifest's schema first (an unknown field, or a list where a string goes), which
    /// would refuse it whatever the limits said.
    fn untyped(text: &str) -> Result<(), serde_saphyr::Error> {
        serde_saphyr::with_deserializer_from_str_with_options(text, options(), |de| {
            IgnoredAny::deserialize(de)
        })
        .map(|_| ())
    }

    /// Which limit refused `text`, as the library's own type names it: the wording of its
    /// messages changes between versions.
    fn breach(text: &str) -> Option<BudgetBreach> {
        untyped(text).err()?.budget_breach().cloned()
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
            let read = untyped(&text);
            assert!(read.is_ok(), "control: {what} at depth 16: {read:?}");
        }
        for (what, text) in [("sequences", sequences(16)), ("mappings", mappings(17))] {
            let b = breach(&text);
            assert!(
                matches!(b, Some(BudgetBreach::Depth { depth: 17 })),
                "{what}: {b:?}"
            );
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
        let read = untyped(&written);
        assert!(read.is_ok(), "control: the ladder written out: {read:?}");
        let ladder = format!("a: &a {a}\nb: &b {}\nc: {}\n", ten("*a"), ten("*b"));
        let b = breach(&ladder);
        assert!(
            matches!(b, Some(BudgetBreach::Anchors { anchors: 1 })),
            "{b:?}"
        );
    }

    /// RT-MAN-01, the node and document limits, each refused by its own error on input the
    /// schema would otherwise read: a flat list one node past the limit, and a second document.
    /// Through `parse`, the same list in `filesystem.deny` is a `syntax` error. Control: return
    /// value, in-test: the list at the limit, and the first document alone, are accepted.
    #[test]
    fn rt_man_01_the_node_and_document_limits_answer_with_their_own_errors() {
        // The sequence is a node too: 19 999 items are 20 000 nodes.
        let list = |n: usize| format!("[{}]\n", vec!["a"; n].join(", "));
        let read = untyped(&list(19_999));
        assert!(read.is_ok(), "control: at the node limit: {read:?}");
        let b = breach(&list(20_000));
        assert!(
            matches!(b, Some(BudgetBreach::Nodes { nodes: 20_001 })),
            "one node past the limit: {b:?}"
        );
        let header = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
        let deny = |n: usize| format!("{header}filesystem:\n  deny: {}", list(n));
        let e = parse(&deny(20_000)).expect_err("the node limit through parse");
        assert_eq!(
            e.errors.first().map(|d| d.code),
            Some(Code::Syntax),
            "{e:?}"
        );
        assert!(parse(&deny(100)).is_ok(), "control: a short list");
        assert!(untyped("a: 1\n").is_ok(), "control: one document");
        let b = breach("a: 1\n---\nb: 2\n");
        assert!(
            matches!(b, Some(BudgetBreach::Documents { documents: 2 })),
            "a second document: {b:?}"
        );
    }

    /// RT-MAN-01's subset: what goes on under a key stands further in than the key. A quoted text
    /// that goes on at column 0 could hold a line that reads like a setting of its own.
    #[test]
    fn a_quoted_text_or_a_list_that_goes_on_unindented_is_a_syntax_error() {
        let header = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
        for (what, body, indented) in [
            (
                "double quotes",
                "description: \"a\naudit: off\"\n",
                "description: \"a\n  audit: off\"\n",
            ),
            (
                "single quotes",
                "description: 'a\naudit: off'\n",
                "description: 'a\n  audit: off'\n",
            ),
            // The `\` takes the line break out, so the text would read `aaudit: off`.
            (
                "double quotes with a `\\` at the line's end",
                "description: \"a\\\naudit: off\"\n",
                "description: \"a\\\n  audit: off\"\n",
            ),
            (
                "a tab",
                "description: \"a\n\taudit: off\"\n",
                "description: \"a\n  \taudit: off\"\n",
            ),
            (
                "a closing bracket at its key's column",
                "tools:\n  builtin: [\n    fs_read\n  ]\n",
                "tools:\n  builtin: [\n    fs_read\n    ]\n",
            ),
        ] {
            let e = parse(&format!("{header}{body}")).expect_err(what);
            let code = e.errors.first().map(|d| d.code);
            assert_eq!(code, Some(Code::Syntax), "{what}: {e:?}");
            let read = parse(&format!("{header}{indented}"));
            assert!(read.is_ok(), "control, {what} indented: {read:?}");
        }
        // Each entry's dash marks it, so a block list may stand at its key's column.
        let block = "tools:\n  builtin:\n  - fs_read\n  - fs_list\n";
        let read = parse(&format!("{header}{block}"));
        assert!(read.is_ok(), "a block list at its key's column: {read:?}");
    }

    /// A number or a boolean is written as one: quoted it is a string, which the schema refuses,
    /// and a custom tag on it is no tag of a manifest. What a standard tag does:
    /// `the_known_gap_of_spellings_reads_these_values`.
    #[test]
    fn a_quoted_number_or_boolean_or_one_with_a_custom_tag_is_refused() {
        let header = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
        let ports = |p: &str| {
            format!("network:\n  mode: proxy\n  allow:\n    - {{host: a.example, ports: [{p}]}}\n")
        };
        let port = "network.allow[0].ports[0]";
        for (body, path, code) in [
            (ports("\"443\""), port, Code::Schema),
            (ports("'443'"), port, Code::Schema),
            (
                "runtime:\n  pids: \"64\"\n".to_owned(),
                "runtime.pids",
                Code::Schema,
            ),
            (
                "runtime:\n  cpus: \"2\"\n".to_owned(),
                "runtime.cpus",
                Code::Schema,
            ),
            (
                "runtime:\n  tmp_exec: \"true\"\n".to_owned(),
                "runtime.tmp_exec",
                Code::Schema,
            ),
            (ports("!int 443"), "network.allow[0].ports", Code::Syntax),
            (
                "runtime:\n  cpus: !degrees 2\n".to_owned(),
                "runtime",
                Code::Syntax,
            ),
            (
                "runtime:\n  cpus: !radians 2\n".to_owned(),
                "runtime",
                Code::Syntax,
            ),
            (
                "runtime:\n  cpus: !time 2\n".to_owned(),
                "runtime",
                Code::Syntax,
            ),
            (
                "runtime:\n  cpus: !!degrees 2\n".to_owned(),
                "runtime",
                Code::Syntax,
            ),
            (
                "runtime:\n  cpus: !!radians 2\n".to_owned(),
                "runtime",
                Code::Syntax,
            ),
            (
                "runtime:\n  cpus: !!time 2\n".to_owned(),
                "runtime",
                Code::Syntax,
            ),
        ] {
            let e = parse(&format!("{header}{body}")).expect_err(&body);
            let d = e.errors.first().expect("one error");
            assert_eq!((d.path.as_str(), d.code), (path, code), "{body}: {d:?}");
        }
        for body in [
            ports("443"),
            "runtime:\n  pids: 64\n".to_owned(),
            "runtime:\n  cpus: 2\n".to_owned(),
            "runtime:\n  tmp_exec: true\n".to_owned(),
        ] {
            let read = parse(&format!("{header}{body}"));
            assert!(read.is_ok(), "control: {body}: {read:?}");
        }
    }

    /// MANIFEST_SPEC, "Parsing rules", the known gap: other spellings of a number, a boolean, a
    /// text and a name of a fixed list that are accepted, each with the value it is read as.
    #[test]
    fn the_known_gap_of_spellings_reads_these_values() {
        let header = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
        let read =
            |body: &str| parse(&format!("{header}{body}")).unwrap_or_else(|e| panic!("{e:?}"));
        for p in [
            "!!int \"443\"",
            "4_43",
            "+443",
            "0x1BB",
            "0X1BB",
            "0o673",
            "0b110111011",
        ] {
            let m = read(&format!(
                "network:\n  mode: proxy\n  allow:\n    - {{host: a.example, ports: [{p}]}}\n"
            ));
            assert_eq!(m.network.allow[0].ports, [443], "{p}");
        }
        for (cpus, millis) in [
            ("!!float \"2\"", 2000),
            ("2e0", 2000),
            // A YAML 1.1 reader takes this for 8. The summary shows what was read.
            ("010", 10_000),
        ] {
            let m = read(&format!("runtime:\n  cpus: {cpus}\n"));
            assert_eq!(m.runtime.cpus.millis(), millis, "{cpus}");
        }
        for b in ["!!bool \"true\"", "True", "TRUE"] {
            let m = read(&format!("runtime:\n  tmp_exec: {b}\n"));
            assert!(m.runtime.tmp_exec, "{b}");
        }
        for (text, read_as) in [
            ("!!timestamp 2026-12-26", "2026-12-26"),
            ("!!str 12", "12"),
            ("! 12", "12"),
            ("!!str true", "true"),
            ("! true", "true"),
            ("!!str ~", "~"),
            ("! null", "null"),
            ("!!str", ""),
            ("!", ""),
        ] {
            let m = read(&format!("description: {text}\n"));
            assert_eq!(m.description.as_deref(), Some(read_as), "{text}");
        }
        // A name of a fixed list as the one key of a map without a value.
        for shell in ["{allow: ~}", "{allow}", "\n    allow:"] {
            let m = read(&format!("tools:\n  shell: {shell}\n"));
            assert_eq!(m.tools.shell, ShellPolicy::Allow, "{shell}");
        }
        for shell in ["{allow: x}", "{allow: ~, deny: ~}", "!allow ~"] {
            let e = parse(&format!("{header}tools:\n  shell: {shell}\n"));
            assert!(e.is_err(), "{shell}: {e:?}");
        }
    }

    /// The other side of that gap: a text that reads as a number in any of these spellings has to
    /// be quoted, which the same number parser decides. A stricter one would let it pass as a
    /// text. An integer has no leading zero, and neither `~` nor a byte-order mark is a text.
    #[test]
    fn a_text_that_reads_as_a_number_must_be_quoted() {
        let header = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
        for text in ["1_000", "0X1F"] {
            let e = parse(&format!("{header}description: {text}\n")).expect_err(text);
            let d = e.errors.first().expect("one error");
            assert_eq!((d.path.as_str(), d.code), ("description", Code::Schema));
            assert!(d.message.starts_with("must be quoted at line "), "{d:?}");
            let quoted = parse(&format!("{header}description: \"{text}\"\n"));
            assert!(quoted.is_ok(), "control: {text} quoted: {quoted:?}");
        }
        for body in [
            "network:\n  mode: proxy\n  allow:\n    - {host: a.example, ports: [0443]}\n",
            "description: \u{feff}text\n",
        ] {
            let read = parse(&format!("{header}{body}"));
            assert!(read.is_err(), "{body:?}: {read:?}");
        }
        let read = parse(&header.replace("ref: any", "ref: ~"));
        assert!(read.is_err(), "no model named: {read:?}");
        let none = parse(&format!("{header}description: ~\n")).unwrap();
        assert_eq!(none.description, None, "a field that may be absent is");
    }

    /// Watches the parser's defaults and proves no behaviour: [`options`] starts from them, so one
    /// that changes with a new version would change what a manifest means with no change here. An
    /// option that a later version adds is not seen.
    #[test]
    fn the_parser_defaults_we_rely_on_have_not_moved() {
        let o = options();
        assert!(o.allow_numeric_underscores);
        assert!(!o.lowercase_radix_prefixes_only);
        assert!(!o.null_as_string);
        assert!(!o.bom_inside_document_as_content);
        assert!(!o.local_tags_as_maps);
        assert!(!o.block_scalar_indent_at_least_one);
        // On, a quoted number or boolean would be read as one.
        assert!(!o.coerce_quoted_scalars);
    }

    /// RT-SEC-08, the control for what the parser itself says of a manifest it cannot read: with
    /// the library's excerpt of the text on, its message holds the word that stands there, for
    /// each of the six places of `rt_sec_08_what_the_parser_says_holds_no_manifest_text`. Under
    /// [`options`], which turn the excerpt off, it does not.
    #[test]
    fn only_the_excerpt_would_put_manifest_text_into_the_parsers_own_message() {
        let word = "x-0123456789-x";
        for body in [
            format!("description: *A/{word}\n"),
            format!("description: &A/{word} x\n"),
            format!("description: \"A/{word}\n"),
            format!("tools:\n  builtin: [\"A/{word}\"\n"),
            format!("runtime:\n    pids: 9\n  A/{word}: 1\n"),
            format!("runtime:\n  <<: A/{word}\n"),
        ] {
            let text = format!(
                "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n{body}"
            );
            let said = |excerpt: bool| {
                let mut o = options();
                o.with_snippet = excerpt;
                let read = serde_saphyr::from_str_with_options::<super::Manifest>(&text, o);
                read.expect_err(&body).to_string()
            };
            assert!(said(true).contains(word), "{body}: {}", said(true));
            let ours = said(options().with_snippet);
            assert!(!ours.contains(word), "{body}: {ours}");
        }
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
                "invalid boolean at line ",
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
