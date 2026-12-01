//! Diagnostics: every manifest error/warning names the field path and carries a stable code.

use std::fmt;

use crate::text;

/// Stable, documented diagnostic codes (MANIFEST_SPEC §4). Tests and the UI match on these,
/// never on message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Code {
    /// Input exceeds the size cap.
    TooLarge,
    /// Not valid YAML, or YAML features manifests do not allow (anchors, aliases, tags,
    /// duplicate keys, multiple documents).
    Syntax,
    /// Wrong shape: unknown field, missing field, wrong type, unknown enum value.
    Schema,
    /// A string has the wrong format.
    InvalidValue,
    /// A number, size, or duration is outside its allowed range.
    OutOfRange,
    /// A mount host path is, is inside, or contains a denylisted path.
    Denylisted,
    /// The built-in denylist could not be completed on this host: the folders read for links out
    /// of protected folders passed the entry budget, `$PATH` names too many folders, or a folder
    /// could not be read (MANIFEST_SPEC §2). Reported once, at `filesystem`.
    DenylistIncomplete,
    /// A mount host path is itself a symlink.
    IsSymlink,
    /// A mount host path is not a directory.
    NotDirectory,
    /// A mount host path does not exist.
    NotFound,
    /// A path contains characters that cannot be passed safely to the container runtime.
    PathChars,
    /// A guest path is not a clean path under `/workspace/`.
    GuestPath,
    /// A list entry repeats an earlier one.
    Duplicate,
    /// Two mounts overlap (host or guest side).
    Overlap,
    /// `runtime.image` is not pinned by digest.
    NotPinned,
    /// A hostname or host pattern is malformed or too broad.
    BadHost,
    /// An IP literal was used where only hostnames are allowed (SI-9).
    IpLiteral,
    /// A wildcard was used where an exact hostname is required.
    NotExactHost,
    /// `host: "*"` without `acknowledge_unrestricted_egress: true`.
    UnacknowledgedWildcard,
    /// A setting requires `network.mode: proxy`.
    NetworkDisabled,
    /// A referenced secret is not in the secrets store.
    SecretMissing,
    /// A secret's injection host has no exact `network.allow` rule.
    SecretHostNotAllowed,
    /// An MCP env var name looks like it carries a secret.
    SecretLikeEnv,
    /// An injection header name is malformed or reserved.
    BadHeader,
    /// An injection format lacks exactly one `{value}` or contains control characters.
    BadFormat,
    /// A mount root changed between validation and launch (RT-FS-06), or between its own check
    /// and the walk of its ancestors during validation.
    MountChanged,
    /// A risky setting that needs its `acknowledge_*` flag (SI-5: widening is always explicit).
    UnacknowledgedRisk,
    /// A writable mount is or is inside git metadata the host executes (`.git`, hooks, config).
    /// Also the broker's `fs_write`/`fs_delete` denial code for protected paths (AMENDMENTS §6.3).
    ProtectedPath,
    /// A mount tree contains a Unix socket. Emitted by the bounded launch-time scan (sandbox
    /// driver), not by validation.
    SocketInMount,
    /// Private data (a mount or secret) and an outward channel (an allow rule) coexist
    /// (warning; AMENDMENTS §5).
    DataCanLeave,
    /// Settings that contradict each other or have no effect (warnings).
    Inconsistent,
    /// An effective-but-risky setting (warnings).
    Risky,
}

impl Code {
    /// The stable kebab-case spelling, e.g. `denylisted`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "too-large",
            Self::Syntax => "syntax",
            Self::Schema => "schema",
            Self::InvalidValue => "invalid-value",
            Self::OutOfRange => "out-of-range",
            Self::Denylisted => "denylisted",
            Self::DenylistIncomplete => "denylist-incomplete",
            Self::IsSymlink => "is-symlink",
            Self::NotDirectory => "not-directory",
            Self::NotFound => "not-found",
            Self::PathChars => "path-chars",
            Self::GuestPath => "guest-path",
            Self::Duplicate => "duplicate",
            Self::Overlap => "overlap",
            Self::NotPinned => "not-pinned",
            Self::BadHost => "bad-host",
            Self::IpLiteral => "ip-literal",
            Self::NotExactHost => "not-exact-host",
            Self::UnacknowledgedWildcard => "unacknowledged-wildcard",
            Self::NetworkDisabled => "network-disabled",
            Self::SecretMissing => "secret-missing",
            Self::SecretHostNotAllowed => "secret-host-not-allowed",
            Self::SecretLikeEnv => "secret-like-env",
            Self::BadHeader => "bad-header",
            Self::BadFormat => "bad-format",
            Self::MountChanged => "mount-changed",
            Self::UnacknowledgedRisk => "unacknowledged-risk",
            Self::ProtectedPath => "protected-path",
            Self::SocketInMount => "socket-in-mount",
            Self::DataCanLeave => "data-can-leave",
            Self::Inconsistent => "inconsistent",
            Self::Risky => "risky",
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error or warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Severity {
    /// The manifest is rejected.
    Error,
    /// The manifest is accepted; the user should look at this.
    Warning,
}

/// One finding about a manifest. Constructed only inside this crate, always scrubbed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Diagnostic {
    /// Error or warning.
    pub severity: Severity,
    /// Field path, e.g. `filesystem.mounts[0].host`; empty for whole-document problems.
    pub path: String,
    /// Stable code.
    pub code: Code,
    /// Human-readable explanation.
    pub message: String,
}

impl Diagnostic {
    /// Every diagnostic goes through here: path and message become single-line, bounded, and
    /// token-looking quoted values and path segments are masked before the cut. The mask is a
    /// second line: manifest text that fails its own check is never put in a diagnostic at all
    /// (RT-SEC-08, #195), since a value holding a space, `/` or quote beside a token is not
    /// masked; the message names the field and the reason.
    fn new(severity: Severity, path: String, code: Code, message: &str) -> Self {
        Self {
            severity,
            path: scrub_path(&path),
            code,
            message: scrub(message),
        }
    }
}

/// Longest diagnostic text kept, in characters, the cut marker included.
const MAX_TEXT: usize = 300;
/// What ends a cut text.
const CUT: &str = "...";
/// Quoted spans at least this long that look like tokens are masked.
const TOKEN_MIN: usize = 20;

/// Single-line, bounded, token-masked.
pub(crate) fn scrub(s: &str) -> String {
    bounded(mask_quoted(&flattened(s)))
}

/// Paths can contain user-supplied keys (an unknown field's name is its last segment), so
/// token-looking segments are masked too, before the cut: a cut first could leave a token's
/// remainder too short, or without its digits, to look like one.
fn scrub_path(path: &str) -> String {
    bounded(mask_segments(&mask_quoted(&flattened(path))))
}

/// Control characters become spaces.
fn flattened(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// At most [`MAX_TEXT`] characters, a cut one ending in [`CUT`]. Runs last, after every mask.
///
/// The cut never falls inside an escape the text holds (the `[data-can-leave]` finding quotes
/// realpaths escaped), so what is kept still reads as whole escapes (RT-MAN-05): it backs off to
/// the escape's start. A back-off of [`text::LONGEST_ESCAPE`] bytes or more means the `\` there
/// starts no escape (raw text), and the character cut stands.
fn bounded(s: String) -> String {
    if s.chars().nth(MAX_TEXT).is_none() {
        return s;
    }
    let keep = MAX_TEXT.saturating_sub(CUT.chars().count());
    let at = s.char_indices().nth(keep).map_or(s.len(), |(i, _)| i);
    let back = text::escape_boundary(&s, at);
    // `back` is a character's edge whenever `at` is one; the check is defensive only.
    let end = if at.saturating_sub(back) < text::LONGEST_ESCAPE && s.is_char_boundary(back) {
        back
    } else {
        at
    };
    let mut cut = s.get(..end).unwrap_or_default().to_owned();
    cut.push_str(CUT);
    cut
}

/// Each dot-separated segment that looks like a token becomes its first 4 characters and
/// [`CUT`].
fn mask_segments(path: &str) -> String {
    path.split('.')
        .map(|seg| {
            if looks_like_token(without_index(seg)) {
                let head: String = seg.chars().take(4).collect();
                format!("{head}{CUT}")
            } else {
                seg.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Replaces the body of any `"…"` or `` `…` `` span that looks like a credential (long, no
/// spaces, slashes or backslashes, contains a digit) with its first 4 characters and a length.
fn mask_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(open) = rest.find(['"', '`']) {
        let (before, from_quote) = rest.split_at(open);
        out.push_str(before);
        let mut chars = from_quote.chars();
        let Some(q) = chars.next() else { break };
        let body_and_after = chars.as_str();
        let Some(close) = body_and_after.find(q) else {
            out.push_str(from_quote);
            return out;
        };
        let (body, after) = body_and_after.split_at(close);
        out.push(q);
        if looks_like_token(body) {
            let head: String = body.chars().take(4).collect();
            out.push_str(&format!("{head}...[{} chars hidden]", body.chars().count()));
        } else {
            out.push_str(body);
        }
        out.push(q);
        rest = after.get(q.len_utf8()..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// A path segment without a trailing list index (`acknowledge_unapproved[12]` →
/// `acknowledge_unapproved`), so the index's digits do not make a long field name look like a
/// token. Only an all-digit index is removed: a user key such as `x[<token>]` is judged whole.
/// A list index this long is not a real index (lists are bounded far below it); a longer digit
/// run stays part of the segment and is masked like any other token.
const MAX_INDEX_DIGITS: usize = 4;

fn without_index(seg: &str) -> &str {
    match seg.strip_suffix(']').and_then(|s| s.rsplit_once('[')) {
        Some((name, idx))
            if (1..=MAX_INDEX_DIGITS).contains(&idx.len())
                && idx.bytes().all(|b| b.is_ascii_digit()) =>
        {
            name
        }
        _ => seg,
    }
}

/// Long, no spaces, slashes or backslashes, and containing a digit. Field names (which can be long, e.g.
/// `acknowledge_unrestricted_egress`) never contain digits; 20+ character credentials do.
fn looks_like_token(body: &str) -> bool {
    body.chars().count() >= TOKEN_MIN
        && !body.contains(['/', ' ', '\\'])
        && body.chars().any(|c| c.is_ascii_digit())
}

impl fmt::Display for Diagnostic {
    /// `error: filesystem.mounts[0].host: "~/" is the home directory root [denylisted]`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        if self.path.is_empty() {
            write!(f, "{sev}: {} [{}]", self.message, self.code)
        } else {
            write!(f, "{sev}: {}: {} [{}]", self.path, self.message, self.code)
        }
    }
}

/// A manifest that failed to load or validate. Always has at least one error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
#[error("manifest rejected with {} error(s)", errors.len())]
pub struct Rejected {
    /// At least one error.
    pub errors: Vec<Diagnostic>,
    /// Warnings found before rejection (may be empty).
    pub warnings: Vec<Diagnostic>,
}

impl Rejected {
    pub(crate) fn single(path: impl Into<String>, code: Code, message: impl Into<String>) -> Self {
        Self {
            errors: vec![Diagnostic::new(
                Severity::Error,
                path.into(),
                code,
                &message.into(),
            )],
            warnings: Vec::new(),
        }
    }
}

/// Collects diagnostics during validation.
#[derive(Debug, Default)]
pub(crate) struct Diags {
    errors: Vec<Diagnostic>,
    warnings: Vec<Diagnostic>,
}

impl Diags {
    pub(crate) fn error(&mut self, path: impl Into<String>, code: Code, msg: impl Into<String>) {
        let d = Diagnostic::new(Severity::Error, path.into(), code, &msg.into());
        self.errors.push(d);
    }

    pub(crate) fn warn(&mut self, path: impl Into<String>, code: Code, msg: impl Into<String>) {
        let d = Diagnostic::new(Severity::Warning, path.into(), code, &msg.into());
        self.warnings.push(d);
    }

    /// `Ok(warnings)` if no errors were recorded.
    pub(crate) fn finish(self) -> Result<Vec<Diagnostic>, Rejected> {
        if self.errors.is_empty() {
            Ok(self.warnings)
        } else {
            Err(Rejected {
                errors: self.errors,
                warnings: self.warnings,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_masks_token_like_quoted_values() {
        // Token-shaped values are assembled from parts so no source literal matches a real
        // credential format (secret scanners and the repository's guard hooks).
        let gh = ["gh", "p_"].concat();
        let sk = ["s", "k-"].concat();
        let m = scrub(&format!(
            "invalid value: string \"{gh}0123456789abcdefghijABCDEF\", expected x"
        ));
        assert_eq!(
            m,
            format!("invalid value: string \"{gh}...[30 chars hidden]\", expected x")
        );
        let m = scrub(&format!(
            "unknown field `{sk}proj-abcdefghij0123456789`, expected one of a"
        ));
        assert!(m.contains(&format!("`{sk}p...[28 chars hidden]`")), "{m}");
    }

    #[test]
    fn scrub_keeps_paths_hosts_and_short_values() {
        for s in [
            "\"/home/u/code/myproject-2024/very/long/path\" is not a directory",
            "\"files.pythonhosted.org\" needs its own exact entry",
            "\"8GB\" bad",
            "unterminated \"quote",
        ] {
            assert_eq!(scrub(s), s);
        }
    }

    #[test]
    fn scrub_flattens_and_bounds() {
        assert_eq!(scrub("a\nb\tc"), "a b c");
        // MANIFEST_SPEC: a message (or a path) is at most 300 characters, its cut marker included.
        let cut = scrub(&"x".repeat(1000));
        assert_eq!(cut.chars().count(), MAX_TEXT);
        assert!(cut.ends_with("x..."), "{cut}");
        let whole = "y".repeat(MAX_TEXT);
        assert_eq!(scrub(&whole), whole, "exactly the bound is kept whole");
        let over = scrub(&"z".repeat(MAX_TEXT + 1));
        assert_eq!(over.chars().count(), MAX_TEXT);
        assert!(over.ends_with("z..."), "{over}");
    }

    /// A quoted token that straddles the cut is masked whole before the cut: cutting first
    /// would leave it unterminated, and an unterminated quote is never masked (security review
    /// of the 300-character cut).
    #[test]
    fn a_token_straddling_the_cut_is_masked_before_it() {
        let token = "k9".repeat(15);
        let s = scrub(&format!("{}\"{token}\" tail", "a ".repeat(140)));
        assert!(s.chars().count() <= MAX_TEXT, "{s}");
        assert!(!s.contains("k9k9k9"), "{s}");
    }

    /// RT-MAN-05: a cut that would fall inside an escape the text holds backs off to the escape's
    /// start, at each offset inside it, so the kept text still reads as whole escapes; an escape
    /// that fits before the cut is kept whole. Two forms: `\u{4e2d}` and `\\`.
    #[test]
    fn the_cut_never_falls_inside_an_escape() {
        let at = MAX_TEXT - CUT.len();
        for escape in ["\\u{4e2d}", "\\\\"] {
            for k in at - escape.len()..=at {
                let s = bounded(format!("{}{escape}{}", "a".repeat(k), "b".repeat(400)));
                assert!(s.chars().count() <= MAX_TEXT, "{k}: {s}");
                let kept = s.strip_suffix(CUT).unwrap_or_default();
                let whole = k + escape.len() <= at;
                let expected = if whole {
                    format!(
                        "{}{escape}{}",
                        "a".repeat(k),
                        "b".repeat(at - k - escape.len())
                    )
                } else {
                    "a".repeat(k)
                };
                assert_eq!(kept, expected, "{escape} at {k}");
                assert_eq!(text::refused_escape(kept), None, "{escape} at {k}");
            }
        }
    }

    /// A `\u` that starts no escape (raw text, its `}` far away) never makes the cut back off more
    /// than one escape's length: a back-off of 10 bytes or more keeps the character cut. At 9 it
    /// backs off; at 10 it does not.
    #[test]
    fn a_backslash_that_starts_no_escape_keeps_the_character_cut() {
        let at = MAX_TEXT - CUT.len();
        for (back, backs_off) in [(9, true), (10, false), (40, false)] {
            let s = bounded(format!(
                "{}\\u{}{}",
                "a".repeat(at - back),
                "c".repeat(400),
                "}"
            ));
            let kept = s.strip_suffix(CUT).unwrap_or_default();
            let expected = if backs_off { at - back } else { at };
            assert_eq!(kept.len(), expected, "{back}: {s}");
        }
        // A raw `\x` before a multi-byte character, at each place around the cut: the kept text
        // ends on a character's edge, within the bound.
        for k in at - 4..=at {
            let s = bounded(format!("{}\\x\u{4e2d}{}", "a".repeat(k), "c".repeat(400)));
            assert!(
                s.chars().count() <= MAX_TEXT && s.ends_with(CUT),
                "{k}: {s}"
            );
            assert!(s.len() > at - 4, "{k}: {s}");
        }
    }

    /// A path of `len` characters: one long digit-free segment and a dot, so the next segment
    /// starts at character `len`.
    fn path_prefix(len: usize) -> String {
        format!("{}.", "a".repeat(len - 1))
    }

    /// A token segment that starts at any of the 19 characters before the cut
    /// is masked before it; cutting first left a remainder too short to look like a token.
    #[test]
    fn a_token_segment_just_before_the_cut_is_masked_before_it() {
        let token = "k9".repeat(15);
        let at = MAX_TEXT - CUT.len();
        for k in 1..TOKEN_MIN {
            let prefix = path_prefix(at - k);
            let s = scrub_path(&format!("{prefix}{token}.tail"));
            assert!(!s.contains("k9k9k"), "{k} before the cut: {s}");
            let whole = format!("{prefix}k9k9{CUT}.tail");
            if whole.chars().count() <= MAX_TEXT {
                assert_eq!(s, whole, "{k}: kept whole");
            } else {
                assert_eq!(s.chars().count(), MAX_TEXT, "{k}: {s}");
                assert!(s.ends_with(CUT), "{k}: {s}");
            }
        }
    }

    /// A long token whose digits all lie after the cut is masked: cutting first
    /// left a digit-free remainder that did not look like a token.
    #[test]
    fn a_token_segment_whose_digits_follow_the_cut_is_masked() {
        let token = format!("{}{}", "abcdefghijklmnopqrstuvwxy", "0123456789");
        let at = MAX_TEXT - CUT.len();
        let s = scrub_path(&format!("{}{token}", path_prefix(at - 25)));
        assert!(!s.contains("abcde"), "{s}");
        assert!(s.chars().count() <= MAX_TEXT, "{s}");
        assert!(s.ends_with("abcd..."), "{s}");
        // Control: the same segment far from the cut is masked the same way.
        assert_eq!(scrub_path(&format!("x.{token}")), "x.abcd...");
    }

    /// A path whose first segment looks like a token and a message that starts by quoting one,
    /// each long enough to be cut. The token is assembled at run time.
    fn hostile() -> (String, String, String) {
        let token = "k9".repeat(15);
        let path = format!("{token}.{}", "p".repeat(400));
        let message = format!("\"{token}\" {}", "m ".repeat(300));
        (token, path, message)
    }

    /// Both fields are masked and within the bound, whichever entry point built them.
    #[track_caller]
    fn assert_scrubbed(d: &Diagnostic, token: &str) {
        for (what, text) in [("path", &d.path), ("message", &d.message)] {
            assert_eq!(text.chars().count(), MAX_TEXT, "{what}: {text}");
            assert!(text.ends_with(CUT), "{what} is cut: {text}");
            assert!(
                !text.contains(token.get(..10).unwrap_or(token)),
                "{what}: {text}"
            );
        }
        assert!(d.path.starts_with("k9k9....ppp"), "{}", d.path);
        assert!(
            d.message.starts_with("\"k9k9...[30 chars hidden]\" m m"),
            "{}",
            d.message
        );
    }

    /// Each entry point that builds a diagnostic masks and bounds both fields.
    #[test]
    fn every_entry_point_masks_and_bounds_path_and_message() {
        let (token, path, message) = hostile();
        let mut d = Diags::default();
        d.error(path.clone(), Code::InvalidValue, message.clone());
        d.warn(path.clone(), Code::InvalidValue, message.clone());
        let Err(rejected) = d.finish() else {
            panic!("finish() returned Ok although an error was recorded")
        };
        let [error] = rejected.errors.as_slice() else {
            panic!("{rejected:?}")
        };
        let [warning] = rejected.warnings.as_slice() else {
            panic!("{rejected:?}")
        };
        assert_scrubbed(error, &token);
        assert_scrubbed(warning, &token);
        let single = Rejected::single(path, Code::InvalidValue, message);
        let [only] = single.errors.as_slice() else {
            panic!("{single:?}")
        };
        assert_scrubbed(only, &token);
    }

    #[test]
    fn list_indices_do_not_make_long_field_names_look_like_tokens() {
        assert_eq!(
            scrub_path("tools.acknowledge_unapproved[1]"),
            "tools.acknowledge_unapproved[1]"
        );
        assert_eq!(
            scrub_path("network.acknowledge_unrestricted_egress[123]"),
            "network.acknowledge_unrestricted_egress[123]"
        );
        let tok = ["gh", "p_", "abcdefghij0123456789xyz"].concat();
        // A token-like key stays masked, with or without an index-looking suffix.
        assert_eq!(scrub_path(&format!("tools.{tok}")), "tools.ghp_...");
        assert_eq!(scrub_path(&format!("tools.{tok}[0]")), "tools.ghp_...");
        assert_eq!(scrub_path(&format!("tools.x[{tok}]")), "tools.x[gh...");
        // A long digit run is not an index: it is masked with its segment.
        let digits = "1234567890123456789012";
        assert_eq!(scrub_path(&format!("tools.x[{digits}]")), "tools.x[12...");
        assert_eq!(
            scrub_path(&format!("tools.acknowledge_unapproved[{digits}]")),
            "tools.ackn..."
        );
    }
}
