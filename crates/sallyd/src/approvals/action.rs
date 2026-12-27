//! The canonical action an approval is bound to (maintainer's Task 10 decision 3).
//!
//! A tool handler builds an [`Action`] from what will run: the argv as it is passed to
//! `podman exec`, resolved paths, a write's content, a fetch's method, URL, headers and body, an
//! MCP call's arguments. An approval binds the digest of the action together with the session
//! and the broker's call number, and the digest covers every byte that runs also where the
//! prompt shows only a size and hash. The executor runs the [`Ticket`](super::Ticket)'s copy,
//! never the harness's arguments.
//!
//! The digest itself never leaves this module. The prompt and the audit carry it under the
//! session's [`ActionKey`], so that value confirms no guess of what an action held (RT-SEC-07).
//! A [`Payload`]'s own SHA-256 is for the prompt alone: an entry names those bytes by their size
//! and their value under the session's [`ContentKey`] (#505).

use ring::hmac;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Bytes that run (a write's content, a fetch body, MCP arguments), with their SHA-256. `Debug`
/// shows the length only: never the bytes, nor the hash, which would confirm a guess of them.
#[derive(Clone, PartialEq, Eq)]
pub struct Payload {
    bytes: Vec<u8>,
    sha256: String,
}

impl Payload {
    /// Wraps `bytes` and hashes them.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self::hashed(bytes)
    }

    /// [`Payload::new`]: `bytes` with their SHA-256 as lower-case hex.
    #[must_use]
    pub fn hashed(bytes: Vec<u8>) -> Self {
        let sha256 = hex(&Sha256::digest(&bytes));
        Self { bytes, sha256 }
    }

    /// The bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    /// Whether there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// SHA-256 (hex) of the bytes.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    fn canonical(&self) -> Value {
        json!({"bytes": self.len(), "sha256": self.sha256})
    }
}

impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Payload({} bytes)", self.len())
    }
}

/// One gated action, in the form in which it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// `shell`: the argv given to `podman exec` and the guest working directory.
    Shell {
        /// The command and its arguments, exactly as executed.
        argv: Vec<String>,
        /// Guest working directory.
        cwd: String,
    },
    /// `fs_read` on a mount: never asked, but bound like every action.
    FsRead {
        /// The target.
        target: Target,
        /// First byte read.
        offset: u64,
        /// At most this many bytes.
        len: u64,
    },
    /// `fs_list` on a mount; the only action whose target may be the mount root (empty `rel`).
    FsList {
        /// The directory.
        target: Target,
    },
    /// `fs_write` on a mount.
    FsWrite {
        /// The target.
        target: Target,
        /// The content written.
        content: Payload,
    },
    /// `fs_delete` on a mount.
    FsDelete {
        /// The target.
        target: Target,
    },
    /// `fetch` through the broker's egress path.
    Fetch {
        /// HTTP method, as sent.
        method: String,
        /// The credentials the proxy adds to this request (`secret:NAME`, each once, in manifest
        /// order; names only, never a value), from the session's grants for the URL's host.
        /// Bound even when empty; the run sends nothing unless the host's grants still name
        /// exactly these.
        credentials: Vec<String>,
        /// The URL, canonical, as requested (`tools::fetch_url`; #75): what is shown is
        /// what goes on the wire.
        url: String,
        /// The request headers (name, value), in order, as sent.
        headers: Vec<(String, String)>,
        /// The body sent.
        body: Payload,
    },
    /// A tool of a declared MCP server (M4).
    Mcp {
        /// The server's name in the manifest.
        server: String,
        /// The server's tool name.
        tool: String,
        /// The arguments, serialized as relayed.
        args: Payload,
    },
}

/// A file on a mount, after resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The mount's guest root (`/workspace/notes`).
    pub mount: String,
    /// The canonical path relative to the mount (no leading `/`, no `.`/`..`/empty segments;
    /// empty only for the mount root of an `fs_list`).
    pub rel: String,
    /// The host realpath of the target.
    pub host: String,
}

impl Target {
    /// The guest path of the target.
    #[must_use]
    pub fn guest(&self) -> String {
        if self.rel.is_empty() {
            self.mount.clone()
        } else {
            format!("{}/{}", self.mount, self.rel)
        }
    }
}

impl Action {
    /// The tool's name on the wire.
    #[must_use]
    pub fn tool(&self) -> String {
        match self {
            Self::Shell { .. } => "shell".to_owned(),
            Self::FsRead { .. } => "fs_read".to_owned(),
            Self::FsList { .. } => "fs_list".to_owned(),
            Self::FsWrite { .. } => "fs_write".to_owned(),
            Self::FsDelete { .. } => "fs_delete".to_owned(),
            Self::Fetch { .. } => "fetch".to_owned(),
            Self::Mcp { server, tool, .. } => format!("{server}__{tool}"),
        }
    }

    /// The bytes that run whose hash an entry must not show: a write's content, a fetch's body, an
    /// MCP call's arguments. An entry gives their value under the session's [`ContentKey`].
    #[must_use]
    pub const fn payload(&self) -> Option<&Payload> {
        match self {
            Self::FsWrite { content: p, .. }
            | Self::Fetch { body: p, .. }
            | Self::Mcp { args: p, .. } => Some(p),
            Self::Shell { .. }
            | Self::FsRead { .. }
            | Self::FsList { .. }
            | Self::FsDelete { .. } => None,
        }
    }

    /// The canonical form: a JSON object with sorted keys; payloads appear as size and hash.
    #[must_use]
    pub fn canonical(&self) -> Value {
        match self {
            Self::Shell { argv, cwd } => json!({"tool": "shell", "argv": argv, "cwd": cwd}),
            Self::FsRead {
                target,
                offset,
                len,
            } => json!({
                "tool": "fs_read", "target": target_json(target), "offset": offset, "len": len,
            }),
            Self::FsList { target } => json!({"tool": "fs_list", "target": target_json(target)}),
            Self::FsWrite { target, content } => json!({
                "tool": "fs_write", "target": target_json(target), "content": content.canonical(),
            }),
            Self::FsDelete { target } => {
                json!({"tool": "fs_delete", "target": target_json(target)})
            }
            Self::Fetch {
                method,
                credentials,
                url,
                headers,
                body,
            } => json!({
                "tool": "fetch", "method": method, "credentials": credentials, "url": url,
                "headers": headers, "body": body.canonical(),
            }),
            Self::Mcp { server, tool, args } => json!({
                "tool": "mcp", "server": server, "name": tool, "args": args.canonical(),
            }),
        }
    }
}

fn target_json(t: &Target) -> Value {
    json!({"mount": t.mount, "rel": t.rel, "host": t.host})
}

/// An action bound to its session and the broker's call number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    /// The session.
    pub session: String,
    /// The broker's number for the `tools/call` (unique in the session).
    pub call: u64,
    /// The action.
    pub action: Action,
}

impl Bound {
    /// SHA-256 (hex) over the canonical session, call and action: every byte an approval binds.
    /// Private, so nothing can show or log it: over an action that holds a secret it would
    /// confirm a guess of that secret. What leaves this module is its [`ActionKey::mac`].
    fn digest(&self) -> String {
        let body = json!({
            "session": self.session, "call": self.call, "action": self.action.canonical(),
        });
        hex(&Sha256::digest(body.to_string().as_bytes()))
    }
}

/// Bytes of an [`ActionKey`] and of a [`ContentKey`]: HMAC-SHA-256's output length.
const KEY_BYTES: usize = 32;

/// An HMAC-SHA-256 key from `fill`, which must fill the whole buffer; the buffer is wiped.
fn drawn_key(
    fill: impl FnOnce(&mut [u8; KEY_BYTES]) -> Result<usize, rustix::io::Errno>,
) -> std::io::Result<hmac::Key> {
    let mut bytes = Zeroizing::new([0u8; KEY_BYTES]);
    if fill(&mut bytes)? != KEY_BYTES {
        return Err(std::io::Error::other("getrandom returned a short read"));
    }
    Ok(hmac::Key::new(hmac::HMAC_SHA256, bytes.as_slice()))
}

/// The bytes of a fresh key, from getrandom(2).
fn random(buf: &mut [u8; KEY_BYTES]) -> Result<usize, rustix::io::Errno> {
    rustix::rand::getrandom(buf, rustix::rand::GetRandomFlags::empty())
}

/// The key of one session's action digests (#268): drawn at the session's start, held only by
/// its approvals ([`queue::new`](super::queue::new)) and freed with them. Never shown, logged,
/// serialized or cloned, so nobody can recompute a logged value from a guessed action. Freed,
/// not wiped: ring's key has no wiping drop.
pub struct ActionKey(hmac::Key);

impl ActionKey {
    /// A fresh key from getrandom(2).
    ///
    /// # Errors
    /// The getrandom error, or a short read.
    pub fn fresh() -> std::io::Result<Self> {
        Self::drawn(random)
    }

    /// A key from `fill`, which must fill the whole buffer.
    fn drawn(
        fill: impl FnOnce(&mut [u8; KEY_BYTES]) -> Result<usize, rustix::io::Errno>,
    ) -> std::io::Result<Self> {
        drawn_key(fill).map(Self)
    }

    /// A key made of `byte`, repeated (tests that compare a digest across runs).
    #[cfg(test)]
    pub(crate) fn repeated(byte: u8) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, &[byte; KEY_BYTES]))
    }

    /// The keyed digest of `b`: HMAC-SHA-256 over its digest, so it differs with every byte an
    /// approval binds. The prompt and the call's entries carry this one value.
    #[must_use]
    pub fn mac(&self, b: &Bound) -> ActionMac {
        self.over(&b.digest())
    }

    /// [`ActionKey::mac`] of the action whose digest (hex) is `digest`.
    fn over(&self, digest: &str) -> ActionMac {
        ActionMac(hex(hmac::sign(&self.0, digest.as_bytes()).as_ref()))
    }

    /// The value logged for the action whose digest someone else worked out (tests).
    #[cfg(test)]
    pub(crate) fn over_guess(&self, digest: &str) -> ActionMac {
        self.over(digest)
    }
}

impl std::fmt::Debug for ActionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ActionKey([REDACTED])")
    }
}

/// The keyed digest of one bound action, as lower-case hex: a prompt's `digest` and the
/// `action_mac` of the call's entries. Only an [`ActionKey`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionMac(String);

impl ActionMac {
    /// The hex text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The key of what one session's entries say of whole contents (#505): what it read, wrote, ran,
/// sent or said. Drawn at the session's start apart from its [`ActionKey`], held by the session's
/// [`Recorder`](crate::rpc::record::Recorder) and its clones, and freed with the last of them.
/// Never shown, logged or serialized, so nobody can test a guess of a content against the log.
/// Freed, not wiped: ring's key has no wiping drop.
pub struct ContentKey(hmac::Key);

impl ContentKey {
    /// A fresh key from getrandom(2).
    ///
    /// # Errors
    /// The getrandom error, or a short read.
    pub fn fresh() -> std::io::Result<Self> {
        Self::drawn(random)
    }

    /// A key from `fill`, which must fill the whole buffer.
    fn drawn(
        fill: impl FnOnce(&mut [u8; KEY_BYTES]) -> Result<usize, rustix::io::Errno>,
    ) -> std::io::Result<Self> {
        drawn_key(fill).map(Self)
    }

    /// A key made of `byte`, repeated (tests that work a value out by themselves).
    #[cfg(test)]
    pub(crate) fn repeated(byte: u8) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, &[byte; KEY_BYTES]))
    }

    /// Begins the value of a content that comes in pieces.
    #[must_use]
    pub(crate) fn begin(&self) -> Signing {
        Signing(hmac::Context::with_key(&self.0))
    }
}

impl std::fmt::Debug for ContentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ContentKey([REDACTED])")
    }
}

/// The value of one content under its session's [`ContentKey`], in the making.
pub(crate) struct Signing(hmac::Context);

impl Signing {
    /// Takes the next piece.
    pub(crate) fn update(&mut self, piece: &[u8]) {
        self.0.update(piece);
    }

    /// The value: HMAC-SHA-256 over every piece, in order.
    #[must_use]
    pub(crate) fn finish(self) -> ContentMac {
        ContentMac(hex(self.0.sign().as_ref()))
    }
}

/// The keyed value of one content, as lower-case hex: an entry's `content_mac`, `note_mac`
/// or `task_mac`. Only a [`ContentKey`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ContentMac(String);

impl ContentMac {
    /// The hex text.
    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn shell(argv: &[&str]) -> Action {
        Action::Shell {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            cwd: "/workspace/p".to_owned(),
        }
    }

    fn bound(action: Action) -> Bound {
        Bound {
            session: "s1".to_owned(),
            call: 7,
            action,
        }
    }

    fn target(rel: &str) -> Target {
        Target {
            mount: "/workspace/notes".to_owned(),
            rel: rel.to_owned(),
            host: format!("/home/u/notes/{rel}"),
        }
    }

    fn payload(b: &[u8]) -> Payload {
        Payload::new(b.to_vec())
    }

    #[test]
    fn the_digest_is_stable_and_hex() {
        let d = bound(shell(&["touch", "x"])).digest();
        assert_eq!(d.len(), 64);
        assert!(d.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(d, bound(shell(&["touch", "x"])).digest());
    }

    #[test]
    fn every_bound_part_changes_the_digest() {
        let base = bound(shell(&["touch", "x"]));
        let mut other_session = base.clone();
        other_session.session = "s2".to_owned();
        let mut other_call = base.clone();
        other_call.call = 8;
        let variants = [
            other_session,
            other_call,
            bound(shell(&["touch", "y"])),
            bound(shell(&["touch", "x", ""])),
            bound(shell(&["touch x"])),
            bound(Action::Shell {
                argv: vec!["touch".to_owned(), "x".to_owned()],
                cwd: "/workspace/q".to_owned(),
            }),
        ];
        for v in variants {
            assert_ne!(v.digest(), base.digest(), "{v:?}");
        }
    }

    fn key(byte: u8) -> ActionKey {
        ActionKey::repeated(byte)
    }

    /// The digest is the plain SHA-256 of the canonical JSON: what a reader of a log could
    /// compute from a guess, and so what no entry may hold.
    #[test]
    fn the_digest_is_the_sha256_of_the_canonical_json() {
        let whole = r#"{"action":{"argv":["ls"],"cwd":"/workspace/p","tool":"shell"},"call":7,"session":"s1"}"#;
        assert_eq!(
            bound(shell(&["ls"])).digest(),
            hex(&Sha256::digest(whole.as_bytes()))
        );
    }

    /// HMAC-SHA-256 under the key drawn. The known answer is RFC 4231's test case 1 (a key of
    /// 20 bytes, zero-padded as HMAC pads it).
    #[test]
    fn the_keyed_digest_is_hmac_sha256_under_the_drawn_key() {
        let rfc = ActionKey::drawn(|buf| {
            buf[..20].fill(0x0b);
            Ok(buf.len())
        });
        assert_eq!(
            rfc.unwrap().over("Hi There").as_str(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        let b = bound(shell(&["touch", "x"]));
        assert_eq!(key(1).mac(&b), key(1).over(&b.digest()));
    }

    /// The bind still differs on any changed byte, under one key; the same action under another
    /// session's key is another value, and neither is the plain digest.
    #[test]
    fn the_keyed_digest_differs_with_every_bound_byte_and_with_the_key() {
        let base = bound(shell(&["touch", "x"]));
        let k = key(1);
        assert_eq!(k.mac(&base), k.mac(&base.clone()));
        let mut other_session = base.clone();
        other_session.session = "s2".to_owned();
        let mut other_call = base.clone();
        other_call.call = 8;
        for v in [
            other_session,
            other_call,
            bound(shell(&["touch", "y"])),
            bound(shell(&["touch", "x", ""])),
            bound(Action::FsDelete {
                target: target("x"),
            }),
        ] {
            assert_ne!(k.mac(&v), k.mac(&base), "{v:?}");
        }
        assert_ne!(key(2).mac(&base), k.mac(&base));
        assert_ne!(k.mac(&base).as_str(), base.digest());
        assert_eq!(k.mac(&base).as_str().len(), 64);
    }

    /// Two draws give two keys; a failed or short draw gives none.
    #[test]
    fn a_key_is_drawn_whole_or_not_at_all() {
        let b = bound(shell(&["ls"]));
        let (x, y) = (ActionKey::fresh().unwrap(), ActionKey::fresh().unwrap());
        assert_ne!(x.mac(&b), y.mac(&b));
        let short = ActionKey::drawn(|buf| Ok(buf.len() - 1));
        assert_eq!(
            short.unwrap_err().to_string(),
            "getrandom returned a short read"
        );
        let failed = ActionKey::drawn(|_| Err(rustix::io::Errno::NOSYS));
        assert_eq!(
            failed.unwrap_err().raw_os_error(),
            Some(rustix::io::Errno::NOSYS.raw_os_error())
        );
    }

    #[test]
    fn a_key_shows_nothing_in_debug() {
        assert_eq!(format!("{:?}", key(1)), "ActionKey([REDACTED])");
        let contents = ContentKey::repeated(1);
        assert_eq!(format!("{contents:?}"), "ContentKey([REDACTED])");
    }

    fn content_mac(k: &ContentKey, pieces: &[&[u8]]) -> ContentMac {
        let mut s = k.begin();
        for p in pieces {
            s.update(p);
        }
        s.finish()
    }

    /// HMAC-SHA-256 over the content itself, whole or in pieces. The known answer is RFC 4231's
    /// test case 1.
    #[test]
    fn a_contents_value_is_hmac_sha256_whole_or_in_pieces() {
        let rfc = ContentKey::drawn(|buf| {
            buf[..20].fill(0x0b);
            Ok(buf.len())
        })
        .unwrap();
        let want = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        assert_eq!(content_mac(&rfc, &[b"Hi There"]).as_str(), want);
        assert_eq!(content_mac(&rfc, &[b"Hi", b"", b" There"]).as_str(), want);
        assert_ne!(content_mac(&rfc, &[b"Hi There", b"."]).as_str(), want);
    }

    /// Two sessions' keys give two values for one content, and neither is its SHA-256; a failed
    /// or short draw gives no key.
    #[test]
    fn a_contents_key_is_drawn_whole_for_each_session() {
        let (x, y) = (ContentKey::fresh().unwrap(), ContentKey::fresh().unwrap());
        let of = |k| content_mac(k, &[b"pin 4821"]);
        assert_eq!(of(&x), of(&x));
        assert_ne!(of(&x), of(&y));
        assert_ne!(of(&x).as_str(), hex(&Sha256::digest(b"pin 4821")));
        let short = ContentKey::drawn(|buf| Ok(buf.len() - 1));
        assert_eq!(
            short.unwrap_err().to_string(),
            "getrandom returned a short read"
        );
        assert!(ContentKey::drawn(|_| Err(rustix::io::Errno::NOSYS)).is_err());
    }

    /// A write's content, a fetch's body and an MCP call's arguments; no other action has any.
    #[test]
    fn an_action_gives_its_payload() {
        let write = Action::FsWrite {
            target: target("x"),
            content: payload(b"w"),
        };
        let fetch = Action::Fetch {
            method: "POST".to_owned(),
            credentials: vec![],
            url: "https://a.test/".to_owned(),
            headers: vec![],
            body: payload(b"b"),
        };
        let mcp = Action::Mcp {
            server: "s".to_owned(),
            tool: "t".to_owned(),
            args: payload(b"a"),
        };
        for (action, want) in [(write, b"w"), (fetch, b"b"), (mcp, b"a")] {
            assert_eq!(action.payload().unwrap().bytes(), want);
        }
        let delete = Action::FsDelete {
            target: target("x"),
        };
        assert_eq!(delete.payload(), None);
        assert_eq!(shell(&["ls"]).payload(), None);
    }

    #[test]
    fn a_write_binds_its_content_and_paths() {
        let w = |rel: &str, content: &[u8]| {
            bound(Action::FsWrite {
                target: target(rel),
                content: payload(content),
            })
            .digest()
        };
        let base = w("a.md", b"abc");
        assert_eq!(base, w("a.md", b"abc"));
        assert_ne!(base, w("b.md", b"abc"));
        assert_ne!(base, w("a.md", b"abd"));
        assert_ne!(base, w("a.md", b"abcd"));
        let mut moved = target("a.md");
        moved.host = "/home/u/other/a.md".to_owned();
        let moved = bound(Action::FsWrite {
            target: moved,
            content: payload(b"abc"),
        });
        assert_ne!(base, moved.digest());
        let delete = bound(Action::FsDelete {
            target: target("a.md"),
        });
        assert_ne!(base, delete.digest());
    }

    #[test]
    fn reads_and_listings_bind_their_target_and_range() {
        let r = |rel: &str, offset: u64, len: u64| {
            bound(Action::FsRead {
                target: target(rel),
                offset,
                len,
            })
            .digest()
        };
        let base = r("a.md", 0, 10);
        assert_eq!(base, r("a.md", 0, 10));
        assert_ne!(base, r("b.md", 0, 10));
        assert_ne!(base, r("a.md", 1, 10));
        assert_ne!(base, r("a.md", 0, 11));
        let list = |rel: &str| {
            bound(Action::FsList {
                target: target(rel),
            })
            .digest()
        };
        assert_ne!(list("a.md"), base);
        assert_ne!(list("a.md"), list(""));
        assert_eq!(
            Action::FsRead {
                target: target("a.md"),
                offset: 3,
                len: 4,
            }
            .canonical(),
            json!({"tool": "fs_read", "offset": 3, "len": 4, "target": {
                "mount": "/workspace/notes", "rel": "a.md", "host": "/home/u/notes/a.md"}})
        );
        assert_eq!(
            Action::FsList {
                target: target("d"),
            }
            .canonical(),
            json!({"tool": "fs_list", "target": {
                "mount": "/workspace/notes", "rel": "d", "host": "/home/u/notes/d"}})
        );
    }

    #[test]
    fn the_mount_root_is_its_own_guest_path() {
        assert_eq!(target("").guest(), "/workspace/notes");
        assert_eq!(target("a").guest(), "/workspace/notes/a");
    }

    #[test]
    fn fetch_binds_method_url_header_values_and_body() {
        let f = |method: &str, url: &str, hdr: (&str, &str), body: &[u8]| {
            bound(Action::Fetch {
                method: method.to_owned(),
                credentials: vec![],
                url: url.to_owned(),
                headers: vec![(hdr.0.to_owned(), hdr.1.to_owned())],
                body: payload(body),
            })
            .digest()
        };
        let base = f("POST", "https://h/x", ("a", "1"), b"b");
        assert_ne!(base, f("PUT", "https://h/x", ("a", "1"), b"b"));
        assert_ne!(base, f("POST", "https://h/y", ("a", "1"), b"b"));
        assert_ne!(base, f("POST", "https://h/x", ("c", "1"), b"b"));
        assert_ne!(base, f("POST", "https://h/x", ("a", "2"), b"b"));
        assert_ne!(base, f("POST", "https://h/x", ("a", "1"), b"c"));
    }

    /// The credentials a fetch will carry are part of what an approval binds: another list, a
    /// list in another order or no list at all is another digest, and the canonical form names
    /// the list even when it is empty.
    #[test]
    fn fetch_binds_the_credentials_it_carries() {
        let f = |credentials: &[&str]| Action::Fetch {
            method: "GET".to_owned(),
            credentials: credentials.iter().map(|s| (*s).to_owned()).collect(),
            url: "https://h/x".to_owned(),
            headers: vec![],
            body: payload(b""),
        };
        let digest = |c: &[&str]| bound(f(c)).digest();
        let base = digest(&["secret:A"]);
        assert_ne!(base, digest(&[]));
        assert_ne!(base, digest(&["secret:B"]));
        assert_ne!(base, digest(&["secret:A", "secret:B"]));
        assert_ne!(
            digest(&["secret:A", "secret:B"]),
            digest(&["secret:B", "secret:A"])
        );
        assert_eq!(base, digest(&["secret:A"]));
        assert_eq!(f(&[]).canonical()["credentials"], json!([]));
        assert_eq!(
            f(&["secret:A"]).canonical()["credentials"],
            json!(["secret:A"])
        );
    }

    #[test]
    fn mcp_binds_server_tool_and_full_arguments() {
        let m = |server: &str, tool: &str, args: &[u8]| {
            bound(Action::Mcp {
                server: server.to_owned(),
                tool: tool.to_owned(),
                args: payload(args),
            })
            .digest()
        };
        let base = m("gh", "issue", b"{}");
        assert_ne!(base, m("gx", "issue", b"{}"));
        assert_ne!(base, m("gh", "issuf", b"{}"));
        assert_ne!(base, m("gh", "issue", b"{\"a\":1}"));
    }

    #[test]
    fn a_payload_hides_its_bytes_and_their_hash_in_debug() {
        let p = payload(b"secret body");
        assert_eq!(p.len(), 11);
        assert!(!p.is_empty() && payload(b"").is_empty());
        assert_eq!(p.bytes(), b"secret body");
        assert_eq!(format!("{p:?}"), "Payload(11 bytes)");
        assert_eq!(p.sha256(), hex(&Sha256::digest(b"secret body")));
    }

    /// `hashed` keeps the bytes and their SHA-256 (FIPS 180-2 vector for "abc"); `new` is the
    /// same payload.
    #[test]
    fn hashed_keeps_the_bytes_and_their_sha256() {
        let p = Payload::hashed(b"abc".to_vec());
        assert_eq!(p.bytes(), b"abc");
        assert_eq!(
            p.sha256(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(Payload::new(b"abc".to_vec()), p);
    }

    #[test]
    fn tool_names_are_the_wire_names() {
        assert_eq!(shell(&["ls"]).tool(), "shell");
        let file = target("a");
        let w = Action::FsWrite {
            target: file.clone(),
            content: payload(b""),
        };
        assert_eq!(w.tool(), "fs_write");
        assert_eq!(
            Action::FsDelete {
                target: file.clone()
            }
            .tool(),
            "fs_delete"
        );
        let read = Action::FsRead {
            target: file.clone(),
            offset: 0,
            len: 0,
        };
        assert_eq!(read.tool(), "fs_read");
        assert_eq!(Action::FsList { target: file }.tool(), "fs_list");
        let f = Action::Fetch {
            method: "GET".to_owned(),
            credentials: vec![],
            url: String::new(),
            headers: vec![],
            body: payload(b""),
        };
        assert_eq!(f.tool(), "fetch");
        let m = Action::Mcp {
            server: "gh".to_owned(),
            tool: "issue".to_owned(),
            args: payload(b""),
        };
        assert_eq!(m.tool(), "gh__issue");
        assert_eq!(target("a/b").guest(), "/workspace/notes/a/b");
    }

    #[test]
    fn hex_is_lower_case_and_padded() {
        assert_eq!(hex(&[0, 0x0f, 0xab]), "000fab");
        assert_eq!(hex(&[]), "");
    }
}
