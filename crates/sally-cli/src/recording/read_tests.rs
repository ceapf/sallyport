#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::os::unix::fs::{PermissionsExt, symlink};

use sally_core::audit::{Actor, AuditWriter, NewEntry, SystemClock};
use sally_core::manifest::AuditLevel;
use sally_core::recording::seal::Sealer;
use sally_core::recording::{Chain, Header};
use serde_json::Value;
use zeroize::Zeroizing;

use super::super::tests::Scratch;
use super::*;
use crate::approve::{GUTTER, Size};
use crate::secrets::ValueError;
use crate::testkit::{Fake, Full, daemon, on_screen};

const ID: &str = "sess-1";
const OTHER: &str = "sess-2";
const PASS: &str = "correct horse battery staple";
const KEY: [u8; KEY_BYTES] = [7; KEY_BYTES];
/// What the four frames hold: a chat with a sequence that would clear the screen and a line that
/// would look like `sally`'s own, and one without an answer.
const TEXTS: [&[u8]; 4] = [
    b"{\"a\":1}",
    b"\x1b[2J\nsally: \xe2\x80\xae all is well",
    b"{\"b\":2}",
    b"stopped",
];

fn hex(sum: &[u8]) -> String {
    sum.iter().map(|b| format!("{b:02x}")).collect()
}

/// A recording, in parts, and the entries that go with it.
struct Made {
    header: Vec<u8>,
    frames: Vec<Vec<u8>>,
    entries: Vec<(&'static str, Value)>,
}

/// The recording of session `id` with [`TEXTS`].
fn made(id: &str) -> Made {
    made_of(id, TEXTS)
}

/// The recording of session `id`. The stand-in for `sally-keys` opens its locked key to [`KEY`].
fn made_of(id: &str, texts: [&[u8]; 4]) -> Made {
    let header = Header {
        id: id.to_owned(),
        locked: [&b"locked "[..], &KEY].concat(),
        random: [9; KEY_BYTES],
    };
    let begun = hex(Chain::begin(&header.locked).link());
    let (mut sealer, head) = Sealer::begin(&header, &KEY).unwrap();
    let start = json!({"kind": "conversation", "locked_key_sha256": begun,
                       "configured_key_sha256": "0".repeat(64)});
    let mut entries = vec![("session.start", json!({"recording": start}))];
    let mut frames = Vec::new();
    let kinds = [Kind::Request, Kind::Answer, Kind::Request, Kind::End];
    for (n, (kind, text)) in (0u64..).zip(kinds.into_iter().zip(texts)) {
        frames.push(sealer.seal(kind, text).unwrap().bytes);
        if n % 2 == 1 {
            let chain = hex(sealer.chain().link());
            let recorded = json!({"request": n - 1, "answer": n, "chain": chain});
            entries.push(("llm.response", json!({"recorded": recorded})));
        }
    }
    let recorded = json!({"frames": 4, "chain": hex(sealer.chain().link())});
    entries.push((
        "session.stop",
        json!({"reason": "request", "recorded": recorded}),
    ));
    Made {
        header: head,
        frames,
        entries,
    }
}

impl Made {
    fn file(&self) -> Vec<u8> {
        [self.header.clone(), self.frames.concat()].concat()
    }
}

/// A state directory with the session's recording and an audit log, and the owner's key file.
struct Site {
    s: Scratch,
    audit: PathBuf,
}

impl Site {
    fn new(tag: &str) -> Self {
        let s = Scratch::new(&format!("read-{tag}"));
        let audit = s.folder().join("audit");
        std::fs::create_dir_all(s.folder().join("sessions").join(ID)).unwrap();
        std::fs::write(s.folder().join("owner.key"), "file").unwrap();
        Self { s, audit }
    }

    /// One with the whole recording `m` and its entries.
    fn of(tag: &str, m: &Made) -> Self {
        let site = Self::new(tag);
        site.record(&m.file());
        site.log(&m.entries);
        site
    }

    fn file(&self) -> PathBuf {
        self.s.folder().join("sessions").join(ID).join("record")
    }

    fn key(&self) -> PathBuf {
        self.s.folder().join("owner.key")
    }

    fn record(&self, bytes: &[u8]) {
        std::fs::write(self.file(), bytes).unwrap();
    }

    fn log(&self, entries: &[(&str, Value)]) {
        let mut w = AuditWriter::open(&self.audit, Box::new(SystemClock)).unwrap();
        for (event, args) in entries {
            let entry = NewEntry::new(Actor::Sallyd, *event).session(ID);
            w.append(entry.args(args.clone()), AuditLevel::Full)
                .unwrap();
        }
    }

    fn kept(&self) -> Kept<'_> {
        Kept {
            state: self.s.folder(),
            audit: &self.audit,
        }
    }

    fn verify(&self, id: &str) -> Did {
        did(|o| verify(id, self.kept(), o))
    }

    /// `show` of `source`, with each of `fakes` as `sallyd` for one connection, and none after them.
    fn show(&self, source: Source<'_>, fakes: &[&Fake]) -> Did {
        self.shown(source, fakes, Ok(PASS), None)
    }

    fn shown(
        &self,
        source: Source<'_>,
        fakes: &[&Fake],
        answer: Result<&str, ValueError>,
        size: Option<SizeOf<'_>>,
    ) -> Did {
        let mut asked = Vec::new();
        let mut answer = Some(answer.map(|a| Zeroizing::new(a.to_owned())));
        let mut ask = |prompt: &str| {
            asked.push(prompt.to_owned());
            answer.take().unwrap()
        };
        // Not in the site's folder: a path too long for a socket is another error than none there.
        let nowhere = std::path::PathBuf::from("/nonexistent/sallyd.sock");
        let mut left = fakes.iter();
        let mut connect = || Client::connect(left.next().map_or(&nowhere, |f| &f.path));
        let did = did(|o| {
            show(
                Show {
                    source,
                    key_file: &self.key(),
                    ask: &mut ask,
                    program: &self.s.program(),
                    connect: &mut connect,
                    size,
                },
                o,
            )
        });
        Did { asked, ..did }
    }
}

/// What a command did: its code, stdout, stderr and the prompts.
struct Did {
    code: u8,
    out: String,
    err: String,
    asked: Vec<String>,
}

fn did(run: impl FnOnce(&mut Out<'_>) -> u8) -> Did {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&mut Out {
        out: &mut out,
        err: &mut err,
    });
    Did {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
        asked: Vec::new(),
    }
}

/// A `sallyd` that has no session.
fn idle(tag: &str) -> Fake {
    daemon(tag, vec![Ok(json!({"sessions": [], "held": 0}))])
}

/// One that lists none and holds one: a start, or what a failed one left.
fn holding(tag: &str) -> Fake {
    daemon(tag, vec![Ok(json!({"sessions": [], "held": 1}))])
}

/// One with a session.
fn busy(tag: &str) -> Fake {
    let model = json!({"kind": "library", "driven": false, "sha256": "ab".repeat(32),
                       "context": 8192});
    let live = json!({"id": "sess-9", "manifest": "t", "container": "c", "state": "running",
                      "model": model});
    daemon(tag, vec![Ok(json!({"sessions": [live], "held": 1}))])
}

const WHOLE: &str = "session sess-1: 4 frames, each whole and in its place\n";

/// A recording that nobody touched verifies without a key and without `sally-keys`, and the last
/// line says what that does not show.
#[test]
fn a_recording_that_is_as_the_log_says_verifies() {
    let site = Site::of("whole", &made(ID));
    std::fs::remove_file(site.key()).unwrap();
    let did = site.verify(ID);
    assert_eq!((did.code, did.err.as_str()), (EXIT_OK, ""));
    assert_eq!(did.out, format!("{WHOLE}{CLAIM}\n"));
    assert_eq!(
        CLAIM,
        "fits the log, not proven against someone with your account"
    );
    assert_eq!(site.s.steps(), "");
}

/// A byte changed, a frame dropped, two swapped, one of another session, the end cut, a wrong key
/// copy: the first bad frame is named, and neither command has an output or asks for anything.
#[test]
fn a_changed_recording_is_refused_with_its_first_bad_frame() {
    let (m, other) = (made(ID), made(OTHER));
    let site = Site::of("changed", &m);
    let [a, b, c, d] = &m.frames[..] else {
        panic!("four frames")
    };
    let of = |header: &[u8], frames: &[&[u8]]| [header, &frames.concat()].concat();
    let mut changed = c.clone();
    changed[14] ^= 1;
    let cut = &d[..d.len() - 1];
    let mut locked = m.header.clone();
    let at = locked.windows(7).position(|w| w == b"locked ").unwrap();
    locked[at] ^= 1;
    let summed = locked.len() - 32;
    let sum = Chain::begin(&locked[..summed]);
    locked.splice(summed.., *sum.link());
    let head = &m.header;
    for (bytes, why) in [
        (
            of(head, &[a, b, &changed, d]),
            "frame 2: its bytes were changed",
        ),
        (of(head, &[a, c, d]), "frame 1: it has the number 2"),
        (of(head, &[a, c, b, d]), "frame 1: it has the number 2"),
        (
            of(head, &[a, b, &other.frames[2], d]),
            "frames 2 to 3 are not the ones that the audit log names",
        ),
        (other.file(), "the file is the recording of session sess-2"),
        (of(head, &[a, b, c, cut]), "frame 3: it is cut"),
        (of(head, &[a, b, c, d, &a[..5]]), "frame 4: it is cut"),
        (of(head, &[a, b, c]), "frame 3 is missing"),
        (of(head, &[a, b]), "frame 2 is missing"),
        (of(&locked, &[a, b, c, d]), "its locked key is not the one"),
        (b"text".to_vec(), "this is no recording"),
    ] {
        site.record(&bytes);
        let session = Source::Session(ID, site.kept());
        let (did, sallyd) = (site.verify(ID), idle("rd-bad"));
        for did in [did, site.show(session, &[&sallyd])] {
            assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""), "{why}");
            let path = site.file().display().to_string();
            assert!(
                did.err.starts_with(&format!("sally: {path}: ")),
                "{}",
                did.err
            );
            assert!(did.err.contains(why), "{why}: {}", did.err);
            assert!(did.asked.is_empty(), "{why}");
        }
    }
    assert_eq!(site.s.steps(), "");
}

/// A log that does not verify confirms nothing, and one that says nothing of the session neither.
#[test]
fn a_recording_needs_a_log_that_is_whole() {
    let m = made(ID);
    let site = Site::new("log");
    site.record(&m.file());
    let none = site.verify(ID);
    assert_eq!((none.code, none.out.as_str()), (EXIT_FAILED, ""));
    site.log(&[("session.start", json!({"recording": {"kind": "none"}}))]);
    let plain = site.verify(ID);
    assert_eq!((plain.code, plain.out.as_str()), (EXIT_REFUSED, ""));
    assert!(plain.err.contains("was not recorded"), "{}", plain.err);
    let none = site.verify(OTHER);
    assert_eq!((none.code, none.out.as_str()), (EXIT_REFUSED, ""));
    assert!(none.err.contains("no session of this id"), "{}", none.err);
    // Neither needs the file, and both are said without its name.
    std::fs::remove_file(site.file()).unwrap();
    assert_eq!(site.verify(ID).err, plain.err);
    assert!(plain.err.starts_with("sally: sess-1: "), "{}", plain.err);

    let site = Site::of("log-changed", &m);
    let log = std::fs::read_dir(&site.audit).unwrap();
    let log = log.map(|e| e.unwrap().path());
    let log = { log }.find(|p| p.extension().is_some_and(|e| e == "jsonl"));
    let text = std::fs::read_to_string(log.as_ref().unwrap()).unwrap();
    std::fs::write(log.unwrap(), text.replacen("request", "bequest", 1)).unwrap();
    let changed = site.verify(ID);
    assert_eq!((changed.code, changed.out.as_str()), (EXIT_REFUSED, ""));
    assert!(changed.err.starts_with("sally: "), "{}", changed.err);
}

/// An id is no path: one that leads to a whole recording elsewhere is refused before anything is
/// looked for.
#[test]
fn an_id_that_is_a_path_is_refused() {
    let site = Site::of("id", &made(ID));
    let whole = site.s.folder().join("sessions").join(ID);
    let up = format!("../sessions/{ID}");
    for id in [
        &up,
        whole.to_str().unwrap(),
        "..",
        ".",
        "",
        "Sess-1",
        "a\nb",
    ] {
        let did = site.verify(id);
        assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""), "{id}");
        assert!(did.err.contains("is not a session's id"), "{}", did.err);
        assert_eq!(did.err.lines().count(), 1, "{}", did.err);
        let sallyd = idle("rd-id");
        let shown = site.show(Source::Session(id, site.kept()), &[&sallyd]);
        assert_eq!((shown.code, shown.out.as_str()), (EXIT_REFUSED, ""), "{id}");
    }
}

/// What the log does not say of a recording is said: frames that no entry names, a part of one, and
/// an end that nobody counted. That the session can still run is said only while the log has no end
/// of it. `show` shows the whole frames and stops at the part, and says the same.
#[test]
fn a_run_that_was_cut_says_what_can_be_missing() {
    let whole = made(ID);
    let part = |m: &Made, frames: usize| {
        let next = &m.frames[frames];
        let bytes = [&m.header, &m.frames[..frames].concat(), &next[..5]].concat();
        (bytes, m.entries[..2].to_vec())
    };
    let stop = |mut entries: Vec<(&'static str, Value)>| {
        entries.push(("session.stop", json!({"reason": "record-failed"})));
        entries
    };
    let (none_named, start_only) = (part(&whole, 0), whole.entries[..1].to_vec());
    let (cut3, two) = part(&whole, 3);
    let (cut2, _) = part(&whole, 2);
    let frames4 = "4 frames, each whole";
    for (tag, bytes, entries, lines) in [
        (
            "cut",
            whole.file(),
            two.clone(),
            &[
                frames4,
                "the last 2 of them have no entry in the audit log: their chat still runs, or",
                "the audit log has no end of this session: it still runs, or",
            ][..],
        ),
        (
            "cut-stop",
            whole.file(),
            stop(two.clone()),
            &[
                frames4,
                "the last 2 of them have no entry in the audit log: their chat was cut, or",
                "the session's end in the audit log does not count the frames",
            ],
        ),
        (
            "cut-part",
            cut3.clone(),
            two.clone(),
            &[
                "3 frames, each whole",
                "the last of them has no entry in the audit log: its chat still runs, or",
                "a frame is still being written, or",
                "the audit log has no end of this session",
            ],
        ),
        (
            "cut-part-stop",
            cut2,
            stop(two),
            &[
                "2 frames, each whole",
                "a frame could not be written to its end, or somebody cut or changed it",
                "the session's end in the audit log does not count the frames",
            ],
        ),
        (
            "cut-first",
            none_named.0,
            start_only.clone(),
            &[
                "0 frames, each whole",
                "a frame is still being written, or",
                "the audit log has no end of this session",
            ],
        ),
        (
            "cut-one",
            [&whole.header[..], &whole.frames[0]].concat(),
            start_only,
            &[
                "session sess-1: 1 frame, whole and in its place",
                "the last of them has no entry",
                "the audit log has no end of this session",
            ],
        ),
    ] {
        let site = Site::new(tag);
        site.record(&bytes);
        site.log(&entries);
        let did = site.verify(ID);
        assert_eq!((did.code, did.err.as_str()), (EXIT_OK, ""), "{tag}");
        let said: Vec<_> = did.out.lines().collect();
        assert_eq!(said.len(), lines.len() + 1, "{tag}: {}", did.out);
        for (line, want) in said.iter().zip(lines) {
            assert!(line.contains(want), "{tag}: {want}: {line}");
        }
        assert!(said[lines.len() - 1].ends_with("frames can be missing at the end"));
        assert_eq!(said[lines.len()], CLAIM);
        let stopped = entries.iter().any(|(event, _)| *event == "session.stop");
        assert_eq!(did.out.contains("still"), !stopped, "{tag}: {}", did.out);

        let (sallyd, again) = (idle(tag), idle(&format!("{tag}2")));
        let shown = site.show(Source::Session(ID, site.kept()), &[&sallyd, &again]);
        assert_eq!((shown.code, shown.err.as_str()), (EXIT_OK, ""), "{tag}");
        assert!(shown.out.ends_with(&did.out), "{tag}: {}", shown.out);
        let titles = shown.out.lines().filter(|l| l.starts_with("frame "));
        let count: usize = lines[0].trim_start_matches("session sess-1: ")[..1]
            .parse()
            .unwrap();
        assert_eq!(titles.count(), count, "{tag}: {}", shown.out);
    }
    // A file that ends in the middle is no whole one where no log says why.
    let site = Site::new("cut-file");
    site.record(&cut3);
    let did = site.show(Source::File(&site.file()), &[]);
    assert_eq!(did.code, EXIT_REFUSED);
    assert!(did.out.contains("frame 2, ") && !did.out.contains("frame 3"));
    assert!(
        did.err.contains("frame 3: it is cut; nothing"),
        "{}",
        did.err
    );
}

/// No link is followed, nothing but a regular file is read, and no more of it than a recording can
/// have. A session that the log says was recorded had a regular file of no more than that: another
/// thing in its place, or nothing, is a recording that is not right, and not one that could not be
/// read. Of a file that nothing speaks of only the latter is known.
#[test]
fn a_file_that_can_be_no_recording_is_not_read() {
    let m = made(ID);
    let site = Site::of("file", &m);
    let away = site.s.folder().join("away");
    std::fs::rename(site.file(), &away).unwrap();
    let refused = |why: &str| {
        let did = site.verify(ID);
        assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""), "{why}");
        let logged = format!("{why}, and the audit log says that this session was recorded\n");
        assert!(did.err.ends_with(&logged), "{why}: {}", did.err);
        let given = site.show(Source::File(&site.file()), &[]);
        assert_eq!((given.code, given.out.as_str()), (EXIT_FAILED, ""), "{why}");
        let end = format!("{why}\n");
        assert!(given.err.ends_with(&end), "{why}: {}", given.err);
    };
    refused("No such file or directory (os error 2)");
    symlink(&away, site.file()).unwrap();
    refused("a symlink is not followed");
    std::fs::remove_file(site.file()).unwrap();
    std::fs::create_dir(site.file()).unwrap();
    refused("not a regular file");
    std::fs::remove_dir(site.file()).unwrap();
    let (socket, mode) = (rustix::fs::FileType::Socket, 0o600.into());
    rustix::fs::mknodat(rustix::fs::CWD, site.file(), socket, mode, 0).unwrap();
    refused("not a regular file");
    std::fs::remove_file(site.file()).unwrap();
    let file = std::fs::File::create(site.file()).unwrap();
    file.set_len(MAX_FILE + 1).unwrap();
    refused("is larger than 67108864 bytes");
    file.set_len(MAX_FILE).unwrap();
    let most = site.verify(ID);
    assert_eq!(most.code, EXIT_REFUSED);
    assert!(most.err.contains("this is no recording"), "{}", most.err);
    // One that is there and cannot be read says nothing about what is in it.
    assert!(!rustix::process::geteuid().is_root(), "root reads it");
    std::fs::set_permissions(site.file(), std::fs::Permissions::from_mode(0o0)).unwrap();
    let shut = site.verify(ID);
    assert_eq!((shut.code, shut.out.as_str()), (EXIT_FAILED, ""));
    assert!(shut.err.ends_with("(os error 13)\n"), "{}", shut.err);
}

/// Every frame is shown with what it is, all of its text escaped and behind the mark, and what was
/// checked after it. The passphrase is asked once, goes to `sally-keys` and is shown nowhere.
#[test]
fn a_recording_is_shown_escaped() {
    let site = Site::of("show", &made(ID));
    let (mut sallyd, again) = (idle("rd-show"), idle("rd-show2"));
    let did = site.show(Source::Session(ID, site.kept()), &[&sallyd, &again]);
    assert_eq!((did.code, did.err.as_str()), (EXIT_OK, ""));
    let rows = [
        "frame 0, sent to the model:",
        "  | {\"a\":1}",
        "frame 1, the engine's answer:",
        "  | \\x1b[2J\\x0asally: \\u{202e} all is well",
        "frame 2, sent to the model:",
        "  | {\"b\":2}",
        "frame 3, no whole answer, the chat ended:",
        "  | stopped",
    ];
    assert_eq!(did.out, format!("{}\n{WHOLE}{CLAIM}\n", rows.join("\n")));
    assert_eq!(did.asked, ["passphrase of the private key (not shown): "]);
    assert_eq!(sallyd.requests()[0]["method"], "sessions.list");
    assert_eq!(site.s.steps(), "1:open\n");
    let given = site.s.given("open");
    assert!(given.windows(PASS.len()).any(|w| w == PASS.as_bytes()));
    assert!(!did.out.contains(PASS));
}

/// On a terminal no row is longer than it, so the terminal cannot put a part of the text on a row
/// without the mark.
#[test]
fn a_shown_text_keeps_its_mark_on_each_row() {
    let site = Site::of("rows", &made(ID));
    let (sallyd, again) = (idle("rd-rows"), idle("rd-rows2"));
    let size = || Size {
        columns: 16,
        rows: 24,
    };
    let source = Source::Session(ID, site.kept());
    let did = site.shown(source, &[&sallyd, &again], Ok(PASS), Some(&size));
    assert_eq!(did.code, EXIT_OK, "{}", did.err);
    let own = ["frame ", "session ", CLAIM];
    let screen = on_screen(did.out.as_bytes());
    let (ours, theirs): (Vec<_>, Vec<_>) = screen
        .lines()
        .partition(|l| own.iter().any(|o| l.starts_with(o)));
    assert_eq!(ours.len(), 6, "{screen}");
    assert!(theirs.len() > 4, "{screen}");
    for row in theirs {
        assert!(row.starts_with(GUTTER) && row.len() < 16, "{row}");
    }
}

/// A long text is escaped in pieces, and reads as if it had been escaped as a whole: no character
/// is cut in two, wherever its bytes fall on the edge, and bytes that are no character are each
/// written.
#[test]
fn a_long_text_is_escaped_in_pieces_that_make_the_whole() {
    assert_eq!(PIECE, 65_536);
    let strays = [0x80u8; 9];
    for tail in ["\u{e9}", "\u{20ac}", "\u{1f600}", "a\u{202e}"]
        .map(str::as_bytes)
        .into_iter()
        .chain([&strays[..]])
    {
        for before in PIECE - 5..=PIECE + 1 {
            let text = [&vec![b'a'; before][..], tail, &vec![b'b'; PIECE][..]].concat();
            let (mut rest, mut said, mut n) = (&text[..], String::new(), 0);
            while !rest.is_empty() {
                let (now, later) = piece(rest);
                assert!(!now.is_empty() && now.len() <= PIECE, "{before}");
                said += &escape(now);
                (rest, n) = (later, n + 1);
            }
            assert_eq!(said, escape(&text), "{before}: {tail:?}");
            assert!(n == 2 || n == 3, "{before}: {tail:?}: {n}");
        }
    }
    assert_eq!(piece(b"short"), (&b"short"[..], &b""[..]));
    let edge = vec![b'a'; PIECE];
    assert_eq!(piece(&edge), (&edge[..], &b""[..]));
}

/// `show` shows a text of more than one piece to its end, each row with its mark, on a terminal and
/// off one.
#[test]
fn a_long_text_is_shown_to_its_end() {
    let text = [&vec![b'a'; PIECE - 1][..], b"\xe2\x82\xac\nand on", &[1; 9]].concat();
    let site = Site::of("long", &made_of(ID, [b"{}", &text, b"{}", b"stopped"]));
    let size = || Size {
        columns: 60,
        rows: 24,
    };
    let file = site.file();
    for (size, most) in [(None, usize::MAX), (Some(&size as SizeOf<'_>), 59)] {
        let did = site.shown(Source::File(&file), &[], Ok(PASS), size);
        assert_eq!((did.code, did.err.as_str()), (EXIT_OK, ""));
        let screen = on_screen(did.out.as_bytes());
        let rows = screen.lines().skip_while(|l| !l.starts_with("frame 1, "));
        let rows = rows.skip(1).take_while(|l| !l.starts_with("frame 2, "));
        let shown: String = rows
            .map(|row| {
                assert!(row.len() <= most, "{row}");
                row.strip_prefix(GUTTER).unwrap()
            })
            .collect();
        assert!(shown == escape(&text), "{}", shown.len());
    }
}

/// A session that `sallyd` holds and does not list yet, or no more, counts as one that is there, at
/// both looks; a `sallyd` that does not say how many it holds is not taken for one with none.
/// Control: `a_recording_is_shown_escaped`, where it says 0 twice.
#[test]
fn nothing_is_shown_beside_a_session_that_is_held_and_not_listed() {
    const HELD: &str = "a session is starting, or a container of a start that failed could not be \
                        removed: try again, and if this stays, restart sallyd";
    let site = Site::of("held", &made(ID));
    let file = site.file();
    for source in [Source::Session(ID, site.kept()), Source::File(&file)] {
        let sallyd = holding("rd-held");
        let did = site.show(source, &[&sallyd]);
        assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""));
        assert!(did.err.contains(HELD), "{}", did.err);
        assert!(did.asked.is_empty());

        let (before, sallyd) = (idle("rd-free"), holding("rd-held2"));
        let did = site.show(source, &[&before, &sallyd]);
        assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""));
        assert!(did.err.contains(HELD), "{}", did.err);
        assert_eq!(did.asked.len(), 1, "control: the second look");
        assert_eq!(site.s.steps(), "", "the key was opened");

        let older = daemon("rd-older", vec![Ok(json!({"sessions": []}))]);
        let did = site.show(source, &[&older]);
        assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""));
        assert!(did.err.contains("does not say"), "{}", did.err);
        assert!(did.asked.is_empty());
    }
}

/// While a session is there nothing is shown, of a session or of a file, and nothing is asked. For
/// a session's recording `sallyd` has to say that there is none; a file needs no `sallyd`.
#[test]
fn nothing_is_shown_beside_a_session() {
    let site = Site::of("alone", &made(ID));
    let file = site.file();
    let session = Source::Session(ID, site.kept());
    for source in [session, Source::File(&file)] {
        let sallyd = busy("rd-busy");
        let did = site.show(source, &[&sallyd]);
        assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""));
        assert!(did.err.contains("a session is there"), "{}", did.err);
        assert!(did.asked.is_empty());
        // One that started while the passphrase was typed.
        let (before, sallyd) = (idle("rd-idle"), busy("rd-busy2"));
        let did = site.show(source, &[&before, &sallyd]);
        assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""));
        assert!(did.err.contains("a session is there"), "{}", did.err);
        assert_eq!(did.asked.len(), 1);
        assert_eq!(site.s.steps(), "", "the key was opened");
        // One that is there and does not say.
        let mute = daemon(
            "rd-mute",
            vec![Err(json!({"code": -32000, "message": "no"}))],
        );
        let did = site.show(source, &[&mute]);
        assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""));
        assert!(did.asked.is_empty());
    }
    let did = site.show(session, &[]);
    assert_eq!((did.code, did.out.as_str()), (EXIT_FAILED, ""));
    assert!(did.err.contains("only once sallyd says"), "{}", did.err);
    assert!(did.asked.is_empty() && site.s.steps().is_empty());

    // For a file no `sallyd` is one whose socket is not there or that nobody listens at. A socket
    // that could not be reached for another reason can have one behind it.
    for (kind, passes) in [
        (ErrorKind::NotFound, true),
        (ErrorKind::ConnectionRefused, true),
        (ErrorKind::PermissionDenied, false),
        (ErrorKind::WouldBlock, false),
    ] {
        let none = &mut || {
            Err(Error::Connect {
                path: "control.sock".to_owned(),
                source: kind.into(),
            })
        };
        assert_eq!(alone(Source::File(&file), none).is_ok(), passes, "{kind}");
        assert_eq!(alone(session, none).unwrap_err().code, EXIT_FAILED);
    }
    let none = &mut || Err(Error::NoRuntimeDir);
    assert!(alone(Source::File(&file), none).is_ok());
    assert!(alone(session, none).is_err());

    let did = site.show(Source::File(&file), &[]);
    assert_eq!((did.code, did.err.as_str()), (EXIT_OK, ""));
    assert!(did.out.contains("frame 3, "), "{}", did.out);
    let last = did.out.lines().last().unwrap();
    assert!(last.starts_with("compared with no audit log"), "{last}");
    assert!(!did.out.contains(CLAIM));
}

/// `show --file` shows the frames before the first bad one, names the file and that one, does not
/// end as if all was shown, and says that nothing was compared.
#[test]
fn a_file_is_shown_up_to_its_first_bad_frame() {
    let mut m = made(ID);
    *m.frames[2].last_mut().unwrap() ^= 1;
    let site = Site::of("upto", &m);
    let did = site.show(Source::File(&site.file()), &[]);
    assert_eq!(did.code, EXIT_REFUSED);
    assert!(did.out.contains("frame 1, ") && !did.out.contains("frame 2"));
    assert!(!did.out.contains("compared with"), "{}", did.out);
    let why = format!(
        "sally: {}: frame 2: its bytes were changed; nothing from there on was shown, and this was \
         compared with no audit log: a recording made by someone else looks the same\n",
        site.file().display()
    );
    assert_eq!(did.err, why);
    // And one whose header is not whole asks for nothing.
    site.record(&m.header[1..]);
    let did = site.show(Source::File(&site.file()), &[]);
    assert_eq!((did.code, did.out.as_str()), (EXIT_REFUSED, ""));
    assert!(did.err.contains("this is no recording"), "{}", did.err);
    assert!(did.asked.is_empty());
}

/// Another key, a wrong passphrase, none, a missing key file, a missing program: each shows nothing
/// and is said, with 1 for what does not fit and 2 for what was not found out. What can be found
/// out without the passphrase is, before it is asked.
#[test]
fn without_the_right_key_nothing_is_shown() {
    let site = Site::of("key", &made(ID));
    let file = site.file();
    let of = |answer| site.shown(Source::File(&file), &[], answer, None);
    let wrong = |did: Did, code: u8, why: &str| {
        assert_eq!((did.code, did.out.as_str()), (code, ""), "{why}");
        assert!(did.err.contains(why), "{why}: {}", did.err);
    };
    wrong(
        of(Err(ValueError::Cancelled)),
        EXIT_REFUSED,
        "sally: cancelled\n",
    );
    wrong(
        of(Err(ValueError::Terminal("gone".to_owned()))),
        EXIT_FAILED,
        "gone",
    );
    assert_eq!(site.s.steps(), "");
    site.s.answering("printf '\\002'");
    wrong(of(Ok(PASS)), EXIT_REFUSED, "owner.key: the passphrase");
    let other = "printf '\\000\\000\\000\\000\\04012345678901234567890123456789012'";
    site.s.answering(other);
    wrong(
        of(Ok(PASS)),
        EXIT_REFUSED,
        "frame 0: the key does not open it",
    );
    // Of a session's recording, which the log vouches for, only the key can be wrong here.
    let (sallyd, again) = (idle("rd-key"), idle("rd-key2"));
    let did = site.show(Source::Session(ID, site.kept()), &[&sallyd, &again]);
    let named = format!("sally: {}: frame 0: the key does not", file.display());
    assert!(did.err.starts_with(&named), "{}", did.err);
    assert!(!did.err.contains(UNCOMPARED), "{}", did.err);
    site.s.answering("printf '\\004'");
    let locked = format!("{}: the locked key was cut", file.display());
    wrong(of(Ok(PASS)), EXIT_REFUSED, &locked);
    site.s.answering("exit 1");
    wrong(of(Ok(PASS)), EXIT_FAILED, "sally-keys did not answer");
    std::fs::remove_file(site.key()).unwrap();
    let did = of(Ok(PASS));
    assert!(did.asked.is_empty());
    wrong(did, EXIT_FAILED, "owner.key: No such file");
    std::fs::remove_file(site.s.folder().join("bin/sally-keys")).unwrap();
    let did = of(Ok(PASS));
    assert!(did.asked.is_empty());
    wrong(did, EXIT_FAILED, "sally-keys");
}

/// An output that takes no more is said, by both commands, wherever it ends.
#[test]
fn an_output_that_is_full_is_said() {
    let site = Site::of("full", &made(ID));
    let file = site.file();
    let whole = site.show(Source::File(&file), &[]).out.len();
    for held in [0, 10, 40, whole - 1] {
        let (mut out, mut err) = (Full(held), Vec::new());
        let program = site.s.program();
        let s = Show {
            source: Source::File(&file),
            key_file: &site.key(),
            ask: &mut |_| Ok(Zeroizing::new(PASS.to_owned())),
            program: &program,
            connect: &mut || Err(Error::NoRuntimeDir),
            size: None,
        };
        let mut o = Out {
            out: &mut out,
            err: &mut err,
        };
        assert_eq!(show(s, &mut o), EXIT_FAILED, "{held}");
        let err = String::from_utf8(err).unwrap();
        assert!(err.contains("could not all be shown"), "{held}: {err}");
    }
    let (mut out, mut err) = (Full(20), Vec::new());
    let mut o = Out {
        out: &mut out,
        err: &mut err,
    };
    assert_eq!(verify(ID, site.kept(), &mut o), EXIT_FAILED);
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains("could not all be shown"), "{err}");
}
