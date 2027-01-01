#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::json;

use super::super::seal::Sealer;
use super::super::{Header, KEY_BYTES, Kind};
use super::*;
use crate::audit::Actor;

const ID: &str = "sess-1";

fn hex(sum: &Sum) -> String {
    sum.iter().map(|b| format!("{b:02x}")).collect()
}

fn entry(seq: u64, session: &str, event: &str, args: Value) -> Entry {
    Entry {
        seq,
        ts: String::new(),
        session: Some(session.to_owned()),
        actor: Actor::Sallyd,
        event: event.to_owned(),
        decision: None,
        args,
        args_sha256: String::new(),
        prev_hash: String::new(),
        hash: String::new(),
    }
}

/// A recording and the entries that `sallyd` writes with it.
struct Made {
    header: Vec<u8>,
    frames: Vec<Vec<u8>>,
    entries: Vec<Entry>,
}

/// The recording of session `id` with two chats, of `texts`; the second one got no answer.
fn made_of(id: &str, texts: [&[u8]; 4]) -> Made {
    let header = Header {
        id: id.to_owned(),
        locked: b"locked key".to_vec(),
        random: [9; KEY_BYTES],
    };
    let begun = hex(Chain::begin(&header.locked).link());
    let (mut sealer, head) = Sealer::begin(&header, &[7; KEY_BYTES]).unwrap();
    let start = json!({"kind": "conversation", "locked_key_sha256": begun,
                       "configured_key_sha256": "0".repeat(64)});
    let mut entries = vec![entry(1, id, "session.start", json!({"recording": start}))];
    let mut frames = Vec::new();
    let kinds = [Kind::Request, Kind::Answer, Kind::Request, Kind::End];
    for (n, (kind, text)) in (0u64..).zip(kinds.into_iter().zip(texts)) {
        frames.push(sealer.seal(kind, text).unwrap().bytes);
        if n % 2 == 1 {
            let chain = hex(sealer.chain().link());
            let recorded = json!({"request": n - 1, "answer": n, "chain": chain});
            let args = json!({"status": 200, "recorded": recorded});
            entries.push(entry(n + 1, id, "llm.response", args));
        }
    }
    let recorded = json!({"frames": 4, "chain": hex(sealer.chain().link())});
    let stop = json!({"reason": "request", "recorded": recorded});
    entries.push(entry(9, id, "session.stop", stop));
    Made {
        header: head,
        frames,
        entries,
    }
}

fn made() -> Made {
    made_of(ID, [b"{}", b"{\"a\":1}", b"{}", b"stopped"])
}

impl Made {
    fn file(&self) -> Vec<u8> {
        [self.header.clone(), self.frames.concat()].concat()
    }

    /// `file` against these entries.
    fn check(&self, file: &[u8]) -> Result<Checked, Mismatch> {
        let mut logged = Logged::of(ID);
        for e in &self.entries {
            logged.see(e);
        }
        logged.check(&Recording::parse(file).unwrap())
    }

    /// Its own file against its entries.
    fn own(&self) -> Result<Checked, Mismatch> {
        self.check(&self.file())
    }
}

const WHOLE: Checked = Checked {
    frames: 4,
    unnamed: 0,
    cut: false,
    count: Count::Counted,
};

#[test]
fn a_recording_that_nobody_touched_is_as_the_log_says() {
    let mut m = made();
    assert_eq!(m.own(), Ok(WHOLE));
    // Entries of other sessions, and others of this one, say nothing of it.
    let theirs = made_of("sess-2", [b"x"; 4]).entries;
    m.entries.splice(0..0, theirs);
    let other = json!({"recorded": 1, "recording": 1});
    m.entries.push(entry(11, ID, "tool.result", other.clone()));
    let mut nobodys = entry(12, "", "session.start", other);
    nobodys.session = None;
    m.entries.push(nobodys);
    assert_eq!(m.own(), Ok(WHOLE));
}

/// A byte changed, a frame dropped, two swapped, one of another session, the end cut: the first
/// frame that is wrong is named.
#[test]
fn the_first_bad_frame_is_named() {
    let m = made();
    let at = |number, fault| Err(Mismatch::Frame { number, fault });
    let of = |frames: &[&Vec<u8>]| {
        let mut file = m.header.clone();
        frames.iter().for_each(|f| file.extend_from_slice(f));
        m.check(&file)
    };
    let [a, b, c, d] = &m.frames[..] else {
        panic!("four frames")
    };
    let mut changed = c.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(of(&[a, b, &changed, d]), at(2, Fault::Sum));
    assert_eq!(of(&[a, c, d]), at(1, Fault::Number(2)));
    assert_eq!(of(&[a, c, b, d]), at(1, Fault::Number(2)));
    let cut = d[..d.len() - 1].to_vec();
    assert_eq!(of(&[a, b, c, &cut]), at(3, Fault::Cut));
    let missing = |first| Err(Mismatch::Missing { first, named: 4 });
    assert_eq!(of(&[a, b, c]), missing(3));
    assert_eq!(of(&[]), missing(0));

    // Right in themselves, with a right number, and another session's or another text's.
    let theirs = made_of("sess-2", [b"{}", b"{\"a\":1}", b"{}", b"stopped"]);
    let other = |first, last| Err(Mismatch::Other { first, last });
    assert_eq!(of(&[a, &theirs.frames[1], c, d]), other(0, 1));
    assert_eq!(of(&[a, b, &theirs.frames[2], d]), other(2, 3));
    assert_eq!(of(&[a, b, c, d]), Ok(WHOLE), "control");
}

#[test]
fn a_file_made_anew_with_right_sums_is_not_the_logs() {
    let m = made();
    let anew = made_of(ID, [b"{}", b"{\"a\":2}", b"{}", b"stopped"]);
    let other = Mismatch::Other { first: 0, last: 1 };
    assert_eq!(m.check(&anew.file()), Err(other));

    // A frame more than there were.
    let header = Header {
        id: ID.to_owned(),
        locked: b"locked key".to_vec(),
        random: [9; KEY_BYTES],
    };
    let (mut sealer, _) = Sealer::begin(&header, &[7; KEY_BYTES]).unwrap();
    let mut fifth = Vec::new();
    for _ in 0..5 {
        fifth = sealer.seal(Kind::Request, b"{}").unwrap().bytes;
    }
    let more = [m.file(), fifth].concat();
    assert_eq!(m.check(&more), Err(Mismatch::More { first: 4 }));
}

/// A stop that contradicts an answer's entry: the frames are not its, or are fewer than the entry
/// names. No range runs backwards.
#[test]
fn a_stop_that_contradicts_an_entry_is_no_confirmation() {
    let mut m = made();
    let mut stop = |frames, chain| {
        m.entries.pop();
        let recorded = json!({"frames": frames, "chain": chain});
        let args = json!({"recorded": recorded});
        m.entries.push(entry(9, ID, "session.stop", args));
        m.own()
    };
    let other = Mismatch::Other { first: 2, last: 3 };
    assert_eq!(stop(4, "0".repeat(64)), Err(other));
    let file = made().file();
    let second = Recording::parse(&file).unwrap().frames().nth(1).unwrap();
    let chain = hex(second.unwrap().chain.link());
    assert_eq!(stop(2, chain.clone()), Err(Mismatch::More { first: 2 }));
    m.frames.truncate(2);
    let missing = Mismatch::Missing { first: 2, named: 4 };
    assert_eq!(m.own(), Err(missing));
}

#[test]
fn another_sessions_file_and_another_locked_key_are_refused() {
    let m = made();
    let theirs = made_of("sess-2", [b"{}"; 4]);
    let session = Mismatch::Session("sess-2".to_owned());
    assert_eq!(m.check(&theirs.file()), Err(session));

    let header = Header {
        id: ID.to_owned(),
        locked: b"another key".to_vec(),
        random: [9; KEY_BYTES],
    };
    let (_, head) = Sealer::begin(&header, &[7; KEY_BYTES]).unwrap();
    let file = [head, m.frames.concat()].concat();
    assert_eq!(m.check(&file), Err(Mismatch::LockedKey));
}

/// A session that was killed has no count, and maybe no entry for its last chat: that is said, and
/// frames that the log does name still have to be there.
#[test]
fn without_a_count_the_end_is_not_vouched_for() {
    let mut m = made();
    m.entries.pop();
    let checked = |unnamed, count| {
        Ok(Checked {
            frames: 4,
            unnamed,
            cut: false,
            count,
        })
    };
    assert_eq!(m.own(), checked(0, Count::NoStop));
    m.entries.pop();
    assert_eq!(m.own(), checked(2, Count::NoStop));
    let short = [&m.header[..], &m.frames[0]].concat();
    let missing = Mismatch::Missing { first: 1, named: 2 };
    assert_eq!(m.check(&short), Err(missing));
    // A stop that closed the recording too late has no word of it.
    m.entries.push(entry(9, ID, "session.stop", json!({})));
    assert_eq!(m.own(), checked(2, Count::Uncounted));
}

/// The last frame is there in part: that is what a power loss or a full disk leaves, and it is said
/// and no mismatch, with a stop that counts nothing or without one. Not so when the log names the
/// frame or counts the frames, or when the part is of another number.
#[test]
fn a_last_frame_that_nothing_names_may_be_cut() {
    let mut m = made();
    let of = |m: &Made, whole: usize, part: &[u8]| {
        m.check(&[&m.header[..], &m.frames[..whole].concat(), part].concat())
    };
    let part = |frame: &[u8], most: usize| frame[..frame.len().min(most)].to_vec();
    let (third, fourth) = (m.frames[2].clone(), m.frames[3].clone());
    let cut = |number| {
        Err(Mismatch::Frame {
            number,
            fault: Fault::Cut,
        })
    };
    assert_eq!(of(&m, 3, &part(&fourth, 1)), cut(3), "counted");
    assert_eq!(of(&m, 4, &part(&fourth, 1)), cut(4), "past the count");
    m.entries.pop();
    assert_eq!(of(&m, 3, &part(&fourth, 1)), cut(3), "named");
    m.entries.pop();
    let checked = |frames, count| {
        Ok(Checked {
            frames,
            unnamed: frames - 2,
            cut: true,
            count,
        })
    };
    // In its head, in its text, and without the last byte of its sum.
    for most in [1, 14, fourth.len() - 1] {
        let part = part(&fourth, most);
        assert_eq!(of(&m, 3, &part), checked(3, Count::NoStop), "{most}");
    }
    assert_eq!(of(&m, 2, &part(&third, 5)), checked(2, Count::NoStop));
    let first = m.frames[1].clone();
    assert_eq!(of(&m, 1, &part(&first, 5)), cut(1), "named");
    let number = Err(Mismatch::Frame {
        number: 2,
        fault: Fault::Number(3),
    });
    assert_eq!(of(&m, 2, &part(&fourth, 14)), number);
    m.entries.push(entry(9, ID, "session.stop", json!({})));
    let part = part(&fourth, 14);
    assert_eq!(of(&m, 3, &part), checked(3, Count::Uncounted));
}

/// A chat whose answer could not be recorded has its request alone in the log.
#[test]
fn a_chat_with_a_request_alone_is_confirmed_by_it() {
    let mut m = made();
    m.frames.truncate(3);
    let file = m.file();
    let chain = Recording::parse(&file).unwrap().frames().last().unwrap();
    let chain = hex(chain.unwrap().chain.link());
    m.entries.truncate(2);
    let recorded = json!({"request": 2, "chain": chain});
    let args = json!({"recorded": recorded, "reason": "record-failed"});
    m.entries.push(entry(4, ID, "llm.response", args));
    let checked = Checked {
        frames: 3,
        unnamed: 0,
        cut: false,
        count: Count::NoStop,
    };
    assert_eq!(m.own(), Ok(checked));
}

/// A recording without a chat is vouched for by the count alone, whose chain is the header's.
#[test]
fn a_recording_without_a_chat_has_its_header_checked() {
    let mut m = made();
    m.frames.clear();
    m.entries.truncate(1);
    let file = m.file();
    let chain = hex(Recording::parse(&file).unwrap().chain().link());
    for (chain, is) in [
        (
            chain,
            Ok(Checked {
                frames: 0,
                unnamed: 0,
                cut: false,
                count: Count::Counted,
            }),
        ),
        ("0".repeat(64), Err(Mismatch::Header)),
    ] {
        let recorded = json!({"frames": 0, "chain": chain});
        let stop = entry(9, ID, "session.stop", json!({"recorded": recorded}));
        m.entries.truncate(1);
        m.entries.push(stop);
        assert_eq!(m.own(), is);
    }
}

#[test]
fn a_session_that_the_log_does_not_name_as_recorded_is_refused() {
    let mut m = made();
    let file = m.file();
    m.entries.clear();
    assert_eq!(m.check(&file), Err(Mismatch::NoSession));
    for start in [json!({}), json!({"recording": {"kind": "none"}})] {
        m.entries = vec![entry(1, ID, "session.start", start)];
        assert_eq!(m.check(&file), Err(Mismatch::NotRecorded));
    }
}

/// An entry that says something of a recording and not in its form is named, and nothing is
/// guessed from it.
#[test]
fn an_entry_out_of_its_form_is_named() {
    let sum = "a".repeat(64);
    let start = |r: Value| ("session.start", json!({"recording": r}));
    let chat = |r: Value| ("llm.response", json!({"recorded": r}));
    let stop = |r: Value| ("session.stop", json!({"recorded": r}));
    for (event, args) in [
        start(json!(null)),
        start(json!({"kind": "other", "locked_key_sha256": sum})),
        start(json!({"kind": "conversation"})),
        start(json!({"kind": "conversation", "locked_key_sha256": "a".repeat(62)})),
        start(json!({"kind": "conversation", "locked_key_sha256": "a".repeat(66)})),
        start(json!({"kind": "conversation", "locked_key_sha256": "a".repeat(65)})),
        start(json!({"kind": "conversation", "locked_key_sha256": "A".repeat(64)})),
        chat(json!({"request": 6, "answer": 7})),
        chat(json!({"chain": sum})),
        chat(json!({"request": 6, "answer": -7, "chain": sum})),
        // A frame that an earlier entry names.
        chat(json!({"request": 0, "answer": 1, "chain": sum})),
        stop(json!({"frames": 4})),
        stop(json!({"chain": sum})),
    ] {
        let mut m = made();
        // The only one of its kind: a second start or stop is refused whatever it says.
        m.entries
            .retain(|e| e.event != event || event == "llm.response");
        m.entries.push(entry(20, ID, event, args.clone()));
        m.entries.push(entry(21, ID, event, args.clone()));
        assert_eq!(m.own(), Err(Mismatch::Entry(20)), "{event} {args}");
    }
}

/// A session starts once and stops once: a second one, in its form, is named.
#[test]
fn a_second_start_or_stop_is_named() {
    let whole = json!({"frames": 4, "chain": "a".repeat(64)});
    for (event, args) in [
        ("session.start", json!({"recording": {"kind": "none"}})),
        ("session.stop", json!({"recorded": whole})),
    ] {
        let mut m = made();
        m.entries.push(entry(20, ID, event, args));
        assert_eq!(m.own(), Err(Mismatch::Entry(20)), "{event}");
    }
}
