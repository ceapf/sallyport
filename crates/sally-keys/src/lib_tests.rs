#![allow(clippy::unwrap_used)]

use std::cell::Cell;

use super::*;

const PASS: &[u8] = b"correct horse battery staple";
/// The least work the library takes.
const LIGHT: u8 = 1;

fn request(fields: &[&[u8]]) -> Vec<u8> {
    let mut all = Vec::new();
    for f in fields {
        all.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
        all.extend_from_slice(f);
    }
    all
}

fn done(step: Step, fields: &[&[u8]]) -> Vec<Zeroizing<Vec<u8>>> {
    answer(step, &request(fields), LIGHT).unwrap()
}

fn refused(step: Step, fields: &[&[u8]]) -> KeyError {
    answer(step, &request(fields), LIGHT).unwrap_err()
}

/// The limit for core dumps never passes the hard one, which could not be raised.
#[test]
fn the_limit_for_core_dumps_is_one_or_none() {
    for (hard, limit) in [(None, 1), (Some(4096), 1), (Some(1), 1), (Some(0), 0)] {
        assert_eq!(core_limit(hard), limit, "{hard:?}");
    }
}

/// The three steps, one after the other: what is locked to the pair that was made opens with its
/// file and its passphrase.
#[test]
fn a_key_that_was_locked_opens_again() {
    let made = done(Step::Make, &[PASS]);
    let [public, file] = &made[..] else {
        panic!("{} fields", made.len());
    };
    assert!(public.starts_with(b"age1pq1"), "the library's default kind");
    assert!(file.starts_with(b"age-encryption.org/v1\n"));
    let key = [7; 32];
    let locked = done(Step::Lock, &[public, &key]);
    assert_eq!(locked.len(), 1);
    let opened = done(Step::Open, &[PASS, file, &locked[0]]);
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0][..], key);
}

/// Each thing that can be wrong has its own reason.
#[test]
fn each_refusal_says_which_part_is_wrong() {
    let made = done(Step::Make, &[PASS]);
    let (public, file) = (&made[0][..], &made[1][..]);
    let locked = done(Step::Lock, &[public, &[7; 32]]);
    let locked = &locked[0][..];
    let other = done(Step::Make, &[PASS]);
    for (step, fields, why) in [
        (Step::Make, vec![&b""[..]], KeyError::Request),
        (Step::Make, vec![b"\xff"], KeyError::Request),
        (Step::Make, vec![PASS, PASS], KeyError::Request),
        (Step::Lock, vec![public, &[7; 31]], KeyError::Request),
        (Step::Lock, vec![public, &[7; 33]], KeyError::Request),
        (Step::Lock, vec![b"", &[7; 32]], KeyError::Request),
        (Step::Lock, vec![b"age1pq1x", &[7; 32]], KeyError::Public),
        (Step::Lock, vec![public], KeyError::Request),
        (
            Step::Open,
            vec![b"wrong", file, locked],
            KeyError::Passphrase,
        ),
        (Step::Open, vec![b"", file, locked], KeyError::Request),
        (Step::Open, vec![PASS, b"x", locked], KeyError::File),
        (Step::Open, vec![PASS, file, b"x"], KeyError::Locked),
        (Step::Open, vec![PASS, &other[1], locked], KeyError::Locked),
        (Step::Open, vec![PASS, file], KeyError::Request),
    ] {
        assert_eq!(refused(step, &fields), why, "{step:?} {}", fields.len());
    }
}

/// A request of the most bytes is read; one more is refused, whatever is in it.
#[test]
fn a_request_has_a_bound() {
    let made = done(Step::Make, &[PASS]);
    let file = |n: usize| request(&[PASS, &vec![b'x'; n], &made[0]]);
    let room = wire::MAX_REQUEST - file(0).len();
    let at = |n: usize| answer(Step::Open, &file(n), LIGHT).unwrap_err();
    assert_eq!(at(room), KeyError::File);
    assert_eq!(at(room + 1), KeyError::Request);
}

#[test]
fn a_step_is_one_argument() {
    let of = |args: &[&str]| Step::of(args.iter().map(OsString::from));
    assert_eq!(of(&["make"]), Some(Step::Make));
    assert_eq!(of(&["lock"]), Some(Step::Lock));
    assert_eq!(of(&["open"]), Some(Step::Open));
    for args in [&[][..], &["Make"], &["make", "lock"], &["make", ""], &[""]] {
        assert_eq!(of(args), None, "{args:?}");
    }
}

/// A pipe that says how much was written by the time it is read.
struct After<'a> {
    written: &'a Cell<usize>,
    at_read: Cell<Option<usize>>,
    bytes: &'a [u8],
}

impl Read for After<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at_read.get().is_none() {
            self.at_read.set(Some(self.written.get()));
        }
        self.bytes.read(buf)
    }
}

struct Counting<'a>(&'a Cell<usize>, Vec<u8>);

impl Write for Counting<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.1.write(buf)
    }

    /// What was only written may still be in a buffer: it counts once it is flushed.
    fn flush(&mut self) -> io::Result<()> {
        self.0.set(self.1.len());
        Ok(())
    }
}

/// The greeting is out before a byte is read, and the answer comes after it; a request past the
/// bound is refused and not read on for ever; no step reads nothing and says nothing.
#[test]
fn it_greets_before_it_reads() {
    let serve_all = |arg: &str, bytes: &[u8]| {
        let written = Cell::new(0);
        let mut from = After {
            written: &written,
            at_read: Cell::new(None),
            bytes,
        };
        let mut to = Counting(&written, Vec::new());
        let ended = serve([OsString::from(arg)].into_iter(), &mut from, &mut to);
        assert_eq!(written.get(), to.1.len(), "all of it is flushed");
        (ended.is_ok(), from.at_read.get(), to.1, from.bytes.len())
    };
    let greeted = Some(wire::GREETING.len());
    let bad = [wire::GREETING, &[1]].concat();
    let locked = request(&[b"age1pq1x", &[7; 32]]);
    let no_key = [wire::GREETING, &[5]].concat();
    assert_eq!(serve_all("lock", &locked), (true, greeted, no_key, 0));
    assert_eq!(serve_all("lock", b"x"), (true, greeted, bad.clone(), 0));
    let much = vec![0; wire::MAX_REQUEST * 3];
    let left = much.len() - wire::MAX_REQUEST - 1;
    assert_eq!(serve_all("open", &much), (true, greeted, bad, left));
    let not_read = (false, None, Vec::new(), locked.len());
    assert_eq!(serve_all("unlock", &locked), not_read);
}
