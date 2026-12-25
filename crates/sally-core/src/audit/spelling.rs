//! The search for a secret in every spelling of a family, mixed freely (SI-3; ARCHITECTURE §7,
//! Redaction).
//!
//! A text that a program encodes and another decodes can carry a secret whose bytes are each
//! written in one of several ways: `/` as `/`, `\/` or `\u002f` in a JSON string, `+` as `+` or
//! `%2B` in a query. A [`Search`] reads the text in all these ways at once and reports the bytes
//! of every occurrence, whole.
//!
//! It is the prefix-function (Knuth-Morris-Pratt) search over the bytes read. A [`State`] says
//! "the last `k` bytes read are the secret's first `k`". Where a text byte can be read in two ways
//! (it stands for itself, and it ends an escape; a `+` is itself and a space) a state goes on in
//! both. So several states can live at one place, but only while the secret matches several
//! readings of the same text, which takes a secret that itself looks like escaped text.
//!
//! Spellings differ in length, so a state also keeps where each of its bytes began: its path, as
//! [`Run`]s of bytes equally long. Two rules keep the states few, and neither loses a match:
//!
//! - of two states with the same `k`, the one that began earlier stays: what the other covers, it
//!   covers. If both began at one place, the one whose newest byte that differs began earlier;
//! - a state that is a border of a longer one goes when each of its bytes began no earlier than
//!   the longer one's: the prefix function brings it back when the longer one ends.
//!
//! A place where more states than the bound would stay ends the search ([`TooMany`]): what is
//! left unread can hold the secret, so the caller must not let it out.
#![deny(clippy::indexing_slicing)]

use std::ops::Range;

use zeroize::Zeroizing;

/// The most text bytes one byte is spelled with (`\u002b`).
const LONGEST: u64 = 6;
/// The places whose states are kept: this one and at least [`LONGEST`] before it. A power of two.
const PLACES: usize = 8;
/// No length to try next.
const NONE: u32 = u32::MAX;
/// No run before this one.
const ROOT: u64 = u64::MAX;
/// The runs [`Trail::no_later`] compares before it gives up.
const RUNS_COMPARED: u32 = 16;
/// Runs kept before the first look for those no state needs any more.
const RUNS_KEPT: usize = 1024;

/// The states a [`Search`] keeps at one place, in the redaction of what a sandbox receives and of
/// the logs. Only a value that itself looks like escaped text can reach more.
pub const KEPT: usize = 4;

/// Every family, in the order searched.
pub const FAMILIES: [Family; 2] = [Family::Json, Family::Percent];

/// The ways one byte can be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// In a JSON string: itself, `\u00XX` with each digit in either case, or one of the short
    /// escapes (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`).
    Json,
    /// In a URL or a form: itself, `%XX` with each digit in either case, or `+` for a space.
    Percent,
}

impl Family {
    /// The byte every escape of the family begins with.
    const fn intro(self) -> u8 {
        match self {
            Self::Json => b'\\',
            Self::Percent => b'%',
        }
    }

    /// The most text bytes one byte is spelled with.
    #[must_use]
    pub const fn longest(self) -> usize {
        match self {
            Self::Json => 6,
            Self::Percent => 3,
        }
    }

    /// The way to read the end of the text that is not its last byte standing for itself: how many
    /// bytes it takes and the byte it stands for. `tail` holds the last eight bytes, the newest
    /// lowest.
    #[inline]
    fn escape(self, tail: u64) -> Option<(u8, u8)> {
        let [.., f, e, d, c, b, a] = tail.to_be_bytes();
        match self {
            Self::Percent if a == b'+' => Some((1, b' ')),
            Self::Percent if c == b'%' => Some((3, hex(b)? << 4 | hex(a)?)),
            Self::Percent => None,
            Self::Json if b == b'\\' => {
                let byte = match a {
                    b'"' | b'\\' | b'/' => a,
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    _ => return None,
                };
                Some((2, byte))
            }
            Self::Json if [f, e, d, c] == *b"\\u00" => {
                let byte = hex(b)? << 4 | hex(a)?;
                byte.is_ascii().then_some((6, byte))
            }
            Self::Json => None,
        }
    }
}

const fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// `count` bytes read one after the other, each from `step` text bytes, the newest ending at
/// `end`; the run read before them is `parent`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Run {
    end: u64,
    count: u64,
    parent: u64,
    step: u64,
}

const NO_RUN: Run = Run {
    end: 0,
    count: 0,
    parent: ROOT,
    step: 0,
};

/// A run that others follow.
#[derive(Clone, Copy)]
struct Node {
    run: Run,
    /// The bytes read on this path up to the end of this run.
    depth: u64,
    /// The runs before this one.
    level: u64,
    /// A run further back; following these reaches any depth in logarithmic time.
    jump: u64,
}

/// The runs of every path a state may still need.
struct Trail {
    nodes: Vec<Node>,
    /// The number of the first of `nodes`.
    base: u64,
}

impl Trail {
    fn get(&self, id: u64) -> Option<&Node> {
        let i = usize::try_from(id.checked_sub(self.base)?).ok()?;
        self.nodes.get(i)
    }

    /// Stores `run`, for the runs that follow it.
    fn push(&mut self, run: Run) -> u64 {
        let id = self.base + self.nodes.len() as u64;
        let node = match self.get(run.parent) {
            None => Node {
                run,
                depth: run.count,
                level: 0,
                jump: ROOT,
            },
            Some(p) => {
                let far = self.get(p.jump).and_then(|j| {
                    let jj = self.get(j.jump)?;
                    (p.level - j.level == j.level - jj.level).then_some(j.jump)
                });
                Node {
                    run,
                    depth: p.depth + run.count,
                    level: p.level + 1,
                    jump: far.unwrap_or(run.parent),
                }
            }
        };
        self.nodes.push(node);
        id
    }

    /// Where the newest `k` bytes of the path that ends with `run` begin.
    fn start(&self, run: Run, k: u64) -> u64 {
        if k <= run.count {
            return run.end - run.step * k;
        }
        let Some(mut n) = self.get(run.parent) else {
            return run.end - run.step * run.count;
        };
        // The byte wanted, counted from the beginning of the path.
        let want = (n.depth + run.count + 1).saturating_sub(k);
        while n.depth - n.run.count >= want {
            n = match self.get(n.jump) {
                Some(j) if j.depth >= want => j,
                _ => match self.get(n.run.parent) {
                    Some(p) => p,
                    None => break,
                },
            };
        }
        n.run.end - n.run.step * (n.depth - want + 1).min(n.run.count)
    }

    /// The path that ends with `run`, without its newest `n` bytes (at most `run`'s own).
    fn back(&self, run: Run, n: u64) -> Run {
        if n < run.count {
            return Run {
                end: run.end - run.step * n,
                count: run.count - n,
                ..run
            };
        }
        self.get(run.parent).map_or(NO_RUN, |p| p.run)
    }

    /// Of two paths whose newest `k` bytes are the same, whether `a` is the one to keep, not `b`.
    fn earlier(&self, mut a: Run, mut b: Run, mut k: u64) -> bool {
        // One path can follow the other's own runs a byte behind, so a walk along both could take
        // all `k`: where they begin is looked up first.
        let (x, y) = (self.start(a, k), self.start(b, k));
        if x != y {
            return x < y;
        }
        while a != b {
            let n = a.count.min(b.count).min(k);
            if n == 0 {
                break;
            }
            let (x, y) = (a.end - a.step, b.end - b.step);
            if x != y {
                return x < y;
            }
            if n > 1 && a.step != b.step {
                return a.step > b.step;
            }
            k -= n;
            (a, b) = (self.back(a, n), self.back(b, n));
        }
        false
    }

    /// Whether each of the newest `k` bytes of `a` begins no later than the same byte of `b`. The
    /// walk is bounded: a "no" where "yes" is right keeps a state too many and loses nothing.
    fn no_later(&self, mut a: Run, mut b: Run, mut k: u64) -> bool {
        for _ in 0..RUNS_COMPARED {
            if a == b {
                return true;
            }
            let n = a.count.min(b.count).min(k);
            // Within n bytes both step evenly, so the first and the last settle those between.
            if n == 0 || a.end - a.step > b.end - b.step || a.end - a.step * n > b.end - b.step * n
            {
                return false;
            }
            k -= n;
            if k == 0 {
                return true;
            }
            (a, b) = (self.back(a, n), self.back(b, n));
        }
        false
    }

    /// Drops the runs that ended before `oldest`, now and then; all of them when nothing is
    /// `alive`.
    #[inline]
    fn forget(&mut self, alive: bool, pos: u64, oldest: u64) {
        let have = self.nodes.len();
        let dead = if !alive {
            have
        } else if have > RUNS_KEPT && pos.is_multiple_of(RUNS_KEPT as u64) {
            self.nodes.partition_point(|n| n.run.end < oldest)
        } else {
            return;
        };
        if dead > have / 2 {
            self.nodes.drain(..dead);
            self.base += dead as u64;
        }
    }
}

/// The last `k` bytes read are the secret's first `k`.
#[derive(Clone, Copy)]
struct State {
    /// The run that ends at the state's place: its bytes, the run before it, their length.
    count: u64,
    parent: u64,
    /// Where the last whole match on this path ended, and how many bytes were read since
    /// ([`NONE`]: there was none).
    hit: u64,
    since: u32,
    k: u32,
    step: u8,
}

const DEAD: State = State {
    count: 0,
    parent: ROOT,
    hit: 0,
    since: NONE,
    k: 0,
    step: 0,
};

impl State {
    fn run(&self, end: u64) -> Run {
        Run {
            end,
            count: self.count,
            parent: self.parent,
            step: u64::from(self.step),
        }
    }

    /// Whether this state's newest `k` bytes and `other`'s lie at the same places, seen without a
    /// walk: one run each, of bytes equally long.
    #[inline]
    fn alike(&self, other: &Self, k: u32) -> bool {
        self.step == other.step && self.count.min(other.count) >= u64::from(k)
    }
}

/// The states after one text byte.
#[derive(Clone, Copy)]
struct Place<const N: usize> {
    len: usize,
    states: [State; N],
}

impl<const N: usize> Place<N> {
    #[inline]
    fn live(&self) -> &[State] {
        self.states.get(..self.len).unwrap_or_default()
    }

    /// Keeps `x`, unless one of the first `among` states makes it needless; drops those of them
    /// that `x` makes needless. All end at `pos`. `false`: there is no room.
    #[inline]
    fn keep(&mut self, t: &Borders, trail: &Trail, pos: u64, among: usize, x: State) -> bool {
        let mut i = 0;
        while let Some(y) = self.states.get(i) {
            if i >= among.min(self.len) {
                break;
            }
            if x.k == y.k {
                if !x.alike(y, x.k)
                    && trail.earlier(x.run(pos), y.run(pos), u64::from(x.k))
                    && let Some(y) = self.states.get_mut(i)
                {
                    *y = x;
                }
                return true;
            }
            let (long, short) = if x.k > y.k { (&x, y) } else { (y, &x) };
            if t.is_border(short.k, long.k)
                && (long.alike(short, short.k)
                    || trail.no_later(long.run(pos), short.run(pos), u64::from(short.k)))
            {
                if short.k == x.k {
                    return true;
                }
                self.len -= 1;
                self.states.swap(i, self.len);
                continue;
            }
            i += 1;
        }
        match self.states.get_mut(self.len) {
            Some(free) => {
                *free = x;
                self.len += 1;
                true
            }
            None => false,
        }
    }
}

/// What the search knows of a secret beforehand: its borders. A border of the first `k` bytes is
/// a shorter beginning of the secret that they also end with. Wiped on drop.
pub struct Borders {
    len: u32,
    /// For each `k`: the length to try when the byte after the first `k` is another one.
    next: Zeroizing<Vec<u32>>,
    /// The longest border of the whole secret.
    whole: u32,
    /// For each `k`: when a walk of the tree of borders enters it and leaves it.
    enter: Zeroizing<Vec<u32>>,
    leave: Zeroizing<Vec<u32>>,
}

fn at(v: &[u32], i: u32) -> u32 {
    v.get(i as usize).copied().unwrap_or(NONE)
}

fn set(v: &mut [u32], i: u32, value: u32) {
    if let Some(x) = v.get_mut(i as usize) {
        *x = value;
    }
}

impl Borders {
    /// The borders of `secret`, in time linear in its length.
    #[must_use]
    pub fn of(secret: &[u8]) -> Self {
        let len = u32::try_from(secret.len()).unwrap_or(NONE - 1);
        let table = || Zeroizing::new(vec![NONE; secret.len() + 1]);
        let (mut longest, mut next) = (table(), table());
        set(&mut longest, 0, 0);
        let mut k = 0;
        for (i, c) in (0..len).zip(secret) {
            if i > 0 {
                let same = secret.get(k as usize) == Some(c);
                let other = if same { at(&next, k) } else { k };
                set(&mut next, i, other);
                while k != NONE && secret.get(k as usize) != Some(c) {
                    k = at(&next, k);
                }
                k = k.wrapping_add(1);
            }
            set(&mut longest, i + 1, k);
        }
        let (enter, leave) = Self::walk(&longest, len);
        Self {
            len,
            next,
            whole: at(&longest, len),
            enter,
            leave,
        }
    }

    /// Numbers the tree in which each length hangs below its longest border.
    fn walk(longest: &[u32], len: u32) -> (Zeroizing<Vec<u32>>, Zeroizing<Vec<u32>>) {
        let table = || Zeroizing::new(vec![NONE; longest.len()]);
        let (mut child, mut sibling) = (table(), table());
        for k in (1..=len).rev() {
            let above = at(longest, k);
            set(&mut sibling, k, at(&child, above));
            set(&mut child, above, k);
        }
        let (mut enter, mut leave) = (table(), table());
        set(&mut enter, 0, 0);
        let (mut clock, mut k) = (1, 0);
        loop {
            let mut to = at(&child, k);
            while to == NONE {
                set(&mut leave, k, clock);
                if k == 0 {
                    return (enter, leave);
                }
                to = at(&sibling, k);
                if to == NONE {
                    k = at(longest, k);
                }
            }
            k = to;
            set(&mut enter, k, clock);
            clock += 1;
        }
    }

    /// Whether the first `short` bytes are a border of the first `long`.
    #[inline]
    fn is_border(&self, short: u32, long: u32) -> bool {
        let entered = at(&self.enter, long);
        at(&self.enter, short) <= entered && entered < at(&self.leave, short)
    }

    /// How many bytes match once `byte` follows the first `k`.
    #[inline]
    fn after(&self, secret: &[u8], mut k: u32, byte: u8) -> u32 {
        while secret.get(k as usize) != Some(&byte) {
            k = at(&self.next, k);
            if k == NONE {
                return 0;
            }
        }
        k + 1
    }
}

/// More readings of one place match a beginning of the secret than the search keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the text can be read in too many ways that match a secret")]
pub struct TooMany;

/// The ranges of `text` that the occurrences of `secret` cover in one family's spellings, in order,
/// those that overlap merged.
///
/// # Errors
/// [`TooMany`] when a place would keep more than [`KEPT`] states.
pub fn occurrences_of(
    family: Family,
    borders: &Borders,
    secret: &[u8],
    text: &[u8],
) -> Result<Vec<Range<usize>>, TooMany> {
    let mut found = Vec::new();
    Search::<KEPT>::of(family).push(borders, secret, text, &mut found)?;
    let index = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    Ok(found
        .into_iter()
        .map(|(start, end)| index(start)..index(end))
        .collect())
}

/// The search for one secret in one family's spellings, over a text that arrives in pieces. It
/// keeps at most `N` states at a place.
pub struct Search<const N: usize> {
    family: Family,
    places: [Place<N>; PLACES],
    /// The states in all `places`.
    live: usize,
    trail: Trail,
    /// The last eight bytes, the newest lowest; wiped on drop.
    tail: Zeroizing<u64>,
    /// The bytes read since the last one that can begin an escape.
    quiet: u64,
    /// The bytes read.
    pos: u64,
    covered: Covered,
    refused: bool,
    /// Whether a capital that an escape stands for is read as its small letter.
    folded: bool,
}

impl<const N: usize> Search<N> {
    /// A search at the beginning of a text.
    #[must_use]
    pub fn of(family: Family) -> Self {
        let none = Place {
            len: 0,
            states: [DEAD; N],
        };
        Self {
            family,
            places: [none; PLACES],
            live: 0,
            trail: Trail {
                nodes: Vec::new(),
                base: 0,
            },
            tail: Zeroizing::new(0),
            quiet: LONGEST,
            pos: 0,
            covered: Covered { first: 0, last: 0 },
            refused: false,
            folded: false,
        }
    }

    /// The same search in any ASCII case, for a secret and a text that are in lower case already:
    /// a capital that an escape stands for (`%41`) is read in lower case too.
    #[must_use]
    pub const fn folded(mut self) -> Self {
        self.folded = true;
        self
    }

    /// Reads the next `piece` for `secret`, whose borders are `borders` (the same for every
    /// piece), and adds to `found` the ranges of the text that the occurrences ending in this
    /// piece cover, in order, those that overlap merged. With what earlier pieces added, they
    /// hold every covered byte: a range can begin inside one of an earlier piece where the
    /// occurrence itself began before it. An empty secret has no occurrence.
    ///
    /// # Errors
    /// [`TooMany`] when a place would keep more than `N` states, and at every later piece.
    pub fn push(
        &mut self,
        borders: &Borders,
        secret: &[u8],
        mut piece: &[u8],
        found: &mut Vec<(u64, u64)>,
    ) -> Result<(), TooMany> {
        let Some(&first) = secret.first() else {
            return Ok(());
        };
        let intro = self.family.intro();
        // Only a text byte that begins the secret, or an escape, can begin a match.
        let plus = self.family == Family::Percent && first == b' ';
        let begins = |b: &u8| *b == first || *b == intro || (plus && *b == b'+');
        while !self.refused {
            if self.live == 0 && self.quiet >= LONGEST {
                let n = piece.iter().position(begins).unwrap_or(piece.len());
                let (skipped, rest) = piece.split_at(n);
                for b in skipped.iter().skip(n.saturating_sub(PLACES)) {
                    *self.tail = *self.tail << 8 | u64::from(*b);
                }
                self.pos += n as u64;
                piece = rest;
            }
            let Some((byte, rest)) = piece.split_first() else {
                return Ok(());
            };
            self.byte(borders, secret, *byte, found);
            piece = rest;
        }
        Err(TooMany)
    }

    #[inline]
    fn byte(&mut self, t: &Borders, secret: &[u8], byte: u8, found: &mut Vec<(u64, u64)>) {
        self.pos += 1;
        *self.tail = *self.tail << 8 | u64::from(byte);
        self.quiet = if byte == self.family.intro() {
            0
        } else {
            self.quiet + 1
        };
        let here = (self.pos % PLACES as u64) as usize;
        if let Some(p) = self.places.get_mut(here) {
            self.live -= p.len;
            p.len = 0;
        }
        self.read(t, secret, here, (1, byte), found);
        if (self.quiet < LONGEST || byte == b'+')
            && let Some((len, read)) = self.family.escape(*self.tail)
        {
            let read = if self.folded {
                read.to_ascii_lowercase()
            } else {
                read
            };
            self.read(t, secret, here, (len, read), found);
        }
        self.live += self.places.get(here).map_or(0, |p| p.len);
        let oldest = LONGEST * (u64::from(t.len) + PLACES as u64);
        self.trail
            .forget(self.live > 0, self.pos, self.pos.saturating_sub(oldest));
    }

    /// Goes on from the states `len` bytes back, reading those bytes as `byte`.
    #[inline]
    fn read(
        &mut self,
        t: &Borders,
        secret: &[u8],
        here: usize,
        (len, byte): (u8, u8),
        found: &mut Vec<(u64, u64)>,
    ) {
        let from = (here + PLACES - usize::from(len)) % PLACES;
        let Ok([old, new]) = self.places.get_disjoint_mut([from, here]) else {
            return;
        };
        // States of one place that all go on by the same reading are to each other as they were:
        // each is compared with those of the other reading only, until one of them falls back.
        let mut among = new.len;
        let mut went_on = false;
        for y in old.live() {
            let k = t.after(secret, y.k, byte);
            if k == 0 {
                continue;
            }
            went_on = true;
            if k <= y.k || k == t.len {
                among = N;
            }
            let (count, parent) = if k == 1 {
                (1, ROOT)
            } else if y.step == len {
                (y.count + 1, y.parent)
            } else {
                (1, self.trail.push(y.run(self.pos - u64::from(len))))
            };
            let mut x = State {
                count,
                parent,
                step: len,
                hit: y.hit,
                since: y.since.saturating_add(1),
                k,
            };
            if k == t.len {
                let start = self
                    .covered
                    .start(&x, t.len, self.family, &self.trail, self.pos);
                self.covered.add(found, start, self.pos);
                if t.whole == 0 {
                    continue;
                }
                x.k = t.whole;
                x.hit = self.pos;
                x.since = 0;
            }
            self.refused |= !new.keep(t, &self.trail, self.pos, among, x);
        }
        if !went_on && secret.first() == Some(&byte) {
            if t.len == 1 {
                let start = self.pos - u64::from(len);
                self.covered.add(found, start, self.pos);
                return;
            }
            let x = State {
                count: 1,
                step: len,
                k: 1,
                ..DEAD
            };
            self.refused |= !new.keep(t, &self.trail, self.pos, among, x);
        }
    }
}

/// The bytes the occurrences covered last: `first..last`, without a gap.
#[derive(Clone, Copy)]
struct Covered {
    first: u64,
    last: u64,
}

impl Covered {
    /// Where the occurrence that `x` ends at `pos` begins, as far as it matters to what is
    /// covered: when it overlaps a range that holds the rest of it, a byte of both will do.
    #[inline]
    fn start(self, x: &State, len: u32, family: Family, trail: &Trail, pos: u64) -> u64 {
        let shortest = u64::from(len);
        if x.since < len {
            // The last match on this path ended inside this one, and began no later.
            x.hit - 1
        } else if self.last + shortest > pos
            && self.first + shortest * family.longest() as u64 <= pos
        {
            // It begins in the range covered last, wherever that is.
            self.last - 1
        } else {
            trail.start(x.run(pos), shortest)
        }
    }

    /// Adds `start..end`, which no range before it ends after, here and to `found`. Ranges that
    /// only touch stay apart in `found`.
    #[inline]
    fn add(&mut self, found: &mut Vec<(u64, u64)>, start: u64, end: u64) {
        self.first = if start <= self.last {
            self.first.min(start)
        } else {
            start
        };
        self.last = end;
        let mut from = start;
        while let Some((s, _)) = found.pop_if(|(_, e)| *e > from) {
            from = from.min(s);
        }
        found.push((from, end));
    }
}

/// The search for one of the texts a redaction looks for ([`super::Form`]), over a text that
/// arrives in pieces: a value in every family's spellings, any other text as it is.
pub struct Finder(Kind);

enum Kind {
    Spelled(Box<[Search<KEPT>; 2]>),
    /// How many bytes of the needle the text ends with, and the bytes read.
    AsItIs {
        k: u32,
        pos: u64,
    },
}

impl Finder {
    /// A search at the beginning of a text, for a value or not.
    #[must_use]
    pub fn of(value: bool) -> Self {
        Self(if value {
            Kind::Spelled(Box::new(FAMILIES.map(Search::of)))
        } else {
            Kind::AsItIs { k: 0, pos: 0 }
        })
    }

    /// [`Self::of`] in any ASCII case, for a needle and a text that are in lower case already
    /// ([`Search::folded`]).
    #[must_use]
    pub fn folded(value: bool) -> Self {
        Self(match Self::of(value).0 {
            Kind::Spelled(searches) => Kind::Spelled(Box::new(searches.map(Search::folded))),
            as_it_is @ Kind::AsItIs { .. } => as_it_is,
        })
    }

    /// Reads the next `piece` for `needle`, whose borders are `borders` (the same for every
    /// piece), and adds to `found` the ranges the occurrences that end in it cover, as
    /// [`Search::push`] gives them; those of one family come after those of the other.
    ///
    /// # Errors
    /// [`TooMany`] as for [`Search::push`]; never for a text looked for as it is.
    pub fn push(
        &mut self,
        borders: &Borders,
        needle: &[u8],
        piece: &[u8],
        found: &mut Vec<(u64, u64)>,
    ) -> Result<(), TooMany> {
        match &mut self.0 {
            Kind::Spelled(searches) => {
                for search in searches.iter_mut() {
                    let mut mine = Vec::new();
                    search.push(borders, needle, piece, &mut mine)?;
                    found.append(&mut mine);
                }
            }
            Kind::AsItIs { k, pos } => {
                let Some(first) = needle.first() else {
                    return Ok(());
                };
                let mut covered = Covered { first: 0, last: 0 };
                let mut mine = Vec::new();
                let mut rest = piece;
                while !rest.is_empty() {
                    if *k == 0 {
                        let n = rest.iter().position(|b| b == first).unwrap_or(rest.len());
                        rest = rest.get(n..).unwrap_or_default();
                        *pos += n as u64;
                    }
                    let Some((byte, later)) = rest.split_first() else {
                        break;
                    };
                    *pos += 1;
                    *k = borders.after(needle, *k, *byte);
                    if *k == borders.len {
                        covered.add(&mut mine, *pos - u64::from(borders.len), *pos);
                        *k = borders.whole;
                    }
                    rest = later;
                }
                found.append(&mut mine);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "spelling_tests.rs"]
mod tests;
