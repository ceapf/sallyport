//! The search for a secret in every spelling of a family, mixed freely (SI-3; RT-SEC-12;
//! ARCHITECTURE §7, Redaction).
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
//! readings of the same text, which takes a secret that holds an escape's own characters.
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

use std::cmp::Ordering;
use std::collections::VecDeque;
use std::ops::Range;

use zeroize::Zeroizing;

/// The most text bytes one byte is spelled with (`\u002b`).
const LONGEST: u64 = 6;
/// The places whose states are kept: this one and at least [`LONGEST`] before it. A power of two.
const PLACES: usize = 8;
/// No length to try next.
const NONE: u32 = u32::MAX;
/// The bytes of a secret that are searched for at most: one below [`NONE`], so that no length reads
/// as "none" and one more than a length still fits.
const LONGEST_SECRET: u32 = 0xffff_fffe;
/// No run before this one.
const ROOT: u64 = u64::MAX;
/// Not looked up yet.
const UNKNOWN: u64 = u64::MAX;
/// The runs [`Trail::no_later`] compares before it gives up.
const RUNS_COMPARED: u32 = 4;
/// Runs kept before the first look for those no state needs any more.
const RUNS_KEPT: usize = 1024;

/// The states a [`Search`] keeps at one place, in the redaction of what a sandbox receives and of
/// the logs. Only a value that itself looks like escaped text ([`holds_escape`]), that begins as an
/// escape ends (`344444`, `u0061aaaa`), or that holds both a plus and a space is known to reach
/// more, and only on a text built for it or, for a few with many backslashes in a row or with
/// pluses among spaces, on its own echo.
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
    /// bytes it takes and the byte it stands for. `tail` holds the last eight bytes read one by
    /// one, the newest lowest.
    #[inline]
    fn escape(self, tail: u64) -> Option<(u8, u8)> {
        let [.., f, e, d, c, b, a] = tail.to_be_bytes();
        match self {
            Self::Percent if a == b'+' => Some((1, b' ')),
            Self::Percent if c == b'%' => Some((3, two_digits(b, a)?)),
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
                let byte = two_digits(b, a)?;
                byte.is_ascii().then_some((6, byte))
            }
            Self::Json => None,
        }
    }
}

/// Whether a part of `value` can be read as another byte: it holds a whole escape of a family, as
/// the value of a secret does that was copied from a URL or a JSON string without being decoded.
/// For some such values a text can be built that the search refuses ([`KEPT`]). A `+` alone does
/// not count: it reads as a space, and keys in base64 hold it.
#[must_use]
pub fn holds_escape(value: &[u8]) -> bool {
    FAMILIES.iter().any(|family| {
        let mut tail = Zeroizing::new(0_u64);
        value.iter().any(|&byte| {
            *tail = (*tail << 8) + u64::from(byte);
            family.escape(*tail).is_some_and(|(bytes, _)| bytes > 1)
        })
    })
}

const fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// The byte that two hexadecimal digits name.
fn two_digits(high: u8, low: u8) -> Option<u8> {
    Some(hex(high)? * 16 + hex(low)?)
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

/// A run that others follow, kept small: a long secret can need some hundred thousand of them. The
/// runs it names are given as how many places before it they stand, none as 0.
#[derive(Clone, Copy)]
struct Node {
    /// The low half of where the run ends ([`Trail::end`]).
    end: u32,
    count: u32,
    parent: u32,
    /// A run further back; following these reaches any depth in logarithmic time.
    jump: u32,
    /// The bytes read on this path up to the end of this run; it can wrap, so only the difference
    /// of two is used.
    depth: u32,
    step: u8,
    /// How far `jump` goes: 2^rank - 1 runs.
    rank: u8,
}

/// The runs of every path a state may still need.
struct Trail {
    nodes: VecDeque<Node>,
    /// The number of the first of `nodes`.
    base: u64,
    /// The bytes read.
    pos: u64,
}

/// The run `back` places before the run `id`.
const fn before(id: u64, back: u32) -> u64 {
    if back == 0 { ROOT } else { id - back as u64 }
}

impl Trail {
    fn get(&self, id: u64) -> Option<&Node> {
        let i = usize::try_from(id.checked_sub(self.base)?).ok()?;
        self.nodes.get(i)
    }

    /// Where `n` ends, for a run that a state still needs: it ended less than 2^32 bytes ago. One
    /// kept longer (few runs are never looked through) seems newer than it is, and only stays.
    #[allow(clippy::cast_possible_truncation)]
    fn end(&self, n: &Node) -> u64 {
        self.pos - u64::from((self.pos as u32).wrapping_sub(n.end))
    }

    fn run(&self, id: u64) -> Option<Run> {
        let n = self.get(id)?;
        Some(Run {
            end: self.end(n),
            count: u64::from(n.count),
            parent: before(id, n.parent),
            step: u64::from(n.step),
        })
    }

    /// Stores the run of `count` bytes, each from `step`, that ends at `end` and follows `parent`,
    /// for the runs that follow it.
    #[allow(clippy::cast_possible_truncation)]
    fn push(&mut self, end: u64, (count, step): (u32, u8), parent: u64) -> u64 {
        let id = self.base + self.nodes.len() as u64;
        let back = |to: u64| u32::try_from(id - to).unwrap_or(0);
        let mut node = Node {
            end: end as u32,
            count,
            parent: 0,
            jump: 0,
            depth: count,
            step,
            rank: 0,
        };
        if let Some(p) = self.get(parent) {
            node.parent = back(parent);
            node.depth = p.depth.wrapping_add(count);
            let near = before(parent, p.jump);
            // `near` is a run only when `p` has a jump, so `p.rank` is at least 1; `j` has the same
            // rank, so its `jump` is not 0.
            (node.jump, node.rank) = match self.get(near) {
                Some(j) if j.rank == p.rank => (back(before(near, j.jump)), p.rank + 1),
                _ => (node.parent, 1),
            };
        }
        self.nodes.push_back(node);
        id
    }

    /// Where the newest `k` bytes of the path that ends with `run` begin. Every run a state needs is
    /// kept; were one missing, the answer is the text's beginning, so that too much is covered and
    /// never too little.
    fn start(&self, run: Run, k: u64) -> u64 {
        if k <= run.count {
            return run.end - run.step * k;
        }
        // `newer` bytes, fewer than `k`, were read after the run `id`.
        let (mut id, mut newer) = (run.parent, run.count);
        while let Some(n) = self.get(id) {
            if k <= newer + u64::from(n.count) {
                return self.end(n) - u64::from(n.step) * (k - newer);
            }
            (id, newer) = self.further(id, n, newer, k);
        }
        0
    }

    /// The next run to look at for the `k`th newest byte, which is not in the run `id` (`n`) nor in
    /// the `newer` bytes after it, and the bytes read after that run: the one `jump` names while
    /// they are fewer than `k`, or the one before.
    #[inline]
    fn further(&self, id: u64, n: &Node, newer: u64, k: u64) -> (u64, u64) {
        let far = before(id, n.jump);
        if let Some(j) = self.get(far) {
            let skipped = newer + u64::from(n.depth.wrapping_sub(j.depth));
            if skipped < k {
                return (far, skipped);
            }
        }
        (before(id, n.parent), newer + u64::from(n.count))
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
        self.run(run.parent).unwrap_or(NO_RUN)
    }

    /// Of two paths that end at one place, whose newest `k` bytes are the same and begin at one
    /// place, whether `a` is the one to keep, not `b`: the one whose newest byte that differs is
    /// the longer, so began earlier. Two paths that follow each other for many runs cost as many
    /// steps, but each had to store its own first, and only one of them is left after this.
    fn earlier(&self, mut a: Run, mut b: Run, mut k: u64) -> bool {
        while a != b {
            let n = a.count.min(b.count).min(k);
            if n == 0 {
                break;
            }
            match a.step.cmp(&b.step) {
                Ordering::Greater => return true,
                Ordering::Less => return false,
                Ordering::Equal => k -= n,
            }
            (a, b) = (self.back(a, n), self.back(b, n));
        }
        false
    }

    /// Of two paths that end at one place, whether each of the newest `k` bytes of `a` begins no
    /// later than the same byte of `b`. The walk is bounded: a "no" where "yes" is right keeps a
    /// state too many and loses nothing.
    fn no_later(&self, mut a: Run, mut b: Run, mut k: u64) -> bool {
        for _ in 0..RUNS_COMPARED {
            if a == b {
                return true;
            }
            let n = a.count.min(b.count).min(k);
            // The two end at one place at first, and later `a` ends no later than `b`. Within `n`
            // bytes both step evenly, so the oldest of them settles the others.
            if n == 0 || a.end - a.step * n > b.end - b.step * n {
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
    fn forget(&mut self, alive: bool, oldest: u64) {
        let have = self.nodes.len();
        let dead = if !alive {
            have
        } else if have > RUNS_KEPT && self.pos.is_multiple_of(RUNS_KEPT as u64) {
            self.nodes.partition_point(|n| self.end(n) < oldest)
        } else {
            return;
        };
        self.nodes.drain(..dead);
        self.base += dead as u64;
    }
}

/// The last `k` bytes read are the secret's first `k`.
#[derive(Clone, Copy)]
struct State {
    /// The run that ends at the state's place: its bytes (no more than the secret has are
    /// counted), the run before it, their length.
    count: u32,
    parent: u64,
    /// That run in the trail, once another follows it ([`ROOT`]: none does yet).
    stored: u64,
    /// Where its `k` bytes begin, once looked up ([`UNKNOWN`]: not yet).
    begin: u64,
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
    stored: ROOT,
    begin: UNKNOWN,
    hit: 0,
    since: NONE,
    k: 0,
    step: 0,
};

impl State {
    fn run(&self, end: u64) -> Run {
        Run {
            end,
            count: u64::from(self.count),
            parent: self.parent,
            step: u64::from(self.step),
        }
    }

    /// Where its bytes begin, looked up once.
    fn begins(&mut self, trail: &Trail) -> u64 {
        if self.begin == UNKNOWN {
            self.begin = trail.start(self.run(trail.pos), u64::from(self.k));
        }
        self.begin
    }

    /// Whether this state's newest `k` bytes and `other`'s lie at the same places, seen without a
    /// walk: one run each, of bytes equally long.
    #[inline]
    fn alike(&self, other: &Self, k: u32) -> bool {
        self.step == other.step && self.count.min(other.count) >= k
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
    fn live_mut(&mut self) -> &mut [State] {
        self.states.get_mut(..self.len).unwrap_or_default()
    }

    /// Keeps `x`, unless one of the first `among` states makes it needless; drops those of them
    /// that `x` makes needless. All end where the trail is. `false`: there is no room.
    #[inline]
    fn keep(&mut self, t: &Borders, trail: &Trail, among: usize, mut x: State) -> bool {
        let pos = trail.pos;
        let mut i = 0;
        while let Some(y) = self.states.get_mut(i) {
            if i >= among.min(self.len) {
                break;
            }
            let (long, short) = match x.k.cmp(&y.k) {
                Ordering::Equal => {
                    if x.alike(y, x.k) {
                        return true;
                    }
                    let first = match x.begins(trail).cmp(&y.begins(trail)) {
                        Ordering::Less => true,
                        Ordering::Equal => trail.earlier(x.run(pos), y.run(pos), x.k.into()),
                        Ordering::Greater => false,
                    };
                    if first {
                        *y = x;
                    }
                    return true;
                }
                Ordering::Greater => (&x, &*y),
                Ordering::Less => (&*y, &x),
            };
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
        // No secret is that long: a stored value has at most 8 KiB, its longest form 48 KiB.
        let len = u32::try_from(secret.len()).unwrap_or(LONGEST_SECRET);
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
pub(crate) fn occurrences_of(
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
    /// The last eight bytes read one by one, the newest lowest; wiped on drop.
    tail: Zeroizing<u64>,
    /// The bytes read since the last one that can begin an escape.
    quiet: u64,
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
                nodes: VecDeque::new(),
                base: 0,
                pos: 0,
            },
            tail: Zeroizing::new(0),
            quiet: LONGEST,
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
        // A match begins at one of these bytes only. A `+` is a space in one family; that the
        // search stops at it in the other too only costs time.
        let begins = |b: &u8| *b == first || *b == intro || *b == b'+';
        while !self.refused {
            if self.live == 0 && self.quiet >= LONGEST {
                // `tail` goes without them: no escape holds one of them, or a byte before them.
                let n = piece.iter().position(begins).unwrap_or(piece.len());
                self.trail.pos += n as u64;
                piece = piece.get(n..).unwrap_or_default();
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
        self.trail.pos += 1;
        *self.tail = (*self.tail << 8) + u64::from(byte);
        self.quiet = if byte == self.family.intro() {
            0
        } else {
            self.quiet + 1
        };
        let here = (self.trail.pos % PLACES as u64) as usize;
        if let Some(p) = self.places.get_mut(here) {
            self.live -= p.len;
            p.len = 0;
        }
        self.read(t, secret, here, (1, byte), found);
        if let Some((len, read)) = self.family.escape(*self.tail) {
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
            .forget(self.live > 0, self.trail.pos.saturating_sub(oldest));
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
            self.refused = true;
            return;
        };
        // States of one place that all go on by the same reading are to each other as they were:
        // each is compared with those of the other reading only, until one of them falls back.
        let mut among = new.len;
        let mut went_on = false;
        let pos = self.trail.pos;
        let last = pos - u64::from(len);
        for y in old.live_mut() {
            let k = t.after(secret, y.k, byte);
            if k == 0 {
                continue;
            }
            went_on = true;
            let (count, parent) = if k == 1 {
                (1, ROOT)
            } else if y.step != len {
                if y.stored == ROOT {
                    y.stored = self.trail.push(last, (y.count, y.step), y.parent);
                }
                (1, y.stored)
            } else {
                // Counted no further than the secret is long: more is never asked for, and in a body
                // of over 4 GiB of one byte the count would overflow. What lies between a run cut
                // short so and its `parent` is not recorded.
                ((y.count + 1).min(t.len), y.parent)
            };
            let begin = if k > y.k { y.begin } else { UNKNOWN };
            let mut x = State {
                count,
                parent,
                stored: ROOT,
                begin,
                step: len,
                hit: y.hit,
                since: y.since.saturating_add(1),
                k,
            };
            if k == t.len {
                let start = self.covered.start(&mut x, t.len, self.family, &self.trail);
                self.covered.add(found, start, pos);
                if t.whole == 0 {
                    continue;
                }
                x.k = t.whole;
                x.begin = UNKNOWN;
                x.hit = pos;
                x.since = 0;
            }
            if x.k <= y.k {
                among = N;
            }
            self.refused |= !new.keep(t, &self.trail, among, x);
        }
        if !went_on && secret.first() == Some(&byte) {
            if t.len == 1 {
                self.covered.add(found, last, pos);
                return;
            }
            let x = State {
                count: 1,
                begin: last,
                step: len,
                k: 1,
                ..DEAD
            };
            self.refused |= !new.keep(t, &self.trail, among, x);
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
    /// Where the occurrence that `x` ends where the trail is begins, as far as it matters to what
    /// is covered: when it overlaps a range that holds the rest of it, a byte of both will do.
    #[inline]
    fn start(self, x: &mut State, len: u32, family: Family, trail: &Trail) -> u64 {
        let (shortest, pos) = (u64::from(len), trail.pos);
        if x.since < len {
            // The last match on this path ended inside this one, and began no later.
            x.hit - 1
        } else if self.last + shortest > pos
            && self.first + shortest * family.longest() as u64 <= pos
        {
            // It begins in the range covered last, wherever that is.
            self.last - 1
        } else {
            x.begins(trail)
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
