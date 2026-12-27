//! A limit on bytes read per second, with a burst: how fast a harness's output is taken from it
//! (RT-AG-09). The reader says what it read and is told how long to wait before it reads again, so
//! a harness that writes faster waits on its own full socket, and nothing of it is held here or
//! lost.
//!
//! Integer arithmetic over a clock the caller reads, so it is tested without one.

use std::time::Duration;

use tokio::time::Instant;

/// Bytes a second of one harness's output, both streams together.
pub const OUTPUT_BYTES_PER_SECOND: u32 = 256 * 1024;
/// Bytes of it that may come at once.
pub const OUTPUT_BURST_BYTES: u32 = 256 * 1024;

/// A byte rate: `rate` bytes a second on average, and `burst` at once after a pause long enough.
#[derive(Debug, Clone)]
pub struct ByteRate {
    rate: u32,
    /// The time the burst takes at the rate.
    burst: Duration,
    /// When everything read so far is paid for.
    paid: Instant,
}

/// The time `bytes` take at `rate` bytes a second (a zero rate is one).
fn time_of(bytes: u64, rate: u32) -> Duration {
    let nanos = u128::from(bytes) * 1_000_000_000 / u128::from(rate.max(1));
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

impl ByteRate {
    /// `rate` bytes a second and `burst` at once, all of it free at `now`.
    #[must_use]
    pub fn starting(rate: u32, burst: u32, now: Instant) -> Self {
        Self {
            rate,
            burst: time_of(burst.into(), rate),
            paid: now,
        }
    }

    /// Counts `bytes` read at `now`, and says how long to read nothing more: until no more than the
    /// burst is unpaid. So what is read in any time is at most the rate's share of it, the burst and
    /// one read.
    pub fn read(&mut self, bytes: usize, now: Instant) -> Duration {
        let cost = time_of(u64::try_from(bytes).unwrap_or(u64::MAX), self.rate);
        let from = self.paid.max(now);
        self.paid = from.checked_add(cost).unwrap_or(from);
        let unpaid = self.paid.saturating_duration_since(now);
        unpaid.saturating_sub(self.burst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIB: usize = 1024;

    fn millis(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn the_numbers_are_the_documented_ones() {
        assert_eq!(OUTPUT_BYTES_PER_SECOND, 262_144);
        assert_eq!(OUTPUT_BURST_BYTES, 262_144);
    }

    /// The burst is free, to the byte; one byte past it waits for that byte.
    #[test]
    fn a_burst_waits_for_nothing_and_the_next_byte_does() {
        let now = Instant::now();
        let mut r = ByteRate::starting(1000, 500, now);
        assert_eq!(r.read(499, now), Duration::ZERO);
        assert_eq!(r.read(1, now), Duration::ZERO);
        assert_eq!(r.read(1, now), millis(1));
        assert_eq!(r.read(250, now), millis(251));
    }

    /// Time pays for what was read, and never for more than the burst ahead.
    #[test]
    fn time_pays_and_a_long_pause_gives_one_burst() {
        let now = Instant::now();
        let mut r = ByteRate::starting(1000, 500, now);
        assert_eq!(r.read(700, now), millis(200));
        assert_eq!(r.read(100, now + millis(200)), millis(100));
        let later = now + Duration::from_secs(3600);
        assert_eq!(r.read(500, later), Duration::ZERO);
        assert_eq!(r.read(100, later), millis(100));
    }

    /// A reader that waits as it is told gets the rate over ten seconds, the burst and one chunk.
    #[test]
    fn an_endless_writer_is_read_at_the_rate() {
        let start = Instant::now();
        let mut r = ByteRate::starting(OUTPUT_BYTES_PER_SECOND, OUTPUT_BURST_BYTES, start);
        let (mut now, mut total) = (start, 0);
        while now < start + Duration::from_secs(10) {
            total += 16 * KIB;
            now += r.read(16 * KIB, now);
        }
        assert_eq!(total, 11 * 256 * KIB);
    }

    #[test]
    fn no_number_overflows() {
        let now = Instant::now();
        let mut r = ByteRate::starting(0, 0, now);
        assert_eq!(r.read(3, now), Duration::from_secs(3));
        assert!(r.read(usize::MAX, now) > Duration::from_secs(3));
        assert!(r.read(usize::MAX, now) > Duration::from_secs(3));
    }
}
