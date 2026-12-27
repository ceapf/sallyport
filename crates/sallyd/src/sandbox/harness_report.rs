//! What the entry of a harness's container says on its three connections to `out.sock`, apart from
//! the output itself: the one byte that names each, and the report of how the command ended.
//!
//! All of it is the sandbox's own word: a harness can end its entry, and an image can bring an
//! entry of its own. A report gives an end that `sallyd` did not bring about, and that no counter
//! explains, a name for the reader of the log (RT-AUD-03). No decision hangs on it.

use super::harness_exit::HarnessExit;

/// Bytes read of a report at most: one more than the longest, so that a longer one is seen.
pub const MAX_REPORT_BYTES: usize = 3;

/// The highest signal number of Linux.
const MAX_SIGNAL: u8 = 64;

/// What a connection to `out.sock` carries, by its first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carries {
    /// The command's standard output.
    Stdout,
    /// The command's standard error.
    Stderr,
    /// How the command ended.
    Report,
}

impl Carries {
    /// What the connection that begins with `byte` carries; `None` for any other byte.
    #[must_use]
    pub fn named(byte: u8) -> Option<Self> {
        match byte {
            b'1' => Some(Self::Stdout),
            b'2' => Some(Self::Stderr),
            b'r' => Some(Self::Report),
            _ => None,
        }
    }
}

/// How the command ended, by the entry's report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    /// It exited with status 0.
    Done,
    /// It exited with another status.
    Failed,
    /// A signal ended it.
    Killed,
    /// The entry's relay ended first, and ended it.
    Relay,
}

impl Report {
    /// The report in `bytes`, all that came after the connection's name: `e` and a status, `s` and
    /// a signal (1 to 64), or `l`. `None` for anything else, a longer or shorter one included.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        match *bytes {
            [b'e', 0] => Some(Self::Done),
            [b'e', _] => Some(Self::Failed),
            [b's', 1..=MAX_SIGNAL] => Some(Self::Killed),
            [b'l'] => Some(Self::Relay),
            _ => None,
        }
    }
}

impl From<Report> for HarnessExit {
    fn from(report: Report) -> Self {
        match report {
            Report::Done => Self::Done,
            Report::Failed => Self::Failed,
            Report::Killed => Self::Killed,
            Report::Relay => Self::Relay,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_bytes_name_a_connection_and_no_other() {
        for byte in 0..=u8::MAX {
            let want = match byte {
                0x31 => Some(Carries::Stdout),
                0x32 => Some(Carries::Stderr),
                0x72 => Some(Carries::Report),
                _ => None,
            };
            assert_eq!(Carries::named(byte), want, "{byte}");
        }
    }

    #[test]
    fn a_report_is_one_of_three_forms() {
        assert_eq!(Report::parse(b"e\0"), Some(Report::Done));
        for status in 1..=u8::MAX {
            assert_eq!(Report::parse(&[b'e', status]), Some(Report::Failed));
        }
        for signal in 0..=u8::MAX {
            let want = (1..=64).contains(&signal).then_some(Report::Killed);
            assert_eq!(Report::parse(&[b's', signal]), want, "{signal}");
        }
        assert_eq!(Report::parse(b"l"), Some(Report::Relay));
    }

    /// Short, long, absent or of another shape: no report. The longest one is a byte below what is
    /// read, so one that goes on is always seen.
    #[test]
    fn anything_else_is_no_report() {
        for bad in [
            &b""[..],
            b"e",
            b"s",
            b"e\0\0",
            b"s\x09\x09",
            b"l\0",
            b"ll",
            b"r",
            b"E\0",
            b"x\0",
            b"\0",
            b"stopped",
            b"oom",
        ] {
            assert_eq!(Report::parse(bad), None, "{bad:?}");
        }
        assert_eq!(MAX_REPORT_BYTES, 3);
    }
}
