//! What `sallyd` notes down when a session's stop went on without its entries.
//!
//! A stop waits for its entries for a short time only. If `sallyd` ends before the log has
//! answered, nothing in the log says why the session ended. So the stop leaves an [`Unaudited`]
//! outside the log first, and the next start writes the entry it stands for
//! ([`Unaudited::entry`]). This module is the form of that note; `sallyd` keeps the files.
//!
//! A note holds the session's id, two of the daemon's own words and a time: nothing a sandbox
//! wrote, and no secret.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::entry::{Actor, TS_FORMAT, is_decision, is_event, is_session, is_timestamp};
use super::writer::NewEntry;

/// The entry the next start writes for a note.
pub const UNAUDITED_EVENT: &str = "session.unaudited_stop";

/// The most bytes a note has. Its four values are at most 64, 64, 32 and 24 bytes, and none
/// holds a character that JSON escapes.
pub const MAX_NOTE_BYTES: usize = 256;

/// A stop that did not wait for its entries: the session, the first entry that was not waited
/// for, the stop's reason and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unaudited {
    session: String,
    event: String,
    reason: String,
    at: String,
}

impl Unaudited {
    /// The note of `session`'s stop for `reason`, which did not wait for `event`, at `now`.
    ///
    /// # Errors
    /// Which value does not have the form that the log holds it in.
    pub fn at(
        now: Timestamp,
        session: &str,
        event: &str,
        reason: &str,
    ) -> Result<Self, &'static str> {
        Self {
            session: session.to_owned(),
            event: event.to_owned(),
            reason: reason.to_owned(),
            at: now.strftime(TS_FORMAT).to_string(),
        }
        .checked()
    }

    /// [`Self::at`] this moment.
    ///
    /// # Errors
    /// As [`Self::at`].
    pub fn now(session: &str, event: &str, reason: &str) -> Result<Self, &'static str> {
        Self::at(Timestamp::now(), session, event, reason)
    }

    /// Reads a note's bytes: strict JSON, each value in the form the log holds it in.
    ///
    /// # Errors
    /// What is wrong, never with a byte of the note.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_NOTE_BYTES {
            return Err("is too long for a note");
        }
        serde_json::from_slice::<Self>(bytes)
            .map_err(|_| "is not a note")?
            .checked()
    }

    fn checked(self) -> Result<Self, &'static str> {
        let wrong = [
            (is_session(&self.session), "has no session id"),
            (is_event(&self.event), "names no event"),
            (is_decision(&self.reason), "names no reason"),
            (is_timestamp(&self.at), "has no time"),
        ];
        match wrong.into_iter().find(|(right, _)| !right) {
            Some((_, why)) => Err(why),
            None => Ok(self),
        }
    }

    /// The note's bytes, as [`Self::parse`] reads them.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The session that ended.
    #[must_use]
    pub fn session(&self) -> &str {
        &self.session
    }

    /// The entry the note stands for: the session's stop did not wait for its entries, and
    /// `sallyd` ended before it knew that they were written.
    #[must_use]
    pub fn entry(&self) -> NewEntry {
        NewEntry::new(Actor::Sallyd, UNAUDITED_EVENT)
            .session(&self.session)
            .args(json!({"event": self.event, "reason": self.reason, "at": self.at}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Redactor;

    const WHOLE: &str = r#"{"session":"s-1","event":"sandbox.stop","reason":"relay-lost","at":"2026-12-26T04:05:06.007Z"}"#;

    fn note() -> Unaudited {
        let now = "2026-12-26T04:05:06.007Z".parse().unwrap();
        Unaudited::at(now, "s-1", "sandbox.stop", "relay-lost").unwrap()
    }

    #[test]
    fn a_note_is_read_back_as_it_was_written() {
        assert_eq!(note().to_json(), WHOLE);
        assert_eq!(Unaudited::parse(WHOLE.as_bytes()).unwrap(), note());
        assert_eq!(note().session(), "s-1");
        let now = Unaudited::now("s-1", "sandbox.stop", "request").unwrap();
        assert_eq!(Unaudited::parse(now.to_json().as_bytes()).unwrap(), now);
    }

    #[test]
    fn the_entry_names_the_event_the_reason_and_the_time() {
        let entry = note().entry();
        assert_eq!(entry.event(), "session.unaudited_stop");
        let args = entry.resolved(&Redactor::default());
        let want = json!({
            "event": "sandbox.stop", "reason": "relay-lost", "at": "2026-12-26T04:05:06.007Z"
        });
        assert_eq!(args, want);
        assert!(format!("{entry:?}").contains("s-1"));
    }

    /// Every value, a key too many or too few, another JSON value, and bytes after it.
    #[test]
    fn anything_else_is_refused() {
        for (from, to, why) in [
            ("s-1", "../s", "has no session id"),
            ("s-1", "", "has no session id"),
            ("sandbox.stop", "Sandbox stop", "names no event"),
            ("relay-lost", "relay lost", "names no reason"),
            ("04:05:06.007Z", "04:05:06Z", "has no time"),
            ("\"at\"", "\"at2\"", "is not a note"),
            ("{", "{\"more\":1,", "is not a note"),
            (",\"at\":\"2026-12-26T04:05:06.007Z\"", "", "is not a note"),
            ("}", "}{}", "is not a note"),
        ] {
            let text = WHOLE.replacen(from, to, 1);
            assert_ne!(text, WHOLE, "{from}");
            assert_eq!(Unaudited::parse(text.as_bytes()), Err(why), "{text}");
        }
        assert_eq!(Unaudited::parse(b""), Err("is not a note"));
        assert_eq!(Unaudited::parse(b"[]"), Err("is not a note"));
        assert!(Unaudited::now("a/b", "sandbox.stop", "request").is_err());
    }

    /// The bound is inclusive, and the longest note there can be is under it.
    #[test]
    fn a_note_is_bounded() {
        let padded = format!("{WHOLE:<MAX_NOTE_BYTES$}");
        assert!(Unaudited::parse(padded.as_bytes()).is_ok());
        let over = format!("{padded} ");
        let why = Unaudited::parse(over.as_bytes()).unwrap_err();
        assert_eq!(why, "is too long for a note");
        let longest = Unaudited::now(&"s".repeat(64), &"e".repeat(64), &"r".repeat(32)).unwrap();
        assert!(longest.to_json().len() <= MAX_NOTE_BYTES);
        assert!(Unaudited::parse(longest.to_json().as_bytes()).is_ok());
    }
}
