//! `sally`, the command-line client of `sallyd` (Task 12). The session and
//! approval commands talk to `control.sock` only, and print nothing from the daemon that has
//! not passed the clean-check ([`clean`]). `doctor`, `manifest`, `audit` and `secrets` run here
//! without `sallyd` ([`doctor`], [`local`], [`secrets`]), reading and
//! writing only the user's own files; `manifest summary --model` alone asks `sallyd` for the model
//! ([`agent`]).
//!
//! The binary (`main.rs`) parses arguments and calls one command here; every command takes the
//! client (if any) and the writers it prints to, so each is tested without a terminal. A
//! command line that does not parse gets fixed text ([`usage`]).
//!
//! Exit codes are [`EXIT_OK`], [`EXIT_REFUSED`] and [`EXIT_FAILED`], with one exception:
//! `sally sandbox run` ([`run`]) exits with the sandboxed command's own
//! code (0–255), or [`run::EXIT_KILLED`] (137) when `sallyd` killed the command. A refused stop
//! makes that code at least `EXIT_REFUSED`. A run that could not go on, or a code outside
//! 0–255, is `EXIT_FAILED` (or `EXIT_REFUSED` for a refusal) when no output was dirty. Any
//! output that failed the clean-check makes the exit `EXIT_REFUSED`, whatever the command's
//! code and however the run ended. The exit status, not anything the command printed, is
//! authoritative.
//!
//! `sally run` ([`agent`]) is [`EXIT_OK`] only when the harness reported that it finished and all
//! of it was shown: that is the harness's word, not that the task was done well. A run that ended
//! in any other way is [`EXIT_REFUSED`], as is one that was refused or whose output was not clean.
//! A failed call, a frame out of turn, output that could not be written and a connection that ended
//! before the run are [`EXIT_FAILED`].
//!
//! `sally drill` ([`drill`]) both talks to `control.sock` and reads the audit log itself. It is
//! [`EXIT_REFUSED`] when an act got through or was not tried, `sallyd` refused a call, its folder's
//! name was taken, the user did not say yes, or the log has lines that are no entries;
//! [`EXIT_FAILED`] when a call failed, the log could not be read, or the folder could not be made,
//! or not be removed whole.
#![forbid(unsafe_code)]

pub mod agent;
pub mod approve;
pub mod chat;
pub mod clean;
pub mod client;
pub mod commands;
pub mod consent;
pub mod doctor;
pub mod drill;
pub mod drive;
pub mod given;
pub mod local;
pub mod marked;
pub mod models;
mod pick;
pub mod recording;
pub mod run;
pub mod secrets;
pub mod stdio;
pub mod streams;
#[cfg(test)]
pub(crate) mod testkit;
pub mod usage;

/// The command did what was asked.
pub const EXIT_OK: u8 = 0;
/// `sallyd` refused, or something was not shown (a cut list, text that failed the
/// clean-check), or a prompt was denied because the terminal closed. Locally: an invalid
/// manifest, a refused or cancelled secret value, an absent secret name, a failed doctor check,
/// or an audit log that failed verification or holds lines that are not entries.
pub const EXIT_REFUSED: u8 = 1;
/// `sallyd` could not be reached or spoke out of turn, or the command could not run at all: a
/// command line that does not parse, a task or a prompt `sallyd` would not take, a file, store,
/// log, terminal or stdin that cannot be read or written, a doctor fact that cannot be read.
pub const EXIT_FAILED: u8 = 2;
