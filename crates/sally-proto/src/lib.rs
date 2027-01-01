//! Shared JSON-RPC request/response types for `sallyd` clients.
//!
//! The control socket's wire types (ARCHITECTURE §4.1): params, results and
//! notifications, shared by `sallyd` and the `sally` CLI. Types only, no logic. Every params
//! type refuses unknown fields, so a field the daemon does not know (a `client`, a `model` before
//! PR C) is `invalid-params`, never ignored. Text a sandbox chose (paths, prompt text) arrives
//! already escaped by `sallyd`; a client still checks it before printing.
//!
//! TODO(#109): TypeScript types for the M5 UI bridge, generated from these with ts-rs.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};

mod models;

pub use models::{
    DigestParams, ImportParams, Inspection, Model, ModelTemplate, Models, PullParams,
};

/// Largest frame either side of `control.sock` reads (ARCHITECTURE §4: 1 MiB). `sallyd` refuses
/// a longer request; a client treats a longer reply or notification as fatal.
pub const MAX_FRAME: usize = 1024 * 1024;

/// Bytes of a model script at most. `sallyd` refuses a longer one; the CLI
/// does not send it.
pub const MAX_SCRIPT_BYTES: usize = 256 * 1024;

/// Turns of a model script at most: a driven session answers at most this many steps with a
/// turn, then one `end` step.
pub const MAX_TURNS: usize = 1024;

/// Strings of an attach's argv at most; at least one.
pub const MAX_ARGV: usize = 256;

/// Bytes of one `sessions.input` at most.
pub const MAX_INPUT_BYTES: usize = 64 * 1024;

/// Bytes of sandbox output, before escaping, in one `session.output` at most.
pub const MAX_OUTPUT_CHUNK: usize = 16 * 1024;

/// Bytes of one `sessions.chat` prompt at most; at least one.
pub const MAX_PROMPT_BYTES: usize = 64 * 1024;

/// Bytes of a harness's task at most.
pub const MAX_TASK_BYTES: usize = 64 * 1024;

/// Bytes of a model's text, before escaping, in one `session.reply` at most.
pub const MAX_REPLY_CHUNK: usize = 16 * 1024;

/// The control methods, exactly what `control.sock` serves.
pub mod method {
    /// Start a session from a manifest's text.
    pub const SESSIONS_CREATE: &str = "sessions.create";
    /// The live sessions.
    pub const SESSIONS_LIST: &str = "sessions.list";
    /// Stop a session.
    pub const SESSIONS_STOP: &str = "sessions.stop";
    /// A session's staged changes, live or stopped.
    pub const SESSIONS_CHANGES: &str = "sessions.changes";
    /// Run the next scripted turn of a driven session.
    pub const SESSIONS_DRIVE: &str = "sessions.drive";
    /// Run a command in a session's workspace, its output streamed to this connection.
    pub const SESSIONS_ATTACH: &str = "sessions.attach";
    /// Write to the standard input of this connection's attached command.
    pub const SESSIONS_INPUT: &str = "sessions.input";
    /// Ask the model of a session one prompt, its reply streamed to this connection.
    pub const SESSIONS_CHAT: &str = "sessions.chat";
    /// The prompts waiting for an answer.
    pub const APPROVALS_LIST: &str = "approvals.list";
    /// Answer one prompt.
    pub const APPROVALS_DECIDE: &str = "approvals.decide";
    /// Attach this connection as an approver.
    pub const APPROVALS_WATCH: &str = "approvals.watch";
    /// Import a model file from a host path into the library.
    pub const MODELS_IMPORT: &str = "models.import";
    /// Every model in the library.
    pub const MODELS_LIST: &str = "models.list";
    /// One model, with its chat templates.
    pub const MODELS_INSPECT: &str = "models.inspect";
    /// Remove one model from the library.
    pub const MODELS_REMOVE: &str = "models.remove";
    /// Download one file of a Hugging Face repository into the library. Answered when the
    /// download ends; until then the client sends nothing more on this connection, or the pull
    /// is stopped and the connection closed with no reply.
    pub const MODELS_PULL: &str = "models.pull";
    /// Every method, in the order above.
    pub const ALL: [&str; 16] = [
        SESSIONS_CREATE,
        SESSIONS_LIST,
        SESSIONS_STOP,
        SESSIONS_CHANGES,
        SESSIONS_DRIVE,
        SESSIONS_ATTACH,
        SESSIONS_INPUT,
        SESSIONS_CHAT,
        APPROVALS_LIST,
        APPROVALS_DECIDE,
        APPROVALS_WATCH,
        MODELS_IMPORT,
        MODELS_LIST,
        MODELS_INSPECT,
        MODELS_REMOVE,
        MODELS_PULL,
    ];
}

/// The notifications a connection receives that watches, attached, chats or created a session with
/// a harness.
pub mod notification {
    /// Output of the attached command, or of the harness: params [`Output`](super::Output).
    pub const SESSION_OUTPUT: &str = "session.output";
    /// The session with a harness that the connection created has ended: params
    /// [`SessionEnded`](super::SessionEnded). Once, after the last of the harness's output.
    pub const SESSION_ENDED: &str = "session.ended";
    /// Text of the model's reply to the chat: params [`ReplyText`](super::ReplyText).
    pub const SESSION_REPLY: &str = "session.reply";
    /// A prompt is waiting: params [`Prompt`](super::Prompt).
    pub const APPROVAL_REQUESTED: &str = "approval.requested";
    /// A session started a flood episode: params [`Flood`](super::Flood).
    pub const APPROVAL_FLOOD: &str = "approval.flood";
    /// A shown prompt is gone: params [`Closed`](super::Closed).
    pub const APPROVAL_CLOSED: &str = "approval.closed";
}

/// `sessions.create` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateParams {
    /// The manifest's YAML text (its host paths are absolute or `~`-prefixed).
    pub manifest: String,
    /// The session's model; absent means none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelParams>,
    /// What the session lives as long as; absent: until it is stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime: Option<Lifetime>,
    /// The session's harness, which needs a model of the library and the lifetime
    /// [`Lifetime::Connection`]; absent (or null) means none. The manifest's `harness.image` only
    /// picks its image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessParams>,
    /// What the recording of the session's conversation needs, for a manifest whose `audit.record`
    /// is `conversation`, and for no other; absent (or null) means none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<RecordingParams>,
}

/// The recording of a `sessions.create`: a key drawn for this one session, and that key locked for
/// the owner of the recordings. The type reads an array of its members too, as serde does for a
/// struct; `sallyd` refuses one before it reads the type. Its `Debug` has no part of the key;
/// whoever takes the key out of it wipes the text.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordingParams {
    /// The session's key: 32 bytes as 64 lowercase hex digits. A secret.
    pub key: String,
    /// That key locked for the owner's public key, 1 to 4096 bytes, as lowercase hex digits.
    pub locked: String,
    /// The SHA-256 of that public key's text, 64 lowercase hex digits. `sallyd` refuses a create
    /// that names another key than the one its own `config.toml` has. It cannot see from `locked`
    /// which key that is for.
    pub public_key_sha256: String,
}

impl std::fmt::Debug for RecordingParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingParams")
            .field("public_key_sha256", &self.public_key_sha256)
            .finish_non_exhaustive()
    }
}

/// The harness of a `sessions.create`. The type reads an array of its members too, as serde does
/// for a struct; `sallyd` refuses one before it reads the type. Its `Debug` has the task's size,
/// not its text.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessParams {
    /// What the harness is to do, one that [`is_task`] takes: the container's `SALLY_TASK`.
    pub task: String,
}

impl std::fmt::Debug for HarnessParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HarnessParams")
            .field("task_bytes", &self.task.len())
            .finish()
    }
}

/// Whether `task` is one that a harness is given: at most [`MAX_TASK_BYTES`] bytes, none a NUL (it
/// is an environment variable's value), and not blank: `str::trim` leaves something of it. The task
/// itself is never trimmed. The shipped harness finds a few more blank, those of U+001C to U+001F
/// alone, and ends with an error.
#[must_use]
pub fn is_task(task: &str) -> bool {
    task.len() <= MAX_TASK_BYTES && !task.contains('\0') && !task.trim().is_empty()
}

/// A session's lifetime other than the default one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifetime {
    /// Stopped (reason `disconnect`) when the connection that created it closes.
    Connection,
}

/// `sessions.attach` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachParams {
    /// The session.
    pub id: String,
    /// The command and its arguments: 1 to [`MAX_ARGV`] strings, none with a NUL.
    pub argv: Vec<String>,
    /// The guest working directory; absent: the shell tool's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

/// `sessions.input` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputParams {
    /// The session.
    pub id: String,
    /// Bytes for the command's standard input, at most [`MAX_INPUT_BYTES`].
    pub data: String,
    /// The input ends after `data`.
    #[serde(default)]
    pub eof: bool,
}

/// Why `sallyd` killed an attached command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KillReason {
    /// The session stopped.
    SessionStop,
    /// The attached connection closed.
    Disconnect,
    /// The started process was not found in time.
    StartTimeout,
}

/// `sessions.attach` result: sent once both output streams are drained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Attached {
    /// The command ended: `podman exec`'s code (128+N for a signal).
    Exited {
        /// The exit code.
        exit_code: i32,
    },
    /// `sallyd` killed it.
    Killed {
        /// Why.
        killed: KillReason,
    },
}

/// Which output stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// What wrote an output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The command the connection attached.
    Command,
    /// The harness of the session the connection created.
    Harness,
}

/// `session.output` params: at most [`MAX_OUTPUT_CHUNK`] bytes of one stream, escaped by
/// `sallyd` to printable ASCII and newline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Output {
    /// The session.
    pub id: String,
    /// What wrote it. Always said: a client shows the one it asked for and nothing else.
    pub source: Source,
    /// The stream.
    pub stream: Stream,
    /// The escaped text.
    pub text: String,
}

/// `session.ended` params. A connection that ends without this notification means that the run did
/// not finish, or that its client took too long over what was left; the session's log says which.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEnded {
    /// The session.
    pub id: String,
    /// Why it ended: the reason of its `session.stop`.
    pub reason: String,
    /// How its harness ended: the reason of its `harness.exit`. The sandbox's own word, unless it
    /// is `stopped`, `oom` or `unknown`.
    pub harness: String,
    /// Whether nothing of the session is left, as a stop asked for when it began to end would be
    /// answered. It does not say that `session.closed` is in the log. If false, `sallyd` still
    /// tries to end the session.
    pub closed: bool,
    /// Whether the harness ended by itself and not all of its output was read.
    pub output_cut: bool,
}

/// `sessions.chat` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatParams {
    /// The session.
    pub id: String,
    /// The one user message, one that [`is_prompt`] takes.
    pub prompt: String,
}

/// Whether `prompt` is one that `sessions.chat` takes: 1 to [`MAX_PROMPT_BYTES`] bytes, none a
/// NUL.
#[must_use]
pub fn is_prompt(prompt: &str) -> bool {
    (1..=MAX_PROMPT_BYTES).contains(&prompt.len()) && !prompt.contains('\0')
}

/// `session.reply` params: the text of at most [`MAX_REPLY_CHUNK`] bytes of a model's reply,
/// escaped by `sallyd` to printable ASCII and newline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyText {
    /// The session.
    pub id: String,
    /// The escaped text.
    pub text: String,
}

/// Why the model ended a whole reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Finish {
    /// It had no more to say.
    Stop,
    /// The limit on the reply's tokens was reached.
    Length,
    /// It asks for a tool. The call is neither shown nor run.
    ToolCalls,
}

/// `sessions.chat` result: sent after the last [`ReplyText`] of a whole reply. A reply that was
/// cut is an error with its reason, never this.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chatted {
    /// Why the reply ended.
    pub finish: Finish,
    /// Tokens of the prompt, by the engine's own count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u64>,
    /// Tokens of the reply, by the engine's own count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u64>,
    /// Bytes of the model's reasoning, which is not part of the reply's text; absent when there
    /// was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_bytes: Option<u64>,
}

/// The kinds of model a session can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelKind {
    /// No model.
    None,
    /// A script of turns, answered by `sallyd` (data, never code).
    Scripted,
    /// A model of the library, answered by an inference engine.
    Library,
}

/// A session's requested model, by its `kind` (a [`ModelKind`] without `none`): strict, every
/// member required. Each variant has members: serde takes any member beside one that has none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ModelParams {
    /// A script, answered by `sallyd`.
    Scripted {
        /// Its JSON Lines text (at most 256 KiB).
        script: String,
        /// Declared driven: the host drives the session and no harness socket is served.
        driven: bool,
    },
    /// A model of the library, answered by an inference engine.
    Library {
        /// The model's SHA-256 (64 lowercase hex digits).
        digest: String,
        /// The SHA-256 of its chat templates, as `models.inspect` answers it: the model starts
        /// only with the templates its user was shown.
        templates: String,
    },
}

/// A session's model as `sessions.list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionModel {
    /// The kind.
    pub kind: ModelKind,
    /// Whether the session is driven.
    pub driven: bool,
    /// The SHA-256 (hex) of the script, or of the library's model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The script's turns, for a scripted model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turns: Option<u32>,
    /// The engine's context in tokens, for a library's model: the manifest's, or the model's
    /// training context when that is smaller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<u32>,
}

impl SessionModel {
    /// The model of a session without one.
    #[must_use]
    pub fn none() -> Self {
        Self {
            kind: ModelKind::None,
            driven: false,
            sha256: None,
            turns: None,
            context: None,
        }
    }
}

/// What a drive step's turn was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnKind {
    /// An assistant message.
    Content,
    /// Tool calls, made in order.
    ToolCalls,
    /// The scripted backend failure.
    Fail,
    /// The script has no turn left.
    End,
}

/// One tool call a drive step made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepCall {
    /// The tool name, escaped by `sallyd`.
    pub name: String,
    /// The result text, escaped and cut by `sallyd`.
    pub result: String,
}

/// `sessions.drive` result: one scripted turn. Text arrives escaped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// The turn's 1-based number; 0 once the script has ended.
    pub turn: u32,
    /// What it was.
    pub kind: TurnKind,
    /// The assistant message of a content turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// The calls of a tool-call turn, with their results.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<StepCall>,
    /// The driver stops here: this was a content or fail turn (a driven script ends at its
    /// first), the script's last turn, the `end` step, or a turn whose call was refused before
    /// its tool ran (that call's result is `denied: <reason>`; later calls of the turn did not
    /// run).
    pub done: bool,
}

/// `sessions.stop` and `sessions.changes` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionParams {
    /// The session id.
    pub id: String,
}

/// Params of a method that takes none (`sessions.list`, `approvals.list`, `approvals.watch`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

/// A human's answer (ARCHITECTURE §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Run this one action, once.
    Approve,
    /// Deny this one action.
    Deny,
    /// Deny this one, every pending one and every later prompt of the session.
    DenyAllSession,
}

/// `approvals.decide` params. The deciding client is read from the socket, never sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecideParams {
    /// The prompt's id.
    pub id: String,
    /// The answer.
    pub decision: Decision,
    /// The digest of the prompt shown; an approve with another is refused.
    pub digest: String,
    /// The full text of a cut prompt was shown; an approve of a cut prompt needs it.
    #[serde(default)]
    pub full_shown: bool,
}

/// Where a session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SessionState {
    /// Started and not yet stopping.
    Running,
    /// Stopping, from the stop's first step until its last container is confirmed gone and its
    /// last entry written; a stop request retries what is left at once.
    Closing,
}

/// A live session (`sessions.create` result, `sessions.list` entries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// The session id.
    pub id: String,
    /// The manifest's `name`.
    pub manifest: String,
    /// The workspace container's name.
    pub container: String,
    /// Where it is.
    pub state: SessionState,
    /// The containers a closing session waits for, not yet confirmed gone, in the order its
    /// stop takes them; absent when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waiting_for: Vec<String>,
    /// Its model.
    pub model: SessionModel,
}

/// `sessions.list` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sessions {
    /// The live sessions, by id.
    pub sessions: Vec<Session>,
    /// How many sessions `sallyd` holds a place for, listed or not: one that is starting counts,
    /// and so does one whose containers could not be removed. `sallyd` always sends it; `None` is
    /// one that does not say, never one that holds none.
    #[serde(default)]
    pub held: Option<usize>,
}

/// `sessions.stop` result: the container is gone and the session released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stopped {
    /// The session id.
    pub id: String,
}

/// What happened to one staged path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Created or modified.
    Written,
    /// Deleted.
    Deleted,
    /// A directory replaced as a whole.
    Replaced,
}

/// One staged change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// Manifest index of the staged mount (`filesystem.mounts[n]`).
    pub mount: usize,
    /// What happened.
    pub kind: ChangeKind,
    /// The path relative to the mount, escaped by `sallyd` (printable ASCII; `\` as `\\`).
    pub path: String,
}

/// `sessions.changes` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changes {
    /// The changes listed, by mount, then path.
    pub changes: Vec<Change>,
    /// Whether `changes` holds every change; `false` when the reply's byte budget cut it.
    pub complete: bool,
    /// How many changes the session has, listed or not.
    pub total: usize,
}

/// One approval prompt as a client shows it (`approval.requested` params, `approvals.list`
/// and `approvals.watch` entries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompt {
    /// The approval id (single use).
    pub id: String,
    /// The session.
    pub session: String,
    /// The broker's call number.
    pub call: u64,
    /// The digest an approve must name, under the session's key: the `action_mac` of the call's
    /// audit entries.
    pub digest: String,
    /// The action text, escaped ASCII from the request, runs of one unit marked (`\{N}`),
    /// cut at the broker's bound with an explicit tail when `truncated`. A client shows it apart
    /// from its own lines (RT-AG-04).
    pub action: String,
    /// Whether `action` was cut.
    pub truncated: bool,
    /// The agent's note, quoted and escaped: untrusted text, never the action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Risk tags (`destructive`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_tags: Vec<String>,
    /// The full action text, sent only for a cut prompt and only up to the wire cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full: Option<String>,
    /// The cut prompt's full text is over the wire cap: it can only be denied.
    #[serde(default, skip_serializing_if = "is_false")]
    pub full_unavailable: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference.
fn is_false(b: &bool) -> bool {
    !*b
}

/// `approvals.list` and `approvals.watch` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompts {
    /// The prompts waiting, by session id, then oldest first.
    pub prompts: Vec<Prompt>,
    /// Whether `prompts` holds every waiting prompt; `false` when the reply's byte budget cut
    /// it. Prompts cut from a watch result are not notified later: a client
    /// lists again once it has answered the ones it holds.
    pub complete: bool,
    /// How many prompts are waiting, listed or not.
    pub total: usize,
}

/// The `data` of every control error reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorData {
    /// The reason code (`unknown-session`, `manifest-invalid`, ...).
    pub reason: String,
    /// One line of detail, escaped: the refusal text `sallyd` audited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// A rejected manifest's errors, one escaped line each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// `approval.flood` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flood {
    /// The session.
    pub session: String,
}

/// `approval.closed` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Closed {
    /// The prompt that is gone.
    pub id: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use serde_json::{from_value, json, to_value};

    #[test]
    fn params_refuse_unknown_fields() {
        assert!(from_value::<CreateParams>(json!({"manifest": "x", "model": "m"})).is_err());
        assert!(from_value::<SessionParams>(json!({"id": "a", "x": 1})).is_err());
        assert!(from_value::<NoParams>(json!({"x": 1})).is_err());
        let client = json!({"id": "a", "decision": "approve", "digest": "d", "client": {}});
        assert!(from_value::<DecideParams>(client).is_err());
    }

    /// Its three parts are all there is, each of them needed; its `Debug` has neither the key nor
    /// its locked copy.
    #[test]
    fn a_recording_has_its_three_parts() {
        let member = json!({"key": "0a", "locked": "0b", "public_key_sha256": "0c"});
        let whole = json!({"manifest": "x", "recording": member});
        let p: CreateParams = from_value(whole).unwrap();
        let recording = p.recording.unwrap();
        assert_eq!(to_value(&recording).unwrap(), member);
        let shown = format!("{recording:?}");
        assert!(shown.contains("0c"), "{shown}");
        assert!(!shown.contains("0a") && !shown.contains("0b"), "{shown}");
        for part in ["key", "locked", "public_key_sha256"] {
            let mut short = member.clone();
            short.as_object_mut().unwrap().remove(part);
            assert!(from_value::<RecordingParams>(short).is_err(), "no {part}");
        }
        let mut more = member;
        more["owner"] = json!("0d");
        assert!(from_value::<RecordingParams>(more).is_err());
        let without: CreateParams = from_value(json!({"manifest": "x"})).unwrap();
        assert_eq!(without.recording, None);
        assert_eq!(to_value(without).unwrap(), json!({"manifest": "x"}));
    }

    #[test]
    fn decide_params_in_wire_form() {
        let p: DecideParams =
            from_value(json!({"id": "a", "decision": "deny_all_session", "digest": "d"})).unwrap();
        assert_eq!(p.decision, Decision::DenyAllSession);
        assert!(!p.full_shown);
        assert!(from_value::<DecideParams>(json!({"id": "a", "decision": "allow"})).is_err());
    }

    #[test]
    fn results_in_wire_form() {
        let s = Session {
            id: "s1".into(),
            manifest: "m".into(),
            container: "sp-w-s1".into(),
            state: SessionState::Closing,
            waiting_for: vec!["sp-infer-s1".into(), "sp-ws-s1".into()],
            model: SessionModel::none(),
        };
        let v = to_value(&s).unwrap();
        assert_eq!(v["state"], "closing");
        assert_eq!(v["waiting_for"], json!(["sp-infer-s1", "sp-ws-s1"]));
        let none = Session {
            waiting_for: Vec::new(),
            ..s
        };
        let v = to_value(&none).unwrap();
        assert!(v.get("waiting_for").is_none(), "{v}");
        assert_eq!(from_value::<Session>(v).unwrap(), none);
        let c = Change {
            mount: 0,
            kind: ChangeKind::Replaced,
            path: "a\\x0ab".into(),
        };
        assert_eq!(
            to_value(&c).unwrap(),
            json!({"mount": 0, "kind": "replaced", "path": "a\\x0ab"})
        );
        let whole = Prompt {
            id: "p".into(),
            session: "s1".into(),
            call: 3,
            digest: "d".into(),
            action: "a".into(),
            truncated: false,
            note: None,
            risk_tags: vec![],
            full: None,
            full_unavailable: false,
        };
        let v = to_value(&whole).unwrap();
        assert!(v.get("full").is_none() && v.get("full_unavailable").is_none());
        assert!(v.get("note").is_none() && v.get("risk_tags").is_none());
        assert_eq!(
            (v["call"].as_u64(), v["action"].as_str()),
            (Some(3), Some("a"))
        );
        assert!(v.get("text").is_none());
        let noted = Prompt {
            note: Some("n".into()),
            risk_tags: vec!["destructive".into()],
            ..whole.clone()
        };
        let v = to_value(&noted).unwrap();
        assert_eq!(
            (v["note"].as_str(), v["risk_tags"][0].as_str()),
            (Some("n"), Some("destructive"))
        );
        let deny_only = Prompt {
            truncated: true,
            full_unavailable: true,
            ..whole
        };
        assert_eq!(to_value(&deny_only).unwrap()["full_unavailable"], true);
    }

    /// A prompt list says whether the reply's budget cut it.
    #[test]
    fn a_prompt_list_says_if_it_was_cut() {
        let p: Prompts = from_value(json!({"prompts": [], "complete": false, "total": 3})).unwrap();
        assert!(!p.complete);
        assert_eq!(p.total, 3);
    }

    /// The error data of every control reply; `detail` and `errors` only when
    /// there are some.
    #[test]
    fn error_data_in_wire_form() {
        let bare = ErrorData {
            reason: "unknown-session".into(),
            detail: None,
            errors: Vec::new(),
        };
        assert_eq!(
            to_value(&bare).unwrap(),
            json!({"reason": "unknown-session"})
        );
        let full = ErrorData {
            reason: "manifest-invalid".into(),
            detail: Some("d".into()),
            errors: vec!["error: name: empty [required]".into()],
        };
        let v = to_value(&full).unwrap();
        assert_eq!(v["detail"], "d");
        assert_eq!(v["errors"][0], "error: name: empty [required]");
        assert_eq!(from_value::<ErrorData>(v).unwrap(), full);
        assert_eq!(
            from_value::<ErrorData>(json!({"reason": "r"})).unwrap(),
            bare_with("r")
        );
    }

    fn bare_with(reason: &str) -> ErrorData {
        ErrorData {
            reason: reason.into(),
            detail: None,
            errors: Vec::new(),
        }
    }

    #[test]
    fn frames_are_capped_at_1_mib() {
        assert_eq!(MAX_FRAME, 1_048_576);
    }

    #[test]
    fn the_method_list_is_the_sixteen_names() {
        assert_eq!(
            method::ALL,
            [
                "sessions.create",
                "sessions.list",
                "sessions.stop",
                "sessions.changes",
                "sessions.drive",
                "sessions.attach",
                "sessions.input",
                "sessions.chat",
                "approvals.list",
                "approvals.decide",
                "approvals.watch",
                "models.import",
                "models.list",
                "models.inspect",
                "models.remove",
                "models.pull",
            ]
        );
    }

    #[test]
    fn create_params_carry_a_strict_optional_model() {
        let bare: CreateParams = from_value(json!({"manifest": "x"})).unwrap();
        assert_eq!(bare.model, None);
        assert!(to_value(&bare).unwrap().get("model").is_none());
        let m: CreateParams = from_value(
            json!({"manifest": "x", "model": {"kind": "scripted", "script": "s", "driven": true}}),
        )
        .unwrap();
        assert_eq!(
            m.model,
            Some(ModelParams::Scripted {
                script: "s".into(),
                driven: true,
            })
        );
        assert_eq!(
            to_value(&m).unwrap()["model"],
            json!({"kind": "scripted", "script": "s", "driven": true})
        );
        for bad in [
            json!({"kind": "scripted", "script": "s"}),
            json!({"kind": "scripted", "driven": true}),
            json!({"kind": "scripted", "script": "s", "driven": true, "x": 1}),
            json!({"kind": "llama", "script": "s", "driven": true}),
            json!({"kind": "none"}),
            json!({"script": "s", "driven": true}),
        ] {
            let p = json!({"manifest": "x", "model": bad});
            assert!(from_value::<CreateParams>(p.clone()).is_err(), "{p}");
        }
    }

    /// A model of the library is named by its digest and its templates' digest, both required,
    /// with nothing of a script beside them.
    #[test]
    fn a_library_model_is_named_by_both_its_hashes() {
        let whole = json!({"kind": "library", "digest": "d", "templates": "t"});
        let p: CreateParams = from_value(json!({"manifest": "x", "model": whole.clone()})).unwrap();
        assert_eq!(
            p.model,
            Some(ModelParams::Library {
                digest: "d".into(),
                templates: "t".into(),
            })
        );
        assert_eq!(to_value(&p).unwrap()["model"], whole);
        for bad in [
            json!({"kind": "library", "digest": "d"}),
            json!({"kind": "library", "templates": "t"}),
            json!({"kind": "library", "digest": "d", "templates": "t", "driven": true}),
            json!({"kind": "library", "digest": "d", "templates": "t", "script": "s"}),
            json!({"kind": "library", "digest": "d", "templates": "t", "context": 1}),
            json!({"kind": "library", "digest": 1, "templates": "t"}),
        ] {
            let p = json!({"manifest": "x", "model": bad});
            assert!(from_value::<CreateParams>(p.clone()).is_err(), "{p}");
        }
    }

    #[test]
    fn the_session_names_its_model() {
        let none = SessionModel::none();
        assert_eq!(
            to_value(&none).unwrap(),
            json!({"kind": "none", "driven": false})
        );
        let s = SessionModel {
            kind: ModelKind::Scripted,
            driven: true,
            sha256: Some("ab".into()),
            turns: Some(3),
            context: None,
        };
        assert_eq!(
            to_value(&s).unwrap(),
            json!({"kind": "scripted", "driven": true, "sha256": "ab", "turns": 3})
        );
        let s = SessionModel {
            kind: ModelKind::Library,
            driven: false,
            sha256: Some("cd".into()),
            turns: None,
            context: Some(4096),
        };
        assert_eq!(
            to_value(&s).unwrap(),
            json!({"kind": "library", "driven": false, "sha256": "cd", "context": 4096})
        );
    }

    /// Attach takes an argv of 1–256 strings and an optional cwd, strictly.
    #[test]
    fn attach_params_are_strict() {
        let p: AttachParams = from_value(json!({"id": "a", "argv": ["sh"]})).unwrap();
        assert_eq!(p.argv, ["sh"]);
        assert_eq!(p.cwd, None);
        let p: AttachParams =
            from_value(json!({"id": "a", "argv": ["ls", "-l"], "cwd": "/workspace"})).unwrap();
        assert_eq!(p.cwd.as_deref(), Some("/workspace"));
        for bad in [
            json!({"id": "a"}),
            json!({"id": "a", "argv": "sh"}),
            json!({"id": "a", "argv": ["sh"], "env": {}}),
            json!({"argv": ["sh"]}),
        ] {
            assert!(from_value::<AttachParams>(bad).is_err());
        }
    }

    /// Input is data with an optional end of input, strictly.
    #[test]
    fn input_params_are_strict() {
        let p: InputParams = from_value(json!({"id": "a", "data": "ls\n"})).unwrap();
        assert_eq!(p.data, "ls\n");
        assert!(!p.eof);
        let p: InputParams = from_value(json!({"id": "a", "data": "", "eof": true})).unwrap();
        assert!(p.eof);
        assert!(from_value::<InputParams>(json!({"id": "a"})).is_err());
        assert!(from_value::<InputParams>(json!({"id": "a", "data": "", "x": 1})).is_err());
    }

    /// An attach ends with the exit code or why it was killed, never both.
    #[test]
    fn an_attach_result_in_wire_form() {
        let code = Attached::Exited { exit_code: 3 };
        assert_eq!(to_value(&code).unwrap(), json!({"exit_code": 3}));
        let killed = Attached::Killed {
            killed: KillReason::Disconnect,
        };
        assert_eq!(to_value(&killed).unwrap(), json!({"killed": "disconnect"}));
        for (r, s) in [
            (KillReason::SessionStop, "session-stop"),
            (KillReason::Disconnect, "disconnect"),
            (KillReason::StartTimeout, "start-timeout"),
        ] {
            assert_eq!(to_value(r).unwrap(), json!(s));
            assert_eq!(from_value::<KillReason>(json!(s)).unwrap(), r);
        }
        assert_eq!(
            from_value::<Attached>(json!({"exit_code": 0})).unwrap(),
            Attached::Exited { exit_code: 0 }
        );
        assert!(from_value::<Attached>(json!({"killed": "timeout"})).is_err());
        assert!(
            from_value::<Attached>(json!({"exit_code": 0, "killed": "disconnect"})).is_err(),
            "a result with both fields is refused, not read as either variant"
        );
    }

    /// One output notification names what wrote it and its stream, and never leaves the first out.
    #[test]
    fn an_output_notification_in_wire_form() {
        for (source, name) in [(Source::Command, "command"), (Source::Harness, "harness")] {
            let o = Output {
                id: "s1".into(),
                source,
                stream: Stream::Stderr,
                text: "a\\x1bb".into(),
            };
            let wire = json!({"id": "s1", "source": name, "stream": "stderr", "text": "a\\x1bb"});
            assert_eq!(to_value(&o).unwrap(), wire);
            assert_eq!(from_value::<Output>(wire).unwrap(), o);
        }
        for bad in [
            json!({"id": "s1", "stream": "stderr", "text": "a"}),
            json!({"id": "s1", "source": "model", "stream": "stderr", "text": "a"}),
        ] {
            assert!(from_value::<Output>(bad.clone()).is_err(), "{bad}");
        }
        assert_eq!(notification::SESSION_OUTPUT, "session.output");
    }

    /// The end of a session with a harness says every member always.
    #[test]
    fn a_session_ended_notification_in_wire_form() {
        let wire = json!({"id": "s1", "reason": "harness-exit", "harness": "done",
            "closed": true, "output_cut": false});
        let ended = SessionEnded {
            id: "s1".into(),
            reason: "harness-exit".into(),
            harness: "done".into(),
            closed: true,
            output_cut: false,
        };
        assert_eq!(to_value(&ended).unwrap(), wire);
        assert_eq!(from_value::<SessionEnded>(wire.clone()).unwrap(), ended);
        for member in ["id", "reason", "harness", "closed", "output_cut"] {
            let mut less = wire.clone();
            less.as_object_mut().unwrap().remove(member);
            assert!(from_value::<SessionEnded>(less).is_err(), "{member}");
        }
        assert_eq!(notification::SESSION_ENDED, "session.ended");
    }

    /// A chat is a session and one prompt, strictly; its reply comes as text, then as why it
    /// ended, with the counts the engine gave.
    #[test]
    fn a_chat_in_wire_form() {
        let p: ChatParams = from_value(json!({"id": "s1", "prompt": "hi"})).unwrap();
        assert_eq!(to_value(&p).unwrap(), json!({"id": "s1", "prompt": "hi"}));
        for bad in [
            json!({"id": "s1"}),
            json!({"prompt": "hi"}),
            json!({"id": "s1", "prompt": "hi", "tools": []}),
            json!({"id": "s1", "prompt": ["hi"]}),
        ] {
            assert!(from_value::<ChatParams>(bad.clone()).is_err(), "{bad}");
        }
        let text = ReplyText {
            id: "s1".into(),
            text: "a\\x1bb".into(),
        };
        assert_eq!(
            to_value(&text).unwrap(),
            json!({"id": "s1", "text": "a\\x1bb"})
        );
        assert_eq!(notification::SESSION_REPLY, "session.reply");
        for (finish, name) in [
            (Finish::Stop, "stop"),
            (Finish::Length, "length"),
            (Finish::ToolCalls, "tool_calls"),
        ] {
            let bare = Chatted {
                finish,
                prompt_tokens: None,
                completion_tokens: None,
                reasoning_bytes: None,
            };
            assert_eq!(to_value(&bare).unwrap(), json!({"finish": name}));
        }
        let counted = json!({"finish": "stop", "prompt_tokens": 3, "completion_tokens": 5,
            "reasoning_bytes": 7});
        let c: Chatted = from_value(counted.clone()).unwrap();
        assert_eq!((c.prompt_tokens, c.completion_tokens), (Some(3), Some(5)));
        assert_eq!(c.reasoning_bytes, Some(7));
        assert_eq!(to_value(&c).unwrap(), counted);
        assert_eq!((MAX_PROMPT_BYTES, MAX_REPLY_CHUNK), (64 * 1024, 16 * 1024));
    }

    /// A prompt's bound is in bytes, whatever its characters take.
    #[test]
    fn a_prompt_has_bounds() {
        let most = "x".repeat(MAX_PROMPT_BYTES);
        let wide = "\u{e9}".repeat(MAX_PROMPT_BYTES / 2);
        for good in ["x", "two\nlines", most.as_str(), wide.as_str()] {
            assert!(is_prompt(good), "{}", good.len());
        }
        let over = format!("{wide}x");
        for bad in ["", "a\0b", over.as_str()] {
            assert!(!is_prompt(bad), "{}", bad.len());
        }
    }

    /// A session bound to its connection says so; absent is today's.
    #[test]
    fn create_params_take_a_connection_lifetime() {
        let bare: CreateParams = from_value(json!({"manifest": "x"})).unwrap();
        assert_eq!(bare.lifetime, None);
        assert!(to_value(&bare).unwrap().get("lifetime").is_none());
        let bound: CreateParams =
            from_value(json!({"manifest": "x", "lifetime": "connection"})).unwrap();
        assert_eq!(bound.lifetime, Some(Lifetime::Connection));
        assert!(
            from_value::<CreateParams>(json!({"manifest": "x", "lifetime": "forever"})).is_err()
        );
    }

    /// A task's bound is in bytes, whatever its characters take, and one byte over is none. White
    /// space alone is none either, whichever it is; around a word it is part of the task.
    #[test]
    fn a_task_has_bounds() {
        assert_eq!(MAX_TASK_BYTES, 64 * 1024);
        let most = "x".repeat(MAX_TASK_BYTES);
        let wide = "\u{e9}".repeat(MAX_TASK_BYTES / 2);
        for good in ["x", " x\n", "\u{1}", "two\nlines", &most, &wide] {
            assert!(is_task(good), "{:?}", good.get(..8));
        }
        let over = format!("{wide}x");
        for bad in ["", " ", " \t\r\n", "\u{a0}\u{3000}", "\0", "a\0b", &over] {
            assert!(!is_task(bad), "{:?}", bad.get(..8).unwrap_or(bad));
        }
    }

    /// The task's text is in no debug output of a create.
    #[test]
    fn a_create_hides_its_task_from_debug_output() {
        let p: CreateParams =
            from_value(json!({"manifest": "x", "harness": {"task": "words"}})).unwrap();
        let shown = format!("{p:?}");
        assert!(shown.contains("task_bytes: 5"), "{shown}");
        assert!(!shown.contains("words"), "{shown}");
    }

    /// A create without a harness has nothing of one on the wire; the one asked for is an object
    /// with its task and no other member.
    #[test]
    fn create_params_ask_for_a_harness_by_its_task() {
        let bare: CreateParams = from_value(json!({"manifest": "x"})).unwrap();
        assert_eq!(bare.harness, None);
        assert_eq!(to_value(&bare).unwrap(), json!({"manifest": "x"}));
        let null: CreateParams = from_value(json!({"manifest": "x", "harness": null})).unwrap();
        assert_eq!(null, bare);
        let asked = json!({"manifest": "x", "harness": {"task": "t"}});
        let p: CreateParams = from_value(asked.clone()).unwrap();
        assert_eq!(p.harness, Some(HarnessParams { task: "t".into() }));
        assert_eq!(to_value(&p).unwrap(), asked);
        for bad in [
            json!({}),
            json!({"task": null}),
            json!({"task": 1}),
            json!({"task": "t", "x": 1}),
            json!(true),
            json!("x"),
            json!([1]),
        ] {
            let p = json!({"manifest": "x", "harness": bad});
            assert!(from_value::<CreateParams>(p.clone()).is_err(), "{p}");
        }
    }

    #[test]
    fn the_line_mode_bounds_are_the_ruled_numbers() {
        assert_eq!(MAX_ARGV, 256);
        assert_eq!(MAX_INPUT_BYTES, 64 * 1024);
        assert_eq!(MAX_OUTPUT_CHUNK, 16 * 1024);
    }

    #[test]
    fn a_drive_step_in_wire_form() {
        let step = Step {
            turn: 2,
            kind: TurnKind::ToolCalls,
            content: None,
            calls: vec![StepCall {
                name: "fs.read".into(),
                result: "ok".into(),
            }],
            done: false,
        };
        assert_eq!(
            to_value(&step).unwrap(),
            json!({"turn": 2, "kind": "tool_calls", "calls": [{"name": "fs.read", "result": "ok"}],
                   "done": false})
        );
        assert!(from_value::<SessionParams>(json!({"id": "a"})).is_ok());
    }
}
