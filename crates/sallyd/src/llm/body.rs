//! The chat-completion request body from the untrusted harness (ARCHITECTURE §4.4, Task 7
//! decision 1). Bounds first: the size, the nesting depth and the counts of nodes and objects
//! ([`MAX_NODES`], [`MAX_OBJECTS`], which bound the elements inside the opaque objects too) are
//! checked on the raw bytes. Then every member, at every level, must be on the allowlist and of
//! the right shape, except inside a function's `parameters` and `response_format.json_schema`:
//! each must be an object within the bounds of [`SchemaLimits`], and its contents pass as opaque
//! JSON (#55). Anything else is refused with the path of the member. `n` must be 1, message
//! content is text only, the token limit is at most the session's context, and `model` is
//! dropped (the session's model is used). A key repeated in any object is malformed. Tool and
//! function names match `[A-Za-z0-9_-]{1,64}`; `tool_calls` belong to assistant messages and
//! `tool_call_id` to tool messages. What passes is forwarded as checked: nothing the harness
//! sent reaches the backend unless this module named it.
#![deny(clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Map, Value};

use super::schema::{SchemaLimits, Schemas};
use crate::recording::Recorded;
use crate::rpc::json::{self, Bounds, Refused, Strict};
/// For `tests/llm_body_peak.rs`, which places its bodies at the limits.
#[doc(hidden)]
pub use crate::rpc::json::{Counts, count};

/// Largest body accepted (ARCHITECTURE §4.4: 4 MiB).
pub const MAX_BODY: usize = 4 * 1024 * 1024;
/// Deepest nesting accepted (tool parameter schemas nest).
pub const MAX_DEPTH: usize = 64;
/// Nodes per body at most, counted on the raw bytes before the parse ([`count`], RT-INF-03): about
/// one per value, each a 32-byte `Value` in the tree the parse builds.
pub const MAX_NODES: usize = 40_960;
/// Objects per body at most, counted on the raw bytes before the parse ([`count`], RT-INF-03). An
/// object costs far more than its node (a map of its own: about 640 bytes for one key). With
/// [`MAX_NODES`] this keeps what the check adds within 5 × [`MAX_BODY`], also for a body refused
/// after the parse: the tree, a refused key included, and the parser's own copy of a long string
/// that has an escape. It is measured in a fresh process and in one that has checked up to 49
/// bodies before; the shapes are in `tests/llm_body_peak.rs`, at most about 18.8 MiB. It rests on
/// `sallyd`'s allocator setting (`daemon::startup::MMAP_THRESHOLD`).
// TODO(#449): the bound against headroom for large chats, and which limit a refusal names.
pub const MAX_OBJECTS: usize = 8_192;
/// Messages per request at most.
pub const MAX_MESSAGES: usize = 1024;
/// Tools per request, and tool calls per message, at most.
pub const MAX_TOOLS: usize = 128;
/// Stop sequences at most (the OpenAI limit).
pub const MAX_STOP: usize = 4;
/// Longest stop sequence, in bytes.
pub const MAX_STOP_BYTES: usize = 256;
/// Longest `model`, message `name` or call id, in bytes.
pub const MAX_NAME_BYTES: usize = 256;
/// Longest tool or function name, in bytes (the OpenAI limit).
pub const MAX_FUNCTION_NAME: usize = 64;

/// Message roles accepted.
const ROLES: [&str; 5] = ["system", "developer", "user", "assistant", "tool"];
/// Members of a message. The message that the stock `openai` client's `create` (3.66.0) returned
/// has no others when it is put back as it came, since no whole reply holds others. Its streaming
/// helper, its `parse` and a message dumped with its unset members add some of the client's own
/// (`annotations`, `parsed`, …), and those are refused by name: a client builds the turn from
/// `role`, `content` and the bare members of its `tool_calls` instead.
const MESSAGE: [&str; 5] = ["role", "content", "name", "tool_calls", "tool_call_id"];
/// Top-level members (ARCHITECTURE §4.4). [`super::request`] names each as sent or not sent.
pub(super) const TOP: [&str; 17] = [
    "model",
    "messages",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "temperature",
    "top_p",
    "max_tokens",
    "max_completion_tokens",
    "stop",
    "seed",
    "stream",
    "stream_options",
    "response_format",
    "presence_penalty",
    "frequency_penalty",
    "n",
];

/// Why a body was refused. The stable code goes to the audit entry and the 400 reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Over [`MAX_BODY`], or a schema over its [`SchemaLimits`] in bytes (alone or with the
    /// chat's others).
    TooLarge,
    /// Nested deeper than [`MAX_DEPTH`], or a schema deeper than [`SchemaLimits`] allows.
    TooDeep,
    /// Not UTF-8 JSON, or not an object.
    Malformed,
    /// A member that is not on the allowlist.
    UnknownField,
    /// A member of the wrong type or value.
    BadValue,
    /// A required member is absent.
    Missing,
    /// More items than the limit allows.
    TooMany,
    /// A content part other than text (images, audio and files are refused in v1).
    NonTextPart,
    /// `n` other than 1.
    NotOne,
    /// A token limit above the session's context, or both token-limit members at once.
    TokenLimit,
    /// A stream was asked for where whole replies alone are served. Not of [`check`], which knows
    /// no session: of the server's settings.
    NoStream,
}

impl Reason {
    /// The stable code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "body-too-large",
            Self::TooDeep => "too-deep",
            Self::Malformed => "malformed",
            Self::UnknownField => "unknown-field",
            Self::BadValue => "bad-value",
            Self::Missing => "missing-field",
            Self::TooMany => "too-many",
            Self::NonTextPart => "non-text-part",
            Self::NotOne => "n-must-be-1",
            Self::TokenLimit => "token-limit",
            Self::NoStream => "no-stream",
        }
    }
}

/// A refused body: why, and the path of the member (`messages[2].content[0].type`); empty for
/// the body as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Why.
    pub reason: Reason,
    /// Where.
    pub field: String,
}

/// A refusal while the body's tree is still there. A key that is not allowed can be nearly as long
/// as the body, so it is moved out of the tree, never copied beside it, and the path is put in
/// front of it only once the tree is gone ([`Fault::refusal`]).
struct Fault {
    reason: Reason,
    /// The path in names of this module and indices: of the refused member, or of the object that
    /// holds `key`.
    at: String,
    /// The key that is not allowed, as the body spells it; empty when `at` names the member.
    key: String,
}

impl Fault {
    /// With `prefix` in front of its path.
    fn within(self, prefix: &str) -> Self {
        let at = if self.at.is_empty() {
            prefix.to_owned()
        } else {
            format!("{prefix}.{}", self.at)
        };
        Self { at, ..self }
    }

    /// The refusal, its path in the refused key's own string. Call it with the tree gone: that
    /// string may have to move to grow.
    fn refusal(self) -> Refusal {
        let (mut at, mut field) = (self.at, self.key);
        if !at.is_empty() && !field.is_empty() {
            at.push('.');
        }
        // By the path only: a string that grows by itself may double.
        field.reserve_exact(at.len());
        field.insert_str(0, &at);
        Refusal {
            reason: self.reason,
            field,
        }
    }
}

fn refuse(reason: Reason, at: impl Into<String>) -> Fault {
    Fault {
        reason,
        at: at.into(),
        key: String::new(),
    }
}

/// A body that passed: what is forwarded, and what the audit entry records.
#[derive(Debug, Clone)]
pub struct Chat {
    /// The checked members, without `model`.
    pub body: Map<String, Value>,
    /// Whether the reply streams.
    pub stream: bool,
    /// The token limit the backend must hold: the requested one, or the session's context when
    /// none was requested (the bound is always explicit).
    pub max_tokens: u64,
    /// How many messages.
    pub messages: usize,
    /// What the backend leaves out of the reply, for the entry that tells of it.
    pub left_out: LeftOut,
    /// Where the backend tells which frames of the session's recording have it, for that entry too.
    pub recorded: Recorded,
}

/// Bytes of a model's reasoning that are left out of its reply. Clones count together: the
/// backend counts, and `llm.response` tells it, also of a reply that was cut.
#[derive(Debug, Clone, Default)]
pub struct LeftOut(Arc<AtomicU64>);

impl LeftOut {
    /// `bytes` more were left out.
    pub fn add(&self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.0.fetch_add(bytes, Ordering::Relaxed);
    }

    /// How many were so far; `None` for none.
    #[must_use]
    pub fn bytes(&self) -> Option<u64> {
        Some(self.0.load(Ordering::Relaxed)).filter(|n| *n > 0)
    }
}

/// The bounds of a body's raw bytes.
const BOUNDS: Bounds = Bounds {
    bytes: MAX_BODY,
    depth: MAX_DEPTH,
    nodes: MAX_NODES,
    objects: MAX_OBJECTS,
};

impl From<Refused> for Reason {
    fn from(r: Refused) -> Self {
        match r {
            Refused::TooLarge => Self::TooLarge,
            Refused::TooDeep => Self::TooDeep,
            Refused::TooMany => Self::TooMany,
            Refused::Malformed => Self::Malformed,
        }
    }
}

/// Checks a body against the allowlist; `context` is the session's `model.context`, `schemas`
/// what its opaque schemas may hold.
///
/// # Errors
/// [`Refusal`] with the reason and the member's path.
pub fn check(bytes: &[u8], context: u64, schemas: SchemaLimits) -> Result<Chat, Refusal> {
    let mut body = read(bytes).map_err(Fault::refusal)?;
    match members(&mut body, context, schemas) {
        Ok((stream, max_tokens, messages)) => Ok(Chat {
            body,
            stream,
            max_tokens,
            messages,
            left_out: LeftOut::default(),
            recorded: Recorded::default(),
        }),
        Err(fault) => {
            // The tree goes before the refused key's string grows by its path.
            drop(body);
            Err(fault.refusal())
        }
    }
}

/// The body as an object, its bounds checked on the raw bytes before the parse.
fn read(bytes: &[u8]) -> Result<Map<String, Value>, Fault> {
    match json::read_within(bytes, BOUNDS) {
        Ok(Strict(Value::Object(body))) => Ok(body),
        Ok(_) => Err(refuse(Reason::Malformed, "")),
        Err(r) => Err(refuse(r.into(), "")),
    }
}

/// Checks every member of a body and takes `model` out; whether it streams, its token limit and
/// how many messages it has. An object with a key that is not allowed loses its members
/// ([`known`]).
fn members(
    body: &mut Map<String, Value>,
    context: u64,
    schemas: SchemaLimits,
) -> Result<(bool, u64, usize), Fault> {
    let body = known(body, "", &TOP)?;
    if let Some(m) = body.remove("model") {
        name(&m, "model")?;
    }
    let messages = messages(body.get_mut("messages"))?;
    let max_tokens = token_limit(body, context)?.unwrap_or(context);
    let stream = flag(body, "stream")?.unwrap_or(false);
    flag(body, "parallel_tool_calls")?;
    number(body, "temperature", 0.0, 2.0)?;
    number(body, "top_p", 0.0, 1.0)?;
    number(body, "presence_penalty", -2.0, 2.0)?;
    number(body, "frequency_penalty", -2.0, 2.0)?;
    if let Some(s) = body.get("seed")
        && s.as_i64().is_none()
    {
        return Err(refuse(Reason::BadValue, "seed"));
    }
    if let Some(n) = body.get("n") {
        match n.as_u64() {
            Some(1) => {}
            Some(_) => return Err(refuse(Reason::NotOne, "n")),
            None => return Err(refuse(Reason::BadValue, "n")),
        }
    }
    let mut schemas = Schemas::within(schemas);
    if let Some(t) = body.get_mut("tools") {
        tools(t, &mut schemas)?;
    }
    if let Some(c) = body.get_mut("tool_choice") {
        tool_choice(c)?;
    }
    if let Some(s) = body.get("stop") {
        stop(s)?;
    }
    if let Some(o) = body.get_mut("stream_options") {
        let o = object(o, "stream_options", &["include_usage"])?;
        flag(o, "include_usage").map_err(|r| r.within("stream_options"))?;
    }
    if let Some(f) = body.get_mut("response_format") {
        response_format(f, &mut schemas)?;
    }
    Ok((stream, max_tokens, messages))
}

/// `messages`: required, 1 to [`MAX_MESSAGES`]; each checked.
fn messages(v: Option<&mut Value>) -> Result<usize, Fault> {
    let list = match v {
        None => return Err(refuse(Reason::Missing, "messages")),
        Some(Value::Array(a)) if !a.is_empty() => a,
        Some(_) => return Err(refuse(Reason::BadValue, "messages")),
    };
    if list.len() > MAX_MESSAGES {
        return Err(refuse(Reason::TooMany, "messages"));
    }
    for (i, m) in list.iter_mut().enumerate() {
        message(m).map_err(|r| r.within(&format!("messages[{i}]")))?;
    }
    Ok(list.len())
}

/// One message: a known role and only the members of [`MESSAGE`].
fn message(v: &mut Value) -> Result<(), Fault> {
    let m = object(v, "", &MESSAGE)?;
    let role = match m.get("role").and_then(Value::as_str) {
        Some(r) if ROLES.contains(&r) => r,
        Some(_) => return Err(refuse(Reason::BadValue, "role")),
        None if m.contains_key("role") => return Err(refuse(Reason::BadValue, "role")),
        None => return Err(refuse(Reason::Missing, "role")),
    };
    if role != "assistant" && m.contains_key("tool_calls") {
        return Err(refuse(Reason::UnknownField, "tool_calls"));
    }
    if role != "tool" && m.contains_key("tool_call_id") {
        return Err(refuse(Reason::UnknownField, "tool_call_id"));
    }
    if let Some(c) = m.get_mut("content") {
        content(c)?;
    }
    if let Some(n) = m.get("name") {
        name(n, "name")?;
    }
    if let Some(id) = m.get("tool_call_id") {
        name(id, "tool_call_id")?;
    }
    if let Some(calls) = m.get_mut("tool_calls") {
        let Value::Array(calls) = calls else {
            return Err(refuse(Reason::BadValue, "tool_calls"));
        };
        if calls.len() > MAX_TOOLS {
            return Err(refuse(Reason::TooMany, "tool_calls"));
        }
        for (i, c) in calls.iter_mut().enumerate() {
            tool_call(c).map_err(|r| r.within(&format!("tool_calls[{i}]")))?;
        }
    }
    Ok(())
}

/// Content: a string, `null`, or an array of text parts.
fn content(v: &mut Value) -> Result<(), Fault> {
    match v {
        Value::String(_) | Value::Null => Ok(()),
        Value::Array(parts) => {
            for (i, p) in parts.iter_mut().enumerate() {
                let at = format!("content[{i}]");
                // The kind decides first: an image part is refused as one, whatever it holds.
                match p.get("type").and_then(Value::as_str) {
                    Some("text") => {}
                    Some(_) => return Err(refuse(Reason::NonTextPart, format!("{at}.type"))),
                    None if p.is_object() => {
                        return Err(refuse(Reason::BadValue, format!("{at}.type")));
                    }
                    None => return Err(refuse(Reason::BadValue, at)),
                }
                let p = object(p, &at, &["type", "text"])?;
                if !p.get("text").is_some_and(Value::is_string) {
                    return Err(refuse(Reason::BadValue, format!("{at}.text")));
                }
            }
            Ok(())
        }
        _ => Err(refuse(Reason::BadValue, "content")),
    }
}

/// An assistant's tool call: `{id, type: "function", function: {name, arguments}}`.
fn tool_call(v: &mut Value) -> Result<(), Fault> {
    let c = object(v, "", &["id", "type", "function"])?;
    name(c.get("id").unwrap_or(&Value::Null), "id")?;
    function_type(c)?;
    let f = function(c, "function", &["name", "arguments"])?;
    function_name(f.get("name").unwrap_or(&Value::Null), "function.name")?;
    if !f.get("arguments").is_some_and(Value::is_string) {
        return Err(refuse(Reason::BadValue, "function.arguments"));
    }
    Ok(())
}

/// `tools`: at most [`MAX_TOOLS`] of `{type: "function", function: {name, description?,
/// parameters?, strict?}}`.
fn tools(v: &mut Value, schemas: &mut Schemas) -> Result<(), Fault> {
    let Value::Array(list) = v else {
        return Err(refuse(Reason::BadValue, "tools"));
    };
    if list.len() > MAX_TOOLS {
        return Err(refuse(Reason::TooMany, "tools"));
    }
    for (i, t) in list.iter_mut().enumerate() {
        tool(t, schemas).map_err(|r| r.within(&format!("tools[{i}]")))?;
    }
    Ok(())
}

fn tool(v: &mut Value, schemas: &mut Schemas) -> Result<(), Fault> {
    let t = object(v, "", &["type", "function"])?;
    function_type(t)?;
    let members = ["name", "description", "parameters", "strict"];
    let f = function(t, "function", &members)?;
    function_name(f.get("name").unwrap_or(&Value::Null), "function.name")?;
    if f.get("description").is_some_and(|d| !d.is_string()) {
        return Err(refuse(Reason::BadValue, "function.description"));
    }
    if let Some(p) = f.get("parameters") {
        schema(p, "function.parameters", schemas)?;
    }
    flag(f, "strict").map_err(|r| r.within("function"))?;
    Ok(())
}

/// `tool_choice`: `none`, `auto`, `required`, or `{type: "function", function: {name}}`.
fn tool_choice(v: &mut Value) -> Result<(), Fault> {
    if let Value::String(s) = v {
        return if ["none", "auto", "required"].contains(&s.as_str()) {
            Ok(())
        } else {
            Err(refuse(Reason::BadValue, "tool_choice"))
        };
    }
    let c = object(v, "tool_choice", &["type", "function"])?;
    function_type(c).map_err(|r| r.within("tool_choice"))?;
    let f = function(c, "tool_choice.function", &["name"])?;
    function_name(
        f.get("name").unwrap_or(&Value::Null),
        "tool_choice.function.name",
    )
}

/// `stop`: a string, or at most [`MAX_STOP`] strings; each at most [`MAX_STOP_BYTES`].
fn stop(v: &Value) -> Result<(), Fault> {
    let short = |s: &Value| s.as_str().is_some_and(|s| s.len() <= MAX_STOP_BYTES);
    match v {
        Value::String(_) if short(v) => Ok(()),
        Value::Array(a) if a.len() > MAX_STOP => Err(refuse(Reason::TooMany, "stop")),
        Value::Array(a) if a.iter().all(short) => Ok(()),
        _ => Err(refuse(Reason::BadValue, "stop")),
    }
}

/// `response_format`: `{type: text | json_object}` or `{type: json_schema, json_schema: {…}}`.
fn response_format(v: &mut Value, schemas: &mut Schemas) -> Result<(), Fault> {
    let f = object(v, "response_format", &["type", "json_schema"])?;
    let given = f.get("json_schema");
    match f.get("type").and_then(Value::as_str) {
        Some("text" | "json_object") if given.is_none() => Ok(()),
        Some("json_schema") => schema(
            given.unwrap_or(&Value::Null),
            "response_format.json_schema",
            schemas,
        ),
        _ => Err(refuse(Reason::BadValue, "response_format.type")),
    }
}

/// An opaque schema at `at`: an object, within the bounds of [`SchemaLimits`].
fn schema(v: &Value, at: &str, schemas: &mut Schemas) -> Result<(), Fault> {
    if !v.is_object() {
        return Err(refuse(Reason::BadValue, at));
    }
    schemas.take(v).map_err(|r| refuse(r, at))
}

/// `max_tokens` or `max_completion_tokens` (not both): 1 to `context`.
fn token_limit(body: &Map<String, Value>, context: u64) -> Result<Option<u64>, Fault> {
    let (a, b) = (body.get("max_tokens"), body.get("max_completion_tokens"));
    let (key, v) = match (a, b) {
        (Some(_), Some(_)) => return Err(refuse(Reason::TokenLimit, "max_completion_tokens")),
        (Some(v), None) => ("max_tokens", v),
        (None, Some(v)) => ("max_completion_tokens", v),
        (None, None) => return Ok(None),
    };
    match v.as_u64() {
        Some(n) if (1..=context).contains(&n) => Ok(Some(n)),
        Some(0) | None => Err(refuse(Reason::BadValue, key)),
        Some(_) => Err(refuse(Reason::TokenLimit, key)),
    }
}

/// `function` of `o`, required, as an object whose members are all in `allowed`.
fn function<'a>(
    o: &'a mut Map<String, Value>,
    at: &str,
    allowed: &[&str],
) -> Result<&'a mut Map<String, Value>, Fault> {
    match o.get_mut("function") {
        Some(v) => object(v, at, allowed),
        None => Err(refuse(Reason::BadValue, at)),
    }
}

/// `type` must be `"function"`.
fn function_type(o: &Map<String, Value>) -> Result<(), Fault> {
    if o.get("type").and_then(Value::as_str) == Some("function") {
        Ok(())
    } else {
        Err(refuse(Reason::BadValue, "type"))
    }
}

/// Whether `s` is a `model`, a message `name` or a call id: 1 to [`MAX_NAME_BYTES`] bytes.
pub(super) fn is_name(s: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&s.len())
}

/// Whether `s` is a tool or function name: `[A-Za-z0-9_-]{1,64}`.
pub(super) fn is_function_name(s: &str) -> bool {
    (1..=MAX_FUNCTION_NAME).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A string that [`is_name`].
fn name(v: &Value, at: &str) -> Result<(), Fault> {
    match v.as_str() {
        Some(s) if is_name(s) => Ok(()),
        _ => Err(refuse(Reason::BadValue, at)),
    }
}

/// A string that [`is_function_name`].
fn function_name(v: &Value, at: &str) -> Result<(), Fault> {
    match v.as_str() {
        Some(s) if is_function_name(s) => Ok(()),
        _ => Err(refuse(Reason::BadValue, at)),
    }
}

/// `key`, if present, must be a boolean.
fn flag(o: &Map<String, Value>, key: &str) -> Result<Option<bool>, Fault> {
    match o.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(refuse(Reason::BadValue, key)),
    }
}

/// `key`, if present, must be a number in `lo..=hi`.
fn number(o: &Map<String, Value>, key: &str, lo: f64, hi: f64) -> Result<(), Fault> {
    match o.get(key).map(Value::as_f64) {
        None => Ok(()),
        Some(Some(x)) if (lo..=hi).contains(&x) => Ok(()),
        Some(_) => Err(refuse(Reason::BadValue, key)),
    }
}

/// `v` as an object whose members are all in `allowed`.
fn object<'a>(
    v: &'a mut Value,
    at: &str,
    allowed: &[&str],
) -> Result<&'a mut Map<String, Value>, Fault> {
    match v {
        Value::Object(o) => known(o, at, allowed),
        _ => Err(refuse(Reason::BadValue, at)),
    }
}

/// `o`, whose members must all be in `allowed`. The first that is not is moved out into the
/// refusal, and the object's other members go.
fn known<'a>(
    o: &'a mut Map<String, Value>,
    at: &str,
    allowed: &[&str],
) -> Result<&'a mut Map<String, Value>, Fault> {
    let unknown = |k: &String| !allowed.contains(&k.as_str());
    if !o.keys().any(unknown) {
        return Ok(o);
    }
    let mut keys = std::mem::take(o).into_iter().map(|(k, _)| k);
    Err(Fault {
        // There is one: `any` found it above.
        key: keys.find(unknown).unwrap_or_default(),
        ..refuse(Reason::UnknownField, at)
    })
}

#[cfg(test)]
#[path = "body_tests.rs"]
mod tests;
