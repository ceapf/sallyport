//! The request an inference engine is sent (ARCHITECTURE §4.4), built from a chat that passed
//! [`super::body::check`]. Every member is a field here, down to the leaves, so the engine's
//! parser never meets a member or a type this module does not name; only inside the bounded
//! schemas are the names and values the harness's own, written with each object's members in
//! sorted order. A checked member this module does not know fails the build of the request: it is
//! neither passed on nor dropped in silence (RT-INF-08).
//!
//! Not sent: `n` (the check admits only 1, the engine's default) and `max_completion_tokens`
//! (its value is in `max_tokens`); `model` never leaves the check. Always sent: `max_tokens`,
//! from the check's bound, and `stream`.
#![deny(clippy::indexing_slicing)]

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use super::body::Chat;

/// A checked chat holds something no field here takes (a member without one, another type, or a
/// required member absent): the check and this module disagree, the broker's own fault. Says
/// nothing of the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a checked chat does not fit the engine request")]
pub struct Unnamed;

/// The engine's chat-completion request; its serialisation is the body sent. Only
/// [`EngineRequest::from_chat`] makes one: it cannot be read from bytes that skipped the check.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct EngineRequest(Body);

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Body {
    messages: Vec<Message>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<Tool>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_choice: Option<ToolChoice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parallel_tool_calls: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    top_p: Option<f64>,
    #[serde(default)]
    max_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop: Option<Stop>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seed: Option<i64>,
    #[serde(default)]
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_options: Option<StreamOptions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<ResponseFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    presence_penalty: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    frequency_penalty: Option<f64>,
    /// Read, never sent.
    #[serde(skip_serializing)]
    n: Option<u64>,
    /// Read, never sent.
    #[serde(skip_serializing)]
    max_completion_tokens: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Message {
    role: Role,
    /// A `null` counts as absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<Content>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_calls: Option<Vec<ToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    System,
    Developer,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
enum Content {
    Text(String),
    Parts(Vec<Part>),
}

/// By hand: serde's untagged form copies the text, which may be nearly the whole body.
impl<'de> Deserialize<'de> for Content {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::String(text) => Ok(Self::Text(text)),
            parts => Vec::deserialize(parts)
                .map(Self::Parts)
                .map_err(serde::de::Error::custom),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Part {
    #[serde(rename = "type")]
    kind: TextKind,
    text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum TextKind {
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum FunctionKind {
    Function,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ToolCall {
    id: String,
    #[serde(rename = "type")]
    kind: FunctionKind,
    function: Call,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Call {
    name: String,
    arguments: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Tool {
    #[serde(rename = "type")]
    kind: FunctionKind,
    function: Function,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Function {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    /// Opaque, bounded by the check.
    #[serde(skip_serializing_if = "Option::is_none")]
    parameters: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    strict: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
enum ToolChoice {
    Mode(Mode),
    Named(Named),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    None,
    Auto,
    Required,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Named {
    #[serde(rename = "type")]
    kind: FunctionKind,
    function: FunctionName,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FunctionName {
    name: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
enum Stop {
    One(String),
    Any(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StreamOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    include_usage: Option<bool>,
}

/// A struct, not an enum tagged by `type`: serde drops an unknown member beside the tag of a
/// variant with no fields, whatever `deny_unknown_fields` says.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ResponseFormat {
    #[serde(rename = "type")]
    kind: FormatKind,
    /// Opaque, bounded by the check, which admits it with `json_schema` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    json_schema: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum FormatKind {
    Text,
    JsonObject,
    JsonSchema,
}

impl EngineRequest {
    /// The request for a checked `chat`. The messages' text, the tool arguments and the schemas
    /// are moved, not copied.
    ///
    /// # Errors
    /// [`Unnamed`] when the chat does not fit the fields here.
    pub fn from_chat(chat: Chat) -> Result<Self, Unnamed> {
        let named = Body::deserialize(Value::Object(chat.body)).map_err(|_| Unnamed)?;
        Ok(Self(Body {
            max_tokens: chat.max_tokens,
            stream: chat.stream,
            ..named
        }))
    }
}

#[cfg(test)]
#[path = "request_tests.rs"]
mod tests;
