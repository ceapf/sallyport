//! What an inference engine answers a chat with (ARCHITECTURE §4.4), read as hostile input
//! (RT-INF-08): one whole reply, or the events of a stream. The bounds of [`WHOLE`] and [`EVENT`]
//! hold on the raw bytes before anything is built ([`json::read_within`]). Only the members named
//! here are read, down to the leaves, and what the harness is sent is written from them; every
//! other member is skipped under the same strict rules and never logged or passed on. A model's
//! `reasoning_content` is read and only its bytes are counted ([`LeftOut`]). `object` and `model`
//! are the broker's own. A `null` member counts as absent.
//!
//! Two things can be wrong with an answer ([`Fault`]). It is malformed: the engine is broken or
//! hostile. Or it holds a tool call no client could send back, since [`super::body::check`] would
//! refuse it: those values come from the model's text, so they fail that chat alone.
#![deny(clippy::indexing_slicing)]

use std::collections::HashSet;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value, json};

use super::body::{LeftOut, MAX_DEPTH, MAX_TOOLS, is_function_name, is_name};
use super::server::MAX_RESPONSE;
use crate::rpc::json::{self, Bounds, Skip, StrictRead};

/// Most bytes in one event of a stream.
pub const MAX_EVENT: usize = 1024 * 1024;

/// Most nodes in a whole reply or an event, counted on the raw bytes ([`json::count`]). Not a
/// chat body's number: what is not named here is skipped, and builds no tree.
pub const MAX_REPLY_NODES: usize = 65_536;

/// Most objects in a whole reply or an event, counted likewise.
pub const MAX_REPLY_OBJECTS: usize = 8_192;

/// The bounds of a whole reply.
pub const WHOLE: Bounds = Bounds {
    bytes: MAX_RESPONSE,
    depth: MAX_DEPTH,
    nodes: MAX_REPLY_NODES,
    objects: MAX_REPLY_OBJECTS,
};

/// The bounds of one event of a stream.
pub const EVENT: Bounds = Bounds {
    bytes: MAX_EVENT,
    ..WHOLE
};

/// Why an answer is not passed on. Says nothing of its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// Past a bound, not JSON, a repeated key, or a named member of another shape.
    #[error("malformed engine reply")]
    Malformed,
    /// A tool call whose id or name, or whose number, the request check refuses.
    #[error("a tool call the harness could not send back")]
    BadToolCall,
}

/// An object read member by member. Every field is optional; what is required is checked after.
trait Members: Default {
    /// Reads the value of `key` when it is a member of this object; `false` leaves it unread.
    fn member<'de, A: MapAccess<'de>>(&mut self, key: &str, map: &mut A) -> Result<bool, A::Error>;

    /// Told how many members the object had, named or not.
    fn counted(&mut self, _members: usize) {}
}

/// The one visitor of every [`Members`] object: a repeated key is refused whether it is named or
/// not, and what is not named is read as [`Skip`].
struct MembersVisitor<T>(PhantomData<T>);

impl<'de, T: Members> Visitor<'de> for MembersVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object without repeated keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<T, A::Error> {
        let mut out = T::default();
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if keys.contains(&key) {
                return Err(de::Error::custom("repeated key"));
            }
            if !out.member(&key, &mut map)? {
                let Skip = map.next_value()?;
            }
            keys.insert(key);
        }
        out.counted(keys.len());
        Ok(out)
    }
}

/// `Deserialize` for a [`Members`] type, by [`MembersVisitor`]: anything but an object is refused.
macro_rules! read_by_members {
    ($($t:ident),*) => {$(
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                d.deserialize_map(MembersVisitor(PhantomData))
            }
        }
    )*};
}

read_by_members!(Answer, Choice, Message, Call, Function, Usage, Opaque);

/// A whole reply, or one event.
#[derive(Debug, Default)]
struct Answer {
    id: Option<String>,
    created: Option<u64>,
    choices: Option<Vec<Choice>>,
    usage: Option<Usage>,
    error: Option<Opaque>,
    members: usize,
}

impl StrictRead for Answer {}

impl Members for Answer {
    fn member<'de, A: MapAccess<'de>>(&mut self, key: &str, map: &mut A) -> Result<bool, A::Error> {
        match key {
            "id" => self.id = map.next_value()?,
            "created" => self.created = map.next_value()?,
            "choices" => self.choices = map.next_value()?,
            "usage" => self.usage = map.next_value()?,
            "error" => self.error = map.next_value()?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn counted(&mut self, members: usize) {
        self.members = members;
    }
}

/// An object whose contents are skipped.
#[derive(Debug, Default)]
struct Opaque;

impl Members for Opaque {
    fn member<'de, A: MapAccess<'de>>(&mut self, _: &str, _: &mut A) -> Result<bool, A::Error> {
        Ok(false)
    }
}

/// `message` belongs to a whole reply, `delta` to an event.
#[derive(Debug, Default)]
struct Choice {
    index: Option<u64>,
    message: Option<Message>,
    delta: Option<Message>,
    finish_reason: Option<String>,
}

impl Members for Choice {
    fn member<'de, A: MapAccess<'de>>(&mut self, key: &str, map: &mut A) -> Result<bool, A::Error> {
        match key {
            "index" => self.index = map.next_value()?,
            "message" => self.message = map.next_value()?,
            "delta" => self.delta = map.next_value()?,
            "finish_reason" => self.finish_reason = map.next_value()?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// A model's `reasoning_content` is counted and not passed on: the request check would refuse a
/// message that carries it back.
// TODO(#466): pass it on, with the request check taking it back.
#[derive(Debug, Default)]
struct Message {
    role: Option<String>,
    content: Option<String>,
    tool_calls: Option<Vec<Call>>,
    /// Bytes of the reasoning.
    reasoning: usize,
}

impl Members for Message {
    fn member<'de, A: MapAccess<'de>>(&mut self, key: &str, map: &mut A) -> Result<bool, A::Error> {
        match key {
            "role" => self.role = map.next_value()?,
            "content" => self.content = map.next_value()?,
            "tool_calls" => self.tool_calls = map.next_value()?,
            "reasoning_content" => {
                let text: Option<String> = map.next_value()?;
                self.reasoning = text.map_or(0, |t| t.len());
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

#[derive(Debug, Default)]
struct Call {
    index: Option<u64>,
    id: Option<String>,
    kind: Option<String>,
    function: Option<Function>,
}

impl Members for Call {
    fn member<'de, A: MapAccess<'de>>(&mut self, key: &str, map: &mut A) -> Result<bool, A::Error> {
        match key {
            "index" => self.index = map.next_value()?,
            "id" => self.id = map.next_value()?,
            "type" => self.kind = map.next_value()?,
            "function" => self.function = map.next_value()?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

#[derive(Debug, Default)]
struct Function {
    name: Option<String>,
    arguments: Option<String>,
}

impl Members for Function {
    fn member<'de, A: MapAccess<'de>>(&mut self, key: &str, map: &mut A) -> Result<bool, A::Error> {
        match key {
            "name" => self.name = map.next_value()?,
            "arguments" => self.arguments = map.next_value()?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

#[derive(Debug, Default)]
struct Usage {
    prompt: Option<u64>,
    completion: Option<u64>,
    total: Option<u64>,
}

impl Members for Usage {
    fn member<'de, A: MapAccess<'de>>(&mut self, key: &str, map: &mut A) -> Result<bool, A::Error> {
        match key {
            "prompt_tokens" => self.prompt = map.next_value()?,
            "completion_tokens" => self.completion = map.next_value()?,
            "total_tokens" => self.total = map.next_value()?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// The whole reply `bytes` as the harness is sent it, naming `model`; what it had of reasoning is
/// added to `left_out`.
///
/// # Errors
/// [`Fault`].
pub fn whole(bytes: &[u8], model: &str, left_out: &LeftOut) -> Result<Value, Fault> {
    let mut answer = read(bytes, WHOLE)?;
    if answer.error.is_some() {
        return Err(Fault::Malformed);
    }
    let choice = answer.choice()?.ok_or(Fault::Malformed)?;
    let finish = choice.finish()?.ok_or(Fault::Malformed)?;
    let (Some(mut message), None) = (choice.message, choice.delta) else {
        return Err(Fault::Malformed);
    };
    left_out.add(message.reasoning);
    let mut out = message.text()?;
    // Always there, whatever the engine said.
    out.insert("role".into(), "assistant".into());
    let calls = message.tool_calls.unwrap_or_default();
    if calls.len() > MAX_TOOLS {
        return Err(Fault::BadToolCall);
    }
    if !calls.is_empty() {
        let calls = calls.into_iter().map(Call::complete);
        out.insert("tool_calls".into(), calls.collect::<Result<_, _>>()?);
    }
    let choice = object([
        ("index", 0.into()),
        ("message", out.into()),
        ("finish_reason", finish.into()),
    ]);
    answer.written("chat.completion", model, vec![choice].into())
}

/// An object of `members`, which are moved into it: `json!` copies what it is given, and a
/// reply's text can be as long as the whole reply.
fn object<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::Object(
        members
            .map(|(k, v)| (k.to_owned(), v))
            .into_iter()
            .collect(),
    )
}

/// What one event of a stream was.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// A chunk for the harness.
    Chunk(Value),
    /// Nothing the harness is sent: only members that are not named, or reasoning.
    Nothing,
    /// The engine gave up on this chat, as with a status other than 200.
    Error,
}

/// The events of one stream, read in order.
#[derive(Debug)]
pub struct Chunks {
    model: String,
    /// The tool calls begun.
    calls: usize,
    finished: bool,
    left_out: LeftOut,
}

impl Chunks {
    /// These chunks, which add the reasoning they leave out to `left_out`.
    #[must_use]
    pub fn counting(self, left_out: LeftOut) -> Self {
        Self { left_out, ..self }
    }

    /// No event read yet; the chunks name `model`.
    #[must_use]
    pub fn begin(model: String) -> Self {
        Self {
            model,
            calls: 0,
            finished: false,
            left_out: LeftOut::default(),
        }
    }

    /// Whether a chunk gave the stream's finish reason: an end before that is no complete answer.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.finished
    }

    /// The next event, whose data is `data`.
    ///
    /// # Errors
    /// [`Fault`]; the stream is then over.
    pub fn read(&mut self, data: &[u8]) -> Result<Event, Fault> {
        let mut answer = read(data, EVENT)?;
        if answer.error.is_some() {
            return if answer.members == 1 {
                Ok(Event::Error)
            } else {
                Err(Fault::Malformed)
            };
        }
        let usage = answer.usage.as_ref().is_some_and(|u| !u.is_empty());
        let choice = match answer.choice()? {
            None => None,
            Some(choice) => self.choice(choice)?,
        };
        if choice.is_none() && !usage {
            return Ok(Event::Nothing);
        }
        let choices = Value::from_iter(choice);
        let chunk = answer.written("chat.completion.chunk", &self.model, choices)?;
        Ok(Event::Chunk(chunk))
    }

    /// A chunk's choice as it is sent; `None` when nothing that is sent is in it.
    fn choice(&mut self, choice: Choice) -> Result<Option<Value>, Fault> {
        if self.finished {
            return Err(Fault::Malformed);
        }
        let finish = choice.finish()?;
        let (Some(mut delta), None) = (choice.delta, choice.message) else {
            return Err(Fault::Malformed);
        };
        self.left_out.add(delta.reasoning);
        let mut out = delta.text()?;
        let calls = delta.tool_calls.unwrap_or_default();
        // Each is written out many times larger than an engine can write it.
        if calls.len() > MAX_TOOLS {
            return Err(Fault::BadToolCall);
        }
        let calls = calls
            .into_iter()
            .map(|c| self.call(c))
            .collect::<Result<Vec<Value>, Fault>>()?;
        if !calls.is_empty() {
            out.insert("tool_calls".into(), calls.into());
        }
        self.finished = finish.is_some();
        if out.is_empty() && finish.is_none() {
            return Ok(None);
        }
        Ok(Some(
            json!({"index": 0, "delta": out, "finish_reason": finish}),
        ))
    }

    /// One tool call's delta. The first of a call carries its id, its name and `arguments`, so
    /// that what a client puts together is complete; a later one only more of the arguments.
    fn call(&mut self, call: Call) -> Result<Value, Fault> {
        let index = call.index.and_then(|i| usize::try_from(i).ok());
        let index = index.ok_or(Fault::Malformed)?;
        if index > self.calls {
            return Err(Fault::Malformed);
        }
        if index == self.calls {
            if index >= MAX_TOOLS {
                return Err(Fault::BadToolCall);
            }
            self.calls = self.calls.saturating_add(1);
            let mut out = call.opening()?;
            out.insert("index".into(), index.into());
            return Ok(out.into());
        }
        call.of_a_function()?;
        let function = call.function.unwrap_or_default();
        let given = |s: Option<String>| s.is_some_and(|s| !s.is_empty());
        if given(call.id) || given(function.name) {
            // A client would join it to the first.
            return Err(Fault::BadToolCall);
        }
        let arguments = function.arguments.unwrap_or_default();
        Ok(json!({"index": index, "function": {"arguments": arguments}}))
    }
}

fn read(bytes: &[u8], bounds: Bounds) -> Result<Answer, Fault> {
    json::read_within(bytes, bounds).map_err(|_| Fault::Malformed)
}

impl Answer {
    /// Takes the one choice; `None` for an empty list. No list, or a second choice, is refused:
    /// a chat asks for one.
    fn choice(&mut self) -> Result<Option<Choice>, Fault> {
        let mut choices = self.choices.take().ok_or(Fault::Malformed)?;
        let first = choices.pop();
        if !choices.is_empty() || first.as_ref().is_some_and(|c| c.index.unwrap_or(0) != 0) {
            return Err(Fault::Malformed);
        }
        Ok(first)
    }

    /// This answer as sent: `object`, `model` and `choices` are the caller's.
    fn written(self, object: &str, model: &str, choices: Value) -> Result<Value, Fault> {
        let mut out = Map::new();
        if let Some(id) = self.id {
            if !is_name(&id) {
                return Err(Fault::Malformed);
            }
            out.insert("id".into(), id.into());
        }
        out.insert("object".into(), object.into());
        if let Some(t) = self.created {
            out.insert("created".into(), t.into());
        }
        out.insert("model".into(), model.into());
        out.insert("choices".into(), choices);
        if let Some(u) = self.usage.filter(|u| !u.is_empty()) {
            out.insert("usage".into(), u.written());
        }
        Ok(out.into())
    }
}

impl Usage {
    fn members(&self) -> [(&'static str, Option<u64>); 3] {
        [
            ("prompt_tokens", self.prompt),
            ("completion_tokens", self.completion),
            ("total_tokens", self.total),
        ]
    }

    fn is_empty(&self) -> bool {
        self.members().iter().all(|(_, n)| n.is_none())
    }

    fn written(&self) -> Value {
        let given = self.members().into_iter();
        let given = given.filter_map(|(k, n)| n.map(|n| (k.to_owned(), Value::from(n))));
        Value::Object(given.collect())
    }
}

impl Choice {
    /// The finish reason, from a closed list.
    fn finish(&self) -> Result<Option<&'static str>, Fault> {
        match self.finish_reason.as_deref() {
            None => Ok(None),
            Some("stop") => Ok(Some("stop")),
            Some("length") => Ok(Some("length")),
            Some("tool_calls") => Ok(Some("tool_calls")),
            Some(_) => Err(Fault::Malformed),
        }
    }
}

impl Message {
    /// Takes the role, which can only be `assistant`, and the content, each if given.
    fn text(&mut self) -> Result<Map<String, Value>, Fault> {
        let mut out = Map::new();
        match self.role.as_deref() {
            None => {}
            Some(role @ "assistant") => {
                out.insert("role".into(), role.into());
            }
            Some(_) => return Err(Fault::Malformed),
        }
        if let Some(content) = self.content.take() {
            out.insert("content".into(), content.into());
        }
        Ok(out)
    }
}

impl Call {
    fn of_a_function(&self) -> Result<(), Fault> {
        match self.kind.as_deref() {
            None | Some("function") => Ok(()),
            Some(_) => Err(Fault::Malformed),
        }
    }

    /// A call of a whole reply.
    fn complete(self) -> Result<Value, Fault> {
        let given = self
            .function
            .as_ref()
            .is_some_and(|f| f.arguments.is_some());
        if !given {
            return Err(Fault::Malformed);
        }
        self.opening().map(Value::Object)
    }

    /// The call with its id and its name, which must be what the request check takes back.
    fn opening(self) -> Result<Map<String, Value>, Fault> {
        self.of_a_function()?;
        let id = self.id.unwrap_or_default();
        let Function { name, arguments } = self.function.unwrap_or_default();
        let name = name.unwrap_or_default();
        if !is_name(&id) || !is_function_name(&name) {
            return Err(Fault::BadToolCall);
        }
        let mut out = Map::new();
        out.insert("id".into(), id.into());
        out.insert("type".into(), "function".into());
        let arguments = arguments.unwrap_or_default();
        let function = object([("name", name.into()), ("arguments", arguments.into())]);
        out.insert("function".into(), function);
        Ok(out)
    }
}

#[cfg(test)]
#[path = "engine_reply_tests.rs"]
mod tests;
