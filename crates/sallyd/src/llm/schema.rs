//! Bounds on the opaque JSON schemas of a chat (ARCHITECTURE §4.4): a tool's `parameters` and
//! `response_format.json_schema`. Their contents are not checked against any schema language (no
//! limit on the numbers inside them either), but an engine compiles them, so each is bounded in
//! size, depth and count of values, and all of one chat together in size (RT-INF-03). The size is
//! that of our own compact serialisation, the form a backend sends its engine; it is counted,
//! never kept.
#![deny(clippy::indexing_slicing)]

use std::io;

use serde_json::Value;

use super::body::Reason;

/// How much schema a chat may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaLimits {
    /// Bytes of one schema, serialised.
    pub bytes: usize,
    /// Levels of one schema; the schema's own object is level 1.
    pub levels: usize,
    /// Values in one schema, its own object and every nested value included.
    pub nodes: usize,
    /// Bytes of all of one chat's schemas together, serialised.
    pub total: usize,
}

impl Default for SchemaLimits {
    fn default() -> Self {
        Self {
            bytes: 65_536,
            levels: 16,
            nodes: 4_096,
            total: 262_144,
        }
    }
}

/// The schemas of one chat, taken one after another.
#[derive(Debug)]
pub(super) struct Schemas {
    limits: SchemaLimits,
    /// Bytes of those taken so far.
    taken: usize,
}

impl Schemas {
    /// None taken yet.
    pub(super) fn within(limits: SchemaLimits) -> Self {
        Self { limits, taken: 0 }
    }

    /// Takes `schema` into account, or says which bound it passes.
    pub(super) fn take(&mut self, schema: &Value) -> Result<(), Reason> {
        let mut nodes = 0;
        walk(schema, self.limits.levels, &mut nodes, self.limits.nodes)?;
        let bytes = serialised(schema, self.limits.bytes).ok_or(Reason::TooLarge)?;
        let taken = self.taken.saturating_add(bytes);
        if taken > self.limits.total {
            return Err(Reason::TooLarge);
        }
        self.taken = taken;
        Ok(())
    }
}

/// Counts `v` and what it holds into `nodes`, up to `max`; `levels` are the containers that may
/// still nest here. The body's own depth limit bounds the recursion
/// ([`super::body::MAX_DEPTH`]).
fn walk(v: &Value, levels: usize, nodes: &mut usize, max: usize) -> Result<(), Reason> {
    *nodes = nodes.saturating_add(1);
    if *nodes > max {
        return Err(Reason::TooMany);
    }
    let below = || levels.checked_sub(1).ok_or(Reason::TooDeep);
    match v {
        Value::Array(a) => {
            let left = below()?;
            a.iter().try_for_each(|v| walk(v, left, nodes, max))
        }
        Value::Object(o) => {
            let left = below()?;
            o.values().try_for_each(|v| walk(v, left, nodes, max))
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
    }
}

/// The bytes of `v` serialised, or `None` past `max`: a `Value` always serialises, so the only
/// error is [`Count`]'s.
fn serialised(v: &Value, max: usize) -> Option<usize> {
    let mut count = Count { bytes: 0, max };
    serde_json::to_writer(&mut count, v).ok()?;
    Some(count.bytes)
}

/// Counts what is written to it, keeps none of it, and fails once over `max`, so an oversize
/// schema is not serialised to its end.
struct Count {
    bytes: usize,
    max: usize,
}

impl io::Write for Count {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        if self.bytes > self.max {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
