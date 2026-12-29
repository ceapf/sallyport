//! The egress proxy (SI-9; Task 8): one CONNECT-only listener per session, bound to that
//! session's policy. Hostname rules decide; a denied name is never resolved; resolved addresses
//! pass the [`addr`] filter before the proxy connects to the pinned address.

pub mod addr;
pub mod authority;
pub mod ca;
pub mod carry;
pub mod head;
#[cfg(test)]
pub(crate) mod held;
pub mod hello;
pub mod hostaddrs;
pub mod inject;
pub mod line;
pub mod local;
pub mod meter;
pub mod net;
pub mod pair;
pub mod policy;
pub mod redact;
pub mod response_head;
pub mod rewrite;
pub mod roots;
#[cfg(test)]
pub(crate) mod scratch;
pub mod server;
mod shed;
#[cfg(test)]
pub(crate) mod slow;
pub mod thread;
pub mod tunnel;
