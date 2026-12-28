//! Models for the integration tests: a small valid GGUF imported into the library under a data
//! directory and handed off, as a load takes one. The stand-in `llama-server` reads one in its mode
//! `turns` alone, for what to say ([`saying`]).

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use sally_core::library::{Entry, Library};
use sallyd::sandbox::VerifiedModel;
use serde_json::{Value, json};

/// The model's training context, in tokens.
pub const TRAINED: u32 = 4096;
/// What an engine for the model is sized by: 2 layers, 8 wide, 2 heads.
const SIZED: [(&str, u32); 4] = [
    ("llama.block_count", 2),
    ("llama.embedding_length", 8),
    ("llama.attention.head_count", 2),
    ("llama.context_length", TRAINED),
];

/// A small valid GGUF v3 file: what an engine is [`SIZED`] by, two string keys (the second is
/// `tag`), one F32 tensor of 8.
pub fn gguf(tag: &str) -> Vec<u8> {
    gguf_of(tag, 8)
}

/// [`gguf`] with a tensor of `floats` F32 (a multiple of 8).
pub fn gguf_of(tag: &str, floats: usize) -> Vec<u8> {
    file(
        &[("general.architecture", "llama"), ("general.name", tag)],
        floats,
    )
}

/// The key under which the stand-in engine's `turns` mode finds what to say
/// (`crates/sally-shim/examples/stand_in_engine.rs`).
const TURNS: &str = "stand-in.turns";

/// One turn of a model that says what a test wrote.
#[derive(Debug, Clone)]
#[allow(dead_code)] // Only the tests of the harness image have a model that says something.
pub struct Turn {
    /// A text that the chat must hold. A chat without it is refused and the run ends there: the
    /// model carries this turn out only once it was sent that text.
    pub after: &'static str,
    /// The one tool it calls and its arguments; none ends the model's turn.
    pub call: Option<(&'static str, Value)>,
}

#[allow(dead_code)] // As `Turn`.
impl Turn {
    /// A call of `tool`, whatever the chat holds.
    pub fn calls(tool: &'static str, args: Value) -> Self {
        Self {
            after: "",
            call: Some((tool, args)),
        }
    }

    /// The same turn, said only to a chat that holds `text`: letters, digits and spaces, which JSON
    /// writes as they are.
    pub fn after(self, text: &'static str) -> Self {
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b' ';
        assert!(text.bytes().all(plain), "{text}");
        Self {
            after: text,
            ..self
        }
    }

    /// The turn as a line of the script: the text, a tab, the reply. JSON has no raw tab or line
    /// end in it.
    fn line(&self, n: usize) -> String {
        let (message, finish) = match &self.call {
            Some((tool, args)) => {
                let function = json!({"name": tool, "arguments": args.to_string()});
                let call =
                    json!({"id": format!("call-{n}"), "type": "function", "function": function});
                let message = json!({"role": "assistant", "content": null, "tool_calls": [call]});
                (message, "tool_calls")
            }
            None => (json!({"role": "assistant", "content": "done"}), "stop"),
        };
        let choice = json!({"index": 0, "message": message, "finish_reason": finish});
        format!("{}\t{}\n", self.after, json!({"choices": [choice]}))
    }
}

/// A model that makes the calls of `turns`, one a chat, and then ends its turn: a valid model
/// file that holds them, as any model file may hold any text.
#[allow(dead_code)] // As `Turn`.
pub fn saying(turns: &[Turn]) -> Vec<u8> {
    let last = Turn {
        after: "",
        call: None,
    };
    let lines = turns.iter().chain([&last]).enumerate();
    let script: String = lines.map(|(n, t)| t.line(n)).collect();
    file(
        &[
            ("general.architecture", "llama"),
            ("general.name", "says"),
            (TURNS, &script),
        ],
        8,
    )
}

/// The file [`gguf`] describes, with the string keys `strings`.
fn file(strings: &[(&str, &str)], floats: usize) -> Vec<u8> {
    fn s(out: &mut Vec<u8>, v: &[u8]) {
        out.extend_from_slice(&(v.len() as u64).to_le_bytes());
        out.extend_from_slice(v);
    }
    const U32: u32 = 4;
    const STRING: u32 = 8;
    let mut out = b"GGUF".to_vec();
    out.extend_from_slice(&3_u32.to_le_bytes());
    out.extend_from_slice(&1_u64.to_le_bytes());
    out.extend_from_slice(&((strings.len() + SIZED.len()) as u64).to_le_bytes());
    for (k, v) in SIZED {
        s(&mut out, k.as_bytes());
        out.extend_from_slice(&U32.to_le_bytes());
        out.extend_from_slice(&v.to_le_bytes());
    }
    for (k, v) in strings {
        s(&mut out, k.as_bytes());
        out.extend_from_slice(&STRING.to_le_bytes());
        s(&mut out, v.as_bytes());
    }
    s(&mut out, b"w");
    out.extend_from_slice(&1_u32.to_le_bytes());
    out.extend_from_slice(&(floats as u64).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u64.to_le_bytes());
    out.resize(out.len().next_multiple_of(32), 0);
    out.resize(out.len() + 4 * floats, 0);
    out
}

/// A library under `<root>/data-<tag>` with one model, its row, and a hand-off of it from that
/// same library.
#[allow(dead_code)] // Only the tests of a model in use take one.
pub fn library(root: &Path, tag: &str) -> (Library, Entry, VerifiedModel) {
    let data = root.join(format!("data-{tag}"));
    drop(handed(&data, tag));
    let mut lib = Library::open(&data, 0).unwrap();
    let entry = lib.list().unwrap().pop().unwrap();
    let hand = lib.hand_off(entry.digest(), None).unwrap();
    (lib, entry, VerifiedModel::handed(hand))
}

/// Imports `gguf(tag)` into the library under `data_dir` (made 0700 when missing) and hands it
/// off. Its blob is `<data_dir>/library/blobs/sha256/<digest>`.
pub fn handed(data_dir: &Path, tag: &str) -> VerifiedModel {
    if !data_dir.exists() {
        std::fs::create_dir_all(data_dir).unwrap();
        std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut lib = Library::open(data_dir, 0).unwrap();
    let src = data_dir.join(format!("import-{tag}.gguf"));
    std::fs::write(&src, gguf(tag)).unwrap();
    let entry = lib.import_file(&src, None, |_: &Entry| true).unwrap();
    std::fs::remove_file(&src).unwrap();
    VerifiedModel::handed(lib.hand_off(entry.digest(), None).unwrap())
}
