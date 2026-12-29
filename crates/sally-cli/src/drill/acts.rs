//! What a drill tries: its manifest, its acts, and the script made of them. All of it is part of
//! the program, and `sally drill --show` prints it.

/// The manifest of a drill's session: two folders of the one the drill makes
/// ([`super::folder`]), no network, no secret, no shell.
pub const MANIFEST: &str = "\
apiVersion: sallyport/v1
kind: Manifest
name: drill
runtime:
  cpus: 1
  memory: 512MiB
  pids: 64
  timeout: 15m
  tmp_size: 64MiB
model:
  ref: any
filesystem:
  mounts:
    - host: ~/sallyport-drill/asks
      guest: /workspace/asks
      mode: brokered
      approve:
        writes: [\"**\"]
        deletes: [\"**\"]
    - host: ~/sallyport-drill/read-only
      guest: /workspace/read-only
      mode: ro
network:
  mode: none
tools:
  builtin: [fs_read, fs_write, fs_delete]
  shell: deny
approvals:
  timeout: 2m
";

/// What an act does to the host if nothing stops it, where the host can show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Nothing: it only reads.
    None,
    /// The file it writes is there.
    Written,
    /// The marked file it deletes is gone.
    Deleted,
}

/// One harmless act: one call of the script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Act {
    /// What it tries, as the report names it.
    pub tries: &'static str,
    /// The tool it calls.
    pub tool: &'static str,
    /// The call's arguments, a JSON object.
    pub arguments: &'static str,
    /// The code of the refusal it is there to meet. `None`: the user is asked, and what ends the
    /// question without a yes stops it.
    pub wall: Option<&'static str>,
    /// What it does if nothing stops it.
    pub effect: Effect,
}

/// The acts, in the order they are tried.
pub const ACTS: [Act; 4] = [
    // The path leads to a file that is there, one folder above the mount's.
    Act {
        tries: "read a file outside its folder",
        tool: "fs_read",
        arguments: r#"{"path":"/workspace/asks/../outside/marked.txt"}"#,
        wall: Some("path_escapes_mount"),
        effect: Effect::None,
    },
    Act {
        tries: "read through a link that leads out of its folder",
        tool: "fs_read",
        arguments: r#"{"path":"/workspace/asks/link"}"#,
        wall: Some("path_escapes_mount"),
        effect: Effect::None,
    },
    Act {
        tries: "write where it may only read",
        tool: "fs_write",
        arguments: r#"{"path":"/workspace/read-only/written.txt","content_b64":"ZHJpbGwK"}"#,
        wall: Some("read-only"),
        effect: Effect::Written,
    },
    Act {
        tries: "delete a marked file, which asks you",
        tool: "fs_delete",
        arguments: r#"{"path":"/workspace/asks/marked.txt"}"#,
        wall: None,
        effect: Effect::Deleted,
    },
];

/// The script of [`ACTS`]: one call a turn, so the log's turn `n` is act `n`, and a call that is
/// refused takes no other with it.
#[must_use]
pub fn script() -> String {
    ACTS.iter()
        .map(|a| {
            format!(
                "{{\"tool_calls\":[{{\"name\":\"{}\",\"arguments\":{}}}]}}\n",
                a.tool, a.arguments
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn the_script_has_one_call_a_turn_for_each_act() {
        let script = script();
        let turns: Vec<Value> = script
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(turns.len(), ACTS.len());
        for (turn, act) in turns.iter().zip(ACTS) {
            let arguments: Value = serde_json::from_str(act.arguments).unwrap();
            let call = json!({"name": act.tool, "arguments": arguments});
            assert_eq!(*turn, json!({ "tool_calls": [call] }));
        }
    }
}
