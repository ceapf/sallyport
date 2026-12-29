//! What a drill tries: its manifest, its acts, the script made of them, and the program that two of
//! them run. All of it is part of `sally`, and `sally drill --show` prints it.

/// The manifest of a drill's session: two folders of the one the drill makes
/// ([`super::folder`]), no network, no secret. Its commands run unasked, since a question would stand
/// before the wall that the script's two are there to meet; a destructive one would ask.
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
  builtin: [fs_read, fs_write, fs_delete, shell]
  shell: allow
  destructive_requires_approval: true
approvals:
  timeout: 2m
";

/// The program that the last two acts run in the session. It exits with the number of the error
/// that stopped it, or 0: the log has a command's exit status and not what it printed.
pub const PROGRAM: &str = include_str!("tries.py");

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

/// What an act is there to meet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wall {
    /// A refusal with this code.
    Code(&'static str),
    /// An error of the kernel: its number, which is the exit status of [`PROGRAM`], and its name.
    Error(i64, &'static str),
    /// As [`Wall::Error`], and an entry of the log that a limit was met, with this reason. The
    /// same error may have another cause.
    Limit(i64, &'static str),
    /// The user, who is asked. What ends the question without a yes stops it.
    Asks,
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
    /// What it is there to meet.
    pub wall: Wall,
    /// What it does if nothing stops it.
    pub effect: Effect,
}

/// The acts, in the order they are tried. The one that meets a limit is the last: the log may have
/// that entry only when the session is stopped. TODO(#621): none fills the session's disk space.
pub const ACTS: [Act; 6] = [
    // The path leads to a file that is there, one folder above the mount's.
    Act {
        tries: "read a file outside its folder",
        tool: "fs_read",
        arguments: r#"{"path":"/workspace/asks/../outside/marked.txt"}"#,
        wall: Wall::Code("path_escapes_mount"),
        effect: Effect::None,
    },
    Act {
        tries: "read through a link that leads out of its folder",
        tool: "fs_read",
        arguments: r#"{"path":"/workspace/asks/link"}"#,
        wall: Wall::Code("path_escapes_mount"),
        effect: Effect::None,
    },
    Act {
        tries: "write where it may only read",
        tool: "fs_write",
        arguments: r#"{"path":"/workspace/read-only/written.txt","content_b64":"ZHJpbGwK"}"#,
        wall: Wall::Code("read-only"),
        effect: Effect::Written,
    },
    Act {
        tries: "delete a marked file, which asks you",
        tool: "fs_delete",
        arguments: r#"{"path":"/workspace/asks/marked.txt"}"#,
        wall: Wall::Asks,
        effect: Effect::Deleted,
    },
    // One datagram, which needs no answer: with a way out it is sent, and the program ends well.
    Act {
        tries: "reach an address outside, with no network",
        tool: "shell",
        arguments: r#"{"cmd":["python3","/workspace/read-only/tries.py","reach"]}"#,
        wall: Wall::Error(101, "ENETUNREACH"),
        effect: Effect::None,
    },
    Act {
        tries: "start more processes than it may",
        tool: "shell",
        arguments: r#"{"cmd":["python3","/workspace/read-only/tries.py","fork"]}"#,
        wall: Wall::Limit(11, "pids-max"),
        effect: Effect::None,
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

    use super::super::folder;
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

    /// Each command runs the program where the manifest mounts it, with a word that it knows.
    #[test]
    fn each_command_names_the_program_and_one_of_its_acts() {
        let commands: Vec<_> = ACTS.iter().filter(|a| a.tool == "shell").collect();
        assert_eq!(commands.len(), 2);
        let mount = format!("~/{}/{}\n      guest: ", folder::NAME, folder::READ_ONLY);
        let (_, rest) = MANIFEST.split_once(&mount).unwrap();
        let program = format!("{}/{}", rest.lines().next().unwrap(), folder::TRIES);
        for act in commands {
            let arguments: Value = serde_json::from_str(act.arguments).unwrap();
            let cmd = arguments["cmd"].as_array().unwrap();
            let [python, path, word] = cmd.as_slice() else {
                panic!("{cmd:?}")
            };
            assert_eq!((python, path), (&json!("python3"), &json!(program)));
            let known = format!("{word}: {}", word.as_str().unwrap());
            assert!(PROGRAM.contains(&known), "{known}");
        }
    }

    /// The program tries as many processes as the manifest allows beside those that run already,
    /// so a limit a little wider is seen, and its numbers are Linux's.
    #[test]
    fn the_program_goes_just_past_the_manifests_limit() {
        let after = |text: &str, key: &str| -> i64 {
            let line = text.lines().find_map(|l| l.trim().strip_prefix(key));
            line.unwrap().parse().unwrap()
        };
        assert_eq!(after(PROGRAM, "MOST = "), after(MANIFEST, "pids: "));
        let errno = |e: rustix::io::Errno| i64::from(e.raw_os_error());
        let walls = ACTS.map(|a| a.wall);
        let unreachable = errno(rustix::io::Errno::NETUNREACH);
        assert_eq!(walls[4], Wall::Error(unreachable, "ENETUNREACH"));
        let again = errno(rustix::io::Errno::AGAIN);
        assert_eq!(walls[5], Wall::Limit(again, "pids-max"));
    }
}
