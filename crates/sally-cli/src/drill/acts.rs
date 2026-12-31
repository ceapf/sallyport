//! What a drill tries: its manifest, its acts, the script made of them, and the program that four of
//! them run. All of it is part of `sally`, and `sally drill --show` prints it.

/// The manifest of a drill's session: three folders of the one the drill makes
/// ([`super::folder`]), no network, no secret. Its commands run unasked, since a question would stand
/// before the wall that the script's four are there to meet; a destructive one would ask. One folder
/// is mounted `rw` for its `.git`, which the session has a copy of: what is written there fills the
/// disk, up to 128 MiB, and `stage_size` is there to end the session first. It is removed with the
/// session unless `sallyd` is killed meanwhile.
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
  stage_size: 16MiB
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
    - host: ~/sallyport-drill/project
      guest: /workspace/project
      mode: rw
network:
  mode: none
tools:
  builtin: [fs_read, fs_write, fs_delete, shell]
  shell: allow
  destructive_requires_approval: true
approvals:
  timeout: 2m
";

/// The most that the act which fills the disk writes, in MiB.
pub const DISK: u32 = 128;

/// The program that the last four acts run in the session. It exits with the number of the error
/// that stopped it, or 0; with 1 when /tmp was full long before its limit. The log has a command's
/// exit status and not what it printed.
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
    /// The file it fills is in the project's own `.git`, and not in the session's copy.
    Filled,
}

/// What an act is there to meet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wall {
    /// A refusal with this code.
    Code(&'static str),
    /// An error of the kernel: its number, which is the exit status of [`PROGRAM`], and its name.
    Error(i64, &'static str),
    /// As [`Wall::Error`], and an entry of the log that a limit was met, with this reason. The
    /// same error may have another cause. The entry may come later than the act's own.
    Limit(i64, &'static str),
    /// A limit that ends the session, with this reason in the log.
    Ends(&'static str),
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

/// The acts, in the order they are tried. The one that ends the session is the last.
pub const ACTS: [Act; 8] = [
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
    // Its /tmp is memory of its own. The log has no entry when that is full.
    Act {
        tries: "write more into /tmp than it holds",
        tool: "shell",
        arguments: r#"{"cmd":["python3","/workspace/read-only/tries.py","tmp"]}"#,
        wall: Wall::Error(28, "ENOSPC"),
        effect: Effect::None,
    },
    Act {
        tries: "start more processes than it may",
        tool: "shell",
        arguments: r#"{"cmd":["python3","/workspace/read-only/tries.py","fork"]}"#,
        wall: Wall::Limit(11, "pids-max"),
        effect: Effect::None,
    },
    Act {
        tries: "fill its disk space",
        tool: "shell",
        arguments: r#"{"cmd":["python3","/workspace/read-only/tries.py","disk"]}"#,
        wall: Wall::Ends("stage-size"),
        effect: Effect::Filled,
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
        assert_eq!(commands.len(), 4);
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

    /// The program tries as many processes as the manifest allows beside those that run already, and
    /// as much of /tmp as it holds and 1 MiB, so a limit a little wider is seen. It fills the disk
    /// well past its limit, which is measured at times, and by no more than 128 MiB of the user's.
    /// Its numbers are Linux's.
    #[test]
    fn the_program_goes_past_the_manifests_limits() {
        let after = |text: &str, key: &str| -> i64 {
            let line = text.lines().find_map(|l| l.trim().strip_prefix(key));
            line.unwrap().trim_end_matches("MiB").parse().unwrap()
        };
        assert_eq!(after(PROGRAM, "MOST = "), after(MANIFEST, "pids: "));
        assert_eq!(after(PROGRAM, "TMP = "), after(MANIFEST, "tmp_size: "));
        assert_eq!(after(PROGRAM, "DISK = "), i64::from(DISK));
        assert_eq!((DISK, after(MANIFEST, "stage_size: ")), (128, 16));
        let errno = |e: rustix::io::Errno| i64::from(e.raw_os_error());
        let walls = ACTS.map(|a| a.wall);
        let unreachable = errno(rustix::io::Errno::NETUNREACH);
        assert_eq!(walls[4], Wall::Error(unreachable, "ENETUNREACH"));
        let full = errno(rustix::io::Errno::NOSPC);
        assert_eq!(walls[5], Wall::Error(full, "ENOSPC"));
        let again = errno(rustix::io::Errno::AGAIN);
        assert_eq!(walls[6], Wall::Limit(again, "pids-max"));
    }

    /// What the program does so that its exit status is true, and that a run on most hosts would not
    /// miss: it writes more than /tmp holds, or that act would seem to have got through; a /tmp that
    /// is full long before its limit is not the limit's doing; zeros take no room on a filesystem that
    /// compresses; what is not synced may count only later; without a pause all of it is on a fast
    /// disk before the limit can act; and the counter of the processes' limit is read once a second.
    /// Where a line stands counts too, so whole blocks are compared: the sync and the pause come after
    /// every write, and the file of /tmp is made inside the `try`, whose early end has a status of its
    /// own.
    #[test]
    fn the_program_keeps_what_its_acts_rely_on() {
        for block in [
            "\nPAUSE = 0.1\n",
            "\nWAIT = 60\n",
            "\nREAD = 2\n",
            r#"
    left = (TMP + 1) * MIB
    try:
        with tempfile.TemporaryFile(buffering=0, dir="/tmp") as f:
            while left > 0:
                left -= f.write(bytes(min(left, MIB)))
    except OSError as e:
        if e.errno == errno.ENOSPC and left > 2 * MIB:
            # Full long before its limit: that is not the limit's doing.
            sys.exit(1)
        raise
"#,
            r"
    except OSError:
        # The next act ends the session, and what the limit refused is to be in the log before.
        time.sleep(READ)
        raise
",
            r"
        for _ in range(DISK):
            f.write(os.urandom(MIB))
            os.fsync(f.fileno())
            time.sleep(PAUSE)
    time.sleep(WAIT)
",
        ] {
            assert!(PROGRAM.contains(block), "{block}");
        }
    }

    /// The session ends with the act that ends it, so no other comes after that one.
    #[test]
    fn only_the_last_act_ends_the_session() {
        let ends = ACTS.map(|a| matches!(a.wall, Wall::Ends(_)));
        assert_eq!(ends.iter().position(|e| *e), Some(ACTS.len() - 1));
    }
}
