//! `config.toml`: strict parsing and the pinned OCI runtime (AMENDMENTS-02 B5).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sally_core::config::{
    Config, ConfigError, MAX_CONFIG_BYTES, MAX_RECORDING_KEY_BYTES, Owner, ReadConfigError,
    RuntimeKind, check_binary, check_runtime_binary, check_trusted_binary, default_runtime_path,
    parse_config, read_config, with_recording_key,
};
use sally_core::manifest::ByteSize;

/// A scratch dir under the target dir (not /tmp: its ancestors must pass the runtime checks and
/// the trusted-file reader's), by its real path, 0700 whatever the umask; restored to 0700 and
/// removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let base = std::fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let d = base.join(format!("sally-config-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(d)
    }

    /// Writes a config file at 0600, whatever the umask.
    fn put(&self, path: &Path, text: &str) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn dir(&self, rel: &str, mode: u32) -> PathBuf {
        let d = self.0.join(rel);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
        d
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Undo any 0777 dirs first so nothing world-writable is left behind.
        for e in walk(&self.0) {
            let _ = std::fs::set_permissions(&e, std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = vec![d.to_path_buf()];
    if let Ok(rd) = std::fs::read_dir(d) {
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                out.extend(walk(&e.path()));
            }
        }
    }
    out
}

fn exe(path: &Path, mode: u32) {
    std::fs::write(path, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn empty_config_uses_the_pinned_runtime_default() {
    let c = parse_config("").unwrap();
    assert_eq!(c, Config::default());
    assert_eq!(c.sandbox.runtime, RuntimeKind::Crun);
    assert_eq!(c.sandbox.runtime_path, None);
    assert_eq!(
        default_runtime_path(Path::new("/home/u/.local/share")),
        PathBuf::from("/home/u/.local/share/sallyport/bin/crun")
    );
}

#[test]
fn runtime_path_parses_and_runsc_is_refused_in_v1() {
    let c = parse_config("[sandbox]\nruntime = \"crun\"\nruntime_path = \"/opt/crun\"\n").unwrap();
    assert_eq!(c.sandbox.runtime_path, Some(PathBuf::from("/opt/crun")));
    let e = parse_config("[sandbox]\nruntime = \"runsc\"\n").unwrap_err();
    assert!(
        matches!(
            e,
            ConfigError::Invalid {
                field: "sandbox.runtime",
                ..
            }
        ),
        "{e}"
    );
}

#[test]
fn unknown_keys_and_bad_values_are_refused_with_the_field_named() {
    for (text, field) in [
        ("[sandbox]\nruntime_pth = \"/x\"\n", "runtime_pth"),
        ("[sandbx]\n", "sandbx"),
        ("[sandbox]\nruntime = \"runc\"\n", "runc"),
        (
            "[sandbox]\nruntime_path = \"relative/crun\"\n",
            "sandbox.runtime_path",
        ),
        (
            "[sandbox]\npodman_path = \"podman\"\n",
            "sandbox.podman_path",
        ),
    ] {
        let e = parse_config(text).unwrap_err().to_string();
        assert!(e.contains(field), "{text:?}: {e}");
    }
}

/// A text in the form of a recording key (not one that a library would take).
const KEY: &str = "age1pq1qpzry9x8gf2tvdw0";

/// The key is read as it stands, and nothing else in its form is taken: another kind of key, a
/// private one, a sign that could end the string or start another line.
#[test]
fn a_recording_key_is_read_and_its_form_is_checked() {
    let with = |key: &str| parse_config(&format!("[recording]\npublic_key = \"{key}\"\n"));
    assert_eq!(parse_config("").unwrap().recording.public_key, None);
    assert_eq!(
        with(KEY).unwrap().recording.public_key.as_deref(),
        Some(KEY)
    );
    for bad in [
        "",
        "age1pq1",
        "age1qpzry9x8gf2tvdw0",
        "AGE1PQ1QPZRY9X8GF2TVDW0",
        "AGE-SECRET-KEY-PQ-1QPZRY9X8GF2TVDW0",
        "age1pq1qpzry9x8gf2tvdw0 ",
        "age1pq1qpzry9x8gf2tvdw0\\n",
        "age1pq1qpzry9x8gf2tvdw0\\\"",
        "age1pq1qpzry9x8gf2tvdw0é",
    ] {
        let e = with(bad).unwrap_err().to_string();
        assert_eq!(e, "recording.public_key: is not a recording key", "{bad}");
    }
    let long = |n: usize| format!("age1pq1{}", "q".repeat(n - 7));
    assert!(with(&long(MAX_RECORDING_KEY_BYTES)).is_ok());
    assert!(with(&long(MAX_RECORDING_KEY_BYTES + 1)).is_err());
    let e = parse_config("[recording]\nprivate_key = \"x\"\n").unwrap_err();
    assert!(e.to_string().contains("private_key"), "{e}");
}

/// The key goes in after the text that is there, which stays as it was, comments too; what the
/// file set before is still set.
#[test]
fn a_recording_key_is_added_after_the_text_that_is_there() {
    let table = format!("[recording]\npublic_key = \"{KEY}\"\n");
    for (old, between) in [
        ("", ""),
        ("# mine\n", "\n"),
        ("[sandbox]\nruntime_path = \"/opt/crun\" # mine", "\n\n"),
        ("[sandbox]\nruntime_path = \"/opt/crun\"\n", "\n"),
    ] {
        let new = with_recording_key(old, KEY).unwrap();
        assert_eq!(new, format!("{old}{between}{table}"));
        let read = parse_config(&new).unwrap();
        assert_eq!(read.recording.public_key.as_deref(), Some(KEY));
        assert_eq!(read.sandbox, parse_config(old).unwrap().sandbox);
    }
}

/// A key that is there is never replaced, by the same one neither; and a text that does not parse,
/// a table that is there without a key, a key of another form and a text that grows past the bound
/// give nothing.
#[test]
fn a_recording_key_is_never_replaced() {
    let set = format!("[recording]\npublic_key = \"{KEY}\"\n");
    for key in [KEY, "age1pq1qqqqqq"] {
        let e = with_recording_key(&set, key).unwrap_err().to_string();
        assert_eq!(e, "recording.public_key: is set already");
    }
    for (old, key) in [
        ("[sandbx]\n", KEY),
        ("[recording]\n", KEY),
        ("", "x\"\n[sandbox]\nruntime_path = \"/x"),
    ] {
        assert!(with_recording_key(old, key).is_err(), "{old:?}");
    }
    let room = MAX_CONFIG_BYTES - set.len() - 1;
    let full = |n: usize| format!("#{}\n", "x".repeat(n - 2));
    assert!(with_recording_key(&full(room), KEY).is_ok());
    let e = with_recording_key(&full(room + 1), KEY).unwrap_err();
    assert!(matches!(e, ConfigError::TooLarge), "{e}");
}

fn digest(c: char) -> String {
    c.to_string().repeat(64)
}

/// Neither setting of `[gpu]` has a default, and one without the other is no fault of the file: a
/// create that asks for the card is refused then, and every other session is untouched.
#[test]
fn the_cards_memory_and_models_are_read_and_have_no_default() {
    let (a, b) = (digest('a'), digest('b'));
    let read = |text: &str| {
        let c = parse_config(text).unwrap_or_else(|e| panic!("{text:?}: {e}"));
        let models: Vec<String> = c.gpu.models.iter().map(ToString::to_string).collect();
        (c.gpu.memory.map(ByteSize::bytes), models)
    };
    assert_eq!(read(""), (None, vec![]));
    assert_eq!(read("[gpu]\n"), (None, vec![]));
    assert_eq!(
        read(&format!(
            "[gpu]\nmemory = \"4GiB\"\nmodels = [\"{a}\", \"{b}\"]\n"
        )),
        (Some(4 << 30), vec![a.clone(), b])
    );
    assert_eq!(read("[gpu]\nmemory = \"1B\"\n"), (Some(1), vec![]));
    assert_eq!(read("[gpu]\nmodels = []\n"), (None, vec![]));
    assert_eq!(
        read(&format!("[gpu]\nmodels = [\"{a}\"]\n")),
        (None, vec![a])
    );
}

/// The card's settings and the recording's key stand in one file: a key that is added after them
/// leaves them as they were.
#[test]
fn the_cards_settings_and_a_recording_key_stand_in_one_file() {
    let a = digest('a');
    let old = format!("[gpu]\nmemory = \"4GiB\"\nmodels = [\"{a}\"]\n");
    let read = parse_config(&with_recording_key(&old, KEY).unwrap()).unwrap();
    assert_eq!(read.recording.public_key.as_deref(), Some(KEY));
    assert_eq!(read.gpu.memory.map(ByteSize::bytes), Some(4 << 30));
    let models: Vec<String> = read.gpu.models.iter().map(ToString::to_string).collect();
    assert_eq!(models, [a]);
}

/// One wrong value refuses the whole file and says which one it is. Every text is asserted: a file
/// with any `[gpu]` would be refused as an unknown field too.
#[test]
fn a_wrong_value_for_the_card_refuses_the_file_by_name() {
    const NO_DIGEST: &str = "a model digest is 64 lowercase hex digits (SHA-256)";
    let (a, b) = (digest('a'), digest('b'));
    let size = "a size like \"512MiB\"";
    let zero = "gpu.memory: must be more than 0";
    for (value, why) in [
        ("\"0B\"", zero),
        ("\"0GiB\"", zero),
        ("\"4GB\"", size),
        ("\"\"", size),
        ("4", size),
    ] {
        let e = parse_config(&format!("[gpu]\nmemory = {value}\n")).unwrap_err();
        let e = e.to_string();
        // What is wrong, and then the line, which names the setting.
        assert!(e.contains(why), "{value}: {e}");
        let line = format!("line 2, column 10\n  |\n2 | memory = {value}\n");
        assert!(e.contains(&line), "{value}: {e}");
    }
    // Entries that are no texts, and a text in the place of the list.
    for (models, why) in [
        ("[1]", "expected a string"),
        ("\"aa\"", "expected a sequence"),
    ] {
        let e = parse_config(&format!("[gpu]\nmodels = {models}\n")).unwrap_err();
        assert!(e.to_string().contains(why), "{models}: {e}");
    }
    for bad in [
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        format!("g{}", "a".repeat(63)),
        format!("library://{a}"),
        String::new(),
    ] {
        let e = parse_config(&format!("[gpu]\nmodels = [\"{b}\", \"{bad}\"]\n")).unwrap_err();
        let want = format!("gpu.models[1]: {NO_DIGEST}");
        assert!(e.to_string().contains(&want), "{bad:?}: {e}");
    }
    let e = parse_config(&format!("[gpu]\nmodels = [\"{a}\", \"{b}\", \"{a}\"]\n")).unwrap_err();
    let want = "gpu.models[2]: is named twice";
    assert!(e.to_string().contains(want), "{e}");
    let e = parse_config("[gpu]\nmemroy = \"4GiB\"\n").unwrap_err();
    assert!(e.to_string().contains("unknown field `memroy`"), "{e}");
}

/// The reason comes before the line it is about, and once: a list on one line can be longer than
/// what a log keeps of a value.
#[test]
fn a_parse_error_says_what_is_wrong_before_it_shows_the_line() {
    let mut models: Vec<String> = (0..100).map(|n| format!("\"{n:064x}\"")).collect();
    models.push("\"x\"".to_owned());
    let e = parse_config(&format!("[gpu]\nmodels = [{}]\n", models.join(", "))).unwrap_err();
    let (e, why) = (e.to_string(), "gpu.models[100]: a model digest is");
    assert!(e.starts_with(&format!("config.toml: {why}")), "{e}");
    assert_eq!(e.matches(why).count(), 1, "{e}");
    assert!(e.contains("line 2, column 10"), "{e}");
}

#[test]
fn config_size_limit_is_exact() {
    let at_max = "#".repeat(64 * 1024);
    assert_eq!(parse_config(&at_max).unwrap(), Config::default());
    assert!(matches!(
        parse_config(&format!("{at_max}#")),
        Err(ConfigError::TooLarge)
    ));
}

#[test]
fn runtime_binary_must_be_a_private_executable_file() {
    let s = Scratch::new("bin");
    let d = s.dir("bin", 0o755);
    let good = d.join("crun-1.30.1");
    exe(&good, 0o755);
    let checked = check_runtime_binary(&good).unwrap();
    assert_eq!(checked, std::fs::canonicalize(&good).unwrap());

    // The install layout: a symlink to the versioned file in the same directory.
    std::os::unix::fs::symlink("crun-1.30.1", d.join("crun")).unwrap();
    assert_eq!(check_runtime_binary(&d.join("crun")).unwrap(), checked);

    let not_exec = d.join("plain");
    exe(&not_exec, 0o644);
    let group_writable = d.join("gw");
    exe(&group_writable, 0o775);
    let world_writable = d.join("ww");
    exe(&world_writable, 0o757);
    for (p, why) in [
        (d.join("missing"), "does not exist"),
        (d.clone(), "not a regular file"),
        (not_exec, "not executable"),
        (group_writable, "is writable by group or others"),
        (world_writable, "is writable by group or others"),
    ] {
        let e = check_runtime_binary(&p).unwrap_err().to_string();
        assert!(e.contains(why), "{}: {e}", p.display());
        assert!(e.contains("sandbox.runtime_path"), "{e}");
    }
}

#[test]
fn every_directory_above_the_binary_must_be_private() {
    let s = Scratch::new("ancestors");
    // Parent fine, grandparent group-writable: renaming the parent swaps the binary.
    s.dir("gp", 0o775);
    let parent = s.dir("gp/bin", 0o755);
    let p = parent.join("crun");
    exe(&p, 0o755);
    let e = check_runtime_binary(&p).unwrap_err().to_string();
    assert!(
        e.contains("directory is writable by group or others"),
        "{e}"
    );
    assert!(e.contains("/gp:"), "names the directory: {e}");
}

#[test]
fn a_symlink_is_judged_by_where_its_target_lives() {
    let s = Scratch::new("link");
    let shared = s.dir("shared", 0o777);
    let target = shared.join("crun");
    exe(&target, 0o755);
    let private = s.dir("private", 0o700);
    std::os::unix::fs::symlink(&target, private.join("crun")).unwrap();
    let e = check_runtime_binary(&private.join("crun"))
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("directory is writable by group or others"),
        "{e}"
    );
}

#[test]
fn a_root_owned_system_binary_is_acceptable() {
    // /bin/sh is root-owned in root-owned directories on every supported host.
    assert!(check_runtime_binary(Path::new("/bin/sh")).is_ok());
}

#[test]
fn podman_path_parses_and_defaults_to_none() {
    assert_eq!(parse_config("").unwrap().sandbox.podman_path, None);
    let c = parse_config("[sandbox]\npodman_path = \"/usr/bin/podman\"\n").unwrap();
    assert_eq!(
        c.sandbox.podman_path,
        Some(PathBuf::from("/usr/bin/podman"))
    );
}

/// #11: podman is resolved once and gets the same ownership checks as the runtime; the error
/// names the field it came from.
#[test]
fn trusted_binary_errors_name_their_field() {
    let s = Scratch::new("podman");
    let d = s.dir("shared", 0o777);
    let p = d.join("podman");
    exe(&p, 0o755);
    let e = check_trusted_binary(&p, "sandbox.podman_path")
        .unwrap_err()
        .to_string();
    assert!(e.starts_with("sandbox.podman_path: "), "{e}");
    assert!(e.contains("writable by group or others"), "{e}");
    assert!(check_trusted_binary(Path::new("/bin/sh"), "sandbox.podman_path").is_ok());
}

/// A binary found by a system search must be owned by root. The user's own
/// executable passes the root-or-user policy of a configured path and fails the root policy,
/// the error naming the field and the check.
#[test]
fn the_root_policy_refuses_a_binary_the_user_owns() {
    let s = Scratch::new("root");
    let d = s.dir("mine", 0o700);
    let p = d.join("podman");
    exe(&p, 0o755);
    assert!(check_binary(&p, "f", Owner::RootOrUser).is_ok());
    assert!(check_trusted_binary(&p, "f").is_ok());
    let e = check_binary(&p, "f", Owner::Root).unwrap_err().to_string();
    assert!(e.starts_with("f: "), "{e}");
    assert!(e.ends_with(": is not owned by root"), "{e}");
}

/// Under the root policy a symlink is judged by its target, like the runtime's: a link the user
/// owns that names a root-owned binary in root-owned directories passes.
#[test]
fn the_root_policy_accepts_a_root_owned_binary_through_a_link() {
    assert!(check_binary(Path::new("/bin/sh"), "f", Owner::Root).is_ok());
    let s = Scratch::new("root-link");
    let d = s.dir("links", 0o700);
    let link = d.join("sh");
    std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
    let real = check_binary(&link, "f", Owner::Root).unwrap();
    assert_eq!(real, std::fs::canonicalize("/bin/sh").unwrap());
}

// ---- reading config.toml (sallyd at start, the CLI for its host facts) -------------------------

fn refusal(path: &Path) -> String {
    match read_config(path) {
        Err(ReadConfigError { msg, path: shown }) => {
            assert_eq!(shown, path.display().to_string());
            msg
        }
        other => panic!("{other:?}"),
    }
}

/// Security review L2: only a regular file is read; a FIFO is refused at once instead of
/// blocking the reader, and neither a symlink nor a directory is read. A missing file is the
/// defaults.
#[test]
fn the_config_is_a_regular_file_never_a_fifo_or_a_symlink() {
    let s = Scratch::new("read");
    let d = s.0.clone();
    let file = d.join("config.toml");
    assert_eq!(read_config(&file).unwrap(), Config::default(), "missing");
    s.put(&file, "[sandbox]\nruntime_path = \"/opt/crun\"\n");
    assert_eq!(
        read_config(&file).unwrap().sandbox.runtime_path,
        Some(PathBuf::from("/opt/crun"))
    );
    let link = d.join("link.toml");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert_eq!(refusal(&link), "a symlink is not followed");
    assert_eq!(refusal(&d), "not a regular file");
    let fifo = d.join("fifo.toml");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(refusal(&fifo)));
    let got = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("reading a FIFO config blocked");
    assert_eq!(got, "not a regular file");
}

/// The read is bounded one byte past the cap, so a file of exactly the cap parses and one byte
/// more is refused as too large; a parse error names the file.
#[test]
fn the_config_read_is_bounded_at_the_cap() {
    let s = Scratch::new("cap");
    let file = s.0.join("config.toml");
    let at_cap = format!("#{}\n", "x".repeat(MAX_CONFIG_BYTES - 2));
    assert_eq!(at_cap.len(), MAX_CONFIG_BYTES);
    s.put(&file, &at_cap);
    assert_eq!(read_config(&file).unwrap(), Config::default());
    s.put(&file, &format!("{at_cap} "));
    assert_eq!(
        refusal(&file),
        format!("is larger than {MAX_CONFIG_BYTES} bytes")
    );
    s.put(&file, "[nope]\n");
    assert!(refusal(&file).starts_with("config.toml: "), "parse");
    std::fs::write(&file, b"# \xff\n").unwrap();
    assert_eq!(refusal(&file), "is not UTF-8 text");
    let unreadable = s.0.join("missing-dir/config.toml");
    assert_eq!(read_config(&unreadable).unwrap(), Config::default());
}

// ---- config.toml is a trusted file: the one reader sallyd's trusted inputs share -------------

/// A config another user could change is refused, whatever it says: a file writable by group
/// or others. Control: the same file at 0644 and 0600 is read.
#[test]
fn a_config_writable_by_group_or_others_is_refused() {
    let s = Scratch::new("gw");
    let file = s.0.join("config.toml");
    s.put(&file, "[sandbox]\n");
    for mode in [0o644, 0o600, 0o400] {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(read_config(&file).unwrap(), Config::default(), "{mode:o}");
    }
    for mode in [0o620, 0o602, 0o666, 0o622] {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(refusal(&file), "is writable by group or others", "{mode:o}");
    }
}

/// A config with a second hard link is refused: the other name may sit in a folder someone
/// else controls. Control: once the second name is gone the same file is read.
#[test]
fn a_config_with_a_second_hard_link_is_refused() {
    let s = Scratch::new("hl");
    let file = s.0.join("config.toml");
    s.put(&file, "[sandbox]\n");
    let other = s.0.join("other-name");
    std::fs::hard_link(&file, &other).unwrap();
    assert_eq!(refusal(&file), "has more than one hard link");
    std::fs::remove_file(&other).unwrap();
    assert_eq!(read_config(&file).unwrap(), Config::default());
}

/// A config reached through a linked folder is refused, naming the folder; so is a missing
/// config behind one, which is never the defaults. Control: the same file by its real folder
/// is read.
#[test]
fn a_config_reached_through_a_linked_folder_is_refused() {
    let s = Scratch::new("lf");
    let real = s.dir("real", 0o700);
    s.put(&real.join("config.toml"), "[sandbox]\n");
    let via = s.0.join("via");
    std::os::unix::fs::symlink(&real, &via).unwrap();
    assert_eq!(
        read_config(&real.join("config.toml")).unwrap(),
        Config::default()
    );
    let shown = format!("{}: a symlink is not followed", via.display());
    assert_eq!(refusal(&via.join("config.toml")), shown);
    assert_eq!(refusal(&via.join("missing.toml")), shown);
}

/// A folder above the config that group or others can write is refused, naming the folder:
/// whoever can rename it can swap the file. A missing config under one is refused too.
/// Control: the same folder at 0700 is read.
#[test]
fn a_config_under_a_folder_others_can_write_is_refused() {
    let s = Scratch::new("fw");
    let dir = s.dir("conf", 0o700);
    let file = dir.join("config.toml");
    s.put(&file, "[sandbox]\n");
    assert_eq!(read_config(&file).unwrap(), Config::default());
    for mode in [0o770, 0o707, 0o1777] {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        let shown = format!("{}: folder is writable by group or others", dir.display());
        assert_eq!(refusal(&file), shown, "{mode:o}");
        assert_eq!(refusal(&dir.join("missing.toml")), shown, "{mode:o}");
    }
}
