//! RT-FS-14: a bind-mount alias of a protected folder is refused at validation, by
//! `st_dev`/`st_ino` identity: the alias's path and realpath are ordinary, only its identity is
//! the protected folder's (or an ancestor's).
//!
//! RT-AG-08b (one manifest): a manifest that mounts a bind alias of one of its own folders, or
//! of a folder containing one, beside it is refused `overlap` at validation by the same identity.
//! RT-AG-08b (two sessions): a second session that mounts such an alias of a live session's
//! folder is refused `overlap` when it reserves.
//!
//! The validator must see the alias, and an unprivileged user cannot bind-mount on the host. The
//! test therefore re-runs itself in a private mount namespace inside podman's rootless user
//! namespace (`podman unshare unshare -m`). Its mounts die with that namespace, so none reaches
//! the pause namespace that later podman calls share (CONTRIBUTING.md); the outer run checks that.
//! Aliases of directories *inside* a protected folder are not detected: the same ancestry gap as
//! the overlap rule's re-review M-2 (open, optional: #17, #28).
//!
//! RT-SUP-04 (a trusted binary's folders): the user namespace's view of ownership, where the
//! host's root-owned folders read as another uid, is the one layout that shows the refusal of a
//! folder above a root-owned binary; that leg needs no mount namespace.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

use sally_core::manifest::{Code, HostEnv, Rejected, Validated, load};
use sallyd::sandbox::{ReserveError, Sessions, claims};

mod common;
use common::container::podman;
use common::*;

const INNER: &str = "SP_RT_FS_14_INNER";
const NAME: &str = "rt_fs_14_a_bind_alias_of_a_protected_folder_is_refused";
const DONE: &str = "RT-FS-14 inner: 3 cases checked";
const PREFIX: &str = "sallyd-argv-fs14-";

/// The inner run's directory, removed on drop (also when an assertion fails; the mounts die
/// with the namespace).
struct Root(std::path::PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn rt_fs_14_a_bind_alias_of_a_protected_folder_is_refused() {
    if std::env::var_os(INNER).is_some() {
        return inner();
    }
    let exe = std::env::current_exe().unwrap();
    let flag = format!("{INNER}=1");
    let out = podman(&[
        "unshare",
        "unshare",
        "-m",
        "--propagation",
        "private",
        "env",
        &flag,
        exe.to_str().unwrap(),
        "--exact",
        NAME,
        "--nocapture",
        "--test-threads=1",
    ]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains(DONE), "the inner run happened: {text}");
    let info = podman(&["unshare", "cat", "/proc/self/mountinfo"]);
    let info = String::from_utf8_lossy(&info.stdout);
    // Only this test's prefix: other tests' overlays live in the pause namespace meanwhile.
    assert!(
        !info.contains(PREFIX),
        "a test mount leaked into the pause namespace: {info}"
    );
}

const AG_INNER: &str = "SP_RT_AG_08B_INNER";
const AG_NAME: &str = "rt_ag_08b_one_manifest_mounting_an_alias_of_its_own_folder_is_refused";
const AG_DONE: &str = "RT-AG-08b inner: 6 controls and 5 cases checked";
const AG_PREFIX: &str = "sallyd-argv-ag08b-";

/// One manifest, an `rw` view and a `brokered` view of one folder under two paths: without the
/// identity test the sandbox writes the brokered files through the `rw` alias, unprompted.
#[test]
fn rt_ag_08b_one_manifest_mounting_an_alias_of_its_own_folder_is_refused() {
    if std::env::var_os(AG_INNER).is_some() {
        return ag_inner();
    }
    in_private_mounts(AG_INNER, AG_NAME, AG_DONE, AG_PREFIX);
}

const PAIR_INNER: &str = "SP_RT_AG_08B_PAIR_INNER";
const PAIR_NAME: &str =
    "rt_ag_08b_a_second_session_mounting_an_alias_of_a_live_sessions_folder_is_refused";
const PAIR_DONE: &str = "RT-AG-08b pair inner: 1 control and 6 cases checked";
const PAIR_PREFIX: &str = "sallyd-argv-ag08b2-";

/// RT-AG-08b, two sessions: while one holds a folder, a second whose one mount is a bind alias
/// of it, of a folder below it or of one above it is refused `overlap` by directory identity
/// when it reserves, in both orders. No container: each manifest's claims are taken by a fresh
/// `Sessions`. Control: in-test, first, an alias of an unrelated folder is reserved beside it.
#[test]
fn rt_ag_08b_a_second_session_mounting_an_alias_of_a_live_sessions_folder_is_refused() {
    if std::env::var_os(PAIR_INNER).is_some() {
        return pair_inner();
    }
    in_private_mounts(PAIR_INNER, PAIR_NAME, PAIR_DONE, PAIR_PREFIX);
}

/// Runs in the private mount namespace of [`PAIR_NAME`].
fn pair_inner() {
    let at = Aliased::new(PAIR_PREFIX);
    let claimed = |(folder, mode): Mount<'_>| {
        let body = mounts(&[mount(&format!("~/code/{folder}"), "/workspace/p", mode)]);
        let v = load(&format!("{HEADER}{body}"), &at.env, &BTreeSet::new()).unwrap();
        claims(&v.manifest).unwrap()
    };
    // What the second session's reservation says while the first one holds its folder.
    let second = |first: Mount<'_>, then: Mount<'_>| {
        let sessions = Sessions::new(8, 8);
        sessions.reserve("first", claimed(first), 1).unwrap();
        sessions.reserve("second", claimed(then), 1)
    };
    let r = second(("proj", "rw"), ("elsewhere", "rw"));
    assert!(r.is_ok(), "control: an unrelated alias: {r:?}");
    for (a, b) in [
        (("proj", "rw"), ("mirror", "ro")),
        (("proj", "rw"), ("mirror/docs", "brokered")),
        (("proj/docs", "brokered"), ("mirror", "rw")),
    ] {
        for (first, then) in [(a, b), (b, a)] {
            match second(first, then) {
                Err(ReserveError::Overlap(c)) => assert_eq!(c.session, "first", "{c:?}"),
                other => panic!("{first:?} then {then:?}: {other:?}, want overlap"),
            }
        }
    }
    drop(at);
    println!("{PAIR_DONE}");
}

/// Runs the test `name` again with `inner` set, in a private mount namespace inside podman's
/// user namespace. It passed there and printed `done`, and no mount under `prefix` reached the
/// namespace that later podman calls share.
fn in_private_mounts(inner: &str, name: &str, done: &str, prefix: &str) {
    let exe = std::env::current_exe().unwrap();
    let flag = format!("{inner}=1");
    let out = podman(&[
        "unshare",
        "unshare",
        "-m",
        "--propagation",
        "private",
        "env",
        &flag,
        exe.to_str().unwrap(),
        "--exact",
        name,
        "--nocapture",
        "--test-threads=1",
    ]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains(done), "the inner run happened: {text}");
    let info = podman(&["unshare", "cat", "/proc/self/mountinfo"]);
    let info = String::from_utf8_lossy(&info.stdout);
    assert!(
        !info.contains(prefix),
        "a test mount leaked into the pause namespace: {info}"
    );
}

/// A home made in the private mount namespace: `~/code/mirror` is a bind alias of `~/code/proj`,
/// and `~/code/elsewhere` one of the unrelated `~/code/other`, built the same way. The binds are
/// declared before the root, so dropped first: a failed assertion unmounts before the removal.
struct Aliased {
    _binds: [Bound; 2],
    _root: Root,
    env: HostEnv,
    code: std::path::PathBuf,
}

impl Aliased {
    /// The home, in a directory of its own named from `prefix`. Control, checked here: each
    /// alias, and a folder reached through it, is its own canonical path and does not nest with
    /// the real folder's path, so only the identity can refuse it.
    fn new(prefix: &str) -> Self {
        let root = Root(
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{prefix}{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&root.0);
        let home = root.0.join("home");
        for d in [
            "code/proj/docs",
            "code/other/docs",
            "code/mirror",
            "code/elsewhere",
        ] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let home = std::fs::canonicalize(home).unwrap();
        let env = HostEnv {
            home: home.clone(),
            other_homes: Vec::new(),
            xdg_config_home: None,
            xdg_data_home: None,
            xdg_state_home: None,
            configured_binaries: Vec::new(),
            refused_fs_kinds: Vec::new(),
            xdg_runtime_dir: None,
            podman_storage: Vec::new(),
            env_dirs: Vec::new(),
            nproc: 8,
            mem_bytes: 16 << 30,
        };
        let code = home.join("code");
        let binds = [
            Bound::new(&code.join("proj"), &code.join("mirror")),
            Bound::new(&code.join("other"), &code.join("elsewhere")),
        ];
        for alias in ["mirror", "mirror/docs", "elsewhere", "elsewhere/docs"] {
            let p = code.join(alias);
            assert_eq!(
                std::fs::canonicalize(&p).unwrap(),
                p,
                "control: {alias} is its own realpath"
            );
            assert!(
                !p.starts_with(code.join("proj")) && !code.join("proj").starts_with(&p),
                "control: {alias} does not nest with proj"
            );
        }
        Self {
            _binds: binds,
            _root: root,
            env,
            code,
        }
    }
}

/// Runs in the private mount namespace of [`AG_NAME`].
fn ag_inner() {
    let at = Aliased::new(AG_PREFIX);
    let (code, env) = (at.code.clone(), &at.env);
    let two = |a: (&str, &str), b: (&str, &str)| {
        let body = mounts(&[
            mount(&format!("~/code/{}", a.0), "/workspace/a", a.1),
            mount(&format!("~/code/{}", b.0), "/workspace/b", b.1),
        ]);
        load(&format!("{HEADER}{body}"), env, &BTreeSet::new())
    };
    // The earlier mount's root in the later one's chain (the first two), the later one's in the
    // earlier one's (the fourth), and the same folder (the third).
    let cases = [
        (("{}", "rw"), ("proj/docs", "brokered")),
        (("proj", "rw"), ("{}/docs", "brokered")),
        (("proj", "brokered"), ("{}", "rw")),
        (("proj/docs", "brokered"), ("{}", "rw")),
    ];
    let named = |p: &str, alias: &str| p.replace("{}", alias);
    // Control first: the same manifests with an alias of an unrelated folder are accepted.
    for ((a, am), (b, bm)) in cases {
        let (a, b) = (named(a, "elsewhere"), named(b, "elsewhere"));
        let r = two((&a, am), (&b, bm));
        assert!(r.is_ok(), "control: {a} {am} + {b} {bm}: {:#?}", r.err());
    }
    for ((a, am), (b, bm)) in cases {
        let (a, b) = (named(a, "mirror"), named(b, "mirror"));
        refused_overlap(two((&a, am), (&b, bm)), &format!("{a} {am} + {b} {bm}"));
    }
    drop(self_bound(&code, &two));
    drop(at);
    println!("{AG_DONE}");
}

/// One mount under `~/code`: its path there and its mode.
type Mount<'a> = (&'a str, &'a str);

/// Validates a two-mount manifest.
type Two<'a> = dyn Fn(Mount<'_>, Mount<'_>) -> Result<Validated, Rejected> + 'a;

/// A folder bound on its own child (`a/b` on `a/b/x`) reads its own identity again at `..`; the
/// walk goes on to its real parents, so a bind of an ancestor (`z`, of `a`) beside it is seen.
/// Controls first: the paths are their own realpaths and do not nest, the same manifest with the
/// unrelated alias `elsewhere` is accepted, and so is the self-bound folder beside the unrelated
/// `other` (the repeated identity is not itself a refusal). Returns the binds, for the caller to
/// drop before its fixture.
fn self_bound(code: &Path, two: &Two<'_>) -> [Bound; 2] {
    std::fs::create_dir_all(code.join("a/b/x")).unwrap();
    std::fs::create_dir_all(code.join("z")).unwrap();
    let binds = [
        Bound::new(&code.join("a/b"), &code.join("a/b/x")),
        Bound::new(&code.join("a"), &code.join("z")),
    ];
    // Control: the setup is a self-bind. `a/b/x` and its `..` both read `a/b`'s identity, and
    // only the next `..` reaches `a`, so the old stop rule would end the walk at `a/b`.
    let id = |rel: &str| {
        let m = std::fs::metadata(code.join(rel)).unwrap();
        (m.dev(), m.ino())
    };
    assert_eq!(id("a/b/x"), id("a/b"), "control: a/b/x is a/b");
    assert_eq!(
        id("a/b/x/.."),
        id("a/b"),
        "control: .. of a/b/x is a/b again"
    );
    assert_eq!(id("a/b/x/../.."), id("a"), "control: the next .. is a");
    let (x, z) = (code.join("a/b/x"), code.join("z"));
    for p in [&x, &z] {
        assert_eq!(
            &std::fs::canonicalize(p).unwrap(),
            p,
            "control: {p:?} realpath"
        );
    }
    assert!(
        !x.starts_with(&z) && !z.starts_with(&x),
        "control: no nesting"
    );
    for other in ["elsewhere", "other"] {
        let r = two(("a/b/x", "brokered"), (other, "rw"));
        assert!(r.is_ok(), "control: a/b/x + {other}: {:#?}", r.err());
    }
    refused_overlap(
        two(("a/b/x", "brokered"), ("z", "rw")),
        "a/b/x brokered + z rw",
    );
    binds
}

/// `r` was refused with exactly one `overlap`, at the second mount, naming the first by index and
/// saying the two paths reach one directory (or one containing the other).
fn refused_overlap(r: Result<Validated, Rejected>, what: &str) {
    let e = match r {
        Ok(_) => panic!("{what}: accepted, want overlap"),
        Err(e) => e,
    };
    assert_eq!(e.errors.len(), 1, "{what}: {e:#?}");
    let d = e.errors.first().unwrap();
    assert_eq!(d.code, Code::Overlap, "{what}: {d:#?}");
    assert_eq!(d.path, "filesystem.mounts[1].host", "{what}");
    assert!(
        d.message.contains("(filesystem.mounts[0])") && d.message.contains("same directory"),
        "{what}: {}",
        d.message
    );
}

/// A bind mount made in the private namespace, unmounted on drop (also when an assertion fails,
/// so the directory removal never runs across a live bind).
struct Bound(std::path::PathBuf);

impl Bound {
    fn new(src: &Path, dst: &Path) -> Self {
        bind(src, dst);
        Self(dst.to_path_buf())
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        match Command::new("umount").arg(&self.0).status() {
            Ok(st) if st.success() => {}
            other => eprintln!("umount {:?} failed: {other:?}", self.0),
        }
    }
}

fn bind(src: &Path, dst: &Path) {
    let st = Command::new("mount")
        .arg("--bind")
        .args([src, dst])
        .status()
        .unwrap();
    assert!(st.success(), "mount --bind {src:?} {dst:?}");
}

fn umount(dst: &Path) {
    let st = Command::new("umount").arg(dst).status().unwrap();
    assert!(st.success(), "umount {dst:?}");
}

/// Runs in the private mount namespace: binds `~/.ssh`, `~/.local` (an ancestor of protected
/// folders) and an ordinary directory under `~/code`, and validates a mount of each alias.
fn inner() {
    // Not `Fx`: its runtime check refuses the user namespace's view of host ownership, and the
    // validator needs only a `HostEnv`.
    let root = Root(
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{PREFIX}{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(&root.0);
    let home = root.0.join("home");
    for d in [".ssh", ".local/share/keyrings", "code/real"] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    let home = std::fs::canonicalize(home).unwrap();
    let env = HostEnv {
        home: home.clone(),
        other_homes: Vec::new(),
        xdg_config_home: None,
        xdg_data_home: None,
        xdg_state_home: None,
        configured_binaries: Vec::new(),
        refused_fs_kinds: Vec::new(),
        xdg_runtime_dir: None,
        podman_storage: Vec::new(),
        env_dirs: Vec::new(),
        nproc: 8,
        mem_bytes: 16 << 30,
    };
    let cases = [
        (".ssh", "alias-ssh", Some("is the same directory as")),
        (".local", "alias-local", Some("which contains")),
        ("code/real", "alias-real", None),
    ];
    for (src, alias, _) in &cases {
        let dst = home.join("code").join(alias);
        std::fs::create_dir(&dst).unwrap();
        bind(&home.join(src), &dst);
        // Control: path and realpath are ordinary, so only the identity can refuse it.
        assert_eq!(std::fs::canonicalize(&dst).unwrap(), dst);
    }
    for (_, alias, refused) in &cases {
        let body = mounts(&[mount(&format!("~/code/{alias}"), "/workspace/p", "ro")]);
        let r = load(&format!("{HEADER}{body}"), &env, &BTreeSet::new());
        match (refused, r) {
            (None, r) => assert!(r.is_ok(), "{alias}: {:#?}", r.err()),
            (Some(why), Ok(_)) => panic!("{alias}: accepted, want {why:?}"),
            (Some(why), Err(e)) => {
                let d = e.errors.first().unwrap();
                assert_eq!(e.errors.len(), 1, "{alias}: {e:#?}");
                assert_eq!(d.code, Code::Denylisted, "{alias}: {d:#?}");
                assert_eq!(d.path, "filesystem.mounts[0].host", "{alias}");
                assert!(d.message.contains(why), "{alias}: {}", d.message);
            }
        }
    }
    for (_, alias, _) in &cases {
        umount(&home.join("code").join(alias));
    }
    drop(root);
    println!("{DONE}");
}

const SUP_INNER: &str = "SP_RT_SUP_04_INNER";
const SUP_NAME: &str = "rt_sup_04_a_directory_above_a_trusted_binary_must_be_owned_by_root";
const SUP_DONE: &str = "RT-SUP-04 inner: the directory refusal checked";

/// RT-SUP-04, "root-owned with every directory above it": a root-owned binary under a folder
/// someone else owns is refused, naming that folder. On the host no such layout can be made
/// without root, so the check runs in podman's rootless user namespace, where this user's files
/// read as root's and the host's root-owned folders as the overflow uid: the binary passes its
/// own owner check and the first folder above it that the namespace shows as not root's is
/// refused. Control: on the host the same binary passes as the user's own.
#[test]
fn rt_sup_04_a_directory_above_a_trusted_binary_must_be_owned_by_root() {
    use sally_core::config::{Owner, check_binary};
    if std::env::var_os(SUP_INNER).is_some() {
        return sup_inner();
    }
    let root = Root(
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("sallyd-sup04-{}", std::process::id())),
    );
    let tool = sup_tool(&root.0);
    check_binary(&tool, "sandbox.runtime_path", Owner::RootOrUser).unwrap();
    let exe = std::env::current_exe().unwrap();
    let flag = format!("{SUP_INNER}=1");
    let out = podman(&[
        "unshare",
        "env",
        &flag,
        exe.to_str().unwrap(),
        "--exact",
        SUP_NAME,
        "--nocapture",
        "--test-threads=1",
    ]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains(SUP_DONE), "the inner run happened: {text}");
}

/// An executable `<dir>/bin/tool`, its folders not writable by group or others. The folders
/// above `<dir>` (the checkout's) must not be either: a checkout under a group-writable folder
/// fails the host-side control loudly, never passes.
fn sup_tool(dir: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for d in [dir, bin.as_path()] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let tool = bin.join("tool");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::canonicalize(tool).unwrap()
}

/// Runs in the user namespace: the binary reads as root's, and the refusal names the first
/// folder above it that does not.
fn sup_inner() {
    use sally_core::config::{Owner, check_binary};
    let root = Root(
        Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("sallyd-sup04i-{}", std::process::id())),
    );
    let tool = sup_tool(&root.0);
    assert_eq!(
        std::fs::metadata(&tool).unwrap().uid(),
        0,
        "the namespace's view"
    );
    let other = tool
        .ancestors()
        .skip(1)
        .find(|d| std::fs::metadata(d).unwrap().uid() != 0)
        .expect("a host folder above the checkout reads as another uid");
    let e = check_binary(&tool, "sandbox.runtime_path", Owner::Root).unwrap_err();
    let want = format!("{}: directory is not owned by root", other.display());
    assert!(e.to_string().ends_with(&want), "{e}");
    drop(root);
    println!("{SUP_DONE}");
}
