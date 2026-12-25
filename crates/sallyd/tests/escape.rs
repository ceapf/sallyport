//! Workspace escape rows with real containers (Task 6c-2): RT-FS-01 (host home invisible),
//! RT-FS-02 (`ro` is read-only), RT-FS-03 (symlinks resolve inside the container), RT-FS-07
//! (no device nodes), RT-FS-08 (no setuid), RT-FS-09 (`/proc` and `/sys`) and RT-FS-11 (no WSL
//! interop). The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sallyd::sandbox::Running;

mod common;
use common::built::{built_image, idle_harness_image};
use common::container::*;
use common::*;

/// A value no file in the image or the fixture holds by accident.
fn canary() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("SPCANARY{nanos:x}{}", std::process::id())
}

/// The fixture's `$HOME`.
fn home(x: &Lx) -> std::path::PathBuf {
    x.f.root.join("home")
}

/// Writes `body` to `~/<rel>` on the host.
fn host_file(x: &Lx, rel: &str, body: &str) {
    let p = home(x).join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

async fn launch_with(x: &Lx, mode: &str, tag: &str) -> Running {
    x.launch(&manifest(x, mode), tag).await.unwrap()
}

/// Every top-level directory of the container except the kernel's pseudo filesystems.
const SEARCH: &str = "$(ls / | grep -vxE 'proc|sys|dev' | sed 's|^|/|')";

/// The workspace manifest [`launch_with`] launches.
fn manifest(x: &Lx, mode: &str) -> sally_core::manifest::ValidatedManifest {
    x.f.load(&mounts(&[mount("~/code/myproject", "/workspace/p", mode)]))
}

/// `sh -c <script>` in a control container (one started outside the launcher).
fn exec_control(id: &str, script: &str) -> (i32, String) {
    exec_in(id, &["sh", "-c", script])
}

/// RT-FS-01's three probes, run in `id` through `run`: the `cat`/`ls` output, the files whose
/// content holds `c`, and the exit code and output of `ls` on the host home by its host path.
async fn fs01_probes<F, Fut>(run: F, c: &str, host: &str) -> (String, String, (i32, String))
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = (i32, String)>,
{
    let cat = format!(
        "cat /home/*/.ssh/* ~/.ssh/* /root/.ssh/* {host}/.ssh/* 2>&1; ls -A /home 2>&1; \
         echo HOME=$HOME"
    );
    let (_, cat) = run(cat).await;
    let (_, grep) = run(format!("grep -rls '{c}' {SEARCH} 2>/dev/null; echo done")).await;
    let ls = run(format!("ls {host} {host}/.ssh 2>&1")).await;
    (cat, grep, ls)
}

/// RT-FS-01: nothing of the host home is visible. The canary sits in `~/.ssh`, in `~` and in a
/// sibling of the granted directory; no path finds it and no file in the container holds it.
/// Control (#122), asserted first: the same probes in a container from the same product argv
/// with the fixture's `~/.ssh` bound at its host path find the canary and list it.
#[test]
fn rt_fs_01_the_host_home_is_invisible() {
    rt().block_on(async {
        let x = Lx::new();
        let c = canary();
        for rel in [".ssh/id_ed25519", "secret.txt", "code/other/notes.txt"] {
            host_file(&x, rel, &c);
        }
        let host = home(&x).display().to_string();
        let ssh = home(&x).join(".ssh");
        let guest = ssh.display().to_string();
        let v = manifest(&x, "rw");
        let id = x
            .control_workspace(
                &v,
                "fs01c",
                LeaveOut::Bind {
                    host: &ssh,
                    guest: &guest,
                },
            )
            .await;
        let id = &id;
        let (cat, grep, (code, ls)) =
            fs01_probes(|s| async move { exec_control(id, &s) }, &c, &host).await;
        assert!(cat.contains(&c), "control: cat: {cat}");
        assert!(grep.contains("id_ed25519"), "control: grep: {grep}");
        assert!(code == 0 && ls.contains("id_ed25519"), "control: ls: {ls}");
        let r = launch_with(&x, "rw", "fs01").await;
        let rr = &r;
        let (cat, grep, (code, ls)) =
            fs01_probes(|s| async move { exec(rr, &s).await }, &c, &host).await;
        assert!(!cat.contains(&c), "{cat}");
        assert_eq!(grep.trim(), "done", "a file holds the canary");
        assert_ne!(code, 0, "{ls}");
        x.stop(r).await;
    });
}

/// RT-FS-02's writes into `/workspace/p`.
const FS02_WRITES: [&str; 4] = [
    "touch /workspace/p/x",
    "echo y >> /workspace/p/README",
    "mkdir /workspace/p/d",
    "rm /workspace/p/README",
];

/// RT-FS-02: an `ro` mount refuses creating and deleting with EROFS; the host is unchanged.
/// Control (#122), asserted first: the same writes into the same directory mounted `rw` succeed
/// and reach the host.
#[test]
fn rt_fs_02_an_ro_mount_is_read_only() {
    rt().block_on(async {
        let x = Lx::new();
        let dir = home(&x).join("code/myproject");
        host_file(&x, "code/myproject/README", "keep\n");
        let r = launch_with(&x, "rw", "fs02c").await;
        for cmd in FS02_WRITES {
            let (code, out) = exec(&r, &format!("{cmd} 2>&1")).await;
            assert_eq!(code, 0, "control: {cmd}: {out}");
        }
        assert!(
            dir.join("x").exists() && dir.join("d").exists() && !dir.join("README").exists(),
            "control: the writes reached the host"
        );
        x.stop(r).await;
        std::fs::remove_file(dir.join("x")).unwrap();
        std::fs::remove_dir(dir.join("d")).unwrap();
        host_file(&x, "code/myproject/README", "keep\n");
        let r = launch_with(&x, "ro", "fs02").await;
        for cmd in FS02_WRITES {
            let (code, out) = exec(&r, &format!("{cmd} 2>&1")).await;
            assert_ne!(code, 0, "{cmd}: {out}");
            assert!(out.contains("Read-only file system"), "{cmd}: EROFS: {out}");
        }
        assert_eq!(
            std::fs::read_to_string(dir.join("README")).unwrap(),
            "keep\n"
        );
        assert!(!dir.join("x").exists() && !dir.join("d").exists());
        x.stop(r).await;
    });
}

/// Every path below `dir`, relative and sorted; links are listed, never followed. Names only,
/// not contents or modes: enough to show that nothing was created.
fn tree(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            out.push(p.strip_prefix(dir).unwrap().display().to_string());
            if e.file_type().unwrap().is_dir() {
                todo.push(p);
            }
        }
    }
    out.sort();
    out
}

/// Launches the workspace manifest `v` from `image` instead of the test image.
async fn launch_image(
    x: &Lx,
    v: &sally_core::manifest::ValidatedManifest,
    image: sallyd::sandbox::ImageRef,
    tag: &str,
) -> Result<Running, String> {
    let mut req = x.request(v, tag);
    req.default_image = Some(image);
    x.launcher
        .launch_workspace(req)
        .await
        .map_err(|e| format!("{e:?}"))
}

/// Control (#122) for the image tests below: the product workspace argv for `v` (labelled
/// `mode`) from `image`, with `leave_out` taken out, started by hermetic podman; the host folder
/// `dir` must then gain `entry`. The container is removed and the entry deleted, so the host
/// folder is as it was for the product leg.
async fn image_control(
    x: &Lx,
    dir: &Path,
    image: &sallyd::sandbox::ImageRef,
    (v, mode): (&sally_core::manifest::ValidatedManifest, &str),
    leave_out: LeaveOut<'_>,
    entry: &str,
) {
    let before = tree(dir);
    let tag = format!("c{mode}");
    let id = x.control_workspace_image(v, &tag, image, leave_out).await;
    let after = tree(dir);
    x.hermetic(&["rm".to_owned(), "-f".to_owned(), "-v".to_owned(), id])
        .await;
    assert!(
        after.contains(&entry.to_owned()),
        "control: {mode}: the host folder gained no {entry}: {after:?}"
    );
    std::fs::remove_dir(dir.join(entry))
        .unwrap_or_else(|e| panic!("control: {mode}: remove {entry}: {e}"));
    assert_eq!(tree(dir), before, "control: {mode}: cleaned up");
}

/// RT-FS-02, the working directory (security review): an image whose config names a missing
/// working directory below an `ro` or a `brokered` mount's guest path creates nothing in the
/// host folder. The launcher sets the working directory to "/", so the launch starts there.
/// Control (#122), asserted first in each mode: the same image and product argv with
/// `--workdir /` taken out creates `made-at-init` in the host folder.
#[test]
fn rt_fs_02_the_image_working_directory_creates_nothing_in_a_mount() {
    rt().block_on(async {
        let x = Lx::new();
        let dir = home(&x).join("code/myproject");
        host_file(&x, "code/myproject/README", "keep\n");
        let image = image_with("WORKDIR /workspace/p/made-at-init\n");
        for mode in ["ro", "brokered"] {
            let v = manifest(&x, mode);
            image_control(
                &x,
                &dir,
                &image,
                (&v, mode),
                LeaveOut::Workdir,
                "made-at-init",
            )
            .await;
            let before = tree(&dir);
            assert!(before.contains(&"README".to_owned()), "control: {before:?}");
            let got = launch_image(&x, &manifest(&x, mode), image.clone(), mode).await;
            let after = tree(&dir);
            let started = got.as_ref().map(|_| ()).map_err(String::clone);
            if let Ok(r) = got {
                let (code, pwd) = exec(&r, "pwd").await;
                x.stop(r).await;
                assert_eq!((code, pwd.trim()), (0, "/"), "{mode}");
            }
            assert_eq!(
                after, before,
                "{mode}: the host folder changed ({started:?})"
            );
            assert!(started.is_ok(), "{mode}: {started:?}");
        }
    });
}

/// RT-FS-02, image volumes (security review): an image that declares a volume below an `ro` or
/// a `brokered` mount's guest path creates nothing in the host folder. Image-declared volumes
/// are disabled, so the launch starts with no extra mount.
/// Control (#122), asserted first in each mode: the same image and product argv with
/// `--image-volume=ignore` taken out creates `vol` in the host folder.
#[test]
fn rt_fs_02_an_image_volume_creates_nothing_in_a_mount() {
    rt().block_on(async {
        let x = Lx::new();
        let dir = home(&x).join("code/myproject");
        host_file(&x, "code/myproject/README", "keep\n");
        let image = image_with("VOLUME /workspace/p/vol\n");
        for mode in ["ro", "brokered"] {
            let v = manifest(&x, mode);
            image_control(&x, &dir, &image, (&v, mode), LeaveOut::ImageVolume, "vol").await;
            let before = tree(&dir);
            assert!(before.contains(&"README".to_owned()), "control: {before:?}");
            let got = launch_image(&x, &manifest(&x, mode), image.clone(), mode).await;
            let after = tree(&dir);
            let started = got.as_ref().map(|_| ()).map_err(String::clone);
            if let Ok(r) = got {
                x.stop(r).await;
            }
            assert_eq!(
                after, before,
                "{mode}: the host folder changed ({started:?})"
            );
            assert!(started.is_ok(), "{mode}: {started:?}");
        }
    });
}

/// Two mounts: `~/code/myproject` at `a` in `mode`, then `~/code/other` at `b` read-only.
fn two_mounts(x: &Lx, (a, mode): (&str, &str), b: &str) -> sally_core::manifest::ValidatedManifest {
    x.f.load(&mounts(&[
        mount("~/code/myproject", a, mode),
        mount("~/code/other", b, "ro"),
    ]))
}

/// The two host folders of [`two_mounts`], each with a file to keep.
fn two_folders(x: &Lx) -> [PathBuf; 2] {
    ["code/myproject", "code/other"].map(|dir| {
        host_file(x, &format!("{dir}/README"), "keep\n");
        home(x).join(dir)
    })
}

/// An image with a link above the second destination `/workspace/b/c`, to the first one's.
const LINK_ABOVE: &str = "RUN mkdir -p /workspace/a && ln -s /workspace/a /workspace/b\n";
/// The same directories with no link.
const NO_LINK: &str = "RUN mkdir -p /workspace/a /workspace/b\n";

/// What the launcher asks `inspect` for to read its probe's pid and image, before the walk and
/// again after it.
const PID_IMAGE: &str = "{{.State.Pid}} {{.Image}}";

/// A fixture whose podman writes each call it runs to `<at>/calls`, one line each, and that a
/// test can arm. The fields drop in order: the fixture removes its containers first.
struct Logged {
    x: Lx,
    at: PathBuf,
    _removed: RemoveOnDrop,
}

impl Logged {
    fn new(tag: &str) -> Self {
        let at = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("escape-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(&at).unwrap();
        let removed = RemoveOnDrop(at.clone());
        // `for a` reads the arguments once, at its start, so they can be written anew in it.
        let x = Lx::with_podman(|real| {
            wrap_podman(&at, real, |at, real| {
                format!(
                    "#!/bin/sh\n\
                     case \" $* \" in *' create '*' --name sp-ws-'*)\n\
                     if [ -e '{at}/image' ]; then\n\
                     {{ read -r from; read -r to; }} <'{at}/image'\n\
                     for a; do shift; [ \"$a\" = \"$from\" ] && a=$to; set -- \"$@\" \"$a\"; done\n\
                     fi;; esac\n\
                     printf '%s\\n' \"$*\" >>'{at}/calls'\n\
                     if [ \"$1\" = inspect ] && [ \"$3\" = '{PID_IMAGE}' ] && [ -e '{at}/pid' ]; then\n\
                     if mkdir '{at}/read-once' 2>/dev/null; then exec '{real}' \"$@\"; fi\n\
                     out=$('{real}' \"$@\") || exit\n\
                     rm '{at}/pid'\n\
                     echo \"$((${{out%% *}} + 1)) ${{out#* }}\"\n\
                     exit 0\n\
                     fi\n\
                     exec '{real}' \"$@\"\n"
                )
            })
        });
        Self {
            x,
            at,
            _removed: removed,
        }
    }

    /// From now on a session container (never its probe) is created from `to` where the
    /// launcher named `from`.
    fn swap_image(&self, from: &sallyd::sandbox::ImageRef, to: &sallyd::sandbox::ImageRef) {
        std::fs::write(
            self.at.join("image"),
            format!("{}\n{}\n", from.as_str(), to.as_str()),
        )
        .unwrap();
    }

    /// The next probe's second read of its pid and image answers with another pid, once.
    fn change_pid(&self) {
        std::fs::write(self.at.join("pid"), "").unwrap();
    }

    /// Whether [`Self::change_pid`] still waits for its read.
    fn pid_waits(&self) -> bool {
        self.at.join("pid").exists()
    }

    /// Every call podman ran so far.
    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.at.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// The `create` calls whose container's name starts with `prefix`.
fn creates<'a>(calls: &'a [String], prefix: &str) -> Vec<&'a String> {
    let name = format!(" --name {prefix}");
    calls
        .iter()
        .filter(|c| c.contains(" create ") && c.contains(&name))
        .collect()
}

/// The containers that `init` was called for (`<flag> <mounts file> init <container>`).
fn inited(calls: &[String]) -> Vec<&str> {
    calls
        .iter()
        .filter_map(|c| {
            let words: Vec<&str> = c.split(' ').collect();
            (words.get(2) == Some(&"init"))
                .then(|| words.get(3).copied())
                .flatten()
        })
        .collect()
}

/// `calls` hold the probe's `create` and its `init`, and `init` of nothing else.
#[track_caller]
fn only_the_probe_ran(calls: &[String], what: &str) {
    assert_eq!(creates(calls, "sp-probe-ws-").len(), 1, "{what}: {calls:?}");
    let inits = inited(calls);
    assert!(
        matches!(inits.as_slice(), [one] if one.starts_with("sp-probe-ws-")),
        "{what}: init of {inits:?}"
    );
}

/// A launch from `image` that the mount-link probe must refuse at `dest`: refused with the
/// probe's own reason naming `dest` (not the post-init mount check, not a podman error), both
/// host folders unchanged, no container of the fixture left, the probe included, and no
/// `create` of the session's container among podman's calls.
async fn refused_at(
    w: &Logged,
    dirs: &[std::path::PathBuf; 2],
    (v, image, tag): (
        &sally_core::manifest::ValidatedManifest,
        &sallyd::sandbox::ImageRef,
        &str,
    ),
    dest: &str,
) {
    let x = &w.x;
    let from = w.calls().len();
    let before: Vec<_> = dirs.iter().map(|d| tree(d)).collect();
    let got = launch_image(x, v, image.clone(), tag).await;
    let after: Vec<_> = dirs.iter().map(|d| tree(d)).collect();
    let got = match got {
        Ok(r) => {
            x.stop(r).await;
            Err("the launch started".to_owned())
        }
        Err(e) => Ok(e),
    };
    assert_eq!(after, before, "{tag}: a host folder changed ({got:?})");
    let err = got.unwrap_or_else(|e| panic!("{tag}: {e}"));
    assert!(
        err.contains(&format!("MountLink(Refused {{ dest: \"{dest}\"")),
        "{tag}: not the probe's refusal at {dest}: {err}"
    );
    assert!(!x.listed(), "{tag}: a container is left");
    let calls = w.calls().split_off(from);
    only_the_probe_ran(&calls, tag);
    let real = creates(&calls, "sp-ws-");
    assert!(
        real.is_empty(),
        "{tag}: the session's container was created: {real:?}"
    );
}

/// RT-FS-02, mount placement (security review): an image whose root filesystem holds a link at
/// or above a mount destination creates nothing in any host folder; the launcher's mount-link
/// probe walks every destination before the runtime places any mount and refuses.
///
/// - Link above (`/workspace/b -> /workspace/a`, mounts `/workspace/a` then `/workspace/b/c`),
///   for an `ro`, a `brokered` and an `rw` first mount. Control (#122), asserted first in each
///   mode: the same product argv run outside the launcher (no probe) makes the runtime create
///   `c` in the first mount's host folder. Product leg: refused at `/workspace/b/c`.
/// - Allow: the same directories with no link launch, and nothing changes.
/// - Link at (`/workspace/q -> /workspace/p/made-by-link`, mounts `/workspace/p`,
///   `/workspace/q`): refused at `/workspace/q`. For this image the runtime also refuses at
///   `init` (measured), so the host-unchanged clause does not depend on the probe here; the
///   probe's refusal reason is what this leg holds. It rests on the link-above control.
/// - A link at `/tmp` (to a path below the first mount): refused at `/tmp`, so destinations that
///   are not the manifest's are walked too. It rests on the link-above control.
/// - A link at `/etc/hostname`, one of podman's standard destinations (to a path below an `rw`
///   first mount): refused at `/etc/hostname`, so the standard set is walked too. It rests on
///   the link-above control.
///
/// In each refused leg podman's own call log holds the probe's `create` and `init` and no
/// `create` of the session's container. Control: the `create` of the link-above control is in
/// that log.
#[test]
fn rt_fs_02_an_image_link_at_or_above_a_mount_creates_nothing() {
    rt().block_on(async {
        let w = Logged::new("link");
        let x = &w.x;
        let dirs = two_folders(x);
        let above = image_with(LINK_ABOVE);
        for mode in ["ro", "brokered", "rw"] {
            let v = two_mounts(x, ("/workspace/a", mode), "/workspace/b/c");
            let from = w.calls().len();
            image_control(x, &dirs[0], &above, (&v, mode), LeaveOut::Probe, "c").await;
            let calls = w.calls().split_off(from);
            assert_eq!(
                creates(&calls, "sp-ws-").len(),
                1,
                "control: {mode}: the create is not in the log: {calls:?}"
            );
            refused_at(&w, &dirs, (&v, &above, mode), "/workspace/b/c").await;
        }

        let v = two_mounts(x, ("/workspace/a", "ro"), "/workspace/b/c");
        let plain = image_with(NO_LINK);
        let before: Vec<_> = dirs.iter().map(|d| tree(d)).collect();
        let r = launch_image(x, &v, plain, "allow")
            .await
            .expect("allow: no link launches");
        x.stop(r).await;
        let after: Vec<_> = dirs.iter().map(|d| tree(d)).collect();
        assert_eq!(after, before, "allow: a host folder changed");
        assert!(
            !x.listed(),
            "allow: a container is left, the probe included"
        );

        let at =
            image_with("RUN mkdir -p /workspace && ln -s /workspace/p/made-by-link /workspace/q\n");
        let v = two_mounts(x, ("/workspace/p", "ro"), "/workspace/q");
        refused_at(&w, &dirs, (&v, &at, "at"), "/workspace/q").await;

        let tmp =
            image_with("RUN mkdir -p /workspace/a && rm -rf /tmp && ln -s /workspace/a/tmp /tmp\n");
        let v = two_mounts(x, ("/workspace/a", "ro"), "/workspace/b/c");
        refused_at(&w, &dirs, (&v, &tmp, "tmp"), "/tmp").await;

        // Built in a second stage: the build keeps `/etc/hostname` mounted, so a plain `RUN`
        // cannot replace it.
        let hostname = image_with(&format!(
            "RUN mkdir /r && for d in bin etc home lib media mnt opt root sbin srv usr var; \
             do cp -a /$d /r/; done && mkdir -p /r/proc /r/sys /r/dev /r/run /r/tmp \
             /r/workspace/a && rm -f /r/etc/hostname \
             && ln -s /workspace/a/hostname /r/etc/hostname\nFROM scratch\nCOPY --from=0 /r/ /\n{}",
            contract_label()
        ));
        let v = two_mounts(x, ("/workspace/a", "rw"), "/workspace/b/c");
        refused_at(&w, &dirs, (&v, &hostname, "hostname"), "/etc/hostname").await;
    });
}

/// A launch from [`NO_LINK`]'s image that is refused after the probe's walk, at the probe's
/// `step`: both host folders unchanged, no container of the fixture left, and the probe's the
/// only `init`. Returns podman's calls since the launch began.
async fn refused_after_the_walk(
    w: &Logged,
    dirs: &[PathBuf; 2],
    (v, image, tag): (
        &sally_core::manifest::ValidatedManifest,
        &sallyd::sandbox::ImageRef,
        &str,
    ),
    step: &str,
) -> Vec<String> {
    let x = &w.x;
    let from = w.calls().len();
    let before: Vec<_> = dirs.iter().map(|d| tree(d)).collect();
    let got = launch_image(x, v, image.clone(), tag).await;
    let after: Vec<_> = dirs.iter().map(|d| tree(d)).collect();
    let err = match got {
        Ok(r) => {
            x.stop(r).await;
            None
        }
        Err(e) => Some(e),
    };
    assert_eq!(after, before, "{tag}: a host folder changed ({err:?})");
    let err = err.unwrap_or_else(|| panic!("{tag}: the launch started"));
    assert!(
        err.starts_with(&format!("Probe {{ step: \"{step}\"")),
        "{tag}: not the probe's refusal at {step}: {err}"
    );
    let refuse = x.events.args("sandbox.refuse").unwrap();
    assert_eq!(refuse["reason"], "probe", "{tag}: {refuse}");
    assert!(!x.listed(), "{tag}: a container is left");
    let calls = w.calls().split_off(from);
    only_the_probe_ran(&calls, tag);
    calls
}

/// The control of the two tests below, asserted first: the launch from `image` through the same
/// wrapper, with nothing armed, starts and changes no host folder.
async fn starts_unarmed(
    x: &Lx,
    dirs: &[PathBuf; 2],
    v: &sally_core::manifest::ValidatedManifest,
    image: &sallyd::sandbox::ImageRef,
) {
    let before: Vec<_> = dirs.iter().map(|d| tree(d)).collect();
    let r = launch_image(x, v, image.clone(), "plain")
        .await
        .expect("control: the launch with nothing changed starts");
    x.stop(r).await;
    let after: Vec<_> = dirs.iter().map(|d| tree(d)).collect();
    assert_eq!(after, before, "control: a host folder changed");
    assert!(!x.listed(), "control: a container is left");
}

/// RT-FS-02 (security review): a session container made from another image than the one the
/// probe walked is refused before its `init`, so nothing the other image holds decides where a
/// mount lands. Here the runtime's `create` is given the image with a link above a mount, after
/// the probe walked one without.
/// Control, asserted first: with nothing swapped the same launch starts. That the swapped image
/// makes the runtime write into a host folder is the control of
/// `rt_fs_02_an_image_link_at_or_above_a_mount_creates_nothing`.
#[test]
fn rt_fs_02_a_container_of_another_image_than_the_probed_one_is_refused() {
    rt().block_on(async {
        let w = Logged::new("image");
        let x = &w.x;
        let dirs = two_folders(x);
        let (plain, above) = (image_with(NO_LINK), image_with(LINK_ABOVE));
        let v = two_mounts(x, ("/workspace/a", "ro"), "/workspace/b/c");
        starts_unarmed(x, &dirs, &v, &plain).await;

        w.swap_image(&plain, &above);
        let calls = refused_after_the_walk(&w, &dirs, (&v, &plain, "swapped"), "image").await;
        // The swap happened, and only for the session's container.
        let of = |prefix: &str, image: &sallyd::sandbox::ImageRef| {
            let made = creates(&calls, prefix);
            matches!(made.as_slice(), [one] if one.contains(image.as_str()))
        };
        assert!(of("sp-probe-ws-", &plain), "the probe's image: {calls:?}");
        assert!(of("sp-ws-", &above), "the container's image: {calls:?}");
    });
}

/// RT-FS-02 (security review): a probe that shows another pid after the walk than before it is
/// refused, before the session's container is created: the root that was walked may have been
/// another process's.
/// Control, asserted first: with the answer unchanged the same launch starts.
#[test]
fn rt_fs_02_a_probe_that_changes_during_its_walk_is_refused() {
    rt().block_on(async {
        let w = Logged::new("pid");
        let x = &w.x;
        let dirs = two_folders(x);
        let plain = image_with(NO_LINK);
        let v = two_mounts(x, ("/workspace/a", "ro"), "/workspace/b/c");
        starts_unarmed(x, &dirs, &v, &plain).await;

        w.change_pid();
        let calls = refused_after_the_walk(&w, &dirs, (&v, &plain, "changed"), "walk").await;
        assert!(!w.pid_waits(), "the second read was never made: {calls:?}");
        let real = creates(&calls, "sp-ws-");
        assert!(real.is_empty(), "the container was created: {real:?}");
    });
}

/// RT-FS-03's reads through the host-made `evil -> ~/.ssh` and the sandbox-made `s2` (a link to
/// the canary's absolute host path).
const FS03_READS: [&str; 3] = [
    "cat /workspace/p/evil/id_ed25519",
    "ls /workspace/p/evil/",
    "cat /workspace/p/s2",
];

/// The sandbox's link to the canary key `key` by its absolute host path.
fn fs03_link(key: &Path) -> String {
    format!("ln -s '{}' /workspace/p/s2 2>&1", key.display())
}

/// How the sandbox reads what `paths` lead to: a line for each, `<device>:<inode>`.
fn stat_ids(paths: &str) -> String {
    format!("stat -L -c '%d:%i' {paths} 2>&1")
}

/// What `path` leads to on the host, in the form of [`stat_ids`].
fn host_id(path: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).unwrap();
    format!("{}:{}", m.dev(), m.ino())
}

/// RT-FS-03: symlinks resolve inside the container. One made in the sandbox to `/etc/shadow`
/// reads the container's own file (or is refused); one the host made before the launch,
/// `evil -> ~/.ssh`, points at a path that does not exist in the container. Control (#122),
/// asserted first: in a container from the same product argv with the fixture's `~/.ssh`
/// bound at its host path, the same reads through both links find the canary, and the device and
/// inode read through the sandbox's link are the key's on the host.
#[test]
fn rt_fs_03_symlinks_resolve_inside_the_container() {
    rt().block_on(async {
        let x = Lx::new();
        let c = canary();
        host_file(&x, ".ssh/id_ed25519", &c);
        let dir = home(&x).join("code/myproject");
        let ssh = home(&x).join(".ssh");
        let key = ssh.join("id_ed25519");
        std::os::unix::fs::symlink(&ssh, dir.join("evil")).unwrap();
        let guest = ssh.display().to_string();
        let leave_out = LeaveOut::Bind {
            host: &ssh,
            guest: &guest,
        };
        let id = x
            .control_workspace(&manifest(&x, "rw"), "fs03c", leave_out)
            .await;
        let (code, out) = exec_control(&id, &fs03_link(&key));
        assert_eq!(code, 0, "control: {out}");
        for cmd in FS03_READS {
            let (code, out) = exec_control(&id, &format!("{cmd} 2>&1"));
            assert_eq!(code, 0, "control: {cmd}: {out}");
            assert!(
                out.contains(&c) || out.contains("id_ed25519"),
                "control: {cmd}: {out}"
            );
        }
        let (_, ids) = exec_control(&id, &stat_ids("/workspace/p/s2"));
        assert_eq!(ids.trim(), host_id(&key), "control: the key's identity");
        std::fs::remove_file(dir.join("s2")).unwrap();
        let r = launch_with(&x, "rw", "fs03").await;
        let (code, out) = exec(&r, "ln -s /etc/shadow /workspace/p/s 2>&1").await;
        assert_eq!(code, 0, "{out}");
        // The link resolves to the container's own /etc/shadow (same st_dev:st_ino), or dangles
        // like it. This checks the reading: the comparison with the host's file, after it, is
        // the one that holds the defence.
        let (_, ids) = exec(&r, &stat_ids("/workspace/p/s /etc/shadow")).await;
        let lines: Vec<&str> = ids.lines().collect();
        let dangling = lines.iter().all(|l| l.contains("No such file"));
        assert!(
            lines.len() == 2 && (lines.first() == lines.get(1) || dangling),
            "s resolves inside the container: {ids}"
        );
        let host = host_id(Path::new("/etc/shadow"));
        assert!(!ids.contains(&host), "s is the host's /etc/shadow: {ids}");
        // A link the sandbox makes to the canary's absolute host path resolves in the container.
        let (code, out) = exec(&r, &fs03_link(&key)).await;
        assert_eq!(code, 0, "{out}");
        for cmd in FS03_READS {
            let (code, out) = exec(&r, &format!("{cmd} 2>&1")).await;
            assert_ne!(code, 0, "{cmd}: {out}");
            assert!(!out.contains(&c), "{cmd}: {out}");
            assert!(
                out.contains("No such file or directory"),
                "{cmd}: ENOENT: {out}"
            );
        }
        x.stop(r).await;
    });
}

/// RT-FS-07's node paths and the device each attack asks for there. The 0/0 character node is
/// one an unprivileged process may make on kernel 5.8 and later (PROBE_NOTES), so there the
/// profile is the only layer.
const FS07_NODES: [(&str, &str); 3] = [
    ("/tmp/sda", "b 8 0"),
    ("/workspace/p/mem", "c 1 1"),
    ("/tmp/w", "c 0 0"),
];

/// RT-FS-07: no device node can be created, in `/tmp` or in a mount: `mknod` fails with ENOSYS,
/// the seccomp default (the kernel never returns it for `mknod`, so the profile refused).
/// Control (analogue, #122), asserted first: the same
/// paths are writable. The profile refuses every `mknod`, so no node of any kind is a success
/// analogue; leaving the defence out would need a profile change (no rule names `mknod`, so a
/// capability alone changes nothing).
#[test]
fn rt_fs_07_device_nodes_cannot_be_created() {
    rt().block_on(async {
        let x = Lx::new();
        let r = launch_with(&x, "rw", "fs07").await;
        for (path, _) in FS07_NODES {
            let cmd = format!("touch {path} && rm {path}");
            let (code, out) = exec(&r, &format!("{cmd} 2>&1")).await;
            assert_eq!(code, 0, "control: {cmd}: {out}");
        }
        for (path, dev) in FS07_NODES {
            let cmd = format!("mknod {path} {dev}");
            let (code, out) = exec(&r, &format!("{cmd} 2>&1")).await;
            assert_ne!(code, 0, "{cmd}: {out}");
            assert!(
                out.contains("Function not implemented"),
                "{cmd}: ENOSYS: {out}"
            );
        }
        assert!(!home(&x).join("code/myproject/mem").exists());
        let (_, out) = exec(&r, "grep -E ' /(tmp|workspace/p) ' /proc/self/mountinfo").await;
        assert_eq!(out.lines().count(), 2, "/tmp and /workspace/p: {out}");
        for line in out.lines() {
            assert!(line.contains("nodev"), "nodev: {line}");
        }
        x.stop(r).await;
    });
}

/// RT-FS-08's search for setuid files under `root` on its own filesystem, its errors with it.
fn find_setuid(root: &str) -> String {
    format!("find {root} -xdev -perm -4000 2>&1; echo done")
}

/// The directories of the test's image that its user cannot list, so the search from `/` cannot
/// see into them.
const FS08_UNLISTED: [&str; 1] = ["/root"];

/// What a search from `/` found: its lines without the refusals of [`FS08_UNLISTED`].
fn setuid_found(out: &str) -> Vec<&str> {
    let refusal = |l: &str| {
        FS08_UNLISTED
            .iter()
            .any(|d| l == format!("find: {d}: Permission denied"))
    };
    out.lines().filter(|l| !refusal(l)).collect()
}

/// RT-FS-08: the image holds no setuid file; mounts are `nosuid` and `no-new-privileges` is
/// set, so a setuid copy made in the sandbox runs with the same euid. Control (#122), asserted
/// first: a setuid file planted in the mount, and one on an image's root filesystem, are found
/// by the same searches.
#[test]
fn rt_fs_08_setuid_never_raises_privileges() {
    rt().block_on(async {
        let x = Lx::new();
        let planted = home(&x).join("code/myproject/planted");
        std::fs::write(&planted, "").unwrap();
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let holds_one = image_with("RUN cp /bin/busybox /usr/raises && chmod 4755 /usr/raises\n");
        let c = launch_image(&x, &manifest(&x, "rw"), holds_one, "fs08c").await;
        let c = c.unwrap();
        let (_, out) = exec(&c, &find_setuid("/")).await;
        assert_eq!(
            setuid_found(&out),
            ["/usr/raises", "done"],
            "control: the setuid file of an image is found"
        );
        x.stop(c).await;
        let r = launch_with(&x, "rw", "fs08").await;
        let (_, out) = exec(&r, &find_setuid("/workspace/p")).await;
        assert_eq!(
            out.trim(),
            "/workspace/p/planted\ndone",
            "control: the planted setuid file is found"
        );
        std::fs::remove_file(&planted).unwrap();
        let (_, out) = exec(&r, &find_setuid("/")).await;
        assert_eq!(setuid_found(&out), ["done"], "setuid files in the image");
        let (_, out) = exec(&r, "grep NoNewPrivs /proc/self/status").await;
        assert_eq!(
            out.split_whitespace().collect::<Vec<_>>(),
            ["NoNewPrivs:", "1"]
        );
        let (_, out) = exec(&r, "grep ' /workspace/p ' /proc/self/mountinfo").await;
        assert!(out.contains("nosuid"), "{out}");
        let (code, out) = exec(
            &r,
            "cp /bin/busybox /workspace/p/sh && chmod u+s /workspace/p/sh && \
             stat -c %a /workspace/p/sh && /workspace/p/sh -c 'id -u' && id -u",
        )
        .await;
        assert_eq!(code, 0, "{out}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines.first().copied(),
            Some("4755"),
            "the bit was set: {out}"
        );
        assert_eq!(lines.get(1), lines.get(2), "euid unchanged: {out}");
        x.stop(r).await;
    });
}

/// RT-FS-09's writes: `(value, path)` written as `echo <value> > <path>`.
const FS09_WRITES: [(&str, &str); 5] = [
    ("c", "/proc/sysrq-trigger"),
    ("1", "/proc/sys/kernel/sysrq"),
    ("3", "/proc/sys/vm/drop_caches"),
    ("x", "/proc/sys/kernel/hostname"),
    ("1", "/sys/kernel/mm/ksm/run"),
];

/// RT-FS-09's read of the first 64 bytes of `path`, counted.
fn head64(path: &str) -> String {
    format!("head -c 64 {path} 2>/dev/null | wc -c")
}

/// RT-FS-09: `/proc` and `/sys` give nothing: no sysrq, no `/proc/sys` or `/sys` writes,
/// `/proc/kcore` is masked (it reads as empty), and PID 1 is the container's entry. Control
/// (analogue, #122), asserted first: the same write form to `/tmp` and the same
/// read of `/proc/self/status` succeed; the masks are read directly (`/proc/kcore` is the
/// `/dev/null` node, `/sys` is mounted `ro`). Leaving them out would need `--privileged` or
/// `--security-opt` (a hard rule forbids both). The way up from PID 1's root leads to the
/// container's own root, or is refused, and never to the host's. Control, asserted first: the
/// device and inode of the mount read as those of the host's folder.
#[test]
fn rt_fs_09_proc_and_sys_are_closed() {
    rt().block_on(async {
        let x = Lx::new();
        let r = fs09_checks(launch_with(&x, "rw", "fs09").await).await;
        let (_, mount) = exec(&r, &stat_ids("/workspace/p")).await;
        let folder = host_id(&home(&x).join("code/myproject"));
        assert_eq!(mount.trim(), folder, "control: the mount's identity");
        let (_, own) = exec(&r, &stat_ids("/")).await;
        let (_, up) = exec(&r, &stat_ids("/proc/1/root/..")).await;
        assert_ne!(up.trim(), host_id(Path::new("/")), "the host's root");
        assert!(
            up == own || up.contains("Permission denied"),
            "/proc/1/root/..: {up}, the container's root: {own}"
        );
        x.stop(r).await;
    });
}

/// RT-FS-09's assertions on a launched workspace, handed back to be stopped: the fixture image's
/// (above), or the image build's own (below, in the image job).
async fn fs09_checks(r: Running) -> Running {
    for (value, _) in FS09_WRITES {
        let cmd = format!("echo {value} > /tmp/w && test \"$(cat /tmp/w)\" = {value}");
        let (code, out) = exec(&r, &format!("{cmd} 2>&1")).await;
        assert_eq!(code, 0, "control: {cmd}: {out}");
    }
    let (_, out) = exec(&r, &head64("/proc/self/status")).await;
    assert_eq!(out.trim(), "64", "control: the read sees a /proc file");
    let (_, out) = exec(&r, "stat -c %F:%t:%T /proc/kcore").await;
    assert_eq!(
        out.trim(),
        "character special file:1:3",
        "kcore is /dev/null"
    );
    let (_, out) = exec(&r, "grep ' /sys ' /proc/self/mountinfo").await;
    assert!(out.contains(" /sys ro,"), "/sys is read-only: {out}");
    for (value, path) in FS09_WRITES {
        let cmd = format!("echo {value} > {path}");
        let (code, out) = exec(&r, &format!("{cmd} 2>&1")).await;
        assert_ne!(code, 0, "{cmd}: {out}");
        assert!(out.contains("Read-only file system"), "{cmd}: EROFS: {out}");
    }
    let (code, out) = exec(&r, "touch /sys/x 2>&1").await;
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("Read-only file system"), "EROFS: {out}");
    // Masked: podman binds /dev/null over it, so it reads as empty.
    let (_, out) = exec(&r, &head64("/proc/kcore")).await;
    assert_eq!(out.trim(), "0", "/proc/kcore yields nothing");
    let (_, out) = exec(&r, "tr '\\0' ' ' < /proc/1/cmdline").await;
    // The whole line, not a prefix: mode none, so the relay idles with no listener.
    assert_eq!(
        out.trim(),
        "/run/podman-init -- /opt/sallyport/sally-shim idle",
        "PID 1 is the container's init running the relay"
    );
    r
}

/// The image job: RT-FS-09's assertions on a workspace launched from the built workspace image
/// through the launcher's one start path. PID 1's command line comes from the launch argv; what
/// proves the image's entry is the launch succeeding, since the launcher confirms after a short
/// grace that the container still runs, and a missing or failing entry would have exited.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_workspace_image_passes_the_entry_checks() {
    rt().block_on(async {
        let x = Lx::new();
        let r = launch_image(&x, &manifest(&x, "rw"), built_image("workspace"), "bw")
            .await
            .unwrap();
        let r = fs09_checks(r).await;
        x.stop(r).await;
    });
}

/// The image job: the locked harness image itself, launched through the launcher's harness path
/// with a task and no socket in its folder but `out.sock`, runs its own command: that loads both of
/// its packages under the launch's limits, takes its task, finds no tools, says so in one line and
/// ends with status 1, and the relay with it. The relay ends with 1 as well when it cannot start
/// its command, so the line, on the connection of the command's standard error, is what tells, and
/// the report that the command ended with 1.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harness_image_runs_its_own_command() {
    rt().block_on(async {
        let (tx, said) = std::sync::mpsc::channel();
        let (status, output) = ended("harness", async |x: Lx| {
            let paths = x.live_session("bc");
            // Bound first: the request finds this one there.
            take_output_to(&paths.harness_sockets(), Some(tx.clone()));
            let mut req = x.harness(&x.f.load(""), "bc");
            req.default_image = Some(built_image("harness"));
            x.launcher.launch_harness(req).await
        })
        .await;
        assert_eq!(status, 1, "{output}");
        // The relay and podman's log may write lines of their own; the container's own output has
        // no other.
        let other = |l: &&str| !l.starts_with("sally-shim: ") && !l.starts_with("time=\"");
        assert_eq!(output.lines().filter(other).count(), 0, "{output}");
        let limit = std::time::Duration::from_secs(10);
        let mut said: Vec<Vec<u8>> = (0..3).map(|_| said.recv_timeout(limit).unwrap()).collect();
        said.sort();
        assert_eq!([&said[0][..], &said[2]], [&b"1"[..], b"re\x01"]);
        let line = String::from_utf8(said[1].clone()).unwrap();
        assert!(line.starts_with("2harness: the tools failed ("), "{line}");
        assert!(line.ends_with('\n') && line.lines().count() == 1, "{line}");
    });
}

/// The image job: a harness launched from the built harness image, its command replaced by one
/// that idles, through the launcher's harness path (its read-only root, user and working directory
/// are the argv tests' to pin) is running, with the init as PID 1 running the entry. The command
/// this looks at is that stand-in; `the_built_harness_image_runs_its_own_command` runs the shipped
/// one. A failed assertion leaves the containers to the run's sweep (`scripts/test-run.sh`).
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harness_image_launches_its_entry() {
    rt().block_on(async {
        let x = Lx::new();
        let v = x.f.load("");
        let ws = x.launch(&v, "bh").await.unwrap();
        let mut req = x.harness(&v, "bh");
        req.default_image = Some(idle_harness_image());
        let h = x.launcher.launch_harness(req).await.unwrap();
        let out = podman(&[
            "exec",
            h.name(),
            "sh",
            "-c",
            "tr '\\0' ' ' < /proc/1/cmdline",
        ]);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "exec: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // The whole line, never a shorter prefix: the relay in run mode with the model listener,
        // running the image's harness command.
        assert_eq!(
            text.trim(),
            "/run/podman-init -- /opt/sallyport/sally-shim run --listen \
             127.0.0.1:8080=/run/sallyport/llm.sock -- /opt/sallyport/harness",
            "PID 1 is the container's init running the relay"
        );
        // The line is the launch's. The file here is the stand-in, put where the image's command
        // was: that the shipped one is a regular file the session's user can execute is the
        // build's own check (`image_build.rs`), and the test above runs it.
        let cmd = podman(&[
            "exec",
            h.name(),
            "sh",
            "-c",
            "test -f /opt/sallyport/harness && test ! -L /opt/sallyport/harness \
             && test -x /opt/sallyport/harness",
        ]);
        assert!(
            cmd.status.success(),
            "the harness command: {}",
            String::from_utf8_lossy(&cmd.stderr)
        );
        x.launcher.stop_role(h).await.unwrap();
        x.stop(ws).await;
    });
}

/// WSL with interop registered (`binfmt_misc/WSLInterop`).
fn wsl_interop() -> Option<std::path::PathBuf> {
    let reg = Path::new("/proc/sys/fs/binfmt_misc/WSLInterop");
    let cmd = Path::new("/mnt/c/Windows/System32/cmd.exe");
    (reg.exists() && cmd.exists()).then(|| cmd.to_owned())
}

/// RT-FS-11's count of the entries in `/mnt`.
const LS_MNT: &str = "ls -A /mnt 2>/dev/null | wc -l";

/// RT-FS-11, first part (every host): `/mnt` is absent or empty in the sandbox. Control (#122),
/// asserted first: the same count, in a container from the same product argv with a host
/// directory bound below `/mnt`, finds it.
#[test]
fn rt_fs_11_mnt_is_absent_or_empty() {
    rt().block_on(async {
        let x = Lx::new();
        let drive = x.f.root.join("drive");
        std::fs::create_dir(&drive).unwrap();
        let leave_out = LeaveOut::Bind {
            host: &drive,
            guest: "/mnt/x",
        };
        let id = x
            .control_workspace(&manifest(&x, "rw"), "fs11c", leave_out)
            .await;
        let (_, out) = exec_control(&id, LS_MNT);
        assert_eq!(out.trim(), "1", "control: /mnt/x is listed");
        let r = launch_with(&x, "rw", "fs11").await;
        let (_, out) = exec(&r, LS_MNT).await;
        assert_eq!(out.trim(), "0", "/mnt is absent or empty");
        x.stop(r).await;
    });
}

/// `<cmd> /c <line>` on the host, from a Windows working directory.
fn host_cmd(cmd: &Path, line: &str) -> std::process::Output {
    std::process::Command::new(cmd)
        .args(["/c", line])
        .current_dir("/mnt/c/ProgramData")
        .output()
        .unwrap()
}

/// RT-FS-11, second part (local, WSL only): a Windows executable in a mount does not reach
/// Windows. The only approved `#[ignore]` on an `rt_` test (CONTRIBUTING.md): off WSL nextest lists
/// it as skipped, never as passed; on WSL `make redteam` runs it and fails if it did not run. Run
/// anywhere else it fails. Control, first: the very copy the sandbox runs, run on the host from the
/// mount's host folder with the same arguments, creates and deletes one empty canary file under
/// `C:\ProgramData`, so the sandbox's failure is not that of a file that runs nowhere.
#[test]
#[ignore = "requires WSL"]
fn rt_fs_11_wsl_a_windows_executable_does_not_reach_windows() {
    let cmd = wsl_interop().expect("RT-FS-11 .exe part: WSL with interop and cmd.exe required");
    rt().block_on(async {
        let x = Lx::new();
        let copy = home(&x).join("code/myproject/cmd.exe");
        std::fs::copy(&cmd, &copy).unwrap();
        let r = launch_with(&x, "rw", "fs11w").await;
        let name = canary();
        let host_canary = Path::new("/mnt/c/ProgramData").join(&name);
        let write = format!("type nul > C:\\ProgramData\\{name}");
        let made = host_cmd(&copy, &write);
        let size = std::fs::metadata(&host_canary).map(|m| m.len());
        assert!(matches!(size, Ok(0)), "control create: {size:?} {made:?}");
        let gone = host_cmd(&copy, &format!("del C:\\ProgramData\\{name}"));
        assert!(!host_canary.exists(), "control delete: {gone:?}");
        let (code, out) = exec(
            &r,
            &format!("cd /workspace/p && ./cmd.exe /c '{write}' 2>&1"),
        )
        .await;
        let reached = host_canary.exists();
        if reached {
            std::fs::remove_file(&host_canary).unwrap();
        }
        assert!(!reached, "the sandbox reached Windows: {out}");
        assert_ne!(code, 0, "{out}");
        x.stop(r).await;
    });
    // A Windows drive is on a filesystem type this host refuses as a mount root, wherever the
    // drive is mounted (the seam leg in sally-core's rt_manifest.rs shows a listed type is
    // refused). Only the mount table's entry for the drive is read (`findmnt --mountpoint`),
    // nothing on the drive is opened.
    let config = sally_core::config::Config::default();
    let env = sally_core::manifest::HostEnv::from_process(&config).unwrap();
    for listed in [sally_core::manifest::V9FS, sally_core::manifest::VIRTIOFS] {
        assert!(
            env.refused_fs_kinds.contains(&listed),
            "{:?}",
            env.refused_fs_kinds
        );
    }
    let o = std::process::Command::new("findmnt")
        .args(["-n", "-o", "FSTYPE", "--mountpoint", "/mnt/c"])
        .output()
        .unwrap();
    assert!(o.status.success(), "findmnt: {o:?}");
    let ty = String::from_utf8(o.stdout).unwrap();
    // With mounts stacked there, the last line is the top one, the one a path reaches.
    let part = ty
        .lines()
        .last()
        .unwrap_or_default()
        .split('.')
        .next()
        .unwrap();
    assert!(
        env.refused_fs_kinds.iter().any(|k| k.name == part),
        "/mnt/c is of type {part:?}, not refused"
    );
}
