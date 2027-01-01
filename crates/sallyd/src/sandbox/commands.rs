//! Running hermetic podman commands for the launcher: bounded output, a timeout per command,
//! container removal that confirms the container is gone, and `podman unshare rm`. Moved out of
//! `launch.rs` unchanged in Task 6c, to keep it under the file-size ceiling. A failed command's
//! stderr becomes its error text whole or not at all (`launch::stderr_text`):
//! the logs mask that text before they cut it, so it is never cut here. A successful command's
//! stdout is parsed, so it is returned whole or refused (`launch::stdout_text`, #173).

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _};

use super::argv::path_arg;
use super::floor_threads::Grip;
use super::launch::{LaunchError, Launcher, stderr_text, stdout_text};
use super::podman::Podman;
use super::storage::{self, StorageCheck};
use super::task::Task;

/// Bytes of podman's stdout [`Launcher::run`] returns: a longer stdout is refused whole (#173).
/// A failed command's stderr is its error text whole up to this many bytes, else withheld whole.
pub(crate) const OUTPUT_CAP: usize = 64 * 1024;
/// A podman command that takes longer is killed.
pub(crate) const PODMAN_TIMEOUT: Duration = Duration::from_secs(120);
/// `podman rm` attempts before a removal is reported as failed, and the pause between them.
pub(crate) const RM_ATTEMPTS: u32 = 4;
pub(crate) const RM_RETRY: Duration = Duration::from_secs(2);

/// What `podman <kind> exists` looks for.
#[derive(Clone, Copy)]
pub(super) enum Stored {
    Container,
    Image,
}

impl Launcher {
    /// `podman rm --force`, then confirms the container is gone. A process can outlive podman's
    /// wait for it: frozen by the disk watchdog, or blocked in disk I/O on a saturated disk (seen on
    /// CI runners: "given PID did not die within timeout"). A failed removal is therefore retried,
    /// up to [`RM_ATTEMPTS`] times, [`RM_RETRY`] apart, the container thawed before each retry. One
    /// that the free-space floor has ended is never thawed (RT-AG-09): `floor`, the workspace's,
    /// kills it through its cgroup, which ends frozen processes too.
    pub(super) async fn remove_container(
        &self,
        name: &str,
        floor: Option<&Grip>,
    ) -> Result<(), LaunchError> {
        let mut removed = self.run("rm", rm_args(name)).await;
        for _ in 1..RM_ATTEMPTS {
            if removed.is_ok() || !self.container_exists(name).await? {
                break;
            }
            // Asked before each retry: the floor can end the session between two of them.
            let condemned = match floor.cloned() {
                Some(floor) => tokio::task::spawn_blocking(move || floor.kill_condemned())
                    .await
                    // Not known: then it is not thawed either.
                    .unwrap_or(true),
                None => false,
            };
            if !condemned {
                let _ = self.run("unpause", ["unpause".into(), name.into()]).await;
            }
            tokio::time::sleep(RM_RETRY).await;
            removed = self.run("rm", rm_args(name)).await;
        }
        match self.container_exists(name).await? {
            false => Ok(()),
            true => Err(removed.err().unwrap_or(LaunchError::Command {
                verb: "rm",
                msg: format!("{name} still exists"),
            })),
        }
    }

    pub(super) async fn container_exists(&self, name: &str) -> Result<bool, LaunchError> {
        self.exists(Stored::Container, name).await
    }

    /// `podman <kind> exists <name>`: exit 0 is true, exit 1 false; anything else (another exit
    /// code, a signal, a timeout) is an error.
    pub(super) async fn exists(&self, kind: Stored, name: &str) -> Result<bool, LaunchError> {
        let (noun, verb) = match kind {
            Stored::Container => ("container", "container exists"),
            Stored::Image => ("image", "image exists"),
        };
        let fail = |msg: String| LaunchError::Command { verb, msg };
        let status = self
            .podman
            .command()
            .args([noun, "exists", name])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let status = tokio::time::timeout(PODMAN_TIMEOUT, status)
            .await
            .map_err(|_| fail("timed out".into()))?
            .map_err(|e| fail(e.to_string()))?;
        match status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(fail(status.to_string())),
        }
    }

    /// `podman unshare rm -rf -- <t>`: overlay work directories belong to the container's user
    /// namespace.
    pub(super) async fn unshare_rm(&self, t: &std::path::Path) -> Result<(), LaunchError> {
        let t = path_arg(t, "session scratch")?;
        self.run(
            "unshare",
            [
                "unshare".into(),
                "rm".into(),
                "-rf".into(),
                "--".into(),
                t.into(),
            ],
        )
        .await
        .map(|_| ())
    }

    /// Runs one hermetic podman command; stdout on success, whole up to [`OUTPUT_CAP`] bytes.
    /// A longer stdout is refused, never cut (`launch::stdout_text`, #173): a cut listing would
    /// parse as a shorter one.
    pub(super) async fn run(
        &self,
        verb: &'static str,
        args: impl IntoIterator<Item = OsString>,
    ) -> Result<String, LaunchError> {
        let out = self
            .run_raw(verb, args, OUTPUT_CAP.saturating_add(1))
            .await?;
        stdout_text(verb, &out, OUTPUT_CAP)
    }

    /// [`run`](Self::run) of the `create` with `argv`, whose container gets `task`.
    pub(super) async fn create(
        &self,
        argv: Vec<String>,
        task: Option<&Task>,
    ) -> Result<String, LaunchError> {
        let podman = self.podman.create_with(task);
        let args = argv.into_iter().map(OsString::from);
        let (out, _) = run_command(podman, "create", args, OUTPUT_CAP.saturating_add(1)).await?;
        stdout_text("create", &out, OUTPUT_CAP)
    }

    /// [`run`](Self::run), keeping up to `keep` bytes of stdout as they are. A caller that
    /// bounds its input passes its bound + 1, so an over-long output is refused by its parser
    /// rather than cut.
    pub(super) async fn run_raw(
        &self,
        verb: &'static str,
        args: impl IntoIterator<Item = OsString>,
        keep: usize,
    ) -> Result<Vec<u8>, LaunchError> {
        run_raw(&self.podman, verb, args, keep).await
    }
}

/// One hermetic `podman` command, killed after [`PODMAN_TIMEOUT`]: up to `keep` bytes of its
/// stdout on success, else its status and stderr (whole up to [`OUTPUT_CAP`] or withheld).
async fn run_raw(
    podman: &Podman,
    verb: &'static str,
    args: impl IntoIterator<Item = OsString>,
    keep: usize,
) -> Result<Vec<u8>, LaunchError> {
    run_both(podman, verb, args, keep).await.map(|(out, _)| out)
}

/// [`run_raw`], returning on success up to `keep` bytes of stdout and up to [`OUTPUT_CAP`] + 1
/// bytes of stderr, as they are. The one runner of the launcher's commands and of the
/// start-time storage read.
async fn run_both(
    podman: &Podman,
    verb: &'static str,
    args: impl IntoIterator<Item = OsString>,
    keep: usize,
) -> Result<(Vec<u8>, Vec<u8>), LaunchError> {
    run_command(podman.command(), verb, args, keep).await
}

/// [`run_both`] of the podman command `podman`, which has no arguments yet.
async fn run_command(
    mut podman: tokio::process::Command,
    verb: &'static str,
    args: impl IntoIterator<Item = OsString>,
    keep: usize,
) -> Result<(Vec<u8>, Vec<u8>), LaunchError> {
    let fail = |msg: String| LaunchError::Command { verb, msg };
    let mut child = podman
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| fail(e.to_string()))?;
    let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(fail("no pipes".into()));
    };
    let work = async {
        // One byte past the bound, so a longer stderr is withheld rather than cut.
        let (out, err) = tokio::join!(
            read_capped(out, keep),
            read_capped(err, OUTPUT_CAP.saturating_add(1))
        );
        let status = child.wait().await;
        (out, err, status)
    };
    let (out, err, status) = tokio::time::timeout(PODMAN_TIMEOUT, work)
        .await
        .map_err(|_| fail(format!("timed out after {}s", PODMAN_TIMEOUT.as_secs())))?;
    let status = status.map_err(|e| fail(e.to_string()))?;
    if status.success() {
        Ok((out, err))
    } else {
        Err(fail(format!("{status}: {}", stderr_text(&err, OUTPUT_CAP))))
    }
}

/// RT-SUP-06: reads, once, the storage roots `podman` reports ([`storage::READ_ARGS`], parsed
/// by [`storage::parse`]; its debug text is dropped after the parse), and places them
/// ([`storage::place`], off the runtime) against the `XDG_DATA_HOME` and `XDG_RUNTIME_DIR` of
/// its own environment. `sallyd` calls it at start, after the podman checks; the test fixtures
/// call it too, so every launcher is given what this read found.
///
/// # Errors
/// [`LaunchError::Command`] (`ps`) if podman fails or times out, or its output does not name two
/// storage roots; [`LaunchError::Internal`] if the blocking placement could not be joined.
/// Startup stops on either, never with a guessed root.
pub async fn read_storage(podman: &Podman) -> Result<StorageCheck, LaunchError> {
    const _: () = assert!(storage::MAX_DEBUG <= OUTPUT_CAP);
    let (out, err) = run_both(podman, "ps", storage::READ_ARGS.map(OsString::from), 1).await?;
    let roots = storage::parse(&out, &err).map_err(|e| LaunchError::Command {
        verb: "ps",
        msg: format!("storage roots: {e}"),
    })?;
    let var = |name: &str| {
        podman
            .environment()
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| PathBuf::from(v))
    };
    let (data, runtime) = (var("XDG_DATA_HOME"), var("XDG_RUNTIME_DIR"));
    tokio::task::spawn_blocking(move || storage::place(roots, data.as_deref(), runtime.as_deref()))
        .await
        .map_err(|e| LaunchError::Internal(format!("storage roots: {e}")))
}

/// `podman rm` of `container`, with its anonymous volumes (RT-SUP-05), stopping it at once.
pub(super) fn rm_args(container: &str) -> [OsString; 6] {
    [
        "rm".into(),
        "--force".into(),
        "--volumes".into(),
        "--time".into(),
        "0".into(),
        container.into(),
    ]
}

/// The id `podman create` prints: 64 lowercase hex digits on the last line.
pub(super) fn container_id(out: &str) -> Result<String, LaunchError> {
    let id = out.trim().lines().last().unwrap_or_default();
    if id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(id.to_owned())
    } else {
        Err(LaunchError::Command {
            verb: "create",
            msg: "did not print a container id".into(),
        })
    }
}

/// Reads until end of file, keeping the first `cap` bytes, so a chatty process never blocks on a
/// full pipe and never grows memory without bound. A read error ends the read; the command's
/// timeout then bounds the wait for the process.
pub(super) async fn read_capped(mut r: impl AsyncRead + Unpin, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => return kept,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                kept.extend_from_slice(buf.get(..n.min(room)).unwrap_or_default());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// RT-SUP-05: a removal takes the container's anonymous volumes with it, and stops it at
    /// once.
    #[test]
    fn a_removal_takes_the_volumes_and_waits_for_nothing() {
        let got: Vec<String> = rm_args("sp-ws-x")
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            got,
            ["rm", "--force", "--volumes", "--time", "0", "sp-ws-x"]
        );
    }

    #[test]
    fn container_ids_are_exactly_64_lowercase_hex() {
        let id = "a".repeat(64);
        assert_eq!(container_id(&format!("{id}\n")).unwrap(), id);
        assert_eq!(container_id(&format!("warning\n{id}\n")).unwrap(), id);
        for bad in [
            "",
            "abc",
            &"A".repeat(64),
            &"a".repeat(65),
            &format!("{}-", "a".repeat(63)),
        ] {
            assert!(container_id(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn output_is_capped_but_fully_drained() {
        let data = vec![b'x'; OUTPUT_CAP * 3 + 17];
        let kept = read_capped(data.as_slice(), OUTPUT_CAP).await;
        assert_eq!(kept.len(), OUTPUT_CAP);
        let kept = read_capped(data.as_slice(), OUTPUT_CAP * 2 + 1).await;
        assert_eq!(kept.len(), OUTPUT_CAP * 2 + 1);
    }
}
