//! The images the image build wrote into `target/images/images.lock`, for the image job's tests
//! (`make images` first), and the client image derived from each for the rows whose probes need
//! clients a shipped image does not carry.
//!
//! A client image is the locked image, by digest, plus one layer of `COPY`s ([`CLIENTS`]): its
//! layers are the locked image's and one more, its config is the locked image's, and the added
//! layer holds the client files alone, each at a path the locked image lacks and under a name no
//! folder of its `PATH` holds. [`only_clients_added`] checks all of it before a test may use the
//! image. It is built by the image build's own `build_context`, through the helper and the mounts
//! file `make images` left beside the lock, so with the flags of the images themselves. It is
//! tagged as a test image of this run, never written to a lock, and nothing ships it.
//!
//! The harness's client image has one layer more below the clients: the harness's command, which
//! ends at once where no tools answer it, is replaced by one that idles, and
//! [`only_the_command_replaced`] checks that this layer changes nothing else. So these rows judge
//! the image's relay, sockets and mounts beside a command that does nothing. The shipped command
//! runs on the locked image itself: with no tools in `tests/escape.rs`, in a session with tools and
//! a model in `tests/control/agent_rows.rs`, and `tests/control/at_work.rs` looks at its container
//! meanwhile.

use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::Command;

use sallyd::sandbox::ImageRef;

use super::container::{
    BASE, HARNESS_PATH, PROBE, RemoveOnDrop, SHIM, STAND_IN, executable, image_run, podman,
    probe_binary, run_id, shim_binary,
};
use super::locks::lock;

/// The clients the rows' probes call, and where a client image holds them. The first three are
/// busybox, which acts as the command it is called by; it needs its loader, the fourth. All four
/// come from the pinned test base.
const CLIENTS: [&str; 6] = [
    "/usr/local/bin/nc",
    "/usr/local/bin/wget",
    "/usr/local/bin/kill",
    "/usr/lib/ld-musl-x86_64.so.1",
    SHIM,
    PROBE,
];

/// The repository's root, resolved: the helper takes the mounts file only by the path it gives
/// its own state.
fn repo() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::canonicalize(root).unwrap()
}

/// The image the image build wrote into `target/images/images.lock` under `key`, present in the
/// store. No lock, no entry or an image not in the store fails: never a fixture image instead.
pub fn built_image(key: &str) -> ImageRef {
    let lock = repo().join("target/images/images.lock");
    let text = std::fs::read_to_string(&lock)
        .unwrap_or_else(|e| panic!("{}: {e} (run make images first)", lock.display()));
    let value = text
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("no {key} in {}", lock.display()));
    let out = podman(&["image", "exists", value]);
    assert!(out.status.success(), "{value} is not in the store");
    ImageRef::parse(value).unwrap()
}

/// The built harness image with its command replaced by one that idles ([`STAND_IN`]), built once
/// per run and checked at every call: the command itself ends when its task has, or cannot begin,
/// and the relay and the container with it.
pub fn idle_harness_image() -> ImageRef {
    harness_image_with(STAND_IN)
}

/// The built harness image whose command gives up a tool call that has no answer after `seconds`,
/// built and checked as [`idle_harness_image`]: the shipped program, which sets no limit, with the
/// stock client's own one at the one place that calls a tool. Its packages are the image's.
#[allow(dead_code)] // Only the row of a cancelled call has a client that cancels.
pub fn impatient_harness_image(seconds: u32) -> ImageRef {
    const CALL: &str = "tools.call_tool(name, arguments)";
    let shipped = std::fs::read_to_string(repo().join("images/harness/harness")).unwrap();
    assert_eq!(shipped.matches(CALL).count(), 1, "the harness's one call");
    let limited = format!("tools.call_tool(name, arguments, read_timeout_seconds={seconds})");
    harness_image_with(&shipped.replace(CALL, &limited))
}

/// The built harness image with the text `command` as its command, and nothing else changed.
fn harness_image_with(command: &str) -> ImageRef {
    let built = built_image("harness");
    let text = format!("FROM {}\nCOPY harness {HARNESS_PATH}\n", built.as_str());
    let (image, _held) = derived_image_held(&text, &command, |context| {
        executable(&context.join("harness"), command.as_bytes());
    });
    if let Err(e) = only_the_command_replaced(&built, &image) {
        panic!("the harness image with another command: {e}");
    }
    image
}

/// The client image of [`built_image`]`(key)`, or for the harness of [`idle_harness_image`], built
/// once per run and checked at every call.
pub fn client_image(key: &str) -> ImageRef {
    let built = match key {
        "harness" => idle_harness_image(),
        _ => built_image(key),
    };
    let from = |path: &str, to: &str| format!("COPY --from={BASE} {path} {to}\n");
    let text = format!(
        "FROM {}\n{}{}{}{}COPY sally-shim {SHIM}\nCOPY probe {PROBE}\n",
        built.as_str(),
        from("/bin/busybox", CLIENTS[0]),
        from("/bin/busybox", CLIENTS[1]),
        from("/bin/busybox", CLIENTS[2]),
        from("/lib/ld-musl-x86_64.so.1", CLIENTS[3]),
    );
    let probe = std::fs::read(repo().join("tests/redteam/probe/probe.c")).unwrap();
    // Checked while the lock is held: one look at the image's layers at a time.
    let (image, _held) = derived_image_held(&text, &(probe, shim_binary()), |context| {
        executable(&context.join("sally-shim"), shim_binary());
        probe_binary(&context.join("probe"));
    });
    if let Err(e) = only_clients_added(&built, &image, &CLIENTS) {
        panic!("the client image of {key}: {e}");
    }
    image
}

/// An image of this run built from `containerfile` and what `fill` puts into its context
/// (`inputs`: what decides those files, so a changed one is built again), by the image build's own
/// `build_context`; built once per run. It is a test image: never in a lock, untagged with the
/// run's others.
pub fn derived_image(
    containerfile: &str,
    inputs: &impl Hash,
    fill: impl FnOnce(&Path),
) -> ImageRef {
    derived_image_held(containerfile, inputs, fill).0
}

/// [`derived_image`] and the test image's lock, still held: the caller must not take it again
/// before it lets this one go.
fn derived_image_held(
    containerfile: &str,
    inputs: &impl Hash,
    fill: impl FnOnce(&Path),
) -> (ImageRef, std::fs::File) {
    let contract = std::fs::read_to_string(repo().join("images/contract")).unwrap();
    let mut h = std::hash::DefaultHasher::new();
    (containerfile, &contract, inputs).hash(&mut h);
    let name = "localhost/sallyport-test";
    let tag = format!("{name}:{}-{:016x}", image_run(), h.finish());
    let held = lock("test-image", true);
    if !podman(&["image", "exists", &tag]).status.success() {
        build(&tag, containerfile, contract.trim_end(), fill);
    }
    let digest = inspect(&tag, "{{.Digest}}");
    (ImageRef::parse(&format!("{name}@{digest}")).unwrap(), held)
}

/// One `build_context` of `images/build.sh`, as `make images` calls it.
fn build(tag: &str, containerfile: &str, contract: &str, fill: impl FnOnce(&Path)) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("derived-image-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _removed = RemoveOnDrop(dir.clone());
    std::fs::write(dir.join("Containerfile"), containerfile).unwrap();
    fill(&dir);
    let out = Command::new("bash")
        .args(["-c", "source \"$1\" && shift && build_context \"$@\"", "sh"])
        .arg(repo().join("images/build.sh"))
        .arg(repo().join("target/images/helper"))
        .arg(repo().join("target/images/podman/mounts.conf"))
        .arg(&dir)
        .args([tag, contract])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "the derived image: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn inspect(image: &str, format: &str) -> String {
    let out = podman(&["image", "inspect", "--format", format, image]);
    assert!(
        out.status.success(),
        "inspect {image}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// Whether `client` is `built` plus exactly one layer holding exactly `files` (absolute paths):
/// the same layers below it, the same config, no other path added, changed or removed in podman's
/// own diff of the two (a folder on the way to a file always counts as changed there, so a new
/// mode on one does not show; a replaced file is a change that is no such folder), and no file
/// under a name that a folder of the config's `PATH` already holds in `built`.
pub fn only_clients_added(
    built: &ImageRef,
    client: &ImageRef,
    files: &[&str],
) -> Result<(), String> {
    let (config, diff) = one_layer_more(built, client)?;
    let mut expected: Vec<String> = files.iter().map(|f| format!("A {f}")).collect();
    for f in files {
        let folders = Path::new(f).ancestors().skip(1);
        expected.extend(
            folders
                .filter(|p| *p != Path::new("/"))
                .map(|p| format!("C {}", p.display())),
        );
    }
    expected.sort_unstable();
    expected.dedup();
    if diff != expected {
        return Err(format!("paths: {diff:?}, expected {expected:?}"));
    }
    shadows_nothing(built, &config, files)
}

/// Whether `idle` is `built` plus exactly one layer that changes the harness's command and nothing
/// else: the same layers below it, the same config, and in podman's own diff of the two the
/// command as a changed file and no other path, its folders included (a file put in another's place
/// changes none of them, where an added one does).
pub fn only_the_command_replaced(built: &ImageRef, idle: &ImageRef) -> Result<(), String> {
    let (_, diff) = one_layer_more(built, idle)?;
    let expected = [format!("C {HARNESS_PATH}")];
    if diff != expected {
        return Err(format!("paths: {diff:?}, expected {expected:?}"));
    }
    Ok(())
}

/// The config the two images share and podman's own diff of them, sorted; or why `above` is not
/// `below` plus exactly one layer with the config unchanged.
fn one_layer_more(below: &ImageRef, above: &ImageRef) -> Result<(String, Vec<String>), String> {
    let layers = |i: &ImageRef| -> Vec<String> {
        serde_json::from_str(&inspect(i.as_str(), "{{json .RootFS.Layers}}")).unwrap()
    };
    let (under, all) = (layers(below), layers(above));
    if all.len() != under.len() + 1 || !all.starts_with(&under) {
        return Err(format!("layers: {all:?}, over {under:?}"));
    }
    let config = |i: &ImageRef| inspect(i.as_str(), "{{json .Config}}");
    let (want, got) = (config(below), config(above));
    if got != want {
        return Err(format!("config: {got}, of an image with {want}"));
    }
    let out = podman(&["image", "diff", above.as_str(), below.as_str()]);
    assert!(
        out.status.success(),
        "image diff: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut diff: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    diff.sort_unstable();
    Ok((want, diff))
}

/// No folder of `config`'s `PATH` holds one of `files`' names in `built`, a dangling link
/// included.
fn shadows_nothing(built: &ImageRef, config: &str, files: &[&str]) -> Result<(), String> {
    let config: serde_json::Value = serde_json::from_str(config).unwrap();
    let path = config["Env"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|e| e.as_str()?.strip_prefix("PATH="))
        .ok_or("no PATH in the config")?;
    let names = files.iter().map(|f| {
        let name = Path::new(f).file_name().unwrap();
        name.to_str().unwrap()
    });
    let candidates: Vec<String> = names
        .flat_map(|n| path.split(':').map(move |d| format!("{d}/{n}")))
        .collect();
    // `sh` is looked for too, by the same test: it must be found, or the look proves nothing.
    let script =
        "for f in \"$@\"; do if [ -e \"$f\" ] || [ -L \"$f\" ]; then echo \"$f\"; fi; done";
    // A name the run's sweep finds, should the test be killed here.
    let name = format!(
        "--name=sp-probe-ws-t{}-path-{}",
        run_id(),
        std::process::id()
    );
    let mut args = vec![
        "run",
        "--rm",
        &name,
        "--pull=never",
        "--network=none",
        "--cap-drop=all",
        "--read-only",
        "--entrypoint=",
        built.as_str(),
        "sh",
        "-c",
        script,
        "sh",
        "/bin/sh",
    ];
    args.extend(candidates.iter().map(String::as_str));
    let out = podman(&args);
    // A look that ended early would read as "nothing found".
    assert!(
        out.status.success(),
        "the look for shadowed names: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let found = String::from_utf8_lossy(&out.stdout).into_owned();
    match found.trim().strip_prefix("/bin/sh") {
        Some("") => Ok(()),
        Some(held) => Err(format!("on the PATH already: {}", held.trim())),
        None => panic!(
            "control: /bin/sh was not found: {found} {}",
            String::from_utf8_lossy(&out.stderr)
        ),
    }
}
