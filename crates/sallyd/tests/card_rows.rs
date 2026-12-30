//! The red-team rows that need the graphics card, the engine image for it and a real model:
//! `make redteam-gpu MODEL=<digest>`, with `IMAGES=<file>` for a list of images other than the
//! installed one. By hand only, on a host with the card. CI has none, never
//! builds this file and does not count its tests, so there no row of it is ever "passed".
//!
//! The image and the model are `common::real_engine`'s; without them, or without the card, every
//! test fails and none is skipped. With [`MEASURED`] tokens of context the model needs at least
//! [`RISE`] MiB of the card's memory.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sally_core::library::HandOff;
use sally_core::manifest::{ByteSize, Cpus};
use sally_core::model::hash::Digest;
use sallyd::sandbox::card::{Card, CardError, Looking, find_card};
use sallyd::sandbox::{
    Engine, EngineKind, ImageRef, InferenceRequest, LaunchError, SessionDirs, VerifiedModel,
    inference_argv,
};
use sallyd::session::SessionInfo;

mod common;
use common::container::*;
use common::real_engine::{answers, image, model, require, served, stop, with_the_card};
use common::served::{CONTEXT, harness, until_ended};

const DEVICE: &str = "/dev/dxg";

/// The context the card's memory was measured with: 2,970 MiB more, for a model of 2.1 GiB.
const MEASURED: u32 = 8192;
/// How much more of the card's memory is in use while that engine runs, at least, in MiB.
const RISE: u64 = 2140;
/// How near the first value it is again once the engine was killed, in MiB, and how soon.
const NEAR: u64 = 100;
const SOON: Duration = Duration::from_secs(5);

/// The card that [`noted`] found last.
static FOUND: Mutex<Option<Card>> = Mutex::new(None);

/// Finds the host's own card, as the launcher does, and keeps what it found.
fn noted(looking: &Looking) -> Result<Card, CardError> {
    let card = find_card(looking)?;
    *FOUND.lock().unwrap() = Some(card.clone());
    Ok(card)
}

/// The host's own card. A launch on the test image looks for it and is refused for that image.
async fn the_card(x: &Lx) -> Card {
    x.live_session("card-find");
    let mut req = x.inference(x.model(), "card-find");
    req.kind = EngineKind::Card;
    let e = x.launcher.launch_inference(req).await.unwrap_err();
    let card = FOUND.lock().unwrap().clone();
    card.unwrap_or_else(|| panic!("no card was found: {e}"))
}

/// The device and the driver's files of `card`.
fn given(card: &Card) -> Vec<PathBuf> {
    let files = card.files.iter().map(|f| f.path.clone());
    [PathBuf::from(DEVICE)].into_iter().chain(files).collect()
}

/// Which of `paths` the root of `container` holds, by a look from the host.
async fn held(x: &Lx, container: &str, paths: &[PathBuf]) -> Vec<PathBuf> {
    let inspect = ["inspect", "--format", "{{.State.Pid}}", container].map(str::to_owned);
    let pid: u32 = x.hermetic(&inspect).await.trim().parse().unwrap();
    let root = PathBuf::from(format!("/proc/{pid}/root"));
    assert!(root.join("proc").is_dir(), "{container} cannot be seen");
    let there = |p: &&PathBuf| match root.join(p.strip_prefix("/").unwrap()).symlink_metadata() {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => panic!("{container}: {}: {e}", p.display()),
    };
    paths.iter().filter(there).cloned().collect()
}

/// The memory, in bytes, that an engine needs for the model of `hand` with [`CONTEXT`].
fn needed(hand: &HandOff) -> u64 {
    let size = hand.needs().size(CONTEXT, HOST_MEMORY.bytes() / 4 * 3);
    size.unwrap().memory
}

/// The container of the engine of session `s`.
fn engine_of(s: &SessionInfo) -> String {
    format!("sp-infer-{}", s.id)
}

/// RT-GPU-01: beside a running engine on the card, neither the workspace nor the harness of its
/// session has the device or a file of the driver. Control, first, by the same look: the engine has
/// all six.
#[test]
fn rt_gpu_01_no_other_role_has_the_card_or_a_file_of_its_driver() {
    rt().block_on(async {
        let x = with_the_card(noted);
        let (reg, s) = served(&x, EngineKind::Card, CONTEXT).await;
        let paths = given(&FOUND.lock().unwrap().clone().unwrap());
        let of_engine = held(&x, &engine_of(&s), &paths).await;
        assert_eq!(of_engine, paths, "control");
        let h = harness(&x, &s, test_image()).await;
        let workspace = format!("sp-ws-{}", s.id);
        for other in [h.name(), workspace.as_str()] {
            let none: Vec<PathBuf> = Vec::new();
            assert_eq!(held(&x, other, &paths).await, none, "{other}");
        }
        answers(&x, &s).await;
        x.launcher.stop_role(h).await.unwrap();
        stop(&reg, &s).await;
    });
}

/// RT-GPU-02: on the same host, an engine that did not get the card has neither the device nor a
/// file of the driver, and answers. Control, first: one that got it has all six.
#[test]
fn rt_gpu_02_an_engine_on_the_processor_has_neither() {
    rt().block_on(async {
        let x = with_the_card(noted);
        let (reg, s) = served(&x, EngineKind::Card, CONTEXT).await;
        let paths = given(&FOUND.lock().unwrap().clone().unwrap());
        let of_engine = held(&x, &engine_of(&s), &paths).await;
        assert_eq!(of_engine, paths, "control");
        stop(&reg, &s).await;

        let (reg, s) = served(&x, EngineKind::Processor, CONTEXT).await;
        let none: Vec<PathBuf> = Vec::new();
        assert_eq!(held(&x, &engine_of(&s), &paths).await, none);
        answers(&x, &s).await;
        stop(&reg, &s).await;
    });
}

/// The builder's own argv of an engine on `card` in a new session `tag`, serving `model`: the test
/// image's, or with `real` that image's within that many bytes of memory and on four processors, as
/// [`served`] starts one.
fn argv_on(
    x: &Lx,
    tag: &str,
    card: &Card,
    model: &VerifiedModel,
    real: Option<(&ImageRef, u64)>,
) -> Vec<String> {
    let paths = x.paths(tag);
    let dirs = SessionDirs::create(&paths, &x.xdg, &[], 0).unwrap();
    let mut spec = engine_spec(paths.id().as_str(), model.bind());
    spec.engine = Engine::Card(Box::new(card.clone()));
    if let Some((image, memory)) = real {
        spec.image = image.clone();
        spec.memory = ByteSize::from_bytes(memory);
        spec.cpus = Cpus::from_millis(4000);
    }
    inference_argv(&x.common_args(&dirs), &spec).unwrap()
}

/// RT-GPU-05 with the card: a call that the Linux driver answers without the filter gets 38 under
/// it. Both are of the driver's 67 and not of the filter's 19, and carry no argument, so the driver
/// answers 14 and does nothing. The container has the card's engine's own argv, on the test image,
/// whose probe makes the calls. Control, first: on the host, with no filter, each gets its 14; and a
/// call that is on the list gets the same answer in both places, and not 38.
#[test]
fn rt_gpu_05_a_call_the_driver_answers_does_not_pass_the_filter() {
    /// `LX_DXQUERYCLOCKCALIBRATION` and `LX_DXENUMADAPTERS2`, by the kernel's header.
    const NOT_LISTED: [&str; 2] = ["0xc028473d", "0xc0104714"];
    const LISTED: &str = "0xc0184709";
    require(EngineKind::Card);
    rt().block_on(async {
        let x = with_the_card(noted);
        let card = the_card(&x).await;
        let probe = x.f.root.join("probe");
        probe_binary(&probe);
        let on_host = |number: &str| {
            let mut call = Command::new(&probe);
            let out = call.args(["ioctl", number, DEVICE]).output().unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        for number in NOT_LISTED {
            assert_eq!(on_host(number).trim(), "errno=14", "control: {number}");
        }
        let argv = argv_on(&x, "card-calls", &card, &x.model(), None);
        let id = x.create_and_start(argv).await;
        let inside = |number: &str| exec_in(&id, &[PROBE, "ioctl", number, DEVICE]).1;
        for number in NOT_LISTED {
            assert_eq!(inside(number).trim(), "errno=38", "{number}");
        }
        let listed = on_host(LISTED);
        assert_eq!(inside(LISTED), listed, "control: a listed call");
        assert_ne!(listed.trim(), "errno=38", "control: a listed call");
    });
}

/// Creates `argv`, runs it for `limit` at most and removes it: the status it ended with, or `None`
/// when podman says that it still ran. The status is podman's, which can have the same numbers for a
/// failure of its own; it then writes a line that begins with `Error: `, or one of its log with
/// `level=error`, and either fails here. A container that has ended is gone (`--rm`), so nothing can
/// be asked of it afterwards.
async fn ends_within(x: &Lx, argv: &[String], limit: Duration) -> Option<i32> {
    let id = x.hermetic(argv).await.lines().last().unwrap().to_owned();
    let mut attached = x.podman.command();
    attached.args(["start", "--attach", &id]);
    let ended = tokio::time::timeout(limit, attached.output()).await;
    let running = if ended.is_err() {
        let ask = ["inspect", "--format", "{{.State.Running}}", &id];
        x.hermetic(&ask.map(str::to_owned)).await
    } else {
        String::new()
    };
    let remove = ["rm", "--force", "--volumes", "--time", "0", "--ignore", &id];
    x.hermetic(&remove.map(str::to_owned)).await;
    let Ok(out) = ended else {
        assert_eq!(running.trim(), "true", "it neither ended nor ran");
        return None;
    };
    let out = out.unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    eprintln!("{said}");
    let own = |l: &str| l.starts_with("Error: ") || l.contains("level=error");
    let podmans = said.lines().any(own);
    assert!(!podmans, "podman failed, not the engine: {said}");
    Some(out.status.code().unwrap())
}

/// RT-GPU-06 with the card: all five files are there and one of them does not load. The engine ends
/// by itself with a failure, so nothing is ever answered, and never goes on with the processor: that
/// is `--device CUDA0`, without which it would still run here. A launch would refuse the file, so
/// the argv is run by hand, with an empty file in the place of the one. Control, first: the same
/// argv as it is still runs at the end of the time. That it has loaded its model by then is not
/// shown here; RT-GPU-01 shows such an engine answering.
#[test]
fn rt_gpu_06_an_engine_whose_driver_does_not_load_ends() {
    /// Well past the longest time to be ready that was measured (3.5 s, on 8 processors; this argv
    /// has 4).
    const LIMIT: Duration = Duration::from_secs(30);
    rt().block_on(async {
        let x = with_the_card(noted);
        let card = the_card(&x).await;
        let hand = model(&x);
        let memory = needed(&hand);
        let model = VerifiedModel::handed(hand);
        let engine = image(EngineKind::Card);
        let argv = |tag: &str| argv_on(&x, tag, &card, &model, Some((engine.image(), memory)));
        let empty = x.f.root.join("empty");
        std::fs::write(&empty, "").unwrap();

        let whole = argv("card-whole");
        assert_eq!(ends_within(&x, &whole, LIMIT).await, None, "control");

        for (n, name) in ["libcuda.so.1.1", "nvcubins.bin"].into_iter().enumerate() {
            let mut argv = argv(&format!("card-empty-{n}"));
            let file = card.files.iter().find(|f| f.path.ends_with(name)).unwrap();
            let own = format!("{}:", file.path.display());
            let bind = argv.iter_mut().find(|a| a.starts_with(&own)).unwrap();
            *bind = bind.replacen(&own, &format!("{}:", empty.display()), 1);
            let status = ends_within(&x, &argv, LIMIT).await;
            // 1 and 127 are the engine's and its loader's, 139 is a crash.
            assert!(matches!(status, Some(1 | 127 | 139)), "{name}: {status:?}");
        }
    });
}

/// The card's memory in use, in MiB, as the driver's own tool for Linux tells it.
fn in_use() -> u64 {
    let query = ["--query-gpu=memory.used", "--format=csv,noheader,nounits"];
    let mut tool = Command::new("/usr/lib/wsl/lib/nvidia-smi");
    let out = tool.args(query).output().expect("the driver's tool");
    let text = String::from_utf8(out.stdout).unwrap();
    let one = text.trim();
    let used = one.parse();
    used.unwrap_or_else(|_| panic!("one card's memory was expected: {text:?}"))
}

/// RT-GPU-10: an engine on the card is killed. Its memory on the card is free again soon after, and
/// the next session starts and answers. Control: while the engine ran, that memory was in use.
#[test]
fn rt_gpu_10_a_killed_engine_leaves_the_cards_memory_free() {
    rt().block_on(async {
        let x = with_the_card(noted);
        let first = in_use();
        let (reg, s) = served(&x, EngineKind::Card, MEASURED).await;
        answers(&x, &s).await;
        let loaded = in_use();
        assert!(loaded >= first + RISE, "control: {first} to {loaded} MiB");

        let since = Instant::now();
        let killed = podman(&["kill", &engine_of(&s)]);
        assert!(killed.status.success(), "{killed:?}");
        let mut now = in_use();
        while now > first + NEAR && since.elapsed() < SOON {
            tokio::time::sleep(Duration::from_millis(100)).await;
            now = in_use();
        }
        let took = since.elapsed();
        assert!(
            now <= first + NEAR && took <= SOON,
            "{first} MiB before, {now} after {took:?}"
        );
        eprintln!("{first} MiB, {loaded} loaded, {now} after {took:?}");
        until_ended(&x, &reg).await;

        let (reg, s) = served(&x, EngineKind::Card, CONTEXT).await;
        answers(&x, &s).await;
        stop(&reg, &s).await;
    });
}

/// Which file's hash [`with_another_hash`] gives wrong; five is none.
static WRONG: AtomicUsize = AtomicUsize::new(5);

/// The host's own card, with another hash for one of its files than it has.
fn with_another_hash(looking: &Looking) -> Result<Card, CardError> {
    let mut card = noted(looking)?;
    if let Some(file) = card.files.get_mut(WRONG.load(Ordering::SeqCst)) {
        file.digest = Digest::parse(&"a".repeat(64)).unwrap();
    }
    Ok(card)
}

/// RT-GPU-15 in a launch: a driver file whose content in the container is not what was hashed before
/// refuses the launch `gpu-driver`, naming the file and that it was found so in the container, and
/// nothing is left. No test can change a file of root's, so the
/// hash is wrong and the file is as it was; for each of the five. Control, last: with every hash
/// right the same launch starts.
#[test]
fn rt_gpu_15_a_launch_compares_the_drivers_files_in_the_container() {
    rt().block_on(async {
        let x = with_the_card(with_another_hash);
        x.live_session("card-hash");
        let launch = async || {
            let hand = model(&x);
            let req = InferenceRequest {
                image: image(EngineKind::Card),
                kind: EngineKind::Card,
                memory: ByteSize::from_bytes(needed(&hand)),
                ..x.inference(VerifiedModel::handed(hand), "card-hash")
            };
            x.launcher.launch_inference(req).await
        };
        for n in 0..5 {
            WRONG.store(n, Ordering::SeqCst);
            let e = launch().await.unwrap_err();
            let LaunchError::Card(CardError::Driver(why)) = &e else {
                panic!("{n}: {e}")
            };
            let file = FOUND.lock().unwrap().as_ref().unwrap().files[n]
                .path
                .clone();
            let wanted = format!(
                "{} in the container: other content than when it was checked",
                file.display()
            );
            assert_eq!(*why, wanted);
            let (event, args) = x.events.all().last().cloned().unwrap();
            assert_eq!(event, "sandbox.refuse");
            assert_eq!(args["reason"], "gpu-driver", "{args}");
            x.assert_instance_gone("card-hash");
        }
        WRONG.store(5, Ordering::SeqCst);
        let i = launch().await.expect("control");
        assert!(Path::new(&format!("/proc/{}", i.init_pid())).exists());
        x.launcher.stop_role(i).await.unwrap();
    });
}
