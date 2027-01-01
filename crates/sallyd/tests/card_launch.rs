//! The launch of an engine on the graphics card, as far as it goes without one: what is refused
//! before anything is made, by the image, and once the container is created. Nothing here is given
//! a card or a file of its driver: the launcher is told of one that does not exist, and the podman
//! wrapper takes the device and the files out of every command.
//!
//! So every launch here ends at the latest when the device is looked at again on the host. What
//! comes after that needs a card: `tests/card_rows.rs`, by hand (`tests/oci.rs` has the config that
//! podman writes, with a file in the device's place). No test does these yet (TODO(#116)): the limit
//! of the look in the container (`sandbox/look.rs`), which its type demands; an engine that ends as
//! soon as a launch has started it; and one that never gets ready, whose session's answer names the
//! card.
//!
//! Two tests, of the filter and of `/dev/shm`, launch nothing: each starts a container from the
//! argv of the builder, less the device and the files (`common::card::cardless_argv`).
//!
//! The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use sallyd::sandbox::card::{Card, CardError, Looking};
use sallyd::sandbox::{EngineKind, ImageRef, InstanceClaimError, LaunchError};

mod common;
use common::Fx;
use common::card::{DRIVER, cardless_argv, made_up};
use common::container::*;
use common::real_engine::image_in;

/// The label of the card's engine image.
const LABEL: &str = "LABEL sallyport.engine-kind=card\n";

/// A podman wrapper that appends each call's arguments to `<at>/argv`, one line each, and runs the
/// real podman without the graphics card: podman's `--mount`, a `--device`, which no argv has, and
/// every `-v` of a file of WSL's are left out, whatever they name. The image and the engine's
/// command after it stay as they are. Once `<at>/swap` names a file, a copy of that file takes its
/// place after the next `create` that is not a probe's.
fn cardless_podman(at: &Path, real: &Path) -> PathBuf {
    wrap_podman(at, real, |at, real| {
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >>'{at}/argv'\n\
             n=$#; command=\n\
             while [ $n -gt 0 ]; do\n\
             a=$1; shift; n=$((n-1))\n\
             if [ -n \"$command\" ]; then set -- \"$@\" \"$a\"; continue; fi\n\
             case \"$a\" in\n\
             --mount|--device) shift; n=$((n-1)) ;;\n\
             --mount=*|--device=*) ;;\n\
             -v) v=$1; shift; n=$((n-1))\n\
             case \"$v\" in /usr/lib/wsl/*) ;; *) set -- \"$@\" -v \"$v\" ;; esac ;;\n\
             *@sha256:*) command=1; set -- \"$@\" \"$a\" ;;\n\
             *) set -- \"$@\" \"$a\" ;;\n\
             esac\n\
             done\n\
             '{real}' \"$@\"\nrc=$?\n\
             case \" $* \" in *sp-probe-*) exit $rc ;; *' create '*) ;; *) exit $rc ;; esac\n\
             if [ $rc -eq 0 ] && [ -e '{at}/swap' ]; then\n\
             f=$(cat '{at}/swap'); rm '{at}/swap'; cp -p \"$f\" \"$f.new\" && mv \"$f.new\" \"$f\"\n\
             fi\n\
             exit $rc\n"
        )
    })
}

fn scratch(tag: &str) -> (PathBuf, RemoveOnDrop) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("card-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    (dir.clone(), RemoveOnDrop(dir))
}

/// The podman calls logged so far, one line each.
fn logged(dir: &Path) -> Vec<String> {
    let log = std::fs::read_to_string(dir.join("argv")).unwrap_or_default();
    log.lines().map(str::to_owned).collect()
}

/// Whether `call` is podman's `verb` on session `tag`'s instance itself, not on its probe.
fn is_on(x: &Lx, tag: &str, call: &str, verb: &str) -> bool {
    let named = call.split(' ').any(|w| w == x.instance_name(tag));
    named && call.split(' ').any(|w| w == verb)
}

/// Launches an engine on the card in the live session `tag`, from `image`; the error, and the
/// podman calls it made.
async fn refused(x: &Lx, dir: &Path, tag: &str, image: ImageRef) -> (LaunchError, Vec<String>) {
    let before = logged(dir).len();
    let mut req = x.inference(x.model(), tag);
    req.kind = EngineKind::Card;
    req.image = as_engine(image);
    match x.launcher.launch_inference(req).await {
        Ok(i) => {
            x.launcher.stop_role(i).await.unwrap();
            panic!("an engine on a card that does not exist started")
        }
        Err(e) => (e, logged(dir).split_off(before)),
    }
}

/// The last entry's event and arguments.
fn last(x: &Lx) -> (String, serde_json::Value) {
    x.events.all().last().cloned().unwrap()
}

/// How often [`counted`] was asked.
static ASKED: AtomicUsize = AtomicUsize::new(0);

/// A driver that is not as it must be; counts how often it was looked at.
fn counted(_: &Looking) -> Result<Card, CardError> {
    ASKED.fetch_add(1, Ordering::SeqCst);
    Err(CardError::Driver("no folder holds libcuda.so.1.1".into()))
}

/// A card that cannot be used refuses the launch with the card's own reason, before the model is
/// handed over in the log and before any podman command, and the model slot is free again. The
/// engine never goes on with the processor instead. It is looked for only in a live session, and
/// never for an engine on the processor, which launches: the control.
#[test]
fn rt_gpu_06_a_card_that_cannot_be_used_is_refused_before_anything_is_made() {
    let (dir, _cleanup) = scratch("none");
    rt().block_on(async {
        let x = Lx::with_podman_and_card(|real| cardless_podman(&dir, real), counted);
        let asked = || ASKED.load(Ordering::SeqCst);
        let (e, calls) = refused(&x, &dir, "card-none", test_image()).await;
        assert!(matches!(e, LaunchError::NoSession(_)), "{e:?}");
        assert_eq!((asked(), calls), (0, vec![]));

        x.live_session("card-none");
        for n in 1..=2 {
            let from = x.events.all().len();
            let (e, calls) = refused(&x, &dir, "card-none", test_image()).await;
            assert!(
                matches!(e, LaunchError::Card(CardError::Driver(_))),
                "the slot is free each time: {e:?}"
            );
            assert_eq!(asked(), n);
            assert_eq!(calls, Vec::<String>::new(), "no podman command ran");
            let entries = x.events.all().split_off(from);
            assert_eq!(entries.len(), 1, "one refusal and no load: {entries:?}");
            let (event, args) = last(&x);
            assert_eq!(event, "sandbox.refuse");
            assert_eq!(args["reason"], "gpu-driver", "{args}");
            assert_eq!(args["role"], "inference", "{args}");
            let detail = args["detail"].as_str().unwrap();
            assert!(detail.contains("no folder holds libcuda.so.1.1"), "{args}");
        }

        let processor = x.inference(x.model(), "card-none");
        let i = x.launcher.launch_inference(processor).await;
        let i = i.expect("control: the processor's engine launches");
        assert_eq!(asked(), 2, "the processor's launch looks for no card");
        let load = x.events.args("infer.load").unwrap();
        assert!(load.get("driver").is_none(), "{load}");
        assert!(load.get("driver_files").is_none(), "{load}");
        x.launcher.stop_role(i).await.unwrap();
    });
}

/// Whether [`hangs`] still hangs, and how often it was asked.
static HANGS: (Mutex<bool>, Condvar) = (Mutex::new(true), Condvar::new());
static LOOKED: AtomicUsize = AtomicUsize::new(0);

/// A read of the driver's files that does not end until [`LetGo`] is dropped.
fn hangs(_: &Looking) -> Result<Card, CardError> {
    LOOKED.fetch_add(1, Ordering::SeqCst);
    let held = HANGS.1.wait_while(HANGS.0.lock().unwrap(), |held| *held);
    drop(held.unwrap());
    Err(CardError::Driver("looked at".into()))
}

/// Lets [`hangs`] end, at the latest when a failed test drops it: its runtime waits for the thread.
struct LetGo;

impl Drop for LetGo {
    fn drop(&mut self) {
        *HANGS.0.lock().unwrap() = false;
        HANGS.1.notify_all();
    }
}

/// A look at the driver's files that hangs refuses its launch once its limit is over, before the
/// model is handed over in the log and before any podman command, and the model slot is free. While
/// it hangs, the next launch on the card is refused at once and looks at nothing, and an engine on
/// the processor launches all the same. Once it has ended, the next launch looks again.
#[test]
fn a_look_that_hangs_holds_neither_the_slot_nor_a_second_thread() {
    let (dir, _cleanup) = scratch("hangs");
    let limit = Duration::from_secs(2);
    rt().block_on(async {
        let let_go = LetGo;
        let x = Lx::with_podman_and_look(|real| cardless_podman(&dir, real), hangs, limit);
        x.live_session("card-hangs");
        let looked = || LOOKED.load(Ordering::SeqCst);
        for error in [CardError::Late(limit), CardError::Unended] {
            let launch = refused(&x, &dir, "card-hangs", test_image());
            let ended = tokio::time::timeout(Duration::from_secs(60), launch).await;
            let (e, calls) = ended.expect("the look has no limit");
            assert!(matches!(&e, LaunchError::Card(c) if *c == error), "{e:?}");
            assert_eq!(looked(), 1, "{error}");
            assert_eq!(calls, Vec::<String>::new(), "no podman command ran");
            assert!(x.events.args("infer.load").is_none(), "{error}");
            let (event, args) = last(&x);
            assert_eq!(event, "sandbox.refuse");
            assert_eq!(args["reason"], "gpu-driver", "{args}");
        }
        let processor = x.inference(x.model(), "card-hangs");
        let i = x.launcher.launch_inference(processor).await;
        let i = i.expect("the processor's engine launches meanwhile");
        x.launcher.stop_role(i).await.unwrap();
        assert!(x.launcher.card_look_hangs(), "sallyd's end would say it");

        drop(let_go);
        let end = Instant::now() + Duration::from_secs(10);
        let e = loop {
            let (e, _) = refused(&x, &dir, "card-hangs", test_image()).await;
            // The thread is let go, and may not have ended yet.
            if !matches!(e, LaunchError::Card(CardError::Unended)) || Instant::now() > end {
                break e;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(
            matches!(&e, LaunchError::Card(CardError::Driver(why)) if why == "looked at"),
            "{e:?}"
        );
        assert_eq!(looked(), 2);
        assert!(!x.launcher.card_look_hangs());
    });
}

/// RT-SUP-03 for the card's engine, which loads shared libraries: an image that holds anything
/// where the engine, the loader or the driver's libraries would read it is refused `engine-config`,
/// by the path, before a container of the engine is made. Control, last: the same image without
/// them gets past that look, and its container is created.
#[test]
fn rt_sup_03_an_image_of_the_cards_engine_that_brings_files_is_refused() {
    let (dir, _cleanup) = scratch("brings");
    rt().block_on(async {
        let x = Lx::with_podman_and_card(|real| cardless_podman(&dir, real), made_up);
        x.live_session("card-brings");
        let folder = |at: &str| format!("RUN mkdir -p {at}\n");
        let file = |at: &str| format!("RUN mkdir -p $(dirname {at}) && touch {at}\n");
        let held = "the image holds it";
        let legs = [
            (folder("/.nv"), "/.nv", held),
            (folder("/etc/nvidia"), "/etc/nvidia", held),
            (folder("/usr/share/nvidia"), "/usr/share/nvidia", held),
            (folder("/usr/lib/wsl"), "/usr/lib/wsl", held),
            (file("/usr/lib/wsl/lib/libc.so.6"), "/usr/lib/wsl", held),
            (file("/etc/ld.so.preload"), "/etc/ld.so.preload", held),
            (file("/etc/ld.so.cache"), "/etc/ld.so.cache", held),
            (
                "RUN ln -s /tmp /.nv\n".to_owned(),
                "/.nv",
                "not reached without a link",
            ),
        ];
        for (extra, at, why) in legs {
            let image = image_with(&format!("{LABEL}{extra}"));
            let (e, calls) = refused(&x, &dir, "card-brings", image).await;
            let LaunchError::EngineConfig(r) = &e else {
                panic!("{extra}: {e:?}")
            };
            assert_eq!(r.dest, at, "{extra}");
            assert!(r.why.starts_with(why), "{extra}: {r}");
            assert_eq!(last(&x).1["reason"], "engine-config");
            let made = calls.iter().any(|c| is_on(&x, "card-brings", c, "create"));
            assert!(!made, "{extra}: {calls:?}");
            x.assert_instance_gone("card-brings");
        }
        let (e, calls) = refused(&x, &dir, "card-brings", image_with(LABEL)).await;
        assert!(!matches!(e, LaunchError::EngineConfig(_)), "control: {e:?}");
        let made = calls.iter().any(|c| is_on(&x, "card-brings", c, "create"));
        assert!(made, "control: {e:?}: {calls:?}");
    });
}

/// The load's entry names the driver. The engine's container alone is given the device and the five
/// files, its mount-link probe none of them. Once it is created the device is looked at again on the
/// host: one that is not the device that was found is refused before the container's init, and
/// nothing is left.
#[test]
fn a_device_that_is_another_one_is_refused_before_the_containers_init() {
    let (dir, _cleanup) = scratch("device");
    rt().block_on(async {
        let x = Lx::with_podman_and_card(|real| cardless_podman(&dir, real), made_up);
        x.live_session("card-device");
        let (e, calls) = refused(&x, &dir, "card-device", image_with(LABEL)).await;
        assert!(
            matches!(e, LaunchError::Card(CardError::Unsupported(_))),
            "{e:?}"
        );
        let (event, args) = last(&x);
        assert_eq!(event, "sandbox.refuse");
        assert_eq!(args["reason"], "gpu-unsupported", "{args}");

        let load = x.events.args("infer.load").unwrap();
        assert_eq!(load["driver"], "drv.1", "{load}");
        let files = load["driver_files"].as_object().unwrap();
        let hash = "a".repeat(64);
        assert!(files.values().all(|v| v == hash.as_str()), "{load}");
        let mut names: Vec<&str> = files.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "libcuda.so.1",
                "libcuda.so.1.1",
                "libdxcore.so",
                "libnvdxgdmal.so.1",
                "nvcubins.bin"
            ]
        );

        let of = |verb: &str| -> Vec<&String> {
            let on = |c: &&String| is_on(&x, "card-device", c, verb);
            calls.iter().filter(on).collect()
        };
        let created = of("create");
        assert_eq!(created.len(), 1, "{calls:?}");
        for given in ["--mount type=bind,src=/dev/dxg,", DRIVER[0], DRIVER[4]] {
            assert!(created[0].contains(given), "{given}: {created:?}");
            let others = calls.iter().filter(|c| c.contains(given)).count();
            assert_eq!(others, 1, "{given} in no other call: {calls:?}");
        }
        let started = calls.iter().any(|c| c.split(' ').any(|w| w == "start"));
        assert!(!started, "{calls:?}");
        let inits = calls.iter().filter(|c| c.split(' ').any(|w| w == "init"));
        let inits: Vec<_> = inits.collect();
        assert_eq!(inits.len(), 1, "the probe's alone: {calls:?}");
        assert!(inits[0].contains("sp-probe-infer-"), "{inits:?}");
        x.assert_instance_gone("card-device");
        slot_is_free(&x, "card-device").await;
    });
}

/// RT-FS-26, the model blob of an engine on the card: replaced by a copy of itself (same bytes,
/// another inode) after `create`, it is caught by the host re-check as `mount-changed`, before the
/// container's init, and nothing is left. Control, first: with nothing swapped the same launch gets
/// past the model and is refused for its device.
#[test]
fn rt_fs_26_a_swapped_model_blob_is_refused_for_an_engine_on_the_card() {
    let (dir, _cleanup) = scratch("blob");
    rt().block_on(async {
        let x = Lx::with_podman_and_card(|real| cardless_podman(&dir, real), made_up);
        x.live_session("card-blob");
        let image = image_with(LABEL);
        let (e, _) = refused(&x, &dir, "card-blob", image.clone()).await;
        let device = matches!(e, LaunchError::Card(CardError::Unsupported(_)));
        assert!(device, "control: {e:?}");

        let blob = x.model().bind().path().display().to_string();
        std::fs::write(dir.join("swap"), blob).unwrap();
        let (e, calls) = refused(&x, &dir, "card-blob", image).await;
        assert!(!dir.join("swap").exists(), "not swapped: {e:?}");
        assert!(matches!(e, LaunchError::Pin(_)), "{e:?}");
        let (event, args) = last(&x);
        assert_eq!(event, "sandbox.refuse");
        assert_eq!(args["reason"], "mount-changed", "{args}");
        let on = |verb: &str| calls.iter().any(|c| is_on(&x, "card-blob", c, verb));
        assert!(on("create"), "{calls:?}");
        let begun = |c: &String| c.split(' ').any(|w| w == "init" || w == "start");
        let begun: Vec<_> = calls.iter().filter(|c| begun(c)).collect();
        assert_eq!(begun.len(), 1, "the probe's init alone: {calls:?}");
        assert!(begun[0].contains("sp-probe-infer-"), "{begun:?}");
        x.assert_instance_gone("card-blob");
        slot_is_free(&x, "card-blob").await;
    });
}

/// The last launch of session `sid` left the model slot free: the next one gets past it, and is
/// refused for an image that is not there.
async fn slot_is_free(x: &Lx, sid: &str) {
    let mut next = x.inference(x.model(), sid);
    next.image = as_engine(absent_image());
    let e = x.launcher.launch_inference(next).await.unwrap_err();
    assert!(
        !matches!(e, LaunchError::Instance(InstanceClaimError::Busy(_))),
        "the slot is not free: {e:?}"
    );
}

/// The calls to the device that the filter of the card's engine lets through, by hand
/// (`docs/dev/PROBE_NOTES.md`): each number's whole, in the order the probe goes through them.
const DEVICE_CALLS: [&str; 19] = [
    "0xc0044705",
    "0xc00c4749",
    "0xc0184709",
    "0xc0184713",
    "0xc0184720",
    "0xc0184736",
    "0xc018473e",
    "0xc0204707",
    "0xc020470d",
    "0xc0284704",
    "0xc030470b",
    "0xc0304718",
    "0xc038470a",
    "0xc0384734",
    "0xc0404702",
    "0xc0484706",
    "0xc0484708",
    "0xc0604710",
    "0xc068470c",
];

/// RT-GPU-05, the filter of the engine on the graphics card, as far as it shows without a card: in
/// a container with that engine's own argv, less the device and the driver's files, `ioctl` is
/// called on a descriptor that does not exist, where the kernel itself says 9. Of every number of
/// the device's type exactly the nineteen get that far, and every other one ends in the filter
/// (38). `0x5410`, which the container's init asks, gets the filter's own 25, and the terminal's
/// other calls 38. The filter compares the 32 bits that the kernel reads: with a bit above them a
/// listed number still passes and another one does not. Control, first: the same probe on the host,
/// with no filter, gets 9 for each of the single calls and 38 for no number of the type.
#[test]
fn rt_gpu_05_the_cards_filter_lets_nineteen_calls_of_the_device_through() {
    const ALL: [(&str, &str); 7] = [
        ("ioctl 0x5410", "errno=25"),
        ("ioctl 0x5401", "errno=38"),
        ("ioctl 0x5412", "errno=38"),
        ("ioctl 0xc0404702", "errno=9"),
        ("ioctl 0xc0404703", "errno=38"),
        ("ioctl 0x7fffffffc0404702", "errno=9"),
        ("ioctl 0x7fffffffc0404703", "errno=38"),
    ];
    rt().block_on(async {
        let x = Lx::new();
        let probe = x.f.root.join("probe");
        probe_binary(&probe);
        let on_host = |call: &str| {
            let out = Command::new(&probe).args(call.split(' ')).output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        for (call, _) in ALL {
            assert_eq!(on_host(call), "errno=9", "control: {call}");
        }
        let every = on_host("ioctls 0x47");
        let mut lines = every.lines();
        assert_eq!(lines.next_back(), Some("count 16777216"), "control");
        assert!(lines.all(|l| l.ends_with(" errno=9")), "control: {every}");

        let argv = cardless_argv(&x, "card-filter");
        let id = x.create_and_start(argv).await;
        let inside = |call: &str| {
            let args: Vec<&str> = [PROBE].into_iter().chain(call.split(' ')).collect();
            exec_in(&id, &args).1
        };
        for (call, want) in ALL {
            assert_eq!(inside(call).trim(), want, "{call}");
        }
        let got = inside("ioctls 0x47");
        let mut want = DEVICE_CALLS.map(|n| format!("{n} errno=9")).to_vec();
        want.push("count 19".to_owned());
        assert_eq!(got.lines().collect::<Vec<_>>(), want);
    });
}

/// RT-GPU-14, `/dev/shm`: the driver's library was seen to look for a file there
/// (`docs/dev/PROBE_NOTES.md`). In a container with the card's engine's own argv, less the device
/// and the driver's files, that file cannot be made: the place is read-only. Control, first: a file
/// of that name is made in `/tmp`, which the engine may write to.
#[test]
fn rt_gpu_14_the_drivers_injection_file_cannot_be_made() {
    rt().block_on(async {
        let x = Lx::new();
        let argv = cardless_argv(&x, "card-shm");
        let id = x.create_and_start(argv).await;
        let make = |folder: &str| {
            let at = format!("{folder}/cuda_injection_path_shm");
            exec_in(
                &id,
                &["sh", "-c", &marked(&format!(": > {at} && [ -f {at} ]"))],
            )
        };
        assert_eq!(succeeded(make("/tmp")), "", "control");
        let (code, out) = make("/dev/shm");
        assert_ne!(code, 0, "{out}");
        assert!(out.contains("Read-only file system"), "{out}");
    });
}

/// Of the rows that need the card: the list that `IMAGES` names for them is read by the rules of
/// `images.lock`, and an image that it does not name is an error, never the installed one. This
/// starts no container.
#[test]
fn an_image_list_of_ones_own_is_read_by_the_same_rules() {
    let x = Fx::new();
    let list = x.root.join("own-images");
    let line = |key: &str, digit: &str| {
        let digest = digit.repeat(64);
        format!("{key}=localhost/sallyport-{key}@sha256:{digest}\n")
    };
    let write = |text: &str, mode: u32| {
        std::fs::write(&list, text).unwrap();
        std::fs::set_permissions(&list, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let find = |kind| image_in(kind, Some(&list));
    let refusal = |kind| find(kind).unwrap_err();
    assert!(refusal(EngineKind::Card).contains("does not exist"));

    let commit = sally_core::model::ENGINE_COMMIT;
    let (processor, card) = (line("inference", "a"), line("inference-gpu", "b"));
    let whole = format!("{processor}{card}engine_commit={commit}\n");
    write(&whole, 0o600);
    for (kind, line) in [
        (EngineKind::Processor, &processor),
        (EngineKind::Card, &card),
    ] {
        let found = find(kind).unwrap();
        let named = line.trim_end().split_once('=').unwrap().1;
        assert_eq!(found.image().as_str(), named);
        assert_eq!(found.commit().unwrap().as_str(), commit);
    }

    write(&processor, 0o600);
    assert!(refusal(EngineKind::Card).contains("names no image for Card"));
    write(&card, 0o600);
    assert!(refusal(EngineKind::Processor).contains("names no image for Processor"));
    assert!(refusal(EngineKind::Card).contains("engine_commit must be"));
    write(&whole.replace(commit, &"c".repeat(40)), 0o600);
    assert!(refusal(EngineKind::Card).contains("engine_commit must be"));
    write("inference-gpu=somewhere/else\n", 0o600);
    assert!(refusal(EngineKind::Card).contains("line 1"));
    write(&whole, 0o622);
    assert!(refusal(EngineKind::Card).contains("writable by group or others"));
    let relative = image_in(EngineKind::Card, Some(Path::new("own-images")));
    assert!(relative.unwrap_err().contains("absolute"));
}

/// A digest-pinned image that is not in local storage.
fn absent_image() -> ImageRef {
    let digest = "0".repeat(64);
    ImageRef::parse(&format!("localhost/sallyport-absent@sha256:{digest}")).unwrap()
}
