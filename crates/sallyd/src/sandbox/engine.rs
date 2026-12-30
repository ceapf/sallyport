//! The engine in an inference container: its one fixed command, what its image may not bring, and
//! the limits its argv is held to ([`EnginePolicy`]).
//!
//! The engine takes settings from its command line, its environment and its config files, so all
//! three are held: [`check_argv`](super::check_argv) compares the command with
//! [`engine_command`], the config verifier refuses an image whose variables are not exactly
//! [`image_env`], and the mount-link probe one that holds a file of [`barred_files`].

use sally_core::manifest::Cpus;

use super::argv::{INFER_SOCKET, MODEL_GUEST};
use super::budget::{HOST_SHARE_PERCENT, within_host_share};
use super::check::forbid;
use super::types::{ArgvError, Role};

/// What an engine computes on. What differs between the two in an inference container goes by this
/// one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    /// The processor.
    Processor,
    /// The graphics card.
    Card,
}

/// The label that tells the card's engine image from the processor's.
pub(super) const KIND_LABEL: &str = "sallyport.engine-kind";

impl EngineKind {
    /// The value of [`KIND_LABEL`] on this kind's image; `None`: the image has no such label.
    pub(super) const fn label(self) -> Option<&'static str> {
        match self {
            Self::Processor => None,
            Self::Card => Some("card"),
        }
    }

    /// What is added to the text about an engine that did not start or never got ready: one on the
    /// card ends by itself when it cannot use the card, and says why to nobody.
    pub(crate) const fn possible_cause(self) -> &'static str {
        match self {
            Self::Processor => "",
            Self::Card => "; the graphics card or its driver may be the cause",
        }
    }
}

/// The limits of one inference launch. Its argv carries exactly these values, and its command is
/// the engine's fixed one for this context and this CPU limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnginePolicy {
    /// What the engine computes on: its seccomp profile and its command follow from it, and the
    /// card's has the device and the driver's files.
    pub kind: EngineKind,
    /// `--memory`, in bytes: at most three quarters of `host_memory`.
    pub memory: u64,
    /// The host's total memory, in bytes.
    pub host_memory: u64,
    /// `--pids-limit`.
    pub pids: u32,
    /// `--cpus`; the engine's threads follow from it.
    pub cpus: Cpus,
    /// The context `memory` was computed for, at least 1.
    pub context: u32,
}

/// The limits an inference policy may name at all.
pub(super) fn check_engine(e: &EnginePolicy) -> Result<(), ArgvError> {
    for (flag, none) in [
        ("--memory", e.memory == 0),
        ("--pids-limit", e.pids == 0),
        ("--cpus", e.cpus.millis() == 0),
    ] {
        if none {
            return forbid(format!(
                "an engine's {flag} must be above 0 (podman reads 0 as no limit)"
            ));
        }
    }
    if !within_host_share(e.memory.into(), e.host_memory) {
        return forbid(format!(
            "--memory {}b is more than {HOST_SHARE_PERCENT}% of the host's {} bytes",
            e.memory, e.host_memory
        ));
    }
    // The engine reads 0 as the model's own context, whatever its size.
    if e.context == 0 {
        return forbid("an engine's context must be at least 1");
    }
    Ok(())
}

/// The engine's threads and processes. It makes `-t` + `--threads-http` + 3 of them, so
/// [`THREADS_MAX`] and [`HTTP_THREADS`] stay below it (the relation test).
pub(super) const INFERENCE_PIDS: u32 = 64;
/// Most threads the engine computes with, whatever its CPU limit.
const THREADS_MAX: u32 = 48;
/// The engine's HTTP threads. By default it takes one per host CPU.
const HTTP_THREADS: &str = "4";

/// The variables the processor's image declares ([`image_env`]).
const PROCESSOR_ENV: [(&str, &str); 1] = [(
    "PATH",
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
)];
/// The same for the card's image. Its engine loads the driver's libraries, and the loader is told
/// where WSL puts them; only the image says so, never the argv.
const CARD_ENV: [(&str, &str); 2] = [
    (
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ),
    ("LD_LIBRARY_PATH", "/usr/lib/wsl/lib"),
];

/// The variables an inference image for `kind` declares: these and no other, each with this value.
/// The engine takes settings from its environment (`LLAMA_ARG_*`), so an image must not be able to
/// add one; and it is started by its bare name, so `PATH` picks the file that runs.
pub(super) const fn image_env(kind: EngineKind) -> &'static [(&'static str, &'static str)] {
    match kind {
        EngineKind::Processor => &PROCESSOR_ENV,
        EngineKind::Card => &CARD_ENV,
    }
}

/// The config files the engine reads before its environment and its command line, so that a key
/// the command does not name would apply: the system's, and the user's below `HOME`. That is `/`
/// here, since [`image_env`] lets no image set `HOME` or `XDG_CONFIG_HOME` and the config
/// verifier (`oci/process.rs`) then takes no other `HOME` from podman.
const CONFIG_FILES: [&str; 2] = ["/etc/llama.cpp/config.ini", "/.config/llama.cpp/config.ini"];

/// The same for the card's engine, which loads shared libraries: the processor's two
/// ([`CONFIG_FILES`]); the two files by which the loader could be given another library; and where
/// the driver's libraries were seen to look for settings and for a library of their own
/// (PROBE_NOTES). `/usr/lib/wsl` is barred whole: `LD_LIBRARY_PATH` names a folder below it, so a
/// library that an image put there would go before the image's own.
const CARD_FILES: [&str; 8] = [
    "/etc/llama.cpp/config.ini",
    "/.config/llama.cpp/config.ini",
    "/etc/ld.so.preload",
    "/etc/ld.so.cache",
    "/.nv",
    "/etc/nvidia",
    "/usr/share/nvidia",
    "/usr/lib/wsl",
];

/// The guest paths at which an image of `role` may hold nothing (RT-SUP-03); `kind` is the engine's
/// and says nothing in another role. The root filesystem is read-only, so what the probe finds
/// absent stays absent.
pub(super) const fn barred_files(role: Role, kind: EngineKind) -> &'static [&'static str] {
    match role {
        Role::Inference => match kind {
            EngineKind::Processor => &CONFIG_FILES,
            EngineKind::Card => &CARD_FILES,
        },
        Role::Workspace | Role::Harness => &[],
    }
}

/// The engine's `-t` and `-tb`: its CPU limit rounded up, at least 1. By default it takes one
/// per host CPU, whatever `--cpus` says.
fn engine_threads(cpus: Cpus) -> u32 {
    cpus.millis().div_ceil(1000).clamp(1, THREADS_MAX)
}

/// Where the engine puts the model: no layer on a card; or the whole of it on the one card it is
/// told, and it ends when that card is not found, instead of going on with the processor. By
/// default it would also change settings that were not given until the model fits the card.
const fn placement(kind: EngineKind) -> &'static [&'static str] {
    match kind {
        EngineKind::Processor => &["-ngl", "0"],
        EngineKind::Card => &[
            "-ngl",
            "all",
            "--device",
            "CUDA0",
            "--split-mode",
            "none",
            "--fit",
            "off",
        ],
    }
}

/// The engine's whole command, for a context of `context` cells and a CPU limit of `cpus`. The
/// builder emits it and [`check_argv`](super::check_argv) compares every token with it. It always
/// passes `-m` and never a flag granting file or network reach. It passes `--offline`: the
/// engine's HTTP client cannot be left out of its build, and with that flag three of its download
/// options, measured, make no request (PROBE_NOTES). `--memory` is computed for exactly this
/// command, so it writes out:
/// - where the model goes ([`placement`]), one slot, no cache of earlier prompts (`--cache-ram`,
///   8 GiB by default) and no context checkpoints (32 by default);
/// - flash attention on, and the engine's own default batch sizes: the compute buffers follow
///   from them.
///
/// It relies on the engine's defaults for the rest: a KV cache of type f16, which the estimate
/// counts; the model's file mapped, not read into memory; no full-size cache for a model with a
/// sliding window; and weights repacked for the CPU where the engine can.
pub(super) fn engine_command(kind: EngineKind, context: u32, cpus: Cpus) -> Vec<String> {
    let (context, threads) = (context.to_string(), engine_threads(cpus).to_string());
    let start = ["llama-server", "--host", INFER_SOCKET, "-m", MODEL_GUEST];
    let rest = [
        "-c",
        &context,
        "--jinja",
        "--no-webui",
        "--offline",
        "-np",
        "1",
        "--log-disable",
        "-t",
        &threads,
        "-tb",
        &threads,
        "--threads-http",
        HTTP_THREADS,
        "--cache-ram",
        "0",
        "--ctx-checkpoints",
        "0",
        "--flash-attn",
        "on",
        "--batch-size",
        "2048",
        "--ubatch-size",
        "512",
    ];
    [&start[..], placement(kind), &rest[..]]
        .concat()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The engine computes with its CPU limit rounded up, at least 1 and at most 48 threads, and
    /// its threads (`-t`, the HTTP ones and 3 more) stay under its process limit whatever that is.
    #[test]
    fn the_engines_threads_follow_its_cpu_limit_and_stay_under_its_process_limit() {
        for (millis, threads) in [
            (0, 1),
            (1, 1),
            (1000, 1),
            (1001, 2),
            (4000, 4),
            (47_001, 48),
            (48_000, 48),
            (48_001, 48),
            (u32::MAX, 48),
        ] {
            assert_eq!(
                engine_threads(Cpus::from_millis(millis)),
                threads,
                "{millis}"
            );
        }
        let http: u32 = HTTP_THREADS.parse().unwrap();
        assert_eq!((http, INFERENCE_PIDS), (4, 64));
        for kind in [EngineKind::Processor, EngineKind::Card] {
            let command = engine_command(kind, 512, Cpus::from_millis(2500));
            for pair in [
                ["-t", "3"],
                ["-tb", "3"],
                ["--threads-http", "4"],
                ["-c", "512"],
            ] {
                assert!(
                    command.windows(2).any(|w| w == pair),
                    "{pair:?}: {command:?}"
                );
            }
        }
        assert!(THREADS_MAX + http + 3 < INFERENCE_PIDS);
        // The card's engine: the driver was seen to start 5 more (PROBE_NOTES).
        assert!(THREADS_MAX + http + 3 + 5 < INFERENCE_PIDS);
    }

    /// The card's command is the processor's with another placement: the whole model on the first
    /// card, on no other one, and no setting changed to make it fit.
    #[test]
    fn the_cards_command_differs_in_where_the_model_goes_alone() {
        let of = |kind| engine_command(kind, 8192, Cpus::from_millis(4000));
        let (processor, card) = (of(EngineKind::Processor), of(EngineKind::Card));
        assert_eq!(processor[..5], card[..5]);
        assert_eq!(processor[5..7], ["-ngl", "0"]);
        let placed = [
            "-ngl",
            "all",
            "--device",
            "CUDA0",
            "--split-mode",
            "none",
            "--fit",
            "off",
        ];
        assert_eq!(card[5..13], placed);
        assert_eq!(processor[7..], card[13..]);
    }

    /// Each image declares these variables and no other: the processor's one, and the card's two,
    /// as `images/inference-gpu` writes them.
    #[test]
    fn an_images_variables_follow_its_kind() {
        let path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
        assert_eq!(image_env(EngineKind::Processor), [("PATH", path)]);
        assert_eq!(
            image_env(EngineKind::Card),
            [("PATH", path), ("LD_LIBRARY_PATH", "/usr/lib/wsl/lib")]
        );
        let made = include_str!("../../../../images/inference-gpu/Containerfile");
        let declared: Vec<&str> = made
            .lines()
            .filter_map(|l| l.strip_prefix("ENV "))
            .collect();
        let want = image_env(EngineKind::Card)
            .iter()
            .map(|(n, v)| format!("{n}={v}"));
        assert_eq!(declared, want.collect::<Vec<_>>());
    }

    /// Only the engine reads config files, and both of its places are barred: `HOME` is `/`.
    #[test]
    fn both_config_files_of_the_engine_are_barred_from_its_image_alone() {
        assert_eq!(
            barred_files(Role::Inference, EngineKind::Processor),
            ["/etc/llama.cpp/config.ini", "/.config/llama.cpp/config.ini"]
        );
        for role in [Role::Workspace, Role::Harness] {
            for kind in [EngineKind::Processor, EngineKind::Card] {
                assert!(barred_files(role, kind).is_empty(), "{role:?} {kind:?}");
            }
        }
    }

    /// The card's engine loads libraries, so its image is barred from the processor's two paths,
    /// from the loader's own two files, and from what the driver's libraries were seen to look for.
    #[test]
    fn the_cards_image_is_barred_from_what_its_loader_and_the_driver_read() {
        assert_eq!(
            barred_files(Role::Inference, EngineKind::Card),
            [
                "/etc/llama.cpp/config.ini",
                "/.config/llama.cpp/config.ini",
                "/etc/ld.so.preload",
                "/etc/ld.so.cache",
                "/.nv",
                "/etc/nvidia",
                "/usr/share/nvidia",
                "/usr/lib/wsl",
            ]
        );
    }

    /// The card's label is what `images/inference-gpu` writes; the processor's image has none.
    #[test]
    fn only_the_cards_image_has_a_kind_label() {
        assert_eq!(EngineKind::Processor.label(), None);
        assert_eq!(EngineKind::Card.label(), Some("card"));
        let made = include_str!("../../../../images/inference-gpu/Containerfile");
        let line = format!("LABEL {KIND_LABEL}=card");
        assert_eq!(made.lines().filter(|l| *l == line).count(), 1);
        let plain = include_str!("../../../../images/inference/Containerfile");
        assert!(!plain.contains(KIND_LABEL));
    }
}
