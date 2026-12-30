//! The engine in an inference container: its one fixed command, and what its image may not bring.
//! The engine takes settings from its command line, its environment and its config files, so all
//! three are held: [`check_argv`](super::check_argv) compares the command with
//! [`engine_command`], the config verifier refuses an image whose variables are not exactly
//! [`IMAGE_ENV`], and the mount-link probe one that holds a file of [`barred_files`].

use sally_core::manifest::Cpus;

use super::argv::{INFER_SOCKET, MODEL_GUEST};
use super::types::Role;

/// What an engine computes on. Whatever differs between the two in an inference container is
/// matched on this one type, with no default arm: a third kind does not compile before each of
/// those places has an answer for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    /// The processor.
    Processor,
    /// The graphics card. No launch takes it yet (TODO(#116)).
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
}

/// The engine's threads and processes. It makes `-t` + `--threads-http` + 3 of them, so
/// [`THREADS_MAX`] and [`HTTP_THREADS`] stay below it (the relation test).
pub(super) const INFERENCE_PIDS: u32 = 64;
/// Most threads the engine computes with, whatever its CPU limit.
const THREADS_MAX: u32 = 48;
/// The engine's HTTP threads. By default it takes one per host CPU.
const HTTP_THREADS: &str = "4";

/// The variables an inference image declares: these and no other, each with this value. The engine
/// takes settings from its environment (`LLAMA_ARG_*`), so an image must not be able to add one;
/// and it is started by its bare name, so `PATH` picks the file that runs.
pub(super) const IMAGE_ENV: [(&str, &str); 1] = [(
    "PATH",
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
)];

/// The config files the engine reads before its environment and its command line, so that a key
/// the command does not name would apply: the system's, and the user's below `HOME`. That is `/`
/// here, since [`IMAGE_ENV`] lets no image set `HOME` or `XDG_CONFIG_HOME` and the config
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

/// The engine's whole command, for a context of `context` cells and a CPU limit of `cpus`. The
/// builder emits it and [`check_argv`](super::check_argv) compares every token with it. It always
/// passes `-m` and never a flag granting file or network reach. It passes `--offline`: the
/// engine's HTTP client cannot be left out of its build, and with that flag three of its download
/// options, measured, make no request (PROBE_NOTES). `--memory` is computed for exactly this
/// command, so it writes out:
/// - no layer on a GPU, one slot, no cache of earlier prompts (`--cache-ram`, 8 GiB by default)
///   and no context checkpoints (32 by default);
/// - flash attention on, and the engine's own default batch sizes: the compute buffers follow
///   from them.
///
/// It relies on the engine's defaults for the rest: a KV cache of type f16, which the estimate
/// counts; the model's file mapped, not read into memory; no full-size cache for a model with a
/// sliding window; and weights repacked for the CPU where the engine can.
pub(super) fn engine_command(context: u32, cpus: Cpus) -> Vec<String> {
    let (context, threads) = (context.to_string(), engine_threads(cpus).to_string());
    [
        "llama-server",
        "--host",
        INFER_SOCKET,
        "-m",
        MODEL_GUEST,
        "-ngl",
        "0",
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
    ]
    .map(str::to_owned)
    .to_vec()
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
        let command = engine_command(512, Cpus::from_millis(2500));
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
        assert!(THREADS_MAX + http + 3 < INFERENCE_PIDS);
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
        assert_eq!(IMAGE_ENV.map(|(name, _)| name), ["PATH"]);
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
