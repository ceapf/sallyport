# Milestones

A milestone ends when every row the red-team suite marks for it passes in CI
(`tests/redteam/REDTEAM_SUITE.md`, its M column; the suite is the only list) and its report is
written (`docs/reports/M<n>.md`). What v1 contains is in `docs/01_SCOPE.md`.

**M0, environment checks.** Goal: prove on a real host the kernel, Podman and GPU features the
design rests on. State: done on 2026-11-09
([`docs/reports/M0-preflight.md`](reports/M0-preflight.md)).

**M1, security core and a minimal command line.** Goal: a manifest can launch a hardened sandbox
whose only exits are the broker's sockets; egress and credentials are brokered; approvals and audit
work; the red-team CI proves it. No models, no UI. State: done on 2026-11-24
([`docs/reports/M1.md`](reports/M1.md)).

**M2, model library and validation.** Goal: browse, verify, and store models safely; refuse what we
don't trust; estimate fit. State: in progress; `sally models` pulls one file of a Hugging Face
repository, imports a file and lists the library. Browsing is not built.

**M3, inference zone.** Goal: chat with a verified GGUF through the broker; the engine lives in Z2
with GPU and nothing else. State: in progress; `sally chat` asks a model of the library one prompt,
with the engine in a container of its own. It runs on the processor, or on the graphics card when the
manifest asks for it and `config.toml` allows it for the model: an experiment, on WSL alone. The
images are built on your machine (`make images`, `make images-gpu`); none is published.

**M4, agent zone and reference harness.** Goal: a manifest runs a Python harness that uses the
model through the broker and tools through policy; CI red-team drives it with the malicious mock
model. State: in progress; `sally run` gives the harness a task, shows what it prints and lists
what it staged. Its approvals are answered in another terminal. No command applies staged changes
yet.

The red-team rows whose attacker is the model run again through the shipped harness, in CI's image
job: RT-AG-01, 05, 07, 10 and 15, and the fetch of RT-AG-14. The model there is a script behind a
stand-in engine. Rows whose attacker is not the model (the harness's own code, the workspace,
another user) do not run through it: RT-AG-02 (d), 03, 06, 08, 11, 12, 13, 17 and 19. RT-AG-02 (a)
to (c), 04 and 09 do not either; the suite says why ("The model as the attacker"). Three legs wait:
RT-MDL-10's engine half (#431), RT-AG-10's run with a real small model for the GPU, and RT-AG-14's
MCP half for the gateway (#68).

**The first real model, across M2 to M4.** On 28 December 2026, on commit `98ed30b1`, a model that is
no script ran end to end for the first time, by hand: a file of the library
(`granite-4.2-3b-Q4_K_M.gguf`), the engine in its container on the processor, and the harness with a
task under `manifests/examples/demo.yaml`. It needed the images of the three roles, the model checks
and library, the engine's launch, the harness and `sally run`. It ends none of the three milestones.
Not part of it: a GPU (M3). Still to come in them: browsing (M2), and the review and applying of
staged changes (M4).

**M5, desktop UI.** Goal: a non-expert can pull a model and chat or run an agent without touching
YAML, and can see every approval and audit event. State: not started.

**M6, hardening, packaging and release.** Goal: install on a fresh host, see `sally doctor`
green, pull a model, chat, and run an agent. State: not started.
