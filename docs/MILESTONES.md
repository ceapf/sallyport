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
with the engine in a container of its own. Its image is built on your machine (`make images`); none
is published.

**M4, agent zone and reference harness.** Goal: a manifest runs a Python harness that uses the
model through the broker and tools through policy; CI red-team drives it with the malicious mock
model. State: in progress; `sally run` gives the harness a task, shows what it prints and lists
what it staged. Its approvals are answered in another terminal. No command applies staged changes
yet.

The red-team rows whose attacker is the model run again through the shipped harness, in CI's image
job: RT-AG-01, 05, 07, 10 and 15, and the fetch of RT-AG-14. The model there is a script behind a
stand-in engine. Rows whose attacker is the harness's own code do not run through it, since stock
clients send no malformed frame: RT-AG-02 (d), 03, 06, 08, 11, 12, 13, 17 and 19. RT-AG-02 (a) to
(c), 04 and 09 do not either; the suite says why ("The model as the attacker"). Three legs wait:
RT-MDL-10's engine half for the model corpus, RT-AG-10's run with a real small model for the GPU, and
RT-AG-14's MCP half for the gateway (#68).

**M5, desktop UI.** Goal: a non-expert can pull a model and chat or run an agent without touching
YAML, and can see every approval and audit event. State: not started.

**M6, hardening, packaging and release.** Goal: install on a fresh host, see `sally doctor`
green, pull a model, chat, and run an agent. State: not started.
