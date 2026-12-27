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
don't trust; estimate fit. State: in progress.

**M3, inference zone.** Goal: chat with a verified GGUF through the broker; the engine lives in Z2
with GPU and nothing else. State: in progress; the sandbox's launch path and profile exist, the
engine image does not.

**M4, agent zone and reference harness.** Goal: a manifest runs a Python harness that uses the
model through the broker and tools through policy; CI red-team drives it with the malicious mock
model. State: in progress; a session can start the harness and gives it its task, and what the
harness writes goes to the connection that created the session. No command of `sally` asks for one
yet.

**M5, desktop UI.** Goal: a non-expert can pull a model and chat or run an agent without touching
YAML, and can see every approval and audit event. State: not started.

**M6, hardening, packaging and release.** Goal: install on a fresh host, see `sally doctor`
green, pull a model, chat, and run an agent. State: not started.
