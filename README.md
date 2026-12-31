# Sallyport

> **Status: pre-alpha. Not ready for use. No security guarantees yet.**
> The security core and a minimal command line are built and tested (milestone M1 of 6, exited
> 24 November 2026), and a first real local model has run end to end inside the sandboxes
> (28 December 2026). Nothing is released, and the interfaces will change. Do not rely on
> Sallyport to contain anything today.

Sallyport is a desktop suite for running local LLMs and agent harnesses inside rootless Podman
sandboxes. A strict permission manifest says what each session may touch (folders, hosts,
credentials, tools), and a trusted broker, `sallyd`, enforces it. **Security comes from
architecture, never from model behavior:** every sandbox runs with `--network=none`, its only
exits are Unix sockets to the broker, and every tool call, egress connection and approval is
audited.

- **Threat model:** [`THREAT_MODEL.md`](THREAT_MODEL.md)
- **Architecture:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Manifest format:** [`docs/MANIFEST_SPEC.md`](docs/MANIFEST_SPEC.md)
- **Plan:** [`docs/MILESTONES.md`](docs/MILESTONES.md)
- **Red-team suite:** [`tests/redteam/REDTEAM_SUITE.md`](tests/redteam/REDTEAM_SUITE.md)
- **M1 exit report:** [`docs/reports/M1.md`](docs/reports/M1.md)

## What works today

The security core is there, and the first path from a local model to an agent in a sandbox. On a
Linux or WSL2 host with rootless Podman you can:

- build it and run its tests, including the red-team suite (`make lint test`, `make redteam`);
  many of its tests attack real containers;
- check a host with `sally doctor`;
- validate a manifest and read what it grants in plain English (`sally manifest validate`,
  `sally manifest summary`), using the examples in `manifests/examples/`.

The broker and the command line can also launch a sandbox from a manifest, with brokered file
tools and a shell tool, egress through an allowlist proxy, credentials injected outside the
sandbox, approvals answered on a terminal, and a hash-chained audit log (`sally audit verify`).
No sandbox image is published: the test suite builds one of its own, and the product's are built
on your machine (below).

`sally chat` asks a model imported into Sallyport's library one prompt, in a session of its own.
`sally run` gives a task to the agent harness with such a model, in a session of a manifest
(`manifests/examples/demo.yaml` is made for a first one). Its approvals are answered in another
terminal, with `sally approve`, which is started first. `sally drill` needs no model: a script tries
eight harmless acts in a session of its own, and the report says what stopped each one, and
how fast where the audit log shows it. The images are built and installed on your
machine: `make images`, then, once `sallyd` has been started for the first time,
`make images-install`, and `sallyd` started again. There is no installer and no UI.
`make images-gpu` builds those images and an engine image for the graphics card: it downloads 1 GB
more from NVIDIA, under NVIDIA's licence, and the finished image is for your machine and not to be
passed on. No session uses the card unless you allow a model to in `config.toml` and its manifest
asks for it ([`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) §3.1 and §3.3); that is an experiment, and
no CI run has a card.
[`docs/dev/TRY_IT.md`](docs/dev/TRY_IT.md) goes through it by hand, step by step.

The first real model ran this way on 28 December 2026, by hand, on commit `98ed30b1`: the harness
was given a task under the manifest `manifests/examples/demo.yaml`, with the model file
`granite-4.2-3b-Q4_K_M.gguf`, on the processor. It shows that the path works from end to end with a
model that is no script. It was one run, and no test of what a model may try: that is the red-team
suite's work.

## How it has been checked

- The red-team suite document lists every attack row; the row's own file, under
  `tests/redteam/rows/`, has its test and its control, and marks what is not built yet. The M1
  rows' tests run in CI, except one that needs WSL.
- A mutation gate runs every night.
- A security review of the trusted core ran during M1. It found three high-severity
  weaknesses; all three were fixed and checked again. The findings still open, none of them
  high, are listed in the exit report with the stage each is due.

## Known limits

- **Shared kernel.** Sandboxes are rootless containers. A flaw in the Linux kernel is outside
  what Sallyport defends against. A stronger isolation tier is planned.
- **Same account.** To the kernel a sandbox runs as your own account, so it shares some of your
  account's kernel allowances. A misbehaving sandbox can make your other programs fail until
  its session is stopped. `THREAT_MODEL.md` section 6 lists this and the other accepted risks.
- **Linux and WSL2 only, command line only.**

## What comes next

The first run was on the processor, as every session is that does not ask for the graphics card. What
it did without, and is not built yet:

- review of staged changes and a command that applies them: today what an agent writes in a `staged`
  folder stays staged, and that folder is not changed. In a folder that the manifest mounts `rw` or
  `brokered` its writes do change your files;
- browsing the models of a Hugging Face repository: today one file of it is pulled by its name;
- published images, an installer and the desktop UI.

Each milestone's goal and state are in [`docs/MILESTONES.md`](docs/MILESTONES.md).

## Platform

Linux first; Windows via WSL2. Requires rootless Podman ≥ 4.9 on cgroup v2. Inference on a
graphics card needs an NVIDIA card under WSL2 with its Windows driver; the NVIDIA Container Toolkit
is not used. `scripts/doctor.sh` checks a host.

## Building

```sh
make lint test
```

The Rust toolchain is pinned in `rust-toolchain.toml`. The rules every change follows are in
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Security

See [`SECURITY.md`](SECURITY.md) for how to report a vulnerability.

## License

Apache-2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Third-party material is listed in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Contributions carry a DCO sign-off
(`git commit -s`).
