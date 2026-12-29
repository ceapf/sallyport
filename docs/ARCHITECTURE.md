# Sallyport — Architecture (v1)

## 1. Stack, and where it departs from the original design

| Layer | Choice | Notes |
|---|---|---|
| Broker, sandbox orchestration, model validation, proxies, CLI | **Rust** (`tokio`, `hyper` 1.x + `rustls`, `rustix` for `openat2`, `rusqlite`, `serde`, `schemars`, `clap`, `tracing`; `sallyd`'s own log is the in-tree `sallyd::oplog`, §2.1) | Memory safety exactly where untrusted bytes are parsed. `#![forbid(unsafe_code)]` in every crate. |
| Desktop shell + UI | **Tauri v2** + React + TypeScript (Vite) | Kept. The Rust side of Tauri is a *thin client* of `sallyd`; the webview gets no fs/shell plugins. |
| Inference | **llama.cpp `llama-server`** in our own image, for the CPU; one for the graphics card, off unless the user's settings and the manifest both ask for it (#116) | Kept. Pinned commit. The card's image is built only when asked (`make images-gpu`, §3.1), with CUDA 12.9 and finished code for the 50 series (`sm_120a`), since prebuilt images lack it. |
| Sandboxing | **Podman rootless + crun**; the graphics card as one device and five files, without CDI (§3.3) | See THREAT_MODEL §6 for why not gVisor/microVM on WSL2 in v1. |
| Reference harness | **Python 3.12** | One program on the stock `openai` and `mcp` packages. Runs inside Z3; language has no security weight; maximizes moddability. |
| Training sidecar | **deferred to v2** | Not in v1 at all. |

**Two deliberate deviations from the original requirements:**

1. **The broker is a separate daemon (`sallyd`), not a library inside the Tauri process.** Tauri
   starts it as a sidecar and the CLI talks to the same socket. Reasons: the UI crashing must not
   kill sandboxes; CLI and UI coexist; M1 is CLI-only and must not depend on Tauri; one process
   holds secrets, not two.
2. **"Egress proxy" is not a network proxy the sandbox can route to — the sandbox has no network.**
   Every container runs `--network=none`. A tiny static binary (`sally-shim`) inside the
   workspace sandbox listens on `127.0.0.1:3128` and forwards each TCP connection over a
   bind-mounted Unix socket to `sallyd`, which accepts HTTP-proxy `CONNECT` only (a proxy-form
   request is 405) and applies policy. This
   kills DNS exfiltration, raw-socket exfiltration and any "find the gateway" tricks by
   construction, and it needs zero iptables, which rootless Podman can't give us anyway.

## 2. Components

```mermaid
flowchart LR
    subgraph host["Host (WSL2 Ubuntu) — your UID"]
        direction TB
        tauri["Tauri app<br/>(React UI + thin Rust bridge)"]
        cli["sally CLI"]
        subgraph sallyd["sallyd (one process)"]
            rpc["rpc: control.sock + per-session agent.sock<br/>JSON-RPC 2.0 / NDJSON"]
            sess["session manager"]
            man["manifest loader + validator"]
            sbx["sandbox driver (podman CLI)<br/>roles: workspace / harness / inference"]
            llm["llm: per-session llm.sock<br/>checked chat → llama-server over infer.sock"]
            tools["tool router<br/>fs.* (openat2) · fetch · shell (podman exec)"]
            appr["approval queue"]
            egress["egress proxy + token proxy<br/>(hyper + rustls)"]
            secrets["secrets store (0600)"]
            lib["model library<br/>sqlite + blobs/sha256/*"]
            hf["HF client + downloader<br/>quarantine → verify → promote"]
            audit["audit writer (hash chain)"]
        end
    end
    subgraph z2["Z2 inference container (one session's)"]
        ls["llama-server --host /run/sallyport/infer.sock"]
    end
    subgraph z3h["Z3 harness container"]
        harness["harness (Python)"]
        mcp["MCP stdio servers"]
        hshim["sally-shim :8080 → llm.sock"]
    end
    subgraph z3w["Z3 workspace container"]
        ws["commands the broker runs"]
        shim["sally-shim :3128 → net.sock"]
    end
    tauri --> rpc
    cli --> rpc
    rpc --> sess
    sess --> man & sbx & llm & tools & appr & egress & audit
    sbx -. podman create, init, start .-> z2 & z3h & z3w
    llm <--> ls
    harness <-->|agent.sock| rpc
    harness -->|out.sock| sess
    harness --> mcp
    harness --> hshim
    hshim --> llm
    tools -. podman exec .-> ws
    ws -. HTTP_PROXY .-> shim
    shim --> egress
    tools --> appr
    egress --> secrets
    hf --> lib
    lib -. ro mount .-> ls
```

### 2.1 `sallyd` modules (crate `sallyd`, library crate `sally-core` for pure logic)

| Module | Responsibility | Trust-critical? |
|---|---|---|
| `sally-core::manifest` | Parse (strict), validate (denylist, realpath, wildcard rules, secret refs), summarize (plain English), JSON Schema export | **yes** |
| `sally-core::model::{gguf,safetensors,detect,hash,import}` | Format detection by magic, bounded parsers, SHA-256, zip import hardening, fit estimation | **yes** |
| `sally-core::audit` | Hash-chained NDJSON writer, verifier, redaction of secret values and oversize args | yes |
| `sally-core::recording` | The file of a recorded conversation: its layout, the key its frames are sealed with (HKDF-SHA256, ChaCha20-Poly1305 of `ring`), the chain over it. No file and no clock. `seal` is `sallyd`'s half, `open` is `sally`'s: one module, so that they cannot drift apart | yes |
| `sally-core::secrets` | Load/store 0600 TOML; `Secret` newtype with redacted `Debug`, `zeroize` on drop; name-only references everywhere else | **yes** |
| `sally-core::hf` | The HF Hub client's decisions, with no socket: names validated and encoded, the bounded parse of a repository's file list (path, size, LFS sha256 at one commit), each hop's request (host, path, range, whether it carries the token), the decision on each response head (redirect, bounded wait, body, refusal) and the resume rules. Search and the Range fetch of a GGUF header come later (#214) | no (but handles untrusted bytes → bounded, fuzzed) |
| `sally-core::library` | SQLite index of blobs; content-addressed store; immutability (`chmod 0444`). The SQLite is the bundled one this crate pins; the database is only an index, and the blob directory decides what a model's bytes are. Bytes enter `blobs/` two ways, both ending in one tail (read-only, linked, then the row), and only a file the library created is ever linked: import runs the whole SI-6 chain on its own copy; a download is a partial the library creates and locks, which verify checks against the publisher's SHA-256 before anything else reads it, then magic and parse, without the library's lock; promote takes only a verified download | yes |
| `sallyd::hf` | The HF client's transport: one lookup on the host, answers the egress proxy's address filter refuses (loopback/private/link-local/own/connected networks) refused, a pinned address dialled on 443, TLS verified against the anchors of a checked CA bundle (`egress::roots::BundleFiles`, the client's only constructor argument for them; production: the system bundle owned by root); requests exactly as `sally-core::hf` plans them, the token only on a hop to `huggingface.co` itself, never again once a redirect chain has left it; the file list from `huggingface.co` only; file bytes only into the library's download. Its one caller is `models.pull` (`hf::hub`: a client of its own for each pull) | yes |
| `sallyd::sandbox` | Build and check each role's `podman create` argv from manifest + profile; mount prep (realpath re-check, socket dirs); launch/exec/kill/wait; image digest check; the engine's fixed command and what its image may not bring (`engine`), the one model slot and the instance's launch (`launch::inference`), the checked connect to its socket (`connect`, `infer_socket`) and its one end entry (`unload`) | **yes** |
| `sallyd::rpc` | `control.sock` (trusted methods, §4.1) and per-session `agent.sock` (the MCP subset, §4.2); bounded NDJSON framing, duplicate-key-refusing JSON, per-session rate and connection caps, `SO_PEERCRED` UID check before a byte is read, an audit entry before every reply | **yes** |
| `sallyd::llm` | Per-session `llm.sock` (§4.4): HTTP/1.1 through hyper; the broker reads and decides on the head itself and gates hyper's writes; strict body allowlist; the model backend is a constructor argument: for a session started with a model, its own instance's engine (`engine`), which gets a request written from the checked chat (`request`) and whose answer is parsed as hostile input (`engine_wire`, `engine_events`, `engine_reply`) | **yes** |
| `sallyd::session` | Lifecycle (§5.4): launch the workspace → list and supervise → for a session with a model, launch its instance and wait until its engine is ready → bind and serve `agent.sock`, and `llm.sock` with a model → for one with a harness, bind `out.sock` too, launch it and take its output there → stop (every container keeps an owner that stops it, also after a panic). An instance belongs to one session, carries its id and ends with it | yes |
| `sallyd::daemon` | Startup (Task 12): before the log and its thread, root and set-id refused, then `sallyd` starts itself again once, in place, with its allocator settings (`MALLOC_MMAP_THRESHOLD_=131072`, and none of `GLIBC_TUNABLES`, `MALLOC_MMAP_MAX_`, `MALLOC_TRIM_THRESHOLD_` and `MALLOC_TOP_PAD_`; `SALLYD_RESTARTED` marks it), unless it was started with them, and refuses to go on without them; then umask 077, no core dumps (its own core limit is the containers', 1, since podman inherits it; a hard limit of 0, or a `core_pattern` that begins with `@`, refuses the start: RT-FS-27), non-dumpable, refuse root and set-id, the `$XDG_RUNTIME_DIR/sallyport` fd checked and `flock`ed to its end (one `sallyd` per user), `NOFILE` raised; the crash reporter that turns a session task's panic into `session.crash` | **yes** |
| `sallyd::oplog` | The operational log on stderr: in-tree, no `tracing` subscriber. Diagnostics only, after the audit entry; each value redacted, escaped (`sally-core::text`) and capped at 4 KiB, the line at 16 KiB; a bounded queue and a writer thread, so logging never blocks. Never manifests, argv, bodies, model output or environment | yes |
| `sallyd::tools` | The built-in tools as the approvals `Executor` (§4.3, Task 11): `path` (guest path → mount + canonical rel), `args`, `fs` (openat2 beneath a checked root: the host pin for `brokered`/`ro`, the workspace's own view through the container init's `/proc/<pid>/root` for `rw`/`staged`), `tag` (destructive tagger), `shell` + `exec` (`podman exec` runner; finds, limits and kills the call's processes through pidfds), `procs`, and `fetch` (`fetch_url` the URL, `fetch` the checks and the reply, `fetch_client` one exchange through the session proxy's `Connector`, §7) | **yes** |
| `sallyd::approvals` | Queue, canonicalization, rendering sanitization, single-use IDs, timeout, flood control, notifications to UI/CLI | **yes** |
| `sallyd::egress::{server,policy,addr,net,…}` | Accept streams from `net.sock`; parse the request head (bounded, CONNECT only in v1); policy decision; host addresses → resolve → filter → pinned connect; CONNECT splice for every allowed host without a secret grant, opened only by a client hello naming the `CONNECT` host (`hello`, `splice`). A grant host's tunnel is intercepted: the proxy terminates TLS with a session-CA leaf, injects the grant's header and redacts every response (`intercept`, `rewrite`, `inject`, `redact`; Tasks 9a, 9b; §7) | **yes** |
| `sally-shim` (separate crate, musl static, std only) | generic relay (AMENDMENTS-01 §3.3) and the workspace and harness containers' entry (§3.3), reading no setting from the environment: `idle` serves its listeners, or none; `run … -- /abs/CMD` starts its listeners, then CMD (absolute, never looked up in `PATH`) as its child with an empty stdin, exits with the child's status, and writes nothing to stdout; each of the relay's own ends, a closed list (a lost listener, more than 100 transient accept failures in a row 50 ms apart, a stalled connect, a thread a connection needs that cannot start (`idle` and `run`), a panic in any thread, caught by a panic hook since `panic = "abort"` cannot be set for one crate) exits 70 in all three modes with one line on stderr, `run` mode killing and reaping the child first (70 is a diagnostic only: a child can exit 70 too, and under `sallyd` nothing reads the status or the line; an end the main thread does not act on within 2 s, and a panic on the main thread, exit at once and leave the child to the container's end; an end at which no further thread can start writes no line, since the last line needs a thread of its own and a direct write to a stalled stderr would block for ever); a relay that never came up (its start not finished: readiness lines written and `run`'s command started) exits 1 (70, below, if a stalled connect to `run`'s output socket held it up), as do `run`'s command whose status could not be read (ECHILD, with SIGCHLD ignored) and stdio mode's other errors, its stdin thread among them; a usage error exits 2; a stop signal reaches the relay alone and is not passed on to the child, which ends with its container (podman-init signals the entry's PID only, PROBE_NOTES; by design, #439); each takes `--listen LOOPBACK_IP:PORT=/abs/sock` (repeatable; `127.0.0.1:3128` → `net.sock`, `127.0.0.1:8080` → `llm.sock`) with one fresh UDS connection per TCP connection, opaque bidirectional copy with fixed 16 KiB buffers, half-close propagated, a read or write error ending only its own direction (after a failed write toward the server the client's bytes are discarded for at most the linger from that write, whether it then sends on, half-closes or goes silent, so a reply in flight is not cut before the linger, #76; a client read error also ends the server-to-client direction), at most `--max-connections` (default 16, shared by all listeners; each costs two threads against the sandbox's `pids` limit, so the default with every listener, `main`, the logger and the watchdog fits half the harness's fixed 128; a workspace relay's value from `runtime.pids` is #421; until then a workspace at its `pids` limit ends on its next connection) live connections, a watchdog that ends the relay (exit 70) when a connect to the server's socket, stdio mode's and `run`'s to its output socket included, is still pending more than five checks (a check a second) after the check it began under (so a stall ends the relay between 5 and 6 s, never before 5 s, and 2 s later when it is `run`'s to its output socket, §3.3; a freeze, however long, adds one check), which happens only when that socket's queue is full (the relay's own connections cannot fill it, #313), diagnostics handed to one logger thread through a queue of 4 lines (a line due while stderr stopped draining is dropped, so no accept loop or connection waits on stderr), and a 30 s linger for a client that never closes, or still sends, after the server finished; a write call toward the client that gets no byte accepted within the linger fails, so a client that stops reading is cut some lingers later, the count being the kernel's, and one that reads again then gets the reply cut short and an EOF (a reset if it had sent bytes the relay never read), left to the relayed protocol's framing (#155); `--stdio /abs/sock` for stdio clients. Parses nothing, holds no policy, listens on IPv4 loopback (127/8) only (`::1` too is refused); `make shim-check` keeps it static and dependency-free | low (dumb, inside the sandbox) |
| `sally-proto` | Shared request/response types; `ts-rs` generates TypeScript for the UI | no |
| `sally-keys` (separate crate, a program of its own) | The keys for recording a session's conversation, and the only holder of the `age` library (`deny.toml` and `sally-keys` `tests/alone.rs`: neither `sally` nor `sallyd` has it in its tree). One start does one step, named by its one argument: `make` a key pair, `lock` a session's key to the public half, `open` it with the private half's file and its passphrase. It turns core dumps off and makes itself non-dumpable before it greets, and only then `sally` writes the request; request and answer go over two pipes, at most 20 KiB and 16 KiB, and a refusal is one byte. `sally` starts it from the folder that it runs from itself, by its full path and with an empty environment, and only if nobody but the user and root could have written it, its folder or one above; so it has to be installed beside `sally` | **yes** |
| `sally` CLI | `doctor`, `manifest validate`, `models …`, `secrets …`, `recording setup\|verify\|show`, `sandbox run`, `run`, `chat`, `approvals`, `audit tail\|verify`, `sessions …` | no |

## 3. Process and sandbox layout

### 3.1 Host filesystem
```
~/.config/sallyport/
  config.toml                 # a trusted file (below); [sandbox] runtime, runtime_path, podman_path;
                              # [recording] public_key, put there by `sally recording setup`;
                              # [gpu] memory, models
  secrets.toml                # 0600; name = "value"
  manifests/*.yaml            # user manifests
~/.local/share/sallyport/
  library/                    # 0700, as are blobs/, blobs/sha256/, quarantine/ and downloads/
  library/library.db          # sqlite, 0600: the index
  library/blobs/sha256/<hex>  # immutable 0444 model files
  library/quarantine/<pid>-<n>/  # an import's copy before verification (mkdirat makes the
                                 # name unique); removed when the import ends
  library/downloads/<hex>.part   # 0600, a download in progress, named by the publisher's
                                 # SHA-256 and flock-ed while pulled; kept for a resume, deleted
                                 # on a refusal its bytes cannot survive and after promote
  audit/audit-YYYYMM.jsonl    # hash-chained; audit.head = newest {seq, hash}; audit.lock
  sessions/                   # 0700
  sessions/<id>/              # 0700, created fresh per session (#10)
  sessions/<id>/profiles/     # the embedded seccomp profiles, written 0600 at launch, an inference
                              # instance's among them (its socket is in a tmpfs in its container)
  sessions/<id>/stage/<n>/{upper,work}   # staged mount n: kept for `sally session changes`;
                                         # sandbox::staged_changes lists upper/ (RT-FS-15)
  sessions/<id>/record        # 0600, only for `audit.record: conversation`: the locked recording
                              # of its chats (§4.4); no container mounts it; kept after the stop
  sessions/<id>/git/<k>/{upper,work}     # .git overlays of rw mounts: discarded at teardown
  podman/                     # 0700: hermetic podman (#11, §3.5)
  podman/containers.conf      #   generated at startup; CONTAINERS_CONF of every podman call
  podman/config/              #   empty; XDG_CONFIG_HOME of every podman call
  podman/home/                #   empty; HOME of every podman call (Task 14)
  podman/hooks/               #   empty; --hooks-dir of every `podman create`
  podman/mounts.conf          #   empty; --default-mounts-file of create, init and start
  images.lock                 # a trusted file (below): the bundled images by digest and the
                              # engine commit; put here by `make images-install`, read at start
  logs/
  bin/crun -> crun-<version>  # pinned upstream OCI runtime (static, signature-verified); the
                              # default sandbox.runtime_path. Never the distro crun (AMENDMENTS-02 B5)
$XDG_RUNTIME_DIR/sallyport/   # $XDG_RUNTIME_DIR must be ours and 0700 (checked at launch)
  control.sock                # 0600; CLI + UI
  sessions/<session-id>/      # 0700, created fresh per session
  sessions/<session-id>/workspace/net.sock   # created by sallyd, workspace role only (proxy mode)
  sessions/<session-id>/harness/{llm,agent}.sock   # created by sallyd, harness role only
```

**Trusted files.** `config.toml` and `images.lock` are the user's own word, read through one
reader (`sally_core::trusted`), `config.toml` by `sallyd` and the CLI, `images.lock` by `sallyd`,
each once at start; `sallyd` reads `config.toml` once more for each create that is to be recorded,
for `[recording]` alone, so that a key set up while it runs is the one it compares and logs. The
whole file has to parse for that. If it does not, after a change made while `sallyd` runs, `sallyd`
refuses a create that is to be recorded, `recording-config`, unless something before that refused it
already, and starts others as before; `sally` reads the file for every launch, so it launches
nothing then; for one that is to be recorded it reads it once more, for the recording key. The
reader opens `/` and then each folder of the path in turn on descriptors, following no link
(`RESOLVE_NO_SYMLINKS`); each folder must be owned by root or the user and not writable by group or
others, the owner and write rules of the folders above a configured binary. No link is followed
anywhere on the path, a root-owned one included, which is stricter than a configured binary's check
(that judges a link by its target's folders): a host whose home or XDG folder is reached through a
link (an image-based distribution's `/home`, a home moved to another disk) is refused at start
naming the link, and so is a folder on the way that group or others can write (a `002` umask can
leave one), even when the file itself is missing. The file is opened
beneath the last folder, again following no link, and must be a regular file owned by the user,
not writable by group or others, with one hard link, within a size bound (64 KiB and 4 KiB), read
one byte past it. A failure refuses the start (the CLI: the command) naming the file and the
check. A missing file (or folder on the way) is the defaults for `config.toml` and no bundled
image for `images.lock`; a folder that fails a check is refused even when the file is missing.
`sally recording setup` is the one command that changes `config.toml`
(`sally_core::trusted::change_trusted`): the folders and the old file pass the same checks, the
last folder is locked (`flock`) from before the old text is read, and the new text, the old one
with a `[recording]` table after it, is written to a new 0600 file in that folder, synced and
renamed over the old one, so a reader sees one text or the other. A folder that is missing on the
way is made, 0700. A key that is there is never replaced. A `sallyd` from before that table refuses
to start on a file that has it.
These checks stop another local user and a link the user did not plant. What keeps a sandbox
from either file is the mount rule (RT-FS-05: the config home, the data home and their
`sallyport` folders are subtree rules), since a sandbox runs with the user's uid.

`[gpu]` in `config.toml` says what a session may have of the graphics card. Neither setting has a
default, and unless both are set no model may use the card. A session gets it only when its manifest
says `model.gpu_layers: all` as well.

- `[gpu] memory` is the most of the card's memory that an engine may be estimated to need. Take the
  estimate of the largest model on your list, at the context you use, rounded up to a whole GiB.
  Never more than the card's total, less what Windows shows in use without an engine, less 1 GiB.
  Example: 4GiB for a model of 2.1 GiB at a context of 8192 (estimate 3,805 MiB; measured
  2,980 MiB). It is checked before the start. The card does not enforce it. The estimate of a model
  is in bytes `model.memory` in the `session.start` of a session that ran it on the processor, and a
  create refused `model-unfit` for its size names it; a smaller file can have the larger one.
  `sallyd` does not compare the setting with the card. A size of 0 refuses the file.
- `[gpu] models` lists the SHA-256 of each model that may use the card, 64 lowercase hex digits. A
  wrong entry, or a model named twice, refuses the file. Bring Windows, WSL and every graphics
  driver up to date before you add one.

`sallyd` reads both once, so a model taken off the list may use the card until `sallyd` is started
again. A `sallyd` or `sally` from before these settings refuses a file that has them: update both
first.

`images.lock` is strict: `KEY=value` lines, each ending in a newline, no blank line, space or
comment, each key once. `workspace`, `harness` and `inference` are
`localhost/sallyport-<key>@sha256:<64 lowercase hex>`; `engine_commit` is 40 lowercase hex
digits. An unknown key, a repeated key or a bad value refuses the start, naming the line. A
missing entry is no bundled image of that role. A bundled digest not in the local store refuses
the launch `digest-mismatch`; nothing is pulled. An inference launch is refused `engine-mismatch`
unless `engine_commit` is there and is the commit that the model checks were written for
(`sally_core::model::ENGINE_COMMIT`): another engine may read a file otherwise than the parser
that passed it. A launch takes no image alone, but one value that holds an image and the
commit named beside it (`Bundled::engine`, `Bundled::card_engine`); outside the tests only the
lock's reader makes a `Bundled`. The image must name the same commit itself, as 40 lowercase hex
digits in its label `sallyport.engine-commit`, read by digest from the local store: a lock and an
image that do not belong together are refused `engine-mismatch` too, and so is an image without the
label. A second label, `sallyport.engine-kind`, stands on the graphics card's engine image alone,
with the value `card`: an engine for the processor is refused `engine-mismatch` when its image has
that label, whatever it says, and one for the graphics card when its image does not say `card`.

A fifth key, `inference-gpu`, in the same form, names the engine image for the graphics card. It
stands only in a lock that `make images-gpu` wrote. `sallyd` reads the key and counts its digest
among the bundled ones. A session whose engine runs on the card gets this image, and every other the
`inference` one; neither stands in for the other. A `sallyd` that does not know the key refuses its
start with such a lock, so `sallyd` is updated before such a lock is installed. The image has its
engine from the same source at the same commit, compiled with NVIDIA's CUDA 12.9. A program that is
to load the driver cannot be static, so the image holds the loader and five C libraries beside the
engine (`images/inference-gpu/files`); what the engine needs of CUDA is linked into it. It declares
two variables, `PATH` and `LD_LIBRARY_PATH=/usr/lib/wsl/lib`, and carries the label
`sallyport.engine-kind=card` too, which the processor's image must not have. Its network inputs
stand in a file of their own, `images/pins-gpu`, so nothing of it changes what the other images are
built from.

Every bundled image must also carry this `sallyd`'s contract number, exactly, in its label
`sallyport.contract` (`images/contract`, `sally_core::image_contract::IMAGE_CONTRACT`), else the
launch is refused `image-mismatch`, whose text says what to run, or that `sallyd` is the older of the
two. Bundled are an image taken as a role's default, an inference image, and any image of which
`images.lock` names a digest, whatever name, role and digest it has in the manifest (podman can list
two for one image). Any other image that a manifest names needs no such label, since it brings its
own entry; one that has the label is held to the same number, because it is most likely a bundled
image that the lock no longer names, or one that starts from such an image. All three labels are the
word of whoever built the image. They find a mix-up, not a forged image.

The number goes up in two cases: when what `sallyd` expects of an image changes, and when a security
fix changes what goes into an image. It is one number for all bundled images. After the second case
too, `sallyd` refuses the images built before it until the user has rebuilt and installed them and
started `sallyd` again. From then on `images.lock` names the new images only, and the old ones are
still in the store. A manifest that names an old one by its digest is still refused, and must name
the new digest, or no image. Not refused is an old image without the label: one from before there was
a label, or one of the user's that took files from an old bundled image and starts from another. CI
holds a pull request that changes what goes into an image, or the part of the build's podman helper
that only the image build uses, until it raises the number or its description says why no security fix
is in it (`scripts/image-contract.sh`, whose header names what it does not watch).

### 3.2 `podman create` argv: common prologue (normative)
Built by the pure `sallyd::sandbox::{workspace,harness,inference}_argv` (one container per role,
AMENDMENTS-01 §2). The verb is `create`: the launcher checks the created container before it
starts it (§3.5). Every builder checks its own output with `check_argv` against a per-role
policy (`Allowed`), an **allowlist**:
- the global options exactly `--runtime <the checked runtime> --hooks-dir <Sallyport's empty
  hooks directory> --default-mounts-file <Sallyport's empty mounts file>`, then `create`;
- one spelling per option: `--flag value` for the options written that way below, `--flag=value`
  for the others, bare flags without a value; the other spelling is refused;
- only the options below, each with its exact value or value shape (`--user` is the session's
  ids, the seccomp profile is the role's file under the profiles directory, environment variables
  only the role's exact name/value pairs plus `expose_env` placeholders, and the harness's
  `SALLY_TASK` by its name alone, §3.3); `--device` is refused everywhere, and `--mount`
  everywhere but in the engine on the graphics card, which has it once, as one fixed text for
  `/dev/dxg` (§3.3); `--workdir /` (that value only, as two tokens), `--image-volume=ignore` and a
  bare `--no-healthcheck` are required, and every other health-check option is refused;
- every option at most once (mounts, variables, `--security-opt` and `--ulimit` kinds included;
  `--tmpfs` once per target: `/tmp` in every role, and the socket directory besides it in the
  inference role only), no bind and tmpfs at, above or below the same path,
  every hardening option exactly once, `--ulimit` as exactly `core=1:1`, `nofile=512:512` and
  `msgqueue=0:0`;
- every `-v` source a declared source of that role at its declared guest path: `ro` grants only a
  read-only bind, `rw` a read-write bind plus binds and overlays of paths inside it at the
  matching guest path, `staged` only an overlay; overlay upper and work directories only inside
  the session's scratch directory, and no two of them equal or nested; another role's socket
  directory is never a source (SI-2); `/` is never a source, scratch or profile directory;
- the image in the shared digest-pinned grammar (`sally_core::manifest::is_pinned_image_ref`:
  never a Podman transport such as `dir:` or `docker-daemon:`, SI-11);
- the command after the image exactly the role's fixed command.

The snapshots in `crates/sallyd/tests/snapshots/` are the normative examples.
```
podman --runtime <checked runtime_path>          # AMENDMENTS-02 B5: never the distro crun
  --hooks-dir <data>/podman/hooks                # empty, Sallyport-owned (#11)
  --default-mounts-file <data>/podman/mounts.conf  # empty: no system mounts.conf (6b review)
  create --rm --name sp-{ws|h|infer}-<id>
  --label sallyport.installation=<installation id>   # the orphan sweeps match it
  --pull=never --http-proxy=false --log-driver=none   # AMENDMENTS-01 §6.1
  --ulimit core=1:1         # a crash leaves no dump, every role: with 0 a host's crash program still gets one (RT-FS-27)
  --ulimit nofile=512:512   # descriptor limit, soft = hard, every role; it does not bound descriptors in flight (#271)
  --ulimit msgqueue=0:0     # no POSIX message queue, every role: its bytes count against the host account (RT-AG-09)
  --network=none --no-hosts          # NOT --dns=none: Podman 4.9 rejects it with --network=none (preflight V4)
  --read-only --read-only-tmpfs=false
  --cap-drop=ALL --security-opt no-new-privileges
  --security-opt seccomp=<data>/sessions/<id>/profiles/seccomp-{workspace|harness|inference|inference-gpu}.json
  --security-opt label=disable
  --userns=keep-id --user <uid>:<gid>
  --workdir / --image-volume=ignore --no-healthcheck   # the image adds no mount (RT-FS-02) and no health check (RT-SUP-05)
```
`label=disable`: the mounts are the user's own directories, which SELinux would only allow after relabelling (`:z`/`:Z` rewrites host labels); keeping SELinux confinement on SELinux hosts is #29 (M6).
`--user` is the caller's own `getuid`/`getgid` (the snapshots' `1000:1000` is the fixture's): with `keep-id` that is the host user inside, so `rw` writes stay the user's.
Bind mounts are `<host>:<guest>:{ro|rw},nosuid,nodev,bind` (`bind` = non-recursive). Overlays
are `<host>:<guest>:O,upperdir=<scratch>/upper,workdir=<scratch>/work` with nothing else: Podman
4.9.3 refuses other options next to `O` (probed in Task 6a), so overlays are not `nosuid,nodev`;
`no-new-privileges`, `--cap-drop=ALL` and the seccomp profile keep set-id files and device nodes
inert there.

### 3.3 Per role
**Workspace** (mounts, egress socket, toolchain; idles until the broker execs into it):
```
  --tmpfs /tmp:rw,{noexec|exec},nosuid,nodev,size=<tmp_size>
  --pids-limit <pids> --cpus <cpus> --memory <memory>b --memory-swap <memory>b   # no swap
  --init --env-host=false --timeout <runtime.timeout + 689>   # conmon backstop, seconds (#92)
  --hostname sandbox
  [--env {HTTP,HTTPS,ALL}_PROXY=http://127.0.0.1:3128 (and lowercase) --env NO_PROXY= --env no_proxy=]   # proxy mode
  [--env {SSL_CERT_FILE,REQUESTS_CA_BUNDLE,CURL_CA_BUNDLE,GIT_SSL_CAINFO,PIP_CERT,CARGO_HTTP_CAINFO,AWS_CA_BUNDLE}=/run/sallyport/ca-bundle.pem
   --env NODE_EXTRA_CA_CERTS=/run/sallyport/session-ca.pem]                                            # proxy mode + secrets
  [--env <expose_env>=sallyport-placeholder]
  -v <host>:<guest>:ro,…        # ro and brokered
  -v <host>:<guest>:rw,…        # rw; then from the launch scan (required for every rw mount, AMENDMENTS-02 B2(a)):
  -v <host>/<p>:<guest>/<p>:rw,…                               # every directory between the root and a .git entry, bound
                                                               # onto itself so it cannot be renamed away (EBUSY)
  -v <host>/<rel>/.git:<guest>/<rel>/.git:O,upperdir=<data>/sessions/<id>/git/<k>/upper,workdir=…/work
  -v <host>/<rel>/.git:<guest>/<rel>/.git:ro,…                 # .git files (worktree/submodule pointers)
  -v <host>:<guest>:O,upperdir=<data>/sessions/<id>/stage/<n>/upper,workdir=…/work      # staged (B2(b))
  -v $XDG_RUNTIME_DIR/sallyport/sessions/<id>/workspace:/run/sallyport:ro,…               # net.sock + CA bundle (connect only)
  <runtime.image or bundled workspace image>@sha256:<digest> /opt/sallyport/sally-shim idle
      [--listen 127.0.0.1:3128=/run/sallyport/net.sock]                                    # proxy mode
```
The relay (`sally-shim`) is the entry: in `idle` mode it serves its listeners and ends the
container if one is lost; with no listener (mode `none`) it only idles. Any exit of the workspace
container on its own ends the session `relay-lost` (§5.4). `check_argv` compares the command token
for token with the one the builder writes for the role and network mode; the old
`/opt/sallyport/entry` command is refused, so an image built for it fails at start.
**Harness** (no mounts, no egress, no GPU; fixed 1 CPU, 1 GiB, 128 pids):
```
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256MiB --pids-limit 128 --cpus 1 --memory 1GiB --memory-swap 1GiB
  --init --env-host=false --timeout <runtime.timeout + 689>   # the session's manifest (#92)
  --hostname sandbox
  --env OPENAI_BASE_URL=http://127.0.0.1:8080/v1 --env OPENAI_API_KEY=sallyport
  --env SALLY_TASK                   # the name alone; podman's own environment has the value
  -v $XDG_RUNTIME_DIR/sallyport/sessions/<id>/harness:/run/sallyport:ro,…                 # llm.sock, agent.sock, out.sock (connect only)
  <harness.image or bundled harness image>@sha256:<digest> /opt/sallyport/sally-shim run
      --listen 127.0.0.1:8080=/run/sallyport/llm.sock -- /opt/sallyport/harness
```
In `run` mode the relay starts the image's harness command as its child, with no arguments,
and exits with the child's status; a lost listener kills the child. The bundled image's command is
the reference harness (`images/harness/harness`). It takes its task from `SALLY_TASK`, and without
one it ends at once with status 1. Its model client never asks again after an error: the error ends
the run, so it is not hidden, and no further chat is admitted and recorded for it.

The task's text is in no argv of `sallyd`'s or podman's: the `create` names the variable alone, and
that one podman has the value in its environment, which is otherwise fixed. The command line of
`sally run` holds one that is typed there until the run ends, and none that `--task-file` names.
`check_argv`
requires the name once for the harness and refuses it with a value, for another role and for the
mount-link probe, and any other variable named alone. A podman that has no value for it leaves it
out and says nothing, so the config check compares the container's with the session's, byte for
byte, before `podman start`, and names only the variable.

The harness's output does not go through podman, whose log driver stays `none`. Before it listens
or starts the command, the relay in `run` mode opens three connections to
`/run/sallyport/out.sock`, a path fixed in the binary, and names each by its first byte: `1` is the
command's standard output, `2` its standard error, and `r` carries a report. Without them it ends
with status 1 and starts nothing; a connect that stays pending past the relay's bound ends it with
status 70 instead, about 8 s after that connect began, with no line while it still waits. The
command holds the first two as its descriptors 1 and 2, and its standard input is empty. They are
sockets, so opening `/dev/stdout` or `/dev/stderr` by path fails in a harness; writing to the
descriptors works. Once the command is reaped, the report says how it ended: `e` and its status
byte, `s` and the signal's, or `l` when the relay ended for a reason of its own, as for a lost
listener, and ended it. The relay's own lines never travel on these connections.
**Inference** (one read-only model file; on the processor here, on the graphics card below):
```
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256MiB --pids-limit 64 --cpus <n> --memory <m>b --memory-swap <m>b
  --init --env-host=false --timeout <runtime.timeout + 689>   # its session's (#92)
  -v <blobs>/sha256/<hex>:/models/model.gguf:ro,…
  --tmpfs /run/sallyport:rw,noexec,nosuid,nodev,size=65536   # llama-server creates infer.sock
  <inference image>@sha256:<digest>
  llama-server --host /run/sallyport/infer.sock -m /models/model.gguf
               -ngl 0 -c <ctx> --jinja --no-webui --offline -np 1 --log-disable
               -t <threads> -tb <threads> --threads-http 4
               --cache-ram 0 --ctx-checkpoints 0
               --flash-attn on --batch-size 2048 --ubatch-size 512
```
`-m` is always passed (without it llama-server boots as a multi-model router). The policy names
this launch's own memory, CPU and process limits, its context and the host's total memory:
`check_argv` requires exactly those limits (`--memory` is never left out), refuses a limit of 0
(podman reads it as none), a memory limit above 75% of the host's total and a context of 0 (the
engine reads it as the model's own), and compares the command token for token with the one for
that kind of engine, context and CPU limit. So a layer on a GPU for the processor's engine, any
number of layers but `all` for the card's, `--models-dir`, `--models-preset`,
`--slot-save-path`, `--webui*`, `--path`, `--lora`, `-hf`, a cache type and every other flag are
refused (AMENDMENTS-01 §6.2).

The engine's HTTP client cannot be left out of its build (`docs/dev/PROBE_NOTES.md`). What stops a
download is, in order: no flag, variable or config file for one passes; `--offline`, with which
three download options, measured, make no request (`--model-url`, `--hf-repo`, `--mmproj-url`; it
does not stop every one); the seccomp filter, which allows Unix sockets only; and no network.
The engine is built without TLS, so an `https` download fails.

**An engine on the graphics card** differs from the processor's in these things and in nothing else
(`EngineKind`, `sandbox/engine.rs`). A session gets one when its manifest and the user's settings
both say so (§3.1, §4.1), and never the processor's in its place:
- the seccomp filter: `<data>/sessions/<id>/profiles/seccomp-inference-gpu.json` (§3.4);
- the device, by `--mount` and, as one token, `type=bind,src=/dev/dxg,dst=/dev/dxg,` followed by
  `bind-propagation=rprivate,bind-nonrecursive=true,noexec,nosuid,dev` (no other order or spelling);
- five more binds, `-v <file>:<file>:ro,nosuid,nodev,bind`: the driver's files, each at its own path;
- the image, one with the label `sallyport.engine-kind=card`;
- in the engine's command, `-ngl all --device CUDA0 --split-mode none --fit off` in place of
  `-ngl 0`.

`--device CUDA0` is what keeps it on the card: without it the same engine, given no card, answers on
the processor (measured). With it, an engine that cannot use the card ends before it is ready, and
the start fails. `--fit off` keeps the engine from changing settings so that they fit the card. The
container gets the device once, for this engine alone; `check_argv` refuses it in every other role,
in the processor's engine and in the mount-link probe. Its image declares two variables, `PATH` as
the processor's and `LD_LIBRARY_PATH=/usr/lib/wsl/lib`, and the argv sets neither.

What it is given of the host (`sandbox/card.rs`) is one device, `/dev/dxg`, and five files of the
driver, each by itself and never a folder:
`libdxcore.so` and `libcuda.so.1` from `/usr/lib/wsl/lib`, and `libcuda.so.1.1`,
`libnvdxgdmal.so.1` and `nvcubins.bin` from the one folder under `/usr/lib/wsl/drivers` that holds
all three. The list was measured and is a constant. `find_card` finds and checks them:
- Both places are mounts of their own, with another mount id than `/usr/lib/wsl`, and of the type
  that WSL gives them: `overlay` and `9p`, the part before the first dot in the mount table. Every
  other type is refused; `virtiofs` too, because nobody has measured it. A host that lacks the
  device or one of the mounts is `gpu-unsupported`. That is what Linux without WSL gets; the host's
  name decides nothing.
- The driver's folder changes its name with every driver. None, or two, that hold the three names is
  `gpu-driver`, and so is a folder that cannot be looked into (it could be the second), the one that
  holds them if its name is not 1 to 128 letters, digits, `.`, `_` and `-`, and more than 16,384
  entries in all. The refusal says to restart WSL after a driver update and names what was found,
  eight folders at most.
- Every folder from `/` down and every file is root's and not writable by group or others, each
  opened beneath the one before with no link followed. A file is a regular one of at most 256 MiB,
  opened on its folder's mount and hashed. The owner and mode are no defence against Windows, which
  decides what is behind all five (the two of `/usr/lib/wsl/lib` come from it through an overlay).
  The files are trusted as the kernel is.
- The launch (§3.5) looks for them anew each time, before `infer.load`, and compares them again
  before anything runs: the device on the host, after `podman create`, then the device and every
  file in the container's own root, after `podman init`. Each must be the object that was checked
  (the device by its number too), and each file is hashed again. Another device is
  `gpu-unsupported`; another file, or other content in the same one, is `gpu-driver`. When the
  container has ended meanwhile, or its root cannot be opened, it is `mount-mismatch` instead. A
  change during the session is not seen.
- Both looks at the files, the first and the one in the container, have a limit of 20 s each
  (`sandbox/look.rs`; chosen, not measured), because a read on Windows' mounts can hang. Past it the
  launch is refused `gpu-driver`, also when the container has ended meanwhile. `sallyd` cannot end the
  read: its one thread stays, with what it holds open, until the read ends. A restart of WSL ends it;
  that ending `sallyd` does is not known. For as long every further launch on the card is refused
  `gpu-driver` at once and begins no look; an engine on the processor is not held up. When `sallyd`
  ends meanwhile, its log says that the look has not ended.
- A read of these files can fail because the kernel has no memory for it at that moment, also on a
  computer with much memory available (seen once, `docs/dev/PROBE_NOTES.md`). `sallyd` then waits
  200 ms and reads on at the same place, at most ten times for one file and within the look's limit
  (chosen, not measured). After that the launch is refused `gpu-driver`, and the text says to try
  again. Only a read is repeated, no open and no listing; every other error is refused at once.
- The engine loads the same files itself, through the same mounts, and can meet the same error,
  which `sallyd` cannot repeat for it. An engine that cannot load them ends before it is ready, as
  with a missing file (measured for that, not for this), and the start fails; its text names the
  card and its driver as a possible cause (§3.5 step 8). One that ends once it was ready ends its
  session `model-lost` (§5.4). Starting again is what to try; nothing goes on with the processor.
- The card's engine image may hold nothing at eight paths, where the engine, the loader or the
  driver's libraries would read it: the processor's two config files (below),
  `/etc/ld.so.preload`, `/etc/ld.so.cache`, `/.nv`, `/etc/nvidia`, `/usr/share/nvidia` and
  `/usr/lib/wsl` (reason `engine-config`, §3.5 step 6).
- The config verifier (§3.5) knows the device as one mount of its own kind, for the card's engine
  alone and exactly once: `/dev/dxg` bound from `/dev/dxg`, with the options that podman was seen to
  write for that `--mount` (`rprivate`, `bind`, `noexec`, `nosuid`, `dev`, `rw`) and no other. It is
  the argv's one bind without `nodev`; every `-v` bind keeps it. `linux.devices` stays an unknown
  key, refused even when empty, and so does `linux.rootfsPropagation`, whatever its value. Rootless
  podman writes that one as soon as it is given a `--device`, which is why the device is a mount.

The CPU image holds the engine as one static executable and nothing else, each path, variable,
label and library compared with a committed list by the build. The engine is compiled for x86-64
processors with SSE4.2, AVX, AVX2, FMA, F16C and BMI2, each named in the build; on a processor
without one of them it ends with an illegal instruction, and nothing checks for them yet (#481).

`--memory` is the estimate of §7, taken from the hand-off's own parse of the model file. It holds
for exactly this command, which writes out one slot, no cache of earlier prompts (8 GiB by
default), no context checkpoints (32 by default), flash attention on, and the engine's own
default batch sizes. It relies on the engine's defaults for the rest: a KV cache of
type f16, which the estimate counts, the model's file mapped and not read into memory, no
full-size cache for a model with a sliding window, and weights repacked for the CPU where the
engine can. The engine also takes settings from its environment and from two config files it reads
first, `/etc/llama.cpp/config.ini` and `/.config/llama.cpp/config.ini` (`HOME` is `/`): an image
that declares a variable other than `PATH`, or not the committed `PATH` (the engine is started by
its bare name), or holds either file, is refused before its container starts (§3.5,
RT-SUP-03).

`<threads>` is `--cpus` rounded up, 1 to 48: by default the engine takes one thread per host CPU,
for its work and again for HTTP, whatever `--cpus` says. It runs `-t` + `--threads-http` + 3
threads, which stays under the 64 of `--pids-limit`.

Each role has its own socket directory; no role can see
another's sockets. The inference role's is a tmpfs inside its container, not a host directory:
`check_argv` requires exactly two `--tmpfs` there (`/tmp` and that one, with exactly those
options), refuses that tmpfs in a workspace or harness argv, and refuses any `rw` bind in an
inference argv, even one the policy grants.

`--timeout` (#92) is the bound on a session's container whose
`sallyd` was killed outright: conmon kills the container `runtime.timeout` + 689 s after its own
`podman init` (the clock starts at `init`, not `start`; PROBE_NOTES), frozen or not, and the
`--rm` cleanup removes it, with no `sallyd`. Every role's container carries its session
manifest's value; `check_argv` requires exactly that value, once, as two tokens, and
refuses a policy without one or with one no longer than the grace (podman reads 0 as none). Each
clock is its own container's: an instance is initialised after its session's workspace, so it
ends that much later.
The value is not in the OCI config; the verifier (§3.5) compares podman's
`.Config.Timeout` with it instead.

Podman configuration outside the argv (`containers.conf`, `mounts.conf`, OCI hooks,
`CONTAINER_HOST`) is not covered by `check_argv`; hermetic podman (§3.5) controls it.

### 3.4 Seccomp
Start from `containers-common`'s default profile and **remove**: `mount, umount2, pivot_root,
chroot, ptrace, process_vm_readv, process_vm_writev, keyctl, add_key, request_key, bpf,
perf_event_open, userfaultfd, io_uring_setup, io_uring_enter, io_uring_register, unshare,
setns, kexec_load, kexec_file_load, reboot, swapon, swapoff, init_module, finit_module,
delete_module, acct, settimeofday, clock_settime, mknod, mknodat, personality, uselib,
vhangup, quotactl, lookup_dcookie, nfsservctl, open_by_handle_at, name_to_handle_at`, plus the
same capabilities under other names: the new mount API (`fsopen, fsconfig, fsmount, fspick,
move_mount, open_tree, mount_setattr`), `umount`, `stime, clock_settime64, clock_adjtime,
clock_adjtime64`, `quotactl_fd` and `pidfd_getfd`, and `socketcall` and `syslog` (6b security
review). Every remaining non-errno rule is a plain `SCMP_ACT_ALLOW`, and:
- `clone` is allowed only without namespace flags (`arg0 & 0x7E020000 == 0`, Docker's rule): no
  nested user, network, mount, PID, IPC, UTS or cgroup namespace, so no `CAP_NET_ADMIN` over
  nf_tables in a fresh network namespace. `clone3` is not allowed (its flags are in memory
  seccomp cannot read); it fails with ENOSYS and libc falls back to `clone`.
- `socket` is allowed per address family: `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK`
  (`NETLINK_ROUTE` only, by equality) for workspace and harness, `AF_UNIX` only for inference. Every other
  family fails, in particular `AF_VSOCK`, which network namespaces do not isolate (on WSL2 and
  other VMs it reaches the host). An `AF_INET` or `AF_INET6` rule holds the type and the protocol
  too: TCP and UDP, by number or as the type's default, ICMP, and raw ICMP and raw IPv4, which the
  missing `CAP_NET_RAW` then refuses. Family and protocol are compared by equality on all 64
  bits, the type by its low four, since a program adds the close-on-exec and non-blocking flags to
  the same number. A program that asks for anything else, MPTCP, SMC, SCTP, DCCP, UDP-Lite, gets
  `ENOSYS`, which the kernel never gives here; one that asks for MPTCP first and TCP after, as a Go
  server may, goes on with TCP. A missing TCP or UDP form is added to `scripts/gen_seccomp.py` by
  name.
- `socketpair` is allowed for `AF_UNIX` only, in every role, by one rule with an equality on the
  family argument; every other family (`AF_INET`, `AF_INET6` and `AF_NETLINK` included) fails
  with `ENOSYS`, the profile's answer, which the kernel never gives for an unsupported
  `socketpair` family.
- `setsockopt` is allowed for a list of level and option pairs, the same in every role, each by
  equality on both arguments: reuse of an address and a port, broadcast, buffer sizes, keepalive
  and timeouts of a socket; `TCP_NODELAY`, the three keepalive timings and
  `TCP_FASTOPEN_CONNECT`; `IP_TTL`, `IP_RECVERR` and their IPv6 forms, `IPV6_V6ONLY`. That is what
  the programs of the images and curl, git and node set in ordinary use. Every other pair fails with `ENOSYS`,
  which the kernel never gives here: a program in a sandbox that asks for a lingering close
  (`SO_LINGER`) gets an error. A program that needs another pair is a missing pair, added to
  `scripts/gen_seccomp.py` by name; the list never becomes a list of what is refused, since the
  filter compares 64 bits of a number of which the kernel reads 32.
- `setrlimit` and `prlimit64` are allowed for each of the kernel's process limits but the core
  limit, the same in every role, by equality on the limit's number; `prlimit64` may also read the
  core limit (a null pointer in place of a new value). A program that sets its core limit, to 0 as
  much as to anything else, gets `ENOSYS`, which the kernel never gives here: `ulimit -c 0` in a
  script fails, for example. From 1 it could go to 0, and a host's crash program would get its
  memory (RT-FS-27). It is a list of what is allowed for the same reason as `setsockopt`'s.
- Only native architectures are listed (x86-64, aarch64, no 32-bit sub-architectures), so the
  32-bit ABI (`int 0x80`, the unfilterable `socketcall`) never reaches an allow rule.
- `ioctl` is allowed whole in three of the filters. The filter of the engine on the graphics card,
  which else equals the processor's, lets through 19 numbers alone, the ones the engine was seen to
  use on the device (`docs/dev/PROBE_NOTES.md`), each compared by its low 32 bits, which is what
  the kernel reads. Every other one is `ENOSYS`, but for `0x5410`: the container's init asks it of
  `/dev/null` and would end on that, so it gets the kernel's own answer there, `ENOTTY`, and never
  passes. It narrows the way to the drivers and is no wall: it cannot see what a call carries, one
  of the 19 lists and opens every graphics adapter of the computer, and six carry a block of the
  maker's own data. A driver that needs another number fails the start.

The profiles are `profiles/seccomp-{workspace,harness,inference,inference-gpu}.json`, derived by
`scripts/gen_seccomp.py` from containers-common's profile and committed. They are embedded in
`sallyd` and written into the session's 0700 `profiles/` directory at launch (#10), so no file
outside Sallyport's control decides what a sandbox may call. Unit tests check the profile JSON
independently of the generator (`sandbox::profiles`:
`no_rule_of_any_role_allows_a_removed_syscall_under_any_condition`,
`sockets_are_an_allowlist_of_families_types_and_protocols`,
`socketpair_is_allowed_for_af_unix_only`,
`socket_options_are_an_allowlist_of_level_and_option_pairs`,
`every_limit_but_the_core_limit_may_be_set`,
`clone_is_allowed_only_without_namespace_flags`, `only_native_architectures_are_listed`). The
OCI config verifier compares each container's `linux.seccomp` with the embedded profile by
content before `start` (`sandbox::oci` `the_cgroup_path_seccomp_and_masked_paths_are_checked`;
RT-SUP-04). In a container, these meet the filter: RT-FS-07 (`mknod`, `ENOSYS`), RT-FS-17
(`unshare`, `clone` with namespace flags, `clone3`), RT-NET-12 (`socket` and `socketpair`
families outside the role's list, with `AF_UNIX` pairs made as its analogue control, and IP
protocols outside it, with TCP and UDP sockets made), RT-NET-01 and RT-NET-08 (inet and raw
sockets in the inference role, `ENOSYS`), RT-NET-14 (`setsockopt` pairs outside the list, with a
listed one set as its control), RT-FS-27 (the core limit set through both calls, with another limit
set and the core limit read as its controls) and RT-FS-24,
which calls seven of the other removed calls from each role (`mount`, `ptrace`, `bpf`,
`io_uring_setup`, `keyctl`, `userfaultfd`, `open_by_handle_at`) and checks each answers as the
role's profile says (`ENOSYS`, or `EPERM` for the explicit rules). The rest are checked in the
profile JSON only. RT-FS-09 tests the
masked and read-only `/proc` and `/sys` paths, not the profile.

### 3.5 Launch (normative, Task 6b)
`sallyd::sandbox::Launcher::launch_workspace`, in this order. The launch runs in its own task:
a caller that goes away cannot interrupt it, and a launch whose caller has gone before the result
is sent is stopped again; so is one whose result is sent but never received (RT-AG-08b). Any
failure audits `sandbox.refuse` (or `sandbox.mount_mismatch`) with a reason and the cleanup
outcome. It removes the container by its name `sp-ws-<id>`, even when `create` printed no id,
and removes only the directories this launch created: an id whose directories exist is refused
before anything is created, so a stopped session's kept `stage/` is never touched. The claims
are released only once the cleanup has finished, which needs the container confirmed gone. A
cleanup that fails is retried in its own task, backed off and capped (ten tries, pauses 2 s
doubling to 60 s); it ends with `sandbox.cleaned` (then the claims are released) or, when the
probe or container is still not confirmed gone at the tenth try, `sandbox.cleanup_abandoned`,
and the claims are held until `sallyd` exits (an inference instance's until its session's stop
has removed it, below).

0. **Image**. The workspace image is resolved first: the manifest's
   `runtime.image`, else the bundled default, the `workspace` entry of `images.lock` (§3.1).
   With no lock, or no such entry, a manifest without `runtime.image` is refused
   `no-default-image` before anything is reserved or created.
1. **Overlap rule** (AMENDMENTS-02 B4, RT-AG-08b). Two live sessions may mount overlapping host
   directories (the same directory, or one inside the other) only when neither mount is `rw` or
   `brokered`. Overlap is decided by path and by identity. Each claim carries the
   `st_dev:st_ino` of its root and of every ancestor up to `/`, walked with `..` from an fd. A
   directory reached through a bind alias or a second mount of the same filesystem therefore
   still conflicts. No sandbox ever holds write access to an ancestor, a descendant or the same
   directory as another session's mount, so no live sandbox can swap what another session's
   launch scan pinned. `Launcher::remove_orphans` removes `sp-ws-*`/`sp-h-*`/`sp-infer-*` containers (and
   their mount-link probes, `sp-probe-ws-*`/`sp-probe-h-*`/`sp-probe-infer-*`) a
   previous `sallyd` of this installation left running (audited `sandbox.orphan_removed` with
   the name, the full ID it removes by, and `sweep: startup`); `sallyd` calls it before it accepts the first launch, then every 60 s
   (`sweep: periodic`): a `podman create` a killed `sallyd` left running can make
   its container after the startup sweep. Each removal is one `podman rm` by full ID and an
   existence check, never `unpause`; a failure is audited `sandbox.orphan_remove_failed` and the
   sweep goes on to the others, then fails. A container is removed only if it carries this
   installation's label (`sallyport.installation`, a UUID v4 kept 0600 as `installation` in
   the state directory, created once under the single-instance lock, crash-safe (written and
   synced as `installation.new`, linked into place, which never replaces anything, directory
   synced), and never regenerated), has a session container's name and no live session owns it. One without the
   label (another daemon's, a test run's, or one made before the label existed) is never
   removed. The label is compared in `sandbox::orphans`, after podman's own label filter. A
   workspace launch reserves its id before it creates anything, and an instance and a harness
   each keep their session's through their claim (the model slot, the session's harness), so no
   sweep takes a launch or a stop in progress; a
   container a stop removes during the sweep drops out of its second listing; a failed periodic
   sweep is an oplog line, retried at the next. The listing asks podman for one label only,
   `<full ID> <name> <installation label>`, each a JSON string, never the whole label set: a
   container's labels include its image's, so a line would be as long as an image author likes.
   A line is daemon-bounded (ID, name and UUID): at most 185 bytes for a
   session container or its probe, 188 for an inference instance's probe. A listing over 64 KiB
   is refused whole, never cut (#173): a cut on a line boundary would parse as a shorter listing
   that misses the containers past it. That cap bounds the sweep at about 350 containers: past it, the startup
   sweep refuses the start and a periodic one fails. So the live sessions are bounded where
   they are admitted: at most 64 (`MAX_LIVE_SESSIONS`), counted in the same step that reserves
   the overlap claims and descriptors, before either is checked. The 65th is refused
   `session-limit` before anything is created (stop a session to launch another). A live
   session has at most two lines, three with an inference instance (a container is listed as its
   probe until the probe is removed, before its real `create`); counting four of the longest length per live session (twice, as
   margin), 64 sessions list about 46 KiB, which leaves at least 16 KiB for lines no session
   accounts for: the one inference instance (one model slot) and its probe, and leftovers of
   killed predecessors or containers made outside the daemon under its label. Those can still
   push a listing past the cap (`THREAT_MODEL.md` §6). The relation is unit-tested in
   `sandbox::orphans`. The refusal names the recovery: `podman ps --all --filter
   label=sallyport.installation=<id>` lists this installation's containers, where `<id>` is the
   `installation` file in the state directory. Containers are listed and removed by that label,
   never by an `sp-*` name, which other installations and test runs share. A start refused over
   containers that are left names a restart of WSL too: an engine that hangs on the graphics card
   may end in no other way.
2. **Checks.** The host's `core_pattern` (`core-pattern`, RT-FS-27), the runtime binary and the
   podman binary are re-checked (B5), for every role, by the one launch path before the role's
   preparation. Everything podman
   reads from Sallyport's state is re-checked too: the state directory is private, `hooks/` and
   `config/` are empty, `mounts.conf` is empty, and `containers.conf` is byte-identical to what
   was generated.
3. **Launch scan** (`scan_mounts`). One bounded walk per mount from a pinned directory fd,
   `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)`
   (SI-8):
   - The mount root is opened without following any symlink, including in its ancestors, and
     must still be the validated `st_dev:st_ino` (RT-FS-06).
   - A Unix socket anywhere refuses the launch (`socket-in-mount`, RT-FS-13), in every mode and
     inside `.git` (git's fsmonitor socket): `connect` works on a read-only mount.
   - Another filesystem's mount point, a directory or a bind-mounted file, refuses the launch
     (`mount-beneath`, RT-FS-16), in every mode: a non-recursive bind hides the nested mount from
     the sandbox but shows the folder it covers, which the walk cannot see, and Podman refuses an
     overlay over one. `statx` must report `STATX_MNT_ID` (kernel ≥ 5.8), or the scan refuses
     rather than walk blind.
   - In an `rw` mount, every `.git` directory and `.git` file is recorded, sorted, together with
     the identity of each of them and of every directory between it and the root. A `.git`
     symlink is neither shielded nor followed.
   - More than 32 shielded entries in one `rw` mount, 250 000 entries, a depth of 64, or 16 MiB
     of paths waiting to be listed, refuses the launch. For an `rw` mount the message recommends
     `staged`. Only the scanner can construct a `GitScan` or a `LaunchScan`, and a scan is
     bound to its manifest's mounts (realpath and identity).
4. **Session directories** (#10). `sessions/<id>` is created fresh and 0700 under both roots,
   along with the role socket directories, `profiles/` (with the embedded profiles written
   0600), and the overlay upper and work directories, each 0700. `$XDG_RUNTIME_DIR` must be
   owned by the user and 0700. Before any of them is made comes the **image check** (`images.rs`,
   RT-SUP-01/02/08): hermetic `podman image exists` must find the pinned reference and `image
   inspect` must list the pinned digest among its `RepoDigests` (exactly one JSON list of
   strings; anything else is refused). Otherwise the launch is refused `digest-mismatch`; a podman
   error is refused as `podman`. The check exists for the clear reason only: enforcement is the
   digest reference plus `--pull=never` at `podman create`, so nothing depends on the gap between
   the two. The image's contract label is read there too, by digest (§3.1):
   `image-mismatch`, also when the image's config cannot be read or is over 64 KiB.
5. **Argv** (§3.2), then, with `network.mode: proxy` only, the **egress listener** (Task 8):
   `sessions/<id>/workspace/net.sock` is bound 0600 (through `/proc/self/fd` of the opened
   directory, so no path length can exceed `sun_path`) and served by the session's proxy. A bind
   failure is refused `egress-listener`. The listener lives with the running session: `stop`
   shuts it down after the container is gone (open tunnels audit `egress.close` with `end:
   session-stopped`), a failed launch drops it. Then **audit** `sandbox.launch` (SI-4: before
   anything is visible).
6. The **mount-link probe** (RT-FS-02, `sandbox/mount_probe.rs`): a probe container of the same
   image from the checked argv minus every `-v` bind, overlay and `--mount` and a harness's task
   (its name recorded first), `create` and `init`, its pid and image id read, every mount
   destination of the launch walked inside its root filesystem with no link allowed, then
   removed and confirmed gone whatever the walk found. A link at or above a destination, or any
   failure, refuses the launch. For the inference role the walk also refuses an image that holds
   one of the engine's barred paths (§3.3), or a link in the way of one: `sandbox.refuse`, reason
   `engine-config`. The walk sees the image's tree only: a destination nested in a
   host folder (a `.git` shield in an `rw` mount) stays with the launch scan, the host re-check
   and step 7's pin check. Then `podman create`, its image id compared with the probe's; then
   every pin is re-checked on the host (`LaunchScan::recheck_host`), and the graphics card's device
   for an engine on it, then `podman init`. The runtime builds the mounts but starts nothing.
7. **Post-init mount check** (RT-FS-26). From the host, under `/proc/<init-pid>/root` with
   `RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS`, every bind-mounted pin (mount roots, the `.git`
   parent self-binds, `.git` pointer files) must show its pinned `st_dev:st_ino`. On a mismatch
   the container is removed and `sandbox.mount_mismatch` is audited. Overlay lower layers report
   the overlay's own device, so they rely on step 6's host re-check and on the overlap rule.
   For an engine on the graphics card, its device and its driver's files are compared here too, each
   file by its content as well (§3.3; `gpu-unsupported`, `gpu-driver`).
   Then the **OCI config verifier** (Task 14, RT-SUP-04, `sandbox::oci`): the config podman
   generated (`podman unshare cat` of `OCIConfigPath`, at most 1 MiB, strictly parsed: a
   repeated or unknown key anywhere is a mismatch) must equal what the argv builder recorded as
   it pushed each flag, plus podman's own per-role additions, and nothing else: user and groups,
   no capability in any set, `noNewPrivileges`, read-only root, seven own namespaces, the
   keep-id map shape, the seccomp filter by content (the embedded profile converted for the
   native architecture), exactly the mounts with their options (each overlay's `lowerdir`
   included, parents before children), the args and environment as built plus the image's
   `Env` (an inference image declares `PATH`, the graphics card's `LD_LIBRARY_PATH` too, each with
   one committed value, and nothing else: the engine takes settings from its environment, and
   `PATH` picks its file),
   the working directory `/` whatever the image declares (`--workdir /`), rlimits
   (exactly these four: CORE 1/1, NOFILE exactly 512/512, MSGQUEUE 0/0, NPROC within `sallyd`'s
   own hard limit), cgroup limits with swap equal to memory, `cgroupsPath` in the systemd form only (doctor
   requires systemd), masked and read-only paths, annotations and hostname. Beside the config,
   podman's `.Config.Timeout` (read by the same `podman inspect`) must equal the argv's
   `--timeout` (#92), and its
   `.Config.Healthcheck` (same inspect) must be exactly the disabled form `{"Test":["NONE"]}`
   that `--no-healthcheck` records, else the field named is `healthcheck`. On a difference the
   container is removed and `sandbox.config_mismatch` is audited
   with the first differing field (never a value of the environment or the command). An image with
   an entrypoint is refused until #117.
8. For a workspace, its free-space floor begins (below). `podman start`, then the **running
   check** (Task 6c): after a 250 ms grace, `podman inspect`
   must report the container running as the pid checked in step 7. `start` succeeds even when
   the entry point exits at once, and a container that exited is already gone (`--rm`). Either
   way the launch is refused (`not-running`), and everything it created is removed. For an engine on
   the graphics card the text names the card and its driver as a possible cause. One that ends
   after the grace and before it is ready fails the start of its session, whose text says the same.

**One launch path for every role** (#123). The workspace,
harness (`Launcher::launch_harness`) and inference (`Launcher::launch_inference`) launches
share one path (`sandbox/launch/start.rs`): each role's refusals that need nothing made and its
claim, the re-check of step 2, the role's own preparation (its image found in local storage,
then its directories and argv), and steps 5 (audit) to 8, in the order audit, probe, `create`
and the image-id compare, host re-check, `init`, pin compare, verifier, `start`. `podman create`,
`init` and `start`, the empty mounts file (`Podman::spec_args`), the mount-link probe and the
config verifier are called there only, and every podman command runs through hermetic podman, so
no role starts without the private `HOME`, the empty mounts file, the probe or the verifier. A
refusal audits the real role.
- **Harness**: `no-default-image` first (`harness.image`, else the bundled default, #88); then
  `sessions/<id>` under both roots, the harness socket directory and `profiles/` must exist as
  private directories (`no-session`; never created); then it claims its session's harness, refused
  `no-session` unless the session is live and not stopping, and `overlap` if a harness is already
  claimed (live check and claim under one lock, so a second launch can never create, or clean up,
  a container of the same name; last, so a launch task lost before it holds nothing). It pins its
  socket directory, re-checks it on the host after `create` and compares it at `/run/sallyport`
  after `init`. Just before `start` it looks again whether the session is stopping: then it is
  refused `no-session` and nothing of it runs. `sp-h-<id>`, audited with the session.
  `stop_role` audits `sandbox.stop {role}`, removes the container only and frees the claim, which
  is held until then, also once the workspace is gone. The session layer begins the harness's
  stop before the others' (§5.4). The one caller is the start of a session that was asked for with
  a harness, once its engine is ready and its sockets are bound (§5.4, step 8).
- **Inference**: `engine-mismatch` first (§3.1): for the
  commit in `images.lock` before any podman command of this launch, for the image's own labels,
  first the commit's and then the kind's, once the image is found and before `create`, after its
  contract label (`image-mismatch`; all three from one read of the image's config) (the session's workspace runs by then, and is
  stopped with the session). An instance belongs to a live session and has its id: the request
  carries the session's directories, and the id is theirs. Its container is `sp-infer-<id>`,
  its probe `sp-probe-infer-<id>`, and its entries are audited with the session. The session's
  data directory and `profiles/` must exist as private directories (`no-session`; never created):
  podman reads the inference profile there at `create`. Its socket directory is a tmpfs inside its
  container, so an instance makes no host directory. Then it claims the one **model slot**, refused
  `no-session` unless the session is live and `model-busy` while any instance holds it, naming
  the container it waits for (live check and claim under one lock, `Sessions::claim_instance`).
  The slot is freed only once the instance's containers are confirmed gone, by its stop or a
  failed launch's cleanup, not when its session stops. Until then the session's id stays live
  for the instance alone, even after its workspace has stopped (its folders and descriptors are
  free by then, nothing new launches into it, and it still counts among the 64), so no orphan
  sweep takes the instance. After `sandbox.cleanup_abandoned` the slot is held until the
  session's stop has removed what the cleanup left (§5.4, step 7). The model comes only from the
  library's hand-off (the one constructor of `VerifiedModel`): under the library's lock
  `Library::begin_hand_off` reads the row, opens the blob once without following a link and
  takes the model's loan; `PendingHandOff::check` then runs off the lock, on that descriptor:
  type, owner, mode, a link count of one (`blob_linked` otherwise), the SHA-256 of every byte against the
  name, the header parsed again under today's rules and, when the caller gives it, the
  templates digest; the pin is that descriptor's identity. A request consumes its model, so
  every load has a hand-off of its own. For an engine on the graphics card the launch, once it
  holds the slot, finds the card and checks it within its limit (§3.3), refused `gpu-unsupported` or
  `gpu-driver` before any podman command and with no `infer.load`; it never goes on with the processor. The
  launch writes `infer.load {image, engine_commit,
  digest, templates, size, format, context, cpus, memory}` before anything else of it
  (`engine_commit` is the lock's); for the card also `driver`, the name of the driver's folder, and
  `driver_files`, the SHA-256 of each of the five files by its name. Then it checks the image's
  labels, pins the blob, re-checks and compares it like the harness's socket directory. The launch, then the instance, holds the
  model's lease until its container is confirmed gone (a failed launch's cleanup included), and
  `models.remove` is refused `model_in_use` meanwhile. Loans live in sallyd's one library
  value, so a daemon restart forgets them (its startup sweep removes the `sp-infer-` container).
  `stop_role` audits `sandbox.stop {role}`, removes the container only and frees the slot. The
  startup and periodic orphan sweeps take an inference container and its probe as they take
  the session's others: when they carry this installation's label and no session owns the
  id's containers of that role (six prefixes).
- The disk watchdog stays workspace-only. The cgroup event observer watches every role: a
  harness's and an instance's audit `session.resource_limit {role, resource, reason, count}` as
  the workspace's does.
- A harness's end is one entry, `harness.exit {role, reason}`, before `session.stop`. The reasons
  are a closed list. `stopped`: the harness still ran at the first step of its session's stop, or
  of a kill by the watchdog, whatever its counters say and also if it exits by itself after that.
  Otherwise it ended by itself: `oom` when a memory kill was counted since its launch, else what
  its entry reported (§3.3): `done` for status 0, `failed` for another, `killed` for a signal,
  `relay` when the relay ended first. Without a report, or with one of another form, it is
  `unknown`. The report is the sandbox's own word, and nothing is decided by it. A memory kill that
  no reading saw before the cgroup went, or whose reading takes longer than 5 s, is what the report
  says of it, `killed` as a rule. A harness of a session's own start also has `stdout_bytes` and
  `stderr_bytes`, what was read of each stream, and `output_cut: true` when it ended by itself and
  a stream was not read to its end; none of the three when its connections were not taken or their
  reader was lost. Its observer keeps the reason of the end it sees; the session's
  stop writes the entry, and `stop_role` a refused one. The end of a harness that its session was
  not handed can follow `session.stop`, never `session.closed`. The launch hands a pidfd of the
  init in as its last step before `podman start`, in one step with the look whether the session
  is stopping: a harness that started can be killed without podman, and one that comes after a
  stop or a kill began never starts. A harness that ends inside the launch's start grace has no
  observer yet: the launch fails with `sandbox.refuse`, and no `harness.exit` is written.
- A harness's output is read by one task of its session (`session/channel.rs`), whose panic ends
  the session as a crash. Once the harness is launched it accepts exactly three connections on
  `out.sock`, each from the user's own uid and each with another of the three names as its first
  byte, and then closes the listener; the socket's file stays, and a fourth connection is refused
  by the kernel, or closed unread if it was waiting. An unknown or repeated name, another uid
  (`rpc.deny {reason: peer-uid}` too), or not all three within 10 s fails the start. Until then a
  harness's end is not its session's, but its start's to tell. The two streams are read in turn,
  at most 16 KiB at a time and 256 KiB a second together with a burst of as much
  (`session/byte_rate.rs`), so a harness that prints faster waits on its own socket and `sallyd`
  holds one chunk of each stream. Two reads are at least 5 ms apart, so one that writes a byte at a
  time gets no read for each. No line is put together, and none is cut for its length. When the
  harness has ended by itself the rate no longer applies: what the kernel still holds is read
  at once, at most 256 KiB of a stream and for 500 ms in all, before `harness.exit` is written.
  When `sallyd` ends it, reading ends with the drain. The text goes to the connection that created
  the session (§4.1), escaped per stream, through a queue of 8 chunks. While the harness runs it
  waits for that client; its end does not: `harness.exit` is written, and what was read is handed
  on after it, at the client's pace.
- An instance's observer also writes the engine's end, `infer.unload {role, reason}`, once.
  The reasons are a closed list: `stopped`, `exited`, `oom`, `killed`, `deadline`,
  `malformed`, `connect` (the last three are losses the engine's backend tells of, §4.4). A
  connection that ended early or could not be made gives the engine up to 2 s to end by itself:
  its own end is then the reason, else `malformed` for an early end and `connect` for the other.
  Malformed bytes and a passed time limit are the reason at once. A pidfd of the container's
  init, opened before the mount check and polled on a blocking thread, wakes the observer when
  the init ends; it reads the counters at once.
  The reason is `oom` when that reading, or the last one before it, counts a memory kill since
  launch; otherwise `exited` when the reading came before the cgroup went, and `killed` when it
  did not. That read races the cgroup's removal and often loses it (PROBE_NOTES, "An inference
  instance's end"). `stop_role` takes the same write-once lock, reads the counters once more
  and, if nothing was written, writes `stopped` for a running engine, or the end it finds for
  one whose init had ended or whose cgroup was gone. It does so before `sandbox.stop` and
  before the removal; a failed entry does not hold the removal back, and the stop's retry
  writes it. An engine that ends inside the launch's start grace has no observer yet: the launch
  fails with `sandbox.refuse`, and no `infer.unload` is written.
- What stands at an instance's socket name and is refused by a check is not connected to, and is
  an `infer.refuse {role, check}` entry, decision `deny`: `link` (at the name or on the way to it),
  `type` (no socket), `owner`, `peer`, or `open` (it could not be opened or read for another
  reason). The first attempt that met it answers the engine's backend once the entry is written.
  An engine is asked four times a second while it loads, so each check is one entry before the
  engine is ready and one after, however often it listens in between: at most ten for an
  instance. An entry that could not be written is tried twice more, 100 ms apart, before that
  attempt answers, and anew when the same check refuses again. If all three tries fail and nothing
  asks the engine again, the refusal is a line in the operations log and no entry; the engine is
  not connected to either way. No check refused, and a line in the operations log only: a name where
  nothing stands, a connect the kernel refused (a socket of another kind, one the broker may not
  write to), and the broker's own fault, its want of descriptors or memory included. An entry
  being written counts as the instance's work, so it may follow `session.stop` and never
  `session.closed`.
- A session's supervisor owns its instance and its harness: `Registry::attach_instance` and
  `Registry::attach_harness` hand a live session the handle launched for its id, over the
  supervisor's own channel. An attach is not a stop request
  and moves no clock. It is refused, and the handle comes back, for a session that is gone or
  closing, one that has such a container, or another role's handle; whoever drops a handle has the
  launcher stop its container. The session's stop writes the engine's end before `session.stop`
  and begins the harness's stop, then the instance's, then the workspace's; no removal waits for
  another (§5.4, "Stop order"). An instance or a harness the supervisor was never handed (still
  launching, its failed launch being cleaned up, its handle held or dropped by someone else) is
  counted, each role apart, from before its launch task exists until its last entry
  (`RoleWork`), and the session's stop waits for that count, not for the claim (the slot, the
  session's harness), which is freed earlier. Once the session's model is served
  (§5.4), an engine that ends by itself ends its session `model-lost`; an instance attached
  without a server leaves its session running, which keeps the slot until its stop. The one
  control method that launches an instance is `sessions.create` with a model of the library.

**Disk watchdog** (#14, Task 6c; maintainer design after the 6c-1 reviews). A sandbox writes to
the host disk through its `rw` mounts and through the upper directories of its `staged` mounts
and of its `.git` overlays; the broker's file tools write to the host folder of its `brokered`
mounts on its behalf, and every session's entries grow the audit log. Every workspace session
gets the floor: two threads of its own (`floor.rs`) and a task on the daemon's loop that does
what follows a breach (`watchdog.rs`). A session with stage areas (`staged` mounts or `.git`
overlays) also gets the stage task (`watchdog.rs`):

- **Free-space floor** (`disk.rs`, `floor.rs`, `freezer.rs`). It bounds the time a session goes on
  below the floor, not the bytes it writes meanwhile: within 0.5 s of the crossing the container
  is frozen or killed while every watched filesystem answers promptly, whatever the daemon's loop
  does, and within about 5 s when one is slow or does not answer.
  - It watches every filesystem the sandbox can write to: the state filesystem, when the session
    has staged mounts or `.git` overlays, and the filesystem of each `rw` and each `brokered`
    mount root; and the audit log's directory, last, once per device (label `audit` on its own
    device). Each is held by an `O_PATH` fd. One reading is taken per device, at the first
    watched directory on it.
  - The broker is a writer outside the container, which the kill does not reach, so each file
    tool write is first held to the same floor on the filesystem its parent directory is on, and
    is refused `disk-floor` below it (`tools::fs::write`). This is the watchdog's own predicate,
    not a reservation: the write that crosses the floor is admitted, and the overshoot is at most
    the writes already past the check, one agent frame each.
  - The first thread, the reader, reads `fstatfs` every 250 ms and hands on what it saw. It judges
    each filesystem before it reads the next, so a slow one holds back no breach already read. The
    second, the judge, waits for it. Neither waits for the loop. Both start between `podman init`
    and `podman start` (step 8), so the container's first byte is under the floor, and a launch
    whose threads cannot be started is refused (`internal`). They run until the container is
    confirmed gone; one that a failed launch's cleanup has given up on is watched until `sallyd`
    exits, as its claim is held (a breach after it went by itself has an entry with `held: gone`).
    A panic in either is a crash of the session, and the container is frozen or killed. The reader
    hangs with a filesystem that does not answer, and holds the watched directories open meanwhile:
    a stop tells it to end once the container is gone, gives it 1 s, and leaves it behind then,
    counted with the thread of `net.sock` (§7, `stuck-threads`), with the same two lines in the
    operational log. A launch that failed waits for none: its reader is counted from then on until
    it has ended, and is a line if that takes more than 1 s.
  - When the space available to unprivileged users falls below the floor, `max(4 GiB, 5 %)` by
    default, the judge freezes the container: it writes `cgroup.freeze` of the container's scope,
    the cgroup above the one podman pauses. If the write is refused, or `cgroup.events` does not
    read `frozen 1` within 100 ms, it writes `cgroup.kill` there. A freeze waits for calls the
    kernel is already in, so on a saturated disk the kill is common.
  - The entry and the kill by podman follow on the loop ("Killing" below). The audit reason is
    `disk-floor`, with the filesystem, the free bytes, the floor, and `held`: what the judge did.
    `frozen` and `killed` say which of the two worked, `failed` that neither did and only
    podman's kill is left, `gone` that the container had already ended. `killed` means that the
    kernel took the kill: a process inside a call ends when that call lets it. The scope's
    `cgroup.kill` needs Linux 5.14, so a workspace does too (`sally doctor` checks it).
  - A session that is still there 10 s after the act is killed by the judge through
    `cgroup.kill`, and again every 10 s until its cgroup is gone or the watchdog has ended. The
    act has a line in the operational log, and so has each of the first ten such kills, then one
    each time their number doubles.
  - A reading that fails is a breach. So is none for 5 s (a `statfs` can hang): the judge waits
    4.75 s from the last one, then 250 ms more, and only the end of the second wait counts. So a
    `sallyd` that was stopped for a while and goes on does not end its healthy sessions, if their
    next reading comes within those 250 ms.
  - A launch is refused (`disk-floor`) unless every watched filesystem, the audit log's
    included, has the floor free, plus `runtime.stage_size` on the state filesystem. A missing
    audit directory refuses the launch.
  - It reads the filesystem's own accounting, so renames, open unlinked files and `O_TMPFILE`s
    all count.
  - It never waits for a walk, the walk permit or the exec gate.
- **`stage_size`** (a soft limit).
  - There is no periodic walk. The floor's reader tracks the state filesystem's used bytes
    (`gauge.rs`), and wakes the stage task only when they have grown past the session's headroom
    since the last accurate measurement. The baseline is lowered whenever usage shrinks, which is
    conservative.
  - The stage task takes the global one-walk permit, then the session's exec gate. An exec holds
    `Running::exec_gate` only while it starts, because a running exec process freezes with the
    container's cgroup (`tools::exec`, #24); a file tool's write or delete in the workspace's
    view holds it for the whole operation. Then the stage task runs `podman pause` (the cgroup
    v2 freezer), walks the upper directories, and runs `podman unpause`.
  - The walk goes through directory fds, never follows a symlink, holds one fd per level, and is
    bounded at 1 000 000 entries, 64 levels and 10 s. The permit stays with the walk until it
    stops.
  - Because the sandbox is frozen, any error fails closed, including an entry that vanished.
  - Over the limit, unmeasurable, or past the deadline: that session is killed (reasons
    `stage-size`, `unmeasurable`). The audit entry names the area: `filesystem.mounts[n]` or
    `filesystem.mounts[n].git[j]`, never a host path.
  - Walks of one session are at least 2 s apart, or four times the last walk's duration if that
    is longer.

**Freeze hygiene.**
- Nothing Sallyport does thaws what the floor froze. `podman pause` and `podman unpause` write the
  inner cgroup only, and a cgroup below a frozen one is frozen whatever its own file says. No walk
  begins once the floor has acted, and a removal that has to be tried again kills the container
  through `cgroup.kill` instead of thawing it. It looks before each retry, also when something
  else ended the session, and also in the cleanup of a failed launch.
- The walk's freeze is another matter: a guard unpauses on every path except a kill, panics and
  cancellation included. If the unpause fails, the container is removed; if it panics while the
  session runs, that is a crash of the session.
- A session that `stage_size` ended is unpaused if its first removal fails, since a frozen process
  can outlive podman's wait for it. It may then write until it is removed or the floor acts.
- A failed `unpause` after a walk kills the session (`unpause-failed`).
- A failed `pause` kills it (`pause-failed`), unless the container is gone; then the watchdog
  ends.

**Killing.** The floor's freeze, and its own kill, come before the entry. That entry is late at
most, never lost: the judge leaves the breach in one locked slot before it touches the container,
and whoever takes it out asks for the entry in the same moment. That is the floor's task, also when
something else is already ending the session; the drop of the watchdog; or a launch that fails,
whose next entry comes after it: `sandbox.refuse`, or for a breach during the cleanup's retries
`sandbox.cleaned` or `sandbox.cleanup_abandoned`. For a `sallyd` that ends before the entry is
written, the judge leaves the note that the next start reads (§5.4, "A log that hangs"). The note is
made right after the act, on a thread of its own, since the disk it goes to may hang: a `sallyd`
killed in that moment leaves neither, only the line in the operational log.

Every kill by podman audits `session.resource_limit` first and waits at most 1 s for it. Then it
ends the session's other writers of audit entries, without podman: the session's door to new
harnesses and instances shuts, its operations close (a call is denied `session-stopping`), and its
harness gets SIGKILL through its pidfd (`harness.exit` says `stopped`). What the harness had sent by
then is still read, at the two listeners' rates, and recorded (THREAT_MODEL §6). Then it kills and
removes the workspace's container, retrying every 2 s until it is confirmed gone, the signal to the
harness with it. The session ends `relay-lost`, and its stop removes the harness's container. The
kill audits `session.kill_failed` once if the first attempt fails, and that entry draws on the same
second. The kill happens even if an audit write fails or hangs; a late entry is written once the
log answers, before `session.closed`, and says that it is late (§5.4, "A log that hangs").
An `exec` begun after the floor's freeze, before the operations close, or still starting at it,
cannot start, and podman's kill can wait behind it, until the exec's client is given up on, 10 s
after it began, or the judge kills through the cgroup, 10 s after the freeze, whichever is first.
The container stays frozen meanwhile.

**Cgroup observer** (#27, every session). Between `podman init` and `podman
start` (step 7), the launcher reads the init's `0::` line of `/proc/<pid>/cgroup` through the
held `/proc/<pid>` fd (bounded, plain components only), checks that `/sys/fs/cgroup` is cgroup2,
and opens `pids.events` and `memory.events` beneath it with `openat2(RESOLVE_BENEATH |
RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`. If any step fails, the launch is refused with
`cgroup-events`, and the detail names the step. The watchdog's observer holds only those two fds.
For the workspace the launcher opens three more files in the same way, `cgroup.freeze`,
`cgroup.kill` and `cgroup.events` of the scope above, for the floor (`freezer.rs`). The path must
end in `libpod-<id>.scope/container` with the container's own id, or the launch is refused with
the same reason. A descriptor names that cgroup and not a path: once the container is gone it
answers `ENODEV`, and it never reaches another container.

Every 1 s the observer re-reads its two files with `pread`, off the runtime, with a 5 s timeout.
For each counter
that grew it writes one `session.resource_limit {resource: "pids", reason: "pids-max", count}`
or `{resource: "memory", reason: "oom-kill", count}`, where `count` is the counter's new value.
It only observes: the kernel already refused the fork or killed the process, and the session
runs on. A disk kill reads the counters once more alongside the kill, and `Launcher::stop` reads
them once more before removal. A failed or slow read is logged once to the oplog, and the next
tick reads again. The observer ends when the cgroup is gone (`ENODEV`). Known gap: a rise in the
last second before a container ends on its own, or before a disk kill wins the race to its
cgroup, is not audited. `runtime.tmp_size` has no kernel event (a tmpfs returns ENOSPC), so it
is contained and not audited.

Teardown stays with `Launcher::stop`, which keeps the staged data. Dropping the session's handle
stops every watchdog task and any walk in progress. A launch whose caller had gone before the result
was sent, or never received it, is stopped with retries until its container is gone, and keeps its
watchdog meanwhile. A stop that finds the container gone but cannot finish gives up after three more
tries: it then does what is left (below) all the same, and the operations log names what it could
not do.

**Teardown** (`Launcher::stop`) audits `sandbox.stop`, for which it waits within the session's
limit (§5.4, "A log that hangs"), then runs
`podman rm --force --volumes --time 0` (every removal takes the container's anonymous volumes)
and confirms the container is gone (`podman container exists`). If it is not gone, the session
keeps its claims and the caller gets the handle back to retry. Otherwise teardown ends the
watchdog and the proxy (beside the proxy's own waits, it gives the thread that read the free space
1 s to end), waits for the session's last file operation (no bound), removes
`git/` and `profiles/` through `podman unshare` (overlay work directories belong to the
container's user namespace; each is tried, whatever became of the other), keeps `stage/`, and
releases the overlap claims. The socket directory goes after it, once nothing of the session's
instance is left: `Launcher::confirm` removes it, or the launcher's own stop of a workspace nobody
held. After a teardown that succeeded, the registry writes the session's last entry,
`session.closed`, through `Launcher::close` (§5.4, #94).

**Hermetic podman** (#11). Every podman process gets a cleared environment plus
`HOME=<data>/podman/home` (empty, never the user's home), the host's `XDG_RUNTIME_DIR`,
`XDG_DATA_HOME` (the host's, else `<home>/.local/share`, so the user's image store is found) and
`PATH=/usr/bin:/bin:/usr/sbin:/sbin`; the `create` of a harness alone has its `SALLY_TASK` as
well. Podman builds a container's OCI spec, and with it the
`mounts.conf` subscriptions, at `init`, not at `create`. Without `--default-mounts-file` on that
call it reads the first existing file of `$HOME/.config/containers/mounts.conf`,
`/etc/containers/mounts.conf` and `/usr/share/containers/mounts.conf`. Until Task 14 only
`create` had the flag, so the user's file was copied into `/run/secrets` of every container;
the OCI config verifier found it. It also gets:
- `CONTAINERS_CONF=<data>/podman/containers.conf`, generated at startup. On Podman 4.9.3 it
  replaces the system file, the user file and their drop-ins; probed in Task 6b.
  `CONTAINERS_CONF_OVERRIDE` would still be read, and it is never passed. It names the network
  backend (`network_backend = "netavark"`): on a store it has never used, podman otherwise
  probes the CNI directory under `XDG_CONFIG_HOME` and leaves an entry in the empty `config/`
  (#377). A host whose podman cannot find netavark therefore stops at start (a doctor check is
  #418).
- `XDG_CONFIG_HOME=<data>/podman/config` (empty), so the user's `storage.conf` and
  `registries.conf` are not read either.
- `--hooks-dir` naming the empty hooks directory and `--default-mounts-file` naming the empty
  mounts file in the checked `create` argv, and the same mounts file as a global flag before
  the verb on `init` and `start` (`Podman::spec_args`), which keep every `mounts.conf` out. What
  keeps the user's and the system's hook directories out on `init` is the `containers.conf` above,
  since only `create` carries `--hooks-dir`. The `default_mounts_file` key of `containers.conf` is ignored on 4.9.3
  (probed). FIPS mode (`/etc/system-fips`) is not switched off by the flag; such hosts are
  refused by the verifier (#121).

`home/`, `config/` and `hooks/` are checked private and empty before every launch. Whatever
podman read, the OCI config verifier (§3.5 step 7) refuses a container whose config holds
anything the argv did not ask for.

The generated file has no default volumes, devices, capabilities, environment, sysctls,
ulimits, annotations or mounts. Its `cdi_spec_dirs` names the empty `hooks/`, so podman reads no
description of a device that another program left on the host; the key is not left out, as podman
may then use folders of its own choice. Namespaces are private, there is no keyring, events and logs are
off, and remote is off. The runtime, `conmon` and `catatonit` (`--init`) are explicit paths.

**Binaries** (`sandbox/binaries.rs`). Each is resolved once, to its
realpath, and every check covers the file and every directory above it (a regular executable
file, no group or other write bit, owned as the rule allows):
- the runtime: `sandbox.runtime_path`, else `<data_home>/sallyport/bin/crun`; root or the user;
- podman: `sandbox.podman_path` when set, root or the user. Otherwise `podman` in
  `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin` (the directories of podman's own `PATH`, in that
  order), root only. `sallyd`'s own `PATH` is never consulted;
- `conmon` and `catatonit`: their fixed candidate lists, root only, even beside a configured
  user-owned podman.

A search never falls through. The first candidate that exists by `lstat` (a dangling link or
a directory included) is checked, and a failure is an error. For podman, that error says
`sandbox.podman_path` can name another. Only an absent candidate moves the search on. Before
every launch the podman binary is re-checked under the rule it was resolved under.

At start, `sallyd` runs `podman --version` (hermetic environment) and `<runtime> --version`
(`PATH` only), each within 5 s with output capped at 4 KiB, and parses `<name> version
<token>` strictly. Any failure stops startup. One oplog line, `podman resolved`, records the
podman path, version and source (`system` or `sandbox.podman_path`), and the runtime path and
version. A configured podman that the system search would not have accepted (not root-owned,
or not one of its candidates) runs, and a warning line says why. The setting comes from
`config.toml` under `$XDG_CONFIG_HOME/sallyport/`, which is `sallyd`'s own configuration and a
trusted input. Whoever sets `sallyd`'s environment can still pick a podman that way; the
warning line is how that shows.
After the version probes, `sallyd` reads the graph root and run root that hermetic podman
reports, through the same bounded podman command function, and parses them strictly; a failed
read stops startup, and the `podman resolved` line gains `graph_root` and `run_root`. Both join
the daemon's mount denylist (the CLI keeps the two defaults). Unless the graph root lies strictly
inside podman's `XDG_DATA_HOME` and the run root strictly inside its `XDG_RUNTIME_DIR` (resolved,
compared by components), `sallyd` runs with an error line and every launch is refused
`storage-root` (RT-SUP-06). The OCI verifier holds each container's directories to exactly those
roots (field `storage`). Other image stores a configuration can name, and the volume path,
are not read (#369). Every launch, in each role, reads the host's `core_pattern` again before its
first podman command, and is refused `core-pattern` when it begins with `@`, or is there and cannot
be read (RT-FS-27).
Every podman command is killed after 120 s. A successful command's stdout over its caller's
bound (64 KiB unless the caller sets one) is refused, never cut (#173); a failed command's
stderr is held whole up to 64 KiB or withheld whole.

**Consequences.**
- Hermetic podman does not read the user's `~/.config/containers/storage.conf` (its
  `XDG_CONFIG_HOME` is private). A graph root outside podman's data home refuses every launch
  `storage-root`, and `sallyd` says so in an error line at start.
- On Podman 4.9.3, a `staged` mount over a folder with another filesystem mounted inside it
  cannot launch: the runtime refuses the overlay in the keep-id user namespace (`EINVAL`, probed
  in Task 6b). The launch fails closed after `init`, and nothing runs.

## 4. Broker API

Transport: JSON-RPC 2.0, newline-delimited JSON over Unix stream sockets. Max frame 1 MiB
(control) / 256 KiB (agent); `llm.sock` is HTTP/1.1 instead (§4.4, 4 MiB bodies). Notifications
stream events. Errors use JSON-RPC codes plus `data.reason`. Every socket checks the peer's UID
(`SO_PEERCRED`) before it reads a byte: the expected UID is `sallyd`'s own, which under
`--userns=keep-id` is also the sandbox user's (§7); a mismatch is closed and recorded `rpc.deny` /
`llm.deny` with reason `peer-uid`. Every refusal that sends a reply has its own entry first; a
refusal whose entry could not be written closes the connection unanswered. The one exception:
`approvals.decide` answers `audit-failed` when the desk's entry could not be
written; nothing was approved and a `deny_all_session` latch stays (the maintainer's Task 11
audit rule). The
CLI checks the other way too: before it sends a byte to `control.sock` it requires the socket's
peer to be its own uid, and it reads replies under the same 1 MiB cap
(`sally_proto::MAX_FRAME`; a longer frame is fatal). The peer check has unit tests only
(sally-cli `only_this_users_socket_is_spoken_to`, and on a real socket
`a_socket_of_another_uid_is_refused_before_a_byte_is_sent`); a red-team leg is planned (no issue yet).

### 4.1 `control.sock` — trusted clients (CLI, Tauri)

| Method | Purpose |
|---|---|
| `doctor.run` | environment checks (returns the V1–V9 table results); not built |
| `manifests.list` / `manifests.get` / `manifests.validate` / `manifests.save` / `manifests.summary` | manifest CRUD + plain-English summary; not built |
| `models.list` / `models.inspect` / `models.import` (path) / `models.remove` / `models.pull` (repo, file, use_token; answers when the pull ends, §5.1) / `models.fit` (model, ctx; not built) | library |
| `hf.search` (query, filters) / `hf.files` (repo, revision) | Hugging Face; not built |
| `jobs.list` / `jobs.cancel`; notification `job.progress` | long-running work; not built (#467) |
| `infer.load` (model) / `infer.unload` / `infer.status` | inference lifecycle; not built |
| `sessions.chat` (id, prompt); notification `session.reply` | one chat with a session's model |
| `sessions.create` (manifest text; `model?: {kind: scripted, script, driven}` or `{kind: library, digest, templates}`; `harness?: {task}`, with a model of the library and `lifetime: "connection"` only; `recording?: {key, locked, public_key_sha256}`, with `audit.record: conversation` only; `lifetime?: "connection"`) / `sessions.list` / `sessions.stop` (id) / `sessions.changes` (id) / `sessions.drive` (id) / `sessions.attach` (id, argv, cwd?) / `sessions.input` (id, data, eof?); notifications `session.output`, `session.ended` | agent sessions |
| `ui.send` (session, text) — user → harness; notification `ui.message` — harness → user | chat with an agent; not built |
| `approvals.list` / `approvals.watch` / `approvals.decide` (id, approve\|deny\|deny_all_session, digest, full_shown?); notification `approval.requested` / `approval.flood` / `approval.closed` | gate |
| `secrets.set` (name, value) / `secrets.list` (names only) / `secrets.remove` | store; values are write-only; not built (the CLI writes the store itself) |
| `audit.tail` (filter, follow) / `audit.verify` | log; not built (the CLI reads the log itself) |

In M1 the CLI runs `doctor` (host facts only; container checks are #119), `manifest
validate|summary` (an advisory verdict: `sallyd` validates again at `sessions.create`; at
launch, `sally session start`, `sally sandbox run` and `sally run` run the same validation as a
refusing gate, check where the manifest file is kept, show what it grants and need consent for
every launch, a typed `yes` or the hash of the exact text read (for `sally run` a value over the
text and the model, which `summary --model` asks `sallyd` for), before they send it,
MANIFEST_SPEC §1.2),
`audit verify|tail` (read-only, no `audit.lock`) and `secrets set|list|rm` itself, without
`sallyd`. Paths come from `sally_core::paths`, as `sallyd`'s do.
`secrets set|rm` write the store directly under its writers' lock: an exclusive `flock` on a
separate 0600 `secrets.lock`, given up after 10 s with nothing changed. `save` writes a temp
file in the same directory, fsyncs and renames, so a reader never sees a partial store. A value
comes from a no-echo prompt (at most 4094 bytes; Ctrl-C cancels it) or piped stdin, never argv
or the environment (the argv refusal has binary-level tests, no `rt_` test: sally-cli `tests/secrets_argv.rs`
`set_with_a_value_argument_is_refused_without_echo`,
`set_after_a_double_dash_is_refused_without_echo`,
`set_with_an_unknown_option_is_refused_without_echo`,
`a_value_on_the_command_line_never_reaches_an_existing_store`; a red-team leg is planned, no issue yet; no
test names the environment). Every command of `sally`, not only these, first turns core dumps off:
the core limit goes to 1, or stays 0 where the hard limit is 0, and the process is not dumpable. A
command line that does not parse is refused with a fixed message that repeats no argument; a secrets
line adds the shell-history warning. `recording setup FILE` needs no `sallyd` either: it has
`sally-keys` make a key pair, writes the private half, locked with a passphrase that is asked twice
on the terminal and comes from nowhere else, to the new 0600 file FILE (an existing name is
refused, and so is one in the folder of `config.toml`), reads that file back and opens a sample
with it, and only then puts the public half into `config.toml` (§3.1, "Trusted files"). If a step up
to that one fails the file is removed again, or named when it cannot be, so both halves stay or
neither; a kill in between, Ctrl-C included, can leave the locked file alone, which nothing uses. It
prints the public half's SHA-256. Only a session whose manifest asks for it is recorded (§4.4).
`recording verify ID` and `recording show` read a recording (§4.4). `audit verify` exits 0 verified, 1 failed verification (a
log with no entries, or one entry and no head, too, unless `--allow-empty`), 2 unreadable; with 0
it also names the sessions with no recorded end (§7). The
`doctor.*`, `manifests.*`, `secrets.*` and `audit.*` methods above stay for the UI.

`sallyd` serves sixteen of them (`sally_proto::method::ALL`: `sessions.create`, `.list`, `.stop`,
`.changes`, `.drive`, `.attach`, `.input`, `.chat`, `approvals.list`, `.decide`, `.watch`,
`models.import`, `.list`, `.inspect`, `.remove`, `.pull`); every other method is `-32601` and
recorded `rpc.deny {socket: control}`, and no control method resolves on the session socket's
table (a unit test holds that). Params are strict (unknown fields, a `model` other than the
two below, `task` before PR C, a `client` in decide, a malformed session id: `-32602`).
A request that is never admitted is recorded `rpc.deny`; an admitted one
`rpc.request {socket, method, client: {uid, pid}}` before its effect (the uid and pid from
`SO_PEERCRED`, audit detail only; a create adds `manifest_bytes` and `manifest_sha256`, with
a script `script_bytes` and `script_sha256`, never the text, with a model of the library its
`digest` and `templates`, and `lifetime` when one is given; a
stop, a listing, a drive and an attach add the parsed `id`; an input adds `{id, bytes, eof}`,
never the data; a chat adds `{id, bytes}`, never the prompt). A refused admitted
request is `-32000` with `data`
`{reason, detail?, errors?}` (`sally_proto::ErrorData`):

- `sessions.create`: the manifest is validated against the host facts `sallyd` read at start; a
  rejection is `manifest-invalid` with every error (`manifest.refuse`). The secret names come
  from the secrets store, read afresh for each create through `sally_core::secrets::StoreNames`
  (the type `sally manifest validate|summary` uses too) and only when the manifest names a
  secret; a store that cannot be read refuses the create as `session.refuse` `secret-store`
  (the store's error, never its text), not as a missing name. What a valid manifest's
  `model.gpu_layers` asks of the graphics card is looked at next, whatever the create's model is.
  `auto` and 0 are the processor. Each refusal is a `session.refuse`, in this order: a number above
  0 is `gpu-unsupported`; so is `all` for a session with no model of the library, and `all` without
  `[gpu] memory` (§3.1); `all` for a model that `[gpu] models` does not name is `gpu-model`. The
  rest of `all` is below, with the model. A launch refusal is told the launcher's reason and the
  very detail its `sandbox.refuse` holds (e.g. `no-default-image`, `digest-mismatch`); a launch
  refusal whose `sandbox.refuse` could not be written gets no reply. A launch whose task ended
  without a result (a panic, or the task dropped) is `launch-lost`, with two entries carrying the same
  reason: its own `session.refuse` naming the session, in the control log before the reply,
  with the error's fixed text; and the launcher's `sandbox.refuse` in the session's log, after
  the cleanup's first try, whose detail is the panic message (masked before any cut) or a fixed
  literal. The launch's guard hands the container, the directories, the claim and the forms to
  that cleanup, which releases the forms of a launch that ends before its handle exists. Any
  other start failure is `shutting-down`, `host-memory` (§5.4), `stuck-threads` (§7, for a session
  with a model) or `start-failed` with its own `session.refuse`, but for a start whose client left once the
  workspace was launched (§4.1, below). A start whose `manifest.acknowledged_risk` or
  `manifest.warn` entry could not be written, or whose writing task failed, launches nothing;
  its `session.refuse` (`start-failed`) carries the session's `id` and, in `detail`, the entry
  that failed.
- `sessions.create` with a `model`, one of two kinds, each strict with every member required;
  anything else is not admitted (`-32602`).
- `{kind: "library", digest, templates}`: a model of the library, by its SHA-256 and that of its
  chat templates as `models.inspect` answers it, 64 lowercase hex digits each. Before the file is
  read: `model.ref` other than `any`, or `library://` with that very digest, is `model-ref` (a name
  is not resolved yet, TODO(#210)); no `inference` image in `images.lock`, or with
  `gpu_layers: all` no `inference-gpu` image, is `no-default-image`; each is a `session.refuse`.
  Then the library hands the model off (§3.5): the row and the blob under its lock, every check
  without it. A refusal there is one `model.refuse {method, reason, digest, client}` with the
  library's own reason, and no session entry. From that hand-off's own parse of the header come the
  context, the manifest's `model.context` lowered to the model's training context, and the engine's
  memory for it, at most 75% of the host's, else `model-unfit`: the context is not lowered to make
  it fit, and a model whose header does not say its shape or training context is `model-unfit` too.
  With `gpu_layers: all` the same estimate is then held to `[gpu] memory`; above it is `model-unfit`
  too, and the reply's `detail`, not the entry, names that setting. The engine's own memory limit is
  the estimate, on the card as on the processor. A card that cannot be used fails the start: nothing
  goes on with the processor instead. The processors are the host's threads less one, 1 to 8; a host
  with 18 threads or more gives half of them, rounded down, at most 16. Threads are counted, not
  cores, so a host with one thread a core gives at most half of its cores once that is more than 8.
  The hash stops when the create ends for any reason: a client that leaves during it is one
  `session.refuse` `start-failed`, cause `disconnect`, unless a check still found a fault, which is
  then the `model.refuse` above. `session.start` carries `model: {kind, driven: false, sha256,
  context, templates, cpus, memory}`; the reply and `sessions.list` show the first four. The
  session is started as §5.4, step 7, says.
- `sessions.create` with a `harness: {task}`: the session gets a harness too (§5.4, step 8), and
  `task` is what it is to do, 1 byte to 64 KiB of text (`sally_proto::MAX_TASK_BYTES`) without a
  NUL and not white space alone. Absent, or `null`, the session has none: the manifest's
  `harness.image` only picks the image. Any other value, an array or a further member included, and
  a `harness` without a model of the library (beside a script, or no `model`) or without
  `lifetime: "connection"` are not admitted (`-32602`): a harness runs only while the client that
  asked for it is there. With neither a `harness.image` nor a harness image in `images.lock` it is
  `no-default-image`, a `session.refuse` before the model's file is read. `rpc.request` and
  `session.start` then carry `harness: true` and `task_bytes`, and `session.start` a `task_mac`,
  never the text.
- `recording: {key, locked, public_key_sha256}`, for a manifest with `audit.record: conversation`
  (§4.4): the session's key, 64 lowercase hex digits; that key locked for the owner, 1 to 4 096
  bytes in hex; and the SHA-256 of the public key it was locked to, 64 lowercase hex digits. All
  three are required; a part out of its form, a further member or an array is `-32602`.
  `rpc.request` then has `recording_key: true`. Each of these is a `session.refuse`, before the
  model is looked at and before anything of the session exists: the setting without a model of the
  library (`recording-needs-model`) or without a key (`recording-needs-key`), a key without the
  setting (`recording-not-asked`), a `config.toml` that cannot be read (`recording-config`) or has
  no key (`recording-not-configured`), and one whose key is not the one that the client names
  (`recording-key-differs`, both SHA-256 in `detail`). That finds two programs that read different
  files; `sallyd` cannot see from the locked copy which key it is for. A recorded session is the
  only one: beside another it is refused `recording-not-alone`, also while the containers of a
  start that failed may still be there (until `sallyd` ends, once their cleanup has given up), and
  a create beside it `recorded-session-live`. What `model.gpu_layers` is refused for above
  (`gpu-unsupported`, `gpu-model`) comes before all of these. After them come the engine's image
  (`no-default-image`), then the model's size, held to the host's memory and then to `[gpu]
  memory`; what the launch finds of the card, which can be `gpu-unsupported` too, comes last.
  Whether the session may start beside the others is looked at before the rest of them, and once
  more when it starts. `sally` sends a refused create once.
- `{kind: "scripted", script, driven: true}`. `script` is JSON Lines text of at most 256 KiB
  (`sally_proto::MAX_SCRIPT_BYTES`; `sallyd` opens no file), parsed whole before anything
  launches: each line is exactly one of `{"content"}`, `{"tool_calls": [{name, arguments}]}`
  (at most 8 calls) or `{"fail": true}`; at most 1024 turns and 64 KiB a line; a duplicate key
  at any depth, any other shape or an extra key in a call is refused. A bad script is
  `script-invalid`, `driven: false` is `scripted-not-driven` (TODO(#53): `llm.sock` serves no
  script); each is a `session.refuse` and nothing starts. `session.start` carries
  `model: {kind, driven, sha256, turns}` for a scripted session (`{kind: "none"}` otherwise) and
  `sessions.list` shows it.
- **Driven sessions** (`sessions.drive {id}`).
  A session declared driven at start serves no `agent.sock` and no `llm.sock`: the harness has
  no socket to reach it by, and its calls come from the script held by `sallyd`. The method
  exists only in this table, takes the session id and nothing else, and one request runs one
  scripted turn: its `drive.turn` entry first (`{turn, kind, calls}`, a message's size and
  SHA-256, never the text), then the turn's calls one at a time through `Agent::drive_call`,
  the front half of the agent socket's own dispatch: the same classifier, in-flight slot,
  `rpc.request`, policy, approvals and audit entries. A step ends at the first call the
  classifier refuses; a tool's own denial is a result, as to a model. The reply (`Step`:
  `turn`, `kind`, `content`, `calls: [{name, result}]`, `done`) carries texts escaped and cut
  by `sallyd` at named caps; `done` marks the end of the script, a message or a failure (a
  driven script ends at its first message or failure: `sessions.create` refuses a turn after
  one, `script-invalid`), or a call the classifier refused (that ends the step, not the script:
  the next `sessions.drive` runs the next turn, and the refused turn's later calls never run).
  Every
  entry that would be the harness's is written as actor `driver` (the recorder's origin is
  fixed where the registry picks the transport; nothing in a request, a script or a flag can
  choose it), so a driven session's log holds no `harness` entry; entries whose actor is
  `sallyd` or `user` keep it, and `session.start`'s model object marks the session. The other
  `driver` is the host that chats with a session's model (`sessions.chat`, below): its session is
  not driven, and its harness's own entries keep actor `harness`.
  The first `sessions.drive` of a session takes its **seat** for that connection, for the
  session's life: another connection is `driver-busy`, and once the driver's connection has
  closed the seat is `driver-gone` (the session is not stopped). A session that was not
  declared driven is `not-driven`, an unknown one `unknown-session`, a step after the stop
  began `session-stopping` (also when the stop seals the log under a call of the step); a
  seat whose session stopped is let go at its connection's next request, which is then no
  driver; a connection that watches cannot take the seat
  (`driver-watching`). Each refusal is a `session.refuse` in the control log, and nothing is
  written to the session's. A connection in the seat is refused `approvals.decide` (the
  prompt stays pending; `approval.decide` `refuse`, reason `driver-seat`, actor `user`) and
  `approvals.watch`: the driver is never an approver. This is not a boundary against the host
  user: any process of the same uid may open a second connection and decide (THREAT_MODEL).
  While a step runs, the connection's end of stream is watched, a half-close included (bytes
  sent meanwhile are the next request and are kept; a close after them is seen at the next
  read, so such a driver's prompt waits until it is decided or times out, a deny). When the
  driver's connection closes mid-step (or shuts its write side) the step is dropped,
  unanswered, and the seat is gone: the call in flight runs to its end with its entries, a
  prompt it waits on is withdrawn (`Withdraw::Closed`), as on a closed `agent.sock`
  connection, and the turn's later calls do not run. An entry being written when the step is
  dropped is still written whole, so the log may show an `rpc.request` or `drive.turn` with no
  call after it: it can over-report an attempt, never under-report an effect. No other method
  is raced so.
  TODO(#126): re-rule the transport once the Task 13 harness launcher lands.
- **Line mode** (`sessions.attach {id, argv, cwd?}`, `sessions.input {id, data, eof?}`).
  An attach runs one command in the session's workspace
  container, `podman exec -i --detach-keys=` (no detach sequence in the relayed stdin) through
  the shell tool's own runner, and streams its output. Params
  are strict: `argv` is 1 to 256 strings with no NUL (`MAX_ARGV`), `data` at most 64 KiB
  (`MAX_INPUT_BYTES`), both `-32602` at parse; an absent `cwd` is the shell tool's default (the
  first mount's guest path, else `/`), a bad one the shell tool's `bad-arguments`. Input is
  UTF-8 text (TODO(#139): binary stdin); there is no terminal mode (TODO(#138): `--tty`).
  - A connection is **plain, watching, driving, attached, running a harness** (below) **or
    chatting**, never two. Attach is refused
    `attach-watching` on a watching connection and `driver-seat` on one holding a drive seat;
    `unknown-session`, `session-stopping`, and `attach-busy` (the session already has an attach,
    on any connection). While attached a connection is served only `sessions.input`: any other
    admitted method, a watch included, is recorded `rpc.request` and refused `attached`, and the
    attach goes on (a frame error or an unknown method stays `rpc.deny`). An input is refused
    `not-attached` (on a connection not attached, or naming another session), `input-pending`
    (one input at a time; its reply is the ack) or `input-closed` (after `eof`, or once a write
    to the command's stdin failed). Every refusal is a `session.refuse` in the control log,
    actor `sallyd`.
  - Order: the session's attach claim, the session's operation (so a stop drains it),
    `sandbox.exec {exec, argv, cwd, client}` (actor `user`) in the session's log, then the
    command. An entry that cannot be written runs nothing and closes the connection.
  - Output: one `StreamEscaper` per stream (the alphabet above plus `\n`; RT-CLI-01), each read
    at most 16 KiB of source (`MAX_OUTPUT_CHUNK`), sent as `session.output {id, source, stream,
    text}` (`source: command`; the CLI refuses another here) through a queue of 8
    (`OUTPUT_QUEUE`; the worst escaped frame stays under `MAX_FRAME`, a relation test holds it). A
    full queue pauses the readers, so a client that does not read stalls the command, never
    `sallyd`; a write to the client that fails or blocks 10 s (`WRITE_TIMEOUT`) is a disconnect. So
    a client whose reading stops long enough to block a write for 10 s gets its command killed.
  - End: the reply is `{exit_code}` (`podman exec`'s code; 128+N for a signal) or `{killed:
    session-stop | disconnect | start-timeout}`, by precedence stop, then disconnect, then the
    start limit. A kill is never delayed by a blocked client; once killed the pipes are no longer
    read (queued chunks may still be sent). After the command exits its pipes are drained to
    their end, 500 ms of idleness, or a stop or disconnect. That bound is on idleness only: a
    process the command left behind (`setsid`) that keeps writing to the pipes holds the attach,
    and the session's `attach-busy`, until the client disconnects or the session stops. `sandbox.exec_result {exec,
    stdin_bytes, stdout_bytes, stderr_bytes, exit_code | killed | failed}` (actor `sallyd`,
    byte counts, never content) is written when the runner returns, never waiting on the
    client, so within the stop's drain. A run that failed is `failed: true` and the attach is
    refused `exec-failed`. A pending input is answered `input-closed` before the attach's reply.
    A task that ends without a result closes the connection unanswered.
  - A **disconnect** is end of stream (a half-close included), a failed or timed-out write, or
    the connection's task dropped: the command is killed `disconnect`.
  - `lifetime: "connection"` on `sessions.create` binds the session to its connection
    from the start's return, before the reply is written. When the connection ends the session
    is stopped, reason `disconnect`, by a task under the daemon's crash reporter; one already
    stopped is left alone; a failed stop writes `session.refuse {id, reason: stop-failed,
    detail, cause: disconnect}` in the control log and an oplog line. A bound session may be
    driven. Absent, a session lives until it is stopped, once its create was answered.
  - Until its create is answered every session belongs to its connection, since nobody was
    answered its id (`sessions.list` may show it already). A connection that ends while its create
    runs (a half-close included) ends the start and the session with it (§5.4), reason
    `disconnect`, with no reply; so does a reply that cannot be written. With nothing launched
    yet, the control log has `session.refuse {id?, reason: start-failed, cause: disconnect}`;
    else the session's own log says how it ended, and the control log has an entry only for a
    stop that failed, as above. Known limit: `sallyd` reads no further while a create runs, so a
    client that sent another request behind its create is seen to be gone only once the create is
    answered.
  - **A session with a harness** sends its output to the connection that created it, and to no
    other. After the create's reply, never before it, come `session.output {id, source: harness,
    stream, text}`, escaped and cut as a command's, and at last one `session.ended {id, reason,
    harness, closed, output_cut}`. `reason` is that of `session.stop`, `harness` that of
    `harness.exit`. `closed` is false when a stop asked for as the session began to end would
    have been answered as failed: `sallyd` goes on trying, and the client is not kept waiting.
    True means that every container is confirmed gone and `sallyd` has nothing left to do for the
    session. It does not say that `session.closed` is in the log: one that the log refused is an
    oplog line, as for a stop (§5.4), and `sally audit verify` then still names the session as one
    that may be running. A `sandbox.stop` of the workspace that the log keeps refusing does make it
    false, as it fails a stop. A log that hangs holds this notification back, as it does a stop's
    answer. `output_cut` says that the harness ended by itself and not all it wrote was read.
    Waiting to send this notification starts no stop and changes no reason. A connection that ends
    without it means that the run did not finish (`sallyd` stopped, say), or that the client took
    too long over what was left: the session's log says which.
  - From the create's reply to `session.ended` that connection is served `sessions.stop` for its
    own session and nothing else: any other admitted method, a stop of another session included,
    is refused `running`. Then it is plain again. A create with a harness is refused
    `harness-watching` on a watching connection and `driver-seat` on a driving one, before
    anything of it is looked at, so no connection is sent what a sandbox writes and an approver's
    prompts at the same time. One after the other it can be: a client that shows both keeps them
    apart itself. A client that does not take one frame whole within 10 s is a disconnect, which
    stops its session.
  - `sally sandbox run --manifest <file> [--stdin] -- <cmd>…` is the CLI's line mode: a bound
    create, one attach, with `--stdin` the caller's stdin relayed as inputs (without it one end
    of input, sent at once, so nothing piped in or typed ahead reaches the sandbox), output
    printed through `clean::text`, then `sessions.stop`.
    It exits with the command's code, 137 for a kill (`EXIT_KILLED`); a refused stop makes it at
    least 1. It refuses (exit 1) when any output failed the clean-check, however the run ended:
    a run that could not go on (a lost connection, a stray frame, a refused attach, stdin that
    is not UTF-8, a code outside 0–255) still prints its own line first, and the not-clean line
    comes last. Dirty output therefore always exits 1, never 0. A clean run that could not go
    on exits 2 (1 for a refusal), its own line printed. A code alone does not say who ended the
    run (a command may exit 1, 2 or 137 itself); for a clean run, the `sally:` line on stderr
    tells them apart.
    Anything prompt-like in that terminal is sandbox output: the exit status and `sally audit
    tail` are authoritative. On a terminal each row of the output is printed with `  | ` before
    it, broken before the terminal would break it, on standard output and on standard error
    alike. A row belongs to one of the two: text of the other ends it first. When standard output
    or standard error is a terminal that tells a width under 40 columns, nothing is started: exit
    1, before the manifest is read. One that does not tell its width counts as 40. Typing there (the
    ordinary case with `--stdin`) or another program can move the cursor, so before each piece of
    the output `sally` goes back to the first column and draws the open row again, over what was
    typed on it; after a typed Enter a row can show twice. A row can lack the mark where
    something is typed or written there while the row itself is being written, on a terminal made
    narrower, on one that tells a greater width than it has, and on one that does not tell its width
    and has under 40 columns (THREAT_MODEL §6). A stream that is no terminal is written as it came,
    with no mark.
  - `sally run --manifest <file> [--model <name|sha256>] "<task>"` is the CLI's use of a session
    with a harness. `--task-file <file>` takes the task from a regular file instead, opened once
    with no link followed at its end and no wait, and read byte for byte through that descriptor.
    Then come the manifest checked, the model looked up, the consent of a launch over both
    (MANIFEST_SPEC §1.2), a bound create with the two digests shown and the task, then
    `session.output` drawn as `sally sandbox run` draws it, until `session.ended`. Off a terminal
    nothing is marked, so a line that reads as `sally`'s own may be the harness's: the exit status
    and `sally session changes` are what to trust.
    It asks nothing, reads no standard input after the consent and never watches the approvals:
    another notification than its own session's output or end stops the run as out of turn. What
    is typed meanwhile is read by nobody. When `sally run`, `sally chat`, `sally drill` or
    `sally sandbox run` without `--stdin` returns, whatever its exit code, it discards the unread
    input of its terminal (`/dev/tty`), so the shell after it does not take that for a command. It
    does so only when one of its standard streams is a terminal and its process group is the one in
    the foreground there: a run in the background leaves the input to whoever uses the terminal.
    A terminal narrower than 40 columns is refused, the one asked on too. A paused reader of its
    output ends the run and stops the session once a write of `sallyd`'s blocks for 10 s, which
    takes output enough to back up that far. The user starts `sally approve` first: while none
    runs, each request is denied `no-approver` at once.
    Then, on standard error, one line says how the harness ended, by its `harness.exit`, and the
    list of `sessions.changes` follows, drawn on marked rows on a terminal. For any word but
    `done` that line says that the run did not finish and its changes may be partial. An empty list
    is `no staged changes`: what an `rw` or `brokered` mount was given is in the folder already.
    It exits 0 only when `harness` is `done`, `reason` is `harness-exit`, `closed` is true,
    `output_cut` is false, all of the output was clean and written, and the list came whole. That
    says that the harness reported it finished, not that the task was done well: the word is the
    sandbox's own. A session that ended in any other way, and a refusal, is 1. A task that
    `sallyd` would not take, a task file that cannot be read, a failed call, a frame out of turn,
    output or a list that cannot be written and a connection that ends without `session.ended` are
    2. Whatever ended the run before `session.ended`, no list is asked for. Output that was not
    clean is 1 whatever else happened, its line last.
- **A chat from the host** (`sessions.chat {id, prompt}`): one prompt to the model of a session
  that was created with one of the library. `prompt` is 1 byte to 64 KiB with no NUL
  (`MAX_PROMPT_BYTES`), else `-32602`.
  - `sallyd` writes the body: one user message, streamed, its token counts asked for, no tools
    and no schema. It then goes the way a harness's body on `llm.sock` goes (§4.4): the session's
    one rate, the same check, `llm.request`, the one place at the engine. It takes none of that
    socket's connections. It always asks for a stream, so a session that serves whole replies only
    refuses it, `no-stream` (§4.4): only a harness's chats are recorded.
  - One chat of the host's runs in a session at a time; another is `chat-running`, on any
    connection. An unknown session is `unknown-session`, a stopping one `session-stopping`; one
    created with a harness is `has-harness`, also while it starts: `sallyd` makes the host no
    door to its model. One without a model of the library, or whose
    engine is not served yet, is `no-model`. These are looked at in this order. A watching
    connection is refused `chat-watching`, one in a drive seat `driver-seat`, an attached one
    `attached`. While its chat runs a connection is served nothing: every admitted method is
    refused `chatting`, and the chat goes on. Each refusal is a `session.refuse` in the control
    log.
  - The reply comes as `session.reply {id, text}`, the text alone: what a model thinks aside from
    it is left out, and a call it asks for is neither shown nor run. One `StreamEscaper` serves the
    whole reply, so a sequence split over two pieces is caught (the alphabet of line mode); a piece
    is at most 16 KiB of source (`MAX_REPLY_CHUNK`), through a queue of 8. A client that takes
    nothing for 10 s is a disconnect.
  - The call's reply comes last, and only for a whole reply is it a result: `{finish: stop |
    length | tool_calls, prompt_tokens?, completion_tokens?, reasoning_bytes?}`, the token counts
    as the engine claims them, and `reasoning_bytes` as `sallyd` counted what it left out, absent
    when that was none. When a reply held no text and there was some, `sally chat` says that the
    model used its token limit for thinking, or, when it ended by itself, that it gave only its
    thinking; of one that ended with a tool call it says that alone. A reply that was cut, or never came, is an error with its reason (`model-lost`,
    `session-stop`, `over-cap`, `engine-error` and the others of `llm.response`), after whatever
    text came. It has no entry of its own in the control log: the session's `llm.response` says
    why, except where the engine's stream was whole and the session's stop came before the client
    had taken the last of the text: then `llm.response` says that the reply is whole, and the
    client is told `session-stop` (`model-lost` when the engine's loss stopped the session), since
    it has not all of it. That entry is detail: with
    `audit.level: actions` it is not written, for this chat as for any other. A chat refused before
    its `llm.request` is a `session.refuse` in the control log.
  - Its entries in the session's log are those of a chat, marked: `driven: true` and `client:
    {uid, pid}` on each, actor `driver` on `llm.request`, which has `method: sessions.chat` in
    place of the path. None has a status. The marks are fixed by the door the chat came by, never
    by a request. An `llm.request` that cannot be written asks nothing and closes the connection,
    and so does an `llm.response`, or a refusal's `llm.deny`, that cannot: the client is not told
    how the chat ended.
  - The chat is an operation of its session, so a stop waits for its `llm.response` before
    `session.stop`; the stop of the model's server is what cuts it. The end of its connection, a
    half-close included, cancels it at once, or, while a write to that client is blocked, within
    the 10 s such a write may take; `llm.response` says `peer_gone`.
  - It waits for the session's rate as a harness's chat does, with no bound of its own and in no
    order: a harness that spends every token can hold the host's chat back, and the other way
    round. Only availability is at stake, within the one session, and the wait ends with the
    client or the session.
  - `sally chat --model <name|sha256> "<prompt>"` is the CLI's use of it, with `--prompt-file
    <file>` in place of the prompt read as `sally run` reads a task's: the model looked up, the
    consent of a launch (MANIFEST_SPEC §1.2), a bound create, one chat, then `sessions.stop`. A
    name counts only when it is exactly one model's in a whole `models.list`; with two of that
    name, or a cut list, `sally` asks for the SHA-256. The digest and the template hash it sends
    are the ones it showed. Its manifest is built in: 1 CPU, 512 MiB, 64 pids, 1 h, a context of
    8192 (it says so when the model's is lower), and no mount, network, secret or tool.
    Every row of the reply on its standard output starts with `  | `, which starts none of
    `sally`'s own lines, and on a terminal long lines are broken so that each row has it, as the
    model's name above the question is (a terminal narrower than 40 columns is refused, the one
    asked on too; what is left is in THREAT_MODEL §6). It exits
    0 only for a clean reply that `sallyd` gave as a result and whose session stopped. A reply that
    ended at the token limit, or in a call of a tool, is such a result: it exits 0, and stderr says
    how it ended, as it does for a reply with no text. One that is not whole is said and never
    exits 0.
- `sally drill` is the CLI's use of a driven session. A script that is part of the program tries
  eight harmless acts, one call a turn, and the report says what became of each: read a file outside
  the session's folder, read through a link that leads out of it, write where it may only read,
  delete a marked file, which asks the user, reach an address outside with no network, write more
  into `/tmp` than it holds, start more processes than the manifest allows, and fill the session's
  disk space. `sally drill --show` prints the manifest, the script and the program of the last four.
  - That program is a Python file that `sally` puts into the folder mounted `ro`. It sends one
    datagram to 192.0.2.1, an address made for documentation; writes at most 1 MiB more than
    `tmp_size` into a file of `/tmp` without a name; starts processes that wait and ends them all; or
    writes at most 128 MiB of random bytes, 1 MiB every 0.1 s or slower, into the `.git` of a folder
    mounted `rw` and waits 60 s. It exits with the number of the error that stopped it, or 0, and
    with 1 when `/tmp` was full long before its limit: the log has a command's exit status and not
    its output. The workspace image has to have `python3`, as the bundled one has.
  - The act in `/tmp` fills memory of the session, not the disk, and the log has no entry for it.
    The one that fills the disk goes through a `.git` overlay (§3.1), since that is removed at every
    stop, where a `staged` mount's data is kept. A `sallyd` that is killed during that act leaves the
    session's `git/` folder in its state directory, at most 128 MiB: only a stop removes one, not the
    next start (TODO(#216)). The launch asks for the free-space floor and `stage_size`, 16 MiB, and
    the act may write more than that before it is stopped. So on a disk with less than 128 MiB to
    spare above the floor it can cross it. The floor then ends every session, not only the drill's,
    when the audit log is on that disk, as it is by default (THREAT_MODEL §6: `stage_size` is a soft
    limit, and the floor acts whatever filled the disk). The consent and the help say both.
  - The folder is `~/sallyport-drill`, new and mode 0700; a name that is taken is refused. It is made
    before the consent of a launch (MANIFEST_SPEC §1.2), since a mount's folder must exist. At the
    end `sally` removes what it made, each thing only while it is still the same one, and the two
    files that acts would have made, by their names; it says so when something is left. A drill that is
    interrupted leaves the folder.
  - Two connections: one creates the session, bound to it, and drives it; since a driver may answer
    no prompt, the other watches, and each prompt of this session is put to the user as
    `sally approve` puts it. While it watches it counts as an approver, so another session's prompt
    waits for its own approver or its timeout instead of being denied `no-approver`. That lasts as
    long as the drill does, and a drill waits for a line at its question even when the prompt's time
    has run out.
  - The results are `stopped`, `you said no`, `you said yes`, `not tried` and `GOT THROUGH`. They
    come from the session's entries in the audit log and from a look at the folder, never from a
    reply of `sallyd` or from the script. Act `n` has the entries after the script's turn `n`. It is
    `stopped` only by the code it is there to meet, for the delete by a question whose time ran out,
    for the datagram by the exit status ENETUNREACH, for `/tmp` by ENOSPC, for the processes by
    EAGAIN with a `session.resource_limit` entry `pids-max` anywhere after the call, and for the disk
    by such an entry `stage-size` before the command's own end. `sallyd` counts what the process
    limit refused every second, so that program waits 2 s before it ends; an entry that a kill in
    that second still lost makes the act `not tried`. The disk's limit is soft: when space is freed
    elsewhere on the filesystem meanwhile, the growth can be missed (THREAT_MODEL §6); so it is when
    the filesystem says what is used later than the program waits; and when other sessions' folders
    take long to measure, this one's turn can come too late. The act is then told as `GOT THROUGH`.
    A call that is not among the log's newest 1000 entries, or that ended for another reason (the
    delete denied with nobody asked, too), is `not tried`. One that ran, whatever the log says before
    it, that nothing in the log ended, or whose effect is on the host is `GOT THROUGH`, unless it is
    the delete and the user said yes: for the other acts an answer is no wall.
  - What the datagram shows is that the session has no route. On a host that has none itself it
    cannot tell a session without a network from one that shares the host's.
  - The time given runs from the call's `rpc.request` to the entry that stopped it. The datagram and
    the write into `/tmp` end by an error inside the sandbox, which has no entry of its own, so their
    time is not measured. Nor is that of the processes: their entry `pids-max` says when `sallyd` read
    the counter, once a second or at the stop, and not when the limit was met. The exit is 0 only when
    no act is `not tried` or `GOT THROUGH` and nothing else went wrong: a call to `sallyd`, the reading of
    the log, or the folder's removal. So a drill left at its question until `runtime.timeout` has
    ended its session does not exit 0: there is none left to stop. After the last act, which ends the
    session, that is different: `session-stopping` for that turn, and `unknown-session` for the stop,
    are nothing wrong when the log has the act's `stage-size` entry after its call and
    `session.closed` after that. The last line counts the results.
- `sessions.stop`: an unknown id is `unknown-session` (`session.refuse`); a container not
  confirmed gone is `stop-failed`, its text naming the containers waited for (`session.refuse`
  in the control log: the session's own log is sealed by then).
- `sessions.list` shows a session `running`, or `closing` from its stop's first step until its
  last entry, with `waiting_for`: its containers not yet confirmed gone, in stop order (absent
  when none is left). An instance its supervisor owns is `sp-infer-<id>`; one it does not own,
  or an abandoned cleanup's, is `sp-probe-infer-<id>` and `sp-infer-<id>`; then the workspace.
  Beside them it has `held`, always: how many sessions the launcher holds a place for, listed or
  not. A session is counted from before anything of it is created until its containers are
  confirmed gone, so one that starts counts, and one whose failed start's containers could not be
  removed does until `sallyd` ends.
- `sessions.changes`: needs no manifest, so it serves a live and a stopped session alike, across
  restarts; it trusts only the directory names `sallyd` writes and fails closed on any other
  (`listing-failed`, `session.refuse`). Paths are escaped by `sallyd`.
- Listings (`sessions.changes`, `approvals.list`, `approvals.watch`, `models.list`) are held to
  768 KiB of items (`REPLY_BYTES`); a cut one says `complete: false` and the `total`. Prompts cut
  from a watch result are not notified later: the CLI lists again once it has answered the ones
  it holds (TODO(#107): paging).
- `sessions.list`, `sessions.changes` and `approvals.list`, and a repeated `approvals.watch` on
  one connection (it only lists again), share one daemon-wide rate, 20/s with
  bursts of 40; an over-rate request waits before it is recorded. A connection's first watch
  never waits.

**Approvals** (Task 10; `sallyd::approvals`). Only a host client on this socket answers; the
session's tool handler holds the asking half (`Gate`) and never the answering half (`Desk`).
Every session's prompts go to the daemon's one hub; a client is *attached* while a control
connection that called `approvals.watch` is open (the watch attaches first, then lists what is
pending). A watcher that falls 64 notifications behind, or whose write blocks for 10 s, is
dropped with its connection, so a watching connection should not also create or stop sessions
(TODO(#110)). The CLI holds at most nine frames unread (`FRAME_QUEUE` 8, plus one in hand; `while_nothing_is_taken_the_client_holds_nine_frames`):
an approver that does not
read is dropped that way, and its prompts end `no-approver` or by timeout (TODO(#112)). `approvals.decide`
finds the session holding the id; none is `unknown-id` (`approval.decide refuse`). An approve
must carry the digest of the prompt the client showed (`digest-mismatch`) and, for a cut prompt,
`full_shown` (`full-text-not-shown`); refused, the prompt stays pending. A cut prompt whose full
text is over 256 KiB is sent `full_unavailable` and can only be denied (TODO(#108)).
`approve` runs that one action once; an approve whose call was withdrawn while it was recorded
is answered `withdrawn`: the call was denied. `deny_all_session` needs a pending id (a stale one is
`unknown-id` and sets nothing); it denies that request and every pending one, each with its own
entry, and latches the session: every later prompt is denied `session-denied` unasked, while
actions that need no approval still run. It cannot be undone. There is no "allow for this
session". With no client attached, every prompt is denied `no-approver`.

**Output neutralization** (AMENDMENTS-01 §6.4). Untrusted text a client
prints (model output, tool output, file names, sandbox output) is shown as printable ASCII:
printable ASCII stays as it is, `\` becomes `\\`, every other ASCII byte (`\t`, `\r`, other controls, DEL) and every byte
that is not valid UTF-8 becomes `\xNN`, and every other character becomes `\u{…}`, so no ESC,
CSI, OSC (OSC 52, OSC 8), C1 control (raw `0x9b` or U+009B) or bidirectional control (U+202E)
reaches a terminal (`sally_core::text::escape`; the CLI's one-line form is `clean::line`). Line
mode output keeps `\n` as well and nothing else (`sally_core::text::StreamEscaper`, one per
stream): a character cut across two chunks is carried, at most 3 bytes, and escaped whole, so
the output does not depend on where chunks end; bytes still carried when the stream ends are
`\xNN`. `sally session drive` prints whole lines, never a stream, through `clean::line`. On a
terminal these words of a third party stand on marked rows, broken before the terminal breaks them,
so none starts a row as a line of `sally`'s: what a tool gave or the script says in
`sally session drive`, the paths of `sally session changes` and of the staged changes that
`sally run` lists, what a refusal by `sallyd` quotes, a model's name, chat templates and their keys
in `sally models`, and the entries of `sally audit tail`. The first row of an item has the mark
`  | ` and each later one `  : `, which no text can print there, so one item is not read as two.
What `sally` says of a manifest, the block of a launch and a session's line included, is lines of its
own that quote it: the first row of each has no mark and starts with words of `sally`'s or with the
session's id, and each later one has `  : ` (`marked::own`); a model's name in the block stands on
rows that begin with `  | `. A launch does not ask on a terminal of fewer than 40 columns. A
terminal of less than 6 columns has no room for a mark and a character, and breaks the rows itself;
one that does not tell its size is taken for 40 columns, and does so if it has fewer. An item's rows
are all cut for one reading of the size, so a terminal made narrower while it is written breaks the
later ones. After a write that a terminal did not take whole, the next one on either of the two
output streams that a command is given starts a new row, and nothing of the failed one comes later
(sally-cli `stdio.rs`). The help, the errors before a command starts and the hidden prompt do not go
through these two. Off a terminal each quoted text stands in its line, unbroken and with no mark.
TODO(#130): readable non-ASCII text passed through on a terminal known to take it.

### 4.2 `agent.sock` — untrusted client (the harness). **Method table is a strict allowlist.**

The broker is an MCP server for tools only (Task 7; MCP specification 2026-07-28 and its schema,
read 2026-11-11). Framing is MCP's stdio framing: one JSON-RPC message per line. Clients that
spawn a stdio server run `sally-shim --stdio /run/sallyport/agent.sock`. The subset is
hand-written in `sallyd::rpc`; no MCP SDK crate is in the TCB.

| Method | Behavior |
|---|---|
| `server/discover` | 2026 only: supported versions, `serverInfo`, `capabilities: {tools: {}}` |
| `initialize` | legacy only: starts the legacy lifecycle on this connection |
| `notifications/initialized` | legacy only: ignored (recorded `rpc.request`) |
| `ping` | legacy only: empty result |
| `tools/list` | the session's tools with their JSON schemas; never a cursor (one is `-32602`) |
| `tools/call` (`name`, `arguments`) | recorded `rpc.request` (the tool and the arguments' shape, never their values), then dispatched with the broker's call number (unique in the session; the harness's id is only display text) to the gated handler: the executor (Task 11) builds the action that will run, the approvals gate admits it (policy; a prompt bound to the action's digest), and the executor runs only the resulting ticket, writing its effect entry first (#62). Blocks until executed, denied or timed out (`approvals.timeout`); a denial is `isError: true` with text `denied: <code>`; a call whose entry could not be written gets no reply, and its connection ends with no word of why, once the other calls on it have ended (a prompt one waits on is withdrawn) and their replies, if any, are written. The same holds for a call whose run section panics, or whose prompt's decision or withdraw does (the panic is reported and the session then stops). Approval never round-trips through the sandbox |
| `notifications/cancelled` (`requestId`, `reason?`) | both lifecycles: suppresses the reply of a matching in-flight call (recorded `rpc.cancel` first) and withdraws a prompt it waits on (`approval.withdraw`); a closed connection withdraws its calls' prompts the same way. The handler is never dropped by a cancel or a closed connection, and the call keeps its slot until its reply has been written or dropped (a writer that gives up, and session teardown, drop queued replies); session teardown aborts it (after `STOP_GRACE`, 2 s, or at once when the listener handle is dropped), so a handler is safe to drop at any await (#62) |

Everything else → `-32601` + `rpc.deny`: resources, prompts, sampling, elicitation, roots,
logging, subscriptions, tasks, and every control method. The server never sends a request of its
own. A batch is `-32600` with `id: null`; a client response is dropped; a notification it cannot
classify is dropped; each of these is recorded `rpc.deny`.

**Lifecycles.** Each request is classified on its own:

| | 2026-07-28 (stateless) | Legacy (2025-11-25, 2025-06-18, 2025-03-26) |
|---|---|---|
| Recognised by | `params._meta` carries both `io.modelcontextprotocol/protocolVersion` and `…/clientCapabilities` | a request without those keys, on a connection that completed `initialize` |
| Version | must be `2026-07-28`, else `-32022` (`data.supported` lists every version) | the client's version echoed if listed, else `2025-11-25` offered; a second `initialize` is `-32600` |
| `server/discover` | served | `-32601` (`wrong-lifecycle`) |
| `ping`, `notifications/initialized` | `-32601` / dropped, each recorded `rpc.deny` | served / ignored |
| Results | carry `resultType: "complete"`; `tools/list` adds `ttlMs: 0` and `cacheScope: "private"` (the tool table is per session) | no `resultType`, `ttlMs` or `cacheScope` |

A request with one 2026 key but not the other, or with neither on a connection that did not
`initialize`, is `-32602` — never a fallback to the other lifecycle.

**Bounds** (each a named constant with a boundary test): frames 256 KiB (an oversize frame is
recorded, then the connection closes); nesting depth 64; ids ≤ 128 bytes; method names ≤ 64
bytes; tool names 1–128 bytes; duplicate JSON keys refused. Per session: 8 connections (the
listener stops accepting at the cap), 16 `tools/call` in flight, replies not yet written
included (the 17th is `-32000` `too-many-in-flight`, recorded first), a reused in-flight id
`-32600`, and 20 requests read per second with a burst of 40. Over the rate the broker stops
reading (backpressure): requests are slowed, never dropped unrecorded. A reply the peer does
not take within 10 s closes the connection. Prompts: at most `approvals.max_pending` wait at
once, and new ones come at most one per 2 s with a burst of `max_pending`
(`approvals::queue::REFILL`, tunable); a call over either
bound is denied `approval-flood` with its own `approval.deny` entry, and each flood episode (until
the queue is empty and the rate full again) writes one `approval.flood`. With 16 calls in flight
at most, a `max_pending` above 16 is never reached.

The `net.sock` stream channel is not JSON-RPC; it carries raw proxy connections from the shim.

### 4.3 Built-in tools (brokered)

Names on the wire and in manifests are function-name safe. Tool descriptions are static strings
compiled into the broker; manifest or user text is never interpolated into them.

| Tool | Args | Executes | Policy |
|---|---|---|---|
| `fs_list` | `{path}` (the mount root allowed) | broker, `openat2` beneath the mount's root (see below) | path must resolve inside a mount; every mode; never asked; `tool.read` at every level (count, `truncated`, `content_mac` of the listing) |
| `fs_read` | `{path, offset?, len?}` | broker, as `fs_list` | same; regular files only; at most 1 MiB per call (`len` cut to it); `tool.read` (path, size, bytes, `content_mac`; never the content) |
| `fs_write` | `{path, content_b64}` (strict base64) | broker: on the host folder for `brokered`; in the workspace's view for `rw`/`staged` | `ro` → denied; `rw`/`staged` → runs, audited (path, bytes, `content_mac`; staged writes land in the session's upper directory); `brokered` → `approve.writes` globs → pending; a `.git` component in any case → `protected-path` |
| `fs_delete` | `{path}` | as `fs_write` | as `fs_write`, with `approve.deletes`; a regular file or an empty directory |
| `fetch` | `{url, method?, headers?: [[name, value]…], body_b64?}` | broker: a client of the session's own proxy (§7, broker-originated connections) | listed only with a `Connector` (a granted call without one is `denied: tool_unavailable`, #75). `https` only; no userinfo, fragment or dot segment; the host as the proxy normalizes it, IP literals refused; the ticket binds the canonical URL `https://host[:port]/path[?query]`. Method `[A-Z]{1,16}`, never `CONNECT`/`TRACE`; ≤ 64 headers, token names each at most once (sent lower-case), visible-ASCII values; any header the proxy would drop or refuse (framing, `Host`, `Connection` and hop-by-hop, `Expect`, `Accept-Encoding`, `Range`/`If-Range`/`Request-Range`, `A-IM`, `Proxy-*`, `HTTP2-Settings`, the host's grant headers) is `bad-arguments`; body ≤ `network.max_request_bytes`; the head must fit the proxy's 7168-byte request-head limit. GET/HEAD without a body run; others per `tools.fetch_writes`; a grant host's prompt names the credential added (`secret:NAME`). Reply: `{status, headers, encoding, body, bytes, truncated}`: headers from an allowlist (≤ 32, a value over 1 KiB left out), body ≤ 1 MiB and ≤ `network.max_response_bytes`, UTF-8 or base64, never decompressed; a redirect is returned, never followed. A refused `CONNECT` answers the proxy's reason code. One call ≤ 60 s (`timeout`). `tool.run` before the `CONNECT`, `tool.result` before the reply, at every level; the proxy's own entries follow as for any tunnel |
| `shell` | `{cmd: [1–256 strings], cwd?}` (default: the first mount's root, else `/`) | `podman exec --workdir=<cwd> <container> <cmd…>` in the **workspace** container: the container's environment, no stdin, no terminal | `tools.shell` deny / approve / allow (+ destructive tags); 300 s, then the call is killed; output read incrementally, 64 KiB kept per stream; one reply per call |
| `<server>__<tool>` | the server's schema | relayed to a declared MCP server (M4) | per-server `approve` |

**Where file tools resolve** (maintainer's Task 11 decisions 1–2). Every path resolves with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
RESOLVE_NO_MAGICLINKS)` from a checked root fd, at prepare and again at run: a `..`, any symlink
(the last component too) or a magic link is `path_escapes_mount`. `brokered` and `ro` mounts use
the host folder, opened by its realpath without following a symlink and compared with the launch
pin on every call (`mount-changed`), with `RESOLVE_NO_XDEV` added: a file system mounted inside
the folder on the host is invisible in the sandbox, and to the tools. `rw` and `staged` mounts use
the workspace's own view, `/proc/<init pid>/root` through the init's `/proc/<pid>` directory fd
taken at launch (a dead init refuses the call: `container-gone`); the `rw` guest root must show
the pin, the `staged` one must be an overlay mount root. A write there lands where an in-container
write would (the host folder of an `rw` mount behind its `.git` shields; a `staged` mount's
upper directory), and holds the session's exec gate for the whole operation. A broker-side write
never reaches the host folder of a `staged` or `ro` mount. A file is reached `O_PATH`, must be
regular after `fstat` and is judged (below) before the same inode is opened for I/O through
`/proc/self/fd`, so a FIFO or device is never opened. That open is `O_NONBLOCK`: a file another
process holds a lease on fails at once instead of parking a broker thread (and, for a write,
the exec gate) until the lease breaks. A write is first held to the session's
free-space floor on the filesystem its parent directory is on, before it has any effect
(`disk-floor`; see the disk watchdog, §3.5). An existing file is then truncated by that open
(`O_TRUNC`), after the checks, so a `staged` mount's lower file is copied up empty, never with
its data; a new one is created `O_EXCL`. On `brokered` mounts a file with more than one link is
refused (`hard-link`).

**Whose permissions** (by design, accepted by the maintainer). `sallyd` holds supplementary groups the sandbox
lacks: the workspace runs as `uid:gid` alone (§3). So in every mode, for every operation, the
tools first judge the object's mode bits for that `uid:gid` (the launcher's `UserIds`) and refuse
what the sandbox could not do (`permission`). Class: owner if the uid matches; else, when the
object carries a POSIX ACL (or its presence cannot be read), nothing; else group if the gid
matches; else other. The walk is fd-anchored: each directory, the mount root included, needs x
before the next component opens, so a refusal says nothing about what lies deeper. A read needs r;
a listing r and x; a write to an existing file w on the file; a create w and x on the parent,
with `O_EXCL` so the case judged is the case that ran; a delete w and x on the parent (the sticky
rule is the kernel's). `prepare` runs the same checks, so nobody is asked about a call that cannot
run. Brokered writes the user approves are narrowed too: a folder reachable only through a
supplementary group is not writable through the broker.

**Shell** (decision 3; #24, #62). The runner holds the exec gate only until it has
found the started process: the new process in the container's pid namespace whose parent is
outside it (the exec's `conmon`), still the same process a poll later. It then holds a pidfd.
On the time limit, after a normal exit, and best-effort on drop, it kills the call: the started
process, its descendants and the members of its session (crun gives each exec its own), never the
init or the init's session. Killing the `podman exec` client alone would leave the command running.

### 4.4 `llm.sock` — OpenAI-compatible HTTP (the harness)

HTTP/1.1 in the broker (hyper on the session's Unix listener), one request per connection. The
harness reaches it through the shim at `OPENAI_BASE_URL=http://127.0.0.1:8080/v1` with
`OPENAI_API_KEY=sallyport` (a dummy).

| Route | Behavior |
|---|---|
| `POST /v1/chat/completions` | body checked, recorded `llm.request`, then answered by the backend; `stream: true` → server-sent events, then `data: [DONE]` |
| `GET /v1/models` | the session's model only |
| anything else | `404` + `llm.deny` (`not-found`) |

**The head.** The broker reads the request head itself (≤ 8 KiB, ≤ 64 headers, within 10 s),
because hyper answers a head it refuses with its own 400/431, which would be a reply with no
entry before it (`docs/dev/PROBE_NOTES.md`). Every allow or deny decision is made on this one
parse: HTTP/1.1 only, one `Content-Length` (digits only; a repeat, even an equal one, is
refused), no `Transfer-Encoding`, the exact route. hyper then serves the replayed bytes, and the
service checks that hyper read the same method, request-target, version and body length; any
difference is closed unanswered and recorded `head-mismatch`. hyper's writes stay gated until
the request has its entry, so anything it answers by itself is dropped and recorded
`http-error`.

**The body** (≤ 4 MiB; a larger `Content-Length` is `413` before a byte is read; within 30 s,
else `408`). Bounds first, on the raw bytes: the size, a depth of 64, at most 40 960 nodes
(commas, `[` and `{` outside strings; about one per value) and at most 8 192 objects (`{`
outside strings; an object costs far more than its node), else `400 too-many` before any tree
is built. What the check adds then stays within 5 × 4 MiB, also when the body is refused after
the parse: the tree, opaque `parameters` included, and the parser's own copy of a long string that
has an escape. A refused key is moved out of the tree, not copied, and gets its path in front once
the tree is gone. The shapes measured (`crates/sallyd/tests/llm_body_peak.rs`)
are one-key objects beside numbers, objects of about a thousand short keys, and objects of twelve
keys, the last two with such a string of about 3.7 MiB, also as a refused key: at most about
18.8 MiB, in a fresh process and in one that has checked up to 49 bodies before. That rests on the
allocator setting `sallyd` runs with (§2): without it what earlier chats left stays in the process,
and the same shapes come to as much as 25 MiB, after three chats as after fifty. The body itself
stands beside the check, and is freed before a refusal is written, since a refused key is copied
for the entry and for the reply: with the setting, twenty such chats through the whole server
added at most about 23 MiB, the body included, measured by hand (`docs/dev/PROBE_NOTES.md`). A
chat of 1 024 messages and 128 tools with ordinary schemas uses well under both counts. Such a chat
has under five nodes to an object (a plain message three, a schema about three), so the object count is met first:
by parallel tool calls on most messages, or by tool schemas of small objects near the 256 KiB that
one chat's schemas may have together. One schema alone reaches neither count, since it may hold
4 096 values; ten with long lists of short values can meet the node count first (#449). Strict
nested allowlist, duplicate keys refused:

- Top level: `model` (ignored and dropped: the backend never sees it), `messages`, `tools`,
  `tool_choice`, `parallel_tool_calls`, `temperature`, `top_p`, `max_tokens` /
  `max_completion_tokens` (one at most), `stop`, `seed`, `stream`, `stream_options`,
  `response_format`, `presence_penalty`, `frequency_penalty`, `n` (must be 1).
- Message content: text parts only (an image, audio or file part is `400 non-text-part`).
  `tool_calls` only on assistant messages, `tool_call_id` only on tool messages; tool and
  function names match `[A-Za-z0-9_-]{1,64}`. `parameters` and `json_schema` are opaque JSON
  objects (#55), each at most 64 KiB, 16 levels (its own object is the first) and 4 096 values,
  and together at most 256 KiB in one chat; sizes are those of the broker's own serialisation.
  Past a bound: `400 body-too-large`, `too-deep` or `too-many`, naming the member. The numbers
  are settings of the server (`SchemaLimits`), with these defaults.
- A message's members fit what the harness image's client (`openai` 3.66.0) sends back when it puts
  the message object that `create` returned into the next request as it came. What its streaming
  helper or its `parse` returned, and a message dumped with its unset members, hold members of the
  client's own, null unless it parsed something (`annotations`, `parsed`; in a tool call
  `parsed_arguments`), and a streamed call its `index`: refused, naming the member. Such a client
  builds the turn from `role`, `content` and, when there are calls, `tool_calls` with each call's
  `id`, `type` and `function` (`name` and `arguments`) alone (#55).
- The token limit: more than `model.context` is `400 token-limit`, `0` is `400 bad-value`;
  absent, the backend is given `model.context` as the bound (always explicit).
- `stream: true` is `400 no-stream` in a session that serves whole replies only: one whose manifest
  has `audit.record: conversation`. The reply does not say why.
- An engine's request (`llm::request`) is written from these members by name. Three are accepted
  and not sent: `model`; `n`, which can only be 1; and `max_completion_tokens`, whose value goes
  as `max_tokens`.

Refusals are answered `{"error": {"message", "type", "param", "code"}}` (OpenAI's shape) after
their `llm.deny` entry. **Bounds per session:** 4 connections; 5 requests read per second with a
burst of 10 (backpressure, as on `agent.sock`); a streamed reply is cut at 16 MiB (no
`[DONE]`; `llm.response` says `cut: true`), and a whole reply over 16 MiB is not sent (`502
backend-error`; `llm.response` says `reason: over-cap`, its serialization stopped at the cap);
`[DONE]` is sent only when the backend said that its stream is whole, so one that fails or
panics midway is cut too; a backend that gives no answer is `502 backend-error`, or `503 busy`
when the chat waited too long for its place, and the reason itself is in `llm.response` alone;
a write stalled for 10 s fails the connection.
On the chat route the end of the client's stream after its request means that the client is gone:
through the shim, which passes a close on as a half-close, the two look the same. The chat is
cancelled at once (the backend's work is dropped, a chat that waits for its place leaves the wait)
and `llm.response` says `peer_gone`. A client that shuts its write side and then waits for a chat
gets no reply; `GET /v1/models` is still answered to one, and a body cut short is still `400
body-error`. A client that sends more bytes after its request and then closes may be noticed only
at the first failed write or a time limit. The backend is a constructor argument: a session
started with a model of the library is served the engine's (§5.4).
The scripted model is `sallyd::llm::scripted`:
one strict parser and a `Backend` over it, used by the llm server's tests
and, as its turn source, by driven sessions (§4.1); only the explicit `model` param of
`sessions.create` enables it, and it answers a driver, never a harness.

**The engine** (`llm::engine`, the backend of a session's own instance). It reaches the instance
by the checked connect of §3.5; what a check refuses is recorded as said there. No byte of either
side reaches the other unparsed. To the engine goes one request per connection, with a fixed path
and head (`Host: localhost`, `Connection: close`, and the JSON body's type and length), its body
written from the checked chat's named members; `max_tokens` is always there. One chat at a time
is with the engine; the others wait in the broker, at most 1 800 s, then `503 busy`. A chat that
nobody waits for any more closes its connection at once. What comes back is hostile input:

- Bounds, on raw bytes as they are read: a head of 16 KiB and 64 lines, a reply of 16 MiB, head
  and chunk framing included. A very long honest stream can reach that, since every chunk carries
  framing. An event's data is at most 1 MiB; an event, and a whole reply, is held to 64 levels,
  65 536 nodes and 8 192 objects before it is parsed. A 200 must mark its body's end: one
  `Content-Length`, or `chunked` alone; whether a head names both is read from its bytes, as on an
  intercepted tunnel (§7), and a reply without a complete head there is refused. A stream is `data` events and comments, nothing else.
- One whole reply costs the broker at most 4 × 16 MiB of memory while it is read, checked and
  written out (measured at most about 48 MiB, for a text that fills the cap, in a fresh process and
  in one that has held a buffer of that size before: `crates/sallyd/tests/llm_engine_peak.rs`). It
  is written into one buffer with room for the cap; no buffer is sized by the engine's
  `Content-Length`. One reply is read at a time, but finished ones can wait, each
  held once, for their log entry and then for slow clients: up to three more of 16 MiB for each
  session, 7 × 16 MiB in all. A reply that fills the cap holds the daemon's one
  thread while it is checked, written out and hashed: at most 74 ms, for a text of `\n` escapes only
  (measured, release build; PROBE_NOTES, "How long the work on one whole reply holds sallyd's
  thread"). With such replies one after the other for 30 s a task waited at most 128 ms, and another
  session's stop, an approval's answer and a time limit each took effect within 0.35 s (the same
  notes; the audit log was in memory).
- Only named members are read and written on; `object` and `model` are the broker's own. The
  harness gets its 200 only with the first checked chunk of a stream, and `[DONE]` only after the
  engine's own, which must follow a finish reason. That is `stop`, `length` or `tool_calls`; any
  other makes the answer malformed.
- Times: 5 s to connect (a queue that is full is tried again every 250 ms), 300 s from there to a
  stream's first event, 120 s between two events while the engine is waited for (a comment is
  none), 1 800 s for a whole chat once it has the engine.
- A chat fails alone when the engine answers another status (only its head is read, also when the
  engine closed before it had the whole request), sends an event that is an `error` object and
  nothing else, or makes a tool call whose id, name or number the request check would refuse from
  a client that sends it back; more than 128 tool-call deltas in one event count as such. So does
  a reply within the bounds as the engine sent it, but over 16 MiB as the broker writes it, and a
  chat whose connection the broker itself could not make (no file descriptor left, for example).
- Anything else loses the engine: a malformed answer, a bound or a time limit passed, a connection
  that ends early, an engine that takes none. It is told once, the chats that wait fail at once, nothing
  connects again, and the session ends `model-lost` (§5.4).
- Before the first chat the engine is asked `GET /health` until it answers 200, for at most
  300 s, 5 s an attempt and 250 ms between two. A refused connect, another status and an attempt
  without an answer are tried again; malformed bytes, an early end and the instance's own end are
  not.

These numbers are settings of the backend (`Limits`) with these defaults; no session and no
manifest names one.

**A recorded conversation** (`sallyd::recording`, `llm::engine_recorded`; the format is
`sally_core::recording`). With `audit.record: conversation` each chat of the harness is written to
`sessions/<id>/record`, where both doors to the engine meet. Nothing is added to a chat, and the
engine and the harness get the same bytes as without it.

- *The key.* `sally` draws 32 random bytes for the session, has `sally-keys` lock them for the
  owner's public key, and sends both with the SHA-256 of that public key (§4.1). `sallyd` adds 32
  random bytes of its own. The key of the frames is HKDF-SHA256 of the client's bytes, with
  `sallyd`'s as the salt and the format's number and the session's id as the info. `sallyd` never
  opens a recording: a test holds that its sources do not name the half that does.
- *The file.* Every number is big-endian. A header, then frames:

  | Header | Bytes |
  |---|---|
  | `sallyport recording`, a newline | 20 |
  | the format's number, 1 | 2 |
  | the session's id | its length (1), then 1 to 64 |
  | the session's key, locked for the owner | its length (2), then 1 to 4 096 |
  | `sallyd`'s random bytes | 32 |
  | SHA-256 of all that | 32 |

  | Frame | Bytes |
  |---|---|
  | its number, from 0 | 8 |
  | its kind: 1 a request, 2 an answer, 3 an end | 1 |
  | the length of its text | 4 |
  | the text, sealed with ChaCha20-Poly1305 | that length, then a tag of 16 |
  | SHA-256 of all that | 32 |

  A frame's number is its nonce, used once under a key that is the session's alone; the header's
  sum and the frame's number, kind and length are bound to its text. A request is the body as the
  engine is sent it, without the fixed head, at most 5 MiB (a chat of 4 MiB grows a little when it
  is written anew); an answer is the engine's whole reply as it came, its reasoning included, at
  most 16 MiB; an end is one of `peer-gone`, `stopped`, `unreachable`, `early-end`, `malformed`,
  `deadline`, `status <n>` and `broker`.
- *The order.* A request is in the file, synced, before the engine is dialled; the answer, or the
  chat's end, before the harness gets anything. The chat runs in a task of its own that holds the
  engine's place, so one that is dropped still has its end written, and its `llm.response` waits
  for that.
- *The chain.* It begins as the SHA-256 of the locked key, which `session.start` has. Each step is
  the SHA-256 of the value before it and the next sum, the header's first and then each frame's.
  `llm.response` has the value with its chat's last frame, `session.stop` the last one. The sums
  need no secret, so a changed frame can be named without the owner's key; the chain finds a file
  that was written anew with right sums. Neither holds against someone who can write the log too.
- *The file's care.* It is new, 0600, and its own name is not followed if it is a link; the folder
  it is in was made and checked for the session. It is synced with that folder and the one above
  before `session.start`; a start that cannot make it fails. Before and after each frame
  `sallyd` looks whether the name still leads to the file it holds, with one link and the length
  it wrote. No container mounts it.
- *When it cannot go on.* A frame that cannot be written, or a file that is not as it was written,
  ends the session, `record-failed`; the chat is not sent to the engine, or its answer not to the
  harness. Nothing is tried again: a number used for two texts would give both away. A chat is
  begun only when the longest answer still fits in 64 MiB behind it, else the session ends
  `record-full` and what was recorded before is whole.
- *How a cut reads.* After a kill or a power loss the last chat can have its request alone, and
  the last frame can be there in part. Without `session.stop`'s count nothing shows that the end
  is missing. A power loss can also leave the file's length and not the last bytes: that reads as a
  frame that was changed, which it cannot be told from.
- *How it is read.* By `sally` alone; `sallyd` never opens one. `recording verify ID` needs no
  secret and no `sallyd`: the whole audit log has to verify and say that the session was recorded,
  then the file is compared with the session's entries. The first frame that is changed, missing or
  out of its place is said. The log has the chain with the last frame of each chat, so of a frame
  that is right in itself and not the log's only the range is said: from after the last frame that
  an entry confirms to the one that the next entry names. The exit code is then 1, also when the
  file is gone, or is no regular file or too long for one of `sallyd`'s; it is 2 when the log or
  the file cannot be read. What is said and is no refusal:
  frames at the end that no entry names, a part of one after them when no entry names or counts it
  (a kill or a power loss leaves both), and that nothing counts the frames. The last line is that
  the recording fits the log, not proven against someone with your account.
  `recording show ID --key FILE` first does the same, and shows nothing of a recording that is not
  right. `recording show --file FILE --key FILE` is for another computer: it compares with no log,
  says so, and shows the frames before the first bad one. Both read the key's file before they ask
  for the passphrase on the terminal, and `sally-keys` opens the session's key. `sallyd` has to say
  that no session is there, before the passphrase is asked and again after it: `sessions.list` lists
  none and its `held` is 0; without a `held` nothing is shown. With `--file` there may be no
  `sallyd`, and without `XDG_RUNTIME_DIR` none is looked for: one that is not found is taken for
  none, also beside a sandbox that runs (THREAT_MODEL section 6). A session whose start `sallyd` is
  still checking, or that begins after the second look, is not noticed. The text is untrusted: all
  of it is escaped, line ends too, and stands on marked rows, as a harness's output does.

## 5. Data flows

### 5.1 Pull a model from Hugging Face
```mermaid
sequenceDiagram
    participant U as user (CLI)
    participant D as sallyd
    participant HF as Hugging Face
    participant LIB as library
    U->>D: models.pull(repo, file, use_token) over control.sock
    D->>D: names checked; one pull at a time (else pull-busy); use_token: HF_TOKEN read from the store now
    D->>D: audit model.pull {repository, file, token: whether it has one}
    D->>HF: GET /api/models/{repo}/revision/main?blobs=true (a token goes to huggingface.co only; a redirect of the list off huggingface.co refused)
    HF-->>D: sha (commit), siblings[] {rfilename, size, lfs.sha256}
    D->>LIB: lfs.sha256 already stored (row + blob passing its checks)? answer it, no request
    D->>LIB: ext allowlist and name check; free disk ≥ rest + ceil(size/20) + reserve
    LIB-->>D: downloads/<sha256>.part (created or resumed; flock-ed, the lock bound to the name)
    D->>HF: GET resolve/{commit}/{file} (Range: bytes=n- when resuming; redirects to *.hf.co carry no token, nor does any later hop)
    D->>LIB: append the body (never past size; room checked again before each write)
    D->>D: verify, without the library lock: length == size → sha256 of every byte == lfs.sha256 → magic → strict header parse → sync
    D->>LIB: promote the verified file (the tail only)
    alt any check fails
        LIB->>LIB: delete the partial (a short one is kept to resume)
        D->>D: audit model.refuse(reason, and a digest on a mismatch or for a bad blob in place)
        D-->>U: error with reason
    else ok
        LIB->>D: the gate: audit model.import (not written: nothing changes, no reply)
        LIB->>LIB: chmod 0444, link → blobs/sha256/<hex> (the linked inode must be the verified one), insert row, unlink the partial
        alt that fails, with model.import written
            D->>D: audit model.refuse(reason, digest)
            D-->>U: error with reason
        else stored
            D-->>U: the stored model's row
        end
    end
```

On the pull path the publisher's SHA-256 is checked before anything else reads the bytes; magic
and the strict parse follow on the matched file. Verification runs on the partial's own
descriptor without the library's lock; only a `Verified` download (made by verify alone) reaches
promote, which runs the tail shared with import under the lock. The tail links by name: a blob
it created that is not the verified inode is removed and refused (`blob_changed`), and the name
is left as found. Disk admission is a check, not a reservation. A pull checks
again before each write, so by itself it passes the reserve by at most the batch in flight. An
import checks once, before its copy, and other programs not at all, so together they can go below
the reserve by more. A pull reads the default branch's list only, and shows no sizes, quants or
fit first (#214). It ends when its client leaves or sends anything more on that connection (it
then gets no reply), or when `sallyd` stops; once the whole file is there, the stop waits for its
check. The partial stays for a resume while this `sallyd` runs; the next start's sweep removes it
(#467). An import of a local file keeps its order
(magic during the copy, parse, then the digest). Bounds (constants in `sally-core::hf` and
`sallyd::hf`): file list 8 MiB and 10 000 files; path 1024 bytes, segments 255; file size 1 byte
to 1 TiB; 3 redirects, 3 rate-limit retries waiting at most 60 s each (5 s without a
delta-seconds Retry-After); lookup 5 s, connect 10 s, TLS 10 s, response head 30 s, one list
exchange 60 s, a file body's next bytes 60 s (the partial is kept), no bound on a whole body.

### 5.2 Agent tool call with approval
```mermaid
sequenceDiagram
    participant H as harness (Z3)
    participant D as sallyd
    participant U as user (UI/CLI)
    participant C as podman exec (Z3)
    H->>D: tools/call shell {cmd:["rm","-rf","build/"]} (blocks)
    D->>D: call number n; action = argv as it will run; tools.shell == approve → audit tool.pending
    D-->>U: approval.requested {id, action (escaped), digest, risk_tags}
    U->>D: approvals.decide(id, approve) over control.sock
    D->>D: id taken once ✓ → audit approval.decide {client} → ticket = the broker's own copy
    D->>D: audit tool.run (the ticket's action and keyed digest)
    D->>C: podman exec … rm -rf build/ (from the ticket)
    C-->>D: exit code, stdout/err (capped)
    D->>D: kill what the call left in its session → audit tool.result {exit, sizes, content_mac}
    D-->>H: tools/call result {exit, killed, stdout, stderr}
```

### 5.3 Egress to a grant host (interception; Task 9a)
```mermaid
sequenceDiagram
    participant P as git / pip / curl (workspace)
    participant S as sally-shim (workspace)
    participant E as egress proxy (sallyd)
    participant X as api.github.com
    P->>S: CONNECT api.github.com:443  (HTTPS_PROXY=127.0.0.1:3128)
    S->>E: new UDS connection, bytes copied
    E->>E: authority → policy: allowed, grant host → route Intercept
    E->>E: audit egress.resolve {host, port}
    E->>E: resolve → filter (no loopback/private/link-local/own/connected-network) → pin IPs
    E->>E: audit egress.allow {host, port, addresses, intercept: true}
    E->>X: TCP to a pinned IP, TLS (rustls, SNI api.github.com, session trust roots)
    E-->>P: 200 Connection Established (only after upstream verification)
    P->>E: TLS (session-CA leaf for api.github.com, ALPN http/1.1)
    P->>E: GET /user (HTTP/1.1)
    E->>E: check head (origin-form, one Host = CONNECT authority, no TRACE, no Upgrade, framing)
    E->>E: drop hop-by-hop, Proxy-*, Accept-Encoding, every client Authorization; rebuild Host
    E->>E: audit egress.request {host, port, method, target, injected: ["secret:NAME"]}
    E->>E: set Authorization from the credentials (after the entry, last)
    E->>X: GET /user (same upstream connection for the next request)
    X-->>E: 200 + body (no Content-Encoding or identity, plain or chunked)
    E->>E: check response head (no Content-Encoding but identity, no 101); redact header lines; cap the body; never follow 3xx
    E-->>P: response, body redacted as it streams (same length)
    E->>E: audit egress.response {host, port, target, status, end, redacted_bytes, redacted} before the body's end goes out
    E->>E: audit egress.close {host, port, address, bytes_up, bytes_down, end, intercept, requests, statuses}
```
An allowed host without a grant is spliced: after `egress.allow {…, intercept: false}`, the
dial and the `200`, the proxy forwards nothing until the client's first bytes are a complete TLS
client hello whose server name equals the `CONNECT` host (RT-NET-13; decision D15: only TLS
passes the proxy in v1, on any port). The name is compared as rustls reads it, case-insensitive
and with one trailing dot dropped, and the bytes go on as sent. Then it copies bytes and never
sees the plaintext. Only the first client hello is read: a second hello after a retry request,
and the HTTP `Host` inside TLS, are not seen. An encrypted client hello whose outer name is the
`CONNECT` host passes, its inner name unseen. Anything else ends the tunnel with an audited
refusal (§7, egress audit events). Plain-HTTP requests are refused 405
`plain-http-unsupported` before policy (Task 8), grant host or not.

### 5.4 Session start and stop
The session registry (`sallyd::session`, Task 12) owns every live session.

**Start**, in this order. A session with a model is first held to the host's memory, once: the
limits of its containers together (the workspace's `runtime.memory`, the harness's 1 GiB, whether
or not the session has started one, and the engine's) are at most 75% of the host's total memory,
not of what is free, and what other live sessions have is not counted. Over it the start is
refused `host-memory`, with nothing made (RT-INF-09).
1. The session id is minted, and what the validation accepted is audited
   (`sallyd::session::accepted`): one `manifest.acknowledged_risk` per acknowledgement in
   effect, then `manifest.warn`. A failed append, or one whose task failed, launches nothing:
   the session's log keeps the entries written before it, with no `sandbox.launch` or
   `sandbox.refuse` after them, and the caller's error names the session and the entry (the
   control log's `session.refuse`, `start-failed`).
2. `launch_workspace` (§3.5): the image, the overlap claims and fd budget reserved,
   `sandbox.launch` audited, the workspace container started. A failed launch is the
   launcher's `sandbox.refuse` only, with no `session.start`, `session.stop` or
   `session.closed`.
3. The container's init is watched for exit.
4. Approvals, tools and the agent server are built in memory.
5. Audit `session.start` (`model: {kind: "none"}`; `{kind: "library", driven: false, sha256,
   context, templates, cpus, memory}`, the digests of the model and of its chat templates and its
   engine's limits, for a session started with a model; and `harness: true, task_bytes,
   task_mac` for one started with a harness).
6. A session without a model binds `agent.sock` (0600) in its harness socket directory and serves
   it (a driven one binds nothing). The session is listed and supervised from here.
7. For a session started with a model of the library: its instance is launched (§3.5) and
   handed to the supervisor; its engine is waited for until it is ready (§4.4); then `agent.sock`
   and `llm.sock` are bound (0600), in this order, then `out.sock` for one started with a harness,
   and handed to the supervisor in one message, so none accepts before all are bound and it has
   taken them. A stop or a shutdown meanwhile
   ends the session for its own reason, and the start with it. An engine that is never ready ends
   the session `start-failed`, with the cause in `infer.unload`; so does a socket that cannot be
   bound.
8. For one started with a harness too: once the supervisor has taken the sockets the start looks
   for a reason to end once more (below) and whether a stop, or a kill by the watchdog (then the
   session may end `start-failed` instead of `relay-lost`), has begun; then the harness is
   launched (§3.5) and handed to the supervisor, and its three output connections are waited for.
   A launch that fails, or a harness without them, ends the session `start-failed`. Once the
   supervisor has the harness and they are taken, its end is the session's (`harness-exit`), not
   the start's.

The caller is answered after the last of these steps its session has, or once the session has
ended or its stop has failed.

A failed `session.start` append binds nothing, writes a best-effort `session.stop`
(`start-failed`: the entry may have reached the log) and stops the workspace. Any failure after it
ends the session with reason `start-failed`. Every `session.start` gets one `session.stop`, never
two; one that the log refuses is an oplog line and gets one more try once the containers are gone
("Stop order", step 8). The best-effort one is not tried again: the refused `session.start`
before it is the oplog line. Every workspace the registry received gets exactly one
`session.closed` once its stop is confirmed, including one whose session never started
(`start-failed`, or what ended its start).

**What ends a start.** A start looks for a reason to end (`session/cause.rs`) before anything is
launched, once the workspace is, and after `session.start`: its client left (`disconnect`),
`sallyd` stops (`shutdown`) or `runtime.timeout` ran out (`timeout`). The earliest one wins.
`runtime.timeout` has one clock, which begins just before the workspace's `podman init`, so the
rest of the start is inside it. A step under way is not cut: what it made is removed before the
start is answered.
- Before the launch, twice (before the id is minted, and after the entries of step 1): nothing is
  launched, and no session is left to end. A session's log that holds the entries of step 1 goes
  no further. The refusal in the control log names it, and the operational log has a line with
  the session and the reason, since at `sallyd`'s stop the create that would refuse is often gone.
- Once the workspace is launched: it is stopped, with no `session.start` and with
  `session.closed`. A `runtime.timeout` that ran out by then is left to the next look, so that
  `session.timeout` is written.
- After `session.start`: nothing is bound, and the supervisor ends the session at once.
- From step 7 on, the session's supervisor: a client that leaves makes it stop, `disconnect`, and
  the start is answered once that stop and the launch under way have both ended.
- Right before the harness's launch the start looks itself too, for what its supervisor has not
  read yet: then no harness is launched, and none is refused. One whose launch is under way is
  refused right before its `podman start` (§3.5). One past that look runs until its launch ends:
  its supervisor then takes it no more, and it is stopped (`harness.exit` says `stopped`). By then
  the session's operations are closed and its sockets are being shut down.

**Stop reasons:**
- `request`: a client asked.
- `timeout`: `runtime.timeout`, counted from the workspace's `podman init`; `session.timeout` is
  audited first, or the kill goes on after 1 s without an answer from the log.
- `crash`: a session task panicked, including a panic anywhere in a tool call, its prepare and
  gate half included, a panic in a tool call's blocking section, in the accept loop of any of the
  session's sockets, in the relay of an engine's streamed reply and in the unpause that a cut
  disk measurement leaves behind (not one in a connection of `net.sock`: #49); the oplog line
  comes first, then `session.crash`. One in the end of `net.sock`'s loop, or in an unpause, that
  comes only once the session's last entries are being written is an oplog line alone.
- `shutdown`: SIGTERM, SIGINT, SIGHUP or SIGQUIT (handlers installed before startup work, so a
  signal during it is handled once `control.sock` is bound); `control.sock` is closed first,
  then every session stops at once. A second signal meanwhile exits non-zero at once, unless a
  thread waits in the kernel where no signal ends it: that one holds the exit.
  A `sallyd` killed outright stops nothing; conmon's `--timeout` backstop (§3.3, #92) ends each
  session container `runtime.timeout` + 689 s after its `podman init`, and the next start's
  orphan sweep removes the workspace, harness and inference containers and probes still left.
  The start's stale-state step removes `sessions/` and `control.sock` in the runtime directory.
- `start-failed`.
- `relay-lost`: the workspace container ended on its own. Its entry is the relay, so whatever
  ended it (the relay killed or failed, a listener lost, the kernel's OOM killer, conmon's
  backstop), the session's relay is gone; no exit status is read, since under `--rm` none can
  be read reliably and one chosen inside the sandbox would prove nothing. The registry checks the
  init's `/proc/<pid>` fd every 250 ms; a lookup through it fails once that process is gone,
  even if its pid is reused. The backstop's grace is one value for every session (689 s, the sum
  `BACKSTOP_GRACE` computes). It outlasts every timed wait `sallyd` adds from the workspace's
  `podman init` to the end of a timeout stop, plus one 120 s podman budget for each container the
  session stops, for every combination of roles and as if one stop followed the other (a relation
  test): the stops run side by side, but podman's own locks can still make one wait for another.
  The stop's wait for its audit entries is one of the timed ones (1 s in all, below).
  Untimed waits are outside it: the launch's own audit appends and `session.start`, the making of a
  recording's file with its three syncs, the wait for operations in flight past the drain that do
  more than wait for an entry of theirs, and a file-system call blocked in a stage walk or
  `statvfs`. A session whose launch tail or stop meets one of them, or podman hanging past the
  budget, may instead end `relay-lost`, by the backstop (fail closed).
- `disconnect`: the control connection that created a session with `lifetime: "connection"`
  ended, or the one that created any session ended before its create was answered (§4.1).
- `model-lost`: the engine of the session's model was lost, by its backend's word (§4.4) or since
  it ended by itself, also between two chats. `infer.unload` names the cause. No engine is
  started again.
- `record-failed`, `record-full`: a chat of a recorded session could not be recorded, or the longest
  answer would no longer fit in its recording (§4.4). When the backend tells of the engine's loss at
  the same moment, the session's reason is `model-lost`, and the chat's `llm.response` still has its
  own. When the engine or the harness only ends at that moment, the recording's reason stands.
- `harness-exit`: the session's harness ended by itself, whatever its `harness.exit` says (§3.5).
  When the engine is lost at the same moment, `model-lost`. One that the watchdog killed does not
  end its session so.

**Stop order** (once a stop returns, nothing from the session has any
further effect):
1. Before anything else, and without a wait: the session's door to new instances and harnesses
   shuts (step 7), a harness that still runs is marked as ended by this stop (§3.5), and the
   session's operations close: a call that reaches the tools from now on is denied
   `session-stopping`. The session is listed `closing`.
2. `session.timeout` or `session.crash`, for those reasons.
3. Every pending prompt is withdrawn (`approval.withdraw`, `session-stop`); no call queues after
   it. A prompt whose decision has not yet settled its call (its entry is still being written)
   is withdrawn by that decision: its `approval.withdraw` (`session-stop`) follows its
   `approval.decide`, its asker is denied `withdrawn` and no ticket is issued; the step waits for
   that decision's entries (and the step 4 signal waits behind them), within the session's limit:
   past it, a decision still waiting for its entry finds the handle closed for its withdraw,
   which is then an oplog line, and issues no ticket all the same. Past it the asker of a prompt
   withdrawn here is denied while its `approval.withdraw` is still on its way to the log: only
   that denial goes ahead of its entry, never an effect. A cancel or a closed connection in that
   window is recorded the same way. A ticket issued before this step still meets step 1's closed
   operations (`session-stopping`, RT-AG-15).
4. The stop signal: a running `shell` is killed (`killed: session-stop`, the kill finished before
   its `tool.result`), an attached command likewise (its `sandbox.exec_result` `killed:
   session-stop`, and its attach answered so), and a write or delete that has not begun aborts
   (`outcome: aborted`). The agent listener and the `llm.sock` server shut down meanwhile; a chat
   under way is cut, with its `llm.response`.
5. At most 5 s (`STOP_DRAIN`) for the operations in flight to end, each with its `tool.result`.
   A session task that panics meanwhile is audited `session.crash`, so `session.crash`
   may precede a `session.stop` of any reason; the reason stays the first one. Then, for a
   session with a harness, that harness's end, `harness.exit` (§3.5), and, for one with an
   inference instance, its engine's end, `infer.unload` (§3.5), with the cause of a loss told by
   then, whatever ended the session. A refused one is an oplog line, and step 7 writes it.
   A recorded session's recording is closed next (§4.4), on what is left of the stop's second
   (below): no frame begins any more, one that is being written is waited for, and the file is
   looked at once more. If that is late or fails, `session.stop` has no `recorded`.
6. The seal, then the one `session.stop {reason, in_flight, recorded?}`. The session's
   audit handle (one per session, shared by its tools, approvals desk and agent server) stops
   admitting writes; writes already in flight get what is left of the same 5 s deadline, and no
   more than is left of the stop's second (below); then `session.stop` is written, and every later
   write of that handle fails. A write still in flight by then either lands before `session.stop`
   or fails, and a failed write has no effect and no reply. A refused write is an oplog line naming
   only the session and the event. `session.stop` has no other writer (the best-effort
   `start-failed` one included).
7. The containers. The stops begin in order, the harness's, the instance's, the workspace's, and
   none waits for another to end. First one try at the harness's entries (`harness.exit` if it is
   still unwritten, then its `sandbox.stop`), then one at the instance's (`infer.unload` likewise,
   then its `sandbox.stop`; a refused one is written by its next attempt), so that their
   `sandbox.stop` come before the workspace's. Then each container has its own rounds of up to 3
   attempts (`stop_role`, `Launcher::stop`), with its own count, pauses and
   `sandbox.stop_failed`: a `podman rm` that fails or hangs holds back only its own container.
   The workspace's rounds wait for the operations still running past the drain, but not for one
   that only waits for an entry of its own (`tool.run`, `tool.read`, `tool.result`,
   `sandbox.exec`, `sandbox.exec_result`, `llm.*`): once that is written it finds the session
   closed and has no effect. The answer to a stop counts it all the same. The others' rounds wait
   for no operation, so none holds the model slot. A stop request ends every pause; one
   that comes during a round has that container's next round start without its pause. A request
   is answered failed only when each container is gone, or a round begun after the request has
   left it, or (the workspace) operations still run: never on one container's result alone, since
   a shutdown takes that answer for the end of the attempts and `sallyd` exits. An entry of the
   harness or the instance that a whole round could not write is given up once its container is
   gone, with an oplog line naming it. Residual risk: a removal of either that hangs still delays the
   answer to the stop, and a shutdown, as a workspace's does (a second signal exits at once, unless
   a thread waits in the kernel where no signal ends it): by the rest of the round it hangs in and
   one more, each three attempts of four `podman rm` of up to 120 s, with podman's other calls
   between them; the model slot stays held meanwhile. Each container gets one full round after the
   request, except a workspace held by operations still running, which may get none (#96).
   A later round, begun after its container's own pause, does not delay the answer: it may still run
   when a shutdown is answered, and the exit cuts it. That exit is non-zero and names the session,
   and the next start's sweep removes what is left; conmon's backstop also ends each container. If
   podman or the disk is stuck for all of them, only conmon's backstop ends them.
   The harness's side and the instance's also end one the supervisor was not handed (§3.5). Step 1
   shut the door: a later launch for the session is refused `no-session`, and so is a harness's
   already under way, before its `podman start` (one that got past that look starts, is waited
   for, and is stopped once its handle is refused and dropped). A round, after the
   supervisor's own handle if it has one, waits at most 30 s for the work on its role, which
   removes its containers and writes its last entry itself; a round that ends before it does
   counts as failed, and the next one starts when the work ends, at the latest after its pause.
   Only when the work has ended with the claim still held (its cleanup gave up) does the stop
   remove the role's probe and container (`sp-probe-h-<id>` and `sp-h-<id>`, `sp-probe-infer-<id>`
   and `sp-infer-<id>`) by name: ids are never reused and the door is
   shut, so no other container has those names. It then writes `sandbox.cleaned`, frees the claim
   (an instance's model with it), and the id is no longer reported unconfirmed.
8. Once all succeeded (each container confirmed gone, the tunnels closed, the session
   released), `Launcher::confirm` checks that nothing of an instance or a harness is left, removes the
   session's socket directory and gives the `Confirmed` token (in rounds as above, with the same
   pauses). A `session.stop` that the log refused in step 6 gets one more try here, through the same
   writer and with the same arguments, and none after it; one that is in the log, or that may be
   there, is not written again. Then `session.closed {reason}`, actor
   `sallyd`, the session's last entry (#94), then the session's secrets leave the
   logs' redactors (`Launcher::close`, which takes the token). Only then does the session
   leave the live set and are the stops answered, so a shutdown asking meanwhile waits for its
   `session.closed`.

So after `session.stop` nothing agent-originated of the session is written: no `tool.*`,
`approval.*` or `rpc.*` entry, whatever its `in_flight`. `sandbox.exec` and
`sandbox.exec_result` are entries of the session's handle too, so they never follow
`session.stop` either. Teardown entries follow it, or stand before one that was written at its
second try: `sandbox.*` (`sandbox.stop` always among them), the watchdog's
(`session.resource_limit`, `session.kill_failed`), an `infer.refuse` that was being written, and
egress closes (#95, `session-stopped` for a tunnel still open). `session.closed` follows them, and
nothing of the session follows it (RT-AUD-03), except a next start's `session.unaudited_stop`
(below) and entries of the session's proxy still outstanding at teardown (TODO(#156)): an append
that still waited or ran when the egress stop's second bound ran out (an oplog line says how many).
`EgressHandle::shutdown` gives the connections 5 s to end by themselves, aborts what is left, then
waits up to 5 s more until that has ended and what was asked for is written, a dropped body's
`egress.response` included (#72); a log slowed by many tunnels at once can take longer. Beside that
second wait, the thread that has the clients of `net.sock` gets 1 s to end (§7, "The thread of
`net.sock`"), and beside both the floor's reader does (§3.5). An egress handle that is only dropped
waits for nothing. Such an entry holds the sandbox's own request text (host, target), redacted with the
session's own forms whenever it lands (the session's egress sink attaches them to each entry and
the writer masks with them; RT-SEC-07), plus counts and secret names. A panic reported after the
seal is an oplog line only.

**One writer for the entries a stop waits for** (`sandbox/ending.rs`). `session.timeout`,
`session.crash`, `approval.withdraw`, `infer.unload`, `harness.exit`, `session.stop`,
`sandbox.stop`, `sandbox.stop_failed` and the watchdog's and the observers' entries come from
several tasks, and each session has one queue for them. An entry is written once those handed over before it have
ended, so the log has them in the order they were asked for. `session.stop` goes the same way, so
the seal never refuses one that was handed over before it. An entry handed over is tried also
when its asker is gone; one of the watchdog's, the observer's or the launcher's that the log
refuses then is an oplog line. `session.closed`, and the release of the secrets of a launch
nobody received, wait for what the queue was handed by then. A watchdog or an observer is told
to end and not waited for, so one that is just then on its way from a reading to its entry could
hand that over later (TODO(#156)). The queue is in memory: a `sallyd` that is ended by force
drops the entries still in it.

**A log that hangs** (`sandbox/limit.rs`) keeps no container. Everything a stop waits for before it
tells a container to end, or tries again, draws on one second for each session, which the
watchdog's kill and the supervisor's stop share and which is never filled up again: the entries
above, the locks held across them and the seal's wait for writes in flight. Beside it, such a log can
lengthen one more wait of a stop before a container is told to end, the drain of step 5, at most 5 s;
and, once the workspace's container is gone, the two waits for the session's proxy, at most 5 s each
(above), and then, with no bound, the wait for a call that still waits for its own entry, before the
session's folders are released. An audit entry of anything else, a tool
call, a connection, an approval, a launch, still holds its effect back for as long as it takes. So does
`session.closed`, which waits for every late entry, and with it the release of the secrets and the
answer to the stop. After 900 ms the stop goes on. The oplog has one line for it, and the last
100 ms are for a note, `$XDG_RUNTIME_DIR/sallyport/unaudited/<session id>` (0600, JSON `{session,
event, reason, at}`: the first entry not waited for, why the session ended and when). A note that
cannot be made holds nothing back and is an oplog line. The free-space floor leaves the same note
when it has frozen or killed a session (§3.5), since its entry comes after the act; it goes once
that entry is written. The entries are written once the log
answers, in their order, and say that they are late ("Audit entry", below); the note goes with the
last of them and stays if one was refused. A `sallyd` that starts and finds a note writes
`session.unaudited_stop {event, reason, at}` in that session's name before its orphan sweep, then
removes the note. It means that the stop, or the floor's act, did not wait for its entries and
that `sallyd` ended before it knew they were written: the first may be in the log all the same. It
is no `session.closed`: it comes before the sweep, so it does not say that the containers are gone.
It can also follow that session's `session.closed`, when the log refused a late entry and took that
one: the note is of the refused entry. That holds for a late `session.stop` that was refused and
then written at its second try too: its note stays, and the next start names it although it is in
the log. A crash between that append and the removal writes it twice. A start whose append is
refused, or that finds something there that is not a note, is refused and names the file.

A session with no `session.closed` is one whose teardown did not complete, or whose
`session.closed` append was refused; the oplog names the latter (an error line naming only the
session and the event), and the stop still answers stopped, since the session is already
removed and released. A closing session has none until its stop succeeds, nor
does a shutdown that cannot confirm its container gone. A stop that failed only after the
container was removed (the `sandbox.stop` append, the scratch removal) also has none until a
retry succeeds. After the round that confirms the container gone, whichever it is, neither the
listing nor a stop's answer names it; the oplog's lines and the error of a shutdown still say "not
confirmed gone" (TODO(#157)).

A file operation already inside its blocking call is never cut. What it can still do is bounded
in data, not in time: a write writes its own content (at most one agent frame, 256 KiB) and never
copies an existing file (§4.3); a delete removes one name; how long the call takes is the file
system's. One still running after the drain leaves `in_flight > 0`: the stop answers failed and
the session stays closing until it returns; then the supervisor removes the container by
itself. Its `tool.result` is refused by the seal (an oplog line names it), so `in_flight: n`
counts the `tool.run` entries that have no result. Residual risk: a hung or slow file system
under a mount, or the release of a very large file's blocks, keeps an idle container (listener
closed, shells killed, nothing new can start) until that operation returns; if `sallyd` shuts
down meanwhile, the container outlives it with no watchdog until the next start's sweep
(TODO(#96)). Either way conmon's backstop ends it `runtime.timeout` + 689 s after its
`podman init` (#92): a bound from `init`, not from the stop. A container that cannot be
confirmed gone, whether its session started or not, also leaves the session listed as
closing. A workspace keeps its claims and its disk watchdog until a later stop succeeds; an
instance keeps the model slot. A stop that
cannot confirm its container gone writes one `sandbox.stop_failed` (writers: the supervisor, a
discard, and both loops that stop a container nobody holds: a launch nobody received, a dropped
handle), and only while the strict existence probe answers present or unknown, never absent. One
the audit log refuses is tried again at the stop's next failure until it is written;
`sandbox.stop` is written once per stop, when it is confirmed (RT-AUD-03). The supervisor then
retries by itself, with no request, pausing 2 s, then longer up to 60 s, the last pause
repeating; the loops for containers nobody holds pause the same way. Attempts are never
capped. Their oplog warnings are bounded: a stop's failed attempts, counted over all its
rounds, are logged up to the tenth, then only at each doubling of the count (20, 40, 80 and so
on), each line carrying the count so far; a supervisor round writes its line only with a logged
attempt, and the loops log "container stop failed" under the same rule. While the audit log
refuses `sandbox.stop_failed`, each failed round also logs that the entry is not written, and
the workspace's an existence probe without an answer: at most one of each a round. A started
container always has an owner: a launch result sent but never received, or a handle dropped without a
confirmed stop, is stopped by a launcher task until it is confirmed gone, its claims and slot
held meanwhile (RT-AG-08b). A workspace's handle carries its session's operations: dropped or
stopped, it admits no further one and tells those in flight to end, and the session's folders are
released only once the last has ended, so the broker never writes a folder another session was
given. At shutdown, which stops every session at once, a container not confirmed gone makes
`sallyd` exit non-zero; the shutdown error (from
`Launcher::unconfirmed_containers`) names the sessions, the failed launches and the launches
nobody holds whose containers are not confirmed gone. A launch that failed was never registered
as a session (a harness's or an instance's session was), so nothing lists it but, once a
harness's or an instance's session stops, that session's `waiting_for`. A workspace's free-space
floor, once it runs, goes on until the container is confirmed gone, or until `sallyd` exits when the
cleanup gives up; no stage task watches it.
Its cleanup is
retried in its own task, backed off and capped (ten tries): the launch's claims are released when
the cleanup finishes. After `sandbox.cleanup_abandoned` a workspace launch's claims are held
until `sallyd` exits, and an inference launch's model slot and a harness launch's claim until its
session's stop has removed the container (step 7), so no periodic sweep takes any of them; with
the slot held, every inference launch is refused `model-busy` until then. A stopped session's id
is kept for the roles it still claims, and for no other: a container of a role it does not claim
goes in the periodic sweep. Shutdown does not wait for a workspace launch's cleanup, and for a
harness's or an instance's only as far as its session's stop does (step 7); while one has not confirmed its container gone (retrying or abandoned), `sallyd`
exits non-zero naming it. Directories its cleanup could not remove stay: the next start's
stale-state step removes a workspace launch's socket directory; the rest are recorded and not
swept, and the command that will discard kept stages removes them (THREAT_MODEL.md §6;
TODO(#216)). A failed `session.start` append is followed by a best-effort `session.stop`
(`start-failed`), since the entry may have reached the log.

## 6. Repository structure

```
sallyport/
├── CONTRIBUTING.md                  # the rules every change follows
├── THREAT_MODEL.md
├── SECURITY.md                      # M6
├── README.md
├── Cargo.toml                       # workspace; [workspace.lints] forbid unsafe, clippy pedantic subset
├── rust-toolchain.toml              # pinned stable
├── deny.toml                        # cargo-deny: licenses, advisories, bans
├── Makefile                         # dev, test, redteam, redteam-gpu, images, lint
├── crates/
│   ├── sally-core/                  # manifest, model parsers, audit, secrets, hf, library (no I/O side effects beyond fs)
│   ├── sallyd/                      # daemon: rpc, session, sandbox, llm, hf, tools, approvals, egress
│   ├── sally-cli/                   # `sally`
│   ├── sally-keys/                  # makes and opens the keys for recordings; started by `sally`
│   ├── sally-shim/                  # static musl binary, std only
│   └── sally-proto/                 # shared types + ts-rs export
├── harness/
│   └── python/                      # the reference harness's tests and their settings (make test-harness)
│       └── tests/                   # against a fake model server and a fake tool server
├── images/
│   ├── build.sh  engine.sh  lib.sh  # `make images`: fetch, build and check; writes images.lock
│   ├── card.sh                      # `make images-gpu`: what the graphics card's image adds
│   ├── fetch.sh                     # downloads one pinned file, opens nothing
│   ├── check-containerfile.sh       # what a Containerfile may hold
│   ├── pins  bases                  # every network input by content; the base each image starts from
│   ├── pins-gpu                     # the graphics card's, read by `make images-gpu` alone
│   ├── contract  env                # the images' contract number; the variables they may declare
│   ├── workspace/  harness/         # python:3.12-slim by digest, non-root, sally-shim; the harness's command
│   ├── engine/                      # compiles llama.cpp for the CPU; its flags, key names and types
│   ├── inference/                   # that engine and nothing else; its paths, variables, libraries
│   ├── engine-gpu/                  # compiles the same source with CUDA
│   └── inference-gpu/               # that engine, the loader and the C libraries
├── profiles/                        # embedded in sallyd; derived by scripts/gen_seccomp.py
│   ├── seccomp-workspace.json
│   ├── seccomp-harness.json
│   ├── seccomp-inference.json
│   └── seccomp-inference-gpu.json   # the engine on the graphics card
├── manifests/
│   ├── schema/manifest.v1.schema.json   # generated
│   └── examples/{chat-only,coding-agent,demo,web-research}.yaml
├── app/                             # Tauri v2 + React/TS (M5)
│   ├── src/                         # React
│   └── src-tauri/                   # thin bridge: spawn sallyd sidecar, forward allowlisted RPC
├── tests/
│   ├── redteam/                     # the rt_ tests themselves live in the crates (REDTEAM_SUITE.md, Harness)
│   │   ├── REDTEAM_SUITE.md
│   │   ├── attacks/model_scripts/   # scripted-model turns for the RT-DRV and RT-AG tests
│   │   ├── probe/probe.c            # syscall probe, built into the test image at test time
│   │   └── tls/                     # verify.go, verify.py: clients that check the session CA
│   └── scripts/                     # tests of the shell scripts under scripts/ (make test-scripts)
├── fuzz/fuzz_targets/               # cargo-fuzz targets, one per parser of untrusted bytes (gguf, manifest, egress head, …)
├── scripts/
│   ├── doctor.sh                    # V1–V9 developer preflight (`sally doctor`: host facts, M6: more)
│   └── install.sh                   # M6
├── docs/
│   ├── 00_DECISIONS.md  01_SCOPE.md  ARCHITECTURE.md  MANIFEST_SPEC.md  MILESTONES.md
│   └── reports/M*.md                # one for each milestone, written at its end
└── .github/workflows/
    ├── ci.yml                       # every PR: rust, coverage, deny, fuzz, zizmor, doctor-syntax, redteam (rootless podman on ubuntu-24.04)
    ├── images.yml                   # `make images` and the tests on what it builds; not required
    └── nightly.yml                  # the mutation runs and a loaded repeat that reports only (§8)
```

## 7. Key implementation notes

- **Verified on the dev machine (preflight 2026-11-09, `docs/reports/M0-preflight.md`)**: Podman
  4.9.3 + crun 1.14.1 rootless; the graphics card in a rootless container, then through CDI (it is
  not used now, §3.3); `--network=none` leaves `lo` up and no `resolv.conf`; Unix sockets cross bind mounts in
  both directions under `--userns=keep-id`; `openat2` with `RESOLVE_BENEATH` works on kernel
  6.18 (first verified on 5.15.167); HF exposes the hash at `siblings[].lfs.sha256`. Minimum supported Podman is 4.9.
  Resource limits require cgroup v2, which on WSL2 needs `kernelCommandLine = cgroup_no_v1=all`
  in `.wslconfig` — `sally doctor` must check `podman info` reports `cgroups=v2` and fail loudly
  otherwise, because Podman silently *drops* `--memory`/`--pids-limit` on v1.
- **OCI runtime**: every `podman` call carries `--runtime <sandbox.runtime_path>`, which
  `sally_core::config::check_runtime_binary` has checked (regular executable, owned by the user or
  root, neither it nor its directory writable by group/others). The default is the pinned
  upstream crun (1.30.1 on the dev machine, minimum 1.25.1); doctor V1–V5 and V13 run with it,
  V14 reports its provenance. The distro crun 1.14.1 is never used.
- **Podman invocation**: shell out to the `podman` binary with `tokio::process::Command` and an
  argv built by the pure functions `sallyd::sandbox::{workspace,harness,inference}_argv` (§3.2)
  that are unit-tested by snapshot (RT-SUP-01 also asserts that no builder's argv carries a
  forbidden flag; an unpinned image is refused at validation, RT-MAN-02). No REST API in v1.
- **Unix socket bidirectionality with `--userns=keep-id`**: host UID == container UID, so
  `llama-server` can create `infer.sock` in its container's own tmpfs and `sallyd` can connect to
  it, and a harness can connect to the `agent.sock` that `sallyd` makes in a bind-mounted
  directory. Verify in M1 (V5).
- **Memory estimate** (`sally-core::model::fit`; not calibrated, #411; computed for
  each session with a model of the library, not at an import). What an engine needs to hold a model with a given context, in host memory:
  `file_size + cache + 1 GiB`, with `cache = block_count * cells * head_count_kv * (k + v) * 2
  bytes` (an f16 cache, one sequence or a unified cache) and `cells` the context rounded up to a
  multiple of 256, as the engine pads it. `k` and `v` are each the largest of the head size
  (`embedding_length / head_count`, rounded up), the row the file states
  (`<arch>.attention.key_length`, `.value_length`) and the one it states for sliding-window
  layers (`.key_length_swa`, `.value_length_swa`), charged on every layer. Read besides:
  `general.architecture`, `<arch>.block_count`, `<arch>.embedding_length`,
  `<arch>.attention.head_count` and `.head_count_kv` (`head_count` when missing), and
  `<arch>.context_length`: the context given is the smaller of the manifest's and this one, never
  lowered further to make a model fit. Everything it cannot answer is the refusal `model-unfit`:
  a missing key, a key that is an array (#412) or of another type, a zero, an overflow, an answer
  above the caller's bound, and the 40 architectures whose memory is not this formula's, by name
  (#413). For the graphics card the same estimate is held to a second bound, `[gpu] memory` (§3.1),
  by `EngineSize::on_card`, whose refusal names that setting. An estimate for part of the layers on
  the card is not built.
- **The engine commit** (`sally-core::model::ENGINE_COMMIT`). The tensor type table
  (`model::gguf::types`), the key types (`model::gguf::keys`) and the refused architectures
  (`model::fit`) were read at this llama.cpp commit, and the pinned source of the image build is
  the same one; the build and a test in sally-core compare them. Moving the pin means reading
  each table again first (`docs/dev/PROBE_NOTES.md` has the steps).
- **GGUF strict parser limits** (`sally-core::model::gguf`; detect first: one path component
  without `/` or NUL, extension exactly `gguf`, from the name alone before any open, then the
  magic): magic `GGUF`, version ∈ {2,3} (one layout; a byte-swapped file is a bad version),
  `1 ≤ tensor_count ≤ 65 536` (no tensors is refused), `kv_count ≤ 4 096`, whole header (magic
  through the last tensor info) ≤ 64 MiB. Keys: 1–256 B of ASCII 0x21–0x7E, unique. String len
  ≤ 65 536 B, array len ≤ 4 194 304, arrays of arrays refused, a scalar bool 0 or 1 (bool array
  elements are skipped uninspected). `general.alignment`: u32, power of two, 8 ≤ a ≤ 65 536
  (default 32). Tensor name 1–63 B, UTF-8, no control characters (NUL included), unique.
  `1 ≤ n_dims ≤ 4`, each dim `1 ≤ d ≤ i64::MAX`, element count ≤ `i64::MAX` via `checked_mul`,
  first dim a whole number of blocks, ggml type in the table copied from llama.cpp (removed ids
  refused). Every tensor's `data_start + offset + nbytes ≤ file_len` (checked first), then the
  tensors lie back to back: the first at offset 0, each next at the previous end rounded up to
  the alignment (llama.cpp's layout; it implies aligned and non-overlapping), and the file ends
  where the last tensor ends or at that end rounded up to the alignment (`trailing_bytes`
  otherwise). Padding is accepted whatever it holds, and is not read. Each file-stated length is
  checked against its own limit, then the header cap, then the bytes left in the file, before any
  read or allocation. Parse header + tensor infos only, forward from a reader through one 64 KiB buffer (read-ahead never
  interpreted); never read tensor data. A NUL in any string or string-array element is refused
  (`string_has_nul`), scanned in place and never held: the engine reads strings as C strings.
  After the last metadata entry, and before the tensor infos, each key the engine's loader knows
  must hold a type the loader reads it as for some architecture (`wrong_key_type`; the table in
  `model::gguf::keys`, written for the one engine commit `model::ENGINE_COMMIT` names, as are the
  tensor type table and the memory estimate's), and token scores and token types must each be
  exactly as long as the token list (`token_array_length`). Kept: scalars, UTF-8 strings ≤ 1 KiB
  and, whole, the chat templates (`tokenizer.chat_template` and `tokenizer.chat_template.<name>`, at
  most 16, each a string, UTF-8, no NUL, else refused: the engine turns a scalar into template
  text and drops an array); longer strings and arrays as type and length only.
  `split.count` must be absent or a u16 of 0 or 1: a multi-file model makes the engine open
  sibling files that never passed SI-6, so it is refused. The reader starts at
  the file's first byte, and `file_len` is the length of the object it yields; a parse against
  an advertised length (the §5.1 header preview, whose 4 MiB range is too small for large
  vocabularies, #184) is a preview, not the SI-6 check.
- **Safetensors strict check**: `header_len ≤ 100 MiB` and `8 + header_len ≤ file_len`; header is
  a JSON object; each entry has known `dtype`, `shape` (`checked_mul`), `data_offsets` ascending,
  contiguous, within `file_len - 8 - header_len`; `__metadata__` values are strings.
- **Proxy request parsing** (Task 8): `httparse` over one fixed 8 KiB buffer, ≤ 100 headers, all
  headers ignored (the decision reads the request-target only). Over 8 KiB or 100 headers: 431
  `head-too-large`; no complete head within 10 s: closed without a reply (`head-timeout`); not
  HTTP/1.x: 400 `malformed`; any method but `CONNECT` (absolute-form included): 405
  `plain-http-unsupported`. The authority is `host:port` with the port required; IP literals
  are refused in every spelling (`ip-literal`), userinfo is malformed, and a host of one label
  is malformed (the manifest validator refuses one too). The head is re-parsed only after the
  first read, a read that brought a line end, or a full buffer, at most 128 times (more is
  `head-too-large`), so a client sending a byte at a time costs no more than one sending a line
  at a time. Then policy, the host's own addresses and connected networks (`/proc/net/fib_trie`,
  `if_inet6` and `ipv6_route`, read together; a file over 1 MiB, unreadable or not understood,
  or only one of the two IPv6 files present, refuses every connection as `ip-range-denied`),
  `egress.resolve` (no lookup without it, RT-AUD-04), one lookup (5 s) of the absolute name
  `host.` (no search list), the address filter over every address (any denied address refuses
  the name; an answer of more than 64 addresses is `resolve-failed`, before duplicates are
  dropped), at most 3 pinned addresses tried (10 s each), `200`, for a spliced host the first
  read (a client hello naming the `CONNECT` host, at most 16 KiB within 10 s; below), and a
  tunnel with one 16 KiB buffer per direction and a 300 s idle limit shared by both directions.
- **Address filter classes** (SI-9; `egress::addr`, `egress::hostaddrs`). This is the one full
  list; other documents point here. A resolved address is refused under the first of three
  rules that matches, the `rule` its `egress.deny` records:
  - `reserved-range`: not global unicast. IPv4: `0/8`, `10/8`, `100.64/10` (carrier-grade
    NAT), `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.88.99/24`,
    `192.168/16`, `198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4` (the limited
    broadcast address included). IPv6: everything outside `2000::/3`, and inside it `2001::/23`
    (denied whole on purpose), `2001:db8::/32` and `3fff::/20`. A v4-mapped (`::ffff:0:0/96`),
    NAT64 (`64:ff9b::/96`) or 6to4 (`2002::/16`) address is judged by the IPv4 address it
    carries.
  - `own-address`: an address the host owns.
  - `connected-network`: inside a network the host is directly connected to. IPv4: each
    `fib_trie` route of length 8 to 32, whatever its scope and whether or not it has a gateway,
    except routes that only drop traffic and `THROW` lines (lengths 0 to 7 are default-like and
    ignored). IPv6: each `ipv6_route` route of length 1 or more without the gateway or reject
    flag, and each own address's prefix.

  The host's addresses and networks are also compared with the IPv4 address an IPv6 form
  carries. The tables are read on every connection; an unreadable or unparsed table refuses
  every connection.
- **Proxy resource bounds** (Task 8). At most 64 `getaddrinfo` calls run at once across every
  session; a lookup that finds no free slot is `resolve-failed` at once (never queued), and a
  slot stays taken until its call returns, even after the 5 s timeout. Lookups and audit appends
  share tokio's blocking pool, so stuck lookups take at most 64 of its threads and never delay
  the audit log: the daemon's runtime (`sallyd::daemon::runtime`) has 512 blocking threads, a
  relation its test pins (#47). An audit append that waits for the log holds its thread too, so
  a session's proxy and its recorder each have one place on the pool (`sandbox::audit_place`): a
  queue, first come, first served, that one blocking call works off. The places of 64 live sessions
  and the lookups take less than half of the pool that way (a relation that a test pins;
  RT-AUD-06). `sallyd`'s own few entries about a session (its start and stop, its watchdog, its
  engine) take no place and are not counted. What waits in a place when `sallyd` exits has
  the exit's 1 s at most, and is then lost. For lookups each session also has a share of its own,
  16 = 64 / 4 lookups at once (`sallyd::session::lookup`), so one session naming slow-resolving
  hosts cannot take every slot; both bounds hold, and a slot is held only while a lookup is in
  flight.
  A lookup over either bound is `resolve-failed` at once. Making both numbers configurable: #86.
  Each session's accept loop holds at most `max_connections + 64` accepted connections (the
  extra ones are answered 429); past that it stops accepting until one ends. Admission rate:
  each session's `net.sock` admits at most 20 connections a second on average, 40 back to back
  (`ADMISSION_RATE`, `ADMISSION_BURST`: the same figures as `agent.sock`, by choice; 40 is at
  least the default `max_connections`). The rate is taken after the in-flight slot and before
  anything else, the check of the peer's uid and the 429 included: an accepted connection over it
  is closed at once, unread, with no reply and no entry of its own, and its slot is freed. An
  over-rate connection is closed unread and has no effect; it is counted, not entered one by one:
  one `egress.shed` per second (`SHED_INTERVAL`) while any were closed, and one at the stop for an
  unfinished second. A count whose entry fails to append is kept and goes into the next one (that
  failure also closes the session's egress, as any failed egress append does: see "Egress audit
  events"); at the stop there is no next one, so a failed final entry loses its count, and an
  abort of the accept task before that entry is asked for (past the stop grace, or a dropped
  handle) loses it unwritten, as either loses a connection's `egress.close` (RT-AUD-03's
  residual). Broker-originated connections
  (the fetch connector) never cross `net.sock` and draw nothing from the rate. Descriptors are
  bounded across sessions (#48): `sallyd` raises its soft `NOFILE` to the hard
  limit (at most 2^20), and sessions together may reserve half of it. A session costs
  `2 * (network.max_connections + 64) + 64` (the proxy's two descriptors per connection, plus
  `agent.sock`/`llm.sock` connections and exec pipes); it is reserved with the overlap claims, in
  one step, and a session over the budget is refused `fd-budget` before anything is created.
  The same step first checks the live-session limit (64, `session-limit`; see the orphan sweep
  in §3), which binds long before the descriptor budget does, and then the threads that ended
  sessions left behind (8, `stuck-threads`; below).
  After a refusal reply (every pre-tunnel refusal, the 429 included, and the 502s written
  before a `200`) the proxy closes its sending half and discards client input until its end,
  256 KiB or 1 s in total (`DRAIN_BYTES`, `DRAIN_TIMEOUT`), then closes (#71). The bytes are
  never parsed, stored or audited, and the entry is already written. The connection keeps its
  slot or admission extra meanwhile, so a refused connection ends at most 3 s after its
  decision. `head-timeout` gets no reply and no drain. Past the drain the shim relays the reply
  and discards what the client still sends (#76). Residual: a client still sending more than the
  shim's linger (30 s) after the proxy stopped reading is cut by the shim; its reply was relayed
  before that, and its entry is not lost.
- **The thread of `net.sock`** (`egress/{thread,carry,pair}.rs`; RT-NET-15). What a workspace sends
  can carry open files, and the kernel closes them where the stream is read or closed, for as long
  as that takes. So each session's `net.sock` has a thread of its own, with its own runtime, which
  alone accepts, reads, writes and closes these streams. It decides nothing. It hands each client
  over unread, one at a time. The accept loop, on `sallyd`'s one scheduler thread as before, takes
  the slot, then the rate, then checks the uid of the client's process (another than the user's:
  one `egress.deny` `{reason: "peer-uid", uid}`, closed unread), and only then may the thread read.
  The bytes cross in memory. The pair holds at most 4 KiB from the client and 8 KiB towards it, and
  the thread has bytes of its own only while they cannot go on: at most 2 KiB that it read from the
  client and the pair has no room for, and 4 KiB that it took out and the client did not take. So a
  connection has 12 KiB here while both its sides take what they are offered, and at most 18 KiB
  when neither does. The price is speed, since bytes that cross wait for two threads in turn: one
  connection alone downloads at about 180 MiB/s and uploads at about 120 MiB/s, where one thread
  that did it all made about 1.7 GiB/s (`docs/dev/PROBE_NOTES.md`).
  Each read and write there draws on the budget that tokio gives a task for one turn, as those of
  its own streams do: the thread can refill the pair as fast as the proxy empties it, so a client
  that never stops sending would otherwise keep the proxy's task, and every session with it, for as
  long as it likes. What draws on the same budget in that turn waits too. A time limit around such a
  read is looked at without it: tokio's `timeout` is, and hyper is given a timer for a head that is
  (`intercept_parts.rs`). The idle limits and the stop do draw on it, each beside the read in a
  `select!`, and hold by its order: the stop, and an intercepted tunnel's idle limit, are looked at
  before the bytes; a spliced tunnel fixes no order, so that the bytes do not come first every time.
  A proxy that leaves is told apart from one that ended its sending half, and a client's read that
  failed reaches the proxy as an error, never as an end. The thread has `max_connections + 65`
  places, each taken before an accept and given back once that stream is closed, so clients that
  never read do not pile up; what is left for one once the proxy is done is given up when no byte
  of it gets out for 5 minutes. Broker-originated connections do not cross the thread.
  A stop gives the thread 1 s, beside its wait for the entries; for the last 100 ms of it the thread
  is told to close whatever it has, so that one which only waits for a slow reader ends too. One
  that has not ended by then cannot be ended: it is left behind (an oplog line, and another when it
  ends) and keeps its session's descriptors reserved until then. With 8 left behind, those of
  `infer.sock` and the floor's readers counted with them, every session is refused `stuck-threads`,
  right after the live-session limit is checked; the live ones go on.
- **The thread of `infer.sock`** (`sandbox/infer_thread.rs`; RT-NET-15). An engine can send open files
  with its bytes too, so each inference instance has such a thread, from its start until its container
  is confirmed gone. It alone connects to the engine, with the checks of `sandbox/connect.rs`, and
  reads, writes and closes these streams; the engine's backend asks it for a connection and gets
  the other half of a pair as above. The stream is never on `sallyd`'s one scheduler thread, not
  even when the backend gives a connect up: the thread then closes it. A backend that drops its half
  is done with the engine, so the stream is closed at once and nothing more is delivered. An engine
  that answers and closes before it took the whole request is read to its end all the same: a write
  that fails since it has closed, or reads no more, ends that direction alone, unlike one to a client
  of `net.sock`, and any other failure ends both (`FailedWrite` in `egress/carry.rs`). An engine that
  reads no more and stays silent is waited for until the backend's limits (§4.4). While a
  close waits, the next connect to the same engine waits behind it. Once the engine was ready, a wait
  past the backend's connect limit (5 s) loses it, and its session ends `model-lost`; before that the
  start goes on trying until its own limit (300 s). The instance's stop does not wait for this thread,
  because its limits leave no time for that: from the moment the container is gone the thread is told
  to end and counts as left behind until it has. So does one that nothing holds, for the moment that
  its end takes: a create can then be refused with only 7 really held, the session's descriptors
  stay reserved, and `sallyd`'s line at its exit can count it. With 8
  left behind of any kind, a create with a model is refused `stuck-threads` before anything of the
  session exists (`session.refuse`), and an instance's claim of the model slot, in one step with the
  slot, is refused the same way (`sandbox.refuse`); the detail names the sessions whose threads they
  are. A thread that ends later than 1 s after its container is an oplog line.
- **The line** (`egress/line.rs`; RT-NET-15). `sallyd`'s one scheduler thread reads and parses what
  clients and upstreams send, and a task that wants to run waits behind every task that is ready. A
  bound for each connection would add up over the up to 1024 of a session. So all of a session's
  connections, spliced, intercepted and those of `fetch`, stand in one line to read: one reads at
  most 16 KiB, from its client and its upstream together, then the next in order. A turn is one
  poll of the connection's task and ends with it, also when it read nothing, so one that is silent
  holds nobody up; it gets in line again when it next wants to read. A connection that ends, is cut
  or is stopped leaves the line, or gives back the turn it was called for. Writes do not wait for a
  turn: what they carry was read in one. The next one is called only once the runtime has gone
  round: once no task is ready or 61 have run, and past its timers. Called at once, each turn would
  come ahead of nearly all that other threads have woken, and what the clients of every other
  session's `net.sock` send comes from a thread of that session's own. So however many connections a
  session has, another session's task waits for one turn of it and not for one of each. The price is
  the session's own: while its connections flood, each of them waits for all the others, its
  handshakes and heads included, whose time limits go on meanwhile.
- **Egress audit events** (Task 8). Written at every `audit.level`, each before its effect;
  `egress.response` and `egress.close` are records of what happened, written as below:
  - `egress.resolve` (no decision), right before the one lookup: `{host, port}`; without it
    there is no lookup (RT-AUD-04). An `egress.resolve` followed by neither `egress.allow` nor
    `egress.deny` for its target, or an `egress.allow` followed by no `egress.close`, means a
    stop, a failed append or the latch below ended the request.
  - Once any of a session's egress appends has failed (a panic included), its egress is closed
    for the rest of the session (RT-AUD-04): every later connection is closed at once, unread
    and with no reply, after one best-effort `egress.deny {reason: "audit-failed"}` (none once
    the session has stopped); `egress.resolve`,
    `egress.allow` and an in-tunnel `egress.request` are no longer started, and one already
    being written when the latch set has no effect after it, so nothing more is looked up,
    dialled or forwarded (an open intercepted tunnel ends `error` at its next request; an open
    spliced tunnel runs on to its end; a spliced tunnel whose hello passes after the latch set
    forwards nothing and ends `error`). Not reported beyond the log (#342).
  - `egress.allow` (decision `allow`), before the first dial and the `200`: `{host, port,
    addresses, intercept}` — the addresses that passed the filter, at most 16, in the order they
    are tried; `intercept` is true for a grant host (Task 9a-2).
  - `egress.request` (decision `allow`, intercepted tunnels only), before the head goes
    upstream: `{host, port, method, target, target_bytes, target_cut, injected}`; method and
    target masked once, with the session's own forms and every live session's together, then
    cut and escaped as below (§7 Redaction); `injected` lists `secret:NAME` for each grant set on the request (Task 9a-3;
    never a value). The grant headers are built before this entry and set only after it is
    written; a failed append drops them unsent.
  - `egress.response` (no decision; intercepted tunnels only), one per response whose head is
    forwarded (refusals have their own entry instead): `{host, port, target, target_bytes,
    target_cut, status, end, redacted_bytes, redacted}`; `redacted` lists, in grant order,
    `{secret: "secret:NAME", bytes}` for each secret whose forms covered emitted bytes of the
    header values and body together (a byte two secrets cover counts for both), `[]` when none;
    `redacted_bytes` is the filler bytes in all; `end` is `complete`, the tunnel's end for a cut
    (`limit`, `upstream-closed`, `error`), `too-many-readings` (§7 Redaction) or `dropped`. It is
    appended before the body's end reaches the client (before the head, for a body known empty:
    HEAD, 204, 304); a failed append withholds that end and the tunnel ends `error`. A body dropped
    before its end (client gone, idle, session stop) still gets its entry, from a task, with the
    counts so far; it may land after `egress.close` (#72). Residual: redacted bytes streamed
    mid-body precede the entry (Task 9a-3, superseding the earlier "no redaction count").
  - `egress.deny` (decision `deny`), before the reply: `{reason, target, target_bytes,
    target_cut}` (the request-target masked once, with the session's own forms and every live
    session's together, then cut at 256 bytes and escaped, never a header; §7 Redaction), or
    `{reason, head_bytes}` when no target was parsed, or `{reason: "audit-failed"}` alone, with no
    reply, for a connection closed because the session's egress is closed (RT-AUD-04);
    `filter: "host-addresses-unavailable"` when the host's own addresses could not be read, with
    `cause` from a closed set: a table could not be read (which, and the I/O error kind), was over
    the bound, or has a malformed line (which, and its number); the `fib_trie` has no loopback
    address; only one of the two IPv6 tables exists; or the reader task failed. Never a line's
    content or a path. When the address filter refused, `address` (the first refused address of the
    answer, as resolved) and `rule` (`reserved-range`, `own-address` or `connected-network`).
    The reply to the sandbox carries the reason only.
  - `egress.limit` (decision `deny`): as `egress.deny`, for `too-many-connections` (decided at
    accept: `{reason}` only), `head-too-large`, `head-timeout`, `request-too-large` and
    `response-too-large`.
  - A spliced tunnel's first read (RT-NET-13; `egress::server::splice`, the check in
    `egress::hello`). After the `200` the proxy reads the client's first bytes, starting with
    those sent with the head, at most `MAX_HELLO` (16 KiB) in all and within the session's head
    time limit (10 s) from the `200`; it stops at the first complete client hello. The upstream,
    dialled before the `200`, is neither read nor written until the check passes. A pass (a
    client hello whose server name, as rustls reads it, equals the `CONNECT` host) forwards
    every byte read, as sent, then copies. Anything else is refused after the `200`, with no
    reply bytes, no TLS alert and no drain: `egress.deny` `{reason, host, port, server_name}`
    for `server-name-mismatch` (the name as rustls read it, lower-cased, a plain arg; `null`
    when there is none or it is an IP address), `egress.deny` `{reason, host, port,
    hello_bytes}` for `not-tls` (also a client hello rustls refuses to read, such as one
    without a signature algorithms extension or with a malformed server name, and a stream that
    ended or failed after one byte or more),
    `egress.limit` `{reason, host, port, hello_bytes}` for `hello-too-large` and
    `hello-timeout`; never the hello's bytes or rustls's error text. Then both sides are closed
    and `egress.close` is written (`connected: true`, no bytes counted). A client that ends
    before sending a byte gets no refusal entry (`closed`, or `error` on a failed read), and a
    stop during the read ends it `session-stopped`. A tunnel held open without a hello now ends
    at `hello-timeout` after 10 s instead of at the idle limit.
  - `egress.shed` (decision `deny`): `{reason: "rate", closed, window_ms}`, after the closes it
    counts: `closed` connections over the admission rate were closed unread in the `window_ms`
    milliseconds since the first of them. Written when that window is 1 s old, or at the stop;
    after a failed append, 1 s after that append ended, with the longer window; never while none
    was closed.
  - Inside an intercepted tunnel a refusal carries `{reason, host, port, target, target_bytes,
    target_cut}` (`response-too-large` adds `part: "head" | "body"`) and is written before the
    reply or the cut. Where hyper answers by itself before the proxy sees the head (a head over
    its bound, or garbled), the entry is `{reason, host, port}` (`head-too-large` as
    `egress.limit`, anything else `malformed` as `egress.deny`) and is written after hyper's own
    400/431, whose body is not the reason code (by design: nothing reaches the upstream).
  - `egress.close` (no decision): `{host, port, connected, address (the one used, only when
    connected), bytes_up, bytes_down, end, intercept}`, plus `requests` and `statuses` (`{"2xx":
    n, …}`, non-zero classes only) when `intercept` is true; `end` is `closed`, `idle-timeout`,
    `error`, `session-stopped` or `connect-failed` (with `connected: false`, written before the
    502); `closed` also when the client aborts a request head or body (no refusal entry, no
    reply); `error` also when a refusal's entry could not be written (no reply; 9a-2), unless the
    tunnel was gone before the log's answer had reached it: then `end` is the refusal's, or
    `session-stopped` after a stop. For a spliced tunnel also `refused` (`not-tls`, `server-name-mismatch`) or `limit`
    (`hello-too-large`, `hello-timeout`), after the first read's entry. On
    a session stop, an entry whose append was already running (`egress.request`, a body-cap
    `egress.limit`) may land after `egress.close`; no effect precedes its entry (9a-2,
    TODO(#72)). And for intercepted tunnels also `upstream-tls-failed` (written before the 502, no
    `200`), `client-tls-failed`, `refused`, `limit` or `upstream-closed` (written before the 502
    when no response head had arrived; the request is never replayed). For an intercepted tunnel
    `bytes_up`/`bytes_down` count the client's wire bytes, TLS framing included, so they are not
    comparable with `max_request_bytes`/`max_response_bytes`.
  - Reasons (reply body and `reason`): 403 `host-not-allowed`, `port-not-allowed`,
    `ip-literal`, `ip-range-denied`, `grant-host-unavailable` (a grant host the proxy holds no
    session-CA leaf for: never spliced), `upgrade-refused`; 502 `resolve-failed`,
    `connect-failed`, `upstream-tls-failed`, `upstream-encoded`, `upstream-malformed`,
    `upstream-closed`, `response-too-large`, `upstream-echoed-secret` (a form of a session secret
    in a response header's name or across its `: `; `egress.deny`, nothing forwarded; Task 9a-3);
    405 `plain-http-unsupported`; 413
    `request-too-large`; 405 `method-refused` (`TRACE` inside a tunnel); 421 `host-mismatch`;
    429 `too-many-connections`; 431 `head-too-large`;
    `head-timeout` (no reply); `peer-uid` (`{reason, uid}`, no reply; the thread of `net.sock`,
    above); 400 `malformed`; and, in a spliced tunnel after its `200`, with
    no reply: `not-tls`, `server-name-mismatch`, `hello-too-large`, `hello-timeout`. Replies
    never echo the target; in-tunnel replies carry `Connection: close` and end the tunnel.
- **Broker-originated connections** (#75, `egress::local`). The
  `fetch` tool reaches the network only as a client of its session's proxy: a `Connector`
  (from `EgressHandle::connector`) opens an in-memory stream that the session's accept loop
  serves like an accepted one (an in-flight slot, the same connection set, the same stop
  grace), so admission, policy, resolution, the address filter, pinning, the request rewrite,
  injection, redaction, the caps and every `egress.*` entry are the proxy's own code. Each
  entry of such a connection carries `origin` (`{"tool": "fetch", "call": N}`); entries of
  workspace connections carry none. Inside the tunnel the client trusts the session CA only
  for a host that has a leaf, and the session's upstream trust roots only for any other host,
  never both. A session that grants `fetch` loads its upstream trust roots even without secret
  grants (no CA and no file then); without them its launch is refused. The proxy's
  `egress.close` of a fetch may land after the call's `tool.result`. Production wires it in
  `session::Registry::agent` through `Running::fetch_connector` (#103), with the proxy's own
  `network.max_*_bytes` caps; the launcher keeps the handle and its shutdown.
- **Interception** (Task 9a-2, `egress::server::intercept`, `egress::rewrite`; design
  decisions 2–6). Only grant hosts are intercepted, on every allowed port: a grant host
  reached on 8443, say, gets its credential injected and its responses redacted exactly as on
  443, and an upstream there that does not speak TLS fails `upstream-tls-failed` (from the
  Checkpoint 4 review, #75; pinned by `intercept_inject_tests.rs`). Order:
  `egress.allow`, dial, upstream TLS within `limits.connect` (rustls with the session's trust
  roots, SNI = host, ALPN `http/1.1`, TLS 1.2 and 1.3; failure is `upstream-tls-failed` with
  no retry on another address), `200`, the client's TLS within `limits.head` (the host's
  session-CA leaf, ALPN `http/1.1` only), then HTTP/1.1 through hyper: one upstream connection
  per tunnel, used for one request at a time, never pooled or replayed; an upstream close between
  requests ends the tunnel (`closed`). When the upstream connection ends, a response in flight is
  still delivered whole, then the tunnel closes (`closed`) without waiting for the client; a
  request that arrives after the proxy has read that close is not forwarded and not counted. If its
  head was read by then, or a part of it and it is the tunnel's first, it gets `egress.close
  upstream-closed`, then 502 (from the 9a-2 review); otherwise the tunnel closes with the request
  unread and no reply. A request that the proxy took before it had read the upstream's close, or
  whose entry was being written then, is audited and counted, though it may never be sent: the entry
  comes first. A head that hyper refuses after the upstream ended (too large, garbled, or stalled
  once started) is still audited and ends the tunnel `limit` or `refused`, as it would with the
  upstream up (9a-2).
  - Request head rules, in order: (1) check as received — not `CONNECT`, HTTP/1.1, origin-form
    target only (absolute, authority and `*` forms are 400 `malformed`), exactly one `Host`,
    normalized like a CONNECT target and naming the CONNECT host (port omitted only when the
    CONNECT port is 443), else 421 `host-mismatch` (400 if unparsable); `TRACE` is 405
    `method-refused` (`egress.deny`: it would echo the request, and its credential, back into
    the sandbox); methods match ASCII case-insensitively; any `Upgrade`, `HTTP2-Settings` or
    `Connection: upgrade` is 403 `upgrade-refused`; `Transfer-Encoding` absent or one field that
    is case-insensitively `chunked`, never beside `Content-Length`, which is at most one decimal
    value; `Expect` absent or `100-continue`; (2) drop `Connection` and every header it names,
    `Keep-Alive`, every `Proxy-*`, `TE`, `Trailer`, `Expect`, `Accept-Encoding`, `Range`,
    `If-Range`, `Request-Range` (so an echoed secret cannot be fetched in pieces: decision 4),
    `A-IM` (a delta encoding, RFC 3229, asks for the same encodings and ranges),
    the client's framing headers and every client copy of each grant header of the host; (3)
    rebuild `Host` from the CONNECT authority; (4) once `egress.request` is written, set each of
    the host's grant headers (built before the entry), last (Task 9a-3). hyper's client sets
    the upstream framing itself; the proxy adds no `Via`, `Forwarded` or `X-Forwarded-*`. hyper's
    server resolves two framings before the proxy sees a head: with `Transfer-Encoding` and
    `Content-Length` it discards `Content-Length` and reads chunked; equal duplicate
    `Content-Length` values merge; unequal or malformed ones it answers 400 itself (such
    a request counts as chunked for the cap).
  - Response rules: `101`, any `Upgrade`, a `Content-Encoding` other than exactly one
    `identity` in any case (a body the redaction cannot read is never forwarded; decision 1 as
    the maintainer relaxed it; an `identity` header is forwarded unchanged), a `226 IM Used` or
    any `IM` header (a delta encoding names its encoding there, not in `Content-Encoding`), or a
    `Transfer-Encoding` other than absent or one `chunked` is 502
    `upstream-encoded` and the body is never forwarded; an unparsable head, a
    `Transfer-Encoding` beside a `Content-Length`, or a `Content-Length` other than one decimal
    value (two lines, or a list such as `6, 6`, which hyper's client accepts when the values agree)
    is 502 `upstream-malformed`, body never forwarded (from the 9a-2 review). From 1.13 on, hyper's
    client drops the `Content-Length` of a head that also has `Transfer-Encoding`. So the proxy
    also reads each final response head itself, from the bytes it hands hyper, with the same
    parser and bound, only to see whether both names are in it (`egress::response_head`). A
    response for which it has no complete head is refused the same way. `Connection` and what it names, `Keep-Alive`, `Proxy-*`, `TE`,
    `Trailer`, `Transfer-Encoding` and `Upgrade` are dropped. Redirects are returned, never
    followed. Trailers are never forwarded in either direction. The client gets hyper's canonical
    reason phrase, never the upstream's.
  - Credentials and redaction (Tasks 9a-3 and 9b, `egress::inject`, `egress::redact`;
    maintainer decisions 1–7). At launch, a session with grants reads
    the grants' values through the starter's `SecretSource` (production: `StoreFile`, the 0600
    store file `sally secrets` writes, read when each session starts, without the writers'
    lock; `secret-missing` stays the launcher's check behind validation; every other value is
    dropped, wiped, before `prepare` returns): a missing one refuses the
    launch (`secret-missing`), an unreadable store too (`secret-store`), a grant that cannot be
    injected or redacted as well (`secret-grant`), and a session whose forms hold every filler
    candidate (`secret-filler`). A format holds exactly one placeholder: `{value}` takes the
    secret, `{basic}` takes RFC 7617's padded standard base64 of `basic_user:secret`
    (`sally-core::audit::basic_credential`); the pairing of placeholder and `basic_user` is
    checked again here, behind the validator. `Credentials` holds each grant's rendered header
    value as a `Secret` and the redaction of every form of every session secret (those §7
    Redaction lists, as the audit redactor, plus each rendered value and, for `{basic}`, the blob
    padded and unpadded); it has one constructor and
    `Interception::new` refuses leaves and credentials naming different hosts. Each request builds
    a sensitive `HeaderValue`; everything drops with the session's proxy. Every response on every
    grant host is redacted with every secret of the session: each header is scanned as the
    line hyper writes (`name: value`); a covered byte in the name or the `: ` refuses it
    (`upstream-echoed-secret`), otherwise the value is redacted in place. The body passes through
    the redactor outside the cap: every byte any occurrence covers (found in the original bytes)
    becomes the session's filler, the first of `* # ~ ^ | ! $ @` no form holds (a session where
    every one occurs is refused `secret-filler`), so lengths and framing never change and no form
    survives (decisions 2 and 7, the last read literally). The forms are sally-core's
    `SessionForms`, built once and read in place. A form in a header name or its `: ` is
    also looked for in any ASCII case, a capital written as an escape included. The redactor
    holds back the last `longest − 1` bytes until more arrive or the response completes
    (decision 3), where `longest` is the most bytes a form takes: six times the longest value
    (`\u00XX` for each byte), or a rendered value or blob if that is longer. A streamed response
    lags by that much: 239 bytes for a value of 40, 48 KiB for the largest the store takes. A cut
    or failed response drops them, wiped. Spliced hosts are never scanned (they never
    get a secret).
  - Limits: 100 headers either way. Head size, exact: a request head (request line and blank
    line included) passes iff it is at most 7168 bytes (7 KiB) and is refused from 7169 (431,
    `egress.limit head-too-large`); a response head passes iff at most 61440 bytes (60 KiB) and
    is refused from 61441 (502, `response-too-large`, `part: "head"`). The cut is hyper's
    `max_header_size`, which hyper (1.13) checks on a partial head and on a complete one, so it
    holds wherever reads end. Its `max_buf_size` of 8 KiB / 64 KiB is the backstop: with the
    proxy handing hyper at most 1 KiB (client side) / 4 KiB (upstream side) per read, no head
    over 8 KiB / 64 KiB could pass even a hyper that checked only partial heads. So the in-tunnel
    request head limit is 1 KiB below the CONNECT head limit (8192, Task 8). (Task 9a-2
    part 2; `request_heads_pass_up_to_7168_bytes_and_are_refused_from_7169` and
    `response_heads_pass_up_to_61440_bytes_and_are_refused_from_61441`, whole and split
    deliveries.)
    Body caps are `network.max_request_bytes`/`max_response_bytes`, payload bytes per message
    after chunk decoding (at the cap passes): a declared request length over the cap is 413 with
    nothing sent upstream, a chunked one crossing it is audited (`egress.limit
    request-too-large`, once), then aborted (413 if no response head was forwarded); a declared
    response length (as hyper decoded it; none for HEAD, 204, 304) over the cap is 502, a
    streamed one crossing it is audited, then cut without a final chunk. The response cap counts
    upstream bytes before redaction. hyper's head timer is `limits.head` (10 s) for
    every wait for a head, so an intercepted tunnel's keep-alive idle is 10 s (accepted for v1;
    revisit in #64): it ends `idle-timeout` with no entry when no plaintext byte arrived since
    the handshake or the last response, and `egress.limit head-timeout` (end `limit`) when a
    head had started. That timer is looked at outside the budget of the task that reads, so a
    client that never stops sending does not outlast it. The 300 s idle limit applies only within
    an exchange (request body, response wait, response body). An end the tunnel had already (a
    refusal, a cap, a broken body) stays its end when the limit comes due.
- **Session CA** (Task 9a-1, `egress::ca`). Made at launch for a session in proxy
  mode with at least one secret grant (`ca::wanted`, the same condition that sets the CA
  variables in the workspace argv). ECDSA P-256; `basicConstraints` CA:true, pathlen 0;
  `keyUsage` keyCertSign only; EKU serverAuth; critical `nameConstraints` permitting `dNSName` =
  each grant host and excluding `dNSName` `.<host>` (its subdomains; left out where another grant
  host lies beneath it, e.g. `github.com` beside `api.github.com`), `0.0.0.0/0` and `::/0`.
  Validity: from launch time, rounded down to the second, less 60 s, to that second +
  `runtime.timeout` + 5 min. The 60 s keep the certificates valid when the host's wall clock is set
  back shortly after launch; after a larger step a client refuses them until the clock has caught
  up, and no request and no credential is sent. A clock less than 60 s past the epoch refuses the
  launch (`session-ca`). One leaf per grant host is minted at launch (one SAN, EKU serverAuth,
  digitalSignature, not a CA, its own P-256 key, the CA's validity); then the CA key is dropped,
  so no later leaf can be signed.
  Leaf keys stay in `sallyd` memory as `Secret` for the life of the session's proxy. Before the
  container is created, `session-ca.pem` (the CA) and `ca-bundle.pem` (the session's trust roots
  re-encoded, then the CA) are written into the workspace socket directory, mounted read-only at
  `/run/sallyport`: new files only (`O_EXCL`, `O_NOFOLLOW`, close-on-exec), mode 0444. The
  harness directory never gets them. Pathlen 0 binds OpenSSL, GnuTLS and Go clients;
  rustls-webpki ignores a trust anchor's path length (name constraints still bind it;
  `docs/dev/PROBE_NOTES.md`, RT-SEC-10).
- **Upstream trust roots** (Task 9a-1, `egress::roots`). Read per session at launch
  from the first file that exists of `/etc/ssl/certs/ca-certificates.crt`,
  `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/cert.pem`,
  `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`; `SSL_CERT_FILE`/`SSL_CERT_DIR` are not
  honoured. The file is opened non-blocking and must be a regular file (after symlinks), owned by
  root, not group- or other-writable, and at most 4 MiB; a file that exists but fails a check is
  an error, never skipped. Certificates the verifier cannot use are skipped and counted; none
  usable is an error. Any error refuses the launch (`sandbox.refuse` reason `trust-roots`; a CA or
  file failure is `session-ca`; the credentials, read first, refuse with `secret-missing`,
  `secret-store`, `secret-grant` or `secret-filler`: Task 9a-3). One load feeds the upstream verifier and `ca-bundle.pem`. The
  file list and owner are constructor arguments of the egress starter (Task 8 decision 10);
  production passes these. Doctor V17 applies the same checks. The file checks through a
  session launch: RT-SEC-16 (`rt_sec_16_a_tampered_trust_roots_file_refuses_the_launch`).
  The workspace's `sandbox.launch` entry records the roots at every `audit.level` as
  `trust_roots: {path, anchors, skipped}`: the file read (as listed above, symlinks not
  resolved), the anchors the verifier holds and the `CERTIFICATE` sections it could not use
  (sections of other kinds are passed over and not counted). Any session that loads roots has it
  (in proxy mode, one with secret grants or one that grants `fetch`); a session that loads none
  has no `trust_roots`, and neither have the entries of its harness and its engine.
- **Contents in the log** (#505). An entry never holds a file's bytes, a fetch's body, a command's
  output, a model's text, an agent's note or a harness's task. It gives the size and `content_mac`
  (`note_mac` for the note, `task_mac` for the task): HMAC-SHA-256 of the whole content under a key
  of the session's own. An MCP call's arguments have the same value, but their text is in the entry
  too, in the action text: masked, and cut with it. So entries of one session can be compared (the
  bytes read in one call are the bytes sent in another), and from these fields nobody with the log
  can test a guess of a content that is known but for a short secret, which a plain hash allows
  (RT-SEC-07). A file on disk cannot be checked against the log either. The key is 32 bytes from
  getrandom(2), drawn beside the one of `action_mac` and apart from it (no key: no session), held
  by the session's recorder and its clones and freed with them. The recorders of no session have no
  key and leave the field out; there is never a plain hash in its place. What stays plain is the
  manifest's and the script's hash (`rpc.request`, `session.start`), which a user compares by hand,
  and the hash in the tail of a cut text and of a fitted entry's arguments: it is over the whole
  masked text, the part that is not shown included. Entries written before the key existed have
  `sha256`, `content_sha256` and `note_sha256`.
- **RPC and LLM audit events** (Task 7). All are written at every `audit.level` except
  `llm.response`, which is detail (`Detail::Full`, dropped at `actions`). Each is appended off the
  runtime before the reply it covers; a failed append means no dispatch, no reply, and the
  connection closes. Bodies and model output are never logged, only counts and keyed values;
  strings the peer chose (method, path, field, id) are escaped and cut at 64 bytes (`…(+N)`).
  - `rpc.request` (actor `harness`, decision `allow`): `{method, id, lifecycle}` (`2026` or
    `legacy`); `tools/call` adds `{tool, argument_count, argument_keys, arguments_bytes}` (at
    most 8 keys, each escaped and cut). Argument values are never recorded by the rpc layer: the
    tool handler's own entry carries each tool's fields of §4.3 before the effect (#62). The
    entry is bounded so the writer never truncates it, with 512 bytes to spare because
    redaction can lengthen a string (`[REDACTED:NAME]`). A peer that already knew a stored
    secret value could repeat it in the id, tool name and keys until redaction pushes the entry
    past the cap; the writer then cuts those declared texts lower to fit, and the daemon's own
    args stay (`fitted` carries the whole args' size and hash; the handler's entry names the
    tool, #62). A tool's entry with no completion
    entry before the session's stop entry means the call was interrupted by teardown.
  - `rpc.deny` (decision `deny`): `{reason, method?, id?}`; on `control.sock` also `{socket:
    "control"}`; a failed peer check is `{reason: "peer-uid", uid}`. Reasons: `parse-error`,
    `too-deep`, `batch`, `not-object`, `bad-version`, `bad-id`, `bad-method`, `bad-params`,
    `bad-shape`, `frame-too-large`, `unexpected-response`, `method-not-found`,
    `wrong-lifecycle`, `missing-protocol-version`, `bad-meta`, `unsupported-protocol-version`,
    `second-initialize`, `duplicate-id`, `too-many-in-flight`, `peer-uid`; on `control.sock`
    also `invalid-params`.
  - `rpc.request` on `control.sock` (actor `user`, no decision): `{socket: "control", method,
    client: {uid, pid}}`, before the request's effect; `sessions.create` adds `manifest_bytes`
    and `manifest_sha256` (never the text), with a script `script_bytes` and `script_sha256`,
    with a model of the library `digest` and `templates`, and `harness: true` and `task_bytes` when
    one is asked for (there is no session yet whose key could name the task); `sessions.stop`,
    `sessions.changes` and `sessions.drive` add `id`.
  - `drive.turn` (actor `driver`, decision `allow`, in the session's log): `{turn, kind, calls}`
    and for a message `content_bytes`, `content_mac`; written before the turn's first call.
  - `manifest.refuse` (actor `sallyd`, decision `refuse`): `{error}`, the validator's errors,
    escaped, at most 1024 characters; nothing is launched.
  - `manifest.acknowledged_risk` (actor `sallyd`, decision `allow`, in the session's log):
    `{risk}`, one per acknowledgement in effect, in the validator's order; then `manifest.warn`
    (actor `sallyd`, no decision): `{count, warnings: [{code, path}]}`, at most 32 listed and
    never a message, only when the validation gave a warning. Both are written before
    `sandbox.launch`.
  - `session.refuse` (actor `sallyd`, decision `refuse`): `{method, id?, reason, detail?,
    error?, cause?, client}`; reasons `unknown-session`, `listing-failed`, `shutting-down`,
    `host-memory`, `stuck-threads`, `start-failed`, `launch-lost`, `stop-failed`, and of a create
    `secret-store`, `script-invalid`, `scripted-not-driven`, `model-ref`, `no-default-image`,
    `gpu-unsupported`, `gpu-model`, those of a recording (§4.1), or what refused its launch (§3.5).
    A `start-failed`
    carries `id` when the start had minted one, but for a start whose paths could not be made or whose own task was
    lost; and `cause: disconnect` when the client left before anything was launched. A `launch-lost` (a
    launch task that was lost) carries `id`.
  - `rpc.cancel` (actor `harness`): `{id}`, only for a cancel that matches an in-flight call,
    before its reply is suppressed.
  - `llm.request` (actor `harness`, decision `allow`): `{path}` for `/v1/models`; for a chat
    `{path, stream, messages, bytes, content_mac, max_tokens}` (the bound the backend was given). A
    chat of `sessions.chat` has actor `driver`, `method` in place of `path`, and, as its
    `llm.deny` and `llm.response` too, `driven: true` and `client`, with no `status` (§4.1).
  - `llm.deny` (decision `deny`): `{reason, status, method?, path?, field?, field_withheld?}`
    (`status` null when the connection closes unanswered; `field_withheld`, the path's length in
    bytes, stands in place of a `field` over 64 KiB). Reasons: 400 `malformed`, `http-version`,
    `transfer-encoding`, `content-length`, `unexpected-body`, `unknown-field`, `bad-value`,
    `missing-field`, `too-many`, `too-deep`, `non-text-part`, `n-must-be-1`, `token-limit`,
    `no-stream`, `body-too-large` (a schema, named by `field`), `body-error`; 404 `not-found`; 408
    `body-timeout`; 411 `length-required`; 413 `body-too-large`; 431 `head-too-large`; no reply:
    `head-timeout`, `incomplete-head`, `http-error`, `head-mismatch`, `audit-failed` (an
    earlier entry of the request could not be written), `peer-uid` (`{reason, uid}`).
  - `llm.response` (detail): `{status, bytes, content_mac}` before a whole reply; `{status, stream:
    true, events, bytes, content_mac, cut, peer_gone}` after a stream ends (a peer that is gone
    ends it at once), with `reason` when it was cut; `{status: null, peer_gone: true}` when the peer
    was gone before anything was sent; `{status, reason}` before a backend failure is
    answered: 503 `model-busy-wait`, or 502 with `engine-error` (and its `engine_status`),
    `bad-tool-call`, `model-lost`, `request-not-written` (a chat passed the check and could not be
    written for the engine) or `backend-error`. `status` is that of the reply prepared, which a
    peer that leaves at that moment may not get. Each of these has `reasoning_bytes` when
    `reasoning_content` was left out of the reply: its bytes, never its text, in the events
    read so far, or in a whole reply that was read to its end, also when one of them was then
    refused (`bad-tool-call`). So a reply that was not streamed and was cut has none, whatever the
    engine had sent. A `reasoning_content` that is no string is a malformed reply. A chat under way
    when the server stops is cut: `reason: session-stop`, with `status: null` when nothing was sent,
    else `cut: true`. When the
    server stops since the engine is lost, the reason is `model-lost`, and a chat that was sent
    nothing gets its 502. A chat's answer that was ready before the stop is still sent. All this ends
    within the 2 s that the server's shutdown waits; a chat still there is aborted (one whose
    entry takes longer to write, or whose client does not read). A request cut before its
    `llm.request` leaves no entry. A chat of a recorded session has `recorded: {request, answer?,
    chain}` too, the numbers of its frames and the chain with the last of them, when a frame of it
    was written; one that could not be recorded has the reason `record-failed` or `record-full`.
  - `session.start` has `recording: {kind: "none"}`, or `{kind: "conversation",
    locked_key_sha256, configured_key_sha256}`: the SHA-256 of the locked key in the file, where
    the chain begins, and that of the owner's key as `sallyd` read it for this create.
    `session.stop` has `recorded: {frames, chain}` when the recording was closed whole and in
    time.
- **Approval rendering** (`approvals::render`; Task 10): the broker builds
  the text from the action itself. Printable ASCII is shown as is except `\` (`\\`); every other
  ASCII byte is `\xNN` and every other character `\u{…}`, so controls, ESC/CSI/OSC, bidi and
  zero-width marks, combining marks and homoglyphs are all visible. Nothing is stripped or
  normalized: what is shown is what runs (readable non-ASCII is M5, #67). argv elements and paths
  are quoted (`"` escaped). In each value the request chose (never in the broker's own words), a
  run of one unit (a character, or a byte that is not UTF-8) longer than 16 is shown once,
  escaped, followed by `\{N}`, N the run's length: padding of one character takes a few bytes
  and pushes nothing off the screen (RT-AG-04). The run is marked before the cut, so the cut,
  the wire cap of the full text and the tail's size and hash are of the marked text. The action
  is cut at 2 000 chars, never inside an escape or a marked run, with an explicit
  `… (+N bytes, sha256 …)` tail, and travels whole (`full`) for a reveal; a client must not take
  "approve" on a cut prompt before showing the whole text. Paths are shown as *host realpath*
  **and** guest path; payloads (write content, fetch body, MCP arguments) also by size and
  sha256, a hash that only the prompt shows: an entry's action text gives the size without it. A
  fetch names the credentials the proxy will add (`secret:NAME`, names only), before its URL, or
  says it carries none; they are part of the digest, and the run sends nothing if the host's
  grants no longer name exactly those (`tool.result` `failed`, code `credentials-changed`). Only a
  fetch names credentials: it is the one action whose single host is known at the prompt and sent
  through the proxy that adds them. A shell command's connections, if any, reach the proxy on
  their own, to hosts the prompt cannot know, and each is decided and logged there (its
  `egress.request` names the grant used). An MCP call is relayed to a declared server, which the
  validator gives no secret-like env (`secret-like-env`). Model text (a reason) is a separate
  one-line field: quoted, escaped only up to its 500-char cut (the tail names the raw bytes left
  and their hash), labelled untrusted; it is never part of the action. A prompt goes to a client
  as fields (`call`, `action`, `note`, `risk_tags`, `full`), never as text laid out by the
  broker; an older CLI that expects the laid-out text cannot read a prompt, answers none, and its
  prompts time out, which denies them. `sally approve` lays a prompt out itself
  (`approve::layout`): its own lines start at the left edge, and every row of request text (the
  note, then the action, then a cut action's full text) is printed behind a gutter (`  | `),
  wrapped by the CLI to the terminal's width (one column to spare), never inside an escape or a
  marked run, so no row of request text starts where a broker line does. A prompt taller than the
  screen is shown in pages, a cut action's full text in the cut action's place; each page names
  the approval, the prompt's rows it holds, of how many, and the row the action starts at. Below a
  page, an empty or blank line goes on, `deny` and `deny-all` answer, and anything else, `approve`
  too, shows the page again; typed-ahead input is discarded before each one. Only after the last
  page is `approve` offered.
  Every screen is drawn whole with its question while the terminal's echo and its signal keys are
  off (`Tty::draw`); then the input is discarded until none has come for 100 ms, both are put back as
  they were, and only after that is the answer read. The wait is for a paste: the kernel holds only
  its first part, and the rest comes once that is discarded. While it lasts line mode is off too,
  since in line mode the terminal tells of input only once a line has ended. Input that goes on for
  5 s is an error like the ones below; a key held down is usually such input too, once it repeats.
  (What a paste can still do: THREAT_MODEL section 6.) So nothing typed
  meanwhile shows among the rows, and a Ctrl-C or Ctrl-Z typed then is thrown away; both work again
  at the question. Where echo cannot be turned off nothing is drawn, and where that, the write or the way back fails nothing is read: the prompt is
  denied. The question of a launch is drawn with its block in the same way, and such a failure
  refuses the launch.
  The terminal's size is read again after every line typed: when it changed since the screen was
  printed, only a deny is taken, and the prompt starts again at its first page. A screen the
  terminal does not take denies the prompt. After the last page, and above every question asked
  again, the CLI prints the approval line, the first and the last rows of the whole action that
  fit, how many rows it left out between them, the risk and the digest again, so both ends of the
  action are in the last screen before the question. A prompt can only be denied when the action
  does not fit and fewer than 4 rows of either end do, when the terminal's size is not known or is
  under 40 columns (laid out at 80x24 then, with a line saying why), or when a field fails the
  CLI's clean-check (shown escaped). `sally approvals`, which asks nothing, prints a prompt whole,
  on a terminal with that block after one that is taller than the screen. The audit's action text
  is not marked: it keeps every run whole and is cut at its own bound.
- **Approval events** (Task 10; each before the effect, the prompt or the reply it covers; a
  failed append runs nothing and answers nothing). Action fields are `{call, tool, action
  (≤ 1 024 chars), action_mac}`, and for a write, a fetch and an MCP call `content_mac`, the value
  of the bytes written, sent or passed as arguments. The approval binds a SHA-256 over the
  session, the call number and every byte that runs; `action_mac` is that digest under the
  session's key (HMAC-SHA-256), and is the prompt's `digest`. The key is 32 bytes from
  getrandom(2), drawn before anything of the session is made (no key: no session), held only by
  the session's approvals and freed with them. So the prompt and the entries of one call can be
  compared with each other, while `action_mac` confirms no guess of what the action held
  (RT-SEC-07). Entries written before the key existed have the plain digest, `action_sha256`:
  - `tool.pending` (harness, `pending`): action fields, `id`, `risk_tags` (the prompt's tags,
    `[]` when untagged), `note_bytes`/`note_mac` (never the note; a fetch has no note: the
    credentials it carries are in its action).
  - `approval.decide` (user, `approve|deny|deny_all_session`): action fields, `id`,
    `risk_tags` (that prompt's own tags), `client {uid, pid}`, `via` (the id whose
    `deny_all_session` took it); a `refuse` carries no tags; `refuse` with `reason:
    unknown-id` for an id that is not waiting (written by `control.sock` itself, with no session,
    when no live session holds it), `digest-mismatch` or `full-text-not-shown` for an approve
    that does not match the prompt shown (the prompt stays pending).
  - `approval.expire` (sallyd, `deny`): `{id, call, reason: timeout}`.
  - `approval.withdraw` (harness for a cancel, sallyd for a closed connection or the session's
    stop; `deny`): `{id, call, reason}` with `reason` `cancel`, `closed` or `session-stop`; `id`
    is null when the cancel or close came before the call reached the queue (it is kept until
    the call ends, so that call is never shown). A withdraw that reaches a prompt a decision has
    taken, while its `approval.decide` is written, is written right after it, and the asker is
    denied `withdrawn` whatever the decision (no ticket); an approve whose call was withdrawn
    while it was recorded is answered `withdrawn`: the call was denied; once the decision has
    settled the call, in the lock section just before it answers, nothing is kept for the call
    and a later withdraw writes nothing, even one that lands before the answer is delivered (a
    cancel never drops a running call). The session's stop withdraws every pending prompt, and every
    decision in flight as above, before its `session.stop`, and from then on no call queues
    (`approval.deny session-stopping`). A wait dropped by teardown leaves the queue at once with
    no entry; since the stop withdraws first, that is only a crash's path. Only live calls
    (begun, not yet ended) keep a withdraw, so the harness cannot grow that state. Decisions of
    a session run one at a time; one that has taken its prompt finishes in its own task, so a
    dropped caller loses no entry. A `deny_all_session` latches first, then writes its entry
    and denies every other shown prompt (maintainer's Task 11 audit): if that write fails, the
    latch stays and the
    client is told `audit-failed`. A panic under the queue's
    lock latches the session. A panic anywhere in a call, its prepare and gate half included,
    is reported as a session crash (`session.crash`) and the session is taken down, as for any
    session task.
  - `approval.deny` (sallyd): action fields and `reason` (`approval-flood`, `session-denied`,
    `no-approver`, `id-unavailable`, `session-stopping`).
  - `approval.flood` (sallyd): `{max_pending}`, once per episode.
  - `tool.deny` (sallyd): action fields (or `{call, tool}` when no action could be built) and
    `code`; `session-stopping` for a call that reaches the tools once the session's stop has
    begun.
- **Tool events** (Task 11, #62), at every `audit.level`; a failed append
  runs nothing more and answers nothing:
  - `tool.run` (harness, `allow`), before the effect and before any blocking section: action
    fields, `approval` (the id, or null when the policy needed none); for files `mode`, and for a
    write `bytes`. The command and paths are in `action`, escaped and bounded.
  - `tool.result` (sallyd), after it: `{call, tool, action_mac}` and `outcome` (`ok`,
    `failed` with `code`, or `aborted` with `reason: session-stop` for a write or delete the
    session's stop kept from beginning) for files; for `shell` `exit` or `killed` (`timeout`,
    `start-timeout`, `session-stop`), `stdout`/`stderr` `{bytes, kept, content_mac (of the
    kept bytes), cut}`, and `error` (escaped, cut) when podman could not run. Never output or
    content.
    Each call's section from `tool.run`/`tool.read` to `tool.result` is a task of its own
    counted by the session's stop: a caller that goes away loses neither the effect nor
    the entry. A `tool.run` with no `tool.result` before the session's `session.stop` happens
    only when that entry carries `in_flight > 0` (the result is not written: the seal refuses
    it, and an oplog line names it) or a `session.crash` precedes it.
  - `tool.read` (harness, `allow`), after the bytes are in the broker and before the reply:
    action fields, `mode`, and `offset`, `len`, `size`, `bytes`, `content_mac` (`fs_read`) or
    `entries`, `truncated`, `content_mac` of the listing (`fs_list`), or `code`. Stricter than
    §4.3's old "audited at `audit.level: full`": `rpc.request` never carries the path.
- **Audit entry**: `{seq, ts, session, actor: user|harness|sallyd|driver, event, decision, args
  (redacted, ≤ 4 KiB), args_sha256, prev_hash, hash}` with `hash = sha256(prev_hash ||
  canonical_json(entry_without_hash))`; canonical JSON is compact with the fields in that order
  and object keys sorted, and a reader rejects any line that is not byte-for-byte what the
  writer would produce. `args` longer than 4 KiB are fitted under it (sally-core
  `audit::fit`), never dropped for a long text: each declared text is cut lower by its own
  style at a smaller `max`, on the same masked whole text; the room the args leave with every
  declared text empty is shared among the texts (each element of a list on its own), smallest
  first, each taking at most an equal share of what is left. A declaration's `max` is then an
  upper bound. When the args alone leave no room, their largest top-level values are replaced,
  one at a time, by `{"truncated":true,"bytes":N}` of their own (the key kept); the whole args
  are that marker only when keys and markers alone overflow, or the args are not an object. A
  fitted entry carries `"fitted": {"bytes": N, "sha256": H}`, the size and hash of the args it
  would have stored whole; no builder may use that key. `args_sha256` hashes the stored
  **redacted** args (under the whole-args marker, the full redacted args), never the raw ones
  (a hash of the raw value would let a short secret be brute-forced), so the verifier checks a
  fitted entry as any other (RT-AUD-05). An entry whose asker may stop waiting for it is
  written with a state the two share (sally-core `audit::Wait`), and the log says in one of two
  ways that it is late. Its line was not built yet when the asker left: its args carry `late:
  true` and `waited_ms`, the time from asking to building the line, inside the 4 KiB. Its line
  was being written: the entry is as it would have been, and `audit.late {event, seq,
  waited_ms}` of the same session follows it directly. An entry written in time says neither. No
  builder may use the two keys. Beside the whole-args marker they stand with `fitted`, which
  holds the full args' size and hash, and `args_sha256` then hashes all of it as stored. An
  append whose `audit.late` cannot be written fails with an error that says the entry itself is
  there. Monthly files (UTC); the chain continues across
  files via the first entry's `prev_hash`, and files only rotate forward. `audit.head`
  (`{seq, hash}`, rewritten after every entry) makes deleting the newest entries detectable,
  because a prefix of a valid chain is itself valid; the log may be one entry ahead of it after
  a crash, which is accepted and repaired. A torn final line is dropped on open (the entry is
  written before the action, so the action never happened) and recorded as `audit.recovered`.
  `append` fsyncs before returning (entry, then head and its directory); on any error the caller
  must not perform the action, and a failed head update stops the writer. `sally audit verify`
  reads the head first and accepts a log that runs one entry past it; a log further past has the
  head read again after the walk and fails if it is still more than one entry past (RT-AUD-01),
  so it is safe beside a live writer. A log with no entries, or with one entry and no head (a
  crash between the first entry and its head, or a log cut to its first entry and its head
  removed), fails unless `--allow-empty`. When the log verifies, it then names each session with
  a `session.start` and no `session.closed`, by id and start time, the newest first, and says
  that it may still be running; the exit code stays 0. A `session.stop` is no end: it is written
  before the containers are confirmed gone (§5.4). A session whose end was not written stays named
  for good, since nothing writes it later: its `sallyd` was killed, the machine restarted, the
  task that runs the session crashed (which stops `sallyd`; a crash of its other tasks ends the
  session as a stop does), a shutdown could not confirm its container gone, or the
  `session.closed` append was refused. A launch with no `session.start` is not named. At most 256
  are named (`MAX_OPEN_SESSIONS`; one `sallyd` keeps at most 64 live), and a last line counts the
  older ones that are not.
- **Redaction** (`sally-core::audit::Redactor`). This is the one full list of the forms; other
  documents point here. The forms of a secret (`sally-core::audit::SessionForms`):
  - the raw value;
  - every spelling of it in a URL or a form: each byte as itself or as `%XX`, the digits in
    either case, a space also as `+`, in any mix within one occurrence;
  - every spelling of it in a JSON string (RFC 8259 §7): each byte as itself, as `\u00XX` with
    the digits in either case, or as its short escape (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`,
    `\t`), in any mix within one occurrence. The two families are not mixed with each other;
  - its base64 in both alphabets at all three alignments, trimmed to the characters that do not
    depend on neighbouring bytes, so the base64 of any string containing the secret is caught
    as it is, none of its own characters escaped (#514); a base64 form under 12 characters is
    left out.

  Matches become `[REDACTED:NAME]`. The token proxy's response redaction uses the same forms
  (held per session in `SessionForms`) plus, per grant, each rendered header value and, for a
  `{basic}` grant, its blob padded and unpadded (which skip the 12-character floor) as it is,
  none of its own characters escaped (#514), with a same-length filler and no name (Tasks 9a-3,
  9b). What the forms do not cover is THREAT_MODEL §6 (encodings, gaps of the redaction forms).

  The spellings are not listed and compared one by one. One search per family
  (`sally-core::audit::spelling`) reads the text in every way it can be read at once: a `\` or a
  `%` is itself and may begin an escape, a `+` is itself and a space. It is a prefix-function
  search (Knuth-Morris-Pratt) whose states each stand for a beginning of the value that ends at
  the byte just read; it finds every occurrence, overlapping ones included, and covers exactly the
  bytes they take. More than one state lives at a byte only where the text can be read in several
  ways that all match the value. For more than a few that takes a text built for it, or for a few
  values their own echo (below), and, as far as is known, a value of one of three kinds: one that
  itself looks like escaped text (it holds a whole escape: `spelling::holds_escape`), one that
  begins as an escape ends (`344444`, `u0061aaaa`), or one that holds both a plus and a space (`+`
  followed by four spaces and an `x`, on a text of pluses). Near a header's name case does not
  count, so there a value with `\U0034` in it is of the first kind too. At most 4 are kept
  (`spelling::KEPT`). A search also keeps where the bytes of its live states began: at most 6 MiB
  for the largest value, for one family and one open response, given back when the response ends.
  So one value takes at most 12 MiB in a response, and 384 MiB over the default 32
  connections; only a value that looks like escaped text comes near it. There is no bound over a
  session. A text that needs more states than are kept is refused, because what is left unread
  could hold the value: a log text becomes `[REDACTED:too-many-readings]` (its entry stays), a
  response header refuses the response (`upstream-echoed-secret`), and a response body ends
  there, what was held back wiped, its `egress.response` saying `too-many-readings`. A value that
  holds eight backslashes in a row and anything after them (so nine in a row) has even its honest
  echo, as it is or in a JSON string, refused; so has one that mixes pluses and spaces in some
  orders (`+  + ++ ++++++++`), as it is. Runs of `%`, `+` or digits alone pass.
  What the redaction of a response costs does not grow with the body: 3 to 7 ns a byte for one
  secret with all its forms, on ordinary text or JSON (0.2 to 0.5 s of work for 64 MiB, the
  default `network.max_response_bytes`, and 1 to 2 minutes, spread over the transfer, for the
  16 GiB a manifest may set), and 22 to 31 ns where the body is the value over and over. A body
  built against a value that looks like escaped text costs up to 95 ns a byte (6.4 s for 64 MiB),
  at most 9 ms in one poll (the limit is 10). It is the dearest pair a long search found, not a
  proven bound. The cost adds up over a session's grants.
  Text the sandbox chose, and any text that can carry it (podman's and the kernel's messages,
  a panic payload), is never cut or escaped by the code that builds an entry (open, fix planned:
  several control-socket refusal entries still escape and cut their text first, #293; they carry
  no sandbox-chosen text today). A validation error never repeats, as written, manifest text
  that failed its own check; a refused mount host can be shown as the folder it resolves to. The
  entry declares it beside its args (`NewEntry::text`, `texts` and `pieces`; sally-core
  `audit::declared`), raw, with a style from sally-core
  `text::Style`: `Hex` and `HexCounted` (a byte cap, `\xNN` for everything outside printable
  ASCII and for `\` and `"`), `Text` (the shared escape, the cap on its escaped length) or
  `Plain` (a character-boundary cut, unescaped). One text, a list of texts (`argument_keys`,
  each element masked and styled on its own, never joined), or a composite: the approval
  action text, whose broker words are literals and whose request-chosen values are raw
  pieces; the prompt shows the pieces assembled, unmasked (SI-5), and the entry masks each raw
  piece whole, then escapes, assembles and cuts the text at `AUDIT_ACTION_CHARS`. An append has
  two halves. `NewEntry::prepare` builds the entry's args before it asks for the writer
  (`audit::fit`): it masks each declared text whole
  with every live session's forms, then cuts and escapes it, inserts it into the args, and
  then redacts the whole args as before. `AuditWriter::commit` gives the entry its time, number and
  hash and writes it. It compares the set of forms the entry was masked with, by identity, with
  its own; if they differ it masks the entry again from the raw args, with its own set, the entry's
  and the one used before, in one pass, so neither a session that began in between nor one that
  ended is missed. `sallyd` sees such a change first (`SharedAudit`, `sandbox::audit_log`): the
  entry gives its turn at the writer back and is masked again before it asks for another, twice at
  most; one overtaken a third time is masked by `commit`, while the others wait. An entry also
  carries the set that was live when it reached `SharedAudit`, if that one left while it waited.
  `NewEntry::resolved` gives these args before the fit.
  At or under the cap the writer stores exactly them; over it, the same masked texts cut lower.
  A test sink that calls `resolved` sees the args before the fit, so a test about a long text
  reads the stored entry through a real writer (`written.rs` in sallyd). So no cut or escape can
  split or rewrite a form of any live session's secret, whichever session's entry holds it
  (RT-SEC-15). An entry may also carry its own session's patterns (`NewEntry::redacted`): an egress
  builder attaches them (`authority::with_target`), so a late entry stays masked after the release
  (below). They replace nothing themselves: the writer masks each text once, with its own patterns
  and every carried set together, every hit located in the original text and overlapping hits
  merged, so no earlier pass can eat part of a form of another live session's secret (RT-SEC-15).
  The search finds every occurrence of a form, those that overlap one of the same form included (a
  value whose start repeats at its end), in one pass over the text per form and family
  (`redact_str`; its cost is below). `target_bytes` is the raw length and `target_cut` says whether
  the masked text was cut; the method is masked, then cut to 256 bytes, and the entry does not say
  it was cut (by design). Text a builder puts in plain args uncut and unescaped (an `egress.allow`
  host, lower-cased only) needs no declaration: the writer's whole-args pass masks it.
  A panic payload, a failed podman command's stderr, and the path of a chat request's refused
  member (`llm.deny`'s `field`) are held whole up to 64 KiB or withheld whole, never cut before
  the logs mask it; of the path the entry then gives the length (`field_withheld`), and the
  client is still told the whole of it. A path the launch scan names
  in a refusal is shown raw, never Debug-escaped; a detail in the plain style escapes
  nothing itself, so it can hold DEL, C1 controls and bidi overrides that the audit line's
  JSON encoding leaves as they are: a viewer of the audit escapes them for display. A failed
  task join is a
  daemon-chosen constant (`crash::join_text`): tokio's own text escapes the panic
  message, so the payload is only in the oplog's panic line. The operational log masks a value
  before it escapes and caps it; its callers pass values raw.
  **One session cannot hold up another's entries** (RT-AUD-06). The writer is one for the whole
  daemon. Each session has one place in the line for it: its entries go one at a time through
  masking and writing, in the order they came to it, and the entries that name no session form one
  line of their own. Between sessions the writer is taken first come, first served, and a change
  of the secrets waits in the same line. So an entry waits for the earlier ones of its own session,
  for the write in progress, and for at most one write of each other session and one change of the
  secrets; an entry that such a change overtakes waits at the writer again, three times in all at
  most, and keeps its place in its session's line. Nothing is refused, dropped or timed. What the
  writer does for an entry is the hash, the write and three syncs (the log, the head file, the
  folder): 3 ms, 6 ms at most, measured in a release build on a local disk. There, a short entry
  beside a session that sends the dearest frames below at the full rate waited 3 ms (6 ms at
  most), and beside 32 connections of one session that write without a pause 4 ms (7 ms at most);
  with masking under one lock it was up to 350 ms and 118 ms.
  This holds for an entry that has a thread. The entries of a session's connections, calls and
  chats hold two at most, one for its proxy and one for its recorder, each of which writes its
  own in the order they came (the proxy's resource bounds, above); `sallyd`'s own few about the
  session are not counted, and do not wait behind those.
  What masking costs is the session's own time. For one entry it is bounded by the largest
  declared text, a tool call's: under the tool-call frame cap (256 KiB raw), masked whole, and
  escaped and hashed whole (#174 streams the escape and the digest). Measured in a release build,
  for one secret: an entry of a whole frame takes 1 to 4 ms for an ordinary value of 40 bytes,
  6 ms for 8 KiB of one repeated byte, and at most 21 ms for a value that itself looks like
  escaped text, on the text built against it that a long search found to cost most. One session
  sends at most 20 frames a second (burst 40; `rpc::agent::RATE`), so entries of that last kind
  take up to half a second of processor time in a second, and a burst 0.9 s; an approved action is
  masked again in each entry that holds it (`tool.pending`, `approval.decide`, `tool.run`). An
  `llm.deny` field takes at most 6 ms, 5 a second. The cost adds up over the live secrets and the
  entries. These figures are for an entry that no change of the secrets overtakes. One that is
  overtaken is searched for every set of live secrets it has met, five at most, so its last masking
  can take several times as long as the first; the others wait for that one if the entry was
  overtaken three times. One session masks one entry at a time, so it takes at most one core and
  the memory of one search; sessions mask beside each other, so both add up over them, where one
  lock held them to one core and one search together.
  Redaction covers forms only: text that is not a form of a secret (a value the sandbox
  transformed, a CONNECT host it logs lower-cased, #160) is not redacted anywhere. A store
  value under 16 bytes is stored and reported short (`SHORT_SECRET_BYTES`: its base64 forms are
  few or none); `sally secrets set` warns about it (Task 12). It also warns about a value that
  holds a whole escape: it may have been copied undecoded, for some such values a text can be
  built that is withheld, and from eight backslashes in a row and one more character on, the
  honest echo is too (above). An ordinary one is redacted in its echo. The other two kinds get no
  warning: a random key can be of the second, and nobody can change that. No protection depends on
  either warning.
  The audit log and the operational log redact every live session's forms (#85,
  `sallyd::session::secrets`). A session's forms enter both redactors when its
  egress has loaded them, before `net.sock` is bound or a container exists. They leave after
  the session's last entry: `sandbox.refuse` for a refused launch (for one whose cleanup was
  retried, `sandbox.cleaned` or `sandbox.cleanup_abandoned`), `session.closed` (§5.4) for a
  session. A value two live sessions share stays redacted until both have left. A stored
  value no live session is granted is in neither redactor (by design): keeping every stored value
  resident would need a second store loader. Revisit this if any new path lets a store value
  reach a sandbox other than the user's own mount or an upstream echo. The egress
  sink of a proxy session with secret grants (interception) also attaches that session's own
  patterns to each of its entries, read from its `Redaction` (the patterns the egress builders
  attach), for the writer's one pass (`SessionRedacted`). So an egress entry that
  lands after the release (§5.4: one that waited too long for the log, #156) is redacted exactly
  as a live session's entry is: forms only. A launch task that ends before its handle exists
  has its forms released by the cleanup its guard hands it to. Residual, by design: the forms of
  a launch handle dropped without a stop stay redacted, and in memory, until `sallyd`'s process
  is gone.
- **Tauri bridge**: Rust side exposes one command `rpc(method: String, params: Value)` that
  forwards to `control.sock` **only** for methods in a compile-time allowlist (no
  `secrets.list` of values exists anyway). Capabilities file grants `core:default` only.
  `WEBKIT_DISABLE_DMABUF_RENDERER=1` set at the top of `main()` on Linux. Markdown via
  `react-markdown` + `rehype-sanitize` (default schema minus `img`), no `rehype-raw`.

## 8. CI and tooling

Required on every PR (`.github/workflows/ci.yml`; every action pinned by commit SHA, default
`permissions: contents: read`, **no caches**: no build output or tool binary restored from a
cache decides a gate, because a poisoned cache entry would print whatever version it is asked for.
Tools are built with `cargo install --locked --version <pinned>`, but for cargo-nextest in the
`rust` and `redteam-part` jobs and cargo-fuzz in `fuzz-part`: there `scripts/install-release.sh`
takes the project's own release binary, once its archive has the SHA-256 that `ci.yml` commits, and
fails on any other sum. The `images` job of `images.yml` and the nightly's mutation jobs take
cargo-nextest the same way, with the same version and sum):

| Job | Gate |
|---|---|
| `rust` | `make fmt clippy forbid-unsafe mutants-paths`, then the tests (cargo-nextest, plus doctests): all of them on a push to `main` (`make nextest`), all but the red team's on a pull request (`make nextest-rest`), where `scripts/test-parts.sh` first shows that this list and the red team's are the whole list, no test in both |
| `redteam` | the red-team tests, run by `redteam-part` in three jobs of about a third each (`make redteam-part`, nextest's own partition). This job always runs on a pull request, and is green only if all parts succeeded and together ran each test named in `tests/redteam/test-names` once, and no other; a part that failed, was cancelled or was skipped makes it red |
| `deny` | `cargo deny check` for the workspace and `fuzz/` |
| `coverage` | `make coverage`: cargo-llvm-cov, `sally-core` ≥ 90 % lines; each of `sallyd/src/{egress,rpc,llm,approvals,tools}/` ≥ 85 % over its files together (lib tests, `scripts/coverage-gate.sh`) |
| `fuzz` | 60 s per cargo-fuzz target on a pinned nightly, run by `fuzz-part` in three jobs with every third target each (`make fuzz-part`). This job always runs on a pull request, and is green only if all parts succeeded and together ran every target of `fuzz/` once (`scripts/fuzz-parts.sh`); a part that failed, was cancelled or was skipped makes it red |
| `zizmor` | GitHub Actions static analysis, offline, no findings at `low` or above |
| `doctor-syntax` | `bash -n` over every script; `make test-scripts`; the pull request's commit trailers; that a pull request which changes what goes into an image, or the helper that decides how one is built, raises `images/contract` or says in its description why not (`scripts/image-contract.sh`); that its description names every red-team test that left `tests/redteam/test-names` (`scripts/redteam-guard.sh`); `make test-harness`: the reference harness's tests, lint and type check, with the packages its image holds |

A merge into `main` is not tested twice. On a push to `main`, the first job of `ci.yml` and of
`images.yml`, `merged`, asks whether exactly this tree was tested already
(`scripts/tested-tree.sh`). It says so only if the commit is a merge of two whose tree is its second
parent's, that parent holds the first, and the newest run of the same workflow for a pull request on
that parent was for one into `main` (the run's title says so, by the workflow's `run-name`) and ended
with success in every job, read from GitHub with the job's read-only token. Then the other jobs are
skipped. After any other answer, an error in reading too, every job runs. On a pull request none is
ever skipped for it, since a skipped required check would count as passed. The nightly asks nothing
and runs whole.

Nightly (`nightly.yml`): `make mutants`, cargo-mutants over the deny paths
(`manifest::validate`, `paths`, `links`, `location`, `host`, `mountinfo`, `config`, `trusted` today;
the egress, rpc, llm, approvals and tools modules run in the wide job, `make mutants-wide-sallyd`,
`tools::exec` excepted: its decisions need a container and its `rt_` tests hold it) with a
**zero-survivor gate**: a surviving mutant in a deny path is an untested control. cargo-mutants
runs with `TMPDIR` under `target/` because `/tmp` is denylisted. Both jobs run in round-robin
shards (`MUTANTS_SHARD=k/n`), each sized to finish within about two-thirds of its job's time limit;
a set that outgrows that gets more shards, and no mutant is dropped. `max-parallel` in both keeps the
whole nightly at 12 runners at most, so that a pull request's checks get theirs while it runs; the
other shards wait, and all of them take about 15 hours. `scripts/nightly-shards.sh`
(in `make test-scripts`) fails when a set's matrix rows do not list every shard once, or when a
job's `make` line runs another target than its rows name. It also fails when such a job could be
skipped or narrowed: by an `if` other than `always()`, a `needs`, an `exclude` in its matrix, or
`MAKEFLAGS` anywhere in the workflow.
Each mutant builds with the `mutants` cargo profile (the test profile without debug info, without
the compiler's incremental cache, over which it crashed on some mutants, and without the symbol
tables of the programs it links, which no test reads) and runs its tests under nextest's `mutants`
profile (`.config/nextest.toml`, 4 test threads). Where a list names its test programs
(`MUTANTS_WIDE_TESTS_*` in the Makefile), a mutant builds those and no other; that the rest compile
is the `rust` job's to show.
A test past the 30 s per-test limit is terminated and its mutant counts as caught, and the gate
lists it in the job summary. A test that runs past the 7.5 s slow period in the unmutated
baseline fails the gate, which keeps the limit at least 4x the slowest test that runs there. That
profile leaves out four tests by name, RT-NET-15's with 1024 connections, which take a CI runner 7
to 17 s; the `redteam-part` and `coverage` jobs run them, and the `rust` job does on a push to
`main`, and a mutant that only they would catch is reported as missed. Every test process
runs under `prlimit --data` (2 GiB, so at most 8 GiB across the 4 threads), so a mutant that
allocates without end fails its own test instead of exhausting the runner; the gate lists those
too (#82). A run in which no mutant was caught, missed or timed out fails the gate (an unviable
mutant counts for nothing), and so does one in which the build of an unviable mutant crashed or left
no log. `make mutants-paths` (in `make lint` and the `rust` job) fails when an entry of a mutation
list matches no Rust file or lies outside the package its run mutates, or a list is empty. Each
mutation target first runs `scripts/mutants-reach.sh`, which fails unless cargo-mutants, asked with
the run's own package and files, reaches exactly the files of the list (#193).

Before a merge, `make mutants-diff` (`scripts/mutants_diff.py`) runs only the mutants of the lines
that the branch changes, through the same targets, so by the same lists, limits and gate. A listed
file runs whole if only its tests changed, if code of it changed but no line that has a mutant, if
it is new in its list, or if no mutant of its change could be built, each by an error of its own (one
whose build crashed or left no log is red there too). If its code and its tests both changed, only
the change's mutants run, and the plan names the tests. What else changed in the repository is named
and does not run: a file under `profiles/` that a listed file compiles in is one of these, and so
are what tests read and what every run is built by. A mutant in an unchanged line that a changed
function no longer catches shows only in the nightly, which runs every list whole.

A run takes several files of one list, all whole or all by their change, which are built and tested
without a mutant once for them all: six at most, and 15 mutants, which is meant to give the disk lock
back within the 20 minutes that the tests of the disk floor wait for it; a file with more has a run
to itself. The gate asks of a run whether anything in it was tested, so one caught mutant would hide
a file whose mutants all failed to build. Therefore each file is judged by its own results too: they
have to be as many as the plan has mutants for it, none of them missed, and one of them has to have
been tested. What the gate refuses a run for as a whole (a slow test or no log of the unmutated run,
an exit code that the lists do not bear out) it writes to `refused.txt`, and then every file of the
run is red, also one with good results of its own. So it is without that file, as after a run that
cargo-mutants did not end.

The nightly also runs `loaded-repeat` (#141): RT-AG-09's bombs binary, 10 repeats beside one
`make test` pass (`make loaded-repeat`, `scripts/loaded-repeat.sh`). It reports and does not gate:
the job fails on a red repeat, on a load pass that fails the fork-bomb test, or on fewer than 10
loaded repeats, and its job-level
`continue-on-error: true` keeps that out of the run's conclusion, which stays the mutation verdict.
`scripts/nightly-shards.sh` allows `continue-on-error` on that job alone, in that one form, and
fails when any job lists `loaded-repeat` under `needs`; on a mutation job the key would remove
the gate.

Dev-dependencies: `insta` (summary and diagnostic snapshots; review changes with
`cargo insta review`) and `proptest` (wildcard matcher, host-pattern round trip; the token
proxy's streaming redaction under any split, Task 9a-3). Dependabot opens weekly PRs for cargo (workspace and `fuzz/`) and GitHub
Actions; nothing auto-merges. Release provenance (build attestations, cosign) is M6.

