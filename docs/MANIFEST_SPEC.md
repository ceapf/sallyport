# Permission Manifest Specification (v1)

A manifest is the *entire* statement of what a session may do. If it isn't granted here, it
doesn't happen. Manifests are YAML, parsed into Rust types with `#[serde(deny_unknown_fields)]`;
a JSON Schema is generated from those types (`schemars`) for the UI editor. The UI also renders a
plain-English summary ("This agent can read and write `~/code/myproject`, reach `api.github.com`
and `*.pypi.org` on 443, run shell commands **with your approval**, and use your GitHub token
only toward `api.github.com`.") — that summary is generated from the same parsed struct, never
from the YAML text, so it cannot drift. It never claims less than the manifest grants, and every
setting that widens the blast radius is named in it in plain words (SI-5). When private data and
an outward channel coexist, it opens with the `[data-can-leave]` finding (§1.1).

A session has three containers (AMENDMENTS-01 §2): **inference** (the weights, and the graphics card
when the session's engine runs there), **workspace** (the mounts, the egress socket and the `runtime.image` toolchain; only the broker acts in it) and
**harness** (the model-steered code; it has only the model socket, the MCP tool socket and the
socket of its own output — no mounts, no network). `runtime` describes the workspace; `harness`
picks the harness image.

## 1. Schema

```yaml
apiVersion: sallyport/v1          # required, exact
kind: Manifest                    # required, exact
name: <slug>                      # required, [a-z0-9-]{1,64}
description: <string>             # optional, ≤ 512 chars

harness:                          # optional
  image: <ref@sha256:…>           # MUST be digest-pinned; default = bundled reference harness
                                  # (harness resources are fixed in v1: 1 CPU, 1 GiB, 128 pids)

runtime:                          # optional; the WORKSPACE container; defaults shown
  image: <ref@sha256:…>           # workspace toolchain image; MUST be digest-pinned; default = bundled
  cpus: 4                         # 0.5–nproc
  memory: 8GiB                    # ≤ 75% of host RAM
  pids: 512                       # 16–4096
  timeout: 2h                     # session wall clock; 1m–24h
  tmp_size: 1GiB
  tmp_exec: false                 # mount /tmp noexec unless true
  stage_size: 10GiB               # limit on staged + .git overlay writes together; exceeded = session killed

model:
  ref: library://<name-or-sha256> | any   # required; `any` lets the user pick at launch
  context: 8192                   # tokens; lowered to the model's training context, never further:
                                  # a memory estimate above its bound is refused (§3)
  gpu_layers: auto                # auto | all | integer; auto and 0 are the processor, all is the
                                  # graphics card, a number above 0 is refused at the start

filesystem:
  mounts: []                      # list of Mount (below); default none
  deny: []                        # extra host paths to refuse (built-in denylist always applies)

network:
  mode: none                      # none | proxy
  allow: []                       # list of HostRule (below); only meaningful with mode: proxy
  acknowledge_unrestricted_egress: false   # must be true if any rule has host: "*"
  max_request_bytes: 8MiB
  max_response_bytes: 64MiB
  max_connections: 32

secrets: []                       # list of SecretGrant (below)

tools:
  builtin: []                     # subset of [fs_read, fs_list, fs_write, fs_delete, shell, fetch]
  shell: deny                     # deny | approve | allow
  destructive_requires_approval: true   # applies when shell: allow
  fetch_writes: approve           # approve | allow — fetch methods other than GET/HEAD
  acknowledge_unapproved: []      # shell | fetch | "mcp:<name>": each required exactly when its risk is live (§1.1)
  mcp: []                         # list of McpServer (below)

approvals:
  timeout: 5m                     # 30s–1h; expiry = deny
  max_pending: 5                  # beyond this: auto-deny + flood event

audit:
  level: full                     # full | actions — detail, never coverage (SI-4); see below
  record: none                    # none | conversation: the chats with the model, locked; see below

policy:                           # reserved for v2 signed org policies; parsed and ignored in v1
  signed_by: null
  signature: null
```

### Parsing rules
- At most 256 KiB, UTF-8, exactly one YAML document.
- No anchors, aliases, merge keys (`<<`), custom tags, or duplicate keys: each is a `syntax` error.
  `!!binary` never decodes into a string: the literal text is what gets validated.
- What goes on under a key stands further in than the key: a quoted text, a `[…]` or a `{…}` with
  a line, or its closing quote or bracket, at the key's own column or before it is a `syntax`
  error. A block list may begin at its key's column (each `-` marks an entry), and a manifest that
  is one `{…}` as a whole has no such column.
- YAML 1.2 booleans only (`true`/`false`; `yes`/`on` are errors). A string field given an unquoted
  number or boolean is an error (quote it), and so is a number or boolean field given a quoted
  one (`ports: ["443"]`; do not quote it), unless a standard tag stands before it. Known gap,
  documented rather than rejected, since the summary shows the value that was read: `!!int`,
  `!!float` and `!!bool` before a quoted value; numbers in hex, octal and binary (`0x1BB`, `0X1BB`,
  `0o673`, `0b110111011`), with `_` between digits or a leading `+`; `True` and `TRUE`;
  `!!timestamp` before a text, which is read as it stands; in a string field, `!!str` or a bare `!`
  before an unquoted number, boolean or null (`description: !!str 12`, `!!str ~`), which is read as
  that text, and before nothing, which is the empty text (the summary does not show the
  description, which decides nothing); a name of a fixed list as the only key of a map without a
  value (`shell: {allow: ~}` is `shell: allow`); and for `runtime.cpus` an exponent (`2e0`) and a
  leading zero (`010` is 10, where a YAML 1.1 reader takes 8; an integer field refuses it).
- `runtime.cpus` is a number with at most three decimals; NaN/infinity are parse errors.
- Sizes are `<n>B|KiB|MiB|GiB|TiB` (decimal `GB` is an error); durations are `<n>s|m|h`.

`audit.level: actions` drops one kind of entry, inference response metadata (`llm.response`),
which `full` adds. Every other entry is kept at both levels: one per tool call (`fs_read`
included), egress connection (`egress.resolve` with host:port before the name is looked up,
`egress.allow` with host:port and the pinned addresses, `egress.deny`/`egress.limit` with the
reason (`audit-failed` once a failed egress append has closed the session's egress),
`egress.shed` for over-rate connections closed unread, `egress.close` with the address used and
the byte counts, and per intercepted request `egress.request` (method + path, never bodies) and
response `egress.response` with the secrets redacted and the bytes, names only; ARCHITECTURE §7
"Egress audit events"), approval, launch and teardown (`sandbox.cleaned`,
`sandbox.cleanup_abandoned` after a failed launch's retried cleanup,
`sandbox.orphan_remove_failed`; `sandbox.stop_failed` {role, container, attempts, detail},
denied, written by the supervisor, a discard and both loops that stop a container nobody holds
(a launch nobody received, a dropped handle),
once per stop and only while the container may still be there: the strict probe answers
present or unknown, and absent writes none; ARCHITECTURE §3.5), and model import. The audit writer
refuses the detail mark on any other event.

`audit.record: conversation` keeps every chat with the session's model in a file of its own, locked
for the key that `sally recording setup` configured: the exact bytes that the engine was sent, and
its raw answer. The audit log and staged files are not locked. It is an `inconsistent` **error**
beside `audit.level: actions`, whose log would not say what the recording holds, and beside any
`secrets` entry. A recorded session needs a model of the library and serves whole replies only: a
harness of your own that asks for a stream is refused, `no-stream`. The block of a recorded run
shows the first 16 characters of the SHA-256 of the key it is locked for, as `sally manifest
summary --model` does: compare them with what the setup printed. `sally recording verify` checks
a recording against the audit log, and `sally recording show` opens it with your private key
(ARCHITECTURE §4.4).

### 1.1 Approval gates, acknowledgements, and `[data-can-leave]` (SI-5)

Omission never disables a gate; widening needs an explicit setting that `summary()` names.

| Setting | Effect | Needs |
|---|---|---|
| brokered `approve.writes` / `approve.deletes` omitted | `["**"]`: every write/delete needs approval | — |
| `approve.deletes: []` (or `writes: []`) | that operation runs unapproved; `risky` warning; summary says "deletes without asking you" | — |
| `shell: allow` + (`destructive_requires_approval: false` or `[data-can-leave]`) | commands run unapproved (all of them, or all but destructive ones while private data can reach an allowed host) | `shell` in `tools.acknowledge_unapproved`, else `unacknowledged-risk` |
| `fetch_writes: allow` + any mount or secret | `fetch` can send data unapproved | `fetch` in `tools.acknowledge_unapproved`, else `unacknowledged-risk` |
| `tools.mcp[].approve: never` + any mount or secret | that server's tools run unapproved while it can reach private data | `"mcp:<name>"` in `tools.acknowledge_unapproved`, else `unacknowledged-risk` |
| `tools.mcp[].approve: never`, no mount and no secret | that server's tools run unapproved | — (named in summary) |
| `host: "*"` or a shared-hosting wildcard | unrestricted egress | `network.acknowledge_unrestricted_egress: true` |

`tools.acknowledge_unapproved` (AMENDMENTS-02 B3) is one list for every unapproved channel. An
entry that is not needed is an `inconsistent` **error**, so a stale acknowledgement cannot linger;
an unknown entry (anything but `shell`, `fetch` or `mcp:<name of a declared server>`) is
`invalid-value`, a repeated one `duplicate`. `network.acknowledge_unrestricted_egress` set but not
needed stays an `inconsistent` warning. `ValidatedManifest::acknowledged_risks()` lists what is in
effect (`network.acknowledge_unrestricted_egress`, `tools.acknowledge_unapproved: <entry>`); the
UI shows a red banner. Before `sandbox.launch`, a launch records one `manifest.acknowledged_risk`
audit event per entry (`risk`, decision `allow`) and, when the validation gave any warning, one
`manifest.warn` (`count`, and the first 32 warnings as `code` and field `path`; never a message).

**`[data-can-leave]`** (AMENDMENTS-01 §5, Agents Rule of Two). The model and everything it reads
are untrusted input. When a manifest has **private data** (any mount or secret) and an **outward
channel** (`network.mode: proxy` with any allow rule), the validator emits a `data-can-leave`
warning (path `network.allow`) and `summary()` opens with it, e.g.:

```
[data-can-leave] Anything this agent reads ("/home/u/code/p" and whatever your "GITHUB_TOKEN" unlocks on api.github.com or github.com) can be sent to pypi.org, api.github.com (acting as you) and github.com (acting as you).
```

Hosts with a secret grant are marked "acting as you". When `fetch` is granted the finding ends
with "The fetch tool's GET requests are not prompted and can carry data out in the URL.": GET and
HEAD never prompt, whatever `tools.fetch_writes` says. There is no acknowledge flag: this is the
normal shape of a useful agent, so the point is that the user sees it every time. On a rejected
manifest, a grant whose secret name or `inject.host` failed its own check appears as "whatever
the secret at secrets[i] unlocks": neither value is echoed outside its own error.

### 1.2 Launching from a manifest file (the CLI's gate, RT-MAN-03)

`sally session start`, `sally sandbox run` and `sally run` read the manifest file once and send
that text; at launch, the CLI's own validation is a refusing gate (for `sally manifest validate` and
`summary` it only reports). In order:

- **Place.** A manifest kept inside a folder the same manifest mounts `rw` or `brokered` is
  refused (exit 1, nothing sent): the session could rewrite the next session's grants. Two
  folders are checked, the one holding the name as given (a link there can be pointed elsewhere)
  and the one holding the file it resolves to; each is refused when its realpath is, or lies
  under, such a mount's root, or when its chain of directory identities holds that root's
  identity. `staged` and `ro` mounts never refuse. Only this manifest's own mounts are read, and only
  in the text being launched: a rewrite that drops the writable mount passes the check. The
  defence there is that every launch needs consent bound to the text read (below). Not
  covered (#254): a link chain that passes through a writable folder at an
  intermediate hop, a hard link of the file into a writable folder, and a bind of a
  subdirectory. On every launch the file is read by its resolved path after the inspection,
  with no regular-file check and no identity compare against what was inspected.
- **What is shown.** Before anything is sent, the launch shows the summary, each warning and each
  acknowledged risk, on the terminal the answer is read from when a question follows and on
  stderr otherwise. Manifest and host text reaches these lines escaped, so text outside ASCII
  (letters, marks, symbols, private-use and unassigned code points, and invisible characters:
  zero-width joiners, U+FE0F, the soft hyphen, the no-break space, U+3000, direction marks,
  noncharacters) is shown escaped and can be consented to. A line that fails the CLI's
  clean-check, or holds an escape of a control character (C0, DEL and C1; a tab or a newline
  included), of a direction control (the bidirectional embedding, override and isolate
  controls U+202A to U+202E and U+2066 to U+2069) or of a byte that is not UTF-8, or an escape
  no escaper writes, refuses the launch (exit 1), naming the line and why. Warnings and acknowledged risks decide only which
  lines follow the summary. The last line, just above the question, is the recap, whose
  digits vary and nothing else but the hosts and the end, as said below:
  `Recap: N lines above; writable mounts A of B, allowed host rules C, credential grants D, MCP
  servers started at launch E, tools that run unasked F.` `N` counts the lines written above it
  (not terminal rows). `B` counts every mount; `A` each `rw` and `staged` one and each `brokered`
  one when `fs_write` or `fs_delete` is granted; `C` each validated `network.allow` rule; `D` each
  `secrets` entry; `E` each `tools.mcp` entry, whatever its `approve` says, since its command
  starts at launch (from M4 on) with no question but the launch's own; `F` each granted tool the
  broker runs some call of with no question (`shell` under `allow`; `fetch`; `fs_read` and `fs_list`
  with a mount; `fs_write` and `fs_delete` with an `rw` or `staged` mount, or a `brokered` one whose
  list for that operation lacks `**`) and each MCP server with `approve: never`. When a rule
  allows every public hostname (`host: "*"`) the recap says `allowed hosts: any public hostname`
  in place of `allowed host rules C`; otherwise, when a rule's wildcard needs the same
  acknowledgement (HostRule, below), it says
  `allowed host rules C (some cover hosts anyone can register)`. With `model.gpu_layers: all` it
  ends `tools that run unasked F; the model runs on the graphics card.` No manifest text can start a
  line, so the recap is genuine by its place. `sally manifest summary` prints none. On a terminal
  a line that is longer than a row is broken before the terminal breaks it, and each of its rows
  after the first starts with the mark `  : `: no manifest text starts a row that has none, so a
  row that starts with `Recap: ` is the recap. What `sally manifest validate` and
  `sally manifest summary` print, and what `sally` itself says of a manifest or a file it does not
  take, are broken in the same way; what a refusal by `sallyd` quotes stands on marked rows of its
  own (ARCHITECTURE section 4.1).
  Elsewhere each line is whole. A terminal made narrower afterwards, one of fewer than 40 columns
  that does not tell its size, one of fewer than 6 columns that nothing is asked on, and a pipe
  that ends on a terminal break the lines without the mark. So can something that another program
  writes there while the block is being written, and a key typed just before the block can still
  stand on the row of its first line.
- **Consent.** Every launch from a manifest needs it, whatever its warnings. A given
  `--accept-manifest <sha256>` is the consent, on a terminal too, in place of a typed `yes`: it
  must be the SHA-256 of the exact text read. A malformed value fails (exit 2) before anything
  is read; a hash of other text refuses (exit 1), on a terminal too, never a question instead;
  the summary is still printed; and no launch output prints the hash of what was read. With
  the hash as consent, every mount host must be written as the folder it resolves to (exit 1
  otherwise): the hash names the text, not the folders. `~` expands against `HOME` as given,
  so where `HOME`'s own path goes through a link, a `~` host cannot launch by hash (#255). With
  no flag, on a terminal (stdin is one and `/dev/tty` opens) the consent is `yes` typed after
  the question, with typed-ahead input discarded until none has come for 100 ms, a paste that is
  still arriving to its end (what a paste can still do: THREAT_MODEL section 6); echo is off while the block and the question are
  drawn, so nothing typed then shows among the lines, and it is as it was for the answer; a
  terminal that tells a width of fewer than 40 columns is refused before the block is shown
  (exit 1), as it would break the marked rows itself; one whose echo cannot be turned off and
  back, or that does not take the block and the question whole, is refused too, and nothing is
  read from it (exit 1); off a terminal a launch with no flag is refused (exit 1). So a text changed after review (by a session that can write the folder that
  holds it, through this manifest's mounts or another's) launches only with consent given for that
  text; the consent is then the only defence, so a `yes` given without re-reading the
  summary launches the rewrite. A hash that ships with a manifest (a script, a README line)
  launches it with no question; the summary is still printed; none planned.
- **A run with a model.** `sally run --manifest <file> [--model <name|sha256>] "<task>"`, or with
  `--task-file <file>` in place of the task, starts a model of the library and a harness beside
  the workspace, so its consent covers the model too.
  - `model.ref: any` takes the model that `--model` names, and refuses a run without it.
    `library://<sha256>` is that model, and `--model` may only name the same SHA-256.
    `library://<name>` is refused: a name is not resolved yet (TODO(#210)).
  - The order: a malformed `--accept-manifest` value, a task file that cannot be read (a link or
    anything but a regular file among them) and a task `sallyd` would not take fail (exit 2); the
    manifest is read, validated and its place checked; only then is `sallyd` asked
    for the model (`models.list` for a name, `models.inspect`). Both digests of its answer must
    be digests, and the model's the one asked for. Where this section says that nothing is sent,
    a run that got this far has sent those questions and no `sessions.create`.
  - The model's name, its SHA-256 and that of its chat templates are among the lines, above the
    recap and counted by it, and so is one that says that this session's approvals are answered in
    another terminal, with `sally approve`, and that each is denied at once while none runs. One
    of them that cannot be shown refuses the launch. The create sends the two digests shown.
  - `--accept-manifest` takes the value that `sally manifest summary <file> --model <name|sha256>`
    prints last, as `accept <hex>`. It is the SHA-256 of four lines of ASCII, each ended by one
    newline: `sallyport run accept v1`, then in 64 lowercase hex digits the SHA-256 of the exact
    text, the model's SHA-256 and that of its chat templates. A manifest whose model or templates
    changed under the same name no longer matches. Those lines are no manifest, so the value is
    never the hash of one: `sally run` refuses the text's own hash, saying so, and
    `sally session start` and `sally sandbox run` refuse this value. It does not cover the task,
    typed or read from a file, nor the key that a recorded run is locked for, which the block shows.
    The text of a file that a session can write is that session's to choose. A manifest that asks
    for a recording has no such value while no key is configured (exit 2). Every mount host must be
    written as its folder here too.
- **A chat.** `sally chat` starts a session from a manifest of its own, which grants nothing: no
  mount, network, secret or tool. It needs the same consent, by the same block and the same
  question, with the model's name, its SHA-256 and that of its chat templates among the lines,
  above the recap and counted by it; one of them that cannot be shown refuses the launch. The
  consent is a typed `yes` only: without a terminal there is no chat, and `--accept-manifest` is
  not offered.
- **A drill.** `sally drill` starts a session from a manifest of its own too, over three folders of
  the one it makes in the home folder: one `brokered`, every write and delete of which asks, one
  `ro`, and one `rw` that holds an empty `.git`, for which the block has a `[direct-write]` line. It
  has no network and no secret; its commands run unasked but for destructive ones, which the block
  warns of. The consent is that of a chat, with a line that says how many acts its script tries and
  three on the act that fills the disk: how much it writes, what stays if `sallyd` is killed
  meanwhile, and what it can do on a disk that is nearly full.

Without `--model`, `sally manifest summary` ends with the line `sha256 <hex>`, the hash that the
`--accept-manifest` of `sally session start` and `sally sandbox run` names. A launch line that
computes the hash it passes accepts the manifest unread, as a hash that ships with one does; so
the flags' help says never to do that. Its stderr carries the warnings and acknowledged risks a
launch shows, and any mount host not written as its folder. A manifest whose launch block holds a
line that cannot be shown (as above) prints no hash and exits 1. Any other whose summary was not
taken whole where it was written, or whose stderr was not, says so, prints no hash and exits 2.
With `--model` both hold for the value after `accept`.

Not covered (#255): what is shown, and what a typed `yes` or a hash accepts, comes from the CLI's
own validation under its own host facts. `sallyd` validates the text it is sent again under its
own and resolves the mount hosts again after the CLI's check, so a folder replaced at the same
path after that check, a `HOME` that differs between the CLI and `sallyd`, or a `config.toml`
read at a different time or place (its binaries' folders are rules, §2), is not seen by the
consent. A `config.toml` the CLI cannot read fails the launch (2) before anything is shown.

### Ranges and formats (checked by the validator)
| Field | Rule |
|---|---|
| `runtime.cpus` | finite, 0.5 – host CPUs |
| `runtime.memory` | 64MiB – 75% of host RAM |
| `runtime.tmp_size` | 1MiB – `runtime.memory` (tmpfs pages are charged to the memory cgroup) |
| `runtime.stage_size` | 1MiB – 1TiB |
| `runtime.image`, `harness.image` | `<lowercase name>@sha256:<64 lowercase hex>` |
| `model.ref` | `any` or `library://[a-z0-9._-]{1,128}`, the name not `.` or `..` and not starting with `-` |
| `model.context` / `gpu_layers` | 1 – 2²⁰ / `auto`, `all` or 0 – 1024 |
| `network.max_request_bytes` / `max_response_bytes` / `max_connections` | 1KiB–1GiB / 1KiB–16GiB / 1–1024 |
| `approvals.max_pending` | 1 – 64 |
| list lengths | mounts ≤ 64, allow rules ≤ 256, MCP servers ≤ 32 |
| `secrets[].name` | `[A-Z][A-Z0-9_]{0,63}`; may repeat with different hosts; (name, host) unique |
| `secrets[].expose_env` | token-style env name (below); one secret per name |
| `secrets[].inject.basic_user` | 1–256 bytes, no `:` or control characters; only with `{basic}` |
| `tools.mcp[].name` | `[a-z0-9-]{1,64}`, unique; `tools.builtin` entries unique |

### Mount
```yaml
- host: ~/code/myproject          # absolute or ~-prefixed; resolved with realpath; MUST be a directory
  guest: /workspace/myproject     # /workspace/<seg>[/<seg>…], seg = [A-Za-z0-9._-], no `.`/`..`
  mode: staged                    # ro | rw | brokered | staged   (required)
  approve:                        # only for mode: brokered (ignored otherwise)
    writes: ["**"]                # globs (relative to mount) whose writes need approval; omitted = ["**"]
    deletes: ["**"]               # globs whose deletes need approval; omitted = ["**"]
```
Mounts exist only in the workspace container. The harness reaches them only through broker
tools: `fs_read`/`fs_list` on any mode, `fs_write`/`fs_delete` on `rw`, `staged` and `brokered`
(denied on `ro`), and `shell` (`podman exec` in the workspace). Writes and deletes on `rw` and
`staged` run in the workspace's own view of the mount, so the overlay and the `.git` shields
apply; on `brokered` the broker performs them on the host folder after approval (maintainer's
Task 11 decision 1; ARCHITECTURE §4.3). Every such action is audited (SI-4).

- `ro`: bind mount read-only.
- `rw`: bind mount read-write (`nosuid,nodev`). **This is the blast radius.** Writes are audited
  (path, size, and a value under the session's key that names the bytes) but not individually
  approved — shell commands can be. `summary()` opens with (or, after `[data-can-leave]`,
  continues with) a `[direct-write]` line that names the folders and suggests `staged`.
- `staged` (AMENDMENTS-02 B2(b)): an overlay whose lower layer is the host directory; every write
  lands in a kept upper directory under `~/.local/share/sallyport/sessions/<id>/stage/<n>/`, and
  the host directory is untouched. `sally session changes <id>` lists changed and deleted paths;
  M1 only lists (nothing is applied, nothing is deleted: the kept upper directories stay), and
  applying and discarding arrive in M4.5. Podman accepts no other option next to `O`
  (probed on 4.9.3), so an overlay is not `nosuid,nodev`; `no-new-privileges`, `--cap-drop=ALL`
  and the seccomp profile (no `mknod`) keep set-id files and device nodes inert there. Editing the
  host folder while a staged session runs gives undefined results inside the sandbox; conflicts
  are caught at apply. On Podman 4.9.3 a `staged` folder with another filesystem mounted inside
  it cannot launch (the runtime refuses the overlay in the keep-id namespace; ARCHITECTURE §3.5).
- `brokered`: bind mount **read-only**; `fs_write`/`fs_delete` are performed by the broker on the
  host under `openat2` confinement and apply the `approve` globs. Use for "the agent may propose
  edits to my notes". Omitted globs mean `["**"]`; an explicit empty list is a `risky` warning
  when the matching tool is enabled. Glob syntax below.

In every mode the file tools act with the sandbox's permissions, not the broker's: the workspace
runs as the user's `uid:gid` without supplementary groups, so a file or folder reachable only
through such a group is refused `permission`, even for a brokered write the user would approve;
an object carrying a POSIX ACL is open to its owner only (accepted by the maintainer; ARCHITECTURE §4.3).
- **Glob syntax** (`approve.writes`/`approve.deletes`; Task 10). A glob is
  matched segment by segment against the target's canonical path relative to the mount: `**` as
  a whole segment matches zero or more segments (`notes/**` covers `notes` and everything under
  it); `*` matches any run of characters inside one segment, dotfiles included; `?` matches one
  character; every other character is literal, and case matters. Any match means the operation
  asks. The validator refuses (`invalid-value`) anything that would silently match less than it
  seems to: an absolute glob, `..`, `.` or empty segments, a trailing `/` (write `dir/**`),
  `[ ] { } \`, a leading `!`, `**` inside a longer segment (`**.md`: write `**/*.md`), control
  characters, a whitespace character (`char::is_whitespace`, a no-break space included) as the
  first or last character, and more than 256 bytes; the broker's matcher treats a refused glob
  as `**`, so it asks for every path. A space inside a glob is literal, and `summary()` shows
  each glob quoted on its own, so one glob holding `, ` cannot read as two. The broker denies
  (`bad-path`) a write or delete whose relative path is not canonical, before any glob is tried.
  Residual: on a case-folding or normalizing file system a narrowed glob can match less than the
  file system resolves; the default `["**"]` cannot.
- **Git metadata** (AMENDMENTS-02 B2(a), replacing the read-only hooks/config overlays of
  AMENDMENTS-01 §6.3). In an `rw` mount, every `.git` directory found by the launch scan is
  mounted as an overlay whose upper directory is session scratch, discarded at teardown, and
  every `.git` file (a worktree or submodule pointer) is bound read-only: git works inside the
  sandbox while the host's `.git` history, config, hooks and `commondir` stay byte-identical.
  Hooks or config a repository takes from its working tree (`core.hooksPath`, `include.path`,
  `.husky/`) are ordinary files in the writable folder and are not protected, nor is a `.git`
  created after the launch scan; `summary()` says so. The same holds for what a link inside
  `.git` points to in the working tree (a `.git/hooks` linked to a tracked folder): the link
  stays byte-identical, its target is writable, and the host runs what the sandbox wrote there.
  Commits made in a session are discarded and file changes arrive as uncommitted modifications;
  `summary()` says so. Every directory between the mount root and a nested `.git` entry is bound
  onto itself, so it cannot be renamed away from under its shield (`EBUSY`); the launch scan
  covers every `rw` mount (an `rw` mount without a scan is refused). More than 32 shielded
  entries in one `rw` mount, or a tree beyond the scan's bounds, refuses the launch with advice
  to use `staged`. In a `staged` mount the host is untouched anyway and nothing under a `.git`
  component is ever applied. Broker `fs_write`/`fs_delete` deny any path with a `.git` component,
  compared ASCII case-insensitively, in every mode (`protected-path`, #19). Residual: other
  spellings a file system may fold to `.git` (`.git.` or an 8.3 short name on a foreign file
  system) are not caught. The validator refuses an `rw`/`brokered`/`staged` mount whose realpath has a
  `.git` component or is (inside) a git directory by structure (`HEAD`, a file or a link, with
  `objects/` + `refs/`, links followed, or with a `commondir` file; i.e. bare repos, separate
  git dirs, shared stores and linked worktrees' git dirs; `protected-path`). `summary()` names what an `rw` mount
  cannot protect: `Makefile`, `package.json` scripts, `.vscode/tasks.json`, `.envrc`, new
  nested `.git` folders, and git repositories inside the mount that are not named `.git` (a bare
  `project.git`, a separate git dir).
- Mounts may not overlap on the host side (a `rw` parent would bypass a `brokered` child's
  approvals) and guests may not repeat or nest. Host overlap is judged by realpath and by
  directory identity (`st_dev`, `st_ino` of each root and its ancestors), whatever the two modes:
  a bind mount, or a second mount of the same filesystem, that reaches a folder another mount
  holds (the folder, or one containing it) is refused `overlap` like a nested path. A bind of a
  *subdirectory* is not seen (#17): a `rw` mount can then hold part or all of a `brokered` one.
  A folder bound on its own child is followed up to its real parents. A hard-linked file shared
  by a `rw` mount and a `brokered` mount is not an overlap either: a write through the `rw` name
  is not approved (#241). A root whose ancestors cannot all be searched, or whose walk does not
  reach `/` within 4096 steps, cannot be compared, and is refused `not-found`.
- Across live sessions (AMENDMENTS-02 B4), folders may overlap only when neither session mounts
  them `rw` or `brokered`; the launch is refused (`overlap`) otherwise.
- A Unix socket anywhere in a mount refuses the launch (`socket-in-mount`, RT-FS-13). Another
  filesystem mounted inside a mount refuses it too (`mount-beneath`, RT-FS-16).
- Host realpaths and guests may not contain `:`, `,` or control characters (they would be
  parsed as `podman -v`/`--mount` option separators). A host realpath that is not UTF-8 is
  refused (`path-chars`).

### HostRule
```yaml
- host: api.github.com            # exact hostname, or "*.example.com" (subdomains only), or "*"
  ports: [443]                    # default [443]; any port carries TLS only (D15)
```
Hosts are written canonically (lowercase ASCII/punycode, no trailing dot) or rejected. An exact
host (here and in `secrets[].inject.host`) has at least two labels: `localhost` or `intranet`
is rejected, since the proxy refuses such names and looks every name up absolute. A
wildcard that reaches hosts anyone can register counts as unrestricted and needs
`acknowledge_unrestricted_egress: true` like `"*"`: its base is a listed shared-hosting suffix
(`*.github.io`, `*.workers.dev`, `*.r2.dev`, `*.ngrok-free.app`, …), a parent of a listed entry
(`*.googleapis.com`), or a shared tree or anywhere under one, a provider whose registrable hosts
sit at any depth (`*.amazonaws.com`, `*.windows.net`, `*.s3.us-east-1.amazonaws.com`,
`*.web.core.windows.net`, `*.a.run.app`). The lists are two maintained constants,
`host::SHARED_SUFFIXES` and `host::SHARED_TREES` (curated: most entries come from the Public
Suffix List's private section, `co.uk`, `com.au` and `co.jp` from its registry section, and
`gradio.live`, `glitch.me`, `loca.lt` and `serveo.net` from neither; `host::SHARED_TREES`
states when an entry is a tree, and its exceptions); the
summary marks such a rule "anyone can register these". The lists are
curated, so a wildcard over a shared-hosting suffix they do not name is an ordinary rule
(TODO(#235): derive them from the Public Suffix List). Matching: lowercase, trailing dot
stripped; `*.example.com` matches `a.example.com` and `a.b.example.com` but **not**
`example.com` and **not** `example.com.evil.net`. IP literals in any form are always denied.
`"*"` matches any hostname but still goes through the IP-range filter (no
loopback/private/link-local/own/connected-network address; the classes in full: ARCHITECTURE
§7) and requires `acknowledge_unrestricted_egress: true`.

### SecretGrant
```yaml
- name: GITHUB_TOKEN              # must exist in the secrets store; values never appear in manifests
  inject:
    host: github.com              # exact hostname; wildcards and "*" are refused
    header: Authorization         # header name
    format: "Basic {basic}"       # exactly one of {value} or {basic}
    basic_user: x-access-token    # required with {basic}: {basic} = base64(basic_user:secret)
  expose_env: GH_TOKEN            # optional: placeholder env var in the workspace
```
Injection happens **only inside TLS the proxy terminates** (`ARCHITECTURE.md §7`): on `CONNECT` to a
grant host the proxy presents a leaf from a per-session, name-constrained CA, injects, and
re-originates TLS to the verified upstream. Allowed hosts without a grant are spliced untouched,
once the tunnel's first bytes are a TLS client hello naming the `CONNECT` host; anything else
ends the tunnel with an audited refusal (decision D15: only TLS-opened tunnels pass the proxy in
v1, on any port; what follows the hello is not inspected). Every plain-HTTP request, to a grant host or any other, is refused 405
`plain-http-unsupported` before policy (Task 8); credentials never travel over upstream plaintext.

The host must have its own **exact** rule in `network.allow` (a matching `*.github.com` or `*`
rule is not enough), and `network.mode` must be `proxy`. The same secret may be granted to
several hosts (e.g. Bearer for `api.github.com`, Basic for `github.com`), once per host. `header`
is an RFC 9110 token and may not be a proxy-owned header (`Host`, `Content-Length`,
`Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade`, `Expect`, any
`Proxy-*`); `Cookie` is allowed. `format` may not contain control characters (no CR/LF header
splitting). Each (host, header) pair may be injected by only one secret.

`expose_env: NAME` sets `NAME=sallyport-placeholder` (a public constant) in the workspace so tools
that refuse to start without a token proceed; the proxy overwrites the header. The name's last
`_` segment must be `TOKEN`, `KEY`, `APIKEY`, `PAT`, `SECRET` or `PASSWORD`; no segment may be
`FILE`, `PATH`, `DIR`, `CONFIG`, `CREDENTIALS` or `HOME` (a repo could ship a file named after the
placeholder and have it loaded as credentials); it may not start with `NPM_CONFIG_`, `GIT_` or
`SSH_`, and may not be a reserved variable (below). Two different secrets may not expose the same
name. `basic_user` and `format` are refused (without echo) if a word in them starts with a known
credential prefix (the word rule of McpServer, below).

### McpServer
```yaml
- name: git
  command: ["mcp-server-git"]
  env: {}                         # literal values only; secret-like names and values refused (below)
  approve: always                 # always (default) | never
```
The **broker** starts declared servers inside the **workspace** container (`podman exec -i`,
stdio), acts as their MCP client, relays only `tools/list`/`tools/call`, namespaces tools as
`<server>__<tool>`, audits every call, and applies `approve` (AMENDMENTS-01 §3.4, M4). Their tool
descriptions are untrusted text passed to the model.

Env names are split on `_` and refused when any segment (case-insensitive) is one of `TOKEN`,
`KEY`, `KEYS`, `KEYFILE`, `APIKEY`, `SECRET`, `SECRETS`, `PASS`, `PASSWD`, `PASSWORD`,
`PASSPHRASE`, `PWD`, `PAT`, `CREDENTIAL`, `CREDENTIALS`, `CREDS`, `AUTH`, `BEARER`, `COOKIE`,
`PRIVATE`, or ends with `TOKEN`/`KEY`/`SECRET`/`PASSWORD` (`ACCESSTOKEN`). A bare `PWD` is the
working directory and is allowed; so are `AUTHOR_NAME` and `KEYBOARD_LAYOUT`. A value, or an
MCP `command` element, with any word (split at every character but ASCII letters, digits, `_` and
`-`) starting `ghp_`/`github_pat_`/`glpat-`/`sk-`/`xox`/`AKIA`/`ASIA`/`hf_` … is refused and
never echoed. The prefixes are short, so an ordinary word that starts with one is refused too;
the error names the element. A token joined to the text before it by a letter, a digit, `_` or `-`
(`-p<token>`) is not seen: the rule catches a credential pasted by mistake and is no boundary.

**Reserved variables** (MCP `env` and `expose_env`, case-insensitive) change how the workspace
loads code, finds sockets or verifies TLS, and Sallyport sets the relevant ones itself: prefixes
`SALLY_`, `LD_`, `GIT_CONFIG`; anything containing `PROXY`, `CA_BUNDLE`, `CAINFO`, `CERT` or
`SOCK`; and `NODE_OPTIONS`, `BASH_ENV`, `ENV`, `PYTHONSTARTUP`, `PYTHONPATH`,
`NODE_TLS_REJECT_UNAUTHORIZED`, `PYTHONHTTPSVERIFY`, `GIT_SSL_NO_VERIFY`, `CURL_HOME`
(`invalid-value`).

A server's `command` runs at launch, without approval, inside the workspace (its mounts and
egress); only its tool calls are gated by `approve`. `summary()` therefore shows the command,
its env keys and a search path's value. Each argument is written between double quotes, escaped
to printable ASCII (`"` as `\"`, a backtick as `\x60`, so no argument closes the code span), and
the arguments are joined by one space inside backticks. At most 200 bytes of that text are shown,
built left to right and never cut inside an escape; an argument starts only when its quotes and
its first escape fit, and a cut argument keeps its closing quote. A cut is marked after the
closing backtick, as ` (cut here: inside argument K of N; B more bytes not shown)` when
argument `K` was cut short, or ` (cut here: before argument K of N; B more bytes not shown)`
when the arguments before `K` are whole and `K` did not start. `K` counts from 1, `N` is the
number of arguments, and `B` counts the argument bytes not shown (at least 1 after `inside`; 0
is possible after `before`, for empty arguments). Env keys follow in key order. The value of a
key that sets a search path (`PATH`, `LD_LIBRARY_PATH`, `LD_PRELOAD`; the `LD_` keys are refused
anyway) is shown as `KEY="value"`, quoted and escaped as an argument is, within its own 200
bytes, a cut marked after the closing quote as ` (cut here: inside the value; B more bytes not
shown)`: it decides which program the shown command starts. The directory a command name resolves
from may lie past a marked cut; the marker gives the bytes not shown. Other env values are not
shown (#380 lists the other search-path keys).

`summary()` escapes every string it takes from the manifest or the host to printable ASCII (the
alphabet of `sally_core::text`: `\\`, `\xNN` for controls and bytes that are not UTF-8,
`\u{…}` beyond ASCII), so no manifest text adds a line or drives a terminal. Mount realpaths
are quoted and escaped from their bytes (`"` as `\"`), the same form in the mount lines, the
`[direct-write]` line and the `[data-can-leave]` finding, which is built that way, so the
summary's first line and the validator's warning read alike. Hostnames, names and images are
shown bare; globs, MCP arguments and the injection header and format are quoted. Escaped is not
consentable by itself: the launch refuses any shown line holding an escape §1.2 names as
refused. `description` is not shown. Besides the gates above, the summary
names, with the default, each of `approvals.timeout`, `approvals.max_pending`,
`runtime.tmp_size` and `runtime.stage_size` that differs from its default, `model.gpu_layers` when it
is `all` or a number above 0, and, while a host is
reachable, each of `network.max_request_bytes`, `max_response_bytes` and `max_connections`. Each
secret's line names its injection header and format. A `staged` mount's line says when
`fs_write`/`fs_delete` change its copy without asking.

## 2. Built-in mount denylist (not overridable)

Resolved via `realpath` on both the rule and the candidate (rules are also matched in their
lexical form, so `/mnt/c` is refused even where it does not exist). `$HOME` comes from the
environment (passwd entry only if `$HOME` is unset or relative).

- **Root only** — the path itself is refused, descendants are fine: `/`, `$HOME`.
- **Subtree** — the path, anything inside it, **and any ancestor of it** are refused:
  - under each home: credentials (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.docker`, `.netrc.d`,
    `.password-store`, `.pki`, `.local/share/keyrings`, `.mozilla`, `.claude`, `.ollama`, `.m2`,
    `.azure`, `.terraform.d`, `.oci`, `.minikube`), config and Sallyport state (`.config`,
    `.local/share/sallyport`, `.var/app`, `snap`), caches (`.cache`, `.npm`), and anything the
    host executes or auto-loads (`.local/bin`, `bin`, `.local/share/applications`, `.local/lib`,
    `.cargo`, `.rustup`, `.vscode-server`, `.gradle`, `.nvm`, `.pyenv`, `.vscode`, `.vim`,
    `.emacs.d`, `.ipython`, `.oh-my-zsh`, `.bun`, `.deno`, `.volta`, `go/bin`, `go/pkg`,
    `.local/share/{pipx,uv,nvim,mise,pnpm}`) — a writable mount there is host code execution
    (THREAT_MODEL G4); and the default data and state homes, `.local/share` (user units, session
    services, completion scripts) and `.local/state`, whether or not `$XDG_DATA_HOME` or
    `$XDG_STATE_HOME` is exported. They come after every other rule, so a folder inside them
    with its own rule above is named by that rule;
  - `$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`, `$XDG_RUNTIME_DIR` (each when set, plus `sallyport/`),
    and `$XDG_STATE_HOME` when set (no `sallyport/` rule under it);
  - the folders the environment names, each when absolute: `$CARGO_HOME`, `$RUSTUP_HOME`,
    `$GNUPGHOME`, `$NVM_DIR`, `$PYENV_ROOT`, `$XDG_CACHE_HOME`, `$GOBIN`, `$DOCKER_CONFIG`,
    `$ZDOTDIR`, `$PNPM_HOME`, `$VOLTA_HOME`, `$BUN_INSTALL`, `$PYTHONUSERBASE`, `$PIPX_HOME`,
    `$PIPX_BIN_DIR`, `$UV_TOOL_DIR`, `$GRADLE_USER_HOME`, `$PASSWORD_STORE_DIR`, `bin` and
    `pkg` under each `$GOPATH` element (at most 32 folders), and every `$PATH` entry (at most
    256); past either bound the list is incomplete (below). Messages name the variable ("is
    inside /opt/go/bin (from $GOBIN)"). A folder named this way that is `/`, a home, or an
    ancestor of one is kept as a rule, so it refuses every mount under it (§6);
  - `/etc`, `/proc`, `/sys`, `/dev`, `/run`, `/var/run`, `/boot`, `/root`, `/mnt`,
    `/usr/lib/wsl`, `/tmp`, `/var/tmp` (`/tmp` holds other programs' Unix sockets — ssh-agent,
    X11 — and a read-only bind does not stop `connect()`, so it would be a path around SI-1);
  - the folder of each step of the link chain of each binary `config.toml` names
    (`sandbox.runtime_path`, `sandbox.podman_path`): the folder of the path as written, then of
    each link's target in turn, at most 40 links, ending at the folder of the file it resolves
    to: the host runs it on every launch. Messages lead with the setting, so a cut message
    keeps it ("sandbox.runtime_path: contains /home/u/tools/crun (the binary's folder): …").
    These folders are not read for links, and a folder that is `/`, a home or an
    ancestor of one is kept as a rule. `sallyd` takes them from the `config.toml` it read at
    start, the CLI from its own read of the same file. `sallyd` also holds, from its start until
    it restarts, the folder of the file it resolved and runs and the real form of each folder of
    the chain as it was then, so repointing a link while it runs frees none of them; when
    `sandbox.runtime_path` is unset, `sallyd` treats the default runtime's path the same way
    (its messages name it as "the default runtime (sandbox.runtime_path is unset)", and its
    rules come after the default data and state homes'). The CLI holds nothing, so `sallyd` may
    refuse a mount the CLI's own check accepted, never the reverse;
  - the Podman storage dirs (rootless graphroot and `/var/lib/containers/storage`) and, in
    `sallyd`, the graph and run roots its podman reported at start (the CLI keeps the two
    defaults); and every `filesystem.deny` entry. An entry with `..` is matched as text and as
    the kernel resolves it, which climbs from where a linked folder leads.

  **Windows drives (WSL).** On WSL a mount root that lies on a filesystem of type `9p` or
  `virtiofs` is refused `denylisted` wherever it is mounted, not only under `/mnt`: Windows
  drives and the WSL driver share are 9p there, newer WSL builds can serve drives over
  virtiofs, and the type alone does not tell a drive from another mount of that type. Other
  FUSE filesystems are not refused. The type is the one `/proc/self/mountinfo` gives the
  root's mount id (`statx` `STATX_MNT_ID` on a handle on the identified root, held open while
  the table is read), its part before any `.`, so `fuse.<subtype>` is never 9p or virtiofs.
  WSL is told by the kernel release naming Microsoft or by the `WSLInterop` entry under
  `/proc/sys/fs/binfmt_misc`; with the kernel release unreadable, the host facts cannot be
  gathered, so `sallyd` does not start and the CLI fails (2). Off WSL nothing is listed and the
  table is not read. On WSL a root is also refused when its type cannot be read: a kernel that
  gives no mount id (one older than 5.8), a table that cannot be read, is larger than
  1 MiB, is empty or cut short, or has no entry, more than one entry or a malformed entry for
  the mount; the message names the cause and never quotes the table. The check runs at
  validation and at the re-check: "resolves to "/data/win/proj", which is on a 9p filesystem
  (on WSL a Windows drive or share): never mountable", and the same with `virtiofs`. Not probed
  on a WSL that serves drives over virtiofs, nor on WSL1, whose drives are type `drvfs`, not
  listed; a WSL that neither signal shows (a kernel release without "microsoft" and interop off)
  keeps only the `/mnt` rule (#281).

  The ancestor rule is why `~/.local`, `/var`, `/usr`, and `/home` are refused: they really
  contain protected data. "Each home" is `$HOME` **and** the passwd home when they differ, so a
  wrapper that sets `HOME=/tmp/x` does not unprotect the real one.

**The way to a rule's folder.** A rule's path may lead through links. Each of them decides where
it ends, so a mount that contains one is refused too; a mount beside one is not. With
`~/bin -> ~/m1/bin -> ~/dot/bin` a mount of `~/m1` "contains /home/u/m1/bin, a link on the way to
/home/u/bin", with the rule's reason. Two other places decide it as well: the part where the path
stops because it is missing or cannot be read ("a missing or unreadable part on the way to": who
can make it decides what is there), and a folder the path leaves with `..` ("a folder on the way
to": a link in its place leads the `..` elsewhere). As the kernel does, at most 40 links are
followed; the next one is protected and ends the walk. This holds for every subtree rule, the
targets of links below included.

**Links out of protected folders.** A symlink inside a protected folder makes its target part of
what the host runs or loads (`~/.local/bin/t -> ~/tools/t/bin/t`, a stow `~/.config/gh ->
~/dotfiles/gh`), so its target becomes a subtree rule too: "contains /home/u/tools/t/bin/t, which
/home/u/.local/bin/t points to", with the reason of the folder that holds the link. When a
manifest has mounts, validation reads, to depth 2 (a folder's entries and its subfolders'
entries, never entering a linked folder): every home folder of the list above (the default data
and state homes included), `$XDG_CONFIG_HOME`, `$XDG_DATA_HOME` and `$XDG_STATE_HOME`, every folder the environment names except a `$PATH` entry outside the
homes, and each home's own entries, of which only dot names (`.bashrc`, …) are followed. Four
folders one level deeper than their base's scan reaches are read as roots of their own, under
the default and the exported base: `systemd/user`, `dbus-1/services` and
`bash-completion/completions` in the data home, `systemd/user` in the config home (more: #283).
A folder reached first as a subfolder is read again to depth 2 when it is on that list itself. The rule is
made from the link's text, joined (when relative) to the real path of the folder holding the link,
as the kernel resolves it, and also matches where that resolves: through a stow-folded
`~/.local/bin -> ~/dotfiles/bin` holding `t -> ../tools/t` the rule is `~/dotfiles/tools/t`, both
hops of `~/.bashrc -> ~/df/bashrc -> /data/x/bashrc` are protected, and a dangling link protects
its target before it exists. A link whose target is already inside a built-in, environment or
`filesystem.deny` rule adds nothing, unless its way there leads through a place that no such rule
protects.
Reading is bounded: at most 65 536 entries per validation, counted across all folders. Past that,
with more than 256 `$PATH` or 32 `$GOPATH` folders, or when a folder cannot be read (one that is
gone, not a folder, or that the user can neither list nor enter is skipped; one the user can
enter but not list refuses, as its files still run by name), validation fails with one
`denylist-incomplete` error at `filesystem` naming the folder, the bound or the variable; the
mounts are still checked against every other rule. A manifest with no mounts reads nothing, so it
never gets this error.

`denylisted` messages name the rule in words ("is inside /home/u/.ssh — credential folders are
never mountable"). There is no `cfg(test)` or feature-gated bypass of the denylist: tests move
their fixtures (under `target/`), never the wall.

Candidates whose root is a symlink, a file, or missing are refused. The root is judged as written
without a trailing `/`, repeated `/` or `.` components (`~/proj/` and `~/proj/.` are `~/proj`), at
validation and at the re-check: the kernel follows a final symlink of `x/` or `x/.`, so a linked
root written that way is still refused `is-symlink`. A candidate that contains a
*symlink to* a denylisted path (e.g. mounting `~/code` when `~/code/.ssh -> ~/.ssh`) is allowed:
symlinks inside a mount resolve inside the container rootfs, which is the point of RT-FS-03.

Rules also match by identity (RT-FS-14). Each rule records the `st_dev`/`st_ino` of its directory
and, for a subtree rule, of every existing ancestor and of every folder above a place on the way
to it. A mount root with one of those identities is
`denylisted` whatever its path: a bind alias (or a second mount of the same filesystem) of
`~/.ssh` "is the same directory as" it, and an alias of `~/.local` or of the home's parent
"contains" a protected folder. An alias of a directory *inside* a protected folder is not
detected: the same path-versus-filesystem ancestry gap as the overlap rule's re-review M-2
(open, optional: #17, #28).

`sallyd` validates when the session is created (`sessions.create`), so the denylist, link rules
included, is as of that moment. At launch the driver's scan re-opens every mount root without
following symlinks and refuses one that is no longer the same directory (`st_dev`/`st_ino`,
RT-FS-06). The library's own re-check, `ValidatedManifest::recheck_mounts`, rebuilds the
denylist (link rules included) and requires the same checks, realpath and directory as at
validation — otherwise `mount-changed`/`is-symlink`/`denylisted`; the launcher does not call it
yet (TODO(#231)).

## 3. Enforcement points (field → who enforces → when)

| Field | Enforcement point | Moment | Failure behavior |
|---|---|---|---|
| `apiVersion`, `kind`, unknown fields | `sally-core::manifest::parse` | load | reject with field path |
| `name` | parse | load | reject |
| `runtime.image`, `harness.image` | validator (pinned) + `sallyd::sandbox::images` (`--pull=never`) | validate + launch | refuse unpinned refs; refuse if the digest is not present locally; refuse an image whose contract label is not this `sallyd`'s number (`image-mismatch`, §4, which says what needs none); refuse an image with an `Entrypoint` (`config-mismatch` on `process.args`, until #117); a named image must carry the relay (`sally-shim`) at `/opt/sallyport/sally-shim`, the container's entry, and a harness image its command at `/opt/sallyport/harness`: an image without them (one built for the old `/opt/sallyport/entry`) fails at start: the container is gone, the start refused when that is seen within the launcher's grace, otherwise the session ended `relay-lost` by its exit watch |
| `runtime.cpus/memory/pids` | `sallyd::sandbox` → `podman create --cpus --memory --pids-limit`; the watchdog's cgroup observer re-reads `pids.events` `max` and `memory.events` `oom_kill` every 1 s (#27) | launch + runtime | out of range → reject at validate; the kernel refuses the fork or OOM-kills inside the container, the session runs on, audit `session.resource_limit` reason `pids-max` / `oom-kill` with the counter's value; launch refused `cgroup-events` if the files cannot be opened |
| `runtime.timeout` | `sallyd::session` timer, counted from the workspace's `podman init` → `podman kill`; backstop: `--timeout <runtime.timeout + 689 s>` on the `create` of each of the session's containers, enforced by conmon from `podman init` without `sallyd` (#92, RT-AG-16) | runtime | session stopped, audit `session.timeout`; a container whose `sallyd` was killed outright is killed by conmon at the backstop and removed (`--rm`), with no entry |
| `runtime.tmp_size/tmp_exec` | `podman create --tmpfs /tmp:…` | launch | a full `/tmp` returns ENOSPC; contained, not audited (a tmpfs has no kernel event) |
| `runtime.stage_size` (soft) | `sallyd::sandbox` disk watchdog: when the state filesystem's usage grows past the session's headroom, `podman pause`, walk the staged and `.git` overlay upper dirs (10 s deadline), `unpause` → `podman kill` + `rm` until gone; launch needs the floor plus `stage_size` free | launch + runtime | session killed, audit `session.resource_limit` (before the kill, which waits 1 s at most for it; `session.kill_failed` if the first kill fails); staged data kept |
| (no field) free-space floor, `max(4 GiB, 5 %)` | `sallyd::sandbox` floor, two threads for each session that no stall of the daemon's loop delays: `fstatfs` every 250 ms of every filesystem the sandbox can write to, itself or through the broker (state, `rw` and `brokered` mount roots), and the audit log's directory (every session); the broker's file tools check the floor before each write (`tools::fs::write`) | launch + runtime + each broker write | below the floor: container frozen, or killed if the freeze is not confirmed, within 0.5 s (within about 5 s when a filesystem is slow or does not answer), then audit `session.resource_limit` reason `disk-floor` with what was done (`held`), and session killed; launch refused `disk-floor`; a broker write refused `disk-floor` |
| `model.ref` | validator (its form, §1); then `sallyd::rpc` (`control_engine.rs`), for a create that names a model of the library: `any` takes that model, `library://<its SHA-256>` that one only; a name is not resolved yet (TODO(#210)). Before them `sally run` (`pick.rs`, §1.2), against its `--model` | `sessions.create`, before the file is hashed | create refused `model-ref` + audit `session.refuse`; by `sally run`: exit 1, nothing sent |
| `model.context` | validator (its range); then the same, from the hand-off's own parse (`sally_core::model::fit`): the engine's context is this, lowered to the model's training context; the engine's memory for it may be 75% of the host's, and with `gpu_layers: all` no more than `[gpu] memory` in `config.toml` either | `sessions.create`, after the hand-off | lowered: the reply and `session.start` name the context used; an estimate over either bound, or a header that does not say what an engine needs: refused `model-unfit` + audit `model.refuse` |
| `model.gpu_layers` | validator (its range); then `sallyd::rpc` (`control_engine.rs`, `place_of`), for every create, whatever its model: `auto` and 0 are the processor, and no update changes that; a number above 0 is refused; `all` asks for the graphics card and is refused for a session with no model of the library, without `[gpu] memory` in `config.toml`, and for a model that `[gpu] models` there does not name; a model that passes these and fits `[gpu] memory` (the row above) is started on the card, in the image `inference-gpu` of `images.lock`, and never on the processor instead; `check_argv` requires `-ngl 0` of an engine on the processor, and the card's own words, its one device and its driver's five files of one on the card (ARCHITECTURE §3.3). The summary has a line for `all`, and one for a number above 0 that says it will be refused | `sessions.create`, before the file is hashed; the card itself at the engine's launch | create refused `gpu-unsupported`, or `gpu-model` for a model not named + audit `session.refuse`; at the launch `gpu-unsupported` or `gpu-driver` + audit `sandbox.refuse` |
| `model.context` (token limit) | `sallyd::llm` (`body::check`): a request's `max_tokens` / `max_completion_tokens` above it is refused (and 0 always is); absent, the backend is given `model.context` as the bound. For a model of the library it is the engine's context (the row above) | each `llm.sock` request | 400 `token-limit` (0: `bad-value`) + audit `llm.deny` |
| `filesystem.mounts[].host` | validator (realpath, denylist, is-dir, not-symlink, filesystem kind on WSL) **and again** at launch: the launch scan re-opens the root without following symlinks and compares `st_dev:st_ino`, pins are re-checked before `podman init`, and bind mounts are compared inside the container after `init` (ARCHITECTURE §3.5). Validation only: the mounts of one manifest may not overlap, by path or by directory identity (§1, Mount); the launch re-checks each root's identity, not the overlap | validate + launch | reject / `sandbox.refuse` / `sandbox.mount_mismatch` |
| `filesystem.mounts[].guest` | validator (`/workspace/…`, no `..`, unique) | validate | reject |
| `filesystem.mounts[].mode` | workspace `podman create` (`sallyd::sandbox::workspace_argv`): bind `ro`/`rw` with `nosuid,nodev,bind` (non-recursive); `brokered` → `ro` + broker `fs_*`; `staged` → `:O` overlay with upper/work in session scratch | launch + each `fs_*` call | EROFS in workspace; `fs_write`/`fs_delete` denied on `ro` (`read-only`); on `staged` they land in the overlay's upper directory; in every mode a call the sandbox's `uid:gid` could not make by mode bits is `permission` |
| `filesystem.mounts[].approve` | validator (glob syntax, §1 Mount) + `sallyd::approvals` glob match on canonical relative path; omitted = `["**"]` | validate + each brokered write/delete | reject; pending → approve/deny |
| git metadata (AMENDMENTS-02 B2(a)) | validator (no writable mount inside `.git`); `.git` directories in `rw` mounts as overlays over session scratch, `.git` files bound read-only (argv builder, Task 6a; launch scan, Task 6b); broker `fs_write`/`fs_delete` | validate + launch + each call | reject / EROFS / `protected-path` |
| `filesystem.deny` | validator adds to denylist | validate | reject |
| `network.mode` | `none` → no shim, no `net.sock`; `proxy` → shim started, `net.sock` mounted, proxy env set | launch | — |
| `network.allow[]` | `sallyd::egress::policy` on every CONNECT request (v1 has no absolute-form forwarding: 405 `plain-http-unsupported`); for a spliced host, `sallyd::egress::server::splice` with `egress::hello` on the tunnel's first bytes (a TLS client hello naming the `CONNECT` host, D15) | each connection; each spliced tunnel's first bytes | HTTP 403, audit `egress.deny`; in a spliced tunnel, after its `200`: closed with no reply, audit `egress.deny` (`not-tls`, `server-name-mismatch`) or `egress.limit` (`hello-too-large`, `hello-timeout`) |
| `network.acknowledge_unrestricted_egress` | validator | validate | reject if `*` without ack |
| `network.max_connections` | `sallyd::egress::server` admission of each admitted connection (one within the session's admission rate, 20/s with bursts of 40; a connection over the rate is closed unread and counted in `egress.shed`), decided and audited at accept before any byte is read; after the 429 is written the proxy discards, unparsed, what the client still sends (at most 256 KiB, at most 1 s), then closes | each connection | 429 `too-many-connections`, audit `egress.limit` |
| `network.max_request_bytes`/`max_response_bytes` | `sallyd::egress::server::intercept` body caps (Task 9a-2: intercepted requests only; a spliced tunnel is opaque; body bytes after chunk decoding, per message); `sallyd::tools::fetch` also applies both to a fetch on either route: the request body at prepare, the returned body (also ≤ 1 MiB) at run (#75) | each intercepted request and response; each fetch | 413 request / 502 response, audit `egress.limit`; a fetch: `denied: request-too-large`, or the body cut with `truncated: true` |
| `secrets[].name` | validator checks the store's names (`sally_core::secrets::StoreNames`, read afresh for each validation by `sallyd` and the CLI alike, #99); `sallyd::egress::inject` reads the grants' values from the store at launch (Task 9a-3) | validate + launch + each matching request | reject if missing; a store that cannot be read is `session.refuse` `secret-store` over `control.sock` (exit 2 in the CLI), never a missing name; at launch `sandbox.refuse` `secret-missing` (`secret-store` when the store cannot be read) |
| `secrets[].inject.host` | validator (exact host, must be allowed) + inject (a grant's credential is set on its own host only; every intercepted response is redacted with every secret of the session, and its `egress.response` entry names the secrets redacted and the bytes) | validate + launch + request | reject; at launch `sandbox.refuse` `secret-filler` when the session's forms hold every filler candidate |
| `secrets[].inject.header/format/basic_user` | validator + inject (TLS-terminated grant hosts only; every client copy of the header is dropped, then the grant's value set once the request is audited; `{basic}` renders RFC 7617's padded base64 of `basic_user:secret`, Task 9b; the placeholder and `basic_user` pairing is checked again at launch) | validate + launch + request | reject; plain HTTP to any host → 405 `plain-http-unsupported`; a grant that cannot be injected → `sandbox.refuse` `secret-grant` |
| `secrets[].expose_env` | validator (name rule) + workspace `--env NAME=sallyport-placeholder` | validate + launch | reject |
| `tools.builtin` | `sallyd::tools` per session: `tools/list` shows the granted tools; the grant is checked before arguments or paths (Task 11); `fetch` is listed only when the session has a way out through its proxy (`network.mode: proxy`, #75); a session granting `fetch` loads the upstream trust roots at launch and is refused without them (#75) | each `tools/call` on `agent.sock` | `isError: true`, `denied: tool_not_granted` (a granted `fetch` without a way out: `tool_unavailable`), audit `tool.deny` |
| `tools.shell` | `sallyd::tools::exec` → `podman exec` after policy; 300 s and 64 KiB per stream, the call killed past the limit | each shell call | deny / pending / run |
| `tools.destructive_requires_approval` | pattern tagger `sallyd::tools::tag` (Task 11), its verdict an input to `sallyd::approvals` | each shell call in `allow` mode | pending if tagged, or if no tagger ran |
| `tools.fetch_writes` | `sallyd::tools::fetch` → `sallyd::approvals`; the ticket binds the method, the canonical URL, the harness's headers and the body, never an injected credential's value (#75), and the names of the credentials the proxy will add, which the prompt shows before the URL; the run sends nothing if the host's grants no longer name exactly those; headers the proxy would drop are refused at prepare, so the prompt shows only what is sent | each non-GET/HEAD fetch, and each GET/HEAD with a body, a method-override header (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) or body framing (`Content-Length`, `Transfer-Encoding`) | pending if `approve` |
| `tools.acknowledge_unapproved` | validator (`ack.rs`); launch audit `manifest.acknowledged_risk` | validate + launch | reject if needed and unset |
| (no field) the manifest file's place and the launch consent | `sally` CLI (`consent.rs`; `sally_core::manifest::ManifestPlace`, `check_place`, `check_hosts_as_written`), §1.2 | `session start` / `sandbox run` / `sally run` | refuse (exit 1; 2 for a malformed flag, or a manifest, secrets store or host environment that cannot be inspected or read), nothing sent to `sallyd` (`sally run`: no `sessions.create`) |
| (no field) what the validation accepted | `sallyd::session` (`accepted.rs`): `manifest.acknowledged_risk` per acknowledgement, one `manifest.warn` | launch, before `sandbox.launch` | a failed append refuses the start; nothing launched |
| `tools.mcp[]` | env-name filter in validator; broker MCP gateway (M4) | validate + each relayed call | reject secret-like env; pending if `approve: always` |
| `[data-can-leave]` | validator warning + `summary()` first line + UI | validate | warning (never blocks) |
| `approvals.timeout/max_pending` | `sallyd::approvals`; new prompts also limited to one per 2 s, burst `max_pending` (ARCHITECTURE §4.2) | each request | expire → deny; over either bound → `denied: approval-flood`, one `approval.deny` each + one `approval.flood` per episode |
| `audit.level` | `sally-core::audit` filter | each event | — |
| `audit.record` | validator (`rest.rs`), for the two settings it cannot stand beside; `sallyd::session`, for what the create and the live sessions decide | validate + launch | reject; refuse, nothing launched |
| `policy.*` | parsed, ignored (v1) | — | — |

## 4. Validation output

`sally manifest validate m.yaml` exits 0 for a valid manifest: its warnings, then the line
`valid (sallyd checks again when a session starts)`, on standard output (1 instead if one of
those lines fails the CLI's clean-check, or if a launch could not show its block, §1.2, which
standard error then names). It prints no summary: `sally manifest summary` does
(§1.2). A rejected manifest exits 1 with every error and warning on standard error; a manifest,
host facts or secrets store that cannot be read exits 2. The errors look like:

```
error: filesystem.mounts[0].host: is the home directory root (denylisted) [denylisted]
error: secrets[0].inject.host: host must be exact (no wildcards) [not-exact-host]
error: network.allow[2].host: "*" requires network.acknowledge_unrestricted_egress: true [unacknowledged-wildcard]
error: tools.acknowledge_unapproved: shell: allow with destructive_requires_approval: false runs every command without approval; add "shell" to tools.acknowledge_unapproved to accept this [unacknowledged-risk]
warning: tools.shell: "allow": shell commands run without approval unless tagged destructive [risky]
```

All errors are reported at once. Diagnostics are single-line (control characters become
spaces); a diagnostic's path and its message are each at most 300 characters, the cut marker
included (a cut one ends in `...`). Text from the manifest that fails its own check is never
echoed: the path names the field (an MCP `env` key that is not a valid name by its place among
the keys, in name order; in a schema error, a map key that is not a plain name as `<key>`) and
the message gives the reason, with what the schema expected. Paths the filesystem gives (a mount's
realpath, a denylist rule's folder) are shown whole. As a second line, token-looking values (20
or more characters with a digit and no space, slash or backslash) are masked before the cut: in
the message when it quotes them (in `"…"` or backticks), in the path as any dot-separated
segment, so a credential pasted into the wrong field does not reach the UI or the audit log. The bracketed code is stable (tests and the UI match on it,
never on message text); the field path uses `a.b[0].c` form.

| Code | Meaning |
|---|---|
| `too-large` | input over 256 KiB |
| `syntax` | not YAML, or a forbidden YAML feature (anchor, alias, merge key, tag, duplicate key, 2nd document) |
| `schema` | unknown/missing field, wrong type, unknown enum value |
| `invalid-value` | malformed string (name, path, glob, env name, model ref, …) |
| `out-of-range` | number/size/duration/list length outside its range |
| `denylisted` / `is-symlink` / `not-directory` / `not-found` / `path-chars` | mount host checks (§2) |
| `denylist-incomplete` | the built-in denylist could not be completed on this host: the link scan passed its 65 536-entry budget, `$PATH` names more than 256 folders or `$GOPATH` more than 32, or a folder could not be read or can be entered but not listed (§2); at `filesystem`, only when the manifest has mounts |
| `guest-path` | guest not a clean path under `/workspace/` |
| `duplicate` / `overlap` | repeated entry / overlapping mounts |
| `not-pinned` | `runtime.image` / `harness.image` without a digest |
| `bad-host` / `ip-literal` / `not-exact-host` | hostname malformed or too broad / IP literal / wildcard where exact is required |
| `unacknowledged-wildcard` | `"*"` without the ack flag |
| `network-disabled` | secrets with `network.mode: none` |
| `secret-missing` / `secret-host-not-allowed` | name not in store (at validation; at launch also a `sandbox.refuse` reason, Task 9a-3) / no exact allow rule for the inject host |
| `secret-store` / `secret-grant` / `secret-filler` | launch refusals (`sandbox.refuse`, Task 9a-3): the secrets store cannot be read / a grant whose format and `basic_user` do not pair (exactly one placeholder; `basic_user` exactly with `{basic}`), whose header or rendered value cannot be sent, two grants on one header of one host, or a form of the secret too long to redact / every redaction filler candidate occurs in a form of the session's secrets (names no secret). (`basic-unsupported`, Task 9a-3's refusal of `{basic}`, was deleted in Task 9b.) |
| `secret-like-env` | MCP env name looks like a secret |
| `bad-header` / `bad-format` | injection header/format invalid |
| `mount-changed` | launch-time re-check: mount root replaced since validation; or replaced between its own check and the walk of its ancestors during validation |
| `digest-mismatch` | launch refusal (`sandbox.refuse`): the pinned image is not in local storage, or the local image does not carry the pinned digest (`sallyd::sandbox::images`); images are never pulled |
| `image-mismatch` | launch refusal (`sandbox.refuse`): an image that is a bundled default, an inference image, or one of which `images.lock` names a digest (podman can list two for one image), does not carry this `sallyd`'s contract number in its label `sallyport.contract`; any other image that a manifest names has that label with something else than this number (it needs no label; an old bundled image has it, and so has one that starts from a bundled image); or the image's config is not what podman prints or is over 64 KiB (a podman command that fails is `podman`). Run `make images`, then `make images-install`, then restart `sallyd`, name the new digest in a manifest that names the old one, and make an image that was made from a bundled one again. When the label's number is the higher one, `sallyd` is the older of the two and these steps do not help: update your own checkout, build `sallyd` and `sally` from it, then restart `sallyd`, or name another image. The refusal's text says which case it is |
| `engine-mismatch` | launch refusal (`sandbox.refuse`) of an inference launch: `images.lock` names no engine commit or another one than the model checks were written for, or the image's label `sallyport.engine-commit` is missing, malformed or another commit, or the image has the label `sallyport.engine-kind` of the graphics card's engine; run `make images`, then `make images-install`, then restart `sallyd`. For an engine on the graphics card the image must have that label with the value `card`; run `make images-gpu` in place of `make images` |
| `engine-config` | launch refusal (`sandbox.refuse`) of an inference launch: the image holds something at a path where the engine, or on the graphics card its loader or the driver's libraries, would read a setting or a library, or such a path is not reached without a link (ARCHITECTURE §3.3) |
| `gpu-unsupported` / `gpu-driver` | launch refusals (`sandbox.refuse`) of an engine on the graphics card: this host does not give the card's device and the driver's folders as WSL does, or the device is another one than was found / the driver's folder or one of its five files is not as it must be, or is another one than was found, or they were not read in time, or the kernel had no memory to read them, or an earlier look at them has not ended: restart WSL after a driver update, and when trying again does not help (ARCHITECTURE §3.3). `gpu-unsupported` is also the refusal (`session.refuse`) of a create, §3 |
| `gpu-model` | refusal (`session.refuse`) of a create with `gpu_layers: all`: `[gpu] models` in `config.toml` does not name its model (§3); the model is not read |
| `no-default-image` | launch refusal (`sandbox.refuse`): the manifest names no `runtime.image` and `images.lock` names no bundled workspace image (no lock, or no `workspace` entry); nothing is reserved or created. Also the refusal (`session.refuse`) of a create that names a model of the library, when `images.lock` names no `inference` image, or with `gpu_layers: all` no `inference-gpu` image; the model is not read |
| `storage-root` | launch refusal (`sandbox.refuse`): podman's graph root is not inside its data home, or its run root not inside its runtime directory, or a root or directory cannot be resolved or is unset (`sallyd::sandbox::storage`) |
| `core-pattern` | launch refusal (`sandbox.refuse`): the host gives the dump of a crashed program to a socket (`/proc/sys/kernel/core_pattern` begins with `@`), for which the kernel looks at no core limit, or the setting is there and cannot be read; `sallyd` reads it before the first podman command of every launch and, for the same reason, does not start on such a host (`sallyd::daemon::startup`) |
| `unacknowledged-risk` | an `acknowledge_*` flag is needed (§1.1) |
| `protected-path` | writable mount inside `.git`; also the broker's denial code for protected-path writes |
| `socket-in-mount` | launch-time bounded scan found a Unix socket in a mount tree (sandbox driver, task 6) |
| `data-can-leave` | private data and an outward channel coexist (warning) |
| `inconsistent` | warning; an error for a stale acknowledgement (§1.1) and for `audit.record` beside a setting it cannot stand with |
| `risky` | warning only |

TODO(#58): export `Code` through `sally-proto` (`ts-rs`) so the UI gets the code set as a
generated type. Deferred from Task 7 to M5 (a Task 7 design decision).

## 5. Example manifests

See `manifests/examples/`:
- `chat-only.yaml` — no mounts, no network, no tools. The safest possible session.
- `coding-agent.yaml` — one `staged` project mount, PyPI/GitHub egress, GitHub token injected
  (Bearer for the API, Basic for git over HTTPS, placeholder `GH_TOKEN`), shell with approval.
  `[data-can-leave]`.
- `demo.yaml` — a first task for `sally run`: one `staged` mount of a folder of its own, shell with
  approval, no egress, no secret. No finding.
- `web-research.yaml` — search API key injected, unrestricted egress (acknowledged), a `brokered`
  notes directory whose writes need approval, no shell. `[data-can-leave]`.

## 6. Known limitations

- **No borrowed groups; ACL objects are owner-only** (by design, accepted by the
  maintainer). The file tools act with the sandbox's permissions in every mount mode (§1,
  Mount). The workspace runs as the user's `uid:gid` without supplementary groups. So a file or
  folder reachable only through one of the user's other groups is refused `permission`, even for
  a brokered write the user would approve. An object that carries a POSIX ACL, or whose ACL
  cannot be read, is treated as open to its owner only. The ACL's named entries are not
  honoured. In practice, brokered writes to group-shared folders are narrower than the user's own
  access. Mount a folder the user owns, or one whose mode bits grant the access directly.
- **Links out of protected folders are read when the session is validated, to depth 2 (§2).** A
  link made later, one deeper than depth 2, one inside a linked folder, a non-dot entry of a home,
  and a link in a `$PATH` folder outside the homes (`/usr/local/bin/x -> ~/code/x`) are not
  followed (THREAT_MODEL §6).
- **A large protected folder can refuse every manifest with mounts.** A listed folder, or one of
  its subfolders, holding tens of thousands of entries (a cache subfolder with a file per item)
  can take the scan past the 65 536 entries it reads; validation then fails `denylist-incomplete`
  naming the folder. Clear or shrink that folder, or move it out of the listed folders; manifests
  without mounts are not affected.
- **An environment variable or link that names `/`, a home, or an ancestor of one refuses every
  mount under it** until it is changed (`CARGO_HOME=$HOME`, a `$PATH` entry equal to a home, an
  exported `ZDOTDIR=$HOME`, `PYTHONUSERBASE=$HOME/.local`, which refuses everything under
  `~/.local`). The message names the variable or the link; for the last two, unset the variable
  (the default is the same place). Such a variable's folder is also read whole, every entry and
  not only dot names, so a large home can use up the budget and refuse mounts outside it too
  (`denylist-incomplete`).
- **A binary `config.toml` names directly under `/` or a home refuses every mount under it**
  (`runtime_path = "/crun"` makes `/` a rule); the message names the setting. Keep a configured
  runtime or podman in a folder of its own (the default runtime's own folder is already a rule,
  and `sallyd` holds its link's target as well). The same holds for a default runtime path the
  user linked to a file directly under a home: `sallyd` then refuses every mount under that
  home, naming it as "the default runtime (sandbox.runtime_path is unset)".
- **The denylist follows the binary `sallyd` runs.** The folders `sallyd` held at its start (the
  folder of the file it runs, and the real form of each folder of its link chain) stay rules
  until it restarts, even after a link is repointed. Restart `sallyd` to free them.
- **A folder the user can enter but not list (mode `--x`) inside a listed folder refuses every
  manifest with mounts** (`denylist-incomplete`, naming it), since its files still run by name
  and its links cannot be read. Make it listable, or remove it.
- **A tool folder moved by a variable that is not on the §2 list is not a rule** (#232). List it
  in `filesystem.deny`. Nor is a listed variable's value that is not absolute, even where the
  tool expands it itself (a literal `~/…` or a relative `$PIPX_HOME`, which pipx expands).
- **The environment that counts is `sallyd`'s own, read once when it starts.** A variable set
  only in the user's shell is not seen, so a daemon started with a minimal environment has fewer
  environment rules than the shell. `sally manifest validate` uses the CLI's environment and is
  advisory.
