# Sallyport — Threat Model

**Status:** v1 baseline. Every mitigation below maps to a component and to a red-team test ID
(`tests/redteam/REDTEAM_SUITE.md`). A mitigation without a test is a claim, not a control.

## 0. One-paragraph summary

Sallyport runs untrusted model files and untrusted agent code on a trusted single-user machine.
We assume prompt injection **will** succeed and the model **will** eventually try to do the worst
thing it can. Security therefore comes from architecture: two isolated zones (inference, agent)
that have *nothing* except what the manifest grants, connected only through a trusted broker on
the host that enforces the manifest, injects credentials, proxies egress, gates destructive actions
behind human approval, and logs everything to a tamper-evident audit trail. Model behavior is
never a control.

## 1. Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Host filesystem outside granted mounts (code, documents, `~/.ssh`, browser profiles, Windows drives wherever they are mounted, `/mnt/c` among them) | Primary theft/destruction target |
| A2 | Credentials in the secrets store (HF token, GitHub token, API keys) | Theft → lateral movement, cost, impersonation |
| A3 | Granted workspace contents | The agent legitimately edits these; integrity matters (approvals) |
| A4 | Model library blobs | Integrity (tampered weights) and the fact that they are *inputs to a C++ parser* |
| A5 | Audit log | Forensics; without integrity the rest is unprovable |
| A6 | Approval decisions | The user must approve what they *think* they are approving |
| A7 | Host OS integrity / persistence | No code execution as the user outside a sandbox, no autostart, no implant |
| A8 | Network identity and bandwidth | No exfiltration, no pivot, no DDoS participation |
| A9 | GPU, CPU, RAM, disk availability | DoS resistance; a stuck 16 GB VRAM allocation is a usability failure |
| A10 | Conversation content, a harness's task included | Local-only by default; nothing leaves unless a manifest allows a destination |

Beside A10, what a sandbox learns about the user and the host is carried out the same way: the
account entry Podman writes into the container's `/etc/passwd` under `keep-id`, and the host
paths of bind sources and overlay layers in the container's mount table (§6).

## 2. Trust zones and boundaries

```mermaid
flowchart TB
    subgraph Z0["Z0 · User (trusted, fallible)"]
        U[Human at keyboard]
    end

    subgraph Z1["Z1 · Host TCB (trusted): sallyd + CLI (with sally-keys) + Tauri UI"]
        UI[Tauri UI / sally CLI]
        B[sallyd broker<br/>manifest · policy · approvals · audit]
        EP[egress proxy + token proxy]
        SEC[(secrets store<br/>0600)]
        LIB[(model library<br/>content-addressed, 0444)]
        AUD[(audit log<br/>hash-chained JSONL)]
        PM[podman rootless + crun]
    end

    subgraph Z2["Z2 · Inference zone (semi-trusted code, untrusted data)"]
        LS[llama-server<br/>one session's · no GPU yet · network=none · RO weights · no secrets]
    end

    subgraph Z3["Z3 · Agent zone (untrusted): two roles, never sharing fs, namespace or socket dir (SI-2)"]
        subgraph WS["workspace"]
            W[workspace container<br/>no GPU · network=none · mounts per manifest]
            SH[sally-shim<br/>127.0.0.1:3128 → net.sock]
        end
        subgraph HA["harness"]
            H[harness + MCP servers<br/>no GPU · network=none · no mounts · no egress]
        end
    end

    EXT1[(Hugging Face Hub)]
    EXT2[(Internet · allowlisted hosts only)]
    EXT3[(Model authors · harness authors · MCP authors — untrusted)]

    U <--> UI
    UI <-->|control.sock JSON-RPC| B
    B --> PM
    PM -.launch.-> LS
    PM -.launch.-> W
    PM -.launch.-> H
    B <-->|infer.sock| LS
    H <-->|agent.sock JSON-RPC tools| B
    H <-->|llm.sock model| B
    H -->|out.sock its own output| B
    B -->|tools act in the workspace| W
    SH -->|net.sock stream| EP
    EP --> EXT2
    B -->|HF token on host only| EXT1
    EXT1 -.weights.-> LIB
    LIB -.RO bind mount.-> LS
    SEC -.values never leave Z1.-> EP
    B --> AUD
    EXT3 -.supply.-> LIB
    EXT3 -.supply.-> H

    classDef trusted fill:#e8f4e8,stroke:#2d7a2d
    classDef semi fill:#fff4e0,stroke:#b8860b
    classDef untrusted fill:#fde8e8,stroke:#b22222
    class UI,B,EP,SEC,LIB,AUD,PM trusted
    class LS semi
    class W,H,SH,EXT1,EXT2,EXT3 untrusted
```

### Boundary rules (the invariants)

| ID | Invariant | Enforced by |
|---|---|---|
| SI-1 | Every sandbox is launched with `--network=none`. There is no interface except loopback. The only path to any network is a Unix socket to `sallyd`. | sandbox driver (`sallyd::sandbox`) |
| SI-2 | Three roles that never share a filesystem, namespace or socket directory: inference (the only role that may get a GPU, and none does today, #116; read-only weights, one socket), workspace (manifest mounts and the egress socket; no GPU, no model or tool socket), harness (model socket, tool socket and the socket of its own output only; no mounts, no egress, no GPU). An inference instance belongs to one session, carries its id and ends with it. | sandbox driver profiles; for the instance, the launcher's model slot and the session layer |
| SI-3 | Secret *values* live only in `sallyd` memory and the 0600 store — never in env, files, argv, logs, or any socket a sandbox can read. The per-session interception CA key is a secret under this rule. Credentials are injected only inside TLS that the proxy terminates and re-originates to a verified upstream. | secrets module, token proxy, audit redaction |
| SI-4 | Every tool call, egress connection, approval, launch and model import produces an audit entry recording the decision before the action's effect is visible to the caller; `audit.level` controls detail, never coverage. Every command run and every file changed in a mount on the harness's behalf is such an entry. Sandboxes cannot reach the audit log. | the broker's request pipeline; for a model's import, pull and removal the library's gate, asked before the change is visible, and for a pull `model.pull` before its first lookup of the Hub |
| SI-5 | Every action the manifest routes through the broker — `shell` in `approve` mode, destructive-tagged `shell` in `allow` mode, `brokered` writes and deletes matching their approve globs, `fetch` writes in `approve` mode, MCP tools with `approve: always` — executes only after a human approves the exact canonical request. Approval IDs are single-use; timeout = deny. A manifest widens the blast radius only through explicit settings that `summary()` names in plain words, never by omission. Every manifest field is classified for the summary, and each classed as named when it differs from its default has a test that it is (RT-MAN-05); the classification is a hand-written table in that test, and the test is a tripwire on the schema and that table, not on summary code; the summary does not show an MCP server's `env` values (its keys are shown), except a search path's (`PATH`, `LD_LIBRARY_PATH`, `LD_PRELOAD`), shown quoted and escaped and capped at 200 bytes with a marked cut, nor the `description` (MANIFEST_SPEC §1, the summary paragraphs). | approvals module |
| SI-6 | Model files reach an engine only after: extension allowlist → magic bytes → strict bounded header parse in Rust → SHA-256 recorded (and matched to publisher hash when available) → stored immutable. Pickle-family files are refused, never opened. | the model and library modules at import (`sally-core::model`, with the engine's key types in `model::gguf::keys`, and `sally-core::library`), and again at each launch by the library's hand-off (`library::handoff`), the only way to the launch's model value |
| SI-7 | Manifests are strict (`deny_unknown_fields`); the built-in mount denylist (`/`, `$HOME` root, `~/.ssh`, `~/.config/sallyport`, `~/.local/share/sallyport`, the default data and state homes `~/.local/share` and `~/.local/state`, the folder of each binary `config.toml` names, `/mnt/*`, on WSL every root of type `9p` or `virtiofs`, `/etc`, `/proc`, `/sys`, `/dev`, `/run`, `/var/run`; the full list is MANIFEST_SPEC §2) cannot be overridden by any manifest. The denylist is enforced at validation; at launch the launcher compares each root's identity, not the denylist (#231). Not yet true for: Windows drives on a WSL the checks do not detect or over a type not listed (#281); links in more depth-3 folders the host loads from (#283). | manifest validator |
| SI-8 | Brokered file operations are confined by the kernel, not by string comparison: `openat2` with `RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS` from the mount root's directory handle. The broker opens that handle again on every call and checks it before use. For `ro` and `brokered` mounts it opens the host path without following links and compares the device and inode pinned at launch. For `rw` and `staged` mounts the root is a guest path: the broker enters the container's root through `/proc/<init>/root`, a magic link it follows on purpose (section 6), and opens the guest path beneath it with `RESOLVE_IN_ROOT`, no symlinks and no magic links. An `rw` root is then compared with the device and inode pinned at launch. A `staged` root has no pinned identity (an overlay reports its own device, section 6): it must be an overlay mount root in the workspace's own view. | `sallyd::tools::fs` |
| SI-9 | The egress policy decides on the request authority, resolves on the host, filters loopback/private/link-local/host-own addresses and addresses inside a connected network (section 6; the classes in full: ARCHITECTURE §7, address filter classes), and connects to the pinned resolved IP. Hostnames only; IP literals denied. TLS is intercepted only for hosts with a secret grant; every other allowed host is spliced untouched. A spliced tunnel forwards nothing until its first bytes are a complete TLS client hello whose server name is the `CONNECT` host; anything else ends it with an audited refusal. | egress proxy |
| SI-10 | The UI renders model output as sanitized Markdown only (no raw HTML), under a strict CSP, with no Tauri fs/shell capabilities exposed to the webview. | Tauri shell + React renderer |
| SI-11 | Images are referenced by digest in registry form only; transport prefixes (`dir:`, `oci:`, `docker-daemon:` and similar) are refused. Weights are mounted read-only. What a sandbox writes persists in four places today: granted `rw` mounts, the session's staged upper directories inside Sallyport's own state directory, the host folder of a `brokered` mount, written by the broker (G4's brokered-write leaf; §6, files a host tool will execute), and, for a session whose manifest asks for it, the recording of its conversation, written by `sallyd` and locked for the owner's key. The inference engine's socket folder is not one of them: it is held in memory inside its container and goes with it. Staged data is inert: never executed, never mounted into another session, applied to the host only through the reviewed apply step, and deleted on discard or after apply. M1 has neither step: a stopped session's staged data is kept, and stays until a later milestone adds discard (M4.5, AMENDMENTS-02 B2(b)); §6. | sandbox driver, library |
| SI-12 | `sallyd` itself makes no outbound connections except Hugging Face downloads the user initiated and proxied sandbox egress. No telemetry. | code review + RT-NET-11 |

The peer-UID check `control.sock`, `agent.sock`, `llm.sock`, `out.sock` and `net.sock` make at
accept (`SO_PEERCRED`) refuses a peer of another UID, but it
does not tell a sandbox from the user: sandboxes run with the user's own UID (`keep-id`). What
keeps Z3 off `control.sock` is that SI-2 never mounts that socket's directory into a sandbox
(RT-FS-10), not the check (§5).

## 3. Attacker capabilities

| ID | Attacker | Controls | Does **not** control |
|---|---|---|---|
| AT1 | Malicious model author | Bytes of the model file (GGUF/safetensors/pickle); the model's weights, hence its outputs including tool calls ("sleeper agent") | Our parser, the sandbox config |
| AT2 | Prompt injector | Content the model reads: web pages, repo files, tool outputs, MCP results, filenames. **Assumed to succeed at steering the model.** | The broker, the manifest (unless its file lies where a session can write: §6) |
| AT3 | Malicious harness / MCP author | Arbitrary code execution inside Z3 at container start; everything Z3 can do | Anything outside Z3's mounts/sockets; the manifest (unless its file lies where a session can write: §6) |
| AT4 | Network attacker | DNS answers, on-path for plaintext (a spliced tunnel's first bytes must be a TLS client hello naming the `CONNECT` host; what follows is not inspected, and the proxy does not verify the upstream: confidentiality there rests on the sandbox's own TLS client; §6), compromised mirrors | TLS to Hugging Face (verified), TLS the proxy re-originates to a grant host (verified against the system CA bundle, any anchor in it: §6), publisher hashes |
| AT5 | Supply chain | A compromised crate/npm/pip dependency or base image | Pinned digests, lockfiles, `cargo-deny`, review; `images.lock`, which names the bundled images by digest and is a trusted file of the user's, as `config.toml` is (§5, §6) |
| AT6 | The user, under approval fatigue | Clicks "approve" too fast | The canonical rendering, flood control |
| AT7 | Manifest author (a manifest shipped with a harness, an MCP server or a repository) | The manifest's text, hence what a launch asks for and how its summary reads; the launch summary is the consent surface | The validator, the denylist's rules (what they do not reach is in §6: Windows drives on a WSL the checks do not detect or over a type not listed (#281), more depth-3 folders the host loads from (#283), another spelling of a protected folder), the launch gate's clean-check (G5), the summary's escaping, quoting and naming rules: manifest text escaped, globs, MCP arguments and the injection header and format quoted, settings classed as able to widen the session named when they differ from their defaults (G5, RT-MAN-05) |

**Out of scope (explicitly):** an attacker who already runs code as your user on the host;
malicious kernel/Podman/WSL/Hyper-V/NVIDIA driver; physical access; microarchitectural side
channels; GPU memory residue between processes; a user who approves a correctly-rendered
destructive action; denial of service against *you* by *you*.

## 4. Attack trees

Notation: goal → OR branches → (AND steps) · `[mitigation → test]`.

### G1. Exfiltrate a secret (A2)
```
G1 Obtain GITHUB_TOKEN value from inside Z3
├─ Read it from environment        [SI-3: never set → RT-SEC-01]
├─ Read it from a file/mount        [SI-3, SI-7: store path denylisted → RT-SEC-02, RT-MAN-02]
├─ Read sallyd memory               [separate host process; Z3 has no ptrace/proc of host → RT-FS-09]
├─ Make the proxy send it to me
│  ├─ Request to attacker.example with injection   [per-host injection map → RT-SEC-03]
│  ├─ Request to allowlisted-but-not-secret host    [no injection there → RT-SEC-03]
│  ├─ Request to the grant host on another allowed port
│  │                                                [OPEN, fix planned: a port list per grant, #246; §6]
│  ├─ Trick Host header / absolute-URI mismatch
│  │  ├─ On CONNECT                                 [authority from request-target only → RT-NET-05]
│  │  └─ Inside an intercepted tunnel               [other Host 421 `host-mismatch`, unforwardable target 400 →
│  │                                                 RT-SEC-03 (`rt_sec_03_another_host_inside_a_grant_tunnel_is_refused_unforwarded`);
│  │                                                 unit tests: sallyd intercept_tests `a_host_header_naming_another_authority_is_421`,
│  │                                                 `heads_the_proxy_cannot_forward_as_they_are_are_400`, rewrite_tests]
│  └─ Redirect from api.github.com to attacker     [proxy never follows redirects → RT-SEC-05]
├─ Get the upstream to echo it back
│  ├─ Plain response body                           [response redaction → RT-SEC-06]
│  ├─ Response header (or header name)              [header redaction; a name refused → RT-SEC-06]
│  ├─ Encoded echo (base64, a URL, a JSON string)  [every spelling of a URL and of a JSON string, and
│  │                                                 trimmed base64 → RT-SEC-12; other encodings: §6]
│  │  └─ Base64 with its own `/` or `+` escaped    [OPEN, fix planned before v0.1, #514; §6]
│  ├─ Time the redaction scan                       [RESIDUAL: not constant-time, not measured; §6]
│  ├─ Fetch it in pieces with Range                 [Range, If-Range, Request-Range dropped
│  │                                                 (decision 4) → RT-SEC-06b]
│  ├─ Ask for a delta-encoded reply (`A-IM`)        [`A-IM` dropped; a `226` or any `IM` header refused
│  │                                                 `upstream-encoded`, nothing forwarded → RT-SEC-06b]
│  └─ Compressed body hides it from the scanner    [Accept-Encoding stripped; a Content-Encoding other than one `identity` refused → RT-SEC-06b]
├─ Read it from the audit log                       [values never logged; log unreachable → RT-SEC-07, RT-AUD-02]
│                                                   [an action's digest and each content of a session
│                                                    are logged under session keys → RT-SEC-07;
│                                                    accepted (#505), for a reader of the log or an
│                                                    export, not Z3: the hashes that stay plain; §6]
└─ Define my own secret in the manifest             [manifests reference names only; a value that fails
                                                     its own check is not echoed by the error → RT-SEC-08]
```

The Hub token (A2) travels on a connection `sallyd` opens itself, for a pull the user asks for
(`models.pull` on `control.sock`), and only when that pull asks for the token.

```
G1 Misuse the Hub token on sallyd's own connection (AT4)
├─ Redirect a request to another host               [redirects only https, port 443, no userinfo, to Hub
│                                                    hosts on a label boundary; the token only on a hop to
│                                                    `huggingface.co`, never again once the chain has left
│                                                    it → RT-MDL-11: sally-core hf::plan
│                                                    `rt_mdl_11_redirect_hosts_are_hub_domains_on_a_label_boundary`,
│                                                    `rt_mdl_11_other_redirects_are_refused`,
│                                                    `rt_mdl_11_absolute_redirects_to_hub_hosts_are_followed`;
│                                                    sallyd hf `rt_mdl_11_a_redirect_off_the_hub_is_not_followed`,
│                                                    `rt_mdl_11_a_pull_follows_the_cdn_redirect_without_the_token`,
│                                                    `rt_mdl_11_a_chain_that_left_the_api_host_never_carries_the_token_again`]
├─ Redirect a chain back to the API host after it left it
│                                                   [followed without the token → RT-MDL-11:
│                                                    sally-core hf::plan
│                                                    `rt_mdl_11_absolute_redirects_to_hub_hosts_are_followed`;
│                                                    sallyd hf
│                                                    `rt_mdl_11_a_chain_that_left_the_api_host_never_carries_the_token_again`]
├─ Serve the file list from a host a redirect named [the list is read from `huggingface.co` only; a list
│                                                    redirect elsewhere is refused → RT-MDL-11:
│                                                    sally-core hf::head
│                                                    `rt_mdl_11_a_list_redirect_off_the_api_host_is_refused`;
│                                                    sallyd hf
│                                                    `rt_mdl_11_a_list_redirected_off_the_api_host_is_refused`]
├─ Answer the lookup with an address of the user's network
│                                                   [the egress proxy's address filter, a pinned address
│                                                    dialled → RT-MDL-11: sallyd hf
│                                                    `rt_mdl_11_denied_addresses_are_never_dialled`,
│                                                    `rt_mdl_11_answers_are_dialled_on_443_in_order_up_to_the_bound`]
├─ Choose the trust anchors through the environment [roots only from a checked bundle, never chosen by
│                                                    the environment → RT-MDL-11: sallyd hf
│                                                    `rt_mdl_11_the_client_takes_its_roots_only_from_a_checked_bundle`,
│                                                    `rt_mdl_11_the_client_trusts_no_anchor_but_its_bundle`,
│                                                    `rt_mdl_11_the_environment_never_chooses_the_roots`;
│                                                    the bundle's file checks (shared with the egress
│                                                    proxy) → RT-SEC-16 through a session launch; the
│                                                    Hub client's own use of them: unit tests only]
└─ Present a certificate for `huggingface.co` from any anchor in the system bundle
                                                    [accepted, none in v1: no pin, no revocation check,
                                                     roots added locally included; §6 (upstream trust)]
```

### G2. Read or modify host files outside granted mounts (A1)
```
G2 Access ~/.ssh/id_ed25519 from Z3
├─ It's just there                                  [only manifest mounts exist → RT-FS-01]
├─ Mount it via manifest                            [denylist, no $HOME root, no /mnt → RT-MAN-02, RT-FS-05;
│                                                    the default data and state homes, exported or
│                                                    not → RT-FS-05; on WSL a root of type `9p` or
│                                                    `virtiofs`, from the mount table entry for the
│                                                    root's mount id, wherever it is mounted → RT-FS-11]
│                                                   [OPEN (#281): not probed on a virtiofs-serving WSL
│                                                    nor on WSL1 (drives of type `drvfs`, not listed);
│                                                    a WSL neither signal detects keeps only the `/mnt`
│                                                    rule, and a FUSE re-export of a drive is accepted;
│                                                    OPEN (#283): more depth-3 folders the host loads
│                                                    from; §6]
├─ Mount a path that is a symlink to it             [realpath before mount, refuse symlinked roots, also
│                                                    written `x/`, `x/.`, `x//`, `x/./` → RT-FS-06]
├─ Create a symlink inside the workspace → /etc/shadow
│                                                   [resolves inside container rootfs → RT-FS-03]
├─ Path traversal via brokered fs tool              [openat2 RESOLVE_BENEATH → RT-FS-04]
├─ Write through a hard link in a `brokered` mount to a file outside it
│                                                   [refused `hard-link` → RT-FS-20 (unit tests):
│                                                    sallyd tools::fs::tests
│                                                    `rt_fs_20_a_brokered_write_refuses_a_hard_link_and_leaves_its_other_name_untouched`,
│                                                    tools::tests `rt_fs_20_only_a_brokered_write_refuses_a_hard_link`]
├─ Have the broker open a non-regular object (device, FIFO) with host privileges
│                                                   [regular files and empty directories only: a read or
│                                                    write types its target on an `O_PATH` fd before
│                                                    anything is opened; a delete types its target by
│                                                    name and removes it by name (§6, the file tools'
│                                                    row) → RT-FS-21 (unit tests): sallyd tools::fs::tests
│                                                    `rt_fs_21_only_regular_files_are_read`,
│                                                    `rt_fs_21_a_write_creates_or_replaces_a_regular_file_only`,
│                                                    `rt_fs_21_a_delete_takes_a_file_or_an_empty_directory_only`
│                                                    (tested with a FIFO and a directory, no open
│                                                    event seen); the same for a file refused by its
│                                                    mode bits → RT-FS-18]
├─ Reach a host process through an object in a mount
│  ├─ A Unix socket                                 [launch refused `socket-in-mount` → RT-FS-13;
│  │                                                 one created after the scan: RESIDUAL; §6]
│  └─ A FIFO a host process reads                   [OPEN, fix planned, #253: the scan treats a FIFO like a socket; §6]
├─ Have the broker connect to what the inference role put at `infer.sock` in its own socket
│  directory (Z2 controls that folder; it is not a mount)
│                                                   [the folder is a bounded tmpfs of the container's
│                                                    own, not a host folder; the broker opens the name
│                                                    beneath the instance's root without following
│                                                    links, refuses anything but a socket owned by the
│                                                    expected uid, connects through that same handle
│                                                    (the name is not resolved a second time), and then
│                                                    checks the peer's uid and gid → RT-INF-06; OPEN
│                                                    (#448): neither the peer's cgroup nor that the
│                                                    folder is still that tmpfs is checked; §6]
├─ Escape the container
│  ├─ Capabilities / setuid binary                  [cap-drop ALL, no-new-privileges, nosuid → RT-FS-08]
│  ├─ Device nodes                                  [seccomp refuses `mknod`; nodev; no CAP_MKNOD → RT-FS-07]
│  ├─ /proc tricks (sysrq, kcore, /proc/1/root)     [masked paths, rootless → RT-FS-09]
│  ├─ Kernel exploit via syscall surface            [seccomp tightened → RT-FS-24; RESIDUAL → v2 gVisor]
│  └─ WSL interop: run cmd.exe / reach /mnt/c       [never mounted; interop socket absent → RT-FS-11
│                                                    (its Windows-executable leg runs on WSL only)]
├─ Write to a RO mount                              [EROFS → RT-FS-02]
└─ Have the runtime create a directory in a host folder at `init`, on the image's say: an image
   working directory or volume below a mount's guest path, or an image link at or above a mount
   destination
                                                    [working directory fixed at `/` (`--workdir`, the
                                                     verifier requires it), image volumes ignored
                                                     (`--image-volume=ignore`), and the mount-link
                                                     probe refuses a link before the real create →
                                                     RT-FS-02; RESIDUAL: the probe walks only the
                                                     image's tree (a destination nested in a host
                                                     folder resolves there; the launch scan and the
                                                     pin checks hold it) and Sallyport's own
                                                     destinations (OPEN,
                                                     fix planned, #273 (probe-mounts part): a mount podman adds of its
                                                     own); §6]
```

### G3. Exfiltrate data (A1, A10, A8)
```
G3 Send /workspace/secret.txt to attacker
├─ Direct TCP/UDP                                   [no interfaces → RT-NET-01]
├─ DNS tunnelling                                   [no resolver, no interface; proxy resolves allowed names only → RT-NET-02]
│                                                   [no lookup without its entry first; a failed append
│                                                    closes egress → RT-AUD-04]
│                                                   [RESIDUAL: labels under a wildcard rule reach that domain's DNS; §6]
├─ ICMP / raw sockets                               [no interface, no CAP_NET_RAW → RT-NET-08]
├─ Via proxy to attacker.example                    [allowlist → RT-NET-03]
├─ Via proxy to allowlisted host, other port        [port allowlist → RT-NET-04]
├─ Via proxy using IP literal / decimal / IPv6 form [IP literals denied → RT-NET-05]
├─ Wildcard confusion (*.github.com ⊃ github.com.evil.com)
│                                                   [suffix match on label boundary → RT-NET-06]
├─ SSRF to host services / 169.254.169.254 / DNS rebinding
│                                                   [IP filter after resolution, pinned connect → RT-NET-07;
│                                                    RESIDUAL: what the "No LAN" row lists as not
│                                                    covered; §6]
├─ Have the engine (Z2) fetch from the network with the HTTP client it is built with
│                                                   [in order: no flag, variable or config file for a
│                                                    download passes the launch → RT-SUP-03; `--offline`,
│                                                    measured for three download options, not for every
│                                                    one; the socket filter allows Unix sockets only →
│                                                    RT-NET-12; no network → RT-NET-01, RT-INF-01]
├─ Bypass or kill the shim                          [past it there is still only a Unix socket; it is
│  │                                                 the workspace's entry, so killing it ends the
│  │                                                 container and the session, `relay-lost` → RT-NET-10;
│  │                                                 RESIDUAL: stopping it with a signal; §6]
│  └─ Open `net.sock` itself, past the shim listener's own limits (16 connections by default,
│     a plain byte stream; `--stdio` has no cap)
│                                                   [the proxy's own bounds hold without the shim:
│                                                    its connection cap and admission rate, met
│                                                    host-side straight on `net.sock` → RT-NET-09,
│                                                    RT-AUD-02; a descriptor sent along with the
│                                                    bytes: no role can ask for a lingering close
│                                                    → RT-NET-14, and one that is slow to close
│                                                    holds that session's own thread, never
│                                                    `sallyd`'s → RT-NET-15; RESIDUAL: a thread the
│                                                    kernel never lets go; §6; not tested:
│                                                    out-of-band bytes (#270)]
├─ Via a spliced tunnel to an allowed host: any protocol (plain HTTP included), another tenant
│  of a shared edge (HTTP Host inside TLS), or an encrypted client hello
│                                                   [nothing is forwarded until the first bytes are a
│                                                    complete TLS client hello whose server name, as
│                                                    rustls reads it, is the CONNECT host (the name is
│                                                    only compared; the bytes go on as sent); anything
│                                                    else ends the tunnel with an audited refusal, so
│                                                    other protocols, and an encrypted client hello
│                                                    whose outer name is not the CONNECT host, are
│                                                    refused → RT-NET-13.
│                                                    RESIDUAL: the Host header inside TLS on a shared edge;
│                                                    an encrypted client hello whose outer name is the
│                                                    CONNECT host (its inner name unseen); only the first
│                                                    hello is read; §6]
├─ Covert channel inside an allowlisted host (e.g. GitHub issue body)
│                                                   [RESIDUAL: logged with byte counts; v2 DLP]
├─ Data in the URL or headers of a fetch the approval policy counts as a read
│                                                   [RESIDUAL: a GET or HEAD with no body runs without a
│                                                    prompt under `fetch_writes: approve`; §6]
├─ Send the conversation (A10) to an allowed host under a manifest with no mount and no secret
│                                                   [RESIDUAL: the `[data-can-leave]` finding and the
│                                                    acknowledgements count mounts and secrets only,
│                                                    and a fetch GET never prompts; the summary's
│                                                    network and fetch lines name the channel; §6]
├─ Crash on purpose, so that the host's crash handler writes the sandbox's memory to a file
│                                                   [every process has a core limit of 1, which the
│                                                    kernel takes as "no dump" for a handler it starts,
│                                                    and which is too small for a file; no process of a
│                                                    role can change it; a host that gives its dumps
│                                                    to a socket is refused at start and at each
│                                                    launch, §6 → RT-FS-27]
└─ Side channels (timing, GPU)                      [out of scope]
```

### G4. Execute code on the host as the user (A7)
```
G4 Run attacker code outside any sandbox
├─ Pickle payload in model file                     [refused by extension+magic; never deserialized → RT-MDL-01,
│                                                    RT-MDL-02]
├─ GGUF parser exploit in llama.cpp                 [strict Rust pre-parse rejects malformed headers → RT-MDL-03
│                                                    (`crates/sally-core/tests/rt_mdl_03.rs`);
│                                                    engine runs in Z2 anyway; RESIDUAL: 0-day + container escape]
├─ A well-formed header the engine reads differently from the pre-parse
│                                                   [known cases refused with tests → RT-MDL-03 (a NUL in
│                                                    any string, `string_has_nul`; a known key of another
│                                                    type, `wrong_key_type`; token scores or types of
│                                                    another length than the token list,
│                                                    `token_array_length`) and sally-core model::gguf
│                                                    `a_nul_suffixed_alignment_key_is_refused_not_applied`,
│                                                    `a_chat_template_holding_a_nul_is_refused`,
│                                                    `split_count_may_only_say_one_file`; the tensor types,
│                                                    the key names and the value type ids are compared with
│                                                    the pinned engine; OPEN (#182): the type the engine
│                                                    reads each key as is not; RESIDUAL: no general rule; §6]
├─ Hide bytes where no check reads: in the padding after the last tensor, before the data section and
│  between tensors, and in the tensors' data        [any other length after the last tensor refused,
│                                                    `trailing_bytes` → RT-MDL-03; RESIDUAL: the padding and
│                                                    the data are hashed and stored, never read; §6]
├─ Launch a blob changed after its import, or one stored under looser rules
│                                                   [blobs stored 0444 in Sallyport's state directory;
│                                                    the library's hand-off is the one way to an engine:
│                                                    it opens the blob once and, on that descriptor,
│                                                    checks its owner, mode, size and single link,
│                                                    hashes every byte again and parses the header under
│                                                    today's rules (sally-core `library::handoff`, unit
│                                                    tests); a refusal makes no container → RT-MDL-12;
│                                                    the launch binds only the file so checked
│                                                    → RT-FS-26; §6]
├─ safetensors header bomb                          [`.safetensors` refused by name, `format_not_allowed`, before any
│                                                    byte is read (`sally-core::model::detect`); the bounded header
│                                                    check is M2 Task 2, not built → RT-MDL-08 when it lands]
├─ Zip-slip in model import                         [archives refused by name, `format_not_allowed`, before any byte
│                                                    is read; zip import (reject ../, absolute, symlink/hardlink
│                                                    entries) is M2 Task 3, not built → RT-MDL-05 when it lands]
├─ Convince user to approve `curl … | sh`           [canonical rendering + destructive tags; RESIDUAL: user judgment]
├─ Malicious harness image                          [digest pinned; user-chosen; still inside Z3 → RT-SUP-01;
│                                                    an image that a manifest names and `images.lock` does
│                                                    not has no label checked, and brings its own entry and
│                                                    client]
├─ Have `sallyd` launch another image as a bundled one: change `images.lock`, or leave an old image
│  in it                                            [no manifest can mount the lock's folder, a folder in it
│                                                    or one above it → RT-FS-05; a lock that another user
│                                                    could change, or a malformed one, refuses the start
│                                                    → RT-SUP-09; an image built for another contract, or
│                                                    whose engine is not the one the model checks were
│                                                    written for, is refused before `create` → RT-SUP-08;
│                                                    RESIDUAL: a label is the builder's word, and the lock
│                                                    is the user's own file; the number goes up with a
│                                                    security fix in an image, so an image without the fix
│                                                    is refused when it is taken as a role's default or the
│                                                    lock names its digest; one that only a manifest names
│                                                    is not checked, so once the lock names the new images
│                                                    such a manifest launches the old one without the fix
│                                                    (#632); an older one with the same number, and for the
│                                                    engine the same commit, is launched: nothing compares
│                                                    its age; §6]
├─ Code that runs while an image is built: a base image's program in a build step, a trigger in a
│  base image's config, a changed download          [a step has no route, no host mount, no capability and
│                                                    none of the user's podman configuration → RT-SUP-07;
│                                                    bases by digest, every download by its SHA-256, taken
│                                                    again at use; a base with an `ONBUILD` trigger refused;
│                                                    a Containerfile with a flag on `RUN`, an `ADD`, a
│                                                    continued line or another image's base refused; in the
│                                                    finished image no set-id file or directory and no file
│                                                    capability, and each file of ours that a launch starts
│                                                    (the relay, the harness's command, the engine) is, by its
│                                                    bytes, the one built into it; the harness's packages
│                                                    are checked as wheels before the build and not
│                                                    compared in the finished image; what the base
│                                                    brings, Python included, is held by the base's
│                                                    digest only; RESIDUAL; §6]
├─ Metadata of any sandbox image (harness, `runtime.image`, inference) that Podman acts on
│  outside the container (a health check, declared volumes)
│                                                   [health check disabled by the argv, required by the check,
│                                                    a recorded one refused by the verifier; image volumes
│                                                    ignored, containers removed with their anonymous volumes
│                                                    → RT-SUP-05. Labels are bounded in the orphan listing;
│                                                    other fields reach `config.json`, where the verifier
│                                                    refuses extra mounts and unknown keys]
├─ XSS in UI → Tauri IPC                            [sanitized Markdown, CSP, no fs/shell caps → RT-UI-01, RT-UI-02]
├─ Persistence via workspace (e.g. write .bashrc)   [home root never mountable → RT-MAN-02]
├─ Persistence via a linked target (~/.local/bin/t -> ~/tools/t/bin/t; ~/.bashrc -> ~/dotfiles/bashrc)
│                                                   [link targets in protected folders (depth 2) and
│                                                    home dotfiles become denylist rules, and a mount
│                                                    that contains a link between, a part that does not
│                                                    exist yet or a folder left with `..` is refused
│                                                    → RT-FS-19;
│                                                    OPEN (#283): more depth-3 folders the host loads
│                                                    from; RESIDUAL for the rest; §6]
├─ Replace a binary `sallyd` runs: mount the folder of the runtime or podman `config.toml` names
│                                                   [the folder of each step of its link chain, and
│                                                    the folders `sallyd` held at its start (the
│                                                    running file's, the chain's real folders), are
│                                                    denylist rules naming the setting, and a mount
│                                                    that contains a link on the way to one of them is
│                                                    refused → RT-FS-05
│                                                    (its daemon leg, `rt_fs_05_the_daemon_refuses_…`,
│                                                    plus the unit tests). The rule follows the binary
│                                                    `sallyd` runs, not only the link as it reads at
│                                                    each validation, and holds until `sallyd`
│                                                    restarts. OPEN (#325): the check before a run reads
│                                                    the type, owner and mode of a user-owned binary
│                                                    (a configured one or the installed default
│                                                    runtime) and its folders, neither its link count
│                                                    nor its content, so a second name of the file in
│                                                    an `rw` mount lets a session rewrite what `sallyd`
│                                                    runs (a `brokered` write through a hard link is
│                                                    refused, G2); root-owned binaries are not
│                                                    affected; §6]
└─ Plant files a host tool will execute, in a granted mount
   ├─ `.git` hooks, config, `commondir`             [shielded; brokered writes, and a writable mount of git metadata itself, `protected-path` → RT-FS-12]
   ├─ Other files in an `rw` mount: working-tree hooks, editor and build files, a `.git` made
   │  after the launch scan, a git directory under another name, a `.git` symlink
   │                                                [RESIDUAL: `[direct-write]`, use `staged`; §6]
   └─ A `brokered` write outside narrowed approve globs (a working-tree hook file)
                                                    [RESIDUAL: runs unasked; the default `["**"]` asks; §6]
```

### G5. Bypass or spoof approval (A6)
```
G5 Get a denied action executed
├─ Flood 1000 requests hoping for a mis-click       [max pending, auto-deny + banner → RT-AG-03; in
│                                                    `sally approve` an answer is a whole word, and input
│                                                    typed ahead of a question is discarded (sally-cli
│                                                    `answers_are_whole_words`,
│                                                    `on_a_real_terminal_input_typed_ahead_of_a_question_is_discarded`)]
│  └─ Tell whether an approver is attached, and how fast it answers
│                                                   [RESIDUAL, low alone: the reply says `denied:
│                                                    no-approver`, at once; with an approver the call
│                                                    waits for the human's answer. This
│                                                    lets a session time a flood or the approver drop
│                                                    (G7); §6]
├─ Disguise the command (ANSI, bidi, newlines, long padding)
│                                                   [escaped rendering, explicit truncation, a run of
│                                                    one character longer than 16 shown once with its
│                                                    count, request text behind the CLI's gutter, a
│                                                    prompt taller than the screen shown in pages, with
│                                                    approve offered only after the last one and the
│                                                    action's first and last rows printed again above
│                                                    the question, with the count of the rows left out
│                                                    → RT-AG-04; RESIDUAL, low: the CLI reads the
│                                                    terminal's size before a screen and after what is
│                                                    typed, so a terminal resized and set back while a
│                                                    screen is read, or one that reports a wrong size,
│                                                    can put the command off that screen; §6]
├─ Disguise the launch summary (AT7): a manifest whose shown lines read narrower than it grants
│                                                   [`summary()` escapes every manifest and host string
│                                                    to printable ASCII, quotes globs, MCP arguments
│                                                    (a backtick as `\x60`) and the injection header
│                                                    and format, marks a cut after the closing
│                                                    backtick with where it fell, and names approvals,
│                                                    runtime sizes and proxy limits that differ from
│                                                    their defaults → RT-MAN-05 (sally-core
│                                                    `rt_manifest.rs`, six `rt_man_05_` tests);
│                                                    the launch gate shows text outside ASCII escaped
│                                                    and refuses a shown line that MANIFEST_SPEC §1.2
│                                                    lists as refused, summary lines
│                                                    included (`consent.rs` `block`) → RT-MAN-05
│                                                    (sally-cli `tests/consent.rs`, two `rt_man_05_`
│                                                    tests: a mount folder holding U+202E); unit:
│                                                    sally-cli `consent_tests.rs`, the test that a
│                                                    line that cannot be shown withholds the block
│                                                    and is named (a warning line). The recap, the
│                                                    last line shown, counts what the manifest grants
│                                                    and says when a host rule is one that needs
│                                                    `acknowledge_unrestricted_egress` → RT-MAN-05
│                                                    (sally-core `rt_manifest.rs`, one more
│                                                    `rt_man_05_` test).
│                                                    Summary lines are escaped at their source, so for
│                                                    them the gate's check is a second layer; every
│                                                    line that names a mount realpath quotes it from
│                                                    its bytes (sally-core `manifest_validate.rs`
│                                                    `summary_of_coding_agent`), the
│                                                    `[data-can-leave]` line included (sally-core
│                                                    `validate/exposure.rs`
│                                                    `the_finding_quotes_each_realpath_from_its_bytes`,
│                                                    a byte that is not UTF-8 among them); the validator
│                                                    refuses a mount whose realpath is not UTF-8
│                                                    (`path-chars`; `manifest_validate.rs`
│                                                    `a_mount_whose_realpath_is_not_utf8_is_refused`);
│                                                    §6]
├─ Get bytes approved that the human cannot read: a brokered write's content, a fetch body
│                                                   [the prompt shows their size and SHA-256 only; the
│                                                    digest binds the bytes that run → RT-AG-02,
│                                                    sallyd approvals::action::tests
│                                                    `a_write_binds_its_content_and_paths`,
│                                                    `fetch_binds_method_url_header_values_and_body`;
│                                                    RESIDUAL; §6]
├─ Change state at a grant host with a GET, which the approval policy counts as a read
│                                                   [RESIDUAL: it runs without a prompt under
│                                                    `fetch_writes: approve`, with the injected
│                                                    credential; §6]
├─ Crowd other sessions' prompts out of the approval listings with large prompts of one session
│                                                   [fails closed: the hidden prompts deny at their
│                                                    timeout; OPEN (#107); §6]
├─ TOCTOU: change args after approval               [broker executes its own canonical copy → RT-AG-02]
├─ TOCTOU: change what an approved path names before it runs
│                                                   [re-resolved from the mount root, opened and checked
│                                                    again (SI-8), escapes refused →
│                                                    RT-FS-22 (unit tests): sallyd tools::fs::tests
│                                                    `rt_fs_22_a_directory_swapped_for_a_symlink_after_prepare_is_refused_at_run`,
│                                                    `rt_fs_22_a_symlink_target_escapes_and_a_lost_create_race_is_refused`;
│                                                    RESIDUAL: whether a write creates or replaces is
│                                                    decided at run]
├─ Stop or cancel a call while its approval is being recorded
│                                                   [withdraw recorded after the decision, asker
│                                                    denied, no ticket (sallyd approvals queue tests);
│                                                    a ticket issued before a stop meets the closed
│                                                    operations → RT-AG-15; RESIDUAL: once the
│                                                    decision settles the call, a cancel or close
│                                                    does not stop it, by design; §6]
├─ Replay an approval id                            [single-use → RT-AG-02]
├─ Let it time out                                  [default deny → RT-AG-02]
├─ Call a control-plane method from the session socket
│                                                   [separate sockets, separate method tables → RT-AG-06]
├─ Run a command in the workspace with no approval (`sessions.attach`)
│                                                   [control socket only, the user's own uid; no attach
│                                                    method on the session socket → RT-AG-06; audited
│                                                    `sandbox.exec` first; RESIDUAL: §6]
├─ Drive the user's terminal with the output of an attached command (`session.output`, line
│  mode): CSI, OSC 52 clipboard, OSC 8 links, C1 controls, bidi overrides, `\r`
│                                                   [`sallyd` escapes each stream to printable ASCII
│                                                    and `\n` before it leaves → RT-CLI-01;
│                                                    `sally sandbox run` checks again: a chunk with
│                                                    anything else is shown wholly escaped, said so
│                                                    on stderr, exit 1 → sally-cli `run_tests.rs`; on
│                                                    a terminal each row of it is printed with a mark
│                                                    that none of `sally`'s own lines has, and a
│                                                    terminal under 40 columns is refused → sally-cli
│                                                    `streams.rs`, `tests/marks.rs`; RESIDUAL: `\n` is
│                                                    kept, so off a terminal the command can print
│                                                    lines that look like `sally`'s own or a prompt,
│                                                    and on one a row can lack the mark where
│                                                    anything but `sally` moves the cursor (a key
│                                                    typed there included, #581), on a terminal made
│                                                    narrower, and on one that does not tell its
│                                                    width and has under 40 columns; no decision is
│                                                    asked in that terminal (`sally approve` runs
│                                                    apart). `--tty`
│                                                    (#138) would be raw by design; §6]
├─ Drive the user's terminal with a model's reply (`session.reply`, `sally chat`), or print
│  what reads as `sally`'s own line or question
│                                                   [`sallyd` escapes the whole reply through one
│                                                    escaper, a sequence split over two pieces
│                                                    included → `llm/host_tests.rs`; `sally chat`
│                                                    checks each piece again, starts every row with a
│                                                    mark none of its own lines has, and breaks a long
│                                                    line itself, so that every row it prints has the
│                                                    mark; a terminal under 40 columns is refused →
│                                                    sally-cli `chat_tests.rs`, `marked.rs`; the one
│                                                    question is asked before the session starts;
│                                                    RESIDUAL: a row can lack the mark where anything
│                                                    but `sally` moves the cursor (a key typed there
│                                                    included), on a terminal made narrower, on one
│                                                    that does not tell its width and has under 40
│                                                    columns, and behind a pipe to a terminal; §6]
├─ Drive the terminal of a harness's client (`sally run`) with what the harness writes
│  (`session.output`, source `harness`), or print what reads as `sally`'s own line or question:
│  model text reaches it for the whole session
│                                                   [`sallyd` escapes each stream to printable ASCII
│                                                    and `\n` before it leaves → RT-CLI-01; an
│                                                    approver's prompts never come on the connection
│                                                    while it is sent it: a create with a harness is
│                                                    refused on one that watches, and a watch while
│                                                    the harness runs → sallyd `rpc::attach` (`gate`);
│                                                    `sally run` checks each piece again, marks every
│                                                    row on a terminal, on both streams, and breaks a
│                                                    long line itself → sally-cli `agent_tests.rs`
│                                                    (`a_harness_cannot_draw_a_prompt_of_the_approver`),
│                                                    `tests/marks.rs`; a terminal under 40 columns is
│                                                    refused; no decision is asked in that terminal, a
│                                                    notification of an approval ends the run unseen
│                                                    (`a_notification_of_an_approval_is_out_of_turn`),
│                                                    and nothing typed is read after the consent; a
│                                                    path in the list of staged changes is marked too;
│                                                    RESIDUAL: `\n` is kept, so off a terminal it can
│                                                    print lines that look like its client's own; a
│                                                    row can lack the mark where anything but `sally`
│                                                    moves the cursor (a key typed there included,
│                                                    #581), on a terminal made narrower, and on one
│                                                    that does not tell its width and has under 40
│                                                    columns; one connection may watch
│                                                    after its harness has ended; OPEN: what is typed
│                                                    during the run goes to the shell after it (#606);
│                                                    a refusal's long detail wraps without the mark
│                                                    (#582); §6]
├─ Widen the next session by editing its manifest file (AT2, AT3: a manifest kept where a
│  session can write)
│  ├─ Rewrite a manifest kept in a folder the same manifest mounts `rw` or `brokered`
│  │                                                [the CLI refuses the launch: place check on the
│  │                                                 folder of the name as given and of the file it
│  │                                                 resolves to → RT-MAN-03; OPEN (#254): a link hop
│  │                                                 through a writable folder, a hard link, a bind of
│  │                                                 a subdirectory. The check sees only the text
│  │                                                 being launched, so a rewrite that drops the
│  │                                                 writable mount passes it; there the defence is
│  │                                                 that every launch needs consent (below); §6]
│  ├─ Rewrite a manifest kept in a folder another manifest mounts `rw` or `brokered`
│  │                                                [only the manifest's own mounts are read; the
│  │                                                 rewritten text launches only with consent given
│  │                                                 for that text (below) → RT-MAN-03; RESIDUAL: the
│  │                                                 consent is the only defence, so a `yes` given
│  │                                                 without re-reading the summary launches the
│  │                                                 rewrite; §6]
│  ├─ Change what is launched from what the user reviewed
│  │                                                [every launch shows the summary, warnings and
│  │                                                 acknowledged risks and needs consent for the
│  │                                                 exact text read: a typed `yes` on a terminal, or
│  │                                                 its SHA-256 (`--accept-manifest`, on a terminal
│  │                                                 too); a wrong hash refuses → RT-MAN-03;
│  │                                                 `sally run` starts a model too: its digest and
│  │                                                 its templates' digest are shown, sent and part of
│  │                                                 the value `--accept-manifest` takes, so a name
│  │                                                 that has become another model's refuses →
│  │                                                 RT-MAN-03; RESIDUAL: a hash shipped with a
│  │                                                 manifest, or computed in the line that launches,
│  │                                                 is accepted unread; §6; OPEN (#255): what is shown
│  │                                                 comes from the CLI's own validation, and `sallyd`
│  │                                                 validates and resolves the hosts again, with the
│  │                                                 `config.toml` it read at start; §6]
│  └─ A client other than `sally` launches it       [fact: the gate is the CLI's; `sessions.create`
│                                                    itself shows nothing and asks nothing, and only
│                                                    the user's own uid reaches `control.sock`]
├─ Call a tool the manifest doesn't grant           [tool allowlist → RT-AG-01]
├─ Answer a prompt from a driven session's own connection
│                                                   [a seat connection is refused decide and watch → RT-DRV-04
│                                                    (unit test only)]
└─ Pass a driven call off as the agent's, or run one past the gate
                                                    [one gate, driver actor fixed at the recorder → RT-DRV-02]
```

A **driven session** (`sessions.drive`) has no harness: its model is a script, which is untrusted
data. It can only produce model output, the drive loop turns that into tool calls through the
agent socket's own dispatch, and `sallyd` serves no `agent.sock` or `llm.sock` for it. Which
connection drives is decided by where the call arrives (the control table), never by anything the
caller or the script sends.

### G6. Tamper with evidence (A5)
```
G6 Hide what happened
├─ Edit/delete audit lines from Z3                  [log dir not mounted → RT-AUD-02]
├─ Edit as the user later                           [hash chain detects → RT-AUD-01; RESIDUAL: user can rewrite whole chain]
├─ Empty the log, or append past its head, and let `sally audit verify` say ok
│                                                   [verify fails on a log more than one entry past
│                                                    its head (read again after the walk), on one with
│                                                    no entries, and on one cut to its first entry
│                                                    with the head removed, unless --allow-empty
│                                                    → RT-AUD-01;
│                                                    RESIDUAL: the head is unkeyed, so entries appended
│                                                    with the head rewritten to the last verify; one
│                                                    entry past the head reads as an append in flight;
│                                                    §6]
├─ Put secrets in the log to poison exports         [the audit writer masks every live session's
│                                                    secret forms before disk → RT-SEC-15; a grant
│                                                    session's egress entries carry its own
│                                                    patterns, masked in the writer's one pass
│                                                    → RT-SEC-07 (post-release clause), RT-SEC-15;
│                                                    a manifest value that fails its own check is
│                                                    not echoed by the error (the folder a mount's
│                                                    host path resolves to is shown) → RT-SEC-08;
│                                                    OPEN (#293): text escaped or cut before the
│                                                    mask;
│                                                    OPEN, fix planned: the panic hook logs a
│                                                    panic's own message after the release; §6]
├─ Ask a question the trail cannot answer at any level
│                                                   [the file a session took its trust roots from and
│                                                    their counts are in its workspace's
│                                                    `sandbox.launch` entry (`trust_roots`)
│                                                    → RT-SEC-16; OPEN: which anchor set that was (no
│                                                    digest, the path as listed) and the roots of a
│                                                    model download (#402), which host folder a launch
│                                                    granted (#295); §6. The risk tag a prompt showed
│                                                    is in `tool.pending` and `approval.decide`
│                                                    → RT-AG-07]
├─ Spell the log's own markers in sandbox text (`[REDACTED:NAME]`, a cut tail)
│                                                   [RESIDUAL: a reader of the log cannot tell them
│                                                    from the writer's; §6]
├─ Build a text that can be read in more ways than the search for secrets keeps, so the log
│  withholds it                                     [RESIDUAL: only while a live session's stored
│                                                    value itself looks like escaped text
│                                                    (`sally secrets set` warns about it), begins as
│                                                    an escape ends, or holds both a plus and a
│                                                    space. That one text
│                                                    becomes `[REDACTED:too-many-readings]`; its
│                                                    entry and the other fields stay;
│                                                    ARCHITECTURE §7]
└─ Push an entry's arguments past the 4 KiB cap, so none of them is kept
                                                    [the writer fits the entry under the cap: declared
                                                     texts are cut lower, the daemon's args kept,
                                                     `fitted` names the whole args' size and hash
                                                     → RT-AUD-05; OPEN (#295): a long mount list or
                                                     command is replaced whole; RESIDUAL: a cut text
                                                     is not kept whole; §6]
```

### G7. Deny service (A9)
```
G7 Make the machine unusable
├─ Fork bomb / memory bomb in Z3                    [pids-limit, memory limit → RT-AG-09; a harness
│                                                    that its memory limit ended before its session's
│                                                    stop began reads `oom` in `harness.exit`; if no
│                                                    reading of the counters saw the kill, it reads
│                                                    what its own entry reported, `killed` as a rule,
│                                                    or `unknown` without a report, never `stopped`;
│                                                    §6]
├─ A harness that ends for a cause nobody can name  [one `harness.exit` with a reason from a closed
│                                                    list; what `sallyd` saw itself comes first:
│                                                    `stopped` when the harness still ran at the stop's
│                                                    first step, `oom` after a counted memory kill;
│                                                    then what its entry reported, and `unknown`
│                                                    without a report; one gone at its launch's first
│                                                    look, 250 ms after its start, has no
│                                                    `harness.exit`: the launch is refused
│                                                    `not-running` and the start fails → RT-AUD-03,
│                                                    RT-AG-09;
│                                                    RESIDUAL: the report is the sandbox's own word; §6]
├─ A session told as closed while one of its containers runs
│                                                   [`session.closed` is written once the harness, the
│                                                    instance and the workspace, and the probe
│                                                    containers of the first two, are confirmed absent,
│                                                    also what an abandoned cleanup left
│                                                    → RT-AUD-07, RT-AUD-03, RT-AG-08b]
├─ Use up a per-user kernel allowance the host user's own programs share (under `keep-id` the
│  sandbox runs as the host user's kernel uid)      [OPEN, fix planned with the isolation tier, #271:
│                                                    descriptors in flight between processes; each
│                                                    container's own descriptor limit (argv check,
│                                                    OCI verifier → RT-AG-09
│                                                    `rt_ag_09_the_descriptor_limit_holds_for_init_and_exec`)
│                                                    does not bound them; CLOSED for message-queue
│                                                    bytes: each role's limit is zero, required by the
│                                                    argv check, held by the OCI verifier → RT-AG-09
│                                                    `rt_ag_09_a_workspace_creates_no_message_queue`
│                                                    (a container leg for the workspace; the other
│                                                    roles by the argv check and verifier unit tests);
│                                                    the other per-user counters (inotify, pipe pages,
│                                                    process count): OPEN, fix planned with the
│                                                    isolation tier; §6]
├─ Memory bomb in Z2: a model file drives the engine's allocation (AT1)
│                                                   [the argv check requires a memory limit, at most 75%
│                                                    of the host's memory, and an engine killed at it
│                                                    ends its session, after which the next is served
│                                                    → RT-INF-04; a session
│                                                    whose containers' limits together pass that share is
│                                                    refused `host-memory` → RT-INF-09; RESIDUAL: what
│                                                    other live sessions have is not counted; §6]
├─ Stall or take over the engine (Z2) from Z3 through request content: a tool's `parameters` or
│  `response_format.json_schema`, which the engine turns into a grammar and runs with the
│  model's chat template                            [every other body member is allowlisted →
│                                                    RT-INF-03, RT-INF-05; those two must be objects
│                                                    of at most 64 KiB, 16 levels and 4,096 values each
│                                                    and 256 KiB in one chat, and pass as
│                                                    opaque JSON; OPEN (#55); a harness may repeat
│                                                    requests: each is read at the session's rate on
│                                                    `llm.sock` (5 a second, burst 10) and has its entry
│                                                    before its reply → RT-AUD-02; the shipped harness
│                                                    repeats none; an engine past
│                                                    a bound or a time limit is lost and ends its session
│                                                    → RT-INF-08; its processes and CPU are limited →
│                                                    RT-INF-09; an instance belongs to one session, so a
│                                                    takeover reaches no other's conversation (A10); §6]
├─ Stall or outrun the broker's own file operation
│  ├─ A lease or a non-regular object in a brokered mount
│  │                                                [a leased file fails at once, non-regular objects are
│  │                                                 refused → RT-FS-23, RT-FS-21 (unit tests): sallyd
│  │                                                 tools::fs::tests
│  │                                                 `rt_fs_23_a_leased_file_fails_at_once_instead_of_stalling_the_broker`,
│  │                                                 `rt_fs_21_only_regular_files_are_read`]
│  └─ A broker file write the session kill does not reach (on an `rw` or `staged` mount, holding
│     the exec gate the walk and the stop need)     [RESIDUAL: bounded in data, not in time; §6]
├─ Push a slow approver off the approval hub, so every prompt of every session is denied
│  `no-approver`, at a moment it chooses, again after each restart of `sally approve`
│                                                   [fails closed; OPEN (#110, #112): the UI bridge watches
│                                                    on its own connection; RESIDUAL after it: a watcher
│                                                    that reads slowly is still dropped; §6]
├─ Huge model download fills disk                   [size check vs free space before pull → RT-MDL-09]
│  ├─ Keep stopped pulls' partials on the disk      [RESIDUAL while sallyd runs: kept with no limit on
│  │                                                 count or age; the start sweep removes each one
│  │                                                 no download holds; §6]
│  └─ Hold a pull open by sending a little inside each idle window
│                                                   [RESIDUAL: only the 60 s idle wait is bounded; §6]
├─ GGUF with 2^40 tensors makes the parser spin     [bounded counts → RT-MDL-03]
├─ Giant proxy request                              [header/body limits → RT-NET-09]
├─ Slow the response redaction of a grant session with a body built against a stored value that itself
│  looks like escaped text, or is one byte repeated [RESIDUAL: such a body costs many times an ordinary
│                                                    one for each byte, whatever the value's length, up
│                                                    to the response cap, on the daemon's one scheduler
│                                                    thread, so every session is slowed; the limit is
│                                                    10 ms in one poll for each such value; it takes at
│                                                    most 12 MiB of memory for one value in one
│                                                    response, 384 MiB over the default 32 connections,
│                                                    which grows with `network.max_connections` and with
│                                                    the number of such values; the output stays
│                                                    correct; ARCHITECTURE §7]
├─ Hold up every session's log entries with one session's largest tool calls
│                                                   [an entry is masked before it asks for the writer, and
│                                                    each session has one place in the line for it: another
│                                                    session's entry waited 7 ms at most, measured
│                                                    → RT-AUD-06; RESIDUAL: the masking costs processor
│                                                    time, up to 0.5 s in each second and 0.9 s for a burst
│                                                    while a stored value looks like escaped text, at most
│                                                    one core for one session, for entries that no change of
│                                                    the secrets overtakes; and one that such changes
│                                                    overtake three times is masked the last time while the
│                                                    others wait, for up to five sets of secrets, which can
│                                                    take several times as long; ARCHITECTURE §7]
├─ Fill the daemon's blocking threads with one session's waiting log entries
│                                                   [the proxy and the recorder of a session each hold
│                                                    one of the 512 threads, whatever waits behind them
│                                                    → RT-AUD-06; a stop waits up to 5 s for the proxy's
│                                                    entries, and one that still waits then is written
│                                                    later (§6); one of the recorder that still waits
│                                                    when the stop's time for it is over is written
│                                                    before `session.stop` or refused after it, and a
│                                                    line in the operational log names a refused one;
│                                                    one of either that still waits when `sallyd` exits
│                                                    is lost; ARCHITECTURE §7]
├─ Grow `sallyd`'s own memory through `agent.sock` calls: finished call tasks, replies the
│  peer does not read                               [at most 8 connections served at once;
│                                                    finished calls reaped while the connection
│                                                    is open; at most `MAX_IN_FLIGHT` calls, their
│                                                    replies included, held per session → RT-AG-17]
├─ Broker writes fill the disk via a brokered mount [floor checked before each file-tool write, refused `disk-floor`; the watchdog watches brokered roots → RT-AG-09]
├─ Use up a filesystem's inodes with empty files    [OPEN, fix planned, #273 (inode part): the floor counts free bytes
│                                                    only, so neither the broker's check nor the watchdog
│                                                    acts; an in-container writer on an `rw` mount has the
│                                                    same gap; §6]
├─ Connection flood grows the audit log             [net.sock admission rate: over-rate connections closed unread, one `egress.shed` a second → RT-AUD-02; RESIDUAL: requests inside an admitted intercepted tunnel, #228]
├─ Keep `sallyd`'s one thread busy with requests, or responses, that never end
│                                                   [all connections of a session read in one line:
│                                                    one at a time, at most 16 KiB from both sides,
│                                                    then the next, so approvals, stops and limits get
│                                                    their turn in between → RT-NET-15; RESIDUAL: they
│                                                    wait for one turn of each session; §6]
├─ Grow or stall `sallyd` through an engine's replies (`infer.sock`): one whole reply at the cap
│  after another, for a harness that asks for them and reads slowly
│                                                   [read on the instance's own thread → RT-NET-15; at
│                                                    most 16 MiB of raw bytes, counted before the
│                                                    parse, one read at a time → RT-INF-08; RESIDUAL:
│                                                    a session's four replies at once take up to
│                                                    112 MiB, and each is checked, written out and
│                                                    hashed in one turn of the one thread (at most
│                                                    74 ms, measured; with such replies one after the
│                                                    other for 30 s another session's stop, an
│                                                    approval's answer and a time limit each took
│                                                    effect within 0.35 s, measured, and a task waited
│                                                    at most 128 ms; at most 5 a second for a session,
│                                                    after 10 at once), so approvals, stops and limits
│                                                    of every session wait for it; nothing is let
│                                                    through; ARCHITECTURE §4.4]
├─ Fill the audit log's disk through net.sock       [the free-space floor watches the audit log's
│                                                    filesystem for every session: the launch is
│                                                    refused `disk-floor` below it, and a session is
│                                                    killed below it → RT-AG-09; §6]
├─ Fill the host runtime filesystem from Z2's socket directory
│                                                   [the folder is a 64 KiB tmpfs inside the container, no
│                                                    host folder → RT-INF-02, RT-INF-06]
├─ Hold the one model slot, so no other session gets a model
│                                                   [a launch is refused `model-busy` meanwhile; the slot is
│                                                    freed once the instance's containers are confirmed
│                                                    gone → RT-AG-08b; RESIDUAL by design: one session with
│                                                    a model at a time]
├─ Leave during a long start, so that it holds its containers and claims for nobody
│                                                   [the start looks for its client's end and `sallyd`'s
│                                                    stop before the launch, after it and after
│                                                    `session.start`, and stops what it launched; the
│                                                    end of `runtime.timeout`, which counts from the
│                                                    workspace's `podman init`, ends it once
│                                                    `session.start` is written; a listed session is
│                                                    ended by its supervisor, also while its engine is
│                                                    waited for → RT-AG-09 (the timeout, in that wait);
│                                                    the client's end and the stop: integration tests,
│                                                    not run by `make redteam`
│                                                    (`crates/sallyd/tests/control/start_ends.rs`, and
│                                                    with a model of the library
│                                                    `crates/sallyd/tests/control/library_model.rs`);
│                                                    RESIDUAL: a launch under way is not cut, what it
│                                                    made is removed after it; a client that sent
│                                                    another request behind its create is seen to be
│                                                    gone only once the create is answered]
├─ A launch or start task panics, or is dropped, before its handle exists
│                                                   [the launcher's guard hands the container, its
│                                                    directories, its claim and its forms to the
│                                                    cleanup at every step; the launch is refused
│                                                    `launch-lost` → RT-AG-08b; RESIDUAL: a drop with
│                                                    no runtime, or a cleanup cut by shutdown, waits
│                                                    for the next start's sweep; §6]
├─ A launch result is sent but its caller never receives it, or a handle is dropped without a stop
│                                                   [a started container always has an owner: the
│                                                    handle's drop has a launcher task stop it until
│                                                    it is confirmed gone, claims and slot held
│                                                    meanwhile, and shutdown names its id among the
│                                                    unconfirmed containers → RT-AG-08b; RESIDUAL: a
│                                                    drop with no runtime, a stop cut by shutdown, a
│                                                    leaked handle; §6]
├─ Hold every name-lookup slot of the daemon from four sessions
│                                                   [a session's share is 16 of the daemon's 64; RESIDUAL:
│                                                    four sessions whose lookups resolve slowly (an
│                                                    allowed host whose nameserver does not answer, or
│                                                    any fresh name under a wildcard rule) hold them
│                                                    all, and every other
│                                                    session's `CONNECT` fails `resolve-failed` until
│                                                    those calls return; §6]
├─ Panic a daemon-scoped task (a start task, a supervisor, the sweep, a control connection),
│  which stops every session                        [RESIDUAL by design: fails closed, `sallyd` exits
│                                                    non-zero; no sandbox-reachable panic is known; §6]
├─ Sessions enough to fail the orphan sweep         [64 live at most, refused `session-limit` at reservation → RT-AG-18
│                                                    (unit tests: sallyd sandbox::overlap, launch,
│                                                    orphans, and daemon::serve: the daemon's own
│                                                    launcher choices hold the limit); the 65th start
│                                                    through the running launcher: #203; RESIDUAL §6]
└─ VRAM never released after crash                  [container exit → sallyd reaps; RESIDUAL: driver bugs]
```

## 5. Mitigation ↔ component ↔ test matrix

| Mitigation | Component | Tests |
|---|---|---|
| `--network=none`, `--no-hosts` on every container (no `--dns=none`: Podman 4.9 rejects it with `none`; `none` already yields no resolver) | `sallyd::sandbox::argv`, checked by `sandbox::check` | RT-NET-01, 02, 08, RT-INF-01 |
| Shim → Unix socket → policy proxy; CONNECT by hostname; port allowlist; a spliced tunnel forwards nothing before a TLS client hello naming the `CONNECT` host | `sally-shim`, `sallyd::egress` (`server::splice`, `hello`) | RT-NET-03..07, 10, 13 |
| Resolve-then-filter-then-pin connect; deny loopback/private/link-local/own/connected networks; `egress.resolve` written before the one lookup, and egress closed for the session once any of its egress appends fails | `sallyd::egress::server` (`check`), `egress::addr`, `egress::hostaddrs`, `egress::net` (`ProcHostAddrs`), `egress::local` (`latching`) | RT-NET-07, RT-AUD-04 |
| Label-boundary wildcard matching | sally-core `manifest::host` (`HostPattern::matches`), called from `sallyd::egress::policy` (`decide`) | RT-NET-06 |
| Per-host header injection inside TLS the proxy terminates (grant hosts only; others spliced); no request carrying a grant header is sent unless its `egress.request` entry was written (an entry that cannot be written sends nothing); strip `Accept-Encoding`, `Range`, `If-Range`, `Request-Range`, `A-IM`; refuse a `Content-Encoding` other than one `identity`, a `226` and any `IM` header; redact every response header and body with every form of every session secret, at the same length; no redirects | `sallyd::egress::server::intercept`, `sallyd::egress::rewrite` (9a-2); `sallyd::egress::inject`, `sallyd::egress::redact` (9a-3, `{basic}` 9b) | RT-SEC-03..07, 09..13 |
| Secrets module: values never serialized; `Debug` redacted; zeroize | `sally-core::secrets`; values only in `sallyd` (`egress::inject`), the placeholder the only `--env` value | RT-SEC-01, 02, 07 |
| Manifest strict schema + denylist + realpath checks | `sally-core::manifest` | RT-MAN-01..03, RT-FS-05, 06, 14, 19 |
| `--cap-drop=ALL --security-opt no-new-privileges --read-only --userns=keep-id`, `nosuid,nodev` mounts, custom seccomp | `sallyd::sandbox::argv` (seccomp profiles from `sandbox::profiles`), checked by `sandbox::check` | RT-FS-07, 08, 09, 17, 24, RT-NET-12, 14 |
| `openat2` confinement for brokered fs | `sallyd::tools::fs` | RT-FS-04 |
| Brokered file operations take regular files and empty directories only (a read or write types its target on an `O_PATH` fd before anything is opened; a delete types its target by name and removes it by name), refuse a hard link, fail at once on a lease, and re-resolve an approved path from the mount root, opened and checked again (SI-8) | `sallyd::tools::fs` | RT-FS-20..23 (unit tests): sallyd `tools::fs::tests` `rt_fs_20_a_brokered_write_refuses_a_hard_link_and_leaves_its_other_name_untouched`, `rt_fs_21_only_regular_files_are_read`, `rt_fs_21_a_write_creates_or_replaces_a_regular_file_only`, `rt_fs_21_a_delete_takes_a_file_or_an_empty_directory_only`, `rt_fs_23_a_leased_file_fails_at_once_instead_of_stalling_the_broker`, `rt_fs_22_a_directory_swapped_for_a_symlink_after_prepare_is_refused_at_run`, `rt_fs_22_a_symlink_target_escapes_and_a_lost_create_race_is_refused`; `tools::tests` `rt_fs_20_only_a_brokered_write_refuses_a_hard_link`; RT-FS-25 (the mount root itself: unit tests, and one container leg in crates/sallyd/tests/tools.rs). For a read or write, typed on the `O_PATH` fd first, a refused object is never opened for I/O: RT-FS-21 shows it for a FIFO and a directory, RT-FS-18 for a file refused by mode bits |
| A `staged` mount is an overlay: what the sandbox writes lands in Sallyport's own state directory, the host folder stays as it was, and the files written or deleted and the directories replaced are listed (not an empty new directory, nor a change to a directory's mode alone); no step applies them yet (M4.5) | `sallyd::sandbox::argv`, checked by `sandbox::check`; `sandbox::changes` (the listing) | RT-FS-15 |
| A file system mounted below a granted folder refuses the launch in every mode (`mount-beneath`). Binds are also non-recursive, so one the launch scan does not see from the host is not visible through a `ro`, `rw` or `brokered` mount, and Podman refuses a `staged` mount over it at `init` | `sallyd::sandbox::scan`; `sandbox::argv`, checked by `sandbox::check` | RT-FS-16 |
| No broker descriptor reaches Podman or a container: the wrappers every `rustix` open goes through (`open`, `openat`, `openat2`) add `O_CLOEXEC`, and `clippy.toml` refuses the direct calls | `sally-core::fd` | RT-SEC-14 (each wrapper, and what the broker held during a workspace launch) |
| Each role has its own mounts and its own socket folder (SI-2): the workspace the manifest's mounts and the folder of `net.sock`; the harness no mount of the manifest's, only the folder of `agent.sock`, `llm.sock` and `out.sock`; the inference role the model file, and for `infer.sock` a tmpfs of its own and no folder of the host's | `sallyd::sandbox::argv`, checked by `sandbox::check` | RT-AG-11, 12, RT-INF-02 (its `env` and `find` legs are still to come, #515) |
| Tool allowlist per manifest; shell modes; destructive tags | `sallyd::tools` | RT-AG-01, 02, 07, RT-AG-10 (with a scripted model; a real one waits for the GPU run) |
| Approval queue: canonical args, single-use, timeout-deny, flood control, escaped rendering | `sallyd::approvals` | RT-AG-02..05, RT-AG-14 (its fetch half; MCP calls come with the gateway, #68), RT-AG-20 |
| Separate control vs session sockets; method tables | `sallyd::rpc` | RT-AG-06, 08, 13 |
| Driven session (`sessions.drive`): no harness socket is bound; only a session declared driven at its start can be driven; one connection holds the seat, once, and can neither answer nor watch approvals; the request carries the session's id and nothing else; the script is parsed whole and strictly before anything starts, and its calls meet the harness's gate, recorded as the driver's; a step after the stop began is refused, no tool, approval or rpc entry of a call in flight follows `session.stop`, and a write or delete that has not begun by the stop is aborted (one already begun runs to its end) | `sallyd::rpc::drive`, `rpc::control_methods`, `rpc::agent` (`drive_call`), `rpc::record`, `llm::scripted`, `session::registry` | RT-DRV-01..08 (04 to 08: unit tests only) |
| `llm.sock`: what hyper writes before the request's audit entry is dropped, so a request hyper refuses by itself is closed unanswered and recorded | `sallyd::llm::io` (`Gate`), `llm::server` | RT-INF-07 |
| Between a harness and the engine each side gets only what the broker writes: the engine a request built from the checked chat, the harness a reply built from the engine's parsed answer, or the broker's own fixed error (502, or 503 while the engine is busy); a stream that fails is cut without `[DONE]`; the engine's reply is bounded in size and the chat in time, and an engine past such a bound is lost | `sallyd::llm::request`, `llm::server`, `llm::engine`, `llm::engine_wire`, `llm::engine_events`, `llm::engine_reply` | RT-INF-08 (with a stand-in engine), RT-INF-10 (the host's chat) |
| Session socket memory: at most 8 connections served at once; finished calls reaped while their connection is open; a call holds its slot until its reply is written or dropped, so at most `MAX_IN_FLIGHT` calls, their replies included, per session | `sallyd::rpc::agent` | RT-AG-17 |
| Peer-UID check at accept, before a byte is read (`SO_PEERCRED`): refuses a peer of another UID. It does not tell a sandbox from the user (sandboxes run with the user's own UID under `keep-id`), so only the socket directory not being mounted keeps Z3 off `control.sock` (SI-2; RT-FS-10) | `sallyd::rpc::listen` (`spawn`); for `out.sock`, `sallyd::session::taking`; for `net.sock`, `sallyd::egress::net` | RT-AG-19 (unit tests): sallyd `egress::net` `rt_ag_19_a_client_of_another_uid_is_refused_unread`, `rpc::listen` `rt_ag_19_another_uid_is_refused_before_a_byte_is_read`, `rpc::agent`, `rpc::control` and `llm::server` `rt_ag_19_a_peer_with_another_uid_is_refused_and_recorded`; for `out.sock`, `session::taking` `rt_ag_19_another_uids_connection_is_refused_before_a_byte_is_read` and `session::channel` `rt_ag_19_another_uid_is_audited`: each gives the listener an expected UID that is not the test's own, so the test's own connection is the refused peer; none connects as another UID |
| Neutralization of what a sandbox prints: one escaper per stream of an attached command or of a harness, to printable ASCII and `\n`, before `session.output` leaves; for both the CLI's clean-check as a second layer and, on a terminal, a mark at the start of every row (but for the cases in §6) | `sally-core::text` (`StreamEscaper`), applied in `sallyd::tools::pipe` and `sallyd::session::output`; `sally-cli` (`sally sandbox run`, `sally run`) | RT-CLI-01: the escaper (`rt_cli_01_terminal_controls_reach_the_client_escaped`, `rt_cli_01_sally_sandbox_run_prints_the_escaped_text`, `rt_cli_01_a_harnesss_output_reaches_its_client_escaped`, `rt_cli_01_sally_run_prints_what_its_harness_wrote_escaped`); the clean-check (`rt_cli_01_dirty_output_is_escaped_and_prompt_like_output_is_only_output`, sally-cli `run_tests.rs`; for `sally run` the unit test `text_that_is_not_clean_is_never_a_success`, `agent_tests.rs`); the mark (`rt_cli_01_what_a_sandbox_prints_on_a_terminal_is_marked_on_every_row`, `rt_cli_01_what_a_sandbox_prints_on_standard_error_is_marked_on_a_terminal`) |
| A model's reply on the terminal: one escaper for the whole reply before `session.reply` leaves; the CLI's clean-check again; a mark at the start of every row, long lines broken at the terminal's width | `sallyd::llm::host`; `sally-cli` (`chat`, `marked`) | unit tests: sallyd `llm/host_tests.rs`, sally-cli `chat_tests.rs` and `marked.rs` |
| Resource limits (`--pids-limit`, `--memory`, `--cpus`, timeout, and the open-file and message-queue limits: `--ulimit nofile=512:512`, `--ulimit msgqueue=0:0`) | `sallyd::sandbox` | RT-AG-09, RT-INF-09 (the engine's process and CPU limits) |
| A crash inside a container leaves no memory dump outside it: a core limit of 1, soft and hard, and no call that changes it. 0 is not enough: the kernel ignores it when the host names a program to take the dump, as WSL and many distributions do (Ubuntu's apport and systemd's dump service on ordinary Linux: the kernel starts those too under a limit of 0 and gives them the memory; what they keep is up to them). Such a dump holds in full, also its unused pages, each private memory area that was written to and each shared one that no file stands behind, so it can be far larger than the container's memory limit, and the disk floor does not stop it. `sallyd` gives the podman it starts the same limit, and is itself not dumpable; where the hard limit is 0, it refuses to start. When the host gives its dumps to a socket (`core_pattern` begins with `@`), the kernel looks at no limit: `sallyd` refuses to start there, reads the setting again before the first podman command of every launch, in every role, and refuses the launch `core-pattern`. A change after that step is not seen for what that launch started (§6) | `sallyd::sandbox::argv` and the seccomp profiles, checked by `sandbox::check` and the config verifier; `sallyd::daemon::process`, `daemon::startup`; `sallyd::sandbox::launch` | RT-FS-27 |
| Extension allowlist (`.gguf` only: `.safetensors` and archives are refused by name, `format_not_allowed`, until M2 Tasks 2 and 3), magic bytes, strict GGUF parser, SHA-256, immutability; the safetensors check is M2 Task 2, not built | `sally-core::model` | RT-MDL-01..04, 07 (its Z3 leg is still to come); RT-MDL-06 when it lands; RT-MDL-08 with the safetensors check; RT-MDL-10 (the parser; its engine half is open, #431) |
| Zip import hardening (M2 Task 3, not built: archives are refused by name today) | `sally-core::model::import` (planned; no such module yet) | RT-MDL-05 when it lands |
| Disk-space check before pull | `sally-core::library` (download admission: rest + a twentieth above the reserve, before the partial exists and again before every write) | RT-MDL-09 (unit tests beside it: `sallyd::hf` `a_file_that_does_not_fit_sends_no_request`; `library::download` `a_listed_size_larger_than_the_room_is_refused_before_a_partial_exists`, `a_resume_is_admitted_for_what_is_left_to_fetch`) |
| HF client: first hop only to `huggingface.co`, redirects only https/443/no userinfo to `huggingface.co`, `hf.co` or their subdomains; the token only on a hop to `huggingface.co` itself and never again once a redirect chain has left it; the file list from `huggingface.co` only; every hop inside TLS verified against the anchors of a checked CA bundle (the egress proxy's `BundleFiles` checks; production: the system bundle owned by root, never chosen by the environment); one lookup on the host, answers the egress proxy's address filter refuses (loopback/private/link-local/own/connected networks) never dialled, a pinned address dialled; files at the listed commit; the publisher's SHA-256 checked before anything else reads the bytes. Its one caller is `models.pull`, so it connects only when the user asks (SI-12) | `sally-core::hf`, `sallyd::hf`, `sally-core::library` | RT-MDL-11 (unit tests; the bundle's file checks through a session launch: RT-SEC-16): `sally-core` `hf::plan` (`rt_mdl_11_redirect_hosts_are_hub_domains_on_a_label_boundary`, `rt_mdl_11_other_redirects_are_refused`, `rt_mdl_11_absolute_redirects_to_hub_hosts_are_followed`), `hf::head` (`rt_mdl_11_a_list_redirect_off_the_api_host_is_refused`); `sallyd` `hf` (`rt_mdl_11_a_pull_follows_the_cdn_redirect_without_the_token`, `rt_mdl_11_a_chain_that_left_the_api_host_never_carries_the_token_again`, `rt_mdl_11_a_list_redirected_off_the_api_host_is_refused`, `rt_mdl_11_denied_addresses_are_never_dialled`, `rt_mdl_11_answers_are_dialled_on_443_in_order_up_to_the_bound`, `rt_mdl_11_a_redirect_off_the_hub_is_not_followed`, `rt_mdl_11_the_client_takes_its_roots_only_from_a_checked_bundle`, `rt_mdl_11_the_client_trusts_no_anchor_but_its_bundle`, `rt_mdl_11_the_environment_never_chooses_the_roots`); unit tests only: `library::download` (`the_hash_is_checked_before_the_magic`), `sallyd` `hf` (`a_certificate_for_another_name_is_refused`, `a_hash_mismatch_stores_nothing`) |
| Image digest pinning; refuse unpinned; a digest not in local storage is refused, never pulled (`--pull=never`) | `sallyd::sandbox::images`, `sandbox::argv`, checked by `sandbox::check`; the validator (sally-core `manifest`) refuses an unpinned image | RT-SUP-01, 02; RT-MAN-02 for the validator's refusal |
| The image build: network inputs only in its fetch step, pinned by digest (bases) or SHA-256 (files, hashed again at use); build steps confined; the Containerfile, the base's config and the finished image checked, and nothing of an image run to check it | `images/build.sh`, `images/check-containerfile.sh`, `images/pins`, and `images/pins-gpu` for the graphics card's image, which `make images-gpu` alone fetches and builds; the build helper runs podman with sallyd's own private configuration | RT-SUP-07; `make test-scripts` for the checks |
| The engine's command is the launcher's own, compared token for token (only the context and the two thread counts follow the launch); an inference image is refused that declares any variable but the committed `PATH`, or that holds one of the engine's two config files or a link in its place | `sallyd::sandbox::engine`, checked by `sandbox::check`; `sandbox::oci` (the variables), `sandbox::mount_probe` (the files) | RT-SUP-03 (the command: `rt_sup_03_the_engines_command_is_the_one_written_by_hand`; its one-token refusals are unit tests, not run by `make redteam`; the `--help` snapshot, `images/engine/flags`, is compared by the image build, not by a red-team test) |
| A bundled image, an inference image and any image `images.lock` names must carry this `sallyd`'s contract number in its label, or the launch is refused `image-mismatch` before `create`, and an inference image must carry, in the lock and in its label, the engine commit the model checks were written for, or it is refused `engine-mismatch`; the label is the builder's word, so this finds a mix-up and not a forged image; the number is raised by hand, when what `sallyd` expects of an image changes and when a security fix changes what goes into one; a unit test holds the relay's commands and the harness's two client packages beside it, so a change to one of them fails until the number has been looked at, and CI fails a pull request that changes what goes into an image and neither raises the number nor says why not (`scripts/image-contract.sh`; whether the reason is right is for its review) | `sallyd::sandbox::images`, `sally-core::image_contract` | RT-SUP-08 |
| `images.lock` is read at start by the reader of trusted files: no link on the way; every folder on it root's or the user's and not writable by group or others, checked even when it holds no lock; a regular file of the user with one name, not writable by group or others, at most 4,096 bytes; every line of a known key, once and in its exact form. A bad lock refuses the start | `sally-core::trusted`, `sallyd::daemon::bundled` | RT-SUP-09 |
| The broker connects to an engine only through the socket it checked: `infer.sock` is opened beneath the instance's root with no link followed, anything but a socket owned by the expected uid is refused, the connect goes through that same handle, and the peer's uid and gid are checked after it (not its cgroup, nor that the folder is still the instance's own tmpfs: §6, #448) | `sallyd::sandbox::connect` | RT-INF-06 |
| Image fields reach the container only through `config.json` (extra mounts and unknown keys refused); image-declared volumes ignored at `create` (`--image-volume=ignore`); the image's health check disabled (`--no-healthcheck`), both required by the argv check, and a health check Podman recorded anyway refused by the verifier; containers removed with their anonymous volumes (`rm --volumes`) | `sallyd::sandbox::argv`, `sandbox::check`, `sandbox::oci` (`facts`, the verifier), `sandbox::commands` | RT-SUP-04, 05 |
| Podman's graph and run roots are read at start and must lie inside its data home and runtime directory, or every launch is refused `storage-root`; both join the mount denylist, and the verifier holds each container's directories to them (other image stores and the volume path are not read: §6, #369) | `sallyd::sandbox::storage`, `sandbox::oci` (the verifier), `daemon::serve` | RT-SUP-06; fuzz target `fuzz/fuzz_targets/storage_roots.rs` (the parse) |
| Hash-chained audit, verify command, redaction (an entry over the 4 KiB cap is fitted under it, keeping the daemon's args) | `sally-core::audit` | RT-AUD-01, 02, 05, RT-SEC-15; RT-SEC-07 (post-release clause: `NewEntry::redacted`) |
| Sanitized Markdown, CSP, minimal Tauri capabilities, https-only opener with confirm | `app/` | RT-UI-01..03 |
| No telemetry; `sallyd` egress limited to HF + proxy | code review | RT-NET-11 |

## 6. Residual risks (accepted for v1, with the planned upgrade)

| Risk | Why accepted | Upgrade |
|---|---|---|
| Kernel exploit from Z2/Z3 escapes the container (WSL2 kernel 6.18; shared kernel) | No GPU-capable stronger isolation exists on WSL2 (`/dev/dxg` is unsupported by gVisor nvproxy; microVM GPU passthrough unavailable) | v2: gVisor for Z3 (systrap on WSL2, KVM on native Linux); native-Linux users get nvproxy for Z2 |
| OCI runtime (crun) breakout, e.g. the `/proc`-write class | The runtime is in the TCB; a breakout lands as the user's UID, which owns the secrets store. Rootless mode probably blunts the known `/proc`-write breakouts, **but that is not a control**. Mitigations: Sallyport never uses the distro `crun` (release build, never security-patched); it passes `--runtime` to a pinned upstream crun ≥ 1.25.1 (`/proc` hardening), checksum- and signature-verified at install, and doctor V14 warns otherwise (AMENDMENTS-02 B5) | gVisor for the workspace and harness roles (M6 spike) |
| What the runtime creates at `init` on the image's say. A runtime creates a missing working directory, an image volume or a missing mount destination while it places the mounts, and the image's root filesystem decides where a guest path resolves, through a link at or above a mount destination, while earlier binds may not yet be read-only: the image could make it create a directory in a host folder | Every container's working directory is `/`, set by the launcher and required by the verifier; image volumes are ignored at create; before the real `podman create` the mount-link probe inits a container of the same image without host-folder binds and walks every destination of the launch, and a link at or above any of them refuses the launch (RT-FS-02, each leg with its control). Left: the walk sees the image's tree only, so a destination nested inside a host folder resolves there at the real `init` and stays with the launch scan, its host re-check and the post-init pin check; and the probe walks only the destinations Sallyport intends, so on a host where podman adds a mount of its own (#121) an image link at that destination is still followed at the real `init`, before the verifier refuses the launch. That case needs such a host and an attacker-chosen image; not measured | Open, fix planned, #273 (probe-mounts part): the probe's own mounts are compared with the intended ones before the real create |
| Covert exfiltration through an allowlisted host | Any allowed destination can carry data | v2: egress DLP heuristics; per-session byte budgets (v1 logs counts) |
| DNS-lookup exfiltration through a wildcard rule: with `*.example.com` (or `*`) allowed, a sandbox can encode data in the labels of `CONNECT <data>.example.com:443`; the host resolves the name, so the data reaches that domain's nameservers even when the connect fails | A wildcard grants every name under it by design; the lookup happens only after the policy allowed the name, and every attempt is audited: `egress.resolve` with the name is written before the lookup, and without it there is none (RT-AUD-04). Once any of the session's egress appends has failed, egress is closed for the rest of the session: nothing more is looked up, dialled or forwarded, and each later connection is closed unread after a best-effort `egress.deny` `audit-failed`. What is left: the labels still reach that domain's DNS by design; a failed append of the session's other entries (tools, `agent.sock`, `llm.sock`) does not close its egress; the latch is never cleared, so a full audit filesystem closes the egress of every session live at the time until each ends, even after space is freed (the free-space floor holds for every session, so a full audit filesystem is reached only from outside Sallyport's sessions or past the floor's 250 ms reading); an `egress.resolve` followed by no `egress.allow` or `egress.deny` for its target means a stop or a failed append ended the request; a spliced tunnel already open runs on to its end; a session whose egress closed this way is not reported beyond the log (#342) | Prefer exact hosts; v2 per-session lookup budgets and label-entropy heuristics |
| A wildcard over shared hosting the validator does not know: a wildcard reaching hosts anyone can register needs `acknowledge_unrestricted_egress` only when its base is a listed entry (suffix or tree), a parent of one, or under a listed shared tree (`sally-core::manifest::host`); the lists are curated, so an unlisted service's wildcard is an ordinary rule, registry second levels beyond `co.uk`, `com.au` and `co.jp` are not listed, and an exact host that serves anyone's content by path is never flagged | The lists cover the hosting, tunnel and object-storage services an exfiltrating agent would reach for; every rule is still shown to the user in the summary before launch, and every connection is audited | #235: derive the lists from the Public Suffix List's private section (vendored, no network) |
| No LAN and no proxy-form plain-HTTP access in v1: the address filter refuses every address that is not global unicast, every address the host owns, and every address inside a network the host is directly connected to, read from the kernel's tables on every connection (the classes and the routes that count, in full: ARCHITECTURE §7, address filter classes); an unreadable or unparsed table refuses every connection. With a rule whose names the sandbox can point anywhere, the filter's refusal also shows which networks the host has routes to (the row "What a sandbox learns"); the proxy accepts `CONNECT` only (a proxy-form request, plain HTTP, is 405), and a spliced tunnel (an allowed host that is not a grant host) forwards nothing until its first bytes are a complete TLS client hello whose server name is the `CONNECT` host, on every allowed port, 80 included (decision D15; RT-NET-13): plain HTTP or any other protocol as a tunnel's first bytes ends it with an audited refusal and reaches no upstream. What follows a hello that passed is not inspected (the row below). The proxy does not verify a spliced tunnel's upstream: confidentiality on the path for AT4 rests on the sandbox's own TLS client | A LAN service or a plain-HTTP mirror is the classic SSRF target; v1 gives up that use rather than carve exceptions. `2001::/23` holds both special-purpose and a few global blocks; it is denied whole on purpose. IPv4 cannot tell a gateway in that table, so a specific prefix reached through a gateway is refused too; default-like routes (length 0 to 7, such as a full-tunnel VPN's two half-space routes) are ignored. Not covered: on IPv4, whatever is reached only through a default-like route; on IPv6, internal networks with global addresses reached through a router (only directly connected networks are known); NAT64 under a network's own prefix (only `64:ff9b::/96` is known); the router's own public address. An IPv6 device route covering most of the address space (a split default route on a tunnel) refuses nearly every address, accepted. An IPv4 `THROW` line is ignored; an IPv6 throw route carries the reject flag: neither counts | A per-manifest LAN allowance with its own acknowledgement (post-v1). Proxy-form plain HTTP stays refused (405) for every host, grant hosts included: interception (Task 9a) serves HTTP inside TLS only. A service that is not TLS, or whose server speaks first (SSH, STARTTLS), cannot be reached through the proxy in v1 (D15) |
| Tenant choice inside a spliced tunnel. The proxy decides on the `CONNECT` host and reads the server name of the first client hello, but not the HTTP `Host` inside the encrypted stream, so on a shared edge the sandbox can still reach another tenant behind the allowed name's address by naming it in that `Host`. An encrypted client hello whose outer name is the `CONNECT` host hides its inner name | The `CONNECT` host is allowed and its addresses passed the filter; the other tenants share them. Nothing is forwarded until the first bytes are a complete client hello whose server name, as rustls reads it (case-insensitive, one trailing dot dropped), is the `CONNECT` host (RT-NET-13); the name is only compared, and the bytes go on as sent. A hello naming another host, naming none or an IP address, and an encrypted client hello whose outer name is not the `CONNECT` host are refused. Only the first hello is read: a second hello after a retry request is not seen | Residual: the HTTP `Host` inside TLS on a shared edge, an encrypted client hello whose outer name is the `CONNECT` host (no accessor shows the extension, and clients send a decoy one, so its presence cannot be refused), a second hello after a retry request, and a hello naming the host followed by another protocol's bytes in the same tunnel, which reach an upstream that tolerates a malformed prefix; none planned |
| A grant's credential goes to every allowed port of its host. The proxy intercepts a grant host on each port its network rules allow (a second port on the grant host's rule, or a wildcard rule with other ports that also matches it) and injects the grant's header there, so another service on another port of the same name receives it | Pinned on purpose today (`a_grant_host_on_another_allowed_port_gets_the_credential_and_a_redacted_echo`); the manifest names every allowed port | Open, fix planned before v0.1 (#246): a port list per grant, default 443; on any other allowed port the host is spliced |
| Upstream trust for a credential-carrying connection is the whole system CA bundle. Any anchor in it, roots added locally included (an inspection or development CA), verifies a grant host; there is no revocation check and no per-grant pin. Whoever can issue a certificate for a grant host under any such anchor, and answer its DNS, receives the credential. The Hub token on `sallyd`'s own connection is verified under the same checks, against the same bundle, with no pin and no revocation check, so the same holds for `huggingface.co`: such a certificate receives the token and also serves the file list, whose hashes decide what is stored, so the SHA-256 check does not protect against it | The bundle is a regular file from a fixed list, owned by root and not group- or other-writable; `sallyd`'s environment never chooses it (`SSL_CERT_FILE` and `SSL_CERT_DIR` are not honoured) | None in v1 |
| Traffic recorded today and a later quantum computer. The TLS `sallyd` itself originates (to a grant host, the `fetch` tool's connections to other hosts, and to the Hub) agrees its keys with classical elliptic curves only (P-384, X25519, P-256); the crypto provider in use has no post-quantum algorithm. AT4, recording it now, could read it if a computer able to break those curves is built: the grant's credential or the Hub token, the requests and the replies. In a workspace's spliced tunnel the sandbox's own client and the server agree the key exchange, and `sallyd` has no part in it | No such computer is known; a credential can be rotated, recorded content cannot be taken back | Open (#512): the provider is decided before v0.1 |
| Audit-log growth through `net.sock`. Every connection writes audit entries. `net.sock` admits at most 20 connections a second per session (a burst of 40), closes the rest unread and writes one `egress.shed` a second that counts them, so the log still grows at the admitted rate, and requests inside an admitted intercepted tunnel are not counted (#228). The free-space floor watches the audit log's filesystem for every session | Each entry is bounded in size; a launch is refused `disk-floor` below the floor and a session is killed below it (RT-AG-09) | None planned |
| **What response redaction protects against (Task 9a-3, maintainer decision 6).** Redaction protects against an *honest* upstream that echoes the credential back: an API that reflects request headers, an error page that quotes the `Authorization` it got, a debug endpoint. It does not protect against an upstream that colludes with the sandbox: that upstream already holds the token and can return it in any disguise (reversed, XORed, split over requests, encrypted) | The grant host is the party the credential was issued for; the sandbox can only talk to it because the manifest grants it | None in v1: choose grant hosts you trust with the credential |
| Encodings inside an unencoded body (Task 9a-2; Task 9a-3 refuses any `Content-Encoding` but exactly one `identity`: decision 1 as the maintainer relaxed it). An upstream can still send compressed, base64 or otherwise transformed bytes as an unencoded body (a `.gz` download, a JSON field holding gzip) | Redaction matches the raw value and the spellings of it that ARCHITECTURE §7 (Redaction) lists, the one full list: every spelling of its bytes in a URL or a form, every spelling of them in a JSON string; and, only as they are, trimmed base64 of 12 characters or more, each rendered header value, and a `{basic}` grant's blob. Anything the upstream encodes inside the body is not seen. The upstream is the grant host itself, which already holds the credential | Document per grant host; redaction of further forms if a host is found doing this |
| Gaps of the redaction forms (Task 9a-3). Open, fix planned before v0.1 (#514): base64 with an escaped character. A value's base64 forms and a `{basic}` grant's blob are found only as they are, so an echo that writes a `/` or `+` of one as an escape (`\/` or `\u002B` in a JSON string, `%2F` or `%2B` in a URL) passes unredacted, and the sandbox can undo the escape; for a `{basic}` grant that is the credential itself. It needs a value with `?`, `>` or `~` where base64 turns it into one of the two; a value of only letters, digits, `_`, `-` and `.` never gives one. For a value under about 9 bytes, the `basic_user` can give one too. Not covered, none planned: base64 forms shorter than 12 characters (a secret under ~9 bytes has none; the store warns under 16 bytes), any other double encoding, one occurrence that mixes the escapes of a URL with those of a JSON string, any other encoding (hex, base32, UTF-16, HTML entities, line-wrapped base64). A `{basic}` blob re-encoded in the URL-safe alphabet is covered only through the secret's own trimmed base64 forms: its `basic_user` part and edge characters pass. The other way round, the blob forms skip the 12-character floor: a short value with a short user gives a short unpadded blob, which may redact unrelated body bytes (fails safe: more filler, never less) | Same as above: the colluding case is out of reach, and an honest echo uses the common forms. In a URL and in a JSON string every spelling of the value is found, in any mix (RT-SEC-12) | Base64 with an escaped character: open, fix planned before v0.1 (#514). Add forms as hosts are found using them (Task 9b added the `{basic}` blob, padded and unpadded; the CLI's short-value warning is #98) |
| What the filler reveals (Task 9a-3, decision 2 with decision 7 read literally). The filler has the length of what it replaces, so the sandbox learns where an echo was and how long its form was. The filler is the first of `* # ~ ^ \| ! $ @` that no form of the session's secrets holds, so its identity says that every earlier candidate occurs in some form of some session secret and the chosen one in none: a property of all the session's secrets together, never of one. The response no longer names the secret: the name and the bytes go only to the `egress.response` audit entry, which no sandbox can reach (SI-4). A redaction, or a 502 `upstream-echoed-secret` for a form in a header name, also confirms a full-value guess the sandbox planted in a request the upstream echoes. Since no form holds the filler, filler beside the upstream's own bytes can never spell a form again. A response that is refused, or whose body ends early, because its text can be read in more ways than the search keeps (ARCHITECTURE §7) shows that some secret of the session itself looks like escaped text, begins as an escape ends (`344444`, `u0061aaaa`), or holds both a plus and a space. A sandbox that gets chosen text echoed can test for such a beginning. Two kinds of plain value are known to be refused in their own echo: one that holds eight backslashes in a row and anything after them, and a few that hold both a plus and a space (`+  + ++ ++++++++`). The scan is not constant-time: its time may depend on how far echoed text agrees with a secret and on how many readings of it do, which a sandbox that gets chosen text echoed, and times the response, might observe. Not measured as a channel | Lengths of tokens are public per token format; a guess must be the whole value of a store secret (≥ 16 bytes recommended) | None; the order is fixed on purpose: a per-session random order would reveal a different candidate each session, so over sessions all eight facts instead of one. Scan timing: none planned; not measured |
| Partial echoes (Task 9a-3, security review L3). Redaction matches whole forms: an upstream that echoes part of the credential (a truncated token in an error message), splits it across two header lines, or across two responses, sends the parts unredacted | The upstream is the grant host itself, which already holds the credential (decision 6); a part is not a credential the sandbox can use, and `Range`/`If-Range`/`Request-Range`/`A-IM` are dropped so it cannot ask for one; a `226 IM Used` reply or any reply with an `IM` header is refused `upstream-encoded`, never forwarded (RT-SEC-06b) | Document per grant host |
| The `egress.response` entry follows the bytes it describes (Task 9a-3). It is appended before the body's end reaches the client, but redacted bytes streamed mid-body reach the client first (at least the last byte always waits for it). A body the client abandons gets its entry from a task, which may land after `egress.close` (#72) | The gated actions, the connection and the exchange, are audited before anything leaves (`egress.allow`, `egress.request`); this entry is a record of what the proxy removed. A failed append withholds the end and the tunnel ends `error`; an abandoned body is still recorded, so a client cannot suppress the entry by going away | TODO(#72) |
| Up to the longest form minus one byte of a streamed response is held back until more arrives or the response ends (Task 9a-3, decision 3), and the longest spelling of a value is six bytes for each of its bytes: a server-sent event stream lags by 239 bytes for a value of 40, by 48 KiB for the largest the store takes; a response cut by its cap or by the upstream loses the held bytes, which are wiped | Redaction across chunk boundaries needs the overlap | None |
| Secret copies outside `Secret` (Task 9a-3). The rendered header value is kept as a `Secret` and wiped at session end, but each request builds a `HeaderValue`, and hyper's and rustls's write buffers hold the plaintext request; on the way back an echoed form sits in hyper's and rustls's read buffers, the upstream's parsed `HeaderMap` and each upstream body frame before redaction: those copies are freed, not wiped (as the leaf keys in Session CA limits (3)). The redaction's held-back bytes are wiped, and so is the proxy's own copy of a response head; the redaction's forms are built in buffers wiped as they drop and held once per session in `SessionForms`, wiped with its last holder | No safe-Rust way to wipe buffers inside hyper and rustls | TODO(#69) |
| Session CA limits (Task 9a-1). (1) Where one grant host lies beneath another (`api.github.com` beside `github.com`), the outer host's subdomains are not excluded, so the CA could vouch for other names under it. (2) rustls-webpki clients ignore a trust anchor's pathlen 0. (3) The CA key is wiped right after the leaves are minted, and the leaf keys when the session ends; `zeroize` covers Sallyport's copies and rcgen's serialized copy, but the PKCS#8 document ring returns during key generation and ring's (later rustls's) key objects are freed, not wiped. The proxy builds each leaf's signer from the leaf's key in place, so it keeps no plain copy of its own (from the 9a-2 review; #69) | (1) and (2) matter only to someone holding the CA key, which never leaves `sallyd` memory and is dropped before the container starts. Name constraints still bind every client tested (OpenSSL, Python, rustls-webpki, GnuTLS, Go; RT-SEC-10), and pathlen 0 binds all but rustls-webpki. (3) A same-UID memory reader is out of scope. All three accepted by the maintainer (Task 9a-2), because the CA key does not outlive minting | (1) one CA per grant host if a client ever needs it; (3) revisit when ring exposes zeroizing keys |
| GPU driver attack surface exposed to a compromised `llama-server` via `/dev/dxg` | Inherent to GPU access | Native Linux + nvproxy; nothing on WSL2 |
| Download partials are kept. A stopped pull's partial under `downloads/` stays, with no limit on count or age, each up to the size its download was admitted for, so repeated stopped pulls can hold the disk down to the reserve while sallyd runs. A crash between the blob link and the row leaves a 0444 partial that every later begin of that digest refuses (`download_not_private`) until the next start. No API lists or removes partials | Each download is admitted against free space above a reserve (RT-MDL-09), and one pull runs at a time. sallyd's start sweep removes every partial no download holds (taken under the same lock), each a `model.sweep` entry first, with quarantine directories of gone processes and blobs with no row | Mitigated at each start; none planned while sallyd runs |
| A file body has no total deadline. Only the wait for its next bytes is bounded (60 s), so a mirror that sends a little inside each idle window keeps the pull, its connection and the digest's lock open as long as it likes, and every other pull is refused `pull-busy` meanwhile | A pull is the user's own; it ends when its client leaves or `sallyd` stops. The partial stays for a resume while this `sallyd` runs (row above) | None planned |
| A model change is audited before it is visible, not with its outcome (SI-4). The library asks a gate before the blob is linked and the row inserted, and before a row is deleted, and `control.sock`'s `models.import`, `models.pull` and `models.remove` append `model.import` or `model.remove` there; a pull appends `model.pull` before its first lookup of the Hub. So a `sallyd` that dies in between leaves a log that ends at `model.pull`, or at `model.import` with no row. A pull of a digest the library already holds ends at `model.pull` too: it changes nothing and has no entry of its outcome, so the log alone does not tell the two apart | An entry that cannot be written changes nothing, and every refusal is a `model.refuse` with its reason, one after a `model.import` with that entry's digest (RT-MDL-13) unless the library itself was lost to a panic, where the entry before it names the model; `models.list` says what is stored | None planned |
| A stored blob is hashed at its import and at each hand-off to an engine, not in between: `stored` (which lets a pull skip the download), `inspect`, and an import or promote that finds a blob under its digest accept it on type, owner, mode and size. A blob changed in place while an engine has it open is not seen | The blobs are the user's own 0444 files in Sallyport's state directory, which no sandbox can write; changing them needs the user's uid (§3). The hand-off refuses a changed blob before the next engine gets it | None planned |
| Request content reaches interpreters inside Z2. The engine turns a harness-chosen schema (a tool's `parameters`, `response_format.json_schema`, which pass the body allowlist as opaque objects of at most 64 KiB, 16 levels and 4,096 values each and 256 KiB in one chat) into a grammar, and runs the model's chat template (kept whole by the pre-parse: at most 16, each within the string limit) on every request; a schema or template that never finishes, or an engine bug in either, stalls or takes over the engine from Z3. An instance belongs to one session, so this reaches no other session's conversation (A10); a stalled engine holds the one model slot until its session ends (A9) | Z2 has no network and no secrets, and holds only its weights (read-only) and its socket directory; the engine's processes, CPU and memory are limited (RT-INF-09, RT-INF-04); a chat past its time limit loses the engine and ends the session (RT-INF-08) | Open (#55): the body allowlist fits what the harness image's client (`openai` 3.66.0) sends back of a reply that `create` returned; what its streaming helper or its `parse` returned, a message dumped with its unset members, and another client's own members get a refusal that names the member (ARCHITECTURE §4.4). What the opaque members may hold is still to be reviewed |
| The pre-parse and the engine can read a well-formed header differently. Known cases are handled one at a time, each with a test: a NUL-suffixed key, a template holding a NUL and a split file are refused, and so are a NUL in any string or string-array element (`string_has_nul`), a known key of another type (`wrong_key_type`) and token scores or types not exactly as long as the token list (`token_array_length`) (RT-MDL-03). The tensor types, the key names and the metadata value type ids are compared with the pinned engine; the type each key is read as comes from a table written for that one engine commit (`model::gguf::keys`), and is held by its own tests only. Not inspected: the contents of arrays, beyond the NUL scan and the element type; no other pair of arrays is compared. So the token texts and the special-token ids, which shape a prompt beside the chat template, are outside the digest of the templates that inspect shows (the model's own digest covers them). Under `{arch}.attention.sliding_window_pattern`, `.compress_ratios`, `.indexer.types` and `.rope_pattern` the table takes a scalar or an array, because some architectures read each; where a loader requires an array, a scalar passes here and is refused, loudly, at load (the two known loaders that would ignore it in silence have entries of their own, which refuse it) | The engine runs in Z2, with no network and no secrets | Open (#182) for the type each key is read as; none planned for the rest |
| Bytes of a model file no check reads. The file must end where the last tensor ends, or at that end rounded up to the alignment; any other length is refused, `trailing_bytes` (RT-MDL-03). What is left, never required to be zero, is hashed and stored but never read: up to one byte less than the alignment after the last tensor (31 bytes at the default alignment, 65,535 at the largest), the padding before the data section and between tensors, and the tensors' data. So a file that is a valid GGUF and also readable as another container format from its end passes SI-6 and sits in the library | Nothing in Sallyport reads those bytes as anything; the engine reads the tensors the header lists | None planned |
| Destructive-pattern matching is bypassable, by obfuscated or untagged commands and also by plain spellings of forms the table lists (open, #302) | It is a UX aid; the mount set is the boundary | Documented; `approve` is the recommended mode; #302: the tagger covers the plain spellings |
| A fetch is a read by its method alone. A GET or HEAD with no body, no method-override header and no body framing runs without a prompt under `fetch_writes: approve`. At a grant host it carries the injected credential, so a GET that changes state there runs unasked; data can leave in the URL or headers of a read nobody was asked about | Shown before launch. Since 264fe1e the summary's fetch line reads "fetch sends GET and HEAD requests without asking you. A GET can still change things at a host.", followed, when the manifest has a credential grant, by "At a host with a credential grant it carries that credential." When the manifest has a mount or a secret and an allow rule, the `data-can-leave` finding marks grant hosts "acting as you" (RT-MAN-04, on the shipped examples) and ends "The fetch tool's GET requests are not prompted and can carry data out in the URL." (MANIFEST_SPEC §1.1); it names the URL only. The proxy's host rules still bound where a read can go; every fetch is audited (`tool.run`) before its `CONNECT` | None planned |
| The conversation (A10) is not private data to the validator. The `[data-can-leave]` finding and the acknowledgements count mounts and secrets only, so a manifest with an allow rule and any unprompted channel (the fetch tool, whose GET and HEAD never prompt whatever `fetch_writes` says, carrying data in the URL; `fetch_writes: allow`; `shell: allow`; an MCP server with `approve: never`), but no mount and no secret, gets no finding and needs no acknowledgement for what it can send, while the model can send the conversation to the allowed host | The summary's network and fetch lines name the channel; every allowed host is a rule the manifest states, and every connection is audited | None planned |
| A process a `shell` call starts can outlive the call's time limit by calling `setsid` and reparenting to the container's init: the kill set is the call's process, its descendants and its session (Task 11). Likewise a process whose main thread has exited while other threads run: `/proc/<pid>/stat` shows it as a zombie, so it is never found or killed by the call | The time limit is hygiene, not a boundary: such a process stays inside the session's sandbox and limits, and the session's teardown removes it | Per-call cgroups or pid namespaces (v2) |
| The file tools reach `rw` and `staged` mounts through `/proc/<init>/root` from the broker, not from a process inside the container: the write runs with `sallyd`'s identity (the same uid under `keep-id`) but without the sandbox's seccomp profile (Task 11) | Each object is reached by `openat2` with no symlinks from a root checked against the launch pin or the overlay, as an `O_PATH` handle that is typed and judged first; a read or write reopens that handle through its `/proc/self/fd` link (a write's reopen truncates). Besides those reads and writes, the calls are directory listings, `stat` of an opened object or of a name without following links, `statfs`, a read of the ACL attribute, and unlink and rmdir; mount flags (read-only binds) still apply. The effect lands where the sandbox's own write would (location only). In every mode the broker first refuses what the sandbox's `uid:gid`, without supplementary groups, could not do by mode bits; an object carrying a POSIX ACL (or one whose ACL cannot be read) is owner-only (by design, accepted by the maintainer). Not emulated: permission models the mode bits do not show (NFSv4 or server-side ACLs, LSM labels); there the kernel's check with `sallyd`'s credentials is the only one | — |
| Another spelling of the same object. On a case-folding or normalising file system a narrowed approve glob matches fewer names than the file system resolves to the same file, and `protected-path` goes by component name in ASCII case, so an alias of `.git` (a FAT or NTFS short name) would not be protected; whether such a mount can be granted is not measured. The mount denylist compares paths byte for byte, and its identity check covers a rule's own folder and that folder's ancestors only, so on a case-insensitive directory another casing of a folder inside a rule (a folder under `.config`) matches neither; not measured: it needs no mount and no privilege, but depends on `realpath` keeping the spelling it was given. On a `brokered` mount, a write or delete under another spelling of a gated name does not match the glob and runs without a prompt | MANIFEST_SPEC states both limits; the default approve glob `["**"]` asks for every brokered write. A mount root is judged without a trailing `/`, repeated `/` or `.` components, so a linked root written `x/`, `x/.`, `x//` or `x/./` is still refused `is-symlink` (RT-FS-06) | None planned |
| Windows drives the WSL checks do not reach. On WSL a mount root of type `9p` or `virtiofs`, from the mount table entry for the root's mount id, is refused wherever it is mounted, at validation (and at the library's re-check, which no production code calls, #231), and a root whose type cannot be read is refused (MANIFEST_SPEC §2; RT-FS-11). Not covered: a WSL that serves drives over virtiofs is not probed; WSL1's drives are type `drvfs`, which is not listed; a WSL that neither signal detects (a kernel release without "microsoft" and interop off) keeps only the `/mnt` rule; a FUSE re-export of a drive is accepted | A manifest that mounts such a path names it, the launch shows the host folder in its summary, and every launch needs consent | Open (#281) |
| User approves a correctly rendered bad action | Human-in-the-loop is the design | Better risk tags, dry-run previews (v2) |
| A cancel or a closed connection after the approval settled does not stop the call: once the decision has settled the call, in the lock section just before it answers, nothing is kept for it and a later withdraw writes nothing, even one that lands before the answer is delivered | Until the decision settles the call a withdraw wins: a cancel, a close or the session's stop that arrives while the approval's entry is written is recorded after it and the asker is denied `withdrawn`, with no ticket (sallyd approvals queue tests); a stop's step 1 closes the operations first, so a ticket issued before the stop does not run (RT-AG-15); the session's stop kills a running command; in every case the approval was a human's, for the exact canonical request | None planned (a cancel never drops a running call, by design) |
| What the audit trail does not record, at any `audit.level`: which host folder each mount of a launch granted (the `sandbox.launch` entry has the guest path and mode only). A session's trust roots are recorded only as the file and its counts: its workspace's `sandbox.launch` entry carries `trust_roots: {path, anchors, skipped}` (RT-SEC-16), the path as listed and no digest, so two sessions that read different anchor sets through the same path (a bundle update, a moved link) look alike when the counts match. The roots that a model download from Hugging Face verified against are not recorded | The host folders are fixed in the launch's configuration and the bundle is root's, and SI-4's other entries are written before each effect; the risk tags a prompt showed are in its `tool.pending` and `approval.decide` (RT-AG-07) | Open, fix planned: the launch entry names each mount's host root, resolved, with its device and inode (#295); `trust_roots` gains the accepted anchors' digest and the opened file's resolved path, and a download's entry the same (#402) |
| The human approves bytes they cannot read. A brokered write's content and a fetch body are shown in the prompt only as their size and SHA-256 | The path, the method, the URL and the headers are shown, escaped (an action text past `ACTION_CHARS` is cut, and `sally approve` then shows the full text up to 256 KiB; past that, or when the text is not clean, it offers deny only, and the broker refuses an approve that names another digest or a cut prompt's approve whose client does not say that its full text was shown: RT-AG-20; a run of one character longer than 16 is shown once with its count, and a prompt taller than the screen is shown in pages, with approve offered only after the last one and the action's first and last rows printed again above the question, with the count of the rows left out, or the prompt can only be denied: RT-AG-04; each screen is laid out for the size the terminal reports, and an approve typed after that size changed is not taken, so only a terminal resized and set back while a screen is read, or one that reports a wrong size, can still put the command off that screen), and the bytes that run are the bytes hashed: the canonical action carries their length and SHA-256, and the broker runs its own copy (RT-AG-02; sallyd `approvals::action` tests `a_write_binds_its_content_and_paths`, `fetch_binds_method_url_header_values_and_body`) | None planned |
| Resource limits are **silently dropped** by Podman on cgroup v1 (WSL2 default) | Fixed on the dev machine with `cgroup_no_v1=all` in `.wslconfig`; other users may not have it | `sally doctor` fails (not warns) when `/sys/fs/cgroup` is not cgroup2 (a statfs test that agrees with `podman info`, PROBE_NOTES); `install.sh` prints the `.wslconfig` fix |
| A fork bomb can also reach `runtime.memory`. Each forked process takes memory, so under a small memory limit the kernel may kill inside the container before or while the pids limit holds, the container's init included, which ends the session (observed in RT-AG-09's both-limits leg: `oom_kill` in the container's cgroup on most runs, and the session ran on in every run seen; the init-killed branch, where the session ends, was not observed); the counters from the last second before the end may go unrecorded in `session.resource_limit` | Both limits bound the container, not the host; a session that ends is contained. RT-AG-09's fork-bomb leg runs with memory to spare, so pids is the only limit it reaches; its both-limits leg (`rt_ag_09_a_fork_bomb_under_both_limits_is_contained`) holds containment with both limits bound: forks refused, the memory limit reached in the container's cgroup or its scope (which holds the same limit), the host still forking | None planned for the kernel's behaviour |
| Secrets plaintext at rest (0600) | Same-UID attacker is out of scope | v2 OS keychain |
| The driver seat is not a boundary against the host user (Task 12): the rule that a connection in the drive seat cannot decide an approval stops the driver from answering its own prompts, but any process of the same uid can open a second control connection and decide | `control.sock` trusts the user's own processes (SO_PEERCRED uid check); a driven session exists so that the user can watch a scripted run, and a prompt still names the exact canonical request | A separate approval channel for the UI bridge (M5) |
| `client.pid` in `rpc.request`, `approval.decide` and `sandbox.exec` entries does not prove which process acted: it is read once at connect, and a pid can be reused | Identity on `control.sock` is the uid (SO_PEERCRED); the pid is a hint for the reader of the trail, never a check | None planned |
| One session's large prompts crowd other sessions out of the approval listings. A listing reply holds at most 768 KiB of prompts, ordered by session id then queue order, and only a prefix of them; one prompt at its largest takes more than 512 KiB, and the harness controls the size of its own prompts. Prompts of sessions that sort later are absent from `approvals.list` and from a new watcher's first list until the earlier ones are answered, and meanwhile deny at their timeout | Fails closed: a prompt nobody sees is denied, never approved; a session-wide deny clears the crowding session's prompts | Open (#107): paging, and fair order across sessions |
| A sandbox can get a slow approver dropped from the approval hub. A watcher 64 notes behind is dropped at once and its connection closes; a session causes notes (prompts, withdrawals, a flood notice) as fast as its prompts come, at most one new prompt per 2 s per session with a burst of `max_pending`, and one note can be several hundred KiB. A watcher busy in a long request, or a client that reads slowly (the 10 s write bound), falls behind. `sally approve` is such a client: while it waits for the human's answer to one question it takes no notification and holds at most nine frames unread, so the socket fills and `sallyd` drops it (64 notes behind, or a write past 10 s); one `approval.requested` for a cut prompt carries up to 256 KiB of its full text; `sally approve` then exits. With no watcher left, every prompt of every session is denied `no-approver`. The sandbox chooses the moment, and can do it again after each restart of `sally approve`; whether an approver is attached the reply tells it (`denied: no-approver`, at once), and how fast an attached approver answers it can tell from the time its calls take. Only the drop itself is tested (`a_full_watcher_is_dropped_and_never_waited_for` at the hub, `a_dropped_watcher_closes_its_connection` on the control socket); no test has a second session whose prompt stays shown and decidable | Fails closed: nothing is approved without a watcher | Open (#110, #112): the UI bridge watches on a connection of its own. Residual after it: a watcher that reads slowly is still dropped |
| `sessions.attach` (`sally sandbox run`, Task 12) runs a command in any live session's workspace with no approval: any process of the user's uid that opens `control.sock` can attach to any session, driven ones included, and the command's output, escaped, comes back to it. The command has everything the workspace has (SI-2): it reads every mount (`ro` and `brokered` ones are bound read-only), writes the `rw` and `staged` ones, and has the egress socket under the manifest's host rules, so a grant host gets the credential injected (the command uses it, never sees it). None of the gates on the harness's `shell` tool apply (approve mode, destructive patterns in allow; SI-5). It has no time limit of its own (by design): it runs until it exits, the session stops (`runtime.timeout` included) or its connection ends. Its output is escaped, not redacted. Input goes the other way only when asked: `sally sandbox run` forwards the caller's standard input with `--stdin`; without it the command's input ends at once, so nothing piped in or typed ahead reaches untrusted code | `control.sock` trusts the user's own processes (SO_PEERCRED uid check), as it already does for create, stop and decide. Such a process could already run `podman exec` on its own containers or read the 0600 secrets store, so this is no escalation. The command runs only in the workspace container, through `podman exec -i` inside the session's sandbox (its namespaces, seccomp profile, no capabilities, `--network=none`), never on the host or in the harness. Writes and deletes on a `brokered` mount still go only through the broker and its approvals (the bind is read-only, EROFS). The session socket has no attach method (RT-AG-06), so a sandbox cannot reach it. A connection in the drive seat is refused (`driver-seat`). `sandbox.exec` (actor `user`, the argv) is appended before the command starts; if that append fails, no command starts and the connection closes. `sandbox.exec_result` records the byte counts and how the command ended. Output is escaped by `sallyd` before it leaves (RT-CLI-01). Not redacting it is accepted for M1 because secret values never enter the workspace (SI-3; RT-SEC-01, 02); output bytes stay out of the audit and operational logs, counts only | A separate approval channel for the UI bridge (M5); a tripwire that ends a session when a secret form shows up in its output (Stage 2) |
| Line-mode output of an attached command (`sally sandbox run`, `session.output`) or of a harness (`sally run`) keeps `\n`, so off a terminal it can print lines that look like `sally`'s own (`sally: …` goes to stderr, where the command's own stderr also goes) or like a shell prompt. `sally session changes` prints paths a sandbox chose without the mark, so a long one can wrap into a row that reads as `sally`'s (#582) | The user's own process started the command or the session over `control.sock`. Every other byte is escaped: `sallyd` turns each stream into printable ASCII and `\n` before it leaves (RT-CLI-01), and `sally` checks each chunk again (sally-cli `run_tests.rs`, `agent_tests.rs`). On a terminal `sally` prints every row of it behind a mark that none of `sally`'s own lines has (`tests/marks.rs`), and breaks a long line itself; a terminal that tells a width under 40 columns is refused. A row can still stand there without the mark: where anything but `sally` moves the cursor during the run (a key typed there, Enter included, between two rows too; another program that writes there; Ctrl-Z and then `fg`: #581); on a terminal made narrower; on one that tells a greater width than it has; and on one that does not tell its width and has under 40 columns (its rows are cut for 40). `sally` asks no decision in that terminal (`sally approve` runs apart), and the exit status and the audit entries (`sandbox.exec` and `sandbox.exec_result`, `harness.exit`) are not output, so a forged line changes neither | Open: #581 for what moves the cursor, and for a terminal made narrower while a row is written. None planned for rows that are there already when it is made narrower, for a terminal that does not tell its width or tells a greater one, or off a terminal. Before any prompt is asked in the terminal of a running command or harness, its lines must be marked apart from `sally`'s own in every case: also after anything but `sally` moved the cursor (#581), on a terminal made narrower or of unknown width, and when they reach the terminal through a pipe. `--tty` (#138) is raw by design and needs its own row |
| What is typed at the terminal of `sally run`, `sally chat` or `sally sandbox run` without `--stdin` while it runs is read by nobody and stays in the terminal's input. The shell reads it after the run, as a command | The user types it, and the sandbox's rows are marked, but for the cases in the rows on line-mode output and on `sally chat`, so a question there seldom reads as `sally`'s. After an answer other than `yes` the input is discarded | Open: #606. Type nothing there until the shell's prompt is back |
| A refusal by `sallyd` is printed as one line of up to about 1024 characters, and the errors of a manifest it refuses as up to 32 more of that length and one that counts the rest. A manifest that `sally` refuses itself, before it asks `sallyd`, has a line for each error and warning, of any length. Such a line can quote podman, an image, a file name or the manifest, and the terminal breaks it into rows without a mark, which can read as `sally`'s own | Every other byte is escaped, a line end included. The first row of a refusal by `sallyd` says `sally: refused:`, the exit status is not 0, and no question follows | Open: #582. Trust the exit status |
| A model's reply shown by `sally chat` keeps `\n`, and a row on the screen can lack the mark where the terminal, and not `sally`, breaks it: a terminal made narrower while or after the reply is shown breaks rows that were already printed; one made narrower than 6 columns during the chat cannot hold the mark and a character beside it; one that does not tell its width and has under 40 columns breaks the rows as they are printed, since they are cut for 40; so does one that tells a greater width than it has; standard output that is a pipe (`sally chat … \| tee`) is not broken at all, so a long line wraps wherever it is shown; and where anything but `sally` moves the cursor during the chat, the reply goes on from there: what the user types is echoed, a newline included, another program can write there, and Ctrl-Z and then `fg` bring the shell's lines | Every other byte is escaped, every row starts with the mark when it is printed, and `sally` asks nothing after the session started, so there is no question to forge; the exit status and the audit entries are not output. `sessions.chat` serves any process of the user's uid that opens `control.sock`, for any session with a model of the library; each chat is an `rpc.request` and its entries name the client | None planned |
| The task given to a harness (`SALLY_TASK`) is not a secret. It is in podman's state and in the environment of the harness's processes until the container is removed, and in the environment of `podman create` while that runs. If podman's pause process has ended just before that `create`, podman makes a new one, which keeps the task in its environment until it ends, also after the container is gone (probed, podman 4.9.3, PROBE_NOTES) | Outside the sandbox, only the user's own processes and root can read these. The command line of `sally run` is wider: it holds the task until the run ends, so any account that can see the host's process list can read it, and a shell may keep it in its history. The prompt of `sally chat` stands in its command line the same way. `sallyd` puts the task in no argv, audit entry, log line or error text (RT-SUP-01, RT-SUP-04), and names it in the audit log by its size and its value under the session's key (RT-SEC-07); what the harness repeats of it in a tool call is recorded and run like any other call. The mount-link probe's podman calls run just before, without the task, so a pause process is normally there already (RT-SUP-04) | Open: a task and a prompt read from a file (#605). Do not paste a secret into a task, typed or in a file |
| A prompt that the host sends to a session's model (`sessions.chat`) is disclosed to that session. The harness asks the same engine, one chat after the other: an engine that a model file took over can keep the host's prompt and give it to the harness in a later reply, and an honest one keeps the last prompt's state, so how fast the harness's next chat begins can tell it whether the two start alike | By design: the engine is the session's own and serves no other, so nothing crosses to another session. `sally chat` asks in a session of its own, which has no mount, network or tool; the user who chats with a session that runs a harness writes to what that harness can learn | None planned |
| A signal from outside the terminal (SIGTERM, SIGHUP, SIGKILL) ends `sally secrets set` at its prompt with terminal echo still off (Task 12). Ctrl-C does not: at the prompt it is a cancel character, and every return restores the terminal and discards unread input | Restoring it on a signal needs a handler, hence `unsafe` or a new dependency; nothing was read with echo on, and the help names `stty echo` | — |
| A secret value typed as an argument (`sally secrets set NAME VALUE`) is in shell history before `sally` runs | The CLI never takes a value from argv: it refuses the line, repeats no argument, and says to rotate the secret (maintainer ruling, Task 12) | — |
| Whole audit chain can be rewritten by the user, and the head is an unkeyed file in the same folder: appending any number of chained entries and rewriting `audit.head` to name the last one verifies, without recomputing anything before them. `sally audit verify` (#268, verify part) now catches damage and tampering that leaves the head alone: it fails on a log more than one entry past its head (the head is read again after the walk, so a running writer does not trip it) and on a log with no entries, whose files and head are gone, or with one entry and no head, cut to its first entry with the head removed, unless `--allow-empty` says nothing has been written yet or the first write did not finish (RT-AUD-01). Also accepted: one entry chained right after the head reads as an append in flight, and the writer adopts it on open as a crash leftover | Single-user machine | Paid tier: remote anchoring |
| Every argv passes `--security-opt label=disable`, so SELinux hosts lose label confinement | Rootless Podman on WSL2 has no SELinux; labels would block the shared socket and mount binds without relabeling host folders (`:z` rewrites user files) | Per-role SELinux policy on native Linux (v2) |
| Overlays (`staged` mounts, `.git` shields) are not `nosuid,nodev`: Podman 4.9.3 refuses other options next to `O` | `--cap-drop=ALL` and the user namespace make `mknod` fail (probed), and a set-id bit only ever names the user's own uid; kept `staged` upper directories sit under a 0700 session directory (Task 6b) | Revisit when Podman accepts options with `O` |
| Kept staged data has no deletion path in M1 (SI-11). Every stopped session's `stage/` stays in Sallyport's state directory, written by the sandbox (set-id files included), up to `runtime.stage_size` each; no product command deletes it, and removing it by hand needs `podman unshare` (its overlay work directories belong to the container's user namespace). A new session's admission counts only its own `stage_size`, so the leftovers are bounded only by the launch-time floor refusing new sessions | Inert: never executed or mounted into another session, under the 0700 session directory; a reused session id is refused (ARCHITECTURE §3.5); `sally session changes` lists it | Open, fix planned (#216): discard arrives with the apply engine (M4.5, AMENDMENTS-02) |
| Files a host tool will execute, planted in a granted mount. In an `rw` mount the sandbox writes working-tree hooks, editor and build files (`.vscode/tasks.json`, a `Makefile`), a `.git` made after the launch scan, a git directory under another name, or a `.git` symlink, which the scan neither shields nor reports; host git or an editor runs them later. On a `brokered` mount with narrowed approve globs, a write to a working-tree hook file outside them runs unasked and is not `protected-path` | `rw` is direct write by design and `summary()` says so (`[direct-write]`); `.git` directories present at launch are shielded and brokered writes into them are `protected-path` (RT-FS-12, MANIFEST_SPEC); the default approve glob `["**"]` asks for every brokered write | None planned: use `staged`, whose apply list arrives unselected (M4.5, AMENDMENTS-02) |
| A manifest kept where a session can write (§3: AT2 and AT3 do not control the manifest only while its file lies elsewhere). A session with `rw` on the folder that holds a manifest, or `brokered` writes its approve globs leave unasked, can rewrite it: more mounts outside the denylist, a wider shell policy, acknowledged wildcards. The next launch from that file starts the rewritten text if it validates | The CLI's launch gate (`sally session start`, `sally sandbox run` and `sally run`; MANIFEST_SPEC §1.2, RT-MAN-03): a manifest inside a folder its own manifest mounts `rw` or `brokered` is refused, for the folder of the name as given and of the file it resolves to; every launch shows the summary, warnings and acknowledged risks and needs consent bound to the exact text read (a typed `yes` on a terminal, or `--accept-manifest <sha256>`, on a terminal too, with every mount host written as its folder; a wrong hash refuses); `manifest.acknowledged_risk` and `manifest.warn` are audited before `sandbox.launch`. So a text changed after review launches only with consent given for that text. The place check sees only the text being launched and only that manifest's own mounts: a rewrite that drops the writable mount passes it, and a session that can write a folder another manifest mounts can change that manifest; in both cases the defence is the consent, and only the consent: a `yes` given without re-reading the summary launches the rewrite. Not covered: a link chain through a writable folder at an intermediate hop, a hard link of the file into a writable folder, and a bind of a subdirectory (#254); what is shown and accepted comes from the CLI's own validation, while `sallyd` validates the text again and resolves the mount hosts again after the CLI's check, with the `config.toml` it read at start, so a `config.toml` changed between the two (its binaries' folders are denylist rules) is not seen by the consent (#255). The gate is the CLI's: `sessions.create` itself shows and asks nothing, and only the user's uid reaches `control.sock` | Open (#254, #255). Until they close, keep a manifest outside every folder any manifest mounts `rw` or `brokered` |
| What the image build trusts. Its inputs: each base image is held to a digest that only the registry vouches for, CMake's binary to a hash its maker signed, the engine's source to the hash of an archive whose files were compared once with the commit's tree, and the harness's Python packages, native code among them, to hashes that only PyPI vouches for; nothing asks again whether an advisory applies to one of them (#497). The engine is one static executable, so the C and C++ libraries of the compiler's base are inside it, and a fix to them reaches it only when that pin moves. `make images-gpu` takes four archives of NVIDIA's CUDA 12.9 besides (`images/pins-gpu`: the compiler, the runtime, a set of headers, the matrix library), held to hashes that only NVIDIA's own list vouches for: the list has no signature, and the copy of it that another project keeps is no second author. NVIDIA's closed compiler makes a part of that engine, and NVIDIA's closed libraries are inside it; nobody here can read either. The loader and the five C libraries beside that engine are copied out of the build's container after that compiler has run in it, so their recorded hashes say what the build left there, not what the pinned base holds. No launch uses that image. The host's own tools (podman, its build tool, tar, sha256sum) are not pinned: a build tool may honour a `RUN` flag or a trigger in ways Sallyport cannot check, so the build refuses `RUN` flags and `ONBUILD` instead of judging them, and the Containerfile check is the only control on them, on `ADD <url>` (which podman fetches on the host's network) and on continued lines. The build helper judges what comes before podman's verb only (podman 4.9.3 honours a global option after it too): it confines the build's own calls and is no boundary for its caller. The image store and `images.lock` are the user's own files, taken as they are: nothing compares a bundled image's age. A security fix to what goes into an image raises the contract number, so a `sallyd` built with the new number refuses an older image that it takes as a role's default or whose digest `images.lock` names, until `make images`, `make images-install` and a restart of `sallyd`. From then on the lock names the new images only, and the old ones are still in the store: a manifest whose `runtime.image` or `harness.image` names an old one by its digest launches it without the fix and without a message. An older image with the same number is launched too, without the changes since that were no security fix | A build is the user's own act on inputs committed to the repository; its steps have no route, no host mount and no capability (RT-SUP-07), and a bad base or compiler still yields an image that runs only inside its sandbox, without a network | Open (#497) for the advisories and (#632) for an old image that a manifest names; none planned for the rest |
| A manifest's author (AT7) shapes the launch summary, which is the consent surface for a manifest shipped with a harness, an MCP server or a repository. Since 264fe1e the summary escapes manifest text, quotes globs, MCP arguments and the injection header and format, and names approvals, runtime sizes and proxy limits that differ from their defaults; every line that names a mount realpath, the `[data-can-leave]` line included, quotes it from its bytes (#322, #323 closed). It also names each setting that loosens the approval gate itself (a table of its own), shows an MCP server's search-path values escaped, and ends the launch block with a recap line counting the lines above it and what the manifest grants, with a rule for every public hostname, or one that needs the same acknowledgement, said in words. The recap gives numbers and no names: which folder, host or command it is stands in the lines above it, which it counts as written, not as the rows they take on a terminal; and a wildcard over shared hosting that the validator does not know is one rule like any other there (a row of its own). A search-path value is cut at 200 bytes, so a long one can hide the directory a command name resolves from; the marker gives the bytes not shown. The consent can be `--accept-manifest <sha256>`, on a terminal too, which whoever ships the manifest can also ship (a script, a README line): a hash that ships with a manifest launches it with no question, so the text is accepted unread, and so is one that the launch line computes itself; the summary is still printed. The block above a question shows the manifest's quoted text (an MCP server's command up to 200 bytes, a glob up to 256) without the mark that a sandbox's rows have, and so does a refusal's text: a part of it can wrap onto a row that reads as another line of the block, the model's among them. The true lines come after it, and the consent is over the digests that are launched, so it can mislead and cannot change what is launched | The summary's escaping, quoting and naming (RT-MAN-05). The launch gate shows text outside ASCII escaped and refuses a shown line that MANIFEST_SPEC §1.2 lists as refused; a mount whose realpath is not UTF-8 is refused by the validator (`path-chars`; sally-core `manifest_validate.rs` `a_mount_whose_realpath_is_not_utf8_is_refused`); whatever the summary says, the validator and the denylist's rules hold (RT-MAN-02; what they do not reach: the Windows-drives and another-spelling rows). The hash binds the exact text (another text refuses, never a question instead), the flags' help says never to use a hash that came with the manifest or to compute it in the line that launches, and by hash every mount host must be written as its folder; a shipped script the user runs is code running as the user (§3, out of scope), and a command copied from a README is the user's own act | The hash: none planned |
| Overlay lower layers (`staged` roots, `.git` directories) cannot be compared inside the container after `init`: an overlay reports its own device | Every pin is re-checked on the host without following symlinks just before `podman init` (RT-FS-26, whose `staged` case has no other launch-time check), and the overlap rule (RT-AG-08b) keeps every other live sandbox from writing anywhere above, at or below the mount; host processes of the same user are trusted; the OCI config verifier checks each overlay's `lowerdir`, `upperdir` and `workdir` against the grant before `start` (Task 14) | Residual: a swap of the lower layer's contents between the host re-check and `init` by a host process of the same user |
| Podman reads configuration from places the argv cannot name: until Task 14, `$HOME/.config/containers/mounts.conf` of the user's home reached every container as a `/run/secrets` copy, because podman builds the spec at `init` and only `create` had `--default-mounts-file` (#11's test checked the wrong string) | Hermetic podman gives podman a private empty `HOME`, `XDG_CONFIG_HOME` and hooks directory, checked empty before every launch, a generated `containers.conf`, and the empty mounts file on `create`, `init` and `start` (user and system `mounts.conf` both out); its environment is an allowlist, so hostile variables in `sallyd`'s environment never reach it; an image's own health check and declared volumes are turned off by the argv (`--no-healthcheck`, `--image-volume=ignore`, both required by the argv check), a health check Podman recorded anyway is refused, and removals take anonymous volumes (RT-SUP-05); then the OCI config verifier compares the generated config with the argv's intent as an allowlist before `start` and refuses any difference (`sandbox.config_mismatch`, RT-SUP-04). The storage roots podman reports at start must lie inside its data home and runtime directory, or every launch is refused `storage-root`, and they join the mount denylist; the verifier holds each container's directories to those roots (RT-SUP-06) | Residual: other image stores a configuration can name, and the volume path, are not read (#369); the storage verdict is reached once at start, so a same-UID swap of a root after start is not seen (same-UID attacker out of scope). A podman upgrade that changes what it generates refuses launches until the verifier is updated (fail closed). A same-UID host action that returns the container to the created state between the verification and `start` makes `start` build a spec nobody verified; it carries the empty mounts file, and `confirm_running` refuses the launch (the init pid changed), but that spec runs for the start grace first (same-UID attacker out of scope) |
| What a sandbox learns about the user and the host (§1, beside A10). Podman binds its own `/etc/passwd` and `/etc/group` into every container (probed, PROBE_NOTES); whether the entry for the user's uid under `keep-id` carries the host account's login name and description is not measured. The container's mount table shows the host paths of bind sources and overlay layers. Any allowed egress host can carry either out. With a rule whose names the sandbox can point anywhere, the filter's refusal shows which networks the host has routes to, one address per connection | The paths name folders the user granted; nothing in them is a secret under SI-3. The route probe is bounded by the admission rate, and every try is an `egress.deny` | Account entry: open, fix planned before v0.1 (#251): a fixed generic entry. Mount-table paths: none planned. The route probe: none planned |
| The broker connects to a name inside a folder the engine controls (Z2). What may stand there is checked: no link, a socket of the expected owner, and a peer of the expected uid and gid; the broker connects to the object it checked (RT-INF-06; §4 G2). Not checked: that the peer is a process of the instance's own cgroup, and that the folder is still the instance's own tmpfs | Whatever answers there is untrusted anyway: its bytes are parsed as hostile input and none of them reaches the harness unparsed (RT-INF-08). The folder is a 64 KiB tmpfs inside the container, so it fills nothing of the host's | Open (#448): both checks at the connect |
| The memory limit of an engine can be wrong. `--memory` is the estimate of `model::fit`, from the numbers the model file states, with a fixed margin that is not calibrated. An engine that needs more than its limit is killed at it, and its session ends `model-lost`, or `start-failed` when that was before the model was served. The host's share is counted for one session, not for all live ones together, so several sessions can together be given more than the host has | An engine killed at its limit ends its session, and the next one is served a model (RT-INF-04); one session's containers are held to 75% of the host's memory (RT-INF-09) | The margin is calibrated on real models: open (#411). A sum over all live sessions: none planned |
| Per-user kernel allowances shared with the host. Under `--userns=keep-id` a sandbox's processes run as the host user's kernel uid, and the kernel counts some resources per user, among them inotify instances and watches, pipe buffer pages, the user's process count (each container has its own pids limit, RT-AG-09; the per-user count is the sum over up to 64 live sessions). So a sandbox could use up or shrink an allowance the user's own programs (desktop and IPC software) share. Measured on the development host: while a sandbox holds its share of the account's inotify instances or inotify watches, the account's other programs are refused new ones, and new pipes get the smallest buffer; all recover when the sandbox lets go. POSIX message-queue bytes were measured the same way and are closed: every role's limit is zero (`--ulimit msgqueue=0:0`), required by the argv check and held by the OCI verifier, and a workspace's message-queue create is refused (RT-AG-09; the other roles are held by the argv check and the verifier's unit tests) | Availability only; it needs no capability and no network | Open, fix planned with the isolation tier |
| A sandbox shares the host account's kernel accounting for descriptors in flight between processes. By holding many, it can make descriptor passing fail for the account's other programs. Stopping the session restores it once the session's containers are gone. Descriptors a sandbox has sent to a socket outside it may stay counted until that socket's owner reads them or closes it (from the design, not measured) | Availability only; it needs no capability and no network. Each container's own descriptor limit (the argv check and the OCI verifier hold it) does not bound descriptors in flight (#271) | Open, fix planned with the isolation tier (#271) |
| A descriptor that a sandbox sends along with its bytes is closed by the thread of `sallyd` that reads or closes its connection, and that thread waits for the close. `sallyd` never takes one: it reads plain bytes, and the kernel closes what came with them, on the read or when a connection with unread bytes is dropped. What a workspace sends to `net.sock` meets a thread of that session's own, which no other session waits for (RT-NET-15). Its bytes alone go on to `sallyd`'s one thread, which still reads and parses them, as it does what upstreams send: all connections of a session read in one line, one at a time and at most 16 KiB a turn, so a session that never stops sending makes the others wait for one turn of its own at a time. The thread is `sallyd`'s, outside the CPU limit of the session's container, so sessions that flood at once may each keep one more core busy, at the pace of the proxy that reads them (not measured). What is left there: a file that is slow to free (measured: it can take seconds) holds the session's own connections, and one on a hung filesystem has no limit known (not measured). What an engine sends to `infer.sock` meets a thread of its instance's own in the same way: the engine's weights file, when the library lies on a slow or hung filesystem, holds that thread, and with it the next connect to that engine; once the engine was ready, a wait past the connect's limit of 5 s loses it and ends the session (`model-lost`). A stop gives the thread of `net.sock` 1 s and that of `infer.sock` no time beyond its container's, then leaves it behind with its session's descriptors still reserved. The thread that reads the free space for the floor is counted with them: it hangs with a filesystem that does not answer, and a stop gives it 1 s too. With 8 left behind no session starts until one ends. The sessions that run by then are left alone, so there can be 136 of them in the end (7, two for each of the 64 live sessions, and the instance that one of these has), and what they keep reserved can refuse a session before there are 8 (`fd-budget`). A `sallyd` that exits meanwhile says so in its log; a wait that a signal ends does not hold the exit (measured: 1.2 s, with 60 s left), one that no signal ends may hold it, and with it the next start. The sockets of the harness (`agent.sock`, `llm.sock`, `out.sock`) are still read and closed on `sallyd`'s one thread, and every session waits for such a close. A harness has no mount of the manifest's, so the files it can send are those it can only read (its image's, and the few that podman adds to every container), those of its own `/tmp`, and memory files; the last two are held to its memory limit of 1 GiB. How long the close of one it can only read takes, when podman's storage lies on a slow or hung filesystem, is not measured | Availability only: on `net.sock` and `infer.sock`, of the session whose sandbox sent it, and of every new session once 8 threads are left behind; on the harness's sockets approvals, stops and the limits of every session wait. Nothing is let through meanwhile. No role can ask for a lingering close, which would have named the wait itself (RT-NET-14), and none can make an internet socket of another protocol than TCP, UDP and ICMP, and no ICMP one can send (RT-NET-12, RT-NET-08). A large memory file closes fast (measured once on Linux 6.18: 2 GB in 0.08 s) | Mitigated for `net.sock`, a thread of its own for each session, and for `infer.sock`, one for each instance. Later, as an extra, the kernel's switch that refuses descriptors on a socket, `SO_PASSRIGHTS`, Linux 6.16 and later (#550). Open: the harness's sockets, for which only that switch is planned (#550). None planned for the memory file |
| A Unix socket created in a mount after the launch scan (a host daemon starting later, git's fsmonitor socket) is reachable from the sandbox | The scan refuses sockets present at launch (RT-FS-13); a host program that creates a socket in a folder the user shared is the user's own configuration | Re-scan or watch mounts for new sockets (v1.1) |
| A FIFO in a mount is a channel to a host process that reads it, in every mount mode: opening a FIFO for writing passes a read-only bind (probed, PROBE_NOTES), as `connect` on a socket does. The launch scan refuses sockets but ignores FIFOs | A host program that reads a FIFO in a folder the user shared is the user's own configuration, as for a socket made after the scan (row above) | Open, fix planned (#253): the launch scan treats a FIFO like a socket |
| A workspace needs kernel 5.14: the free-space floor kills through `cgroup.kill` (5.14), and the launch scan needs `STATX_MNT_ID` (5.8) to stay out of nested mounts | On an older kernel a launch is refused, rather than run without that kill or walk blind | `sally doctor` fails below 5.14 (Task 12) |
| The directory underneath a host mount point. A non-recursive bind shows the directory the mount covers (no test asserts this), which the launch scan cannot see from the host, so the scan refuses a launch over a mount point inside a granted folder (`mount-beneath`, RT-FS-16). Left: a mount made after the scan. What the directory held at the scan was scanned and shielded, but while the mount stands, what the sandbox, or a file tool in an `rw` mount, writes there is out of the user's sight; the file tools of a `ro` or `brokered` mount do not cross it. A mount made in another mount namespace hides nothing from the scan, which walks the directory itself | A mount inside a granted folder is the user's own configuration | None planned |
| An `rw` session can leave launch blockers in its folder: a socket file, a 33rd `.git`, a `.git` under a name holding `,` or `:`, or a tree past the scan's bounds. Every later launch of that folder is then refused until the user cleans it up. Likewise, files that make a folder read as a git directory, in its mount's root or any folder under it, make every later `rw`, `brokered` or `staged` mount at or under it fail validation with `protected-path` | Fails closed: availability only, and the refusal names the cause | None planned |
| The overlap rule compares paths and identity chains walked with `..`, at validation (the mounts of one manifest) and at reservation (against live sessions), so a host bind of a *subdirectory* of another mount, of the same manifest or of a live session (or a btrfs subvolume reached through its own mount), is not recognized as overlapping. Within one manifest that can leave a `rw` view of part or all of a `brokered` folder (either root may be the bind of a subdirectory of the other). Two binds of `/` nested directly in each other also end the walk early, at the inner one. The reservation's own copy of the walk still ends at a folder bound on its own child, which the validation walk climbs past (#242) | Needs a bind mount made by root or the user; the sandboxes cannot create one | TODO(#17): compare `(st_dev, path inside the filesystem)` from mountinfo; TODO(#242): the reservation calls the validation walk, so one walk remains |
| A hard-linked regular file shared by a `rw` mount and a `brokered` mount (of one manifest, or of two sessions) is one inode under two unrelated folders: directory identity does not see it, and a write through the `rw` name changes the brokered file with no approval asked | The user or their tools on the host, or an earlier session with `rw` on that filesystem, can make the link; whether a sandbox can link across two of its own mounts is not measured. The broker refuses its own write to a brokered file with more than one link (`hard-link`) | #241: the launch scan could refuse or report a multiply-linked file in a `rw` mount when a `brokered` mount shares its device (cost: package stores hard-link by design) |
| `runtime.stage_size` (staged and `.git` overlay writes, #14) is a **soft** limit, with three gaps. First, it is triggered by the state filesystem's usage, so space freed elsewhere on that filesystem can let a staged directory grow past it before a walk runs. Second, the walk counts names, so a file kept open after unlinking it (or an `O_TMPFILE`) is not counted. Third, a file-tool write on the sandbox's behalf runs in `sallyd`, not in the container the walk freezes and the kill ends (floor row) | The **free-space floor** covers all three. Every 250 ms a thread of the session's own reads `fstatfs` of every filesystem a sandbox can write to, and the container is frozen or killed below `max(4 GiB, 5 %)` free. It bounds the time a session goes on below the floor, not its bytes (next row). It counts every byte (free bytes, not free inodes: on a filesystem with a fixed inode table, empty files use up inodes while free bytes barely move; open, fix planned, #273, inode part), races nothing, and also covers `rw` mounts, which had no limit before, and `brokered` mounts, written by the broker's file tools: the broker is a writer outside the container, so each of its writes is also checked against the floor first and refused `disk-floor` below it (a check, not a reservation: the overshoot is at most the writes already past the check, one agent frame each), and a write to an existing `staged` file truncates at the open, so it copies nothing up. The walk itself runs on a frozen container, so renames cannot hide data from it. A session that this limit ended is unpaused if its first removal fails, and may then write until it is removed or the floor acts. Rootless Podman has no per-directory quota for overlay upper directories. The shell tool holds the exec gate only while an exec starts, so `stage_size` applies during a command too (#24, Task 11; RT-AG-09) | Filesystem project quotas, or a size-limited filesystem for `stage/` (v1.1) |
| The floor is a poll. A writer crosses it by what it writes until it is frozen or killed: within 0.5 s of the crossing while every watched filesystem answers promptly, one 250 ms poll and at most 100 ms for the freeze included, and within about 5 s when one is slow or does not answer. No stall of the daemon's loop, whatever its cause, adds to that. It is a bound in time, not in bytes: at several GB/s, half a second is a large part of the 4 GiB minimum. A freeze waits for calls the kernel is already in, so on a saturated disk the container is often killed instead. On btrfs, `statfs` is approximate. Three availability effects: growth on the state filesystem from any source wakes every session's stage walk there, so another session (or the host) can cause brief freezes, and a walk slowed past its 10 s deadline is `unmeasurable` and that session is killed, so one session's I/O, or the host's, can get another session killed; the floor watches `brokered` roots too, so a launch whose brokered folder's filesystem is already below the floor is refused, and growth from any source on that filesystem kills a session with a brokered mount there (for example a brokered folder on a nearly full Windows drive under WSL); and a container being torn down at `sallyd` shutdown can be left paused (#14, from a review). Since the floor watches the audit log's filesystem for every session, launches are refused and sessions killed while that filesystem (by default the home's) is below the floor (4 GiB or 5 % of it, whichever is larger), whatever filled it. The floor takes one reading per device, at the first watched directory on it (the state directory, then the written mounts in order, then the audit log's directory), so a per-directory quota on another watched directory of that device is not read; writes there fail at the quota, not at the floor. The floor's freeze reaches the workspace container only. A kill by the watchdog, for the floor or for `runtime.stage_size`, ends what else writes audit entries of the session before the workspace's `podman kill`: no harness or instance launches into the session any more, its operations close, and its harness is killed. What the harness had sent by then, as much as its connections and those still waiting to be accepted hold, is still read until the session's stop shuts the two listeners, after the workspace is gone: at most 20 requests a second after a burst of 40 on `agent.sock`, 5 after 10 on `llm.sock`, each of two entries or more (a call that needs approval is asked for and withdrawn, and never runs). After the floor's act that end of the other writers waits for the floor's entry, at most 1 s, and for the daemon's loop, and until then the harness goes on. While `podman kill` hangs or fails, the requests to the egress proxy of a workspace that is not frozen (after a `stage_size` kill whose first removal failed, a failed pause or unpause, or an act of the floor that did not work) are entries too, those in an intercepted tunnel with no rate (#228). A file-tool write on the sandbox's behalf runs in `sallyd`, where the session kill does not reach it; one into an `rw` or `staged` mount holds the exec gate the walk and the stop need, and a `brokered` one does not wait for it | The floor's minimum leaves the overshoot room. Two threads for each session read the free space and freeze the container through its scope cgroup, without podman and without the daemon's loop (the one that reads can outlast its session when a filesystem hangs: the row on descriptors that a sandbox sends); a freeze that is refused or not confirmed within 100 ms is a kill there. Nothing Sallyport does thaws what the floor froze: no walk's end, no retried removal. It always ends: the entry and the kill follow on the loop, and if the session is still there after 10 s the thread kills it, again every 10 s. The entry comes after the act and says what was done (`held`); if `sallyd` ends in between, the note of the row on hanging logs says so at the next start (RT-AG-09), unless `sallyd` was killed in the moment between the act and that note: then only the operational log has it. A walk's freezes are bounded: one walk at a time, at most 10 s each, at least 2 s apart per session. Nothing frozen can write. A session left paused at shutdown is removed by `remove_orphans` at the next start, or by the periodic sweep within a minute after it, and at the latest by conmon's `--timeout` backstop, `runtime.timeout` + 689 s after its `podman init`, frozen or not (#92, RT-AG-16); both sweeps remove only containers carrying this installation's label, never another daemon's or a test run's. A session whose file operation outlived the stop drain when `sallyd` shut down leaves its container running with no watchdog until that next start or that backstop, whichever comes first (#96) | Per-session growth pre-filter (v1.1) |
| A file-tool operation runs in `sallyd`, not in the container, so neither the watchdog's kill nor the session's stop cuts one that is already inside its call. One on an `rw` or `staged` mount holds the exec gate for its whole length, and the stage walk and the stop's container removal take that gate with no timer of their own, so they wait for it; a call stalled in the kernel (a hung filesystem under a mount) is not bounded by the frame | What one such operation can do is bounded in data. An `fs_write` writes its own content and nothing else: at most what one frame of the session socket carries (256 KiB; in a driven session one script line, 64 KiB). It never reads or copies an existing file: the open truncates it, so a `staged` mount's lower file is copied up without its data (RT-AG-09). An `fs_delete` removes one name. At most 16 calls are in flight per session, those on `rw` and `staged` mounts one at a time under the exec gate, and a write or delete that has not begun when the stop is signalled does not begin; so the operations already inside their calls at a stop write at most 16 frames (4 MiB) between them. The stop waits at most 5 s (`STOP_DRAIN`) for them and then answers; if one is still inside its call the answer is stop-failed (RT-AG-15) | The bound is on data, not on time. Replacing or deleting a large existing file makes the filesystem release the old file's blocks inside that one call: no file data is written and space is freed, but the time depends on the old file and the filesystem, as does any call on a slow or hung filesystem. Until the operation returns the session stays `closing` and its idle container stays (ARCHITECTURE §5.4); conmon's backstop is the last bound |
| A crash after the host's crash setting was changed. `sallyd` reads the setting (`core_pattern`) when it starts and before the first podman command of each launch. If root on the host gives the dumps to a socket after that (a crash collector is installed; on WSL the setting is the one kernel's, so root in another distribution can do it), a crash in a container that already runs, which a sandbox can cause on purpose, gives its memory to that socket. So does a crash of the podman or conmon that serves it. Such a dump can be far larger than the container's memory limit | No sandbox can change the setting, only root on the host. Every later launch is refused `core-pattern`, `sallyd` does not start again on such a host, and `sally doctor` says FAIL. Stopping the sessions ends it. If `sallyd` was killed meanwhile, no start sweeps its containers while the setting stays: they end at conmon's `--timeout` backstop (the next row), or once the setting is changed back and `sallyd` starts | None planned: sessions that run when the setting changes are not ended |
| A `sallyd` killed outright (SIGKILL, OOM) stops none of its containers, and audits nothing about them | Conmon's `--timeout` backstop (#92) kills each of a session's containers, the inference instance's included, `runtime.timeout` + 689 s after its own `podman init`, running or frozen, and `--rm` removes it; `check_argv` requires the exact value and the config verifier compares podman's `.Config.Timeout` with it (RT-AG-16); the next start's orphan sweep removes the containers and probes still left, of every role (RT-AG-08b). Residuals: the bound runs per container from its `init`, not from session start; it depends on conmon surviving (a same-UID kill of conmon is out of scope); a backstop kill leaves no `session.stop` entry, like any work of a killed `sallyd`; a stop already under way that had not waited for its entries is named by the next start (`session.unaudited_stop`, the row below). `sally audit verify` names each session with a `session.start` and no `session.closed` (the newest 256; the older ones are counted) and says that it may still be running (unit tests), after its containers are gone too, since nothing writes its end later; it names no launch without a `session.start`: one whose `sallyd` was killed before that entry, or a failed start whose container is not confirmed gone (that one has a `sandbox.stop_failed` or `sandbox.cleanup_abandoned` entry) | None planned |
| A `session.stop` that the audit log refuses twice is missing there, and with it that session's `in_flight` and the mark of its seal. So is one refused once by a `sallyd` that then ends before the second try is written, and one whose write failed so that nobody knows whether it is there | The first refusal keeps no container: they end, then the entry gets one more try before `session.closed` (RT-AUD-03). `session.closed` carries the reason if the log takes it, and the operations log names the missing entry, or, when the start's own entry was refused, that one, after which a `session.stop` is not tried again | None planned |
| An audit log that hangs holds back the entry a stop writes first | A stop waits at most 1 s for its entries in all (RT-AG-09, RT-AUD-03, RT-AG-15). Its other waits for a container it holds (one still being launched: ARCHITECTURE §5.4) are these, and such a log can lengthen only the first, within its bound. Before any container is removed: up to 5 s for calls in flight, 5 s for the last reading of a harness that ended by itself, 2 s for the end of an engine that was lost, and two readings of an engine's counters of up to 15 s each. Then, at each try and for each container on its own: one more such reading for the engine's, and a last reading of up to 10 s for the harness's and for the workspace's. Two waits of the workspace's have no bound: for a call still at work after the 5 s (one that only waits for its entry is not waited for), and for the exec gate (the row on file-tool operations). Once the workspace's container is gone, a session with network access waits for its proxy too: up to 5 s for the open connections to end, each with its `egress.close`, and up to 5 s more for the entries still asked for. Such a log can lengthen both, within these bounds. Then, in every session, the release of its folders waits, with no bound, for a call that still waits for its entry. None of these holds back a container, only that release and what comes after it, `session.closed` among them. A late entry says that it is late. The answers that can go ahead of an entry are the denial of a prompt that the stop withdrew, and a stop's own answer that it has failed; an effect never does. If `sallyd` ends first, its next start writes `session.unaudited_stop`, which ends nothing: `sally audit verify` still names such a session as one with no `session.closed` | Accepted: if the machine restarts, or a logout empties the runtime folder, before the log answers, the stop has no entry. The log then shows the session's start and no `session.closed`, and `sally audit verify` names it |
| A launch that fails after its mount-link probe or its container was created gets a cleanup retried in its own task, backed off and capped (`sandbox/launch/teardown.rs`): at most ten tries (pauses 2, 4, 8, 16, 32 s, then 60 s four times), each `podman rm --force` by name with the removal that thaws before each retry, or, once the free-space floor has ended a workspace launch, kills through its cgroup and thaws nothing, then the launch's directories (at most three more tries once the probe and container are gone). The cap counts tries, not time. A cleanup that ends with the probe or container not confirmed gone writes `sandbox.cleanup_abandoned` (denied). A workspace launch then keeps its reservation (its mount claims, one of the 64 session slots, its descriptor share) until the daemon exits, so no orphan sweep takes its container or probe while the daemon runs; a harness launch keeps its session's harness claim, and an inference launch the one model slot, until its session's stop has removed the container and the probe, so no sweep takes them meanwhile either; every other model launch is refused `model-busy` while the slot is held. No stage walk watches the container; a workspace's free-space floor, which runs from before `podman start`, does until it is confirmed gone, or until the daemon exits when the cleanup gives up. Directories its cleanup could not remove are recorded in its audit entry (`directories: kept`) | Conmon's `--timeout` backstop ends a workspace or harness container `runtime.timeout` + 689 s after its own `podman init` (RT-AG-16); one whose launch failed before `init` has no conmon and runs nothing. Shutdown does not wait for a workspace launch's cleanup, and for a harness's or an instance's only as far as its session's stop does; it exits non-zero, naming the launch, while one has not confirmed its container gone (an abandoned launch is named even after a sweep took its container). The next start's orphan sweep removes the containers and probes still left, or refuses the start when a removal fails, and its stale-state step removes the runtime `sessions/` tree, a workspace launch's socket directory with it. An inference container has the same backstop, from its session's timeout, and the sweeps take it and its probe too once no session owns its id | Open, with #216 (M4.5): directories a failed launch's cleanup could not remove (a workspace's `sessions/<id>` in the data directory; an inference instance makes no host directory) are recorded and not swept; the command that will discard kept stages (#216) removes them and must tell them apart from kept stages. Only a workspace launch's socket directory is removed, by the next start's stale-state step. The sweeps run one plain `podman rm --force` per orphan and never unpause, so an orphan left paused stays frozen if its removal fails; podman's `rm --force` of a paused container relies on cgroup v2 (`sally doctor` fails on v1, and a workspace launch is refused when `/sys/fs/cgroup` is not cgroup2) |
| A launch task that ends before its handle exists (a panic, or the task dropped), and a launch handle dropped without a stop. The launcher's guard hands the container, the directories, the claim and the forms to the cleanup at every step, and the launch is refused `launch-lost`; a dropped handle has a launcher task stop its container until it is confirmed gone, claims and slot held meanwhile (RT-AG-08b). What remains: a drop with no runtime, or a cleanup or stop cut by shutdown, waits for the next start's sweep; a leaked handle is never dropped, so its drop stops nothing; a dropped handle's secret forms stay with the redactors until `sallyd` exits, by design; the `egress.close` of a tunnel open at the unwind is lost (the listener is aborted: fail closed); a launch whose task is lost after its refusal was written has two `sandbox.refuse` entries, the second `launch-lost` | Shutdown names every container not confirmed gone and exits non-zero; the next start's sweep removes what is left or refuses the start; conmon's `--timeout` backstop ends every role's container (RT-AG-16). The windows after create, after start and before the handle each have a container leg (RT-AG-08b, `crates/sallyd/tests/cleanup.rs`) | None planned |
| A stop that cannot be confirmed (the container is not known to be gone). The supervisor retries by itself, with no request, pausing 2 s to 60 s, rounds uncapped; one `sandbox.stop_failed` is written per stop, only while the strict existence probe does not say the container is gone, and one `sandbox.stop` once it is (RT-AUD-03). The operational log carries the first ten failed attempts and then one at each doubling of the count | The container's life is still bounded by conmon's `--timeout` backstop (RT-AG-16); the audit sign is the `sandbox.stop_failed` entry | None planned |
| Name lookups are shared across sessions. The proxy's lookups are capped at 64 in flight across the daemon and 16 per session, a lookup that finds no free daemon slot fails at once (`resolve-failed`), and a slot stays taken until its blocking call returns. Four sessions whose lookups resolve slowly (an allowed host whose nameserver does not answer; under a wildcard rule, any fresh name) hold all 64, and every other session's `CONNECT` then fails until those calls return (`session::lookup` `the_global_bound_holds_across_sessions` shows that state); with 64 live sessions allowed, a quarter share no longer protects the rest | A session's share keeps one session from taking every slot; the effect is availability only, lasts as long as a resolver's timeout, and needs allow rules whose names resolve slowly (a wildcard rule makes that easier) | None planned |
| A panic in a daemon-scoped task (a start task, a supervisor, the sweep, a control connection) stops every session, and `sallyd` exits non-zero; with `overflow-checks = true` in release builds, an arithmetic overflow is such a panic | By design: it fails closed. No sandbox-reachable panic is known. The memory estimate over the numbers a model file states (`model::fit::shape_of` and `engine_memory`) uses checked arithmetic and refuses, `model-unfit` | None planned |
| The orphan sweep's `podman ps` listing is refused whole past 64 KiB, which stops every sweep, startup and periodic, until the listing shrinks. The live-session limit (64, `session-limit` at reservation) keeps the worst listing of live sessions at about 46 KiB: at most two 185-byte lines each (a container or its mount-link probe), counted twice as margin (sallyd unit tests in `sandbox::budget`, `overlap`, `orphans`). Lines no live session accounts for are not bounded: the one inference instance and its probe are listed but not counted (two lines, held by the headroom), and several killed predecessors' leftovers, or containers made outside the daemon under its label, can still push the listing past the cap | The 16 KiB of headroom absorbs some of them. Past the cap the startup sweep refuses the start and names the recovery (`podman ps --all --filter label=sallyport.installation=<id>`). A failed periodic sweep is an oplog line, retried a minute later. Only processes under the user's own UID can make such containers | Page the listing if a cap is ever hit in practice |
| A session's secret forms leave the audit and operational logs' redactors right after its last entry, `session.closed` (#85, #94). Open, fix planned: the daemon's panic hook writes a panic's whole message to the operational log when the panic happens, also after the release, so a panic message holding a form would be logged unmasked (the hook will write a fixed text and the location only). Entries still outstanding at teardown may land after `session.closed` and after the release, or are lost if `sallyd` exits first: of the session's proxy, an append that still waited or ran when the egress stop's second bound of 5 s ran out (an oplog line says how many), a dropped body's `egress.response` included (#72). A launch task that ends after registering a session's forms and before its handle exists has them released by the failed-launch cleanup, after that cleanup's last entry (RT-AG-08b). One that ends with no runtime to clean up on, or a start task that panics once the handle exists (the handle's drop stops its container), never releases them. A launch whose result is sent but never received is stopped by a launcher task until its container is confirmed gone (RT-AG-08b; the row on a lost launch task above has what remains) | An egress entry holds the sandbox's own request text (host, target), which can hold a value the sandbox learned (rows above); every egress entry of a proxy session with secret grants (interception) carries that session's own forms to the writer, which masks with them, whenever it lands (`SessionRedacted`; RT-SEC-07's post-release clause), so the release changes nothing about what is redacted: forms only, as for a live session's entry. The watchdog's entries and those of an instance's observer are written before `session.closed`, also when their task is gone. RT-AUD-03 asserts the order on the normal path. For the secret forms the unreleased cases fail safe: the values stay redacted, and in `sallyd`'s memory, until it exits | A sealable per-session teardown handle for the egress writer, with the session Recorder's seal (#156, ordering only); none planned for the two cases that never release the forms: they stay until `sallyd` exits, and the container is stopped by the handle's drop or taken by the next start's sweep |
| An interpreter the host registers in `binfmt_misc` with the `F` (fix binary) flag runs inside sandboxes, with sandbox privileges, for any file matching its magic. binfmt_misc is not per-container, and `F` opens the interpreter at registration. On WSL, `WSLInterop` (`/init`, magic `MZ`) makes a Windows executable start the host's `/init` inside the container (found in Task 6c) | The interpreter runs with the sandbox's namespaces, seccomp profile and no capabilities. WSL interop cannot reach Windows from a sandbox: there is no interop socket and no `WSL_INTEROP`, and `AF_VSOCK` is refused (RT-NET-12, RT-FS-11; RT-FS-11's Windows-executable leg runs on WSL only, so CI holds the claim by its other legs) | #21 (M6): evaluate an empty per-user-namespace binfmt_misc instance (kernel ≥ 6.7) so such executables fail with `ENOEXEC` |
| Audit redaction matches a secret's forms only. A sandbox that transforms a value it holds (reverses it, splits it across requests, spells a hostname label of it in mixed case, which the proxy logs lower-cased) writes text no redactor recognizes. The logs mask the forms of live sessions only (by design): a stored secret no live session holds is not masked, so a mount copy of it is logged like any mount content if sent. Accepted because masking it would keep every stored value resident for the daemon's life and need a second store loader; revisit if any new path lets a store value reach a sandbox other than the user's own mount or an upstream echo. Two escapes precede the mask, on text that is not the sandbox's: an OCI config mismatch is escaped where it is found (host- and image-chosen parts, read before the container starts), and a staged-changes listing error escapes a `stage/` directory name, a name only `sallyd` writes. One more case is open: several control-socket refusal entries escape and cut their text before the writer masks it (open, fix planned, #293: declared raw, so masked before the cut; no sandbox-chosen text reaches them today). A validation error never repeats, as written, manifest text that failed its own check; a refused mount host can be shown as the folder it resolves to. Masking is one pass: the writer locates every occurrence of every form (its own and the patterns an entry carries for its session) in the original text, those that overlap one of the same form included, and merges overlapping ones before it replaces any, so values that contain or overlap one another are masked whole (RT-SEC-15: a value holding another session's own value, a value overlapping itself; `an_entrys_own_patterns_and_the_writers_mask_in_one_pass`, `the_session_sink_and_the_writer_mask_a_value_holding_its_own_in_one_pass`, `an_occurrence_overlapping_one_of_the_same_form_is_found`); the store neither refuses nor warns about such a pair (none planned) | SI-3 keeps the store's values out of every sandbox; a value from the store reaches a sandbox only through an upstream that echoed it, and the proxy's response redaction replaces every form first. A copy in a mount (a project `.env` holding the same token as another session's grant) is the user's own, and that sandbox can already read and send it. Every audit entry declares the text a sandbox chose, or text that can carry it, raw; the writer masks it whole with every live session's forms before it cuts or escapes it, and the operational log masks before it caps (RT-SEC-15, RT-SEC-07) | #160 (the lower-cased host) |
| Sandbox text that spells the log's own markers. The escaped text keeps `[ ] : ( ) + .` and a cut tail is written inside the text, so a sandbox can send `[REDACTED:NAME]` or a cut tail itself, and a reader of the log or an export cannot tell it from the writer's own: an entry can look as if a named secret was sent somewhere, or as if the text ended at a cut | Masking is unaffected: a real value is still replaced. Only the hex style reports its cut apart from the text (`target_cut`) | None planned |
| Digests of unmasked text. An action's digest covers its bytes before masking, so logged as it is it would confirm a guess of a secret the action held. The prompt and the call's entries carry it only under a key (`action_mac`: HMAC-SHA-256, a 32-byte key drawn at the session's start, held only by the session's approvals and freed, not wiped, with them), so a reader of the log or an export can compare the entries of one call with each other and compute none of them (RT-SEC-07, `rt_sec_07_no_entry_of_an_approved_call_confirms_a_guess_of_its_secret`). The whole contents of a session are named by their size and a value under a second key of the session, held by its recorder (`content_mac`, `note_mac`, `task_mac`): a write's bytes, a fetch's body and answer, a read's bytes, a listing, a command's output, the agent's note, a model request and its answer, a driven turn's text, and the task of a session's harness, of which the create's `rpc.request`, written before the session has a key, has the size alone (RT-SEC-07, `rt_sec_07_no_entry_of_a_session_confirms_a_guess_of_a_content`). What remains, accepted (#505): the plain SHA-256 of a session's manifest and script (`rpc.request`, `session.start`), the script's over the text of its driven turns too; the plain SHA-256 in the tail of a cut text and of a fitted entry's arguments, both over the whole masked text (the part that is not shown included, as of a long command or an MCP call's arguments), where a secret that `sallyd` was never told of is not masked; and within one session equal contents have equal values and sizes stay, so a content that the log shows elsewhere can be recognised | A hash does not hold the value; it confirms a guess of the whole content, so a short secret is at risk only where the rest of the content is known. The manifest's and the script's hash stay plain because a user compares them by hand (`--accept-manifest` takes the manifest's). A manifest should name secrets and hold no value, but a short one written under a harmless name is not recognised. A secret that `sallyd` was never told of stands in clear in the shown part of a cut text anyway. Equal values are what lets the entries of one session be compared, and a content recognised that way already stands in the log. Entries written before the fields were keyed keep their plain `action_sha256`, `sha256`, `content_sha256` and `note_sha256`; nothing rewrites them | None planned |
| An entry whose arguments pass the 4 KiB cap is fitted under it: its declared texts are cut lower and kept as text, and what is cut is not kept. A sandbox can lengthen a text it chose so that every declared text of the entry gets only an equal share of the room the daemon's args leave, never a daemon-chosen arg. The whole arguments become a marker only when their keys and per-value markers alone pass the cap, which no builder's args do. Open (#295): two lists the user chose are plain args, the mounts of `sandbox.launch` and the command of `sandbox.exec`. A list that passes the cap by itself is replaced by its size, and only the hash of the whole arguments is kept; 64 mounts with guest paths of 40 characters are enough. No sandbox chooses either list | The entry, its event, decision and the daemon's args are written and chained before the effect; `fitted` carries the whole arguments' size and SHA-256 (RT-AUD-05, `rt_aud_05_an_entry_keeps_the_daemons_args_whatever_its_declared_text`; the fit's rules in sally-core `audit::fit`) | Residual, accepted: cut text is not kept. Open, fix planned: the two lists (#295) |
| Links out of protected folders that the denylist does not follow (MANIFEST_SPEC §2, §6). The link scan reads the protected folders to depth 2, the default data and state homes among them, four folders one level deeper as roots of their own (`systemd/user`, `dbus-1/services` and `bash-completion/completions` in the data home, `systemd/user` in the config home; unit tests only: sally-core paths `the_scan_only_subfolders_are_read_for_links`; red-team leg planned (#285)), and each home's own entries for dot names only, when the session is validated. Not followed: a link deeper than depth 2 or inside a linked folder (other depth-3 folders the host loads from: #283); a second name (hard link) of a user-owned binary `sallyd` runs, a configured one or the installed default runtime, in an `rw` mount: the check before a run reads neither its link count nor its content, so a session could rewrite it (open, #325; whether a session can make that second name itself is not measured); a link made after the session's validation (the launch scan compares each mount root's identity, not the denylist); a non-dot entry of a home (a build-tool file found by walking up that links into a project); a link in a `$PATH` folder outside the homes (`/usr/local/bin/x -> ~/code/x`). The environment rules come from `sallyd`'s own environment at its start, so a variable set only in the user's shell is not seen; a tool folder moved by a variable that is not on the list is not a rule. Host code loaded by reference, not through a link or a listed variable, is not a rule either: an rc file that sources a file elsewhere, git's hooks path and include path in a regular `~/.gitconfig`, search-path variables (`LD_LIBRARY_PATH`, `PYTHONPATH`, `NODE_PATH`), and an empty or `.` entry in `$PATH`, which makes every mounted folder the user works in a place the host runs code from. The second home is found in `/etc/passwd` only: for an account served by a directory service, a `HOME` set elsewhere leaves the real home with no rules | The listed folders and dotfiles are where tools put the links they make (pipx, uv, stow, cargo, nvm), and each read is bounded (65 536 entries per validation) so the reading cannot be made slow; the walks of the paths found have no budget together, and a part that a walk cannot read for a passing reason is taken for a missing one, with no error, so a link behind it is not found by that validation (#527); a mount of a deeper or later link's target is still the user's own choice of folder. A variable or link that names `/` or a home is kept as a rule (every mount under it refused), never skipped, so these gaps never widen what a rule covers | Re-read the links at launch when the launcher calls the library's re-check (#231); more tool variables, and whether search-path variables belong (#232); open: more depth-3 scan roots (#283); open: a second name of a binary `sallyd` runs (#325); none planned for the rest |
| Known low findings, batch (from a security review; each is still true unless it says closed, and each place in these documents that describes the defence beside it should be read with it). Sandbox: the argv check accepts a comma or a control character in a volume argument (#298); the overlap claim does not compare the directory it opened with the validated root (#299); a decimal CPU limit may be refused as a config mismatch (#300); the `oci_dump` example prints home paths it cannot redact (#301). Tools: the destructive tagger misses plain spellings of forms its table lists (#302); the private-directory check of the store and audit directories follows a link at its path and does not use the directory it checked (open). Shim, closed: a connect to the server's socket that stays pending ends the relay (one line, exit 70) after 5 to 6 s, never before 5 s; it counts checks, one a second, so a freeze, however long, adds at most one (#313), and `run` mode's connects to its output socket have the same bound (exit 70 within about 8 s, with no line while it still waits); diagnostics go to one logger thread that holds at most four lines and drops the rest, so a stderr that stops draining no longer stops the relay (#314); the default connection budget is 16 (#315) | Each is low: hardening, availability inside the session's own sandbox, a test gap, or a path no production caller reaches yet | Open: each issue until it closes |
| Whoever can write `config.toml` can put a public key of their own under `[recording]`. Later recordings then open with that key and not with the owner's, and nothing in the key itself shows whose it is. `session.start` names the SHA-256 of the key that `sallyd` read, and a create whose client names another one is refused: two programs that read different files, or one file before and after a change, start nothing. A key that both read is taken, whoever put it there. `sallyd` cannot see from the locked copy which key it is for: a program run as the user that speaks to `control.sock` itself can name one key and lock to another, and the owner learns that only when the recording does not open. `sally recording setup` prints the SHA-256 of the public key it made and says to write it down, prints that of a key that is configured already, and never replaces one. A key taken out of the file, or a new one put there by hand, is not noticed | The file and its folders are writable by the user alone (checked at each read), no sandbox can mount them (RT-FS-05), and whoever writes them as the user can as well name another runtime or replace `sally` itself; an earlier recording still opens with the owner's key only | None planned |
| Copies of the keys for recordings inside libraries. `sally` and `sally-keys` wipe their own buffers of the passphrase, the private half and a session's key; the `age` library's own working copies, and what the terminal driver held of the typed passphrase, are freed or reused, not all wiped. `sallyd` wipes a session's key, its text and the control frame that brought it; the frame's earlier copies, left where a buffer grew, and the key made from it and its steps inside `ring` are not wiped, and `sally`'s request has such copies too. Of a create that is not admitted (a member that is not known, an envelope out of its form), the texts that were read from its frame are freed and not wiped. A recording whose closing a disk holds up keeps its key past the session's end, until the disk answers, and another session can start beside it by then. Swap can hold any of them, and the text of a chat | `sallyd`, `sally` and `sally-keys` leave no core dump and, before they hold any of it, turn off that another process of the user can open their memory (one that opened it in the moment before keeps it, and could as well replace `sally`); `sally-keys` lives for one step | None planned |
| What a recording does not hide and does not prove. The names, sizes and times of its file, how many chats there were and how long each was stay visible, in the file and in the audit log. While the session lives, its conversation is as open to the user's own account as that of any session. Whoever has that account can write a recording and the log anew: the two fit each other, which is not proven against someone with the account. A kill or a power loss can take the end of a run: the last chat then has its request alone, `session.stop` has no count, and without the log nothing shows that the end of a file is missing. A chat denied before the engine was asked is not in the recording; its `llm.deny` is in the log, and many at once can show a model that nobody answers | Each frame is locked for the owner's key and bound to its session and its place, synced before the engine is asked and before the harness is answered; the log has a chain over the locked bytes; one that cannot be written ends the session (RT-AUD-08); a recorded session runs alone; the help and MANIFEST_SPEC say that the audit log and staged files are not locked | None planned: accepted by the maintainer |
| The private half's file for recordings is as safe as its passphrase and its place. It is made where the user says, 0600 and locked. Whoever gets a copy can try passphrases without limit, each at the cost of 256 MiB and about a second; a passphrase is refused only when it is empty. A file made in a folder that a session mounts can be read by that sandbox | The help says to use a long passphrase, and the command to keep the file off this computer; the file alone opens nothing | None planned |
| A harness's status is its own claim. What a harness says of its own end, through its entry's report in `harness.exit`, is text of the sandbox: `done` does not say that the task was done, nor that it was done well | What `sallyd` saw itself, `stopped` and `oom`, comes before it; the audit log has every call the harness made | None planned: by design |
| The relay (`sally-shim`) is the entry of the workspace and of the harness, and code in that sandbox runs as the same user. (a) It can stop the relay with a signal without ending it: nothing sends a heartbeat, so the session goes on, and while the relay is stopped nobody answers on its port (`127.0.0.1:3128` in a workspace with a proxy, `127.0.0.1:8080` in the harness). `sallyd` still answers a client in the sandbox that connects to `net.sock`, `llm.sock` or `agent.sock` itself, whichever its role has, by the same rules (RT-NET-10, leg (2), shows it for `net.sock` with the relay alive). On the harness's `out.sock` nothing listens once its three connections are taken. In `run` mode the relay is also the parent of the harness, so with the relay stopped the harness's end is neither reaped nor reported and the container runs on. Only `runtime.timeout` or a stop ends such a session, even after the harness has ended. (b) A thread the relay needs for a connection and cannot start ends it, so a sandbox at its `pids` limit loses its relay on the next connection; for the workspace that ends the session, `relay-lost`. (c) In `run` mode the relay passes no stop signal to its child: a stopped harness ends with its container and gets no chance to finish its output | Each costs the sandbox its own relay or its own session, nothing beyond. A relay that ends for a cause of its own ends its container: accept failures past the bound (unit and integration tests, not run by `make redteam`: `accept_errors_past_the_bound_end_the_workspace_relay_lost`, `accept_errors_past_the_bound_end_the_harness_relay`), a panic (`crates/sally-shim/tests/relay_panic.rs`, on the host, a variant built from the same entry function) | (a) none planned; (b) open, #421; (c) by design, #439 |
