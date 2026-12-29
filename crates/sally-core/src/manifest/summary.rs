//! Plain-English summary of a validated manifest (MANIFEST_SPEC intro).
//!
//! Generated from the parsed struct, never from YAML text, so it cannot drift from what is
//! enforced. It must never claim *less* than the manifest grants, and every setting that widens
//! the blast radius is named in plain words (SI-5). Host paths are realpaths
//! (CONTRIBUTING.md conventions).
//!
//! RT-MAN-05 (launch summary disguise): every string that comes from the manifest or the host is
//! escaped to printable ASCII by the shared [`crate::text`] alphabet before it is placed in a line,
//! so no text can add a line, drive a terminal or hide behind a direction control. A list a reader
//! could misjoin is quoted item by item (globs, MCP arguments, the injection header and format),
//! and a cut is marked outside the quoted text. Realpaths are quoted from their bytes
//! ([`text::quoted_path`]), in every line that names one, the `[data-can-leave]` line included.
//! An escape here shows a character; whether a launch may show it is the CLI gate's check
//! ([`text::refused_escape`]). Each setting that differs from its default, where
//! that can widen what the session may do, gets a line naming the default.
//! The manifest's `description` is not shown; if it ever is, it is one line through the same
//! escape, its newlines and tabs included.

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use super::host::HostPattern;
use super::types::{
    Approvals, AuditLevel, AuditRecord, BuiltinTool, FetchWrites, Manifest, McpApproval, McpServer,
    MountMode, Network, NetworkMode, Runtime, ShellPolicy,
};
use super::units::GpuLayers;
use super::validate::{EgressRule, ResolvedMount, ValidatedManifest, data_can_leave};
use crate::text;

/// Files a host may execute that an `rw` mount cannot protect: `.git` folders found at launch are
/// overlays and `.git` pointer files are read-only (AMENDMENTS-02 B2(a)), but nothing else is,
/// including hooks or config a repository takes from its working tree (6a re-review L7).
const UNPROTECTED_HOST_FILES: &str = "Makefile, package.json scripts, .vscode/tasks.json, .envrc, \
     git hooks or config taken from the folder itself (core.hooksPath, include.path, .husky/), \
     a .git folder created during the session, or a git repository not named .git, such as a \
     bare project.git";
/// Longest rendering of an MCP server's command in the summary: bytes of the escaped, quoted
/// arguments between the backticks (RT-MAN-05).
const MAX_COMMAND_SHOWN: usize = 200;
/// Longest rendering of a shown MCP env value: bytes of the escaped value and its quotes.
const MAX_ENV_VALUE_SHOWN: usize = 200;
/// MCP env keys whose value the summary shows: each sets a search path, so its value decides
/// which program a shown command name starts or which libraries it loads (RT-MAN-05). The `LD_`
/// keys never reach a summary (the validator refuses every `LD_` key, as
/// `mcp_env_cannot_change_code_loading_or_tls` pins); they stay listed as a second layer.
// TODO(#380): other search-path keys the validator accepts keep their values hidden.
const SEARCH_PATH_KEYS: [&str; 3] = ["PATH", "LD_LIBRARY_PATH", "LD_PRELOAD"];

/// An optional `[data-can-leave]` line, an optional `[direct-write]` line (any `rw` mount; the
/// second line when both are present), then `This agent:` and one line per capability, each
/// starting with `- `. Lines are stable for UI snapshot tests.
#[must_use]
pub fn summary(v: &ValidatedManifest) -> String {
    let m = v.manifest();
    let mut lines = vec![model_line(m)];
    lines.extend(card_line(m.model.gpu_layers));
    lines.extend(file_lines(m, v.mounts()));
    lines.push(network_line(m, v));
    lines.extend(network_limit_lines(m, v));
    lines.extend(secret_lines(m));
    lines.push(shell_line(m));
    lines.extend(fetch_line(m));
    lines.extend(tool_lines(m));
    lines.extend(approval_lines(m));
    lines.extend(runtime_lines(m));
    let mut out = String::new();
    // TODO(#196): the summary does not mask token-shaped names the way diagnostics do.
    if let Some(finding) = data_can_leave(m, v.mounts(), v.egress()) {
        // Printable ASCII where it is built: realpaths quoted from their bytes, as in the mount
        // lines; every other name in it passed a check that keeps it to ASCII (RT-MAN-05).
        out.push_str("[data-can-leave] ");
        out.push_str(&finding);
        out.push('\n');
    }
    if let Some(line) = direct_write_line(v.mounts()) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str("This agent:\n");
    for l in lines {
        out.push_str("- ");
        out.push_str(&l);
        out.push('\n');
    }
    out
}

/// The recap a launch shows as the last line of its block, just above its question
/// (RT-MAN-05), so a reader whose earlier lines scrolled away still sees how much there was:
/// `lines_above` (every line of the block written above it, counted as written lines, not
/// terminal rows) and what the manifest grants, in numbers. It holds no manifest text, and its
/// nouns never change form, so only its digits vary, the hosts, in two more fixed forms, when a
/// rule is wide open, and the end, in one more when `model.gpu_layers` is `all`: the model runs on
/// the graphics card. A genuine recap is the last line before the question; no manifest text can
/// start a line of the block, nor a row without a mark on a terminal, where the launch breaks long
/// lines itself (what is left of that is in MANIFEST_SPEC 1.2).
///
/// - writable mounts, of all mounts: each `rw` and `staged` mount, and each `brokered` mount when
///   `fs_write` or `fs_delete` is granted (approval asked or not), as the mount lines say;
/// - allowed host rules: each validated egress rule (none under `network.mode: none`); with a `*`
///   rule among them, "any public hostname" in place of a number, which would read as one host;
///   with none, but a pattern that needs the same acknowledgement as `*`
///   ([`HostPattern::is_effectively_unrestricted`]), the number and "(some cover hosts anyone can
///   register)";
/// - credential grants: each `secrets` entry (one secret toward two hosts is two);
/// - MCP servers started at launch: each `tools.mcp` entry, whatever its calls need, since its
///   command starts (from M4 on) with no question but the one below;
/// - tools that run unasked: each granted tool the broker runs at least one kind of call of with
///   no question, as sallyd's approval policy decides it: `shell` under `shell: allow`; `fetch`
///   (GET and HEAD never ask); `fs_read` and `fs_list` when a mount exists; `fs_write` and
///   `fs_delete` when a mount is `rw` or `staged`, or `brokered` with that operation's list
///   holding no `**` (a list that asks for every path by another spelling, such as `**/**`, is
///   counted as unasked: an over-count); and each MCP server with `approve: never`.
///
/// sallyd's approval policy tests (`approvals/policy.rs`) hold the last count against the policy
/// itself. The launch asserts the recap is the last line (RT-MAN-03 tests in sally-cli's
/// `tests/consent.rs`: before the create on stderr, and just above the question on a terminal).
#[must_use]
pub fn recap(v: &ValidatedManifest, lines_above: usize) -> String {
    let m = v.manifest();
    // No catch-all, as in `card_line`.
    let card = match m.model.gpu_layers {
        GpuLayers::Auto | GpuLayers::Layers(_) => "",
        GpuLayers::All => "; the model runs on the graphics card",
    };
    format!(
        "Recap: {lines_above} lines above; writable mounts {} of {}, {}, credential grants {}, \
         MCP servers started at launch {}, tools that run unasked {}{card}.",
        writable_mounts(m, v.mounts()),
        v.mounts().len(),
        allowed_hosts(v.egress()),
        m.secrets.len(),
        m.tools.mcp.len(),
        unasked_tools(m, v.mounts())
    )
}

/// The recap's allowed hosts: how many rules, and whether some cover hosts anyone can register;
/// or that one of them allows every public hostname.
fn allowed_hosts(egress: &[EgressRule]) -> String {
    let rules = egress.len();
    if egress.iter().any(|r| r.host == HostPattern::Any) {
        "allowed hosts: any public hostname".to_owned()
    } else if egress.iter().any(|r| r.host.is_effectively_unrestricted()) {
        format!("allowed host rules {rules} (some cover hosts anyone can register)")
    } else {
        format!("allowed host rules {rules}")
    }
}

/// The recap's writable mounts: those whose line says their content can change.
fn writable_mounts(m: &Manifest, mounts: &[ResolvedMount]) -> usize {
    let tools = &m.tools.builtin;
    let write_tool =
        tools.contains(&BuiltinTool::FsWrite) || tools.contains(&BuiltinTool::FsDelete);
    mounts
        .iter()
        .filter(|mt| match mt.mode {
            MountMode::Ro => false,
            MountMode::Rw | MountMode::Staged => true,
            MountMode::Brokered => write_tool,
        })
        .count()
}

/// Whether some mount lets a change run with no question: `globs` picks that operation's list
/// (the writes list for `fs_write`, the deletes list for `fs_delete`).
fn unasked_change(mounts: &[ResolvedMount], globs: fn(&ResolvedMount) -> &[String]) -> bool {
    mounts.iter().any(|mt| match mt.mode {
        MountMode::Ro => false,
        MountMode::Rw | MountMode::Staged => true,
        MountMode::Brokered => !asks_every_path(globs(mt)),
    })
}

/// The recap's tools that run unasked (see [`recap`]).
fn unasked_tools(m: &Manifest, mounts: &[ResolvedMount]) -> usize {
    let mounted = !mounts.is_empty();
    let builtin = m.tools.builtin.iter().filter(|t| match t {
        BuiltinTool::Shell => match m.tools.shell {
            ShellPolicy::Deny | ShellPolicy::Approve => false,
            ShellPolicy::Allow => true,
        },
        BuiltinTool::Fetch => true,
        BuiltinTool::FsRead | BuiltinTool::FsList => mounted,
        BuiltinTool::FsWrite => unasked_change(mounts, |mt| &mt.approve.writes),
        BuiltinTool::FsDelete => unasked_change(mounts, |mt| &mt.approve.deletes),
    });
    let servers = m.tools.mcp.iter().filter(|s| match s.approve {
        McpApproval::Always => false,
        McpApproval::Never => true,
    });
    builtin.count().saturating_add(servers.count())
}

/// Whether a brokered mount's approval list asks for every path: it holds `**`. The mount line
/// and the recap both read it here, so they cannot disagree. A list that asks for every path by
/// another spelling (`**/**`) reads as not asking: the line names its globs, and the recap
/// over-counts.
fn asks_every_path(globs: &[String]) -> bool {
    globs.iter().any(|g| g == "**")
}

/// Manifest or host text shown as it is, escaped to printable ASCII (RT-MAN-05).
fn bare(s: &str) -> String {
    text::escape(s.as_bytes())
}

/// Manifest text shown between double quotes, escaped, a `"` in it written `\"` (RT-MAN-05).
fn quoted(s: &str) -> String {
    format!("\"{}\"", text::escape_backslash_quoted(s.as_bytes()))
}

/// A host realpath, quoted and escaped from its bytes, as the `[data-can-leave]` line and the
/// warning show it (RT-MAN-05).
fn path(p: &Path) -> String {
    text::quoted_path(p.as_os_str().as_bytes())
}

/// AMENDMENTS-02 B2(b): `rw` stays, with a warning that names the folders and the alternative.
fn direct_write_line(mounts: &[ResolvedMount]) -> Option<String> {
    let hosts: Vec<String> = mounts
        .iter()
        .filter(|mt| mt.mode == MountMode::Rw)
        .map(|mt| path(&mt.host))
        .collect();
    (!hosts.is_empty()).then(|| {
        format!(
            "[direct-write] Changes the agent makes in {} land on your machine at once, with no \
             review. Use mode: staged to review changes before they reach your files.",
            hosts.join(", ")
        )
    })
}

/// Whether the manifest lists `entry` in `tools.acknowledge_unapproved` (a validated manifest
/// lists exactly the needed entries).
fn acknowledged(m: &Manifest, entry: &str) -> bool {
    m.tools.acknowledge_unapproved.iter().any(|e| e == entry)
}

fn model_line(m: &Manifest) -> String {
    match m.model.reference.as_str() {
        "any" => "uses a model you pick at launch.".into(),
        r => format!(
            "uses the model {}.",
            bare(r.trim_start_matches("library://"))
        ),
    }
}

/// What the model's layers ask for beyond the processor. A number above 0 is valid in a manifest
/// and refused at the start, so its line says that and grants nothing. No catch-all, so a new
/// value does not compile until the summary names it (RT-MAN-05).
fn card_line(layers: GpuLayers) -> Option<String> {
    match layers {
        GpuLayers::Auto | GpuLayers::Layers(0) => None,
        GpuLayers::All => Some(
            "runs the model on the graphics card: the engine reaches the graphics drivers of this \
             Linux and of Windows (default auto: the processor)."
                .to_owned(),
        ),
        GpuLayers::Layers(n) => Some(format!(
            "sets model.gpu_layers to {n}, which the start will refuse (default auto: the \
             processor)."
        )),
    }
}

fn file_lines(m: &Manifest, mounts: &[ResolvedMount]) -> Vec<String> {
    if mounts.is_empty() {
        return vec!["sees no host files.".into()];
    }
    let can = |t| m.tools.builtin.contains(&t);
    mounts
        .iter()
        .map(|mt| {
            let (host, guest) = (path(&mt.host), bare(&mt.guest));
            match mt.mode {
                MountMode::Ro => format!("can read {host} (at {guest})."),
                MountMode::Rw => format!(
                    "can read, write, and delete anything in {host} (at {guest}), directly on \
                     your machine. Its .git folders are shielded: commits made in the session \
                     are discarded, and file changes arrive as uncommitted modifications. Other \
                     files your machine may run are not protected ({UNPROTECTED_HOST_FILES})."
                ),
                MountMode::Staged => format!(
                    "can change files in {host} (at {guest}) only inside the sandbox; your folder \
                     is not changed. The changes are kept apart (`sally session changes` lists \
                     them; this version cannot apply them), and commits made in the session are \
                     never applied.{}",
                    staged_tools(can(BuiltinTool::FsWrite), can(BuiltinTool::FsDelete))
                ),
                MountMode::Brokered => {
                    let writes =
                        brokered_op(can(BuiltinTool::FsWrite), &mt.approve.writes, "write");
                    let deletes =
                        brokered_op(can(BuiltinTool::FsDelete), &mt.approve.deletes, "delete");
                    format!("can read {host} (at {guest}); {writes}; {deletes}.")
                }
            }
        })
        .collect()
}

/// The broker runs `fs_write` and `fs_delete` on a staged mount without asking: they change the
/// session's own copy (RT-MAN-05). Names only the enabled tools.
fn staged_tools(write: bool, delete: bool) -> &'static str {
    match (write, delete) {
        (true, true) => " The fs_write and fs_delete tools change that copy without asking you.",
        (true, false) => " The fs_write tool changes that copy without asking you.",
        (false, true) => " The fs_delete tool changes that copy without asking you.",
        (false, false) => "",
    }
}

fn brokered_op(enabled: bool, globs: &[String], verb: &str) -> String {
    match (enabled, globs.is_empty()) {
        (false, _) => format!("cannot {verb} there"),
        (true, true) => format!("{verb}s without asking you"),
        (true, false) if asks_every_path(globs) => {
            format!("can {verb} there with your approval")
        }
        (true, false) => {
            let shown: Vec<String> = globs.iter().map(|g| quoted(g)).collect();
            format!(
                "can {verb} there; your approval is needed only for {}",
                shown.join(", ")
            )
        }
    }
}

fn network_line(m: &Manifest, v: &ValidatedManifest) -> String {
    let egress = v.egress();
    match m.network.mode {
        NetworkMode::None => "has no network access.".into(),
        NetworkMode::Proxy if egress.is_empty() => {
            "has no network access (proxy on, but no hosts allowed).".into()
        }
        NetworkMode::Proxy => {
            let hosts: Vec<String> = egress
                .iter()
                .map(|r| {
                    let ports: Vec<String> = r.ports.iter().map(u16::to_string).collect();
                    let who = match &r.host {
                        HostPattern::Any => "any public hostname".to_owned(),
                        h if h.is_effectively_unrestricted() => {
                            format!("{} (anyone can register these)", bare(&h.to_string()))
                        }
                        h => bare(&h.to_string()),
                    };
                    format!("{who} on port {}", ports.join("/"))
                })
                .collect();
            format!(
                "can reach {} (through the Sallyport proxy only).",
                hosts.join(", ")
            )
        }
    }
}

/// The proxy's limits that differ from their defaults, when a host is reachable (RT-MAN-05). The
/// validated egress is empty under `network.mode: none`.
fn network_limit_lines(m: &Manifest, v: &ValidatedManifest) -> Vec<String> {
    if v.egress().is_empty() {
        return Vec::new();
    }
    let (n, d) = (&m.network, Network::default());
    let mut lines = Vec::new();
    if n.max_request_bytes != d.max_request_bytes {
        lines.push(format!(
            "can send up to {} in one request body the proxy reads, for fetch and at hosts with \
             a credential grant (default {}).",
            n.max_request_bytes, d.max_request_bytes
        ));
    }
    if n.max_response_bytes != d.max_response_bytes {
        lines.push(format!(
            "can receive up to {} in one response body the proxy reads, for fetch and at hosts \
             with a credential grant (default {}).",
            n.max_response_bytes, d.max_response_bytes
        ));
    }
    if n.max_connections != d.max_connections {
        lines.push(format!(
            "can hold up to {} proxy connections open at once (default {}).",
            n.max_connections, d.max_connections
        ));
    }
    lines
}

fn secret_lines(m: &Manifest) -> Vec<String> {
    let mut lines = Vec::new();
    let mut exposed = std::collections::BTreeSet::new();
    for s in &m.secrets {
        lines.push(format!(
            "uses your {} secret only toward {}, sent as the header {} in the form {} (the agent \
             never sees the value).",
            bare(&s.name),
            bare(&s.inject.host),
            quoted(&s.inject.header),
            quoted(&s.inject.format)
        ));
        if let Some(env) = &s.expose_env
            && exposed.insert(env.as_str())
        {
            lines.push(format!(
                "sees {} set to a placeholder, never the real value.",
                bare(env)
            ));
        }
    }
    lines
}

fn shell_line(m: &Manifest) -> String {
    let has_shell_tool = m.tools.builtin.contains(&BuiltinTool::Shell);
    match (m.tools.shell, has_shell_tool) {
        (ShellPolicy::Deny, _) | (_, false) => "cannot run shell commands.".into(),
        (ShellPolicy::Approve, true) => "can run shell commands with your approval.".into(),
        (ShellPolicy::Allow, true) if m.tools.destructive_requires_approval => {
            let ack = if acknowledged(m, "shell") {
                " (acknowledged)"
            } else {
                ""
            };
            format!(
                "can run shell commands without approval (destructive ones need approval){ack}."
            )
        }
        (ShellPolicy::Allow, true) => {
            "can run any shell command without approval (acknowledged).".into()
        }
    }
}

/// Issue 263, the maintainer's words: GET and HEAD never ask, and with a credential grant a
/// request to its host carries the credential.
fn fetch_line(m: &Manifest) -> Option<String> {
    if !m.tools.builtin.contains(&BuiltinTool::Fetch) {
        return None;
    }
    let credential = if m.secrets.is_empty() {
        ""
    } else {
        " At a host with a credential grant it carries that credential."
    };
    Some(match m.tools.fetch_writes {
        FetchWrites::Approve => format!(
            "fetch sends GET and HEAD requests without asking you. A GET can still change things \
             at a host.{credential}"
        ),
        FetchWrites::Allow => {
            let ack = if acknowledged(m, "fetch") {
                " (acknowledged)"
            } else {
                ""
            };
            format!(
                "fetch can send data (POST, PUT, DELETE, ...) without your approval{ack}.\
                 {credential}"
            )
        }
    })
}

fn tool_lines(m: &Manifest) -> Vec<String> {
    let mut lines = Vec::new();
    let tools: Vec<&str> = m
        .tools
        .builtin
        .iter()
        .filter(|t| **t != BuiltinTool::Shell)
        .map(|t| t.as_str())
        .collect();
    if !tools.is_empty() {
        lines.push(format!("may call: {}.", tools.join(", ")));
    }
    lines.extend(m.tools.mcp.iter().map(|s| mcp_line(m, s)));
    lines
}

/// The server's command runs at launch, unapproved, in the workspace (mounts + egress), so the
/// summary shows it; only its tool calls are gated by `approve`. Each argument is quoted, a
/// backtick in it written `\x60`, so no argument closes the code span; a cut is marked after the
/// closing backtick, saying where it fell and the input bytes not shown (RT-MAN-05).
fn mcp_line(m: &Manifest, s: &McpServer) -> String {
    let (cmd, cut) = text::quoted_args_capped(&s.command, MAX_COMMAND_SHOWN);
    let marker = cut.map_or_else(String::new, |c| {
        let place = if c.inside { "inside" } else { "before" };
        format!(
            " (cut here: {place} argument {} of {}; {} more bytes not shown)",
            c.at, c.of, c.bytes
        )
    });
    let env = if s.env.is_empty() {
        String::new()
    } else {
        let keys: Vec<String> = s.env.iter().map(|(k, v)| env_entry(k, v)).collect();
        format!(" with env {}", keys.join(", "))
    };
    let calls = match s.approve {
        McpApproval::Always => "each of its tool calls needs your approval",
        McpApproval::Never if acknowledged(m, &format!("mcp:{}", s.name)) => {
            "its tool calls run without approval (acknowledged)"
        }
        McpApproval::Never => "its tool calls run without approval",
    };
    format!(
        "starts MCP server {} at launch, in its workspace and without approval: \
         `{cmd}`{marker}{env}; {calls}.",
        bare(&s.name)
    )
}

/// Whether the summary shows `key`'s value ([`SEARCH_PATH_KEYS`], matched case-sensitively).
fn shows_value(key: &str) -> bool {
    SEARCH_PATH_KEYS.contains(&key)
}

/// An MCP env key as the summary names it: bare, or for a search path `KEY="value"`, the value
/// quoted as a command argument is (a backtick written `\x60`, so it cannot close the command's
/// code span), within [`MAX_ENV_VALUE_SHOWN`] bytes, a cut marked after the closing quote
/// (RT-MAN-05). Every other value stays hidden.
// TODO(#196): a shown value is not checked for token-shaped text, as command arguments are not.
// (Validation refuses either one with a word that starts with a known credential prefix.)
fn env_entry(key: &str, value: &str) -> String {
    if !shows_value(key) {
        return bare(key);
    }
    let (shown, cut) =
        text::quoted_args_capped(std::slice::from_ref(&value.to_owned()), MAX_ENV_VALUE_SHOWN);
    // One value always starts: the budget holds both quotes and the longest single escape, so a
    // cut falls inside it and `c.inside` needs no reading (held by
    // `a_value_starts_with_its_longest_escape_whole`).
    let marker = cut.map_or_else(String::new, |c| {
        format!(
            " (cut here: inside the value; {} more bytes not shown)",
            c.bytes
        )
    });
    format!("{}={shown}{marker}", bare(key))
}

/// `approvals` settings that differ from their defaults, in either direction (RT-MAN-05).
fn approval_lines(m: &Manifest) -> Vec<String> {
    let (a, d) = (&m.approvals, Approvals::default());
    let mut lines = Vec::new();
    if a.timeout != d.timeout {
        lines.push(format!(
            "an approval request waits up to {} for your answer, then is denied (default {}).",
            a.timeout, d.timeout
        ));
    }
    if a.max_pending != d.max_pending {
        lines.push(format!(
            "up to {} approval requests can wait at once; more are denied (default {}).",
            a.max_pending, d.max_pending
        ));
    }
    lines
}

fn runtime_lines(m: &Manifest) -> Vec<String> {
    let (r, d) = (&m.runtime, Runtime::default());
    let mut lines = Vec::new();
    if let Some(h) = &m.harness {
        lines.push(format!("runs a custom harness image: {}.", bare(&h.image)));
    }
    if let Some(image) = &r.image {
        lines.push(format!(
            "runs tools in a custom workspace image: {}.",
            bare(image)
        ));
    }
    if r.tmp_exec {
        lines.push("can execute files it writes to /tmp.".into());
    }
    // Matched with no catch-all, so a new level does not compile until the summary names it
    // (RT-MAN-05).
    lines.extend(match m.audit.level {
        AuditLevel::Full => None,
        AuditLevel::Actions => Some(
            "is audited at reduced detail (every action, connection, intercepted HTTP request \
             line and file read is still recorded; inference response metadata is not)."
                .to_owned(),
        ),
    });
    lines.extend(match m.audit.record {
        AuditRecord::None => None,
        AuditRecord::Conversation => Some(
            "records its conversation: all that the model is sent and says is kept on this \
             computer, locked for the key in your configuration. The audit log and staged files \
             are not locked."
                .to_owned(),
        ),
    });
    lines.push(format!(
        "is limited to {} CPUs, {} memory, {} processes, and {} of wall time.",
        r.cpus, r.memory, r.pids, r.timeout
    ));
    if r.tmp_size != d.tmp_size {
        lines.push(format!(
            "can write up to {} to /tmp, counted against its memory (default {}).",
            r.tmp_size, d.tmp_size
        ));
    }
    if r.stage_size != d.stage_size {
        lines.push(format!(
            "can write up to {} of staged and .git overlay changes to your disk before it is \
             stopped (default {}).",
            r.stage_size, d.stage_size
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::{env_entry, shows_value};

    /// The budget fits both quotes and the longest single escape the summary writes (a code
    /// point past U+FFFF, `\u{10fffd}`), so a value always starts and a cut is inside it.
    #[test]
    fn a_value_starts_with_its_longest_escape_whole() {
        let value = "\u{10fffd}".repeat(40);
        let shown = env_entry("PATH", &value);
        assert!(shown.starts_with("PATH=\"\\u{10fffd}"), "{shown}");
        assert!(
            shown.contains("\" (cut here: inside the value; "),
            "{shown}"
        );
    }

    #[test]
    fn only_the_search_path_keys_show_their_value() {
        for key in ["PATH", "LD_LIBRARY_PATH", "LD_PRELOAD"] {
            assert!(shows_value(key), "{key}");
        }
        for key in ["path", "PATH2", "MYPATH", "LD_PRELOAD_X", "LOG_LEVEL", ""] {
            assert!(!shows_value(key), "{key}");
        }
    }
}
