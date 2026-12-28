//! Which actions wait for a human (SI-5; MANIFEST_SPEC §1.1 and §3). Pure: a [`Policy`] built
//! once from the validated manifest, and an [`Action`] in, a [`Need`] out.
//!
//! Omission never disables a gate: a mount, server or method the policy does not know is denied
//! or asked, never run. Every denial comes before any ask, so nobody is asked about an action
//! that could not run. Under `shell: approve` every command asks; commands
//! are not sorted into safe and dangerous (maintainer's Task 10 decision 5). Under `shell: allow`
//! with `destructive_requires_approval`, the destructive tag is an input: `tools::shell`'s tagger
//! (Task 11) supplies it, and without a tag the command asks. Protected paths are refused by
//! `tools::fs` (Task 11, #19) before it builds the action. Reads and listings run on every known
//! mount and are never asked; writes and deletes run on `rw` and `staged`
//! (maintainer's Task 11 decision 1), ask on `brokered` where a glob matches, and are
//! denied on `ro`.

use sally_core::manifest::{
    ApproveGlobs, BuiltinTool, FetchWrites, McpApproval, MountMode, ShellPolicy, ValidatedManifest,
};

use super::action::{Action, Target};
use super::glob;

/// What an action needs before it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Runs without approval.
    Run,
    /// Waits for a human decision.
    Ask,
    /// Never runs; the code is the `denied: <code>` text.
    Deny(&'static str),
}

/// One mount, as the gate sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountRule {
    /// Guest root.
    pub guest: String,
    /// Access mode.
    pub mode: MountMode,
    /// Approval globs (meaningful for `brokered`).
    pub approve: ApproveGlobs,
}

/// The approval-relevant part of a session's manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// `tools.builtin`.
    pub builtin: Vec<BuiltinTool>,
    /// `tools.shell`.
    pub shell: ShellPolicy,
    /// `tools.destructive_requires_approval`.
    pub destructive_requires_approval: bool,
    /// `tools.fetch_writes`.
    pub fetch_writes: FetchWrites,
    /// `filesystem.mounts`, resolved.
    pub mounts: Vec<MountRule>,
    /// `tools.mcp[]`: name and `approve`.
    pub mcp: Vec<(String, McpApproval)>,
}

impl Policy {
    /// The policy of a validated manifest.
    #[must_use]
    pub fn from_manifest(v: &ValidatedManifest) -> Self {
        let m = v.manifest();
        Self {
            builtin: m.tools.builtin.clone(),
            shell: m.tools.shell,
            destructive_requires_approval: m.tools.destructive_requires_approval,
            fetch_writes: m.tools.fetch_writes,
            mounts: v
                .mounts()
                .iter()
                .map(|r| MountRule {
                    guest: r.guest.clone(),
                    mode: r.mode,
                    approve: r.approve.clone(),
                })
                .collect(),
            mcp: m
                .tools
                .mcp
                .iter()
                .map(|s| (s.name.clone(), s.approve))
                .collect(),
        }
    }

    /// What `action` needs. `destructive` is the shell tagger's verdict for a shell command
    /// (`None`: no tagger ran); other actions ignore it.
    #[must_use]
    pub fn need(&self, action: &Action, destructive: Option<bool>) -> Need {
        let builtin = match action {
            Action::Shell { .. } => Some(BuiltinTool::Shell),
            Action::FsRead { .. } => Some(BuiltinTool::FsRead),
            Action::FsList { .. } => Some(BuiltinTool::FsList),
            Action::FsWrite { .. } => Some(BuiltinTool::FsWrite),
            Action::FsDelete { .. } => Some(BuiltinTool::FsDelete),
            Action::Fetch { .. } => Some(BuiltinTool::Fetch),
            Action::Mcp { .. } => None,
        };
        if builtin.is_some_and(|t| !self.builtin.contains(&t)) {
            return Need::Deny("tool_not_granted");
        }
        match action {
            Action::Shell { .. } => match self.shell {
                ShellPolicy::Deny => Need::Deny("shell-denied"),
                ShellPolicy::Approve => Need::Ask,
                ShellPolicy::Allow if !self.destructive_requires_approval => Need::Run,
                ShellPolicy::Allow => match destructive {
                    Some(false) => Need::Run,
                    Some(true) | None => Need::Ask,
                },
            },
            Action::FsRead { target, .. } => self.read(target, false),
            Action::FsList { target } => self.read(target, true),
            Action::FsWrite { target, .. } => self.file(target, |g| &g.writes),
            Action::FsDelete { target } => self.file(target, |g| &g.deletes),
            Action::Fetch {
                method,
                body,
                headers,
                ..
            } => {
                // HTTP methods are case-sensitive: only these exact spellings are reads, and only
                // with no body and no header that turns them into something else.
                let read = (method == "GET" || method == "HEAD")
                    && body.is_empty()
                    && !headers
                        .iter()
                        .any(|(n, _)| WRITE_HEADERS.iter().any(|w| n.eq_ignore_ascii_case(w)));
                if read {
                    Need::Run
                } else {
                    match self.fetch_writes {
                        FetchWrites::Approve => Need::Ask,
                        FetchWrites::Allow => Need::Run,
                    }
                }
            }
            Action::Mcp { server, .. } => match self.mcp.iter().find(|(n, _)| n == server) {
                None => Need::Deny("unknown-server"),
                Some((_, McpApproval::Always)) => Need::Ask,
                Some((_, McpApproval::Never)) => Need::Run,
            },
        }
    }

    /// A read or listing: any known mount, a canonical path (the mount root only for a
    /// listing); never asked.
    fn read(&self, t: &Target, root_ok: bool) -> Need {
        if !self.mounts.iter().any(|m| m.guest == t.mount) {
            return Need::Deny("unknown-mount");
        }
        if (root_ok && t.rel.is_empty()) || canonical(&t.rel) {
            Need::Run
        } else {
            Need::Deny("bad-path")
        }
    }

    fn file(&self, t: &Target, globs: impl Fn(&ApproveGlobs) -> &Vec<String>) -> Need {
        // The globs match canonical paths only; anything else could match less than it should.
        if !canonical(&t.rel) {
            return Need::Deny("bad-path");
        }
        let Some(m) = self.mounts.iter().find(|m| m.guest == t.mount) else {
            return Need::Deny("unknown-mount");
        };
        match m.mode {
            MountMode::Ro => Need::Deny("read-only"),
            // Staged writes land in the session's overlay inside the workspace (maintainer's
            // Task 11 decision 1).
            MountMode::Rw | MountMode::Staged => Need::Run,
            MountMode::Brokered => {
                if glob::any_matches(globs(&m.approve), &t.rel) {
                    Need::Ask
                } else {
                    Need::Run
                }
            }
        }
    }
}

/// Request headers that make a GET or HEAD a write: method overrides many servers honour, and
/// body framing on a request that has no body.
const WRITE_HEADERS: [&str; 5] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "content-length",
    "transfer-encoding",
];

/// A canonical path relative to a mount: not empty, not absolute, no empty, `.` or `..`
/// segment, at most [`glob::MAX_PATH`] bytes.
fn canonical(rel: &str) -> bool {
    !rel.is_empty()
        && rel.len() <= glob::MAX_PATH
        && rel.split('/').all(|s| !matches!(s, "" | "." | ".."))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::action::Payload;
    use super::*;

    fn policy() -> Policy {
        Policy {
            builtin: vec![
                BuiltinTool::Shell,
                BuiltinTool::FsWrite,
                BuiltinTool::FsDelete,
                BuiltinTool::Fetch,
            ],
            shell: ShellPolicy::Approve,
            destructive_requires_approval: true,
            fetch_writes: FetchWrites::Approve,
            mounts: vec![
                rule(
                    "/workspace/ro",
                    MountMode::Ro,
                    ApproveGlobs::not_applicable(),
                ),
                rule(
                    "/workspace/rw",
                    MountMode::Rw,
                    ApproveGlobs::not_applicable(),
                ),
                rule(
                    "/workspace/st",
                    MountMode::Staged,
                    ApproveGlobs::not_applicable(),
                ),
                rule(
                    "/workspace/all",
                    MountMode::Brokered,
                    ApproveGlobs::everything(),
                ),
                rule(
                    "/workspace/notes",
                    MountMode::Brokered,
                    ApproveGlobs {
                        writes: vec!["*.md".to_owned()],
                        deletes: vec![],
                    },
                ),
            ],
            mcp: vec![
                ("gh".to_owned(), McpApproval::Always),
                ("calc".to_owned(), McpApproval::Never),
            ],
        }
    }

    fn rule(guest: &str, mode: MountMode, approve: ApproveGlobs) -> MountRule {
        MountRule {
            guest: guest.to_owned(),
            mode,
            approve,
        }
    }

    fn target(mount: &str, rel: &str) -> Target {
        Target {
            mount: mount.to_owned(),
            rel: rel.to_owned(),
            host: format!("/h{mount}/{rel}"),
        }
    }

    fn write(mount: &str, rel: &str) -> Action {
        Action::FsWrite {
            target: target(mount, rel),
            content: Payload::new(b"x".to_vec()),
        }
    }

    fn delete(mount: &str, rel: &str) -> Action {
        Action::FsDelete {
            target: target(mount, rel),
        }
    }

    fn shell() -> Action {
        Action::Shell {
            argv: vec!["ls".to_owned()],
            cwd: "/workspace/rw".to_owned(),
        }
    }

    fn fetch(method: &str) -> Action {
        Action::Fetch {
            method: method.to_owned(),
            credentials: vec![],
            url: "https://h/".to_owned(),
            headers: vec![],
            body: Payload::new(vec![]),
        }
    }

    fn mcp(server: &str) -> Action {
        Action::Mcp {
            server: server.to_owned(),
            tool: "t".to_owned(),
            args: Payload::new(b"{}".to_vec()),
        }
    }

    #[test]
    fn shell_follows_tools_shell_and_every_command_asks_under_approve() {
        let mut p = policy();
        assert_eq!(need(&p, &shell()), Need::Ask);
        let harmless = Action::Shell {
            argv: vec!["true".to_owned()],
            cwd: "/".to_owned(),
        };
        assert_eq!(need(&p, &harmless), Need::Ask);
        // Under approve a tag changes nothing: commands are not sorted (decision 5).
        assert_eq!(p.need(&harmless, Some(false)), Need::Ask);
        p.shell = ShellPolicy::Deny;
        assert_eq!(need(&p, &shell()), Need::Deny("shell-denied"));
        assert_eq!(p.need(&shell(), Some(true)), Need::Deny("shell-denied"));
    }

    #[test]
    fn allow_asks_for_tagged_and_untagged_commands_while_destructive_needs_approval() {
        let mut p = policy();
        p.shell = ShellPolicy::Allow;
        assert_eq!(p.need(&shell(), Some(false)), Need::Run);
        assert_eq!(p.need(&shell(), Some(true)), Need::Ask);
        // No tagger ran (Task 11 not wired): never Run.
        assert_eq!(p.need(&shell(), None), Need::Ask);
        p.destructive_requires_approval = false;
        for tag in [None, Some(true), Some(false)] {
            assert_eq!(p.need(&shell(), tag), Need::Run);
        }
    }

    #[test]
    fn an_ungranted_tool_is_denied_before_anything_asks() {
        let mut p = policy();
        p.builtin.clear();
        assert_eq!(need(&p, &shell()), Need::Deny("tool_not_granted"));
        assert_eq!(
            need(&p, &write("/workspace/all", "x")),
            Need::Deny("tool_not_granted")
        );
        assert_eq!(
            need(&p, &delete("/workspace/all", "x")),
            Need::Deny("tool_not_granted")
        );
        assert_eq!(need(&p, &fetch("POST")), Need::Deny("tool_not_granted"));
        // MCP tools are granted by declaring the server, not by tools.builtin.
        assert_eq!(need(&p, &mcp("gh")), Need::Ask);
        // Granting one tool grants only it.
        p.builtin.push(BuiltinTool::FsWrite);
        assert_eq!(need(&p, &write("/workspace/all", "x")), Need::Ask);
        assert_eq!(
            need(&p, &delete("/workspace/all", "x")),
            Need::Deny("tool_not_granted")
        );
    }

    #[test]
    fn a_validated_manifest_gives_its_policy() {
        use sally_core::manifest::{HostEnv, load};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/approvals-policy-fixture/notes");
        std::fs::create_dir_all(&dir).unwrap();
        let host = std::fs::canonicalize(&dir).unwrap();
        let env = HostEnv {
            home: "/nonexistent/home".into(),
            other_homes: Vec::new(),
            xdg_config_home: None,
            xdg_data_home: None,
            xdg_state_home: None,
            configured_binaries: Vec::new(),
            refused_fs_kinds: Vec::new(),
            xdg_runtime_dir: None,
            podman_storage: Vec::new(),
            env_dirs: Vec::new(),
            nproc: 8,
            mem_bytes: 16 << 30,
        };
        let body = format!(
            "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n\
             filesystem:\n  mounts:\n    - host: {}\n      guest: /workspace/notes\n      \
             mode: brokered\n      approve:\n        writes: [\"*.md\"]\n        deletes: []\n\
             tools:\n  builtin: [fs_write, fs_delete, shell]\n  shell: allow\n  \
             destructive_requires_approval: true\n  fetch_writes: allow\n  \
             acknowledge_unapproved: [\"mcp:gh\"]\n  mcp:\n    - name: gh\n      command: [gh]\n      \
             approve: never\n",
            host.display()
        );
        let v = load(&body, &env, &std::collections::BTreeSet::new())
            .unwrap()
            .manifest;
        let p = Policy::from_manifest(&v);
        let want = Policy {
            builtin: vec![
                BuiltinTool::FsWrite,
                BuiltinTool::FsDelete,
                BuiltinTool::Shell,
            ],
            shell: ShellPolicy::Allow,
            destructive_requires_approval: true,
            fetch_writes: FetchWrites::Allow,
            mounts: vec![rule(
                "/workspace/notes",
                MountMode::Brokered,
                ApproveGlobs {
                    writes: vec!["*.md".to_owned()],
                    deletes: vec![],
                },
            )],
            mcp: vec![("gh".to_owned(), McpApproval::Never)],
        };
        assert_eq!(p, want);
    }

    fn need(p: &Policy, a: &Action) -> Need {
        p.need(a, None)
    }

    #[test]
    fn brokered_writes_ask_where_a_glob_matches_and_run_elsewhere() {
        let p = policy();
        assert_eq!(need(&p, &write("/workspace/notes", "a.md")), Need::Ask);
        assert_eq!(need(&p, &write("/workspace/notes", "a.txt")), Need::Run);
        assert_eq!(need(&p, &write("/workspace/notes", "d/a.md")), Need::Run);
        assert_eq!(need(&p, &write("/workspace/all", "any/thing")), Need::Ask);
    }

    #[test]
    fn brokered_deletes_use_their_own_globs() {
        let p = policy();
        assert_eq!(need(&p, &delete("/workspace/all", "x")), Need::Ask);
        // `deletes: []` on notes: an explicit empty list runs unapproved (MANIFEST_SPEC §1.1).
        assert_eq!(need(&p, &delete("/workspace/notes", "a.md")), Need::Run);
    }

    // Maintainer's Task 11 decision 1: writes and deletes on a staged
    // mount run inside the workspace's overlay and run like rw; until Task 11 they were denied.
    #[test]
    fn rw_and_staged_run_and_ro_and_unknown_mounts_are_denied() {
        let p = policy();
        for m in ["/workspace/rw", "/workspace/st"] {
            assert_eq!(need(&p, &write(m, "x")), Need::Run, "{m}");
            assert_eq!(need(&p, &delete(m, "x")), Need::Run, "{m}");
        }
        assert_eq!(
            need(&p, &write("/workspace/ro", "x")),
            Need::Deny("read-only")
        );
        assert_eq!(
            need(&p, &delete("/workspace/ro", "x")),
            Need::Deny("read-only")
        );
        assert_eq!(
            need(&p, &write("/workspace/nope", "x")),
            Need::Deny("unknown-mount")
        );
        assert_eq!(
            need(&p, &write("/workspace/notes/sub", "a.md")),
            Need::Deny("unknown-mount")
        );
    }

    #[test]
    fn fetch_reads_run_and_every_other_method_follows_fetch_writes() {
        let mut p = policy();
        assert_eq!(need(&p, &fetch("GET")), Need::Run);
        assert_eq!(need(&p, &fetch("HEAD")), Need::Run);
        for m in [
            "POST", "PUT", "PATCH", "DELETE", "get", "head", "OPTIONS", "",
        ] {
            assert_eq!(need(&p, &fetch(m)), Need::Ask, "{m}");
        }
        // A read with a body is a write.
        for m in ["GET", "HEAD"] {
            let Action::Fetch {
                method,
                credentials,
                url,
                headers,
                ..
            } = fetch(m)
            else {
                unreachable!()
            };
            let with_body = Action::Fetch {
                method,
                credentials,
                url,
                headers,
                body: Payload::new(b"x".to_vec()),
            };
            assert_eq!(need(&p, &with_body), Need::Ask, "{m}");
        }
        // A read with a header that makes it a write.
        for h in WRITE_HEADERS
            .iter()
            .map(|h| h.to_ascii_uppercase())
            .chain(["X-Http-Method-Override".to_owned()])
        {
            let a = Action::Fetch {
                method: "GET".to_owned(),
                credentials: vec![],
                url: "https://h/".to_owned(),
                headers: vec![
                    ("Accept".to_owned(), "*/*".to_owned()),
                    (h.clone(), "DELETE".to_owned()),
                ],
                body: Payload::new(vec![]),
            };
            assert_eq!(need(&p, &a), Need::Ask, "{h}");
        }
        let plain = Action::Fetch {
            method: "HEAD".to_owned(),
            credentials: vec![],
            url: "https://h/".to_owned(),
            headers: vec![("Accept".to_owned(), "*/*".to_owned())],
            body: Payload::new(vec![]),
        };
        assert_eq!(need(&p, &plain), Need::Run);
        p.fetch_writes = FetchWrites::Allow;
        assert_eq!(need(&p, &fetch("POST")), Need::Run);
        assert_eq!(need(&p, &fetch("GET")), Need::Run);
    }

    #[test]
    fn a_path_that_is_not_canonical_is_denied_before_any_glob() {
        let p = policy();
        let too_long = "a".repeat(glob::MAX_PATH + 1);
        let at_bound = "a".repeat(glob::MAX_PATH);
        for rel in [
            "", "/a.md", "./a.md", "a.md/", "d//a.md", "d/./a.md", "../a.md", "d/..", &too_long,
        ] {
            for m in ["/workspace/notes", "/workspace/rw", "/workspace/all"] {
                assert_eq!(
                    need(&p, &write(m, rel)),
                    Need::Deny("bad-path"),
                    "{m} {rel}"
                );
                assert_eq!(
                    need(&p, &delete(m, rel)),
                    Need::Deny("bad-path"),
                    "{m} {rel}"
                );
            }
        }
        for rel in ["a.md", ".hidden", "d/a..b", &at_bound] {
            assert_ne!(
                need(&p, &write("/workspace/rw", rel)),
                Need::Deny("bad-path")
            );
        }
    }

    fn read(mount: &str, rel: &str) -> Action {
        Action::FsRead {
            target: target(mount, rel),
            offset: 0,
            len: 1,
        }
    }

    fn list(mount: &str, rel: &str) -> Action {
        Action::FsList {
            target: target(mount, rel),
        }
    }

    // Reads and listings run on every known mount and are never asked;
    // the grant comes first, then the mount, then the path.
    #[test]
    fn reads_and_listings_run_on_every_mode_and_are_never_asked() {
        let mut p = policy();
        p.builtin.extend([BuiltinTool::FsRead, BuiltinTool::FsList]);
        for m in [
            "/workspace/ro",
            "/workspace/rw",
            "/workspace/st",
            "/workspace/all",
            "/workspace/notes",
        ] {
            assert_eq!(need(&p, &read(m, "a.md")), Need::Run, "{m}");
            assert_eq!(need(&p, &list(m, "d")), Need::Run, "{m}");
            assert_eq!(need(&p, &list(m, "")), Need::Run, "{m}");
            assert_eq!(need(&p, &read(m, "")), Need::Deny("bad-path"), "{m}");
            for bad in ["/a", "a/", "a//b", "./a", "a/..", "../a"] {
                assert_eq!(need(&p, &read(m, bad)), Need::Deny("bad-path"), "{bad}");
                assert_eq!(need(&p, &list(m, bad)), Need::Deny("bad-path"), "{bad}");
            }
        }
        let too_long = "a".repeat(glob::MAX_PATH + 1);
        assert_eq!(
            need(&p, &read("/workspace/rw", &too_long)),
            Need::Deny("bad-path")
        );
        // An unknown mount comes before a bad path.
        assert_eq!(
            need(&p, &read("/workspace/nope", "")),
            Need::Deny("unknown-mount")
        );
        assert_eq!(
            need(&p, &list("/workspace/nope", "a")),
            Need::Deny("unknown-mount")
        );
        // The grant comes first, and one tool grants only itself.
        p.builtin.retain(|t| *t != BuiltinTool::FsList);
        assert_eq!(need(&p, &read("/workspace/rw", "a")), Need::Run);
        assert_eq!(
            need(&p, &list("/workspace/nope", "../x")),
            Need::Deny("tool_not_granted")
        );
        p.builtin.retain(|t| *t != BuiltinTool::FsRead);
        assert_eq!(
            need(&p, &read("/workspace/rw", "a")),
            Need::Deny("tool_not_granted")
        );
        p.builtin.push(BuiltinTool::FsList);
        assert_eq!(need(&p, &list("/workspace/rw", "a")), Need::Run);
    }

    #[test]
    fn mcp_follows_each_servers_approve_and_unknown_servers_are_denied() {
        let p = policy();
        assert_eq!(need(&p, &mcp("gh")), Need::Ask);
        assert_eq!(need(&p, &mcp("calc")), Need::Run);
        assert_eq!(need(&p, &mcp("other")), Need::Deny("unknown-server"));
    }

    /// `body` (after the header) validated with two host folders, `~a` and `~b` in it written as
    /// their absolute paths.
    fn recap_fixture(body: &str) -> sally_core::manifest::ValidatedManifest {
        use sally_core::manifest::{HostEnv, load};
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/approvals-policy-fixture/recap");
        let mut body = body.to_owned();
        for name in ["a", "b"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
            let host = std::fs::canonicalize(root.join(name)).unwrap();
            body = body.replace(&format!("~{name}"), &host.display().to_string());
        }
        let env = HostEnv {
            home: "/nonexistent/home".into(),
            other_homes: Vec::new(),
            xdg_config_home: None,
            xdg_data_home: None,
            xdg_state_home: None,
            configured_binaries: Vec::new(),
            refused_fs_kinds: Vec::new(),
            xdg_runtime_dir: None,
            podman_storage: Vec::new(),
            env_dirs: Vec::new(),
            nproc: 8,
            mem_bytes: 16 << 30,
        };
        let text = format!(
            "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n{body}"
        );
        load(&text, &env, &std::collections::BTreeSet::new())
            .unwrap_or_else(|e| panic!("{e:#?}\n{text}"))
            .manifest
    }

    /// How many tools this policy runs some call of with no question, by probing [`Policy::need`]:
    /// shell tagged not destructive, a bare GET, a read and a listing on each mount, a write and
    /// a delete on each mount at a path no narrowed glob in these fixtures matches; and each MCP
    /// server.
    fn unasked_by_policy(p: &Policy) -> usize {
        const PROBE: &str = "probe-unmatched.bin";
        let runs = |a: &Action, destructive: Option<bool>| p.need(a, destructive) == Need::Run;
        let on_mounts =
            |make: &dyn Fn(&str) -> Action| p.mounts.iter().any(|m| runs(&make(&m.guest), None));
        let tools = p.builtin.iter().filter(|t| match t {
            BuiltinTool::Shell => runs(&shell(), Some(false)),
            BuiltinTool::Fetch => runs(&fetch("GET"), None),
            BuiltinTool::FsRead => on_mounts(&|g| read(g, PROBE)),
            BuiltinTool::FsList => on_mounts(&|g| list(g, PROBE)),
            BuiltinTool::FsWrite => on_mounts(&|g| write(g, PROBE)),
            BuiltinTool::FsDelete => on_mounts(&|g| delete(g, PROBE)),
        });
        let servers = p.mcp.iter().filter(|(name, _)| runs(&mcp(name), None));
        tools.count() + servers.count()
    }

    /// The recap's last count, read from its line.
    fn unasked_by_recap(v: &sally_core::manifest::ValidatedManifest) -> usize {
        let line = sally_core::manifest::recap(v, 0);
        let (_, n) = line.rsplit_once("tools that run unasked ").unwrap();
        n.trim_end_matches('.').parse().unwrap()
    }

    /// The launch recap's "tools that run unasked" is held against this policy: equal on every
    /// leg, counted and not counted, so a change here that the recap does not follow turns red;
    /// and never less, the one known over-count (`**/**`, which asks for every path) pinned.
    #[test]
    fn the_launch_recap_counts_what_this_policy_runs_unasked() {
        let mount = |name: &str, guest: &str, mode: &str, approve: &str| {
            format!(
                "    - host: \"~{name}\"\n      guest: /workspace/{guest}\n      mode: {mode}\n\
                 {approve}"
            )
        };
        let globs = |w: &str, d: &str| {
            format!("      approve:\n        writes: {w}\n        deletes: {d}\n")
        };
        let mounts = |m: &[String]| format!("filesystem:\n  mounts:\n{}", m.concat());
        let tools = |b: &str| format!("tools:\n  builtin: [{b}]\n");
        let ro = mounts(&[mount("a", "a", "ro", "")]);
        let rw = mounts(&[mount("a", "a", "rw", "")]);
        let staged = mounts(&[mount("a", "a", "staged", "")]);
        let brokered = |w: &str, d: &str| mounts(&[mount("a", "a", "brokered", &globs(w, d))]);
        let all = "[\"**\"]";
        let cases: Vec<String> = vec![
            String::new(),
            tools("shell"),
            format!("{}  shell: approve\n", tools("shell")),
            format!("{}  shell: allow\n", tools("shell")),
            format!(
                "{}  shell: allow\n  destructive_requires_approval: false\n  \
                 acknowledge_unapproved: [shell]\n",
                tools("shell")
            ),
            format!(
                "network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n{}",
                tools("fetch")
            ),
            tools("fs_read, fs_list"),
            format!("{ro}{}", tools("fs_read, fs_list, fs_write, fs_delete")),
            format!("{rw}{}", tools("fs_write, fs_delete")),
            format!("{staged}{}", tools("fs_write, fs_delete")),
            format!("{}{}", brokered(all, all), tools("fs_write, fs_delete")),
            format!("{}{}", brokered("[]", all), tools("fs_write, fs_delete")),
            format!("{}{}", brokered(all, "[]"), tools("fs_write, fs_delete")),
            format!(
                "{}{}",
                brokered("[\"drafts/*.md\"]", "[\"old/*\"]"),
                tools("fs_write, fs_delete")
            ),
            format!(
                "{}{}",
                mounts(&[
                    mount("a", "a", "ro", ""),
                    mount("b", "b", "brokered", &globs("[]", all))
                ]),
                tools("fs_read, fs_write, fs_delete")
            ),
            "tools:\n  mcp:\n    - {name: x, command: [x], approve: always}\n    - {name: y, \
             command: [y], approve: never}\n"
                .to_owned(),
        ];
        for body in &cases {
            let v = recap_fixture(body);
            let p = Policy::from_manifest(&v);
            assert_eq!(unasked_by_recap(&v), unasked_by_policy(&p), "{body}");
        }
        // The over-count: `**/**` asks for every path here, and the recap counts the tool.
        let spelled = recap_fixture(&format!(
            "{}{}",
            brokered("[\"**/**\"]", all),
            tools("fs_write")
        ));
        let p = Policy::from_manifest(&spelled);
        assert_eq!((unasked_by_recap(&spelled), unasked_by_policy(&p)), (1, 0));
    }
}
