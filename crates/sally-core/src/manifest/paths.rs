//! Mount path checks: the built-in denylist (MANIFEST_SPEC §2, SI-7), host-root checks
//! (realpath, is-dir, not-symlink), and guest-path rules.
//!
//! Denylist semantics: a candidate is refused if it equals a rule, is inside a rule, or
//! *contains* a rule (is a strict ancestor of it). Two rules (`/` and `$HOME`) are "root only":
//! the root itself is refused, and their descendants are fine. "Contains" refers to real
//! directory nesting, not symlinks: a symlink inside a mount resolves inside the container's
//! rootfs (RT-FS-03), so `~/code` with `~/code/.ssh -> ~/.ssh` is allowed.
#![deny(clippy::indexing_slicing)]

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use super::diag::Code;
use super::hostenv::{ConfiguredBinary, EnvDir, FsKind, HostEnv};
use super::links::{self, Incomplete, Link, Scan};
use super::mountinfo;

/// Longest accepted host or guest path.
const MAX_PATH_LEN: usize = 4096;

const CREDENTIALS: &str = "credential folders are never mountable";
const CONFIG: &str = "configuration folders are never mountable";
const SALLYPORT: &str = "Sallyport's own state is never mountable";
const EXECUTED: &str = "your host runs or loads code from here, so it is never mountable";
const CACHE: &str = "caches hold tokens and code your tools load, so they are never mountable";
const SYSTEM: &str = "system folders are never mountable";
const SHARED_TMP: &str = "shared temp folders hold other programs' sockets (a network path), so they are never mountable";
const RUNTIME: &str = "the runtime folder holds your session's sockets, so it is never mountable";
const STORAGE: &str = "container storage is never mountable";
const BINARY: &str =
    "Sallyport runs this binary on every launch, so the folder holding it is never mountable";
const WINDOWS_KIND: &str = "(on WSL a Windows drive or share): never mountable";
const STATE: &str =
    "the state folder holds history and state your tools load, so it is never mountable";
const USER_DENY: &str = "listed in filesystem.deny";
const DOTFILES: &str =
    "your shell and tools load your home's dotfiles, so their targets are never mountable";
const ENV_DIR: &str =
    "your environment names it for code your host runs or loads, so it is never mountable";

/// At most this many `$PATH` entries become rules; more leave the denylist incomplete
/// (`denylist-incomplete`, MANIFEST_SPEC §2).
pub(crate) const MAX_PATH_DIRS: usize = 256;

/// At most this many `$GOPATH` folders (`bin` and `pkg` of 16 elements) become rules; more leave
/// the denylist incomplete.
pub(crate) const MAX_GOPATH_DIRS: usize = 32;

/// The variables that name a list of folders, each with the most of its folders that become
/// rules. With one folder for each of the 18 single-folder variables (`hostenv.rs`), the
/// environment adds at most 18 + 32 + 256 = 306 rules and scan roots (the XDG folders, the
/// built-in rules, container storage, `filesystem.deny` and link rules are not counted here).
const LIST_BOUNDS: [(&str, usize); 2] = [("PATH", MAX_PATH_DIRS), ("GOPATH", MAX_GOPATH_DIRS)];

/// Under each home directory. Credentials, Sallyport's own state, and anything the host
/// executes or loads on the user's behalf (persistence → host code execution, THREAT_MODEL G4).
const HOME_SUBTREES: &[(&str, &str)] = &[
    (".ssh", CREDENTIALS),
    (".gnupg", CREDENTIALS),
    (".aws", CREDENTIALS),
    (".kube", CREDENTIALS),
    (".docker", CREDENTIALS),
    (".netrc.d", CREDENTIALS),
    (".password-store", CREDENTIALS),
    (".pki", CREDENTIALS),
    (".local/share/keyrings", CREDENTIALS),
    (".mozilla", CREDENTIALS),
    (".claude", CREDENTIALS),
    (".ollama", CREDENTIALS), // holds the Ollama identity key next to models
    (".m2", CREDENTIALS),     // settings.xml
    (".azure", CREDENTIALS),
    (".terraform.d", CREDENTIALS), // credentials.tfrc.json
    (".oci", CREDENTIALS),
    (".minikube", CREDENTIALS), // client keys
    (".gradle", EXECUTED),      // init.d scripts, gradle.properties credentials
    (".var/app", CONFIG),       // Flatpak app config and data
    ("snap", CONFIG),
    (".config", CONFIG),
    (".local/share/sallyport", SALLYPORT),
    (".cache", CACHE),
    (".npm", CACHE),
    (".local/bin", EXECUTED),
    ("bin", EXECUTED),
    (".local/share/applications", EXECUTED),
    (".cargo", EXECUTED),
    (".rustup", EXECUTED),
    (".vscode-server", EXECUTED),
    (".local/lib", EXECUTED), // user site-packages: .pth files run on every host `python`
    (".nvm", EXECUTED),
    (".pyenv", EXECUTED),
    (".vscode", EXECUTED), // extensions
    (".vim", EXECUTED),
    (".emacs.d", EXECUTED),
    (".ipython", EXECUTED), // profile startup scripts
    (".oh-my-zsh", EXECUTED),
    (".bun", EXECUTED),
    (".deno", EXECUTED),
    (".volta", EXECUTED),
    ("go/bin", EXECUTED),
    ("go/pkg", EXECUTED),
    (".local/share/pipx", EXECUTED),
    (".local/share/uv", EXECUTED),
    (".local/share/nvim", EXECUTED),
    (".local/share/mise", EXECUTED),
    (".local/share/pnpm", EXECUTED),
];

/// The default data and state homes under each home, rules whether or not `$XDG_DATA_HOME` or
/// `$XDG_STATE_HOME` is exported: user units, session services, completion scripts and shell
/// history the host loads live there (MANIFEST_SPEC §2; RT-FS-05).
const DEFAULT_XDG_HOMES: &[(&str, &str)] = &[(".local/share", CONFIG), (".local/state", STATE)];

/// Folders one level deeper than the link scan reaches from their base, read as scan roots of
/// their own: user units, session services and completion scripts the host loads. `(base,
/// subfolder)`: the base is the data home (`.local/share`, `$XDG_DATA_HOME`) or the config home
/// (`.config`, `$XDG_CONFIG_HOME`), in every form. Not rules: their bases are rules already
/// (RT-FS-05: a link in one makes its target a rule).
// TODO(#283): more such folders, each checked against its tool's documentation first.
const SCAN_ONLY: &[(XdgBase, &str)] = &[
    (XdgBase::Data, "systemd/user"),
    (XdgBase::Data, "dbus-1/services"),
    (XdgBase::Data, "bash-completion/completions"),
    (XdgBase::Config, "systemd/user"),
];

/// Which XDG base folder a [`SCAN_ONLY`] entry lies under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XdgBase {
    Data,
    Config,
}

/// System paths. `/tmp` and `/var/tmp` hold other programs' Unix sockets (ssh-agent, X11); a
/// read-only bind does not stop `connect()` on a socket, so mounting them is a network path
/// around SI-1.
const SYSTEM_SUBTREES: &[(&str, &str)] = &[
    ("/etc", SYSTEM),
    ("/proc", SYSTEM),
    ("/sys", SYSTEM),
    ("/dev", SYSTEM),
    ("/run", SYSTEM),
    ("/var/run", SYSTEM),
    ("/boot", SYSTEM),
    ("/root", SYSTEM),
    ("/mnt", SYSTEM),
    ("/usr/lib/wsl", SYSTEM),
    ("/tmp", SHARED_TMP),
    ("/var/tmp", SHARED_TMP),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Only the path itself is refused (`/`, `$HOME`).
    RootOnly,
    /// The path, everything under it, and every ancestor of it are refused.
    Subtree,
}

#[derive(Debug, Clone)]
struct Rule {
    /// Lexical form (as configured) and real form (if it exists). Both are checked so a rule
    /// matches whether or not the protected path currently exists.
    forms: Vec<PathBuf>,
    scope: Scope,
    /// What the rule protects, said before the host in a refusal, so the 300-character cut of
    /// a long message keeps it: the setting that names a binary (RT-FS-05).
    lead: Option<String>,
    /// User-facing description, e.g. `the home directory root` or `/home/u/.ssh`.
    label: String,
    /// The rule in words, when the path alone does not make it obvious.
    reason: Option<&'static str>,
    /// Identities of the forms that exist (RT-FS-14: a bind alias has the same identity).
    ids: Vec<DirId>,
    /// Subtree rules: identities of the existing real ancestors, each with its path.
    ancestors: Vec<(DirId, PathBuf)>,
}

/// The effective mount denylist for one validation run.
#[derive(Debug, Clone)]
pub(crate) struct Denylist {
    rules: Vec<Rule>,
    /// Filesystem kinds a mount root may not lie on ([`HostEnv::refused_fs_kinds`]).
    refused_kinds: Vec<FsKind>,
}

impl Denylist {
    /// The complete denylist for `env` and the manifest's `filesystem.deny` entries (already
    /// expanded to absolute paths): [`Denylist::without_links`], then a rule for each link out
    /// of a protected folder. The second value says why the list is incomplete, if it is; the
    /// rules built up to that point are kept.
    #[must_use]
    pub(crate) fn for_env(env: &HostEnv, extra: &[PathBuf]) -> (Self, Option<String>) {
        Self::with_budget(env, extra, links::BUDGET)
    }

    /// [`Denylist::for_env`], reading at most `budget` directory entries for links.
    #[must_use]
    pub(crate) fn with_budget(
        env: &HostEnv,
        extra: &[PathBuf],
        budget: usize,
    ) -> (Self, Option<String>) {
        let mut list = Self::without_links(env, extra);
        let mut scan = Scan::with_budget(budget);
        let read = scan_folders(env, &mut scan);
        list.add_links(scan.into_links());
        let mut why = over_bound(env);
        match read {
            Ok(()) => {}
            Err(Incomplete::Budget { folder }) => why.push(format!(
                "reading {:?} for links out of protected folders passed the budget of {budget} \
                 entries",
                folder.display().to_string()
            )),
            Err(Incomplete::Unreadable { folder, error }) => why.push(format!(
                "{:?} could not be read for links out of protected folders: {error}",
                folder.display().to_string()
            )),
        }
        let why = (!why.is_empty())
            .then(|| format!("the denylist could not be completed: {}", why.join("; ")));
        (list, why)
    }

    /// Every rule but the link rules: the built-in list, the XDG folders, the folders the
    /// environment names (the first [`MAX_PATH_DIRS`] `$PATH` and [`MAX_GOPATH_DIRS`] `$GOPATH`
    /// folders), and `extra`. Reads no
    /// folder's entries: for a manifest with no mounts, which nothing is checked against.
    pub(crate) fn without_links(env: &HostEnv, extra: &[PathBuf]) -> Self {
        let mut rules = vec![root_rule(Path::new("/"), "the filesystem root")];
        for h in std::iter::once(&env.home).chain(&env.other_homes) {
            rules.push(root_rule(h, "the home directory root"));
            rules.extend(
                HOME_SUBTREES
                    .iter()
                    .map(|(p, why)| subtree_rule(&h.join(p), why)),
            );
        }
        rules.extend(
            SYSTEM_SUBTREES
                .iter()
                .map(|(p, why)| subtree_rule(Path::new(p), why)),
        );
        if let Some(dir) = &env.xdg_runtime_dir {
            rules.push(subtree_rule(dir, RUNTIME));
        }
        for dir in [&env.xdg_config_home, &env.xdg_data_home]
            .into_iter()
            .flatten()
        {
            rules.push(subtree_rule(dir, CONFIG));
        }
        // RT-FS-05: an exported state home is a rule too, wherever it points.
        if let Some(dir) = &env.xdg_state_home {
            rules.push(subtree_rule(dir, STATE));
        }
        let xdg = [
            &env.xdg_runtime_dir,
            &env.xdg_config_home,
            &env.xdg_data_home,
        ];
        for dir in xdg.into_iter().flatten() {
            rules.push(subtree_rule(&dir.join("sallyport"), SALLYPORT));
        }
        rules.extend(env.podman_storage.iter().map(|p| subtree_rule(p, STORAGE)));
        rules.extend(env_rule_dirs(env).map(|d| {
            let label = format!("{} (from ${})", normalize(&d.path).display(), d.var);
            rule(&d.path, Scope::Subtree, Some(&label), Some(ENV_DIR))
        }));
        let (default, configured): (Vec<_>, Vec<_>) =
            env.configured_binaries.iter().partition(|b| b.default);
        rules.extend(configured.into_iter().flat_map(binary_rules));
        rules.extend(extra.iter().map(|p| subtree_rule(p, USER_DENY)));
        // Last, so a folder inside them that has its own rule is named by that rule.
        for h in homes(env) {
            rules.extend(
                DEFAULT_XDG_HOMES
                    .iter()
                    .map(|(p, why)| subtree_rule(&h.join(p), why)),
            );
        }
        // After them: the default runtime lies under the data home by default, whose own rule
        // names a mount of it.
        rules.extend(default.into_iter().flat_map(binary_rules));
        Self {
            rules,
            refused_kinds: env.refused_fs_kinds.clone(),
        }
    }

    /// Appends a rule for each link's target, labelled with the link and carrying the reason of
    /// the folder that holds it, unless every form of the target is already at or inside a
    /// subtree rule.
    ///
    /// Coverage is checked against the rules that are not link rules, and a target already
    /// made a rule is skipped by its exact path, so the work grows linearly with the links.
    fn add_links(&mut self, links: Vec<Link>) {
        let fixed = self.rules.len();
        let mut targets = std::collections::HashSet::new();
        for l in links {
            // Keyed by the target as the kernel reads it, not its normalized form: `s/../x`
            // through a linked `s` and a plain `x` normalize alike but resolve apart.
            if !targets.insert(l.target.clone()) {
                continue;
            }
            let shown = normalize(&l.target);
            let label = format!("{}, which {} points to", shown.display(), l.link.display());
            let r = rule(&l.target, Scope::Subtree, Some(&label), Some(l.reason));
            if !r.forms.iter().all(|f| self.covers(f, fixed)) {
                self.rules.push(r);
            }
        }
    }

    /// Whether `p` is at or inside one of the first `upto` rules that is a subtree rule.
    fn covers(&self, p: &Path, upto: usize) -> bool {
        self.rules
            .iter()
            .take(upto)
            .filter(|r| r.scope == Scope::Subtree)
            .any(|r| r.forms.iter().any(|f| p.starts_with(f)))
    }

    /// Returns why `candidate` (absolute, normalized) is refused, if it is.
    pub(crate) fn refused(&self, candidate: &Path) -> Option<Refusal> {
        self.rules.iter().find_map(|r| {
            let why = r.reason.map_or_else(String::new, |w| format!(": {w}"));
            let said = |why: String| Refusal::by(r, why);
            r.forms.iter().find_map(|f| match r.scope {
                Scope::RootOnly if candidate == f => Some(said(format!("is {}{why}", r.label))),
                Scope::RootOnly => None,
                Scope::Subtree if candidate.starts_with(f) => {
                    Some(said(format!("is inside {}{why}", r.label)))
                }
                Scope::Subtree if f.starts_with(candidate) => {
                    Some(said(format!("contains {}{why}", r.label)))
                }
                Scope::Subtree => None,
            })
        })
    }

    /// Returns why a directory with identity `id` is refused, if it is: it is a rule's
    /// directory, or an ancestor of a subtree rule's, under another path (a bind mount or a
    /// second mount of the same filesystem; RT-FS-14). Aliases of directories *inside* a rule
    /// are not detected: TODO(#28) (the same ancestry gap as the overlap rule's re-review M-2,
    /// #17).
    pub(crate) fn refused_by_id(&self, id: DirId) -> Option<Refusal> {
        let why = |r: &Rule| r.reason.map_or_else(String::new, |w| format!(": {w}"));
        let same = self.rules.iter().find(|r| r.ids.contains(&id));
        if let Some(r) = same {
            let text = format!("is the same directory as {}{}", r.label, why(r));
            return Some(Refusal::by(r, text));
        }
        self.rules.iter().find_map(|r| {
            let (_, a) = r.ancestors.iter().find(|(i, _)| *i == id)?;
            let text = format!(
                "is the same directory as {}, which contains {}{}",
                a.display(),
                r.label,
                why(r)
            );
            Some(Refusal::by(r, text))
        })
    }
}

/// Why a path is refused: the rule's lead, if it has one, and the rest of the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// Said first, before the host ([`Rule::lead`]).
    lead: Option<String>,
    /// The relation to the rule and the rule in words (`contains /x: reason`).
    why: String,
}

impl Refusal {
    /// The refusal `why` by rule `r`.
    fn by(r: &Rule, why: String) -> Self {
        Self {
            lead: r.lead.clone(),
            why,
        }
    }

    /// The refusal of a host shown as `shown` (the host as written, and its realpath if the
    /// realpath is what is refused): the lead, then `shown`, then the reason.
    fn of(&self, shown: &str) -> String {
        match &self.lead {
            Some(lead) => format!("{lead}: {shown} {} (denylisted)", self.why),
            None => format!("{shown} {} (denylisted)", self.why),
        }
    }
}

/// The most folders of `var` that become rules, if it names a list ([`LIST_BOUNDS`]).
fn bound_of(var: &str) -> Option<usize> {
    LIST_BOUNDS
        .iter()
        .find(|(v, _)| *v == var)
        .map(|(_, bound)| *bound)
}

/// The environment's folders that become rules: all of them but, for each variable that names
/// a list, the folders past its bound.
fn env_rule_dirs(env: &HostEnv) -> impl Iterator<Item = &EnvDir> {
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    env.env_dirs.iter().filter(move |d| {
        let Some(bound) = bound_of(d.var) else {
            return true;
        };
        let n = counts.entry(d.var).or_insert(0);
        *n = n.saturating_add(1);
        *n <= bound
    })
}

/// One sentence for each list variable that names more folders than its bound.
fn over_bound(env: &HostEnv) -> Vec<String> {
    LIST_BOUNDS
        .iter()
        .filter(|(var, bound)| env.env_dirs.iter().filter(|d| d.var == *var).count() > *bound)
        .map(|(var, bound)| format!("${var} names more than {bound} folders"))
        .collect()
}

/// The homes: `$HOME` and the others that get the same protection.
fn homes(env: &HostEnv) -> impl Iterator<Item = &PathBuf> {
    std::iter::once(&env.home).chain(&env.other_homes)
}

/// A path's lexical form and, when it resolves, its real one.
fn forms_of(p: &Path) -> impl Iterator<Item = PathBuf> {
    [Some(normalize(p)), std::fs::canonicalize(p).ok()]
        .into_iter()
        .flatten()
}

/// Whether `p`, lexically or resolved, lies at or under one of `homes` (each home's forms).
fn under_a_home(homes: &[PathBuf], p: &Path) -> bool {
    forms_of(p).any(|f| homes.iter().any(|h| f.starts_with(h)))
}

/// Reads the folders whose links become rules (MANIFEST_SPEC §2), each to [`links::DEPTH`]:
/// every home folder of the built-in list and each home's default data and state folders, the
/// XDG config, data and state folders, the environment's
/// folders (a `$PATH` entry only when it lies under a home), then each home's dotfiles.
fn scan_folders(env: &HostEnv, scan: &mut Scan) -> Result<(), Incomplete> {
    for h in homes(env) {
        for (p, why) in HOME_SUBTREES {
            scan.read(&h.join(p), links::DEPTH, why)?;
        }
        for (p, why) in DEFAULT_XDG_HOMES {
            scan.read(&h.join(p), links::DEPTH, why)?;
        }
    }
    for dir in [&env.xdg_config_home, &env.xdg_data_home]
        .into_iter()
        .flatten()
    {
        scan.read(dir, links::DEPTH, CONFIG)?;
    }
    if let Some(dir) = &env.xdg_state_home {
        scan.read(dir, links::DEPTH, STATE)?;
    }
    for (base, sub) in SCAN_ONLY {
        let bases: Vec<PathBuf> = match base {
            XdgBase::Data => homes(env)
                .map(|h| h.join(".local/share"))
                .chain(env.xdg_data_home.clone())
                .collect(),
            XdgBase::Config => homes(env)
                .map(|h| h.join(".config"))
                .chain(env.xdg_config_home.clone())
                .collect(),
        };
        for b in bases {
            scan.read(&b.join(sub), links::DEPTH, CONFIG)?;
        }
    }
    let home_forms: Vec<PathBuf> = homes(env).flat_map(|h| forms_of(h)).collect();
    for d in env_rule_dirs(env) {
        if d.var != "PATH" || under_a_home(&home_forms, &d.path) {
            scan.read(&d.path, links::DEPTH, ENV_DIR)?;
        }
    }
    for h in homes(env) {
        scan.read_dotfiles(h, DOTFILES)?;
    }
    Ok(())
}

/// The most links of a configured binary's chain that are followed: the kernel's own limit
/// (`MAXSYMLINKS`), past which it refuses to run the file.
const MAX_HOPS: usize = 40;

/// The rules for a binary `config.toml` names, each a subtree rule led by the setting (by the
/// default runtime and the unset setting, for [`ConfiguredBinary::default`]): the folder of
/// each step of its link chain as it resolves now ([`chain_folders`]), then each folder
/// `sallyd` holds for it from its start ([`ConfiguredBinary::held`]), one rule per directory.
/// Not read for links. A folder that is `/`, a home or an ancestor of one stays a rule
/// (RT-FS-05: the host runs the binary on every launch).
fn binary_rules(b: &ConfiguredBinary) -> Vec<Rule> {
    let (lead, whose) = if b.default {
        (
            format!("the default runtime ({} is unset)", b.setting),
            "its",
        )
    } else {
        (b.setting.to_owned(), "the binary's")
    };
    let make = |f: &Path| {
        let label = format!("{} ({whose} folder)", f.display());
        Rule {
            lead: Some(lead.clone()),
            ..rule(f, Scope::Subtree, Some(&label), Some(BINARY))
        }
    };
    let mut rules: Vec<Rule> = Vec::new();
    for f in chain_folders(&b.path).iter().chain(&b.held) {
        let r = make(f);
        // A folder whose every form an earlier rule already has adds nothing.
        if !r
            .forms
            .iter()
            .all(|x| rules.iter().any(|k| k.forms.contains(x)))
        {
            rules.push(r);
        }
    }
    rules
}

/// The folders of a binary's link chain: the folder of `path` as written, then the folder of
/// each link's target in turn (a relative target joined to its link's folder, which the kernel
/// reads it against), ending at the file's, or after [`MAX_HOPS`] links (#280: replacing any
/// link of the chain changes which file runs). Each is left for [`rule`] to resolve as the
/// kernel does (a `..` after a link).
fn chain_folders(path: &Path) -> Vec<PathBuf> {
    let mut at = path.to_owned();
    let mut folders = vec![folder_of(&at)];
    for _ in 0..MAX_HOPS {
        let Ok(target) = std::fs::read_link(&at) else {
            break;
        };
        at = folder_of(&at).join(target);
        folders.push(folder_of(&at));
    }
    folders
}

/// The folders [`HostEnv::holding`] holds for the binary at `path` that `sallyd` runs as
/// `running`: the real form, now, of each of its [`chain_folders`] (a linked parent folder as
/// it resolves at start), then the folder of `running`, with a folder repeated in a row (the
/// chain's last and the running file's, usually) kept once.
pub(crate) fn held_folders(path: &Path, running: &Path) -> Vec<PathBuf> {
    let mut held: Vec<PathBuf> = chain_folders(path)
        .iter()
        .filter_map(|f| std::fs::canonicalize(f).ok())
        .chain(std::iter::once(folder_of(running)))
        .collect();
    held.dedup();
    held
}

/// The folder holding `p`; `/` for `/` itself.
fn folder_of(p: &Path) -> PathBuf {
    p.parent()
        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
}

/// The identity of the directory at `p` (symlinks followed), if it exists.
fn dir_id(p: &Path) -> Option<DirId> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| DirId {
        dev: m.dev(),
        ino: m.ino(),
    })
}

fn root_rule(p: &Path, label: &str) -> Rule {
    rule(p, Scope::RootOnly, Some(label), None)
}

fn subtree_rule(p: &Path, reason: &'static str) -> Rule {
    rule(p, Scope::Subtree, None, Some(reason))
}

fn rule(p: &Path, scope: Scope, label: Option<&str>, reason: Option<&'static str>) -> Rule {
    // TODO(#28): a rule that is a dangling symlink contributes neither its target nor the
    // target's ancestors.
    let lexical = normalize(p);
    let mut forms = vec![lexical.clone()];
    if let Ok(real) = std::fs::canonicalize(p)
        && real != lexical
    {
        forms.push(real);
    }
    let label = label.map_or_else(|| lexical.display().to_string(), str::to_owned);
    let mut ids: Vec<DirId> = forms.iter().filter_map(|f| dir_id(f)).collect();
    ids.dedup();
    let mut ancestors = Vec::new();
    if scope == Scope::Subtree {
        // Ancestors of every form: the real one where the rule exists, the lexical one (whose
        // ancestors are resolved by `metadata`) where it does not yet.
        for a in forms.iter().flat_map(|f| f.ancestors().skip(1)) {
            if let Some(id) = dir_id(a)
                && !ancestors.iter().any(|(i, _)| *i == id)
            {
                ancestors.push((id, a.to_owned()));
            }
        }
    }
    Rule {
        forms,
        scope,
        lead: None,
        label,
        reason,
        ids,
        ancestors,
    }
}

/// Lexical normalization: drops `.`, resolves `..` textually. Used only for the *early*
/// denylist check; the authoritative check runs on the kernel's realpath.
pub(crate) fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// `p` without a trailing `/`, repeated `/` or `.` components; `..` is kept. The kernel follows
/// a final symlink of `x/` or `x/.` (for `lstat` too), so a mount root is judged by the path
/// without them: `x` itself (RT-FS-06: a symlinked root is refused in every spelling).
fn without_dot_components(p: &Path) -> PathBuf {
    p.components().collect()
}

/// Expands `~` / `~/…` against `home`; requires an absolute result.
pub(crate) fn expand(raw: &str, home: &Path) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("path is empty".into());
    }
    if raw.len() > MAX_PATH_LEN {
        return Err(format!("path is longer than {MAX_PATH_LEN} bytes"));
    }
    if raw.contains('\0') {
        return Err("path contains a NUL byte".into());
    }
    let p = if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else if raw.starts_with('~') {
        return Err(format!(
            "{raw:?}: only \"~\" and \"~/...\" are supported, not \"~user\""
        ));
    } else {
        PathBuf::from(raw)
    };
    if p.is_absolute() {
        Ok(p)
    } else {
        Err(format!("{raw:?} must be absolute or start with \"~/\""))
    }
}

/// Characters that would break `podman run -v host:guest:opts` / `--mount k=v,…` parsing.
fn has_separator_char(s: &str) -> bool {
    s.chars().any(|c| c == ':' || c == ',' || c.is_control())
}

/// Identity of a directory: `(st_dev, st_ino)`. Detects a mount root that was replaced by a
/// different directory at the same path between validation and launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirId {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

/// The most directories an identity chain walks before it gives up: deeper than any real path.
const MAX_ANCESTORS: usize = 4096;

/// The identities of `dir` and of each of its ancestors up to `/`, walking `..` from a directory
/// handle, never the path string. `..` climbs the path the walk came in by, so the chain of a bind
/// alias starts with the aliased folder's identity: two mounts of one folder, or of a folder and
/// one inside it, share an element whatever their paths. The root is opened without following a
/// symlink, and with `O_PATH`, so a search-only folder can be walked. The walk ends as [`climb`]
/// says; a folder bound on its own child appears twice.
///
/// Residuals: a bind of a *subdirectory* hides its real parents from this chain, and two binds of
/// `/` nested directly in each other end the walk at the inner one. TODO(#17): comparing
/// `(st_dev, path inside the filesystem)` from mountinfo closes both. TODO(#242): `sallyd`'s
/// session reservation keeps its own copy of this walk (`sandbox::overlap`), with the early stop
/// [`climb`] avoids; #242 makes `sallyd` call this one.
pub(crate) fn identity_chain(dir: &Path) -> std::io::Result<Vec<DirId>> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::PATH.union(OFlags::DIRECTORY);
    let root = fd_id(&crate::fd::open("/", flags, Mode::empty())?)?;
    let mut fd = crate::fd::open(dir, flags.union(OFlags::NOFOLLOW), Mode::empty())?;
    let start = fd_id(&fd)?;
    climb(start, root, || {
        let parent = crate::fd::openat(&fd, "..", flags, Mode::empty())?;
        fd = parent;
        fd_id(&fd)
    })
}

/// The identity of the directory `fd` refers to.
fn fd_id(fd: &std::os::fd::OwnedFd) -> std::io::Result<DirId> {
    let st = rustix::fs::fstat(fd)?;
    Ok(DirId {
        dev: st.st_dev,
        ino: st.st_ino,
    })
}

/// The chain from `start`, each next identity read by `step` (the parent of the last one). It
/// ends when `step` reads `root` right after `root`, as `..` does at `/`; any other repeat is
/// kept, because a folder bound on its own child reads the same identity twice before its real
/// parent, and `root` met once mid-chain (under a bind of `/`) does not end it either. A walk that
/// has not ended after [`MAX_ANCESTORS`] steps fails, and so does a step that fails.
fn climb(
    start: DirId,
    root: DirId,
    mut step: impl FnMut() -> std::io::Result<DirId>,
) -> std::io::Result<Vec<DirId>> {
    let mut chain = vec![start];
    for _ in 0..MAX_ANCESTORS {
        let id = step()?;
        if id == root && chain.last() == Some(&root) {
            return Ok(chain);
        }
        chain.push(id);
    }
    Err(std::io::Error::other("ancestor walk did not reach /"))
}

/// Checks a mount host path and returns its realpath and directory identity.
///
/// Order matters: a lexical denylist check first (so `/mnt/c` is `denylisted` even where it
/// does not exist), then the root's own type via `lstat` (symlink / not-dir / missing), then the
/// authoritative denylist check on the realpath and on the identity, and last the filesystem
/// type, which the mount table gives a handle on the identified root (on WSL, 9p and virtiofs
/// are refused wherever mounted).
// TODO(#195): these errors quote the host as written, or its realpath (of `expand`'s errors, the
// `~user` and not-absolute ones quote it as written). One holding a backslash, space, slash or
// any character `{:?}` escapes (such as a quote, a control or a non-printable character) is not
// masked; a `"` in a value (written `\"`) re-pairs `mask_quoted`'s spans across the message,
// after which a backtick can open one too, so a part of a value can still be judged, and masked,
// on its own. Past `expand` both hold `/` (a bare `~` as written holds none, and no token
// either).
pub(crate) fn check_mount_host(
    raw: &str,
    home: &Path,
    deny: &Denylist,
) -> Result<(PathBuf, DirId), (Code, String)> {
    use std::os::unix::fs::MetadataExt;
    // RT-FS-06: `x/` and `x/.` are judged as `x`, so a link there is still a link.
    let expanded = without_dot_components(&expand(raw, home).map_err(|m| (Code::InvalidValue, m))?);
    if let Some(r) = deny.refused(&normalize(&expanded)) {
        return Err((Code::Denylisted, r.of(&format!("{raw:?}"))));
    }
    let meta = std::fs::symlink_metadata(&expanded).map_err(|e| match e.kind() {
        ErrorKind::NotFound => (Code::NotFound, format!("{raw:?} does not exist")),
        _ => (Code::NotFound, format!("{raw:?} cannot be inspected: {e}")),
    })?;
    if meta.file_type().is_symlink() {
        return Err((
            Code::IsSymlink,
            format!("{raw:?} is a symlink; mount its target directly"),
        ));
    }
    if !meta.is_dir() {
        return Err((Code::NotDirectory, format!("{raw:?} is not a directory")));
    }
    let real = std::fs::canonicalize(&expanded)
        .map_err(|e| (Code::NotFound, format!("{raw:?} cannot be resolved: {e}")))?;
    let Some(real_str) = real.to_str() else {
        return Err((
            Code::PathChars,
            format!("{raw:?} resolves to a non-UTF-8 path"),
        ));
    };
    if has_separator_char(real_str) {
        return Err((
            Code::PathChars,
            format!("{real_str:?} contains ':', ',' or a control character"),
        ));
    }
    if let Some(r) = deny.refused(&real) {
        let shown = format!("{raw:?} resolves to {real_str:?}, which");
        return Err((Code::Denylisted, r.of(&shown)));
    }
    // The root is not a symlink (checked above), so lstat describes the directory itself.
    let id = DirId {
        dev: meta.dev(),
        ino: meta.ino(),
    };
    if let Some(r) = deny.refused_by_id(id) {
        return Err((Code::Denylisted, r.of(&format!("{raw:?}"))));
    }
    // RT-FS-11: on WSL a root on a Windows drive's filesystem type is refused, wherever mounted.
    let kind = root_kind(&real, id, &deny.refused_kinds, Path::new(MOUNT_TABLE))
        .map_err(|(code, why)| (code, format!("{raw:?} {why}")))?;
    if let Some(kind) = kind {
        return Err((
            Code::Denylisted,
            format!(
                "{raw:?} resolves to {real_str:?}, which is on a {} filesystem {WINDOWS_KIND} \
                 (denylisted)",
                kind.name
            ),
        ));
    }
    Ok((real, id))
}

/// Where the kernel gives this process's mount table (RT-FS-11). It is the thread-group
/// leader's namespace's; mount ids are unique system-wide, so a thread in another namespace
/// finds no entry and refuses, as does a table over the cap (a host with thousands of mounts).
const MOUNT_TABLE: &str = "/proc/self/mountinfo";

/// Which of `refused` the directory at `real` lies on, if any, read from a handle opened
/// without following a link, which must be the directory identified as `id`. The handle is
/// opened and compared on every host; with nothing refused, nothing more is read. Otherwise the
/// type is the one the mount table at `table` gives the handle's mount id, read while the
/// handle is open. Every failure refuses (RT-FS-11).
fn root_kind(
    real: &Path,
    id: DirId,
    refused: &[FsKind],
    table: &Path,
) -> Result<Option<FsKind>, (Code, String)> {
    use rustix::fs::{Mode, OFlags};
    let inspect = |e: rustix::io::Errno| (Code::NotFound, format!("cannot be inspected: {e}"));
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let fd = crate::fd::open(real, flags, Mode::empty()).map_err(inspect)?;
    if fd_id(&fd).map_err(|e| (Code::NotFound, format!("cannot be inspected: {e}")))? != id {
        return Err((
            Code::MountChanged,
            "changed while it was checked".to_owned(),
        ));
    }
    if refused.is_empty() {
        return Ok(None);
    }
    let name = mounted_type(rustix::fd::AsFd::as_fd(&fd), table)?;
    Ok(refused.iter().copied().find(|k| k.name == name))
}

/// The filesystem type the mount table at `table` gives the mount `fd` is on.
///
/// RT-FS-11: the mount id is `statx`'s `STATX_MNT_ID`, the id the table's first field gives
/// (not the unique id). `fd` is borrowed for the whole read: an open descriptor holds its mount,
/// so the id cannot pass to another mount before the table is parsed, and a mount detached
/// meanwhile has no line and is refused (docs/dev/PROBE_NOTES.md).
fn mounted_type(fd: rustix::fd::BorrowedFd<'_>, table: &Path) -> Result<String, (Code, String)> {
    use rustix::fs::{AtFlags, StatxFlags};
    let inspect = |why: String| (Code::NotFound, format!("cannot be inspected: {why}"));
    let st = rustix::fs::statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(|e| inspect(e.to_string()))?;
    let mnt = mount_id(st.stx_mask, st.stx_mnt_id)
        .ok_or_else(|| inspect("the kernel gives no mount id".to_owned()))?;
    let bytes = read_mount_table(table).map_err(inspect)?;
    let name = mountinfo::mount_fs_type(&bytes, mnt).map_err(|e| inspect(e.to_string()))?;
    Ok(name.to_owned())
}

/// The mount id `statx` gave, when its mask says it gave one (RT-FS-11: a kernel without
/// `STATX_MNT_ID` refuses every root where a kind is refused).
fn mount_id(mask: u32, mnt_id: u64) -> Option<u64> {
    (mask & rustix::fs::StatxFlags::MNT_ID.bits() != 0).then_some(mnt_id)
}

/// The mount table at `path`, at most [`mountinfo::MAX_MOUNT_TABLE`] bytes: a longer one is
/// refused, never cut (RT-FS-11). The error names the cause, never the table's bytes.
fn read_mount_table(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let cap = mountinfo::MAX_MOUNT_TABLE;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(cap as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("the mount table is unreadable: {e}"))?;
    if bytes.len() > cap {
        return Err(format!("the mount table is larger than {cap} bytes"));
    }
    Ok(bytes)
}

/// Guest paths: `/workspace/<seg>(/<seg>)*`, each segment `[A-Za-z0-9._-]`, not `.`/`..`.
// TODO(#195): these errors, all but the length one, quote the rejected guest. One holding a
// backslash, space, slash or any character `{:?}` escapes (such as a quote, a control or a
// non-printable character) is not masked; a `"` in it (written `\"`) re-pairs `mask_quoted`'s
// spans, after which a backtick can open one too, so a part of it can still be judged, and
// masked, on its own. Past the `/workspace/` prefix check it holds `/`.
pub(crate) fn check_guest(raw: &str) -> Result<(), String> {
    if raw.len() > MAX_PATH_LEN {
        return Err(format!("path is longer than {MAX_PATH_LEN} bytes"));
    }
    let Some(rest) = raw.strip_prefix("/workspace/") else {
        return Err(format!("{raw:?} must be under /workspace/"));
    };
    for seg in rest.split('/') {
        if seg.is_empty() {
            return Err(format!("{raw:?} has an empty segment or trailing '/'"));
        }
        if seg == "." || seg == ".." {
            return Err(format!("{raw:?} contains {seg:?}"));
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(format!(
                "{raw:?}: segments may only contain A-Z a-z 0-9 . _ -"
            ));
        }
    }
    Ok(())
}

/// Whether two absolute paths are equal or nested (component-wise).
pub(crate) fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal as text: its lead and `: `, if it has one, then the reason.
    trait Says {
        fn refusal(&self, candidate: &Path) -> Option<String>;
        fn refusal_by_id(&self, id: DirId) -> Option<String>;
    }

    fn text(r: Refusal) -> String {
        r.lead.map_or(r.why.clone(), |l| format!("{l}: {}", r.why))
    }

    impl Says for Denylist {
        fn refusal(&self, candidate: &Path) -> Option<String> {
            self.refused(candidate).map(text)
        }
        fn refusal_by_id(&self, id: DirId) -> Option<String> {
            self.refused_by_id(id).map(text)
        }
    }

    /// The lead comes first in the message, before the host as written and its realpath; a
    /// rule with none starts with the host.
    #[test]
    fn a_refusal_s_lead_comes_before_the_host() {
        let led = Refusal {
            lead: Some("sandbox.runtime_path".into()),
            why: "contains /x: r".into(),
        };
        assert_eq!(
            led.of("\"/h\""),
            "sandbox.runtime_path: \"/h\" contains /x: r (denylisted)"
        );
        let plain = Refusal {
            lead: None,
            why: "is /: r".into(),
        };
        assert_eq!(plain.of("\"/\""), "\"/\" is /: r (denylisted)");
    }

    fn env(home: &str) -> HostEnv {
        HostEnv {
            home: home.into(),
            xdg_config_home: None,
            xdg_data_home: None,
            xdg_state_home: None,
            configured_binaries: Vec::new(),
            refused_fs_kinds: Vec::new(),
            other_homes: Vec::new(),
            xdg_runtime_dir: Some("/run/user/1000".into()),
            podman_storage: vec![format!("{home}/.local/share/containers/storage").into()],
            env_dirs: Vec::new(),
            nproc: 8,
            mem_bytes: 16 << 30,
        }
    }

    /// Every rule but the link rules, for an `env` whose homes are made up (`/home/u`): no
    /// folder of the test host is read.
    fn fixed(e: &HostEnv, extra: &[PathBuf]) -> Denylist {
        Denylist::without_links(e, extra)
    }

    /// The complete denylist (the test fails if it could not be completed).
    #[track_caller]
    fn deny(e: &HostEnv, extra: &[PathBuf]) -> Denylist {
        let (d, why) = Denylist::for_env(e, extra);
        assert_eq!(why, None);
        d
    }

    #[test]
    fn root_only_rules_allow_descendants() {
        let d = fixed(&env("/home/u"), &[]);
        assert!(d.refusal(Path::new("/")).is_some());
        assert!(d.refusal(Path::new("/home/u")).is_some());
        assert_eq!(d.refusal(Path::new("/home/u/code")), None);
        assert_eq!(d.refusal(Path::new("/opt/data")), None);
    }

    #[test]
    fn subtree_rules_refuse_inside_and_ancestors() {
        let d = fixed(&env("/home/u"), &[]);
        for p in [
            "/home/u/.ssh",
            "/home/u/.ssh/keys",
            "/etc/ssl",
            "/mnt/c",
            "/home/u/.local",
            "/home/u/.local/share",
            "/var",
            "/usr",
            "/home",
        ] {
            assert!(d.refusal(Path::new(p)).is_some(), "{p}");
        }
    }

    /// Credential folders and folders the host runs or loads code from, beyond the first
    /// list, are refused (and so is anything inside them).
    #[test]
    fn the_second_list_of_home_folders_is_refused() {
        let d = fixed(&env("/home/u"), &[]);
        for p in [
            ".azure",
            ".terraform.d",
            ".oci",
            ".minikube",
            ".vscode",
            ".vim",
            ".emacs.d",
            ".ipython",
            ".oh-my-zsh",
            ".bun",
            ".deno",
            ".volta",
            "go/bin",
            "go/pkg",
            ".local/share/pipx",
            ".local/share/uv",
            ".local/share/nvim",
            ".local/share/mise",
            ".local/share/pnpm",
            // Under the default data and state homes, which are rules unexported.
            ".local/share/systemd",
            ".local/share/dbus-1",
            ".local/share/bash-completion",
            ".local/share/direnv",
            ".local/share/kwalletd",
            ".local/share",
            ".local/state",
        ] {
            let why = d.refusal(&Path::new("/home/u").join(p).join("x"));
            assert!(
                why.is_some_and(|w| w.starts_with("is inside /home/u/")),
                "{p}"
            );
        }
        assert_eq!(d.refusal(Path::new("/home/u/go/src")), None);
    }

    /// The default data home carries the exported data home's reason and the state home its
    /// own, in every home; a folder inside them with its own rule is named by that rule (it
    /// comes first). An exported state home elsewhere is a rule with the same reason.
    #[test]
    fn the_default_data_and_state_homes_name_their_reasons() {
        let mut e = env("/home/u");
        e.other_homes.push("/home/user".into());
        e.xdg_state_home = Some("/srv/state".into());
        let d = fixed(&e, &[]);
        let why = |p: &str| d.refusal(Path::new(p)).unwrap_or_default();
        assert_eq!(
            STATE,
            "the state folder holds history and state your tools load, so it is never mountable"
        );
        for h in ["/home/u", "/home/user"] {
            assert_eq!(
                why(&format!("{h}/.local/share/systemd")),
                format!("is inside {h}/.local/share: {CONFIG}")
            );
            assert_eq!(
                why(&format!("{h}/.local/state/app")),
                format!("is inside {h}/.local/state: {STATE}")
            );
            assert_eq!(
                why(&format!("{h}/.local/share/nvim/x")),
                format!("is inside {h}/.local/share/nvim: {EXECUTED}")
            );
        }
        assert_eq!(
            why("/srv/state/app"),
            format!("is inside /srv/state: {STATE}")
        );
        assert_eq!(why("/srv/other"), "");
        assert_eq!(why("/home/u/.localx/share"), "");
    }

    #[test]
    fn other_homes_are_protected_too() {
        let mut e = env("/tmp/fakehome");
        e.other_homes.push("/home/user".into());
        let d = fixed(&e, &[]);
        assert!(d.refusal(Path::new("/home/user/.ssh")).is_some());
        assert!(d.refusal(Path::new("/home/user")).is_some());
        assert_eq!(d.refusal(Path::new("/home/user/code")), None);
    }

    #[test]
    fn extra_rules_apply() {
        let d = fixed(&env("/home/u"), &[PathBuf::from("/home/u/private")]);
        assert!(d.refusal(Path::new("/home/u/private/x")).is_some());
        assert_eq!(d.refusal(Path::new("/home/u/public")), None);
    }

    #[test]
    fn expand_tilde_forms() {
        let h = Path::new("/home/u");
        assert_eq!(expand("~", h), Ok(PathBuf::from("/home/u")));
        assert_eq!(expand("~/code", h), Ok(PathBuf::from("/home/u/code")));
        assert!(expand("~root/x", h).is_err());
        assert!(expand("code", h).is_err());
        assert!(expand("", h).is_err());
        assert!(expand("/a\0b", h).is_err());
    }

    #[test]
    fn normalize_resolves_dots_lexically() {
        assert_eq!(
            normalize(Path::new("/home/u/code/../.ssh/./x")),
            PathBuf::from("/home/u/.ssh/x")
        );
        assert_eq!(normalize(Path::new("/../..")), PathBuf::from("/"));
    }

    #[test]
    fn guest_rules() {
        assert!(check_guest("/workspace/proj").is_ok());
        assert!(check_guest("/workspace/a/b-c_d.e").is_ok());
        for bad in [
            "/workspace",
            "/workspace/",
            "/etc",
            "/workspace/../root",
            "/workspace/a//b",
            "/workspace/a/",
            "/workspace/./a",
            "/workspace/a:b",
            "/workspace/a,ro",
            "workspace/a",
            "/workspace/a b",
            "/workspace/ä",
        ] {
            assert!(check_guest(bad).is_err(), "{bad:?}");
        }
    }

    /// A real home with `.ssh` and `.local`, removed on drop. Under the workspace's target dir,
    /// not /tmp, whose own rule would answer first for every path in it.
    struct TmpHome(PathBuf);

    impl TmpHome {
        fn new(tag: &str) -> Self {
            let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/tmp")
                .join(format!("sp-ids-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            for d in ["home/.ssh", "home/.local/share", "home/code/x"] {
                std::fs::create_dir_all(root.join(d)).unwrap();
            }
            Self(std::fs::canonicalize(root).unwrap())
        }
        fn home(&self) -> PathBuf {
            self.0.join("home")
        }
        fn id(&self, rel: &str) -> DirId {
            dir_id(&self.0.join(rel)).unwrap()
        }
    }

    impl Drop for TmpHome {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The folder of a binary `config.toml` names is a rule naming the setting, and so is the
    /// folder its link resolves to. Controls: without the setting both folders are free, and so
    /// is a sibling. A binary directly under `/` makes `/` a rule.
    #[test]
    fn the_folder_of_a_configured_binary_is_a_rule() {
        let t = TmpHome::new("bin");
        let home = t.home();
        std::fs::create_dir_all(home.join("tools/crun")).unwrap();
        std::fs::create_dir_all(home.join("build/out")).unwrap();
        std::fs::write(home.join("build/out/crun-1"), "x").unwrap();
        std::os::unix::fs::symlink(home.join("build/out/crun-1"), home.join("tools/crun/crun"))
            .unwrap();
        let mut e = env(home.to_str().unwrap());
        let free = fixed(&e, &[]);
        for p in ["tools/crun", "build/out", "tools", "build/other"] {
            assert_eq!(free.refusal(&home.join(p)), None, "{p}");
        }
        e.configured_binaries = vec![ConfiguredBinary {
            path: home.join("tools/crun/crun"),
            setting: "sandbox.runtime_path",
            held: Vec::new(),
            default: false,
        }];
        let d = fixed(&e, &[]);
        let inside = |p: &str| {
            format!(
                "sandbox.runtime_path: is inside {} (the binary's folder): {BINARY}",
                home.join(p).display()
            )
        };
        assert_eq!(
            d.refusal(&home.join("tools/crun/x")),
            Some(inside("tools/crun"))
        );
        assert_eq!(
            d.refusal(&home.join("build/out")),
            Some(inside("build/out"))
        );
        let contains = d.refusal(&home.join("tools")).unwrap_or_default();
        assert!(
            contains.starts_with("sandbox.runtime_path: contains "),
            "{contains}"
        );
        assert_eq!(d.refusal(&home.join("build/other")), None);
        e.configured_binaries = vec![ConfiguredBinary {
            path: "/podman".into(),
            setting: "sandbox.podman_path",
            held: Vec::new(),
            default: false,
        }];
        let at_root = fixed(&e, &[]).refusal(Path::new("/opt/data"));
        assert!(
            at_root.is_some_and(|w| w.starts_with("sandbox.podman_path: is inside / (the")),
            "/"
        );
        assert_eq!(
            BINARY,
            "Sallyport runs this binary on every launch, so the folder holding it is never mountable"
        );
        // A `..` after a link is resolved as the kernel does: `lnk -> build/out`, so
        // `tools/lnk/../crun2/crun` is the link `build/crun2/crun`, whose folder is the rule
        // (its target's folder, `build/out`, is one already).
        std::fs::create_dir_all(home.join("build/crun2")).unwrap();
        std::os::unix::fs::symlink(home.join("build/out/crun-1"), home.join("build/crun2/crun"))
            .unwrap();
        std::os::unix::fs::symlink(home.join("build/out"), home.join("tools/lnk")).unwrap();
        e.configured_binaries = vec![ConfiguredBinary {
            path: home.join("tools/lnk/../crun2/crun"),
            setting: "sandbox.runtime_path",
            held: Vec::new(),
            default: false,
        }];
        let d = fixed(&e, &[]);
        let w = d.refusal(&home.join("build/crun2")).unwrap_or_default();
        assert!(names_the_setting(&d, &home.join("build/crun2")), "{w}");
    }

    /// #391: the default runtime (the setting unset) is named as the default in its refusal,
    /// and a folder of its chain inside the default data home is named by the data home's own
    /// rule, which comes first. Twin: a configured runtime at the same path is named by its
    /// setting there, its rules coming before the data home's.
    #[test]
    fn the_default_runtime_is_named_as_the_default_after_the_data_home() {
        let t = TmpHome::new("defrt");
        let home = t.home();
        std::fs::create_dir_all(home.join(".local/share/sallyport/bin")).unwrap();
        std::fs::create_dir_all(home.join("work")).unwrap();
        std::fs::create_dir_all(home.join(".local/share/tool")).unwrap();
        std::fs::write(home.join(".local/share/tool/crun-1"), "x").unwrap();
        std::os::unix::fs::symlink(
            home.join(".local/share/tool/crun-1"),
            home.join("work/crun"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            home.join("work/crun"),
            home.join(".local/share/sallyport/bin/crun"),
        )
        .unwrap();
        let mut e = env(home.to_str().unwrap());
        e.configured_binaries = vec![ConfiguredBinary {
            default: true,
            ..binary(home.join(".local/share/sallyport/bin/crun"))
        }];
        let d = fixed(&e, &[]);
        let work = d.refusal(&home.join("work")).unwrap_or_default();
        assert_eq!(
            work,
            format!(
                "the default runtime (sandbox.runtime_path is unset): is inside {} (its \
                 folder): {BINARY}",
                home.join("work").display()
            )
        );
        let data = d
            .refusal(&home.join(".local/share/tool"))
            .unwrap_or_default();
        assert_eq!(
            data,
            format!(
                "is inside {}: {CONFIG}",
                home.join(".local/share").display()
            )
        );
        e.configured_binaries = vec![binary(home.join(".local/share/sallyport/bin/crun"))];
        let d = fixed(&e, &[]);
        assert!(names_the_setting(&d, &home.join("work")));
        assert!(names_the_setting(&d, &home.join(".local/share/tool")));
    }

    /// The runtime setting's binary at `path`, holding nothing.
    fn binary(path: PathBuf) -> ConfiguredBinary {
        ConfiguredBinary {
            path,
            setting: crate::config::RUNTIME_PATH_FIELD,
            held: Vec::new(),
            default: false,
        }
    }

    /// The refusal of `p` is led by the runtime setting and names the binary's folder rule.
    fn names_the_setting(d: &Denylist, p: &Path) -> bool {
        d.refusal(p).is_some_and(|w| {
            w.starts_with("sandbox.runtime_path: ") && w.contains(" (the binary's folder): ")
        })
    }

    /// #280: each hop of a chain of links is a rule, here `a/crun -> b/crun -> c/crun-1` (the
    /// middle one relative), so replacing the middle link is refused too. Twin: without the
    /// setting the three folders and a sibling are free; with it, the sibling still is.
    #[test]
    fn each_hop_of_a_configured_binary_s_link_chain_is_a_rule() {
        let t = TmpHome::new("chain");
        let home = t.home();
        for d in ["a", "b", "c", "d"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::write(home.join("c/crun-1"), "x").unwrap();
        std::os::unix::fs::symlink("../c/crun-1", home.join("b/crun")).unwrap();
        std::os::unix::fs::symlink(home.join("b/crun"), home.join("a/crun")).unwrap();
        let mut e = env(home.to_str().unwrap());
        let free = fixed(&e, &[]);
        for p in ["a", "b", "c", "d"] {
            assert_eq!(free.refusal(&home.join(p)), None, "twin: {p}");
        }
        e.configured_binaries = vec![binary(home.join("a/crun"))];
        let d = fixed(&e, &[]);
        for p in ["a", "b", "c"] {
            assert!(names_the_setting(&d, &home.join(p)), "{p}");
        }
        assert_eq!(d.refusal(&home.join("d")), None);
    }

    /// RT-FS-05: the folders `sallyd` held at start stay rules after the setting's links are
    /// repointed. The setting names `tools/crun/crun`, where `tools/crun` is a link to `real/a`
    /// and `real/a/crun` a link to `build/out/crun-1`, the file `sallyd` runs. Control: before
    /// the repoint, with nothing held, `real/a` and `build/out` are rules. Then `tools/crun` is
    /// repointed to `real/b`, whose `crun` links to `build2/crun-2`: with nothing held, `real/a`
    /// and `build/out` are free (the old rule followed the links at each validation); held, the
    /// running file's folder and the linked parent folder as it was at start are still rules,
    /// beside the folders the setting resolves to now.
    #[test]
    fn the_folders_held_at_start_stay_rules_after_a_repoint() {
        let t = TmpHome::new("held");
        let home = t.home();
        for d in ["tools", "real/a", "real/b", "build/out", "build2"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let running = home.join("build/out/crun-1");
        std::fs::write(&running, "x").unwrap();
        std::fs::write(home.join("build2/crun-2"), "x").unwrap();
        std::os::unix::fs::symlink(&running, home.join("real/a/crun")).unwrap();
        std::os::unix::fs::symlink(home.join("build2/crun-2"), home.join("real/b/crun")).unwrap();
        std::os::unix::fs::symlink(home.join("real/a"), home.join("tools/crun")).unwrap();
        let path = home.join("tools/crun/crun");
        let mut e = env(home.to_str().unwrap());
        e.configured_binaries = vec![binary(path.clone())];
        let before = fixed(&e, &[]);
        for p in ["real/a", "build/out"] {
            assert!(names_the_setting(&before, &home.join(p)), "control: {p}");
        }
        let held = e
            .clone()
            .holding(crate::config::RUNTIME_PATH_FIELD, &running);
        assert_eq!(
            held.configured_binaries
                .first()
                .map(|b| b.held.clone())
                .unwrap_or_default(),
            [home.join("real/a"), home.join("build/out")]
        );
        std::fs::remove_file(home.join("tools/crun")).unwrap();
        std::os::unix::fs::symlink(home.join("real/b"), home.join("tools/crun")).unwrap();
        let unheld = fixed(&e, &[]);
        for p in ["real/a", "build/out"] {
            assert_eq!(unheld.refusal(&home.join(p)), None, "unheld: {p}");
        }
        let d = fixed(&held, &[]);
        for p in ["real/a", "build/out", "real/b", "build2", "tools/crun"] {
            assert!(names_the_setting(&d, &home.join(p)), "held: {p}");
        }
        assert_eq!(d.refusal(&home.join("real/c")), None);
    }

    /// One rule per directory: a link to a file beside it, held at that same folder, makes one
    /// rule. A chain that loops is followed for [`MAX_HOPS`] links, the kernel's limit, and
    /// still makes one rule per folder.
    #[test]
    fn a_configured_binary_makes_one_rule_per_folder_and_a_loop_ends() {
        let t = TmpHome::new("once");
        let home = t.home();
        std::fs::create_dir_all(home.join("x")).unwrap();
        std::fs::create_dir_all(home.join("y")).unwrap();
        std::fs::write(home.join("x/crun-1"), "x").unwrap();
        std::os::unix::fs::symlink("crun-1", home.join("x/crun")).unwrap();
        let mut b = binary(home.join("x/crun"));
        b.held = vec![home.join("x")];
        assert_eq!(binary_rules(&b).len(), 1);
        std::os::unix::fs::symlink(home.join("y/l"), home.join("x/l")).unwrap();
        std::os::unix::fs::symlink(home.join("x/l"), home.join("y/l")).unwrap();
        assert_eq!(chain_folders(&home.join("x/l")).len(), MAX_HOPS + 1);
        assert_eq!(MAX_HOPS, 40);
        assert_eq!(binary_rules(&binary(home.join("x/l"))).len(), 2);
    }

    /// The kind is read only from the root that was identified: another directory's identity
    /// refuses `mount-changed`. A link put in the root's place is never followed, even to the
    /// identified directory.
    #[test]
    fn the_kind_is_read_from_the_identified_root_only() {
        let t = TmpHome::new("kind");
        let here = t.0.join("home/code/x");
        let table = Path::new(MOUNT_TABLE);
        let own = [own_type(&here)];
        for (refused, want) in [(&[][..], None), (&own[..], Some(own[0]))] {
            assert_eq!(
                root_kind(&here, t.id("home/code/x"), refused, table),
                Ok(want)
            );
            let e = root_kind(&here, t.id("home/.ssh"), refused, table).unwrap_err();
            assert_eq!(e.0, Code::MountChanged);
            let e = root_kind(&t.0.join("home/absent"), t.id("home/.ssh"), refused, table);
            assert_eq!(e.unwrap_err().0, Code::NotFound);
            let link = t.0.join("home/code/lnk");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&here, &link).unwrap();
            let e = root_kind(&link, t.id("home/code/x"), refused, table).unwrap_err();
            assert_eq!(e.0, Code::NotFound);
        }
    }

    /// The kind is read through an `O_PATH` handle: a search-only root needs no read permission,
    /// and its type is still read from the mount table.
    #[test]
    fn the_kind_of_a_search_only_root_is_read() {
        use std::os::unix::fs::PermissionsExt;
        let t = TmpHome::new("kindperm");
        let here = t.0.join("home/code/x");
        let id = t.id("home/code/x");
        let own = own_type(&here);
        std::fs::set_permissions(&here, std::fs::Permissions::from_mode(0o100)).unwrap();
        let none = root_kind(&here, id, &[], Path::new(MOUNT_TABLE));
        let kind = root_kind(&here, id, &[own], Path::new(MOUNT_TABLE));
        std::fs::set_permissions(&here, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(none, Ok(None), "search-only root");
        assert_eq!(kind, Ok(Some(own)), "search-only root");
    }

    /// The type part of the filesystem `path` is on, as `findmnt` gives it (not the parser
    /// under test), as a kind.
    fn own_type(path: &Path) -> FsKind {
        let o = std::process::Command::new("findmnt")
            .args(["-n", "-o", "FSTYPE", "-T"])
            .arg(path)
            .output()
            .unwrap();
        assert!(o.status.success(), "findmnt: {o:?}");
        let ty = String::from_utf8(o.stdout).unwrap();
        let part = ty.trim().split('.').next().unwrap().to_owned();
        assert!(!part.is_empty(), "{ty:?}");
        FsKind {
            name: Box::leak(part.into_boxed_str()),
        }
    }

    /// RT-FS-11: the root's own type, listed, is the kind it lies on; a list without it gives
    /// none, and a list holding it among others gives it.
    #[test]
    fn the_listed_type_of_the_root_is_its_kind() {
        let t = TmpHome::new("kindlist");
        let here = t.0.join("home/code/x");
        let id = t.id("home/code/x");
        let own = own_type(&here);
        let other = FsKind {
            name: "no-such-type",
        };
        let table = Path::new(MOUNT_TABLE);
        assert_eq!(root_kind(&here, id, &[other], table), Ok(None));
        assert_eq!(root_kind(&here, id, &[other, own], table), Ok(Some(own)));
        assert_eq!(root_kind(&here, id, &[own, other], table), Ok(Some(own)));
    }

    /// RT-FS-11: the type is the root's own mount's, not the mount above it: `/proc` is a mount
    /// point of type proc on a parent of another type, and is found by its own type only.
    #[test]
    fn the_type_is_the_root_s_own_mount_s() {
        use std::os::unix::fs::MetadataExt;
        let root = Path::new("/proc");
        let meta = std::fs::symlink_metadata(root).unwrap();
        let id = DirId {
            dev: meta.dev(),
            ino: meta.ino(),
        };
        let parent = own_type(Path::new("/"));
        assert_ne!(parent.name, "proc", "the test needs / on another type");
        let proc_kind = FsKind { name: "proc" };
        let table = Path::new(MOUNT_TABLE);
        assert_eq!(
            root_kind(root, id, &[proc_kind], table),
            Ok(Some(proc_kind))
        );
        assert_eq!(root_kind(root, id, &[parent], table), Ok(None));
    }

    /// RT-FS-11: the table is read only when a kind is listed: a missing table with nothing
    /// listed accepts the root, and with a kind listed refuses it, naming the cause.
    #[test]
    fn the_table_is_read_only_when_a_kind_is_listed() {
        let t = TmpHome::new("kindtable");
        let here = t.0.join("home/code/x");
        let id = t.id("home/code/x");
        let absent = t.0.join("no-table");
        assert_eq!(root_kind(&here, id, &[], &absent), Ok(None));
        let e = root_kind(&here, id, &[own_type(&here)], &absent).unwrap_err();
        assert_eq!(e.0, Code::NotFound);
        assert!(
            e.1.starts_with("cannot be inspected: the mount table is unreadable"),
            "{}",
            e.1
        );
        // A table with no line for the root's mount refuses too.
        std::fs::write(&absent, "1 0 0:1 / / rw - ext4 none rw\n").unwrap();
        let e = root_kind(&here, id, &[own_type(&here)], &absent).unwrap_err();
        assert_eq!(e.0, Code::NotFound);
        assert!(e.1.ends_with("has no entry for the mount"), "{}", e.1);
    }

    #[test]
    fn the_mount_table_is_this_process_s() {
        assert_eq!(MOUNT_TABLE, "/proc/self/mountinfo");
    }

    /// The mount id counts only when `statx` says it gave one.
    #[test]
    fn the_mount_id_counts_only_with_its_mask_bit() {
        use rustix::fs::StatxFlags;
        let bit = StatxFlags::MNT_ID.bits();
        assert_eq!(mount_id(bit, 7), Some(7));
        assert_eq!(mount_id(bit | StatxFlags::INO.bits(), 7), Some(7));
        assert_eq!(mount_id(0, 7), None);
        assert_eq!(mount_id(StatxFlags::BASIC_STATS.bits(), 7), None);
    }

    /// A table of exactly the cap is read whole; one byte more is refused, never cut.
    #[test]
    fn the_mount_table_is_read_up_to_the_cap() {
        let t = TmpHome::new("kindcap");
        let file = t.0.join("table");
        let cap = mountinfo::MAX_MOUNT_TABLE;
        std::fs::write(&file, vec![b'\n'; cap]).unwrap();
        assert_eq!(read_mount_table(&file).map(|b| b.len()), Ok(cap));
        std::fs::write(&file, vec![b'\n'; cap + 1]).unwrap();
        let e = read_mount_table(&file).unwrap_err();
        assert_eq!(e, "the mount table is larger than 1048576 bytes");
    }

    /// RT-FS-14: a root with the identity of a protected folder (a bind alias of it) is refused.
    #[test]
    fn the_identity_of_a_protected_folder_is_refused() {
        let t = TmpHome::new("same");
        let d = deny(&env(t.home().to_str().unwrap()), &[]);
        let why = d.refusal_by_id(t.id("home/.ssh")).unwrap();
        assert!(
            why.contains("same directory as") && why.contains(".ssh"),
            "{why}"
        );
        let why = d.refusal_by_id(t.id("home")).unwrap();
        assert!(why.contains("the home directory root"), "{why}");
        // The default data home is a rule of its own.
        let why = d.refusal_by_id(t.id("home/.local/share")).unwrap();
        assert!(
            why.contains("same directory as") && why.ends_with(CONFIG),
            "{why}"
        );
    }

    /// RT-FS-14: a root with the identity of an ancestor of a subtree rule (an alias of `~`'s
    /// parent, or of `~/.local`) is refused: it contains the protected folder.
    #[test]
    fn the_identity_of_an_ancestor_of_a_protected_folder_is_refused() {
        let t = TmpHome::new("anc");
        let d = deny(&env(t.home().to_str().unwrap()), &[]);
        for rel in ["home/.local", ""] {
            let why = d.refusal_by_id(t.id(rel)).unwrap();
            assert!(why.contains("which contains"), "{rel}: {why}");
        }
    }

    /// Ordinary directories, inside or beside the home, keep their identities free.
    #[test]
    fn other_identities_are_allowed() {
        let t = TmpHome::new("ok");
        let d = deny(&env(t.home().to_str().unwrap()), &[]);
        for rel in ["home/code", "home/code/x"] {
            assert_eq!(d.refusal_by_id(t.id(rel)), None, "{rel}");
        }
    }

    /// MANIFEST_SPEC §2: a rule is matched in its realpath form as well as its lexical one. With
    /// `~/.ssh -> ~/dotfiles/ssh`, the link's target, anything inside it and its parent are
    /// refused by path (#33: `rule` keeps the canonical form exactly when it differs).
    #[test]
    fn a_symlinked_rule_is_also_matched_at_its_target() {
        let t = TmpHome::new("link");
        let home = t.home();
        std::fs::remove_dir(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join("dotfiles/ssh/keys")).unwrap();
        std::os::unix::fs::symlink(home.join("dotfiles/ssh"), home.join(".ssh")).unwrap();
        let d = deny(&env(home.to_str().unwrap()), &[]);
        let ssh = home.join(".ssh").display().to_string();
        for (rel, how) in [
            ("dotfiles/ssh", "is inside"),
            ("dotfiles/ssh/keys", "is inside"),
            ("dotfiles", "contains"),
        ] {
            let why = d.refusal(&home.join(rel)).unwrap_or_default();
            assert!(why.starts_with(&format!("{how} {ssh}")), "{rel}: {why:?}");
        }
        // RT-FS-14 half: the target's parent is an ancestor by identity too, so an alias of
        // `~/dotfiles` "contains" the protected folder.
        let why = d.refusal_by_id(t.id("home/dotfiles")).unwrap_or_default();
        assert!(
            why.contains("which contains") && why.contains(&ssh),
            "{why:?}"
        );
        // No over-match: a sibling is allowed.
        assert_eq!(d.refusal(&home.join("code/x")), None);
    }

    /// Makes `link -> target` under `home` (both relative to it), creating the link's folder.
    fn link(home: &Path, link: &str, target: &str) -> PathBuf {
        let l = home.join(link);
        std::fs::create_dir_all(l.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(home.join(target), &l).unwrap();
        l
    }

    /// The refusal of `rel` under `home`, or "".
    fn why(d: &Denylist, home: &Path, rel: &str) -> String {
        d.refusal(&home.join(rel)).unwrap_or_default()
    }

    /// A link rule carries the reason of the folder holding it (here CONFIG, and the dotfile
    /// reason for a home dotfile); of a home's own entries only dot names are followed, so a
    /// non-dot home link is not.
    #[test]
    fn link_rules_carry_their_folders_reason_and_dotfiles_only() {
        let t = TmpHome::new("reasons");
        let home = t.home();
        let gh = link(&home, ".config/gh", "dotfiles/gh");
        let rc = link(&home, ".bashrc", "dotfiles2/bashrc");
        link(&home, "work", "data/work");
        std::fs::create_dir_all(home.join("data/work")).unwrap();
        let d = deny(&env(home.to_str().unwrap()), &[]);
        let w = why(&d, &home, "dotfiles");
        assert!(
            w.contains(&gh.display().to_string()) && w.ends_with(CONFIG),
            "{w}"
        );
        let w = why(&d, &home, "dotfiles2");
        assert!(
            w.contains(&rc.display().to_string()) && w.ends_with(DOTFILES),
            "{w}"
        );
        assert_eq!(d.refusal(&home.join("data/work")), None);
        assert_eq!(d.refusal(&home.join("data")), None);
    }

    /// Every other holding folder passes its own reason on: a credential folder, a cache,
    /// Sallyport's state, the XDG config and data folders (outside the home, so only their
    /// scan finds these links) and an environment folder.
    #[test]
    fn link_rules_carry_each_holding_folders_reason() {
        let t = TmpHome::new("classes");
        let home = t.home();
        let conf = t.0.join("xdgconf");
        let data = t.0.join("xdgdata");
        let state = t.0.join("xdgstate");
        let cargo = t.0.join("cargo");
        for dir in [&conf, &data, &state, &cargo] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let ext = |dir: &Path, name: &str, target: &str| {
            let l = dir.join(name);
            std::os::unix::fs::symlink(home.join(target), &l).unwrap();
            l
        };
        let cases = [
            (link(&home, ".ssh/k", "credt/k"), "credt", CREDENTIALS),
            (link(&home, ".cache/c", "cachet/c"), "cachet", CACHE),
            (
                link(&home, ".local/share/sallyport/s", "statet/s"),
                "statet",
                SALLYPORT,
            ),
            (ext(&conf, "app", "conft/app"), "conft", CONFIG),
            (ext(&data, "app", "datat/app"), "datat", CONFIG),
            (ext(&state, "app", "xstatet/app"), "xstatet", STATE),
            (ext(&cargo, "c", "envt/c"), "envt", ENV_DIR),
            // Directly in the default data and state homes (no folder of the list holds them).
            (
                link(&home, ".local/share/app", "dsharet/app"),
                "dsharet",
                CONFIG,
            ),
            (
                link(&home, ".local/state/app", "dstatet/app"),
                "dstatet",
                STATE,
            ),
        ];
        let mut e = env(home.to_str().unwrap());
        e.xdg_config_home = Some(conf.clone());
        e.xdg_data_home = Some(data.clone());
        e.xdg_state_home = Some(state.clone());
        e.env_dirs = vec![env_dir(&cargo, "CARGO_HOME")];
        let d = deny(&e, &[]);
        for (l, target, reason) in &cases {
            let w = why(&d, &home, target);
            assert!(
                w.contains(&format!("which {} points to", l.display())) && w.ends_with(reason),
                "{target}: {w}"
            );
        }
        // Control: without the XDG and environment folders their links are not found.
        let d = deny(&env(home.to_str().unwrap()), &[]);
        for target in ["conft", "datat", "xstatet", "envt"] {
            assert_eq!(d.refusal(&home.join(target)), None, "{target}");
        }
        // Control: the same link in a folder no rule names is not read.
        link(&home, ".localx/share/app", "unreadt/app");
        assert_eq!(deny(&e, &[]).refusal(&home.join("unreadt")), None);
    }

    /// Each scan-only subfolder is read as a root of its own, under every form of its base (the
    /// home's, another home's, the exported one): a link in it (one level deeper than its
    /// base's scan reaches) makes its target a rule, naming the link, with the config reason.
    /// Control: the same link at the same depth in a sibling no entry names leaves its target
    /// free.
    #[test]
    fn the_scan_only_subfolders_are_read_for_links() {
        let t = TmpHome::new("deep");
        let home = t.home();
        let other = t.0.join("other");
        let (data, conf) = (t.0.join("xdgdata"), t.0.join("xdgconf"));
        let mut e = env(home.to_str().unwrap());
        e.other_homes = vec![other.clone()];
        e.xdg_data_home = Some(data.clone());
        e.xdg_config_home = Some(conf.clone());
        // The entries, written out: a typo or a base mixed up in one fails here.
        assert_eq!(
            SCAN_ONLY,
            &[
                (XdgBase::Data, "systemd/user"),
                (XdgBase::Data, "dbus-1/services"),
                (XdgBase::Data, "bash-completion/completions"),
                (XdgBase::Config, "systemd/user"),
            ]
        );
        let put = |l: &Path, target: &str| {
            std::fs::create_dir_all(l.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(home.join(target), l).unwrap();
        };
        let cases = [
            (home.join(".local/share"), "dbus-1/services"),
            (home.join(".local/share"), "systemd/user"),
            (home.join(".local/share"), "bash-completion/completions"),
            (home.join(".config"), "systemd/user"),
            (other.join(".local/share"), "dbus-1/services"),
            (other.join(".config"), "systemd/user"),
            (data.clone(), "bash-completion/completions"),
            (conf.clone(), "systemd/user"),
        ];
        for (i, (base, sub)) in cases.iter().enumerate() {
            let l = base.join(sub).join("x");
            put(&l, &format!("t{i}/x"));
            let w = why(&deny(&e, &[]), &home, &format!("t{i}"));
            assert!(
                w.contains(&format!("which {} points to", l.display())) && w.ends_with(CONFIG),
                "{}: {w}",
                l.display()
            );
            let parent = Path::new(sub).parent().unwrap_or(Path::new(""));
            put(&base.join(parent).join("other/x"), &format!("o{i}/x"));
            assert_eq!(why(&deny(&e, &[]), &home, &format!("o{i}")), "", "{sub}");
        }
    }

    /// Link rules come after every other rule, so a path both refuse keeps the built-in's
    /// message. A link whose target is inside a rule adds no rule.
    #[test]
    fn built_in_messages_win_and_covered_links_add_nothing() {
        let t = TmpHome::new("order");
        let home = t.home();
        let before = deny(&env(home.to_str().unwrap()), &[]).rules.len();
        link(&home, ".local/bin/k", ".ssh/key");
        assert_eq!(deny(&env(home.to_str().unwrap()), &[]).rules.len(), before);
        // A target inside the default data home is covered by its rule too.
        link(&home, ".local/bin/s", ".local/share/foo/x");
        assert_eq!(deny(&env(home.to_str().unwrap()), &[]).rules.len(), before);
        link(&home, ".local/bin/x", "foo/x");
        let d = deny(&env(home.to_str().unwrap()), &[]);
        assert_eq!(d.rules.len(), before + 1);
        let w = why(&d, &home, ".local");
        assert!(
            w.starts_with("contains ") && w.ends_with(CREDENTIALS),
            "{w}"
        );
        let w = why(&d, &home, "foo");
        assert!(w.contains(".local/bin/x") && w.ends_with(EXECUTED), "{w}");
    }

    /// The rule is made from the lexical target, and `rule` adds the canonical one: with a
    /// two-hop chain both the first hop's folder and the final target's are refused.
    #[test]
    fn a_two_hop_link_protects_both_hops() {
        let t = TmpHome::new("hops");
        let home = t.home();
        std::fs::create_dir_all(home.join("final")).unwrap();
        std::fs::write(home.join("final/rc"), "").unwrap();
        link(&home, "hop/rc", "final/rc");
        let l = link(&home, ".local/bin/rc", "hop/rc");
        let d = deny(&env(home.to_str().unwrap()), &[]);
        for rel in ["hop", "final"] {
            let w = why(&d, &home, rel);
            assert!(w.contains(&l.display().to_string()), "{rel}: {w}");
        }
    }

    /// A relative link in a protected folder that is itself a link (a stow-folded
    /// `~/.local/bin -> ~/dotfiles/bin` holding `t -> ../tools/t`) protects where the kernel
    /// resolves it, `~/dotfiles/tools/t`, not `~/.local/tools/t`.
    #[test]
    fn a_relative_link_in_a_linked_folder_protects_the_real_target() {
        let t = TmpHome::new("folded");
        let home = t.home();
        std::fs::create_dir_all(home.join("dotfiles/bin")).unwrap();
        std::fs::create_dir_all(home.join("dotfiles/tools")).unwrap();
        std::os::unix::fs::symlink("../tools/t", home.join("dotfiles/bin/t")).unwrap();
        link(&home, ".local/bin", "dotfiles/bin");
        let d = deny(&env(home.to_str().unwrap()), &[]);
        let w = why(&d, &home, "dotfiles/tools");
        assert!(w.contains(".local/bin/t points to"), "{w}");
    }

    /// Two links whose targets normalize alike but resolve apart (`s/../x` through a linked `s`,
    /// and a plain `x`) each make a rule, in either order.
    #[test]
    fn targets_that_resolve_apart_are_not_merged() {
        let t = TmpHome::new("apart");
        let home = t.home();
        let r = home.join(".local/bin");
        std::fs::create_dir_all(&r).unwrap();
        std::fs::create_dir_all(home.join("data/q")).unwrap();
        std::fs::write(home.join("data/x"), "").unwrap();
        std::os::unix::fs::symlink(home.join("data/q"), r.join("s")).unwrap();
        let via = Link {
            link: r.join("a"),
            target: r.join("s/../x"),
            reason: EXECUTED,
        };
        let plain = Link {
            link: r.join("b"),
            target: r.join("x"),
            reason: EXECUTED,
        };
        for order in [[via.clone(), plain.clone()], [plain, via]] {
            let mut d = Denylist::without_links(&env(home.to_str().unwrap()), &[]);
            d.add_links(order.to_vec());
            // `s/../x` resolves to `~/data/x`: its folder `~/data` contains it.
            let w = why(&d, &home, "data");
            assert!(
                w.contains("contains") && w.contains(".local/bin/a points to"),
                "{w}"
            );
        }
    }

    /// Two links to one target make one rule.
    #[test]
    fn a_target_named_by_two_links_is_one_rule() {
        let t = TmpHome::new("twice");
        let home = t.home();
        let before = deny(&env(home.to_str().unwrap()), &[]).rules.len();
        link(&home, ".local/bin/a", "tools/x");
        link(&home, ".local/bin/b", "tools/x");
        assert_eq!(
            deny(&env(home.to_str().unwrap()), &[]).rules.len(),
            before + 1
        );
    }

    /// A dangling link protects its lexical target, which may appear later.
    #[test]
    fn a_dangling_link_protects_its_lexical_target() {
        let t = TmpHome::new("dangle");
        let home = t.home();
        let l = link(&home, ".local/bin/gone", "later/bin/gone");
        let d = deny(&env(home.to_str().unwrap()), &[]);
        assert!(why(&d, &home, "later").contains(&l.display().to_string()));
    }

    fn env_dir(path: &Path, var: &'static str) -> EnvDir {
        EnvDir {
            path: path.to_owned(),
            var,
        }
    }

    /// An environment folder is a rule naming its variable, and its links are read
    /// wherever it lies; a `$PATH` entry's links are read only under a home.
    #[test]
    fn env_folders_are_rules_and_their_links_are_read() {
        let t = TmpHome::new("envdirs");
        let home = t.home();
        let cargo = t.0.join("elsewhere/cargo");
        let sys_bin = t.0.join("sysbin");
        std::fs::create_dir_all(&cargo).unwrap();
        std::fs::create_dir_all(&sys_bin).unwrap();
        let venv = home.join("proj/.venv/bin");
        link(&home, "proj/.venv/bin/py", "pydist/py");
        std::os::unix::fs::symlink(home.join("cargolink/c"), cargo.join("c")).unwrap();
        std::os::unix::fs::symlink(home.join("syslink/s"), sys_bin.join("s")).unwrap();
        let mut e = env(home.to_str().unwrap());
        e.env_dirs = vec![
            env_dir(&cargo, "CARGO_HOME"),
            env_dir(&venv, "PATH"),
            env_dir(&sys_bin, "PATH"),
        ];
        let d = deny(&e, &[]);
        let w = d.refusal(&cargo.join("x")).unwrap_or_default();
        assert!(
            w.contains("(from $CARGO_HOME)") && w.ends_with(ENV_DIR),
            "{w}"
        );
        assert!(why(&d, &home, "proj").contains("(from $PATH)"));
        let w = why(&d, &home, "cargolink");
        assert!(w.contains(&cargo.join("c").display().to_string()), "{w}");
        assert!(why(&d, &home, "pydist").contains(".venv/bin/py"));
        assert_eq!(d.refusal(&home.join("syslink")), None);
    }

    /// An environment folder that is a home is kept as a rule: every mount under it is
    /// refused, and the message names the variable.
    #[test]
    fn an_env_folder_that_is_the_home_refuses_under_it() {
        let mut e = env("/home/u");
        e.env_dirs = vec![env_dir(Path::new("/home/u"), "CARGO_HOME")];
        let d = fixed(&e, &[]);
        let w = d.refusal(Path::new("/home/u/code/x")).unwrap_or_default();
        assert!(w.contains("/home/u (from $CARGO_HOME)"), "{w}");
        // The same for an exported `ZDOTDIR=$HOME`, though it names zsh's default place.
        e.env_dirs = vec![env_dir(Path::new("/home/u"), "ZDOTDIR")];
        let w = fixed(&e, &[])
            .refusal(Path::new("/home/u/code/x"))
            .unwrap_or_default();
        assert!(w.contains("/home/u (from $ZDOTDIR)"), "{w}");
    }

    /// The first 256 `$PATH` entries are rules; one more leaves the list incomplete,
    /// naming `$PATH`, with those 256 still rules.
    #[test]
    fn path_entries_past_the_bound_leave_the_list_incomplete() {
        // A home that does not exist, so the scan reads nothing of the test host's.
        let entry = |n: usize| PathBuf::from(format!("/opt/p{n}"));
        let mut e = env("/sp-absent-root/home/u");
        e.env_dirs = (1..=MAX_PATH_DIRS)
            .map(|n| env_dir(&entry(n), "PATH"))
            .collect();
        let d = deny(&e, &[]);
        assert!(d.refusal(&entry(MAX_PATH_DIRS)).is_some());
        e.env_dirs.push(env_dir(&entry(MAX_PATH_DIRS + 1), "PATH"));
        e.env_dirs
            .push(env_dir(Path::new("/opt/cargo"), "CARGO_HOME"));
        let (d, why) = Denylist::for_env(&e, &[]);
        let why = why.unwrap_or_default();
        assert!(why.contains("$PATH names more than 256 folders"), "{why}");
        assert!(d.refusal(&entry(MAX_PATH_DIRS)).is_some());
        assert_eq!(d.refusal(&entry(MAX_PATH_DIRS + 1)), None);
        assert!(d.refusal(Path::new("/opt/cargo")).is_some());
        // Without links (no mounts) the first 256 are still rules; nothing is reported, as
        // `without_links` returns no reason.
        let d = Denylist::without_links(&e, &[]);
        assert!(d.refusal(&entry(MAX_PATH_DIRS)).is_some());
        assert_eq!(d.refusal(&entry(MAX_PATH_DIRS + 1)), None);
    }

    /// A search-only folder in a protected folder leaves the list incomplete, naming it.
    #[test]
    fn an_enterable_unlistable_folder_leaves_the_list_incomplete() {
        use std::os::unix::fs::PermissionsExt;
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                let open = std::fs::Permissions::from_mode(0o755);
                let _ = std::fs::set_permissions(&self.0, open);
            }
        }
        let t = TmpHome::new("unlistable");
        let home = t.home();
        let sub = home.join(".cargo/sub");
        std::fs::create_dir_all(&sub).unwrap();
        let _restore = Restore(sub.clone());
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o311)).unwrap();
        assert!(std::fs::read_dir(&sub).is_err(), "control: unlistable here");
        let (_, why) = Denylist::for_env(&env(home.to_str().unwrap()), &[]);
        assert_eq!(
            why,
            Some(format!(
                "the denylist could not be completed: {:?} could not be read for links out of \
                 protected folders: it can be entered but not listed",
                sub.display().to_string()
            ))
        );
    }

    /// The first 32 `$GOPATH` folders are rules; one more leaves the list incomplete naming
    /// `$GOPATH`, while a variable listed after it is still a rule. With both list variables
    /// over their bounds one sentence names both.
    #[test]
    fn gopath_folders_past_the_bound_leave_the_list_incomplete() {
        // Under a root that does not exist: `$GOPATH` folders are read wherever they lie.
        let entry = |n: usize| PathBuf::from(format!("/sp-absent-root/g{n}"));
        let mut e = env("/sp-absent-root/home/u");
        e.env_dirs = (1..=MAX_GOPATH_DIRS)
            .map(|n| env_dir(&entry(n), "GOPATH"))
            .collect();
        let d = deny(&e, &[]);
        assert!(d.refusal(&entry(MAX_GOPATH_DIRS)).is_some());
        e.env_dirs
            .push(env_dir(&entry(MAX_GOPATH_DIRS + 1), "GOPATH"));
        e.env_dirs.push(env_dir(Path::new("/opt/p1"), "PATH"));
        let (d, why) = Denylist::for_env(&e, &[]);
        assert_eq!(
            why.as_deref(),
            Some("the denylist could not be completed: $GOPATH names more than 32 folders")
        );
        assert!(d.refusal(&entry(MAX_GOPATH_DIRS)).is_some());
        assert_eq!(d.refusal(&entry(MAX_GOPATH_DIRS + 1)), None);
        assert!(d.refusal(Path::new("/opt/p1")).is_some());
        e.env_dirs.extend(
            (2..=MAX_PATH_DIRS + 1).map(|n| env_dir(&PathBuf::from(format!("/opt/p{n}")), "PATH")),
        );
        let (_, why) = Denylist::for_env(&e, &[]);
        assert_eq!(
            why.as_deref(),
            Some(
                "the denylist could not be completed: $PATH names more than 256 folders; \
                 $GOPATH names more than 32 folders"
            )
        );
    }

    /// The scan's budget, through the named constructor: exactly enough entries completes
    /// the list, one fewer names the folder being read and the budget; links found before
    /// that are kept. The bounds are pinned.
    #[test]
    fn the_scan_budget_names_the_folder() {
        assert_eq!(
            (links::BUDGET, links::DEPTH, MAX_PATH_DIRS, MAX_GOPATH_DIRS),
            (65_536, 2, 256, 32)
        );
        let t = TmpHome::new("budget");
        let home = t.home();
        let l = link(&home, ".cargo/a", "kept/a");
        for n in 0..3 {
            std::fs::write(home.join(format!(".cargo/f{n}")), "").unwrap();
        }
        // Entries read: .ssh 0, .cargo 4 (a, f0..f2), the other listed folders are absent,
        // then the home's own 4 (.ssh, .local, code, .cargo): 8.
        let e = env(home.to_str().unwrap());
        let (_, msg) = Denylist::with_budget(&e, &[], 8);
        assert_eq!(msg, None);
        let (d, msg) = Denylist::with_budget(&e, &[], 7);
        let msg = msg.unwrap_or_default();
        assert!(
            msg.contains(&format!("reading {:?}", home.display().to_string()))
                && msg.contains("budget of 7 entries"),
            "{msg}"
        );
        assert!(
            msg.starts_with("the denylist could not be completed: "),
            "{msg}"
        );
        assert!(why(&d, &home, "kept").contains(&l.display().to_string()));
    }

    /// A link inside a protected folder protects its target. `~/.local/bin/t ->
    /// ~/dotfiles/bin/t` (the target outside every listed rule): mounting `~/dotfiles` would let
    /// the sandbox rewrite what the host runs, so it is refused, and the refusal names the link.
    #[test]
    fn a_link_in_a_protected_folder_protects_its_target() {
        let t = TmpHome::new("dl");
        let home = t.home();
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::fs::create_dir_all(home.join("dotfiles/bin")).unwrap();
        std::fs::write(home.join("dotfiles/bin/t"), "").unwrap();
        let link = home.join(".local/bin/t");
        std::os::unix::fs::symlink(home.join("dotfiles/bin/t"), &link).unwrap();
        let d = deny(&env(home.to_str().unwrap()), &[]);
        for rel in ["dotfiles", "dotfiles/bin"] {
            let why = d.refusal(&home.join(rel)).unwrap_or_default();
            assert!(
                why.starts_with("contains ") && why.contains(&link.display().to_string()),
                "{rel}: {why:?}"
            );
        }
    }

    #[test]
    fn overlap_is_component_wise() {
        assert!(overlaps(Path::new("/a/b"), Path::new("/a")));
        assert!(overlaps(Path::new("/a"), Path::new("/a")));
        assert!(!overlaps(Path::new("/a/bc"), Path::new("/a/b")));
    }

    fn id_of(p: &Path) -> DirId {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(p).unwrap();
        DirId {
            dev: m.dev(),
            ino: m.ino(),
        }
    }

    /// The chain starts at the folder itself, goes on with its parent, and ends at `/`.
    #[test]
    fn an_identity_chain_climbs_from_the_folder_to_the_root() {
        let base = std::env::temp_dir().join(format!("sp-core-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("a/b");
        std::fs::create_dir_all(&dir).unwrap();
        let chain = identity_chain(&dir);
        let want = [id_of(&dir), id_of(&base.join("a")), id_of(&base)];
        std::fs::remove_dir_all(&base).unwrap();
        let chain = chain.unwrap();
        assert_eq!(chain.get(..3), Some(&want[..]), "{chain:?}");
        assert_eq!(chain.last(), Some(&id_of(Path::new("/"))));
        assert_eq!(
            chain
                .iter()
                .filter(|i| **i == id_of(Path::new("/")))
                .count(),
            1,
            "the root once: {chain:?}"
        );
    }

    const fn n(ino: u64) -> DirId {
        DirId { dev: 1, ino }
    }

    const R: DirId = n(1);

    /// Runs `climb` from the first identity of `seq` over the rest, returning the chain and how
    /// many steps it asked for.
    fn climbed(seq: &[DirId]) -> (std::io::Result<Vec<DirId>>, usize) {
        let mut rest = seq.iter().skip(1).copied();
        let mut asked = 0;
        let got = climb(*seq.first().unwrap(), R, || {
            asked += 1;
            rest.next()
                .ok_or_else(|| std::io::Error::other("test sequence ended"))
        });
        (got, asked)
    }

    #[test]
    fn a_climb_ends_at_the_root_read_twice() {
        let (d, b, a, p, m) = (n(4), n(5), n(6), n(7), n(8));
        let cases: [(&[DirId], &[DirId]); 4] = [
            // An ordinary folder.
            (&[d, R, R], &[d, R]),
            // A folder bound on its own child reads its identity twice before its parent.
            (&[b, b, a, R, R], &[b, b, a, R]),
            // Under a bind of `/` at a child of `m`, the root's identity mid-chain does not end it.
            (&[p, R, m, R, R], &[p, R, m, R]),
            // `/` itself.
            (&[R, R], &[R]),
        ];
        for (seq, want) in cases {
            let (got, asked) = climbed(seq);
            assert_eq!(got.unwrap(), want, "{seq:?}");
            assert_eq!(asked, seq.len() - 1, "{seq:?}");
        }
    }

    #[test]
    fn a_climb_that_never_reaches_the_root_fails_at_the_bound() {
        let mut asked = 0;
        let got = climb(n(9), R, || {
            asked += 1;
            Ok(n(9))
        });
        assert!(got.is_err(), "{got:?}");
        assert_eq!(asked, MAX_ANCESTORS);
    }

    #[test]
    fn a_failed_step_fails_the_climb() {
        let (got, asked) = climbed(&[n(4), n(5)]);
        assert!(got.is_err(), "{got:?}");
        assert_eq!(asked, 2);
    }

    /// The walk opens with `O_PATH` (no read permission needed) and never through a symlink.
    #[test]
    fn an_identity_chain_needs_no_read_permission_and_refuses_a_symlinked_root() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("sp-core-chain-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("d");
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&dir, base.join("link")).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o100)).unwrap();
        let chain = identity_chain(&dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = identity_chain(&base.join("link"));
        std::fs::remove_dir_all(&base).unwrap();
        assert!(chain.is_ok(), "search-only dir: {chain:?}");
        assert!(link.is_err(), "symlinked root: {link:?}");
    }
}
