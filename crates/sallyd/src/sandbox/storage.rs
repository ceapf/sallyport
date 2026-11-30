//! RT-SUP-06: hermetic podman's storage roots. `sallyd` reads, once at start, the graph root
//! and the run root its podman reports ([`READ_ARGS`], [`parse`]). Both join the daemon's mount
//! denylist, and every launch is refused (`storage-root`) unless each lies strictly inside the
//! directory podman is given for it: the graph root inside its `XDG_DATA_HOME`, the run root
//! inside its `XDG_RUNTIME_DIR`. The caller reads; [`place`] resolves and judges (blocking),
//! and the decisions it makes are pure functions here.

use std::path::{Path, PathBuf};

use sally_core::manifest::HostEnv;

use crate::sandbox::oci::facts::is_clean;

/// The read's arguments: a debug-level listing that matches nothing, so podman starts its
/// runtime, names both roots on stderr and prints nothing on stdout. RT-NET-11 traces this read
/// with the rest of `sallyd`'s start.
pub const READ_ARGS: [&str; 6] = ["--log-level=debug", "ps", "-a", "-q", "--filter", "id=none"];

/// The bound on each path the read accepts, in bytes (`PATH_MAX`, which counts the NUL, so a
/// real path is shorter).
const PATH_MAX: usize = 4096;

/// The most stderr the read accepts. A longer one is refused, never cut.
pub const MAX_DEBUG: usize = 64 * 1024;

/// The messages that name the roots. Podman wording them otherwise stops startup: no root is
/// found, none is guessed.
const GRAPH_MSG: &str = "Using graph root ";
const RUN_MSG: &str = "Using run root ";
/// A root line is exactly `time="<T>" level=debug msg="<message><path>"`.
const TIME: &str = "time=\"";
const LEVEL_MSG: &str = " level=debug msg=\"";

/// The two roots, as podman printed them (clean absolute paths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageRoots {
    /// Where podman keeps images, layers and each container's static directory.
    pub graph: String,
    /// Where podman keeps each container's run directory.
    pub run: String,
}

/// Why the read's output does not name two storage roots.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// The listing printed something: it was meant to match nothing.
    #[error("the listing printed output")]
    Stdout,
    /// More than [`MAX_DEBUG`] bytes of stderr.
    #[error("over {MAX_DEBUG} bytes")]
    TooLong,
    /// Stderr is not UTF-8.
    #[error("not UTF-8")]
    NotUtf8,
    /// A line naming the root is not exactly a root line.
    #[error("a line naming the {0} root is not in the expected form")]
    Form(&'static str),
    /// A root is not a clean absolute path of at most `PATH_MAX` bytes (or holds a quote or a
    /// backslash: an escaped value is refused, never unescaped).
    #[error("the {0} root is not a clean absolute path")]
    NotClean(&'static str),
    /// No line names the root.
    #[error("no line names the {0} root")]
    Missing(&'static str),
    /// Two lines name the root differently.
    #[error("two lines name the {0} root differently")]
    Differs(&'static str),
}

/// Parses the read's output: stdout empty; on stderr, at most [`MAX_DEBUG`] bytes of UTF-8,
/// each root named by at least one root line, every one naming it alike (a repeat that agrees
/// changes nothing). Lines that name no root are ignored.
///
/// # Errors
/// [`ParseError`] for any other output.
pub fn parse(stdout: &[u8], stderr: &[u8]) -> Result<StorageRoots, ParseError> {
    if !stdout.is_empty() {
        return Err(ParseError::Stdout);
    }
    if stderr.len() > MAX_DEBUG {
        return Err(ParseError::TooLong);
    }
    let text = std::str::from_utf8(stderr).map_err(|_| ParseError::NotUtf8)?;
    let (mut graph, mut run) = (None, None);
    for line in text.split('\n') {
        note(&mut graph, "graph", GRAPH_MSG, line)?;
        note(&mut run, "run", RUN_MSG, line)?;
    }
    Ok(StorageRoots {
        graph: graph.ok_or(ParseError::Missing("graph"))?.to_owned(),
        run: run.ok_or(ParseError::Missing("run"))?.to_owned(),
    })
}

/// If `line` names the `name` root (holds `msg`), it must be a root line whose path is clean
/// and agrees with any earlier one, kept in `slot`.
fn note<'a>(
    slot: &mut Option<&'a str>,
    name: &'static str,
    msg: &str,
    line: &'a str,
) -> Result<(), ParseError> {
    if !line.contains(msg) {
        return Ok(());
    }
    let path = root_path(line, msg).ok_or(ParseError::Form(name))?;
    if path.len() > PATH_MAX || path.contains(['"', '\\']) || !is_clean(path) {
        return Err(ParseError::NotClean(name));
    }
    match slot {
        Some(seen) if *seen != path => Err(ParseError::Differs(name)),
        _ => {
            *slot = Some(path);
            Ok(())
        }
    }
}

/// The path of `time="<T>" level=debug msg="<msg><path>"`, the whole line, with no backslash in
/// `T`; `None` for any other line.
fn root_path<'a>(line: &'a str, msg: &str) -> Option<&'a str> {
    let (time, rest) = line.strip_prefix(TIME)?.split_once('"')?;
    if time.contains('\\') {
        return None;
    }
    rest.strip_prefix(LEVEL_MSG)?
        .strip_prefix(msg)?
        .strip_suffix('"')
}

/// A storage root that is not strictly inside the directory podman is given for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outside {
    /// `graph` or `run`.
    pub root: &'static str,
    /// The root as podman printed it.
    pub path: String,
    /// Where the root resolves, when that is not `path` (`None`: the same, or unresolved).
    pub resolved: Option<String>,
    /// The directory it must lie in, as podman's environment names it, or `unset`.
    pub within: String,
    /// The variable that names that directory.
    pub var: &'static str,
}

impl std::fmt::Display for Outside {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "podman's {} root {}", self.root, self.path)?;
        if let Some(r) = &self.resolved {
            write!(f, " (resolves to {r})")?;
        }
        write!(
            f,
            " is not inside {} ({}); move it there",
            self.within, self.var
        )
    }
}

impl std::error::Error for Outside {}

/// One root to judge: as printed, resolved (`None`: it could not be resolved), and the
/// directory it must lie in, as named and resolved.
#[derive(Debug, Clone, Copy)]
pub struct Placed<'a> {
    /// `graph` or `run`.
    pub root: &'static str,
    /// The root as podman printed it.
    pub path: &'a str,
    /// The root, resolved.
    pub resolved: Option<&'a Path>,
    /// The variable that names the directory it must lie in.
    pub var: &'static str,
    /// That directory as podman's environment names it (`None`: unset).
    pub within: Option<&'a Path>,
    /// That directory, resolved.
    pub within_resolved: Option<&'a Path>,
}

/// Whether `child` lies strictly inside `parent`, by path components (never a string prefix):
/// equal, an ancestor or a sibling sharing a prefix is not inside.
#[must_use]
pub fn strictly_inside(child: &Path, parent: &Path) -> bool {
    child
        .strip_prefix(parent)
        .is_ok_and(|rest| rest.components().next().is_some())
}

/// The verdict on the roots: `Ok` only when each, resolved, lies strictly inside its
/// directory, resolved. A root or directory that could not be resolved is refused.
///
/// # Errors
/// The first [`Outside`] root.
pub fn judge(roots: &[Placed<'_>]) -> Result<(), Outside> {
    for p in roots {
        let inside = match (p.resolved, p.within_resolved) {
            (Some(root), Some(dir)) => strictly_inside(root, dir),
            _ => false,
        };
        if !inside {
            return Err(Outside {
                root: p.root,
                path: p.path.to_owned(),
                resolved: p
                    .resolved
                    .filter(|r| *r != Path::new(p.path))
                    .map(|r| r.display().to_string()),
                within: p
                    .within
                    .map_or_else(|| "unset".to_owned(), |d| d.display().to_string()),
                var: p.var,
            });
        }
    }
    Ok(())
}

/// What `sallyd` read at start: the roots, and the verdict every launch obeys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageCheck {
    /// The roots podman reported.
    pub roots: StorageRoots,
    /// `Err`: every launch is refused `storage-root`.
    pub verdict: Result<(), Outside>,
}

impl StorageCheck {
    /// `env` with both roots added to its storage denylist entries, after the ones it has: the
    /// host facts of every validation the daemon performs.
    #[must_use]
    pub fn deny_in(&self, env: HostEnv) -> HostEnv {
        let mut podman_storage = env.podman_storage;
        podman_storage.extend([
            PathBuf::from(&self.roots.graph),
            PathBuf::from(&self.roots.run),
        ]);
        HostEnv {
            podman_storage,
            ..env
        }
    }
}

/// Judges `roots` on this host's filesystem (blocking): the graph root against `data` (podman's
/// `XDG_DATA_HOME`), the run root against `runtime` (its `XDG_RUNTIME_DIR`), each root and
/// directory resolved first, so a link cannot place a root that lies elsewhere. A path that
/// cannot be resolved, or an unset directory, refuses.
#[must_use]
pub fn place(roots: StorageRoots, data: Option<&Path>, runtime: Option<&Path>) -> StorageCheck {
    let real = |p: &Path| std::fs::canonicalize(p).ok();
    let (graph, run) = (real(Path::new(&roots.graph)), real(Path::new(&roots.run)));
    let (data_real, runtime_real) = (data.and_then(real), runtime.and_then(real));
    let verdict = judge(&[
        Placed {
            root: "graph",
            path: &roots.graph,
            resolved: graph.as_deref(),
            var: "XDG_DATA_HOME",
            within: data,
            within_resolved: data_real.as_deref(),
        },
        Placed {
            root: "run",
            path: &roots.run,
            resolved: run.as_deref(),
            var: "XDG_RUNTIME_DIR",
            within: runtime,
            within_resolved: runtime_real.as_deref(),
        },
    ]);
    StorageCheck { roots, verdict }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const G: &str = "/h/.local/share/containers/storage";
    const R: &str = "/run/user/1/containers";

    /// One debug line as podman writes it.
    fn line(msg: &str) -> String {
        format!("time=\"2026-11-30T16:48:19Z\" level=debug msg=\"{msg}\"\n")
    }

    fn graph(p: &str) -> String {
        line(&format!("Using graph root {p}"))
    }

    fn run(p: &str) -> String {
        line(&format!("Using run root {p}"))
    }

    fn roots_of(stderr: &str) -> Result<StorageRoots, ParseError> {
        parse(b"", stderr.as_bytes())
    }

    #[test]
    fn the_read_is_a_debug_listing_that_matches_nothing() {
        assert_eq!(
            READ_ARGS,
            ["--log-level=debug", "ps", "-a", "-q", "--filter", "id=none"]
        );
    }

    /// Both roots named once, or each named again alike (podman may log them twice), among
    /// other lines, which are ignored; the run line's value never lands in `graph`.
    #[test]
    fn each_root_named_alike_by_its_lines_parses() {
        let others = [
            line("Using graph driver overlay"),
            line("Using static dir /h/s/libpod"),
            line("Using volume path /h/s/volumes"),
            "time=\"t\" level=info msg=\"Using sqlite as database backend\"\n".to_owned(),
        ]
        .concat();
        for text in [
            format!("{}{}", graph(G), run(R)),
            format!("{}{}", run(R), graph(G)),
            format!(
                "{others}{}{}{others}{}{}",
                graph(G),
                run(R),
                graph(G),
                run(R)
            ),
        ] {
            assert_eq!(
                roots_of(&text),
                Ok(StorageRoots {
                    graph: G.into(),
                    run: R.into(),
                }),
                "{text}"
            );
        }
    }

    #[test]
    fn every_other_output_is_refused() {
        let both = format!("{}{}", graph(G), run(R));
        for (text, want) in [
            (run(R), ParseError::Missing("graph")),
            (graph(G), ParseError::Missing("run")),
            (String::new(), ParseError::Missing("graph")),
            (
                format!("{both}{}", graph("/other")),
                ParseError::Differs("graph"),
            ),
            (
                format!("{both}{}", run("/other")),
                ParseError::Differs("run"),
            ),
            (
                format!("{}{}", graph(G).replace("debug", "info"), run(R)),
                ParseError::Form("graph"),
            ),
            (
                format!("{}{}", run(R), graph(G).replace("\"\n", "\" x\n")),
                ParseError::Form("graph"),
            ),
            (
                format!("{}{}", graph(G).replace(" level", " pid=1 level"), run(R)),
                ParseError::Form("graph"),
            ),
            (
                format!("{}{}", graph(G).replace("time=\"", "at=\""), run(R)),
                ParseError::Form("graph"),
            ),
            (
                format!("{}{}", graph(G).replace("16:48", "16\\:48"), run(R)),
                ParseError::Form("graph"),
            ),
            (
                format!("{}{}", graph(G).replace("\"\n", "\"\r\n"), run(R)),
                ParseError::Form("graph"),
            ),
            (
                format!("{}{}", graph("/a\\b"), run(R)),
                ParseError::NotClean("graph"),
            ),
            (
                format!("{}{}", graph("/a\"b"), run(R)),
                ParseError::NotClean("graph"),
            ),
            (
                format!("{}{}", graph("a/b"), run(R)),
                ParseError::NotClean("graph"),
            ),
            (
                format!("{}{}", graph(""), run(R)),
                ParseError::NotClean("graph"),
            ),
            (
                format!("{}{}", graph("/a/../b"), run(R)),
                ParseError::NotClean("graph"),
            ),
            (
                format!("{}{}", graph(G), run("/a/./b")),
                ParseError::NotClean("run"),
            ),
            (
                format!("{}{}", graph(G), run("/a/")),
                ParseError::NotClean("run"),
            ),
            (
                format!("{}{}", graph(G), run("/a\rb")),
                ParseError::NotClean("run"),
            ),
        ] {
            assert_eq!(roots_of(&text), Err(want), "{text}");
        }
        assert_eq!(
            parse(b"x", both.as_bytes()),
            Err(ParseError::Stdout),
            "the listing printed something"
        );
        let mut bad = both.into_bytes();
        bad.push(0xff);
        assert_eq!(parse(b"", &bad), Err(ParseError::NotUtf8));
    }

    /// A path of `PATH_MAX` bytes is accepted and one longer refused; stderr of exactly
    /// [`MAX_DEBUG`] bytes is accepted and one byte more refused.
    #[test]
    fn the_bounds_hold_at_their_edges() {
        let path = |n: usize| format!("/{}", "a".repeat(n - 1));
        assert!(roots_of(&format!("{}{}", graph(&path(PATH_MAX)), run(R))).is_ok());
        assert_eq!(
            roots_of(&format!("{}{}", graph(&path(PATH_MAX + 1)), run(R))),
            Err(ParseError::NotClean("graph"))
        );
        let both = format!("{}{}", graph(G), run(R));
        let pad = |n: usize| format!("{both}{}\n", "x".repeat(n - both.len() - 1));
        assert_eq!(pad(MAX_DEBUG).len(), MAX_DEBUG);
        assert!(roots_of(&pad(MAX_DEBUG)).is_ok());
        assert_eq!(roots_of(&pad(MAX_DEBUG + 1)), Err(ParseError::TooLong));
    }

    #[test]
    fn inside_means_strictly_below_by_components() {
        let p = Path::new;
        assert!(strictly_inside(p("/d/share/containers"), p("/d/share")));
        assert!(strictly_inside(p("/d/share/x"), p("/d/share")));
        for (child, parent) in [
            ("/d/share", "/d/share"),
            ("/d", "/d/share"),
            ("/d/share2", "/d/share"),
            ("/d/share2/x", "/d/share"),
            ("/e/share/x", "/d/share"),
        ] {
            assert!(!strictly_inside(p(child), p(parent)), "{child} in {parent}");
        }
    }

    fn placed<'a>(path: &'a str, within: Option<&'a str>, resolved: bool) -> Placed<'a> {
        Placed {
            root: "graph",
            path,
            resolved: resolved.then(|| Path::new(path)),
            var: "XDG_DATA_HOME",
            within: within.map(Path::new),
            within_resolved: within.map(Path::new),
        }
    }

    #[test]
    fn a_root_inside_its_directory_launches() {
        assert_eq!(
            judge(&[
                placed("/h/share/containers/storage", Some("/h/share"), true),
                Placed {
                    root: "run",
                    var: "XDG_RUNTIME_DIR",
                    ..placed("/run/user/1/containers", Some("/run/user/1"), true)
                },
            ]),
            Ok(())
        );
    }

    #[test]
    fn a_root_outside_equal_above_beside_or_unresolved_is_refused() {
        for (path, within, resolved) in [
            ("/srv/store", Some("/h/share"), true),
            ("/h/share", Some("/h/share"), true),
            ("/h", Some("/h/share"), true),
            ("/h/share2/storage", Some("/h/share"), true),
            ("/h/share/storage", Some("/h/share"), false),
            ("/h/share/storage", None, true),
        ] {
            let e = judge(&[placed(path, within, resolved)]).unwrap_err();
            assert_eq!(
                e,
                Outside {
                    root: "graph",
                    path: path.to_owned(),
                    resolved: None,
                    within: within.unwrap_or("unset").to_owned(),
                    var: "XDG_DATA_HOME",
                }
            );
        }
    }

    #[test]
    fn a_root_that_resolves_elsewhere_is_named_with_where_it_resolves() {
        let p = Placed {
            resolved: Some(Path::new("/srv/x")),
            ..placed("/h/share/containers/storage", Some("/h/share"), true)
        };
        let e = judge(&[p]).unwrap_err();
        assert_eq!(e.resolved.as_deref(), Some("/srv/x"));
        assert_eq!(
            e.to_string(),
            "podman's graph root /h/share/containers/storage (resolves to /srv/x) is not inside \
             /h/share (XDG_DATA_HOME); move it there"
        );
    }

    #[test]
    fn the_first_root_outside_is_named_and_a_later_one_is_judged_too() {
        let run = |path| Placed {
            root: "run",
            var: "XDG_RUNTIME_DIR",
            ..placed(path, Some("/run/user/1"), true)
        };
        let good = placed("/h/share/storage", Some("/h/share"), true);
        let e = judge(&[good, run("/tmp/run")]).unwrap_err();
        assert_eq!((e.root, e.var), ("run", "XDG_RUNTIME_DIR"));
        assert_eq!(
            e.to_string(),
            "podman's run root /tmp/run is not inside /run/user/1 (XDG_RUNTIME_DIR); move it there"
        );
    }

    #[test]
    fn an_unresolved_directory_is_refused_even_with_the_root_resolved() {
        let p = Placed {
            within_resolved: None,
            ..placed("/h/share/storage", Some("/h/share"), true)
        };
        assert_eq!(judge(&[p]).unwrap_err().within, "/h/share");
    }

    /// Both roots join the storage denylist entries, after the ones `env` has; nothing else in
    /// `env` changes.
    #[test]
    fn both_roots_join_the_denylist_after_the_defaults() {
        let env = HostEnv {
            home: PathBuf::from("/h"),
            other_homes: Vec::new(),
            xdg_config_home: None,
            xdg_data_home: None,
            xdg_state_home: None,
            configured_binaries: Vec::new(),
            refused_fs_kinds: Vec::new(),
            xdg_runtime_dir: None,
            podman_storage: vec![PathBuf::from("/h/.local/share/containers/storage")],
            env_dirs: Vec::new(),
            nproc: 8,
            mem_bytes: 16 << 30,
        };
        let c = StorageCheck {
            roots: StorageRoots {
                graph: "/g".into(),
                run: "/r".into(),
            },
            verdict: Ok(()),
        };
        let got = c.deny_in(env.clone());
        assert_eq!(
            got.podman_storage,
            ["/h/.local/share/containers/storage", "/g", "/r"].map(PathBuf::from)
        );
        assert_eq!(
            HostEnv {
                podman_storage: env.podman_storage.clone(),
                ..got
            },
            env
        );
    }

    /// Two real directories, `data` and `run`, under a fresh scratch directory (canonical), and
    /// its guard.
    fn dirs(tag: &str) -> (PathBuf, PathBuf, crate::egress::scratch::Scratch) {
        let guard = crate::egress::scratch::scratch("storage-unit", tag);
        let base = std::fs::canonicalize(&*guard).unwrap();
        let (data, run) = (base.join("data"), base.join("run"));
        for d in [&data, &run, &base.join("elsewhere")] {
            std::fs::create_dir_all(d).unwrap();
        }
        (data, run, guard)
    }

    fn roots(graph: &Path, run: &Path) -> StorageRoots {
        StorageRoots {
            graph: graph.display().to_string(),
            run: run.display().to_string(),
        }
    }

    /// The pairing: the graph root is judged against the data home and the run root against the
    /// runtime directory, on real paths; swapped, both are refused.
    #[test]
    fn each_root_is_placed_in_its_own_directory() {
        let (data, run, _g) = dirs("pair");
        let (g, r) = (data.join("containers/storage"), run.join("containers"));
        for d in [&g, &r] {
            std::fs::create_dir_all(d).unwrap();
        }
        let c = place(roots(&g, &r), Some(&data), Some(&run));
        assert_eq!(c.verdict, Ok(()));
        assert_eq!(c.roots, roots(&g, &r));
        let e = place(roots(&r, &g), Some(&data), Some(&run))
            .verdict
            .unwrap_err();
        assert_eq!((e.root, e.var), ("graph", "XDG_DATA_HOME"));
        let e = place(roots(&g, &g), Some(&data), Some(&run))
            .verdict
            .unwrap_err();
        assert_eq!((e.root, e.var), ("run", "XDG_RUNTIME_DIR"));
    }

    /// Resolution comes first: a root named inside the data home that links outside it is
    /// refused, naming where it resolves; one named outside that links inside is placed by
    /// where it resolves. A root that does not exist, or an unset directory, refuses.
    #[test]
    fn a_root_is_placed_where_it_resolves() {
        let (data, run, _g) = dirs("links");
        let elsewhere = data.parent().unwrap().join("elsewhere");
        let r = run.join("containers");
        std::fs::create_dir_all(&r).unwrap();
        let out = data.join("out");
        std::os::unix::fs::symlink(&elsewhere, &out).unwrap();
        let e = place(roots(&out, &r), Some(&data), Some(&run))
            .verdict
            .unwrap_err();
        assert_eq!(e.path, out.display().to_string());
        assert_eq!(e.resolved, Some(elsewhere.display().to_string()));
        let store = data.join("store");
        std::fs::create_dir(&store).unwrap();
        let into = elsewhere.join("into");
        std::os::unix::fs::symlink(&store, &into).unwrap();
        assert_eq!(
            place(roots(&into, &r), Some(&data), Some(&run)).verdict,
            Ok(())
        );
        let gone = data.join("gone");
        let e = place(roots(&gone, &r), Some(&data), Some(&run))
            .verdict
            .unwrap_err();
        assert_eq!((e.root, e.resolved), ("graph", None));
        let e = place(roots(&store, &r), None, Some(&run))
            .verdict
            .unwrap_err();
        assert_eq!(e.within, "unset");
    }

    /// The directories are resolved too: with the data home given as a link, a root printed
    /// through that link is placed inside it.
    #[test]
    fn a_linked_data_home_places_a_root_printed_through_it() {
        let (data, run, _g) = dirs("home-link");
        let (store, r) = (data.join("store"), run.join("containers"));
        for d in [&store, &r] {
            std::fs::create_dir_all(d).unwrap();
        }
        let link = data.parent().unwrap().join("data-link");
        std::os::unix::fs::symlink(&data, &link).unwrap();
        assert_eq!(
            place(roots(&link.join("store"), &r), Some(&link), Some(&run)).verdict,
            Ok(())
        );
    }
}
