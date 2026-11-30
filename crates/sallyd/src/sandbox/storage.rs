//! RT-SUP-06: hermetic podman's storage roots. `sallyd` reads, once at start, the graph root
//! and the run root its podman reports ([`INFO_FORMAT`]). Both join the daemon's mount
//! denylist, and every launch is refused (`storage-root`) unless each lies strictly inside the
//! directory podman is given for it: the graph root inside its `XDG_DATA_HOME`, the run root
//! inside its `XDG_RUNTIME_DIR`. The caller reads; [`place`] resolves and judges (blocking),
//! and the decisions it makes are pure functions here.

use std::path::{Path, PathBuf};

use sally_core::manifest::HostEnv;

use crate::sandbox::oci::facts::is_clean;

/// The `podman info --format` template of the read: the graph root, a tab, the run root.
pub const INFO_FORMAT: &str = "{{.Store.GraphRoot}}\t{{.Store.RunRoot}}";

/// The bound on each path the read accepts, in bytes (`PATH_MAX`, which counts the NUL, so a
/// real path is shorter).
const PATH_MAX: usize = 4096;

/// The most output the read keeps: two paths, a tab and a newline. Anything longer is refused,
/// never cut.
pub const MAX_INFO: usize = 2 * PATH_MAX + 2;

/// The two roots, as podman printed them (clean absolute paths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageRoots {
    /// Where podman keeps images, layers and each container's static directory.
    pub graph: String,
    /// Where podman keeps each container's run directory.
    pub run: String,
}

/// Why the read's output is not two storage roots.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// More than [`MAX_INFO`] bytes.
    #[error("over {MAX_INFO} bytes")]
    TooLong,
    /// Not UTF-8.
    #[error("not UTF-8")]
    NotUtf8,
    /// Not one line of two tab-separated fields ending in one newline.
    #[error("not one line of two tab-separated fields")]
    Form,
    /// A root is not a clean absolute path.
    #[error("the {0} root is not a clean absolute path")]
    NotClean(&'static str),
}

/// Parses the read's stdout: exactly `<graph>\t<run>\n`, each a clean absolute path.
///
/// # Errors
/// [`ParseError`] for any other form.
pub fn parse(out: &[u8]) -> Result<StorageRoots, ParseError> {
    if out.len() > MAX_INFO {
        return Err(ParseError::TooLong);
    }
    let text = std::str::from_utf8(out).map_err(|_| ParseError::NotUtf8)?;
    let line = text.strip_suffix('\n').ok_or(ParseError::Form)?;
    let (graph, run) = line.split_once('\t').ok_or(ParseError::Form)?;
    if line.contains('\n') || run.contains('\t') {
        return Err(ParseError::Form);
    }
    for (name, p) in [("graph", graph), ("run", run)] {
        if !is_clean(p) {
            return Err(ParseError::NotClean(name));
        }
    }
    Ok(StorageRoots {
        graph: graph.to_owned(),
        run: run.to_owned(),
    })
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

    #[test]
    fn two_clean_roots_on_one_line_parse() {
        let r = parse(b"/h/.local/share/containers/storage\t/run/user/1/containers\n").unwrap();
        assert_eq!(r.graph, "/h/.local/share/containers/storage");
        assert_eq!(r.run, "/run/user/1/containers");
    }

    #[test]
    fn every_other_form_is_refused() {
        for (out, want) in [
            (&b"/a\t/b"[..], ParseError::Form),
            (b"/a\t/b\n\n", ParseError::Form),
            (b"/a\n/b\n", ParseError::Form),
            (b"/a /b\n", ParseError::Form),
            (b"/a\t/b\t/c\n", ParseError::Form),
            (b"\n", ParseError::Form),
            (b"/a\t\n", ParseError::NotClean("run")),
            (b"\t/b\n", ParseError::NotClean("graph")),
            (b"a\t/b\n", ParseError::NotClean("graph")),
            (b"/a/../b\t/b\n", ParseError::NotClean("graph")),
            (b"/a\t/b/./c\n", ParseError::NotClean("run")),
            (b"/a/\t/b\n", ParseError::NotClean("graph")),
            (b"/a\t/b\r\n", ParseError::NotClean("run")),
            (b"/a\xff\t/b\n", ParseError::NotUtf8),
        ] {
            assert_eq!(parse(out), Err(want), "{out:?}");
        }
    }

    #[test]
    fn the_output_bound_is_two_paths_a_tab_and_a_newline() {
        let path = |n: usize| format!("/{}", "a".repeat(n - 1));
        let at = format!("{}\t{}\n", path(PATH_MAX), path(PATH_MAX));
        assert_eq!(at.len(), MAX_INFO);
        assert!(parse(at.as_bytes()).is_ok());
        let over = format!("{}\t{}\n", path(PATH_MAX + 1), path(PATH_MAX));
        assert_eq!(parse(over.as_bytes()), Err(ParseError::TooLong));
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
