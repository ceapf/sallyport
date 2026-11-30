//! RT-SUP-06: hermetic podman's storage roots. `sallyd` reads, once at start, the graph root
//! and the run root its podman reports ([`INFO_FORMAT`]). Both join the daemon's mount
//! denylist, and every launch is refused (`storage-root`) unless each lies strictly inside the
//! directory podman is given for it: the graph root inside its `XDG_DATA_HOME`, the run root
//! inside its `XDG_RUNTIME_DIR`. The decisions here are pure: the caller reads and resolves.

use std::path::{Path, PathBuf};

use crate::sandbox::oci::facts::is_clean;

/// The `podman info --format` template of the read: the graph root, a tab, the run root.
pub const INFO_FORMAT: &str = "{{.Store.GraphRoot}}\t{{.Store.RunRoot}}";

/// The longest path the read accepts, in bytes (`PATH_MAX`).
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
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("podman's {root} root {path} is not inside {within} ({var}); move it there")]
pub struct Outside {
    /// `graph` or `run`.
    pub root: &'static str,
    /// The root as podman printed it.
    pub path: String,
    /// The directory it must lie in, as podman's environment names it, or `unset`.
    pub within: String,
    /// The variable that names that directory.
    pub var: &'static str,
}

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
    /// The roots as paths, for the daemon's mount denylist.
    #[must_use]
    pub fn denied(&self) -> [PathBuf; 2] {
        [
            PathBuf::from(&self.roots.graph),
            PathBuf::from(&self.roots.run),
        ]
    }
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
                    within: within.unwrap_or("unset").to_owned(),
                    var: "XDG_DATA_HOME",
                }
            );
        }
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

    #[test]
    fn both_roots_join_the_denylist() {
        let c = StorageCheck {
            roots: StorageRoots {
                graph: "/g".into(),
                run: "/r".into(),
            },
            verdict: Ok(()),
        };
        assert_eq!(c.denied(), [PathBuf::from("/g"), PathBuf::from("/r")]);
    }
}
