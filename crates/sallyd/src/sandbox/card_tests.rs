//! The card's device, mounts, folders and files, each decision with what it lets through. None of it
//! needs a card or WSL: a folder of the test's own stands in for the driver's, `/dev/null` for the
//! device, `/proc` and `/sys` for the two mounts.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::ffi::CString;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

use super::*;
use crate::egress::scratch::{Scratch, scratch};
use crate::sandbox::look::Looks;

/// A fresh folder and its real path. Both folders made here are ours alone, whatever the umask;
/// the ones above are the checkout's, and nobody else may write them.
fn place(name: &str) -> (Scratch, PathBuf) {
    let s = scratch("card-unit", name);
    let real = std::fs::canonicalize(&*s).unwrap();
    chmod(real.parent().unwrap(), 0o700);
    chmod(&real, 0o700);
    (s, real)
}

/// Root owns what it makes and reads what nobody may: the cases about that say nothing then.
fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

fn us() -> [u32; 2] {
    [0, rustix::process::geteuid().as_raw()]
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The folder `name` in `dir` with `files`, each holding its own name.
fn folder(dir: &Path, name: &str, files: &[&str]) -> PathBuf {
    let at = dir.join(name);
    std::fs::create_dir(&at).unwrap();
    for f in files {
        std::fs::write(at.join(f), f).unwrap();
        chmod(&at.join(f), 0o444);
    }
    chmod(&at, 0o755);
    at
}

/// A stand-in for both mounts, each with a parent of its own: `l/lib` with its two files, and
/// `d/drivers` with one whole folder `drv.1`.
fn host(root: &Path) -> (PathBuf, PathBuf) {
    let lib = folder(&folder(root, "l", &[]), "lib", &LIB_FILES);
    let drivers = folder(&folder(root, "d", &[]), "drivers", &["drv.1.ini"]);
    folder(&drivers, "drv.1", &DRIVER_FILES);
    (lib, drivers)
}

fn walked(root: &Path) -> (Walk, Walk) {
    let at = |n: &str| walk(&root.join(n)).unwrap();
    (at("l/lib"), at("d/drivers"))
}

fn driver_at(root: &Path, owners: &[u32]) -> Result<(String, [DriverFile; 5]), CardError> {
    let (lib, drivers) = walked(root);
    driver(&lib, &drivers, owners)
}

/// A socket's entry: it can be looked at, and to open it is `ENXIO`.
fn socket(at: &Path) {
    let mode = Mode::from_raw_mode(0o444);
    rustix::fs::mknodat(rustix::fs::CWD, at, FileType::Socket, mode, 0).unwrap();
}

/// The text of a `gpu-driver` refusal, without the fixed words before it.
fn driver_said<T: std::fmt::Debug>(r: Result<T, CardError>) -> String {
    match r.unwrap_err() {
        CardError::Driver(why) => why,
        e => panic!("{e:?}"),
    }
}

/// The same for `gpu-unsupported`.
fn unsupported_said<T: std::fmt::Debug>(r: Result<T, CardError>) -> String {
    match r.unwrap_err() {
        CardError::Unsupported(why) => why,
        e => panic!("{e:?}"),
    }
}

fn sha(text: &str) -> Digest {
    let mut h = Hasher::default();
    h.update(text.as_bytes());
    h.finish()
}

fn found(name: &str, lacks: &[&'static str]) -> Found {
    Found {
        name: name.as_bytes().to_vec(),
        lacks: lacks.to_vec(),
    }
}

#[test]
fn the_list_and_the_places_are_these() {
    assert_eq!(LIB_FILES, ["libdxcore.so", "libcuda.so.1"]);
    assert_eq!(
        DRIVER_FILES,
        ["libcuda.so.1.1", "libnvdxgdmal.so.1", "nvcubins.bin"]
    );
    assert_eq!(first_file(), "libcuda.so.1.1");
    let want = Places {
        device: Path::new("/dev/dxg"),
        lib: Folder {
            path: "/usr/lib/wsl/lib",
            mount: "overlay",
        },
        drivers: Folder {
            path: "/usr/lib/wsl/drivers",
            mount: "9p",
        },
        owners: &[0],
    };
    assert_eq!(wsl(), want);
    assert_eq!(
        (MAX_ENTRIES, MAX_FILE, MAX_NAME, MAX_SHOWN, OTHERS_WRITE),
        (16_384, 256 * 1024 * 1024, 128, 8, 0o022)
    );
}

#[test]
fn each_refusal_has_its_reason_and_says_what_to_do_first() {
    let e = CardError::Unsupported("x".to_owned());
    assert_eq!(e.reason(), "gpu-unsupported");
    assert_eq!(
        e.to_string(),
        "gpu: the graphics card is used only as WSL gives it: x"
    );
    let e = CardError::Driver("x".to_owned());
    assert_eq!(e.reason(), "gpu-driver");
    assert_eq!(
        e.to_string(),
        "gpu: restart WSL after an update of the graphics driver: x"
    );
    let e = CardError::Memory("x".to_owned());
    assert_eq!(e.reason(), "gpu-driver");
    assert_eq!(
        e.to_string(),
        "gpu: the kernel had no memory to read the graphics driver's files: try again, and restart \
         WSL if it stays so: x"
    );
    let e = CardError::Late(Duration::from_secs(20));
    assert_eq!(e.reason(), "gpu-driver");
    assert_eq!(
        e.to_string(),
        "gpu: the graphics driver's files were not read within 20 s: try again, and restart WSL if \
         it stays so"
    );
    let e = CardError::Unended;
    assert_eq!(e.reason(), "gpu-driver");
    assert_eq!(
        e.to_string(),
        "gpu: an earlier look at the graphics driver's files has not ended: restart WSL if it stays \
         so"
    );
    let e = CardError::Container("x".to_owned());
    assert_eq!(e.reason(), "mount-mismatch");
    assert_eq!(
        e.to_string(),
        "the root of the engine's container cannot be opened: x"
    );
}

#[test]
fn the_device_is_a_character_device_reached_by_no_link() {
    let null = Path::new("/dev/null");
    let st = std::fs::metadata(null).unwrap();
    let want = DevicePin {
        dev: st.dev(),
        ino: st.ino(),
        rdev: st.rdev(),
    };
    assert_eq!(pin_device(null), Ok(want));

    let (_s, root) = place("device");
    let said = |p: &Path| unsupported_said(pin_device(p));
    let file = root.join("file");
    std::fs::write(&file, "").unwrap();
    assert!(said(&file).ends_with("/file: not a character device"));
    assert!(said(&root.join("none")).contains("/none: No such file"));
    symlink(null, root.join("link")).unwrap();
    // The link itself is what is opened, and it is no device.
    assert!(said(&root.join("link")).ends_with("/link: not a character device"));
    symlink("/dev", root.join("dev")).unwrap();
    assert!(said(&root.join("dev/null")).contains("symbolic links"));
}

#[test]
fn a_walk_holds_every_folder_and_follows_no_link() {
    let (_s, root) = place("walk");
    folder(&root, "a", &["file"]);
    folder(&root.join("a"), "b", &[]);
    let w = walk(&root.join("a/b")).unwrap();
    assert_eq!(w.last.path, root.join("a/b"));
    let above: Vec<&Path> = w.above.iter().map(|s| s.path.as_path()).collect();
    let mut want: Vec<&Path> = w.last.path.ancestors().skip(1).collect();
    want.reverse();
    assert_eq!(above, want);
    for step in w.above.iter().chain([&w.last]) {
        let st = rustix::fs::fstat(&step.fd).unwrap();
        let there = std::fs::symlink_metadata(&step.path).unwrap();
        assert_eq!((st.st_dev, st.st_ino), (there.dev(), there.ino()));
    }

    let said = |p: &str| unsupported_said(walk(&root.join(p)));
    assert!(said("a/none/b").contains("/a/none: No such file"));
    assert!(said("a/file").contains("/a/file: Not a directory"));
    symlink("a", root.join("link")).unwrap();
    for p in ["link", "link/b"] {
        let said = said(p);
        assert!(
            said.contains("/link: Too many levels of symbolic links"),
            "{said}"
        );
    }
    assert!(said("a/../a").contains("Invalid argument"));
}

#[test]
fn a_mount_is_one_of_its_own_and_of_the_type_wanted() {
    let proc = walk(Path::new("/proc")).unwrap();
    assert_eq!(own_mount(&proc, "proc"), Ok(()));
    assert_eq!(
        unsupported_said(own_mount(&proc, "9p")),
        "/proc: a mount of type proc, and 9p is wanted"
    );
    // A plain folder whose file system has the wanted type is no mount.
    let (_s, root) = place("mount");
    let plain = walk(&root).unwrap();
    let ty = mounted_fs_type(plain.last.fd.as_fd()).unwrap();
    assert!(unsupported_said(own_mount(&plain, &ty)).contains("no mount of its own, and one of"));
    let top = walk(Path::new("/")).unwrap();
    assert_eq!(
        unsupported_said(own_mount(&top, &ty)),
        "/: no folder is above it"
    );
}

#[test]
fn rt_gpu_07_only_an_owner_named_may_own_it_and_nobody_else_write_it() {
    let (_s, root) = place("owned");
    let mut st = rustix::fs::stat(&root).unwrap();
    st.st_uid = 0;
    for mode in [0o555, 0o755, 0o700, 0o4755] {
        st.st_mode = mode;
        assert_eq!(owned(&st, &[0]), Ok(()), "{mode:o}");
    }
    for mode in [0o775, 0o757, 0o777] {
        st.st_mode = mode;
        assert_eq!(owned(&st, &[0]), Err("writable by group or others"));
    }
    st.st_mode = 0o555;
    st.st_uid = 1000;
    assert_eq!(owned(&st, &[0]), Err("not owned by root"));
    assert_eq!(owned(&st, &[0, 1000]), Ok(()));
}

#[test]
fn a_whole_host_gives_its_five_files_in_order() {
    let (_s, root) = place("whole");
    let (lib, drivers) = host(&root);
    let (name, files) = driver_at(&root, &us()).unwrap();
    assert_eq!(name, "drv.1");
    let want = LIB_FILES.iter().map(|f| (lib.join(f), *f)).chain(
        DRIVER_FILES
            .iter()
            .map(|f| (drivers.join("drv.1").join(f), *f)),
    );
    for (file, (path, text)) in files.iter().zip(want) {
        let st = std::fs::metadata(&path).unwrap();
        assert_eq!(
            *file,
            DriverFile {
                dev: st.dev(),
                ino: st.ino(),
                digest: sha(text),
                path,
            }
        );
    }
}

/// Every folder from `/` down is looked at before anything in the driver's folder is. Control,
/// first: the whole host is taken.
#[test]
fn rt_gpu_07_a_folder_above_that_others_own_or_write_is_refused() {
    let (_s, root) = place("above");
    let (lib, drivers) = host(&root);
    driver_at(&root, &us()).expect("control");
    std::fs::remove_file(lib.join(LIB_FILES[0])).unwrap();
    // Under root alone the first folder that is not root's is named, not the missing file.
    let first = root
        .ancestors()
        .filter(|p| std::fs::metadata(p).unwrap().uid() != 0)
        .last();
    if let Some(first) = first {
        assert_eq!(
            driver_said(driver_at(&root, &[0])),
            format!("{}: not owned by root", first.display())
        );
    }
    let (l, d) = (root.join("l"), root.join("d"));
    for at in [&root, &l, &d, &lib, &drivers, &drivers.join("drv.1")] {
        chmod(at, 0o775);
        assert_eq!(
            driver_said(driver_at(&root, &us())),
            format!("{}: writable by group or others", at.display())
        );
        chmod(at, 0o755);
    }
    assert!(driver_said(driver_at(&root, &us())).contains("/lib/libdxcore.so: No such file"));
}

/// What was walked to is what is used: another folder put in its place afterwards is not looked at.
#[test]
fn a_folder_that_is_swapped_after_the_walk_is_not_used() {
    let (_s, root) = place("swap");
    let (lib, drivers) = host(&root);
    let (held_lib, held_drivers) = walked(&root);
    for at in [&lib, &drivers] {
        std::fs::rename(at, at.with_extension("old")).unwrap();
    }
    let forged = folder(&root.join("l"), "lib", &LIB_FILES);
    chmod(&forged.join(LIB_FILES[0]), 0o644);
    std::fs::write(forged.join(LIB_FILES[0]), "forged").unwrap();
    folder(
        &folder(&root.join("d"), "drivers", &[]),
        "drv.9",
        &DRIVER_FILES,
    );
    let (name, files) = driver(&held_lib, &held_drivers, &us()).unwrap();
    assert_eq!(name, "drv.1");
    let texts = LIB_FILES.iter().chain(&DRIVER_FILES);
    let digests: Vec<Digest> = files.into_iter().map(|f| f.digest).collect();
    assert_eq!(digests, texts.map(|t| sha(t)).collect::<Vec<_>>());
}

#[test]
fn each_of_the_five_files_is_required() {
    for name in LIB_FILES {
        let (_s, root) = place("less-lib");
        let (lib, _) = host(&root);
        std::fs::remove_file(lib.join(name)).unwrap();
        let said = driver_said(driver_at(&root, &us()));
        assert!(
            said.contains(&format!("/lib/{name}: No such file")),
            "{said}"
        );
    }
    for name in DRIVER_FILES {
        let (_s, root) = place("less-driver");
        let (_, drivers) = host(&root);
        std::fs::remove_file(drivers.join("drv.1").join(name)).unwrap();
        let said = driver_said(driver_at(&root, &us()));
        let want = if name == DRIVER_FILES[0] {
            "/drivers: no folder holds libcuda.so.1.1".to_owned()
        } else {
            format!("/drivers: no folder holds all of the driver's files: drv.1 lacks {name}")
        };
        assert!(said.ends_with(&want), "{said}");
    }
}

/// The loader that the engine never opens is not asked for, and a folder with other files is one.
#[test]
fn other_files_and_folders_do_not_matter() {
    let (_s, root) = place("others");
    let (_, drivers) = host(&root);
    folder(&drivers, "other", &["nvcubins.bin", "libnvdxgdmal.so.1"]);
    folder(&drivers, "half", &["libcuda.so.1.1", "libcuda_loader.so"]);
    symlink("drv.1", drivers.join("link")).unwrap();
    std::fs::write(drivers.join("drv.1/more"), "x").unwrap();
    assert_eq!(driver_at(&root, &us()).unwrap().0, "drv.1");
}

#[test]
fn rt_gpu_06_two_whole_folders_are_refused_also_when_one_has_a_bad_name() {
    for second in ["drv.2", "drv 2"] {
        let (_s, root) = place("two");
        let (_, drivers) = host(&root);
        driver_at(&root, &us()).expect("control");
        folder(&drivers, second, &DRIVER_FILES);
        let said = driver_said(driver_at(&root, &us()));
        assert!(
            said.contains("2 folders hold all of the driver's files: ")
                && said.contains("drv.1")
                && said.contains(second),
            "{said}"
        );
    }
}

/// A name that is a link counts: the folder is whole, and the file is refused for what it is.
#[test]
fn rt_gpu_07_a_link_among_the_files_counts_and_is_refused() {
    let (_s, root) = place("link");
    let (_, drivers) = host(&root);
    driver_at(&root, &us()).expect("control");
    let bins = drivers.join("drv.1/nvcubins.bin");
    std::fs::remove_file(&bins).unwrap();
    symlink("libcuda.so.1.1", &bins).unwrap();
    let said = driver_said(driver_at(&root, &us()));
    assert!(
        said.ends_with("/drv.1/nvcubins.bin: not a regular file"),
        "{said}"
    );
    folder(&drivers, "drv.2", &DRIVER_FILES);
    assert!(driver_said(driver_at(&root, &us())).contains("2 folders hold all"));
}

/// A folder that cannot be looked into could be a second whole one.
#[test]
fn a_folder_that_cannot_be_looked_into_is_refused() {
    let (_s, root) = place("closed");
    let (_, drivers) = host(&root);
    let closed = folder(&drivers, "closed", &[]);
    if !is_root() {
        chmod(&closed, 0o000);
        let said = driver_said(driver_at(&root, &us()));
        chmod(&closed, 0o755);
        assert!(
            said.contains("/drivers/closed: Permission denied"),
            "{said}"
        );
    }
    assert!(driver_at(&root, &us()).is_ok());
}

/// What is no folder and a link is passed over; gone, or another mount, is an error.
#[test]
fn an_entry_is_passed_over_only_as_no_folder_or_a_link() {
    let (_s, root) = place("entry");
    folder(&root, "whole", &DRIVER_FILES);
    folder(&root, "two", &DRIVER_FILES[..2]);
    folder(&root, "one", &DRIVER_FILES[..1]);
    folder(&root, "rest", &DRIVER_FILES[1..]);
    std::fs::write(root.join("file"), "").unwrap();
    symlink("whole", root.join("link")).unwrap();
    let dir = walk(&root).unwrap().last.fd;
    let of = |name: &str| lacks(&dir, &CString::new(name).unwrap());
    assert_eq!(of("whole"), Ok(Some(vec![])));
    assert_eq!(of("two"), Ok(Some(vec!["nvcubins.bin"])));
    assert_eq!(
        of("one"),
        Ok(Some(vec!["libnvdxgdmal.so.1", "nvcubins.bin"]))
    );
    for name in ["rest", "file", "link", ".", ".."] {
        assert_eq!(of(name), Ok(None), "{name}");
    }
    assert_eq!(of("gone"), Err(Errno::NOENT));
    let top = walk(Path::new("/")).unwrap().last.fd;
    assert_eq!(lacks(&top, c"proc"), Err(Errno::XDEV));
}

#[test]
fn a_folder_with_too_many_entries_is_refused_and_not_cut() {
    let (_s, root) = place("many");
    // `.` and `..` are entries too.
    for n in 2..MAX_ENTRIES {
        std::fs::write(root.join(n.to_string()), "").unwrap();
    }
    let drivers = walk(&root).unwrap().last;
    assert_eq!(with_first(&drivers), Ok(vec![]));
    std::fs::write(root.join("more"), "").unwrap();
    let said = driver_said(with_first(&drivers));
    assert!(said.ends_with(": more than 16384 entries"), "{said}");
}

/// The kernel answers `ENOENT` when a removed folder is listed. That is an error, not the end of the
/// list: a cut list would hide a second whole folder.
#[test]
fn a_listing_that_ends_in_an_error_is_refused_and_not_taken_as_whole() {
    let (_s, root) = place("removed");
    let drivers = walk(&folder(&root, "drivers", &[])).unwrap().last;
    assert_eq!(with_first(&drivers), Ok(vec![]));
    std::fs::remove_dir(root.join("drivers")).unwrap();
    let said = driver_said(with_first(&drivers));
    assert!(
        said.ends_with("/drivers: No such file or directory (os error 2)"),
        "{said}"
    );
}

#[test]
fn the_one_whole_folder_is_picked_by_a_plain_name() {
    let part = found("part", &["nvcubins.bin"]);
    let long = "n".repeat(128);
    for name in ["nv_dispi.inf_amd64_0-a", long.as_str()] {
        assert_eq!(pick(&[part.clone(), found(name, &[])]), Ok(name.to_owned()));
    }
    let longer = "n".repeat(129);
    for name in ["", "a b", "a/b", "a\n", "\u{e4}", longer.as_str()] {
        let said = pick(&[found(name, &[])]).unwrap_err();
        assert_eq!(
            said,
            format!(
                "a driver's folder is named with 1 to 128 letters, digits, '.', '_' and '-', and \
                 this one is not: {name}"
            )
        );
    }
    let raw = Found {
        name: vec![b'a', 0xff],
        lacks: vec![],
    };
    assert!(pick(&[raw]).unwrap_err().ends_with(": a\u{fffd}"));
}

#[test]
fn a_refusal_names_eight_folders_and_counts_the_rest() {
    let all = ["libnvdxgdmal.so.1", "nvcubins.bin"];
    assert_eq!(
        pick(&[found("a", &all), found("b", &all[1..])]).unwrap_err(),
        "no folder holds all of the driver's files: a lacks libnvdxgdmal.so.1 and nvcubins.bin, \
         b lacks nvcubins.bin"
    );
    let whole = |n: usize| -> Vec<Found> { (0..n).map(|i| found(&format!("d{i}"), &[])).collect() };
    assert_eq!(
        pick(&whole(8)).unwrap_err(),
        "8 folders hold all of the driver's files: d0, d1, d2, d3, d4, d5, d6, d7"
    );
    assert_eq!(
        pick(&whole(10)).unwrap_err(),
        "10 folders hold all of the driver's files: d0, d1, d2, d3, d4, d5, d6, d7, and 2 more"
    );
}

#[test]
fn rt_gpu_07_a_file_is_regular_readable_and_nobody_else_s_to_write() {
    let (_s, root) = place("take");
    let here = walk(&root).unwrap().last;
    let said = |name: &str| driver_said(take(&here, name, &us()));
    std::fs::write(root.join("f"), "text").unwrap();
    chmod(&root.join("f"), 0o444);
    assert_eq!(take(&here, "f", &us()).unwrap().digest, sha("text"));
    assert!(driver_said(take(&here, "f", &[])).ends_with("/f: not owned by root"));
    chmod(&root.join("f"), 0o464);
    assert!(said("f").ends_with("/f: writable by group or others"));
    if !is_root() {
        chmod(&root.join("f"), 0o000);
        assert!(said("f").contains("/f: Permission denied"));
    }
    std::fs::create_dir(root.join("d")).unwrap();
    assert!(said("d").ends_with("/d: not a regular file"));
    // It is looked at and not opened: the open would fail with another text.
    socket(&root.join("p"));
    assert!(said("p").ends_with("/p: not a regular file"));
}

#[test]
fn a_file_is_hashed_up_to_the_cap() {
    let (_s, root) = place("size");
    let file = root.join("f");
    std::fs::write(&file, "").unwrap();
    let mut st = rustix::fs::stat(&file).unwrap();
    assert_eq!(file_size(&st), Ok(0));
    st.st_size = 268_435_456;
    assert_eq!(file_size(&st), Ok(268_435_456));
    let refused = Err("larger than 268435456 bytes".to_owned());
    st.st_size = 268_435_457;
    assert_eq!(file_size(&st), refused);
    st.st_size = -1;
    assert_eq!(file_size(&st), refused);
}

/// A file longer than one read is hashed whole; one that grew or shrank since it was judged is
/// refused, and of one that grew a single byte more is read.
#[test]
fn a_file_that_grew_or_shrank_is_refused() {
    let (_s, root) = place("hash");
    let file = root.join("f");
    let text = "0123456789abcdef".repeat(CHUNK / 16 + 1);
    std::fs::write(&file, &text).unwrap();
    let size = text.len() as u64;
    let open = || std::fs::File::open(&file).unwrap();
    assert_eq!(hash(open(), size), Ok(sha(&text)));
    let changed = another_length();
    assert_eq!(hash(open(), size - 1), changed);
    assert_eq!(hash(open(), size + 1), changed);
    use std::io::Seek as _;
    let mut held = open();
    assert_eq!(hash(held.try_clone().unwrap(), 10), changed);
    assert_eq!(held.stream_position().unwrap(), 11);
}

fn another_length() -> Result<Digest, Unhashed> {
    let why = "another length when it was read than before";
    Err(Unhashed::Driver(why.to_owned()))
}

/// A file whose reads go as `steps` say, one after the other: a part of its text, or an error. A
/// read after the last step fails with `EBADF`, so no test reads on for ever.
struct Reads {
    steps: std::collections::VecDeque<Result<&'static str, Errno>>,
    /// How many reads were asked for, and how many bytes they gave.
    asked: usize,
    given: usize,
}

fn reads(steps: &[Result<&'static str, Errno>]) -> Reads {
    Reads {
        steps: steps.iter().copied().collect(),
        asked: 0,
        given: 0,
    }
}

impl std::io::Read for &mut Reads {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.asked += 1;
        let text = self.steps.pop_front().unwrap_or(Err(Errno::BADF))?;
        let (now, later) = text.split_at(text.len().min(buf.len()));
        if !later.is_empty() {
            self.steps.push_front(Ok(later));
        }
        buf[..now.len()].copy_from_slice(now.as_bytes());
        self.given += now.len();
        Ok(now.len())
    }
}

/// The test's own wait, so that ten of them take no time.
const NO_WAIT: Duration = Duration::ZERO;
const NO_MEMORY: Result<&str, Errno> = Err(Errno::NOMEM);

/// Ten reads of a file may find the kernel without memory, wherever in it they come: each is asked
/// for again at the same place, and the hash is the whole file's.
#[test]
fn a_read_that_had_no_memory_is_asked_for_again_where_it_was() {
    let no = NO_MEMORY;
    let mut file = reads(&[
        no,
        no,
        no,
        Ok("the "),
        no,
        Ok("driver's "),
        no,
        no,
        no,
        no,
        Ok("file"),
        no,
        no,
        Ok(""),
    ]);
    let whole = "the driver's file";
    let got = hash_waiting(&mut file, whole.len() as u64, NO_WAIT);
    assert_eq!(got, Ok(sha(whole)));
    assert_eq!((file.asked, file.given), (14, whole.len()));
}

/// The eleventh such read refuses the file, and there is no twelfth. The parts read in between do
/// not begin the count again.
#[test]
fn the_eleventh_read_that_had_no_memory_refuses_the_file() {
    let refused = Err(Unhashed::Memory(
        "Cannot allocate memory (os error 12)".to_owned(),
    ));
    let mut file = reads(&[NO_MEMORY; 20]);
    assert_eq!(hash_waiting(&mut file, 4, NO_WAIT), refused);
    assert_eq!(file.asked, 11);

    let mut steps = [NO_MEMORY; 20];
    steps[5] = Ok("fi");
    let mut file = reads(&steps);
    assert_eq!(hash_waiting(&mut file, 4, NO_WAIT), refused);
    assert_eq!((file.asked, file.given), (12, 2));
}

/// Every other error refuses the file at once, before and after a read that had no memory.
#[test]
fn any_other_error_of_a_read_is_not_asked_for_again() {
    let refused = Err(Unhashed::Driver(
        "Input/output error (os error 5)".to_owned(),
    ));
    let mut file = reads(&[Err(Errno::IO), Ok("file"), Ok("")]);
    assert_eq!(hash_waiting(&mut file, 4, NO_WAIT), refused);
    assert_eq!(file.asked, 1);
    let mut file = reads(&[NO_MEMORY, Err(Errno::IO), Ok("file"), Ok("")]);
    assert_eq!(hash_waiting(&mut file, 4, NO_WAIT), refused);
    assert_eq!(file.asked, 2);

    for other in [Errno::INTR, Errno::AGAIN, Errno::NOBUFS] {
        let mut file = reads(&[Err(other), Ok("file"), Ok("")]);
        let got = hash_waiting(&mut file, 4, NO_WAIT);
        assert!(matches!(got, Err(Unhashed::Driver(_))), "{got:?}");
        assert_eq!(file.asked, 1, "{other}");
    }
}

/// A read that is asked for again changes nothing about the length: one byte fewer or more is
/// refused, and never more than one byte too many is read.
#[test]
fn a_file_that_changed_while_the_kernel_had_no_memory_is_refused() {
    let mut shorter = reads(&[NO_MEMORY, Ok("fil"), Ok("")]);
    assert_eq!(hash_waiting(&mut shorter, 4, NO_WAIT), another_length());
    let mut longer = reads(&[NO_MEMORY, Ok("files, and more"), Ok("")]);
    assert_eq!(hash_waiting(&mut longer, 4, NO_WAIT), another_length());
    assert_eq!(longer.given, 5);
}

/// What a launch calls waits before it asks again.
#[test]
fn a_launch_waits_before_it_asks_again() {
    let mut file = reads(&[NO_MEMORY, Ok("file"), Ok("")]);
    let begun = std::time::Instant::now();
    assert_eq!(hash(&mut file, 4), Ok(sha("file")));
    assert!(begun.elapsed() >= Duration::from_millis(200));
    assert_eq!((MEMORY_WAIT.as_millis(), MEMORY_WAITS), (200, 10));
}

/// That the kernel had no memory is told from what is wrong with the file.
#[test]
fn a_file_without_a_hash_is_refused_for_what_it_was() {
    let why = || "why".to_owned();
    assert_eq!(
        Unhashed::Memory(why()).of("/f"),
        CardError::Memory("/f: why".to_owned())
    );
    assert_eq!(
        Unhashed::Driver(why()).of("/f"),
        CardError::Driver("/f: why".to_owned())
    );
}

/// A file without a hash is refused by its path, on the host and in the container.
/// `/proc/version` is a regular file of root's with a length of 0, and has text all the same.
#[test]
fn a_file_without_a_hash_is_refused_by_its_path() {
    let path = PathBuf::from("/proc/version");
    let why = "another length when it was read than before";
    let proc = walk(Path::new("/proc")).unwrap().last;
    let found = take(&proc, "version", &[0]);
    assert_eq!(driver_said(found), format!("/proc/version: {why}"));

    let st = std::fs::metadata(&path).unwrap();
    let file = DriverFile {
        dev: st.dev(),
        ino: st.ino(),
        digest: sha(""),
        path,
    };
    let root = walk(Path::new("/")).unwrap().last.fd;
    assert_eq!(
        driver_said(file.same_in(&root)),
        format!("/proc/version in the container: {why}")
    );
}

/// The order: the device, the first mount, the second, then what is behind them.
#[test]
fn rt_gpu_06_what_leaves_wsl_unproven_is_named_before_the_driver() {
    let good = Places {
        device: Path::new("/dev/null"),
        lib: Folder {
            path: "/proc",
            mount: "proc",
        },
        drivers: Folder {
            path: "/sys",
            mount: "sysfs",
        },
        // Nobody may own anything, so the first folder behind the mounts is refused.
        owners: &[],
    };
    assert_eq!(driver_said(find(good)), "/: not owned by root");
    let none = Folder {
        path: "/none",
        mount: "9p",
    };
    let drivers = Places {
        drivers: none,
        ..good
    };
    assert!(unsupported_said(find(drivers)).contains("/none: No such file"));
    let lib = Places {
        lib: Folder {
            path: "/proc",
            mount: "overlay",
        },
        ..drivers
    };
    assert_eq!(
        unsupported_said(find(lib)),
        "/proc: a mount of type proc, and overlay is wanted"
    );
    let device = Places {
        device: Path::new("/dev/none"),
        ..lib
    };
    assert!(unsupported_said(find(device)).contains("/dev/none: No such file"));
    let type_of_drivers = Places {
        drivers: Folder {
            path: "/sys",
            mount: "9p",
        },
        ..good
    };
    assert_eq!(
        unsupported_said(find(type_of_drivers)),
        "/sys: a mount of type sysfs, and 9p is wanted"
    );
}

const NULL: &str = "/dev/null";

/// What is only looked at is never opened: the device above all, whose open the driver sees.
#[test]
fn what_is_looked_at_is_not_opened() {
    assert!(ENTRY.contains(OFlags::PATH | OFlags::NOFOLLOW));
    assert!(FOLDER.contains(OFlags::PATH | OFlags::DIRECTORY));
}

/// A card of the five files of [`host`] below `root`, with `/dev/null` for its device.
fn card_at(root: &Path) -> Card {
    let (folder, files) = driver_at(root, &us()).unwrap();
    Card {
        device: pin_device(Path::new(NULL)).unwrap(),
        folder,
        files,
    }
}

/// The entry of a load says which driver ran: the name of its folder, and each of the five files
/// with the SHA-256 of what it held.
#[test]
fn a_loads_entry_names_the_drivers_folder_and_the_hash_of_each_file() {
    let (_s, root) = place("load-entry");
    host(&root);
    let hash = |name: &str| sha(name).as_hex().to_owned();
    let files = serde_json::json!({
        "libdxcore.so": hash("libdxcore.so"),
        "libcuda.so.1": hash("libcuda.so.1"),
        "libcuda.so.1.1": hash("libcuda.so.1.1"),
        "libnvdxgdmal.so.1": hash("libnvdxgdmal.so.1"),
        "nvcubins.bin": hash("nvcubins.bin"),
    });
    let want = [("driver", "drv.1".into()), ("driver_files", files)];
    assert_eq!(card_at(&root).load_args(), want);
}

fn held(path: &Path) -> OwnedFd {
    sally_core::fd::open(path, FOLDER, Mode::empty()).unwrap()
}

/// This process stands in for the container's init: its root is the host's, so the files are there
/// at their own paths, and `/dev/null` is.
fn in_ours(card: &Card) -> Result<(), CardError> {
    card.check_at(held(Path::new("/proc/self")), Path::new(NULL))
}

/// Each of the device's three numbers tells another device, on the host and in the container; so
/// does another device in its place, and what is no device. Control: the one that was checked.
#[test]
fn another_device_than_the_one_checked_is_refused_on_the_host_and_in_the_container() {
    let (_s, root) = place("device-again");
    host(&root);
    let card = card_at(&root);
    let null = Path::new(NULL);
    assert_eq!(card.device_at(null), Ok(()));
    assert_eq!(in_ours(&card), Ok(()));

    let real = card.device;
    for device in [
        DevicePin {
            dev: real.dev + 1,
            ..real
        },
        DevicePin {
            ino: real.ino + 1,
            ..real
        },
        DevicePin {
            rdev: real.rdev + 1,
            ..real
        },
    ] {
        let other = Card {
            device,
            ..card.clone()
        };
        assert_eq!(
            unsupported_said(other.device_at(null)),
            "/dev/null: not the device that was checked"
        );
        assert_eq!(
            unsupported_said(in_ours(&other)),
            "/dev/null in the container: not the device that was checked"
        );
    }

    let ours = || held(Path::new("/proc/self"));
    let zero = Path::new("/dev/zero");
    assert!(unsupported_said(card.device_at(zero)).ends_with("not the device that was checked"));
    let said = unsupported_said(card.check_at(ours(), zero));
    assert_eq!(
        said,
        "/dev/zero in the container: not the device that was checked"
    );
    let file = card.files[0].path.clone();
    assert!(unsupported_said(card.device_at(&file)).ends_with(": not a character device"));
    let said = unsupported_said(card.check_at(ours(), &file));
    assert!(
        said.ends_with(" in the container: not a character device"),
        "{said}"
    );
    let none = Path::new("/dev/none");
    assert!(unsupported_said(card.device_at(none)).contains("/dev/none: No such file"));
    let said = unsupported_said(card.check_at(ours(), none));
    assert!(
        said.contains("/dev/none in the container: No such file"),
        "{said}"
    );
}

/// The two calls a launch makes ask for the card's own device, and compare it: this one is another.
#[tokio::test]
async fn a_launch_asks_for_the_cards_own_device() {
    let (_s, root) = place("device-own");
    host(&root);
    let card = card_at(&root);
    let said = unsupported_said(card.recheck_host());
    assert!(said.starts_with("/dev/dxg: "), "{said}");
    let looks = Looks::within(Duration::from_secs(600));
    let ours = held(Path::new("/proc/self"));
    let checked = looks.look(move |looking| Ok(card.check_in_container(looking, ours)));
    let said = unsupported_said(checked.await.unwrap());
    assert!(said.starts_with("/dev/dxg in the container: "), "{said}");
}

/// Every one of the five files is compared again. A new file of the same content in its place is
/// refused, and so is new content in the same file, of the same length or another; a link to the
/// file that was checked; a folder; nothing at all. Control: untouched, all five pass.
#[test]
fn rt_gpu_15_a_driver_file_that_changed_after_its_check_is_refused() {
    let whole = |tag: &str| {
        let (s, root) = place(tag);
        host(&root);
        let card = card_at(&root);
        assert_eq!(in_ours(&card), Ok(()));
        (s, card)
    };
    let writable = |path: &Path| chmod(path, 0o644);
    for n in 0..5 {
        let (_s, card) = whole(&format!("again-{n}"));
        let file = &card.files[n];
        let path = &file.path;
        let shown = path.display();
        let said = || driver_said(in_ours(&card));
        let old = std::fs::read(path).unwrap();
        let ino = || std::fs::symlink_metadata(path).unwrap().ino();

        writable(path);
        let mut new = old.clone();
        new[0] ^= 1;
        std::fs::write(path, &new).unwrap();
        assert_eq!(ino(), file.ino, "the same file");
        assert_eq!(
            said(),
            format!("{shown} in the container: other content than when it was checked")
        );
        std::fs::write(path, [&old[..], b"x"].concat()).unwrap();
        assert_eq!(
            said(),
            format!("{shown} in the container: other content than when it was checked")
        );
        std::fs::write(path, &old).unwrap();
        assert_eq!(in_ours(&card), Ok(()), "control: the old content is back");

        // The first one is kept beside it, so that its inode number is not given out again.
        let aside = path.with_extension("aside");
        std::fs::rename(path, &aside).unwrap();
        std::fs::write(path, &old).unwrap();
        assert_ne!(ino(), file.ino, "another file");
        let other = format!("{shown} in the container: not the file that was checked");
        assert_eq!(said(), other);
        std::fs::remove_file(path).unwrap();
        assert!(said().contains("in the container: No such file"));
        symlink(&aside, path).unwrap();
        assert_eq!(said(), other);
        std::fs::remove_file(path).unwrap();
        std::fs::create_dir(path).unwrap();
        assert_eq!(said(), other);
        std::fs::remove_dir(path).unwrap();
        // It is looked at and not opened: the open would fail with another text.
        socket(path);
        assert_eq!(said(), other);
        std::fs::remove_file(path).unwrap();
        std::fs::rename(&aside, path).unwrap();
        assert_eq!(in_ours(&card), Ok(()), "control: the old file is back");

        // The same inode number on another filesystem is another file.
        let mut moved = card.clone();
        moved.files[n].dev += 1;
        assert_eq!(driver_said(in_ours(&moved)), other);
    }
}

/// The paths are taken in the container's root and never in the host's: files that are only on the
/// host are missing there. What `root` names is opened, and a process without one is refused.
#[test]
fn the_files_are_looked_for_in_the_containers_root_alone() {
    let (_s, root) = place("again-root");
    let init = folder(&root, "init", &[]);
    let inside = folder(&init, "root", &[]);
    host(&inside);
    let mut card = card_at(&inside);
    let at = |card: &Card| card.files_in(&held(&inside));
    assert!(driver_said(at(&card)).contains("in the container: No such file"));
    for file in &mut card.files {
        file.path = Path::new("/").join(file.path.strip_prefix(&inside).unwrap());
    }
    assert_eq!(at(&card), Ok(()));
    // Through the init's folder: its root has the files and no device.
    let said = unsupported_said(card.check_at(held(&init), Path::new(NULL)));
    assert!(
        said.contains("/dev/null in the container: No such file"),
        "{said}"
    );
    let e = card.check_at(held(&inside), Path::new(NULL)).unwrap_err();
    assert_eq!(e.reason(), "mount-mismatch");
    let said = e.to_string();
    let want = "the root of the engine's container cannot be opened: No such file";
    assert!(said.starts_with(want), "{said}");
}

/// A container that ends while it is compared loses its mounts, so its files are not those that
/// were checked: the refusal then names the container and not the driver. Controls: with the
/// container still there the refusal is the comparison's own, and a comparison that passed stands.
#[test]
fn a_container_that_ends_while_it_is_compared_is_no_other_driver() {
    let (_s, root) = place("again-ended");
    let init = folder(&root, "init", &[]);
    let inside = folder(&init, "root", &[]);
    let driver = || CardError::Driver("x".to_owned());
    let of =
        |compared: &dyn Fn() -> Result<(), CardError>| in_container(held(&init), |_| compared());

    assert_eq!(of(&|| Ok(())), Ok(()));
    assert_eq!(of(&|| Err(driver())), Err(driver()));
    let ends = || std::fs::remove_dir(&inside).unwrap();
    let e = of(&|| {
        ends();
        Err(driver())
    });
    assert_eq!(e.unwrap_err().reason(), "mount-mismatch");
    std::fs::create_dir(&inside).unwrap();
    let passed = of(&|| {
        ends();
        Ok(())
    });
    assert_eq!(passed, Ok(()));
}
