//! What an engine on the graphics card is given of the host, found and checked: the one device and
//! five files of the driver, as WSL mounts them. The launch of such an engine finds them, names them
//! in its `infer.load` entry and compares them again (`launch/inference.rs`, `launch/recheck.rs`).
//!
//! - **The list is a constant** (`LIB_FILES`, `DRIVER_FILES`): measured, all of it required. Each
//!   file is handed over by itself, never a folder.
//! - **The two mounts.** `/usr/lib/wsl/lib` and `/usr/lib/wsl/drivers` are each a mount of its own
//!   (another mount id than the folder above), of the type WSL gives it: `overlay` and `9p`, the part
//!   before the first dot of the mount table's type. Every other type is refused, `virtiofs` too:
//!   nobody has measured it. A type alone would prove nothing where the root itself is an overlay.
//! - **The driver's folder** changes its name with every driver. It is the one folder under
//!   `drivers` that holds all of `DRIVER_FILES`. A folder holds a name when an entry of that name is
//!   there, whatever it is. What is no folder, and a link, is passed over; a folder that cannot be
//!   looked into could be the second one, so it is refused.
//! - **The files** are regular, root's and not writable by group or others, and so is every folder
//!   from `/` down to them. Each is opened beneath its folder's descriptor, on its mount and through
//!   no link, and hashed, so that a launch can say which driver ran and compare it later.
//! - **The device** is looked at and never opened. Its owner and mode are not checked: the mode
//!   measured is 666, and only root can put another device there.
//!
//! These files are trusted as the kernel is. Their owner and mode are what the mounts show. Windows
//! decides what is behind both, the overlay too, so against Windows they are no defence.
//!
//! What is refused, in the order it is looked at:
//!
//! | What | Reason |
//! |---|---|
//! | the device: missing, a link on its path, no character device, any other error | `gpu-unsupported` |
//! | one of the two folders: missing, a link on its path, no folder, no mount of its own, another type, a mount table that does not tell, any other error | `gpu-unsupported` |
//! | a folder from `/` down to them: another owner, writable by others | `gpu-driver` |
//! | the driver's folder: none, two, a name that is not plain, one that cannot be looked into, too many entries | `gpu-driver` |
//! | one of the five files: missing, a link, no regular file, another owner, writable by others, unreadable, too large, of another length when read than when judged | `gpu-driver` |
//!
//! And when they are compared again, on the host and in the container ([`Card::recheck_host`],
//! [`Card::check_in_container`]):
//!
//! | What | Reason |
//! |---|---|
//! | the device: another one, or refused as above | `gpu-unsupported` |
//! | one of the five files: another one, other content, or refused as above | `gpu-driver` |
//! | the container's root cannot be opened, before the comparison or once it has refused | `mount-mismatch` |
//!
//! And in both looks at the files, which are bounded (`look.rs`):
//!
//! | What | Reason |
//! |---|---|
//! | the kernel had no memory to read one of the five files, also after ten waits (`MEMORY_WAITS`) | `gpu-driver` |
//! | the look has not ended within its limit, whatever became of the container | `gpu-driver` |
//! | an earlier look has not ended yet; this one does not begin | `gpu-driver` |
//!
//! A file that is written with the same length while it is read is not noticed: its hash is of what
//! was read, and a later comparison finds the difference. Nor is what is mounted or put over a path
//! afterwards; the identities are for that.
#![deny(clippy::indexing_slicing)]

use std::ffi::CStr;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{FileType, Mode, OFlags, RawDir, ResolveFlags, Stat};
use rustix::io::Errno;
use sally_core::manifest::{mount_id_of, mounted_fs_type};
use sally_core::model::hash::{Digest, Hasher};

pub use super::look::{LOOK_LIMIT, Looking};

/// The device: it stands for every graphics adapter of the computer.
pub const DEVICE: &str = "/dev/dxg";
/// The value of the one podman `--mount` that hands [`DEVICE`] to the card's engine: a plain bind of
/// that path and of nothing below it. It is compared as a whole text, so it has one spelling. `dev`
/// is named because the device could not be opened without it. Not `--device`: rootless podman then
/// makes the mount a slave and writes a propagation for the container's root, which the config
/// verifier refuses for every role.
pub const DEVICE_MOUNT: &str = "type=bind,src=/dev/dxg,dst=/dev/dxg,bind-propagation=rprivate,\
                                bind-nonrecursive=true,noexec,nosuid,dev";
/// Where WSL puts the libraries that are the same for every driver.
const LIB_DIR: &str = "/usr/lib/wsl/lib";
/// The files taken from [`LIB_DIR`].
const LIB_FILES: [&str; 2] = ["libdxcore.so", "libcuda.so.1"];
/// Where WSL shows the folders of Windows' drivers.
const DRIVERS_DIR: &str = "/usr/lib/wsl/drivers";
/// The files taken from the driver's folder. A folder without the first is never named.
const DRIVER_FILES: [&str; 3] = ["libcuda.so.1.1", "libnvdxgdmal.so.1", "nvcubins.bin"];

/// The most entries read in [`DRIVERS_DIR`].
const MAX_ENTRIES: usize = 16_384;
/// The most bytes hashed of one file.
const MAX_FILE: u64 = 268_435_456;
/// The longest name of a driver's folder.
const MAX_NAME: usize = 128;
/// The most folders a refusal names; every folder is looked at.
const MAX_SHOWN: usize = 8;
/// How much is read of a file at a time.
const CHUNK: usize = 1_048_576;
/// How long is waited after a read that the kernel had no memory for. Chosen, not measured.
const MEMORY_WAIT: Duration = Duration::from_millis(200);
/// How many such reads of one file are waited for; one more refuses it. Chosen, not measured.
const MEMORY_WAITS: usize = 10;
/// All the waits for all the files leave half of a look's limit to the reading.
const _: () = assert!(
    2 * ((LIB_FILES.len() + DRIVER_FILES.len()) * MEMORY_WAITS) as u128 * MEMORY_WAIT.as_millis()
        <= LOOK_LIMIT.as_millis()
);
/// How many bytes of a listing are read at a time: many entries of the longest name.
const LISTING: usize = 32_768;
/// The mode bits that let someone other than the owner change a file or folder.
const OTHERS_WRITE: u32 = 0o022;

/// Why the card cannot be used. The text can hold names of the driver's folders as they are, so
/// whoever shows it escapes it, as every text of the host's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CardError {
    /// This host does not give the card as WSL does.
    #[error("gpu: the graphics card is used only as WSL gives it: {0}")]
    Unsupported(String),
    /// The driver's folder, a folder above it or one of the files is not as it must be.
    #[error("gpu: restart WSL after an update of the graphics driver: {0}")]
    Driver(String),
    /// The kernel had no memory to read one of the files, also after the last wait.
    #[error(
        "gpu: the kernel had no memory to read the graphics driver's files: try again, and restart \
         WSL if it stays so: {0}"
    )]
    Memory(String),
    /// A look at the driver's files took longer than this limit.
    #[error(
        "gpu: the graphics driver's files were not read within {} s: try again, and restart WSL if \
         it stays so",
        .0.as_secs()
    )]
    Late(Duration),
    /// An earlier look at the driver's files, which took too long, still goes on.
    #[error(
        "gpu: an earlier look at the graphics driver's files has not ended: restart WSL if it stays \
         so"
    )]
    Unended,
    /// The container cannot be looked into: its init has ended, say.
    #[error("the root of the engine's container cannot be opened: {0}")]
    Container(String),
}

impl CardError {
    /// The stable reason code.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Unsupported(_) => "gpu-unsupported",
            Self::Driver(_) | Self::Memory(_) | Self::Late(_) | Self::Unended => "gpu-driver",
            // The reason of every other thing in a container that is not what was pinned.
            Self::Container(_) => "mount-mismatch",
        }
    }
}

/// The device, by identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePin {
    /// `st_dev`.
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
    /// `st_rdev`: which device it is.
    pub rdev: u64,
}

/// One checked file of the driver. It is bound at the same path in the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverFile {
    /// Its path on the host.
    pub path: PathBuf,
    /// `st_dev`.
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
    /// The SHA-256 of what it held when it was checked.
    pub digest: Digest,
}

/// The card as this host gives it, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// The device.
    pub device: DevicePin,
    /// The name of the driver's folder.
    pub folder: String,
    /// The five files: the two of WSL's own folder, then the three of the driver's.
    pub files: [DriverFile; 5],
}

/// Where the card is looked for, and what is asked of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Places<'a> {
    device: &'a Path,
    lib: Folder<'a>,
    drivers: Folder<'a>,
    /// Who may own the files and the folders above them.
    owners: &'a [u32],
}

/// One of the two folders, and the type of the mount it must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Folder<'a> {
    path: &'a str,
    mount: &'a str,
}

/// WSL's own places, root's alone.
fn wsl() -> Places<'static> {
    Places {
        device: Path::new(DEVICE),
        lib: Folder {
            path: LIB_DIR,
            mount: "overlay",
        },
        drivers: Folder {
            path: DRIVERS_DIR,
            mount: "9p",
        },
        owners: &[0],
    }
}

/// How a launch finds the card: [`find_card`], or a test's own answer.
pub type FindCard = fn(&Looking) -> Result<Card, CardError>;

/// Finds the device and the driver's files on this host and checks them. Reads each file once,
/// about 110 MB in all. Blocking; on the `9p` mount a read can hang, so it runs only within the
/// limit of a look ([`Looking`]).
///
/// # Errors
/// [`CardError`], by the table in the module's documentation.
pub fn find_card(_: &Looking) -> Result<Card, CardError> {
    find(wsl())
}

/// [`find_card`] at `places`.
fn find(places: Places<'_>) -> Result<Card, CardError> {
    let device = pin_device(places.device)?;
    let lib = walk(Path::new(places.lib.path))?;
    own_mount(&lib, places.lib.mount)?;
    let drivers = walk(Path::new(places.drivers.path))?;
    own_mount(&drivers, places.drivers.mount)?;
    let (folder, files) = driver(&lib, &drivers, places.owners)?;
    Ok(Card {
        device,
        folder,
        files,
    })
}

/// What is behind the two mounts: the folders on the way to them, the driver's folder, the files.
fn driver(
    lib: &Walk,
    drivers: &Walk,
    owners: &[u32],
) -> Result<(String, [DriverFile; 5]), CardError> {
    for step in lib.above.iter().chain(&drivers.above) {
        step.owned(owners)?;
    }
    lib.last.owned(owners)?;
    drivers.last.owned(owners)?;
    let name = pick(&with_first(&drivers.last)?).map_err(|e| drivers.last.refused(&e))?;
    let path = drivers.last.path.join(&name);
    let folder = Step {
        fd: beneath(&drivers.last.fd, name.as_str(), FOLDER)
            .map_err(|e| CardError::Driver(format!("{}: {e}", path.display())))?,
        path,
    };
    folder.owned(owners)?;
    let [core, cuda] = LIB_FILES;
    let [driver, dma, code] = DRIVER_FILES;
    let files = [
        take(&lib.last, core, owners)?,
        take(&lib.last, cuda, owners)?,
        take(&folder, driver, owners)?,
        take(&folder, dma, owners)?,
        take(&folder, code, owners)?,
    ];
    Ok((name, files))
}

/// Whether `paths` are the five files, in their order, of one driver's folder.
pub(super) fn are_the_five(paths: &[&Path]) -> bool {
    let [_, _, driver, _, _] = paths else {
        return false;
    };
    let folder = driver.parent().and_then(Path::file_name);
    let Some(name) = folder.and_then(|n| plain_name(n.as_encoded_bytes())) else {
        return false;
    };
    let own = Path::new(DRIVERS_DIR).join(name);
    let lib = LIB_FILES.map(|f| Path::new(LIB_DIR).join(f));
    let want = lib.into_iter().chain(DRIVER_FILES.map(|f| own.join(f)));
    want.eq(paths.iter().copied())
}

impl Card {
    /// What the `infer.load` entry says of the driver: the name of its folder, and the SHA-256 of
    /// each of the five files by the file's name.
    #[must_use]
    pub fn load_args(&self) -> [(&'static str, serde_json::Value); 2] {
        let named = |file: &DriverFile| {
            let name = file.path.file_name().unwrap_or(file.path.as_os_str());
            let hash = file.digest.as_hex().into();
            (name.to_string_lossy().into_owned(), hash)
        };
        let files: serde_json::Map<_, _> = self.files.iter().map(named).collect();
        [
            ("driver", self.folder.as_str().into()),
            ("driver_files", files.into()),
        ]
    }

    /// Looks at the device again on the host, after `podman create`: it is still the one that was
    /// checked. Blocking.
    ///
    /// # Errors
    /// [`CardError::Unsupported`] if it is another one, or cannot be looked at.
    pub fn recheck_host(&self) -> Result<(), CardError> {
        self.device_at(Path::new(DEVICE))
    }

    /// [`recheck_host`](Self::recheck_host) at `path`.
    fn device_at(&self, path: &Path) -> Result<(), CardError> {
        self.same_device(pin_device(path)?, &path.display().to_string())
    }

    /// `found`, which `at` names, is the device that was checked.
    fn same_device(&self, found: DevicePin, at: &str) -> Result<(), CardError> {
        if found == self.device {
            Ok(())
        } else {
            let why = format!("{at}: not the device that was checked");
            Err(CardError::Unsupported(why))
        }
    }

    /// Compares the device and the five files with what the container has at their paths, after
    /// `podman init` and before anything runs in it: each is the object that was checked, and each
    /// file is hashed again. `proc_dir` is the held `/proc/<pid>` of the container's init. Blocking,
    /// and only within the limit of a look, as [`find_card`].
    ///
    /// # Errors
    /// [`CardError::Unsupported`] for the device, [`CardError::Driver`] for the first file that is
    /// another one, has other content, or cannot be read, [`CardError::Memory`] if that is for want
    /// of the kernel's memory; [`CardError::Container`] if the container's root cannot be opened,
    /// or no longer when one of these is found.
    pub fn check_in_container(&self, _: &Looking, proc_dir: impl AsFd) -> Result<(), CardError> {
        self.check_at(proc_dir, Path::new(DEVICE))
    }

    /// [`check_in_container`](Self::check_in_container) with the device at `device`.
    fn check_at(&self, proc_dir: impl AsFd, device: &Path) -> Result<(), CardError> {
        in_container(proc_dir, |root| {
            let at = inside(device);
            self.same_device(pin(in_root(root, device, ENTRY), &at)?, &at)?;
            self.files_in(root)
        })
    }

    /// The five files at their paths in `root`.
    fn files_in(&self, root: &OwnedFd) -> Result<(), CardError> {
        self.files.iter().try_for_each(|file| file.same_in(root))
    }
}

impl DriverFile {
    /// What is at its path in `root` is this file, with the content that was checked.
    fn same_in(&self, root: &OwnedFd) -> Result<(), CardError> {
        let refused = |why: &str| CardError::Driver(format!("{}: {why}", inside(&self.path)));
        let open = |flags| {
            let fd = in_root(root, &self.path, flags).map_err(|e| refused(&e.to_string()))?;
            let st = rustix::fs::fstat(&fd).map_err(|e| refused(&e.to_string()))?;
            if (st.st_dev, st.st_ino) == (self.dev, self.ino) {
                Ok((fd, st))
            } else {
                Err(refused("not the file that was checked"))
            }
        };
        // Looked at first: to open another thing, a device say, could do something by itself.
        open(ENTRY)?;
        let (fd, st) = open(OFlags::NONBLOCK)?;
        let size = file_size(&st).map_err(|e| refused(&e))?;
        let digest = hash(std::fs::File::from(fd), size).map_err(|e| e.of(&inside(&self.path)))?;
        if digest == self.digest {
            Ok(())
        } else {
            Err(refused("other content than when it was checked"))
        }
    }
}

/// Runs `compare` on the root of the container whose init's `/proc/<pid>` is `proc_dir`. When it
/// refuses, the root is opened once more: a container that has ended meanwhile has lost its
/// mounts, so what was found there says nothing about the driver, and the refusal names that.
fn in_container(
    proc_dir: impl AsFd,
    compare: impl FnOnce(&OwnedFd) -> Result<(), CardError>,
) -> Result<(), CardError> {
    let root = || {
        sally_core::fd::openat(&proc_dir, "root", FOLDER, Mode::empty())
            .map_err(|e| CardError::Container(e.to_string()))
    };
    compare(&root()?).map_err(|e| root().err().unwrap_or(e))
}

/// How a refusal names `path` in the container.
fn inside(path: &Path) -> String {
    format!("{} in the container", path.display())
}

/// Opens `path` with `root` for its `/`, through no link. It crosses mounts: each of these things
/// is a bind of its own there.
fn in_root(root: &OwnedFd, path: &Path, flags: OFlags) -> rustix::io::Result<OwnedFd> {
    let resolve = NO_LINKS.union(ResolveFlags::IN_ROOT);
    sally_core::fd::openat2(root, path, flags, Mode::empty(), resolve)
}

/// The device at `path`, with no link anywhere on the way.
fn pin_device(path: &Path) -> Result<DevicePin, CardError> {
    let opened = sally_core::fd::openat2(rustix::fs::CWD, path, ENTRY, Mode::empty(), NO_LINKS);
    pin(opened, &path.display().to_string())
}

/// The identity of the character device that was `opened`, which `at` names.
fn pin(opened: rustix::io::Result<OwnedFd>, at: &str) -> Result<DevicePin, CardError> {
    let refused = |why: &str| CardError::Unsupported(format!("{at}: {why}"));
    let st = opened
        .and_then(rustix::fs::fstat)
        .map_err(|e| refused(&e.to_string()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
        return Err(refused("not a character device"));
    }
    Ok(DevicePin {
        dev: st.st_dev,
        ino: st.st_ino,
        rdev: st.st_rdev,
    })
}

/// No link is followed, whichever part of the path it is.
const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);
/// As [`NO_LINKS`], beneath the descriptor and on its mount.
const BENEATH: ResolveFlags = NO_LINKS
    .union(ResolveFlags::BENEATH)
    .union(ResolveFlags::NO_XDEV);
/// To hold a folder: to look into it needs search permission, and nothing is read through it.
const FOLDER: OFlags = OFlags::PATH.union(OFlags::DIRECTORY);
/// To look at an entry, whatever it is: a link itself.
const ENTRY: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW);

/// Opens `name` beneath `dir`, on its mount, through no link: one is `ELOOP`, but for [`ENTRY`].
fn beneath(
    dir: &OwnedFd,
    name: impl rustix::path::Arg,
    flags: OFlags,
) -> rustix::io::Result<OwnedFd> {
    sally_core::fd::openat2(dir, name, flags, Mode::empty(), BENEATH)
}

/// One folder that is held open, and its path for a refusal.
#[derive(Debug)]
struct Step {
    path: PathBuf,
    fd: OwnedFd,
}

impl Step {
    fn refused(&self, why: &str) -> CardError {
        CardError::Driver(format!("{}: {why}", self.path.display()))
    }

    /// The folder is one of `owners`' and nobody else can write it.
    fn owned(&self, owners: &[u32]) -> Result<(), CardError> {
        let st = rustix::fs::fstat(&self.fd).map_err(|e| self.refused(&e.to_string()))?;
        owned(&st, owners).map_err(|why| self.refused(why))
    }
}

/// A path walked from `/` by descriptors: the folder itself, and every folder above it.
#[derive(Debug)]
struct Walk {
    above: Vec<Step>,
    last: Step,
}

/// Opens `/` and then each folder of `path` beneath the one before, following no link.
fn walk(path: &Path) -> Result<Walk, CardError> {
    let refused = |at: &Path, e: Errno| CardError::Unsupported(format!("{}: {e}", at.display()));
    let root = PathBuf::from("/");
    let fd = sally_core::fd::open(&root, FOLDER, Mode::empty()).map_err(|e| refused(&root, e))?;
    let mut above = Vec::new();
    let mut last = Step { path: root, fd };
    for part in path.components() {
        let name = match part {
            Component::RootDir => continue,
            Component::Normal(name) => name,
            _ => return Err(refused(path, Errno::INVAL)),
        };
        let at = last.path.join(name);
        let fd = sally_core::fd::openat2(&last.fd, name, FOLDER, Mode::empty(), NO_LINKS)
            .map_err(|e| refused(&at, e))?;
        above.push(std::mem::replace(&mut last, Step { path: at, fd }));
    }
    Ok(Walk { above, last })
}

/// The folder walked to is a mount of its own, of type `want`.
fn own_mount(walked: &Walk, want: &str) -> Result<(), CardError> {
    let at = walked.last.path.display();
    let refused = |why: String| CardError::Unsupported(format!("{at}: {why}"));
    let id = |step: &Step| mount_id_of(step.fd.as_fd()).map_err(|e| refused(e.to_string()));
    let parent = walked
        .above
        .last()
        .ok_or_else(|| refused("no folder is above it".to_owned()))?;
    if id(&walked.last)? == id(parent)? {
        return Err(refused(format!(
            "no mount of its own, and one of type {want} is wanted"
        )));
    }
    let have = mounted_fs_type(walked.last.fd.as_fd()).map_err(|e| refused(e.to_string()))?;
    if have == want {
        Ok(())
    } else {
        Err(refused(format!(
            "a mount of type {have}, and {want} is wanted"
        )))
    }
}

/// Whether what `st` shows belongs to one of `owners`, and only they can write it.
fn owned(st: &Stat, owners: &[u32]) -> Result<(), &'static str> {
    if !owners.contains(&st.st_uid) {
        Err("not owned by root")
    } else if st.st_mode & OTHERS_WRITE != 0 {
        Err("writable by group or others")
    } else {
        Ok(())
    }
}

/// A folder that has the first of [`DRIVER_FILES`], and which of the others it lacks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    name: Vec<u8>,
    lacks: Vec<&'static str>,
}

/// The folders in `drivers` that have the first of [`DRIVER_FILES`]. The listing is read with
/// [`RawDir`]: `Dir` takes an `ENOENT` in the middle for the end, and a list that was cut so would
/// hide a second folder.
fn with_first(drivers: &Step) -> Result<Vec<Found>, CardError> {
    let refused = |e: Errno| drivers.refused(&e.to_string());
    let mut found = Vec::new();
    // `.` of the held folder is that folder, now open to be listed.
    let list = beneath(&drivers.fd, ".", OFlags::DIRECTORY).map_err(refused)?;
    let mut buf = Vec::with_capacity(LISTING);
    let mut entries = RawDir::new(list, buf.spare_capacity_mut());
    let mut seen = 0_usize;
    while let Some(entry) = entries.next() {
        let entry = entry.map_err(refused)?;
        seen = seen.saturating_add(1);
        if seen > MAX_ENTRIES {
            return Err(drivers.refused(&format!("more than {MAX_ENTRIES} entries")));
        }
        let name = entry.file_name();
        let lacks = lacks(&drivers.fd, name).map_err(|e| {
            let name = name.to_string_lossy();
            CardError::Driver(format!("{}/{name}: {e}", drivers.path.display()))
        })?;
        if let Some(lacks) = lacks {
            found.push(Found {
                name: name.to_bytes().to_vec(),
                lacks,
            });
        }
    }
    Ok(found)
}

/// What the entry `name` of `drivers` lacks of [`DRIVER_FILES`]; `None` if it is no folder, or a
/// link, or lacks the first. The kind comes from the open, not from the listing. An error is a
/// folder that cannot be looked into: one that was listed and is gone, or is another mount, too.
/// One that goes after its open lacks the first: it was emptied before, so it is not a second one.
fn lacks(drivers: &OwnedFd, name: &CStr) -> rustix::io::Result<Option<Vec<&'static str>>> {
    if matches!(name.to_bytes(), b"." | b"..") {
        return Ok(None);
    }
    let folder = match beneath(drivers, name, FOLDER) {
        Ok(fd) => fd,
        Err(Errno::NOTDIR | Errno::LOOP) => return Ok(None),
        Err(e) => return Err(e),
    };
    let [first, others @ ..] = DRIVER_FILES;
    if !holds(&folder, first)? {
        return Ok(None);
    }
    let mut lacks = Vec::new();
    for other in others {
        if !holds(&folder, other)? {
            lacks.push(other);
        }
    }
    Ok(Some(lacks))
}

/// Whether `folder` has an entry `name`, whatever it is: a link counts and is not followed.
fn holds(folder: &OwnedFd, name: &str) -> rustix::io::Result<bool> {
    match beneath(folder, name, ENTRY) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The name of the one folder in `found` that lacks nothing, if its name is a plain one. The error
/// names folders as they are, each whole: what shows it escapes it.
fn pick(found: &[Found]) -> Result<String, String> {
    let whole: Vec<&Found> = found.iter().filter(|f| f.lacks.is_empty()).collect();
    match (whole.as_slice(), found) {
        ([one], _) => plain_name(&one.name).map(str::to_owned).ok_or_else(|| {
            format!(
                "a driver's folder is named with 1 to {MAX_NAME} letters, digits, '.', '_' and \
                 '-', and this one is not: {}",
                shown(one)
            )
        }),
        ([], []) => Err(format!("no folder holds {}", first_file())),
        ([], _) => Err(format!(
            "no folder holds all of the driver's files: {}",
            listed(found, |f| format!(
                "{} lacks {}",
                shown(f),
                f.lacks.join(" and ")
            ))
        )),
        (many, _) => Err(format!(
            "{} folders hold all of the driver's files: {}",
            many.len(),
            listed(many, |f| shown(f))
        )),
    }
}

/// The first of [`DRIVER_FILES`].
const fn first_file() -> &'static str {
    let [first, ..] = DRIVER_FILES;
    first
}

/// `name` as text if a driver's folder can have it: 1 to [`MAX_NAME`] ASCII letters and digits,
/// `.`, `_` and `-`.
fn plain_name(name: &[u8]) -> Option<&str> {
    let plain = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    if name.is_empty() || name.len() > MAX_NAME || !name.iter().all(plain) {
        return None;
    }
    std::str::from_utf8(name).ok()
}

fn shown(found: &Found) -> String {
    String::from_utf8_lossy(&found.name).into_owned()
}

/// The first [`MAX_SHOWN`] of `items`, each as `text` says it, and how many more there are.
fn listed<T>(items: &[T], text: impl Fn(&T) -> String) -> String {
    let named: Vec<String> = items.iter().take(MAX_SHOWN).map(text).collect();
    let rest = items.len().saturating_sub(named.len());
    let more = match rest {
        0 => String::new(),
        n => format!(", and {n} more"),
    };
    format!("{}{more}", named.join(", "))
}

/// The file `name` in `folder`: opened, checked on that descriptor, and hashed.
fn take(folder: &Step, name: &str, owners: &[u32]) -> Result<DriverFile, CardError> {
    let path = folder.path.join(name);
    let refused = |why: &str| CardError::Driver(format!("{}: {why}", path.display()));
    let open = |flags| {
        let fd = beneath(&folder.fd, name, flags).map_err(|e| refused(&e.to_string()))?;
        let st = rustix::fs::fstat(&fd).map_err(|e| refused(&e.to_string()))?;
        let size = file_size(&st).map_err(|e| refused(&e))?;
        Ok((fd, st, size))
    };
    // Looked at first: to open another thing, a device say, could do something by itself. Then
    // read-only (0) and NONBLOCK, and judged again: what is opened now could be another thing.
    open(ENTRY)?;
    let (fd, st, size) = open(OFlags::NONBLOCK)?;
    owned(&st, owners).map_err(refused)?;
    let digest = hash(std::fs::File::from(fd), size);
    let digest = digest.map_err(|e| e.of(&path.display().to_string()))?;
    Ok(DriverFile {
        dev: st.st_dev,
        ino: st.st_ino,
        digest,
        path,
    })
}

/// The size of a file that may be hashed: a regular one of at most [`MAX_FILE`] bytes.
fn file_size(st: &Stat) -> Result<u64, String> {
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("not a regular file".to_owned());
    }
    match u64::try_from(st.st_size) {
        Ok(size) if size <= MAX_FILE => Ok(size),
        _ => Err(format!("larger than {MAX_FILE} bytes")),
    }
}

/// Why a file has no hash, in the kernel's words where it said something.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Unhashed {
    /// The kernel had no memory for a read of it, once more than is waited for.
    Memory(String),
    /// Any other error, or another length.
    Driver(String),
}

impl Unhashed {
    /// The refusal of the file that `at` names.
    fn of(self, at: &str) -> CardError {
        match self {
            Self::Memory(why) => CardError::Memory(format!("{at}: {why}")),
            Self::Driver(why) => CardError::Driver(format!("{at}: {why}")),
        }
    }
}

/// The SHA-256 of `file`, which must hold exactly `size` bytes: at most one more is read, never
/// the rest of a file that grows.
fn hash(file: impl std::io::Read, size: u64) -> Result<Digest, Unhashed> {
    hash_waiting(file, size, MEMORY_WAIT)
}

/// [`hash`] with `wait` after a read that the kernel had no memory for. The `9p` mount wants its
/// buffer in one piece, and there may be none at that moment on a computer with much memory
/// available. Such a read has moved nothing on, so the next one reads at the same place.
fn hash_waiting(file: impl std::io::Read, size: u64, wait: Duration) -> Result<Digest, Unhashed> {
    let mut file = file.take(size.saturating_add(1));
    let mut waits = std::iter::repeat_n(wait, MEMORY_WAITS);
    let mut hasher = Hasher::default();
    let mut buf = vec![0; CHUNK];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(buf.get(..n).unwrap_or_default()),
            Err(e) if Errno::from_io_error(&e) == Some(Errno::NOMEM) => {
                let wait = waits.next();
                std::thread::sleep(wait.ok_or_else(|| Unhashed::Memory(e.to_string()))?);
            }
            Err(e) => return Err(Unhashed::Driver(e.to_string())),
        }
    }
    if hasher.bytes() == size {
        Ok(hasher.finish())
    } else {
        let why = "another length when it was read than before";
        Err(Unhashed::Driver(why.to_owned()))
    }
}

#[cfg(test)]
#[path = "card_tests.rs"]
mod tests;
