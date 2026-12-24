//! Probes for the broker's connect to an inference instance's `infer.sock` (PROBE_NOTES, "The
//! connect to an instance's socket"). Each launches an instance whose stand-in engine listens on
//! `infer.sock` in the role's tmpfs (the red-team probe's `listen` mode), prints what it sees, and
//! asserts the basics, so a run on another kernel checks the same. RT-INF-06's container legs
//! are here too (`rt_inf_06_…`): the stand-in plants an object at the socket's name, holds it,
//! then listens there; the launcher's connect refuses the object, and reaches the engine once it
//! listens (the in-test control). Its owner and swap legs are unit tests in
//! `sandbox/connect_tests.rs`.
//!
//! The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};
use sallyd::sandbox::{ImageRef, RoleRunning};

mod common;
use common::container::*;

/// The socket, beneath the container's root.
const SOCK: &str = "run/sallyport/infer.sock";

/// A test image whose `llama-server` runs `before` (shell lines), then listens on `infer.sock`.
/// With `handoff`, a background process listens and hands the socket to its child before it
/// exits (the init reaps it), while the engine's own process stays.
fn listening_image(before: &str, handoff: bool) -> ImageRef {
    let bin = "/usr/local/bin/llama-server";
    let listen = if handoff {
        format!("({PROBE} listen /{SOCK} handoff &); exec sleep 2147483647")
    } else {
        format!("exec {PROBE} listen /{SOCK}")
    };
    image_with(&format!(
        "RUN echo '#!/bin/sh' > {bin} && echo '{before}' >> {bin} && echo '{listen}' >> {bin}\n"
    ))
}

/// Launches an instance on `image`, in the session `tag` made live for it.
async fn instance(x: &Lx, tag: &str, image: ImageRef) -> RoleRunning {
    x.live_session(tag);
    let mut req = x.inference(x.model(), tag);
    req.image = as_engine(image);
    x.launcher.launch_inference(req).await.unwrap()
}

/// `/proc/<pid>/root` of the instance's init, as the broker opens it.
fn root(i: &RoleRunning) -> OwnedFd {
    sally_core::fd::open(
        format!("/proc/{}/root", i.init_pid()).as_str(),
        OFlags::PATH | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .unwrap()
}

/// `rel` beneath `root`, every component resolved inside it, no link followed: an `O_PATH` fd.
fn beneath(root: &OwnedFd, rel: &str) -> rustix::io::Result<OwnedFd> {
    sally_core::fd::openat2(
        root,
        rel,
        OFlags::PATH | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
}

/// Waits until `rel` exists beneath `root`, at most 10 s.
fn appears(root: &OwnedFd, rel: &str) -> OwnedFd {
    let began = Instant::now();
    loop {
        if let Ok(fd) = beneath(root, rel) {
            return fd;
        }
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "{rel} never appeared"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Connects to the object `handle` names, through the broker's own descriptor link.
fn connect(handle: &OwnedFd) -> std::io::Result<UnixStream> {
    UnixStream::connect(format!("/proc/self/fd/{}", handle.as_raw_fd()))
}

/// Probe a: the socket opened beneath the init's root with no link followed is a socket, and a
/// connect through that handle reaches the engine (it answers "1"). Also probe d, as the broker
/// sees it: the owner and mode of the socket and of its tmpfs directory.
#[test]
fn the_socket_opened_beneath_the_init_root_is_reached_through_its_handle() {
    rt().block_on(async {
        let x = Lx::new();
        let i = instance(&x, "i-sock", listening_image("true", false)).await;
        let root = root(&i);
        let handle = appears(&root, SOCK);
        let st = rustix::fs::fstat(&handle).unwrap();
        let dir = rustix::fs::fstat(beneath(&root, "run/sallyport").unwrap()).unwrap();
        println!(
            "probe a/d: socket {:o} {}:{}; directory {:o} {}:{}",
            st.st_mode, st.st_uid, st.st_gid, dir.st_mode, dir.st_uid, dir.st_gid
        );
        assert_eq!(
            rustix::fs::FileType::from_raw_mode(st.st_mode),
            rustix::fs::FileType::Socket
        );
        let mut s = connect(&handle).unwrap();
        let mut b = [0u8; 1];
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"1");
        let peer = rustix::net::sockopt::socket_peercred(&s).unwrap();
        println!(
            "probe a: peer uid {} gid {} pid {}",
            peer.uid.as_raw(),
            peer.gid.as_raw(),
            peer.pid.as_raw_nonzero()
        );
        assert_eq!(
            peer.uid.as_raw(),
            st.st_uid,
            "the peer is the socket's owner"
        );
        // The launcher's own connect: the user's ids, through the instance's init root.
        let ids = sallyd::sandbox::UserIds {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        };
        let mut s = x.launcher.connect_instance(&i, ids).await.unwrap();
        tokio::io::AsyncReadExt::read_exact(&mut s, &mut b)
            .await
            .unwrap();
        assert_eq!(&b, b"1");
        x.launcher.stop_role(i).await.unwrap();
    });
}

/// The pid, uid and gid the peer credentials of a new connection through `handle` name, once
/// the engine has answered on it.
fn answered_by(handle: &OwnedFd) -> (i32, u32, u32) {
    let mut s = connect(handle).unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).unwrap();
    let peer = rustix::net::sockopt::socket_peercred(&s).unwrap();
    let pid = peer.pid.as_raw_nonzero().get();
    (pid, peer.uid.as_raw(), peer.gid.as_raw())
}

/// Probe c: when the process that listened has exited and a child accepts, the peer
/// credentials still name the listener, recorded at `listen`: its uid and gid (the user's),
/// and its pid, which no process has any more.
#[test]
fn the_peer_credentials_after_the_listener_exited() {
    rt().block_on(async {
        let x = Lx::new();
        let i = instance(&x, "i-hand", listening_image("true", true)).await;
        let root = root(&i);
        let handle = appears(&root, SOCK);
        // Time for the listener to listen and hand over.
        std::thread::sleep(Duration::from_millis(500));
        let (listener, ..) = answered_by(&handle);
        let began = Instant::now();
        while std::path::Path::new(&format!("/proc/{listener}")).exists() {
            assert!(
                began.elapsed() < Duration::from_secs(10),
                "the listener, pid {listener}, never exited"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        let peer = answered_by(&handle);
        println!("probe c: the listener is gone; peer pid, uid, gid {peer:?}");
        let ids = user_ids();
        assert_eq!(peer, (listener, ids.uid, ids.gid));
        x.launcher.stop_role(i).await.unwrap();
    });
}

/// The free space of the filesystem `path` is on, in bytes.
fn free_at(path: &std::path::Path) -> u64 {
    let v = rustix::fs::statvfs(path).unwrap();
    v.f_bavail * v.f_frsize
}

/// The shared memory (tmpfs pages included) charged to the memory cgroup of `pid`, in bytes.
fn shmem_of(pid: u32) -> u64 {
    let groups = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    let own = groups.lines().find_map(|l| l.strip_prefix("0::/")).unwrap();
    let stat = std::path::Path::new("/sys/fs/cgroup")
        .join(own)
        .join("memory.stat");
    let stat = std::fs::read_to_string(stat).unwrap();
    let shmem = stat.lines().find_map(|l| l.strip_prefix("shmem "));
    shmem.unwrap().parse().unwrap()
}

/// [`shmem_of`] `pid` once `settled` accepts it, or what it is after 10 s: the kernel gathers a
/// cgroup's counters with a delay of up to some seconds.
fn shmem_once(pid: u32, settled: impl Fn(u64) -> bool) -> u64 {
    let began = Instant::now();
    loop {
        let now = shmem_of(pid);
        if settled(now) || began.elapsed() > Duration::from_secs(10) {
            return now;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The size of the socket tmpfs, all of which the fill below takes.
const TMPFS_BYTES: u64 = 64 << 10;

/// How often the fill is made and removed for the host's free space. Every other test and build
/// may use the host's disk too, so one pair of readings can move for their sake alone; the middle
/// one of nine cannot, and it would follow a fill that took the host's space.
const ROUNDS: usize = 9;

/// Removes the file `fill` in `sockets`, which takes that whole tmpfs, and answers how many bytes
/// `host`'s filesystem has gained over the two readings right beside the removal. Control: the
/// tmpfs itself gains the whole fill.
fn gained_at_removal(sockets: &std::path::Path, host: &std::path::Path) -> i64 {
    let (own_full, host_full) = (free_at(sockets), free_at(host));
    std::fs::remove_file(sockets.join("fill")).unwrap();
    let (host_after, own_after) = (free_at(host), free_at(sockets));
    assert_eq!((own_full, own_after), (0, TMPFS_BYTES), "control: the fill");
    host_after.checked_signed_diff(host_full).unwrap()
}

/// RT-INF-06 (f), and probes d (inside) and e: the engine's socket tmpfs is bounded inside (a
/// 256 KiB write fails `No space left on device`), is a mount of its own, and what fills it is
/// charged to the instance and takes nothing from the host runtime directory. The engine
/// leaves the fill in place; the test removes it through the init's root, so each reading with
/// it and without it is taken right beside the removal, then fills it again itself, to read the
/// host's space more than once ([`ROUNDS`]). Controls, in-test: a 32 KiB write into
/// it first succeeds, and the tmpfs's own free space grows by the fill at the same removal.
#[test]
fn rt_inf_06_the_socket_tmpfs_is_bounded_inside_and_its_own() {
    rt().block_on(async {
        let x = Lx::new();
        // The results go to /tmp: the socket tmpfs is full, and stays so.
        let fill = "s=$(stat -c \"%u:%g %a\" /run/sallyport; id -u); \
                    dd if=/dev/zero of=/run/sallyport/fill bs=4096 count=8 2>/dev/null; c=$?; \
                    rm -f /run/sallyport/fill; \
                    e=$(dd if=/dev/zero of=/run/sallyport/fill bs=4096 count=64 2>&1); r=$?; \
                    echo \"$s control=$c rc=$r $e\" > /tmp/fill.txt";
        let i = instance(&x, "i-fill", listening_image(fill, false)).await;
        let root = root(&i);
        appears(&root, SOCK);
        let inside = std::path::PathBuf::from(format!("/proc/{}/root", i.init_pid()));
        let out = std::fs::read_to_string(inside.join("tmp/fill.txt")).unwrap();
        let sockets = inside.join("run/sallyport");
        let charged = shmem_once(i.init_pid(), |now| now >= TMPFS_BYTES);
        let mut gains = vec![gained_at_removal(&sockets, &x.xdg)];
        let uncharged = shmem_once(i.init_pid(), |now| now + TMPFS_BYTES <= charged);
        while gains.len() < ROUNDS {
            std::fs::write(sockets.join("fill"), vec![0; TMPFS_BYTES as usize]).unwrap();
            gains.push(gained_at_removal(&sockets, &x.xdg));
        }
        println!(
            "probe e: shmem of the instance {charged} with the fill, {uncharged} without; the \
             host runtime dir gained {gains:?} at each removal"
        );
        assert!(
            uncharged + TMPFS_BYTES <= charged,
            "the fill was not charged to the instance: {charged} with it, {uncharged} without"
        );
        gains.sort_unstable();
        assert!(
            gains[ROUNDS / 2] < TMPFS_BYTES as i64 / 2,
            "the fill took the host's space: it gained {gains:?} at each removal"
        );
        // The tmpfs is the container's own mount: not the host runtime directory's filesystem.
        let dir = rustix::fs::fstat(beneath(&root, "run/sallyport").unwrap()).unwrap();
        let host = rustix::fs::stat(&x.xdg).unwrap();
        let fs = rustix::fs::fstatfs(beneath(&root, "run/sallyport").unwrap()).unwrap();
        println!(
            "probe d (inside) and e: {}; tmpfs dev {} type {:#x} blocks {}; host runtime dir dev {}",
            out.replace('\n', " "),
            dir.st_dev,
            fs.f_type,
            fs.f_blocks,
            host.st_dev
        );
        assert!(out.contains("control=0 "), "control: a small write succeeds: {out}");
        assert!(!out.contains(" rc=0 "), "the fill failed inside: {out}");
        assert!(out.contains("No space left"), "{out}");
        assert_ne!(dir.st_dev, host.st_dev);
        x.launcher.stop_role(i).await.unwrap();
    });
}

/// How long a planting stand-in holds its object before it listens on the socket's name.
const PLANT_HOLD_SECS: u32 = 8;

/// The user's own ids: the engine's under `keep-id`.
fn user_ids() -> sallyd::sandbox::UserIds {
    sallyd::sandbox::UserIds {
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    }
}

/// An instance whose stand-in plants an object at the socket's name with `plant` (shell),
/// holds it for [`PLANT_HOLD_SECS`], removes it and listens there. Returns once the object is
/// there, with the instance's root.
async fn planted(x: &Lx, tag: &str, plant: &str) -> (RoleRunning, OwnedFd) {
    let before = format!("{plant}; sleep {PLANT_HOLD_SECS}; rm -f /{SOCK}");
    let i = instance(x, tag, listening_image(&before, false)).await;
    let root = root(&i);
    let st = rustix::fs::fstat(appears(&root, SOCK)).unwrap();
    // A plant that failed would leave the engine's own socket: the leg would test nothing.
    assert_ne!(
        rustix::fs::FileType::from_raw_mode(st.st_mode),
        rustix::fs::FileType::Socket,
        "the plant failed"
    );
    (i, root)
}

/// The control of each planting leg: once the engine listens, the launcher's connect reaches
/// it (it answers "1"), within twice the hold.
async fn reached_once_it_listens(x: &Lx, i: &RoleRunning) {
    let began = Instant::now();
    loop {
        if let Ok(mut s) = x.launcher.connect_instance(i, user_ids()).await {
            let mut b = [0u8; 1];
            tokio::io::AsyncReadExt::read_exact(&mut s, &mut b)
                .await
                .unwrap();
            assert_eq!(&b, b"1");
            return;
        }
        let limit = Duration::from_secs(u64::from(PLANT_HOLD_SECS) * 2);
        assert!(
            began.elapsed() < limit,
            "the engine's socket was never reached"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// RT-INF-06 (a): a link at the socket's name naming, by absolute path, a socket the test
/// listens on outside the container is not followed: the connect is refused and the listener
/// gets nothing. Control: in-test, a connect that follows links (the name through
/// `/proc/<pid>/root`) reaches that listener; and the launcher's connect reaches the engine
/// once it listens.
#[test]
fn rt_inf_06_a_link_at_the_socket_name_is_not_followed() {
    rt().block_on(async {
        let x = Lx::new();
        // In the fixture's own directory, removed with it.
        let outside = x.xdg.join("inf06.sock").display().to_string();
        assert!(!outside.contains([' ', '\'', '"', '\\']), "{outside:?}");
        let listener = std::os::unix::net::UnixListener::bind(&outside).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (i, _root) = planted(&x, "i-link", &format!("ln -s {outside} /{SOCK}")).await;
        let e = x
            .launcher
            .connect_instance(&i, user_ids())
            .await
            .unwrap_err();
        assert_eq!(
            e,
            sallyd::sandbox::ConnectError::NotSocket(FileType::Symlink)
        );
        let nothing = listener.accept().map(drop).unwrap_err();
        assert_eq!(nothing.kind(), std::io::ErrorKind::WouldBlock, "{nothing}");
        // Control: following the link reaches the outside listener.
        let following = format!("/proc/{}/root/{SOCK}", i.init_pid());
        let _c = UnixStream::connect(&following).unwrap();
        listener.set_nonblocking(false).unwrap();
        drop(listener.accept().unwrap());
        reached_once_it_listens(&x, &i).await;
        x.launcher.stop_role(i).await.unwrap();
    });
}

/// RT-INF-06 (b): a regular file at the socket's name is refused. Control: in-test, the
/// launcher's connect reaches the engine once it listens there.
#[test]
fn rt_inf_06_a_regular_file_at_the_socket_name_is_refused() {
    rt().block_on(async {
        let x = Lx::new();
        let (i, _root) = planted(&x, "i-file", &format!("echo x > /{SOCK}")).await;
        let e = x
            .launcher
            .connect_instance(&i, user_ids())
            .await
            .unwrap_err();
        assert_eq!(
            e,
            sallyd::sandbox::ConnectError::NotSocket(FileType::RegularFile)
        );
        reached_once_it_listens(&x, &i).await;
        x.launcher.stop_role(i).await.unwrap();
    });
}

/// RT-INF-06 (b): a FIFO at the socket's name is refused (and nothing blocks on it). The
/// engine's seccomp profile refuses `mknod`, so the test makes the FIFO itself, from outside,
/// in the tmpfs (mode 1777) before the engine listens. Control: in-test, the launcher's connect
/// reaches the engine once it listens there.
#[test]
fn rt_inf_06_a_fifo_at_the_socket_name_is_refused() {
    rt().block_on(async {
        let x = Lx::new();
        let hold = format!("sleep {PLANT_HOLD_SECS}; rm -f /{SOCK}");
        let i = instance(&x, "i-fifo", listening_image(&hold, false)).await;
        let root = root(&i);
        let dir = appears(&root, "run/sallyport");
        rustix::fs::mknodat(
            &dir,
            "infer.sock",
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let e = x
            .launcher
            .connect_instance(&i, user_ids())
            .await
            .unwrap_err();
        assert_eq!(e, sallyd::sandbox::ConnectError::NotSocket(FileType::Fifo));
        reached_once_it_listens(&x, &i).await;
        x.launcher.stop_role(i).await.unwrap();
    });
}
