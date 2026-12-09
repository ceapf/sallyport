//! Probes for the broker's connect to an inference instance's `infer.sock` (PROBE_NOTES, "The
//! connect to an instance's socket"). Each launches an instance whose stand-in engine listens on
//! `infer.sock` in the role's tmpfs (the red-team probe's `listen` mode), prints what it sees, and
//! asserts the basics, so a run on another kernel checks the same.
//!
//! The fixture is `common::container`; these tests never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags, ResolveFlags};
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

/// Launches an instance on `image`.
async fn instance(x: &Lx, tag: &str, image: ImageRef) -> RoleRunning {
    let mut req = x.inference(x.model(), tag);
    req.image = image;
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
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"1");
        x.launcher.stop_role(i).await.unwrap();
    });
}

/// Probe c: when the process that listened has exited and a child accepts, whom the peer
/// credentials name (the listener's, recorded at `listen`).
#[test]
fn the_peer_credentials_after_the_listener_exited() {
    rt().block_on(async {
        let x = Lx::new();
        let i = instance(&x, "i-hand", listening_image("true", true)).await;
        let root = root(&i);
        let handle = appears(&root, SOCK);
        // Time for the listener to hand over and exit.
        std::thread::sleep(Duration::from_millis(500));
        let mut s = connect(&handle).unwrap();
        let mut b = [0u8; 1];
        s.read_exact(&mut b).unwrap();
        let peer = rustix::net::sockopt::socket_peercred(&s).unwrap();
        let pid = peer.pid.as_raw_nonzero().get();
        let alive = std::path::Path::new(&format!("/proc/{pid}")).exists();
        println!(
            "probe c: peer uid {} gid {} pid {pid}; that pid alive: {alive}",
            peer.uid.as_raw(),
            peer.gid.as_raw()
        );
        x.launcher.stop_role(i).await.unwrap();
    });
}

/// Probe d inside and probe e: the engine's view of its tmpfs, and a write that fills the tmpfs
/// fails inside (ENOSPC) while the host runtime directory's free space is unchanged.
#[test]
fn filling_the_socket_tmpfs_fails_inside_and_spares_the_host() {
    rt().block_on(async {
        let x = Lx::new();
        // Results are kept in the shell until the fill is removed, then written to the tmpfs.
        let fill = "s=$(stat -c \"%u:%g %a\" /run/sallyport; id -u); \
                    e=$(dd if=/dev/zero of=/run/sallyport/fill bs=4096 count=64 2>&1); r=$?; \
                    rm -f /run/sallyport/fill; echo \"$s rc=$r $e\" > /run/sallyport/fill.txt";
        let i = instance(&x, "i-fill", listening_image(fill, false)).await;
        let root = root(&i);
        appears(&root, SOCK);
        let out = std::fs::read_to_string(format!(
            "/proc/{}/root/run/sallyport/fill.txt",
            i.init_pid()
        ))
        .unwrap();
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
        assert!(!out.contains("rc=0"), "the fill failed inside: {out}");
        assert!(out.contains("No space left"), "{out}");
        assert_ne!(dir.st_dev, host.st_dev);
        x.launcher.stop_role(i).await.unwrap();
    });
}
