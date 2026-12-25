#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};

use super::*;

/// A directory for test sockets short enough for `SUN_LEN` (target/ is too deep, in a mutation
/// run's copy of the tree above all), removed when dropped.
struct SockDir(PathBuf);

impl std::ops::Deref for SockDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for SockDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(group: &str, name: &str) -> SockDir {
    let d = std::env::temp_dir().join(format!("sp-{group}-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir(&d).unwrap();
    SockDir(d)
}

/// What the engine's backend is told of each refusal: which are tried again, and which end it.
#[test]
fn a_refusal_is_told_to_the_backend_as_what_it_is() {
    let peer = ConnectError::Peer { uid: 1, gid: 1 };
    let owner = ConnectError::Owner {
        found: 1,
        expected: 2,
    };
    let task = ConnectError::Task("panicked".into());
    for (e, told) in [
        (ConnectError::Busy, DialError::NotNow),
        (ConnectError::Connect(Errno::CONNREFUSED), DialError::NotNow),
        (ConnectError::Open(Errno::NOENT), DialError::Refused),
        (ConnectError::Open(Errno::LOOP), DialError::Refused),
        (ConnectError::NotSocket(FileType::Fifo), DialError::Refused),
        (owner, DialError::Refused),
        (peer, DialError::Refused),
        (ConnectError::Gone, DialError::Gone),
        (task, DialError::Broker),
        (ConnectError::Root(Errno::ACCESS), DialError::Broker),
        (ConnectError::Open(Errno::MFILE), DialError::Broker),
        (ConnectError::Open(Errno::NFILE), DialError::Broker),
        (ConnectError::Open(Errno::NOMEM), DialError::Broker),
        (ConnectError::Connect(Errno::MFILE), DialError::Broker),
    ] {
        assert_eq!(DialError::from(&e), told, "{e}");
    }
}

/// RT-INF-06, what an entry says of a refusal: the check, by its own name. An absent socket, a
/// connect the kernel refused and the broker's own fault are no check's refusal, and an engine
/// that only does not listen or accept yet has no cause at all.
#[test]
fn a_refusal_is_named_by_its_check() {
    let owner = ConnectError::Owner {
        found: 1,
        expected: 2,
    };
    for (e, check) in [
        (ConnectError::NotSocket(FileType::Symlink), "link"),
        (ConnectError::Open(Errno::LOOP), "link"),
        (ConnectError::Open(Errno::ACCESS), "open"),
        (ConnectError::NotSocket(FileType::Fifo), "type"),
        (owner, "owner"),
        (ConnectError::Peer { uid: 1, gid: 2 }, "peer"),
    ] {
        let Some(Cause::Refused(c)) = Cause::of(&e) else {
            panic!("{e}: not refused");
        };
        assert_eq!(c.as_str(), check, "{e}");
    }
    for (e, cause) in [
        (ConnectError::Open(Errno::NOENT), Some(Cause::Absent)),
        (ConnectError::Connect(Errno::PROTOTYPE), Some(Cause::Kernel)),
        (ConnectError::Task("panicked".into()), Some(Cause::Broker)),
        (ConnectError::Root(Errno::ACCESS), Some(Cause::Broker)),
        (ConnectError::Open(Errno::MFILE), Some(Cause::Broker)),
        (ConnectError::Open(Errno::NFILE), Some(Cause::Broker)),
        (ConnectError::Open(Errno::NOMEM), Some(Cause::Broker)),
        (ConnectError::Connect(Errno::MFILE), Some(Cause::Broker)),
        (ConnectError::Connect(Errno::CONNREFUSED), None),
        (ConnectError::Busy, None),
        (ConnectError::Gone, None),
    ] {
        assert_eq!(Cause::of(&e), cause, "{e}");
    }
}

#[test]
fn a_gone_process_has_no_root_to_open() {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let proc_dir = sally_core::fd::open(
        format!("/proc/{}", child.id()).as_str(),
        OFlags::PATH | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .unwrap();
    child.wait().unwrap();
    assert_eq!(instance_root(&proc_dir).unwrap_err(), ConnectError::Gone);
    // Control: this process's own root opens.
    let me = sally_core::fd::open(
        "/proc/self",
        OFlags::PATH | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .unwrap();
    assert!(instance_root(&me).is_ok());
}

fn me() -> Ids {
    Ids {
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    }
}

fn dir_fd(p: &Path) -> OwnedFd {
    sally_core::fd::open(p, OFlags::PATH | OFlags::DIRECTORY, Mode::empty()).unwrap()
}

/// A listener at `p` that answers its next connection with `byte`, on a thread.
fn answering(p: &Path, byte: u8) -> std::thread::JoinHandle<()> {
    let l = UnixListener::bind(p).unwrap();
    std::thread::spawn(move || {
        if let Ok((mut c, _)) = l.accept() {
            let _ = c.write_all(&[byte]);
        }
    })
}

fn first_byte(mut s: std::os::unix::net::UnixStream) -> u8 {
    // The connect answers a non-blocking stream; this test reads it blocking.
    s.set_nonblocking(false).unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).unwrap();
    b[0]
}

#[test]
fn a_socket_owned_by_the_expected_id_is_checked_and_reached_through_its_handle() {
    let d = scratch("connect", "ok");
    let t = answering(&d.join("infer.sock"), b'1');
    let root = dir_fd(&d);
    let checked = check(&root, "infer.sock", me()).unwrap();
    assert_eq!(first_byte(connect(&checked).unwrap()), b'1');
    t.join().unwrap();
}

#[test]
fn a_link_to_a_socket_is_refused_and_nothing_connects() {
    let d = scratch("connect", "link");
    let outside = scratch("connect", "out");
    let target = outside.join("o.sock");
    let _l = UnixListener::bind(&target).unwrap();
    std::os::unix::fs::symlink(&target, d.join("infer.sock")).unwrap();
    // The last component: the link itself is opened, and it is not a socket.
    let e = check(&dir_fd(&d), "infer.sock", me()).unwrap_err();
    assert_eq!(e, ConnectError::NotSocket(FileType::Symlink));
    // A middle component: the open itself refuses to follow it.
    std::os::unix::fs::symlink(&*outside, d.join("run")).unwrap();
    let e = check(&dir_fd(&d), "run/o.sock", me()).unwrap_err();
    assert_eq!(e, ConnectError::Open(Errno::LOOP));
    // Control: the same socket, named directly, passes.
    assert!(check(&dir_fd(&outside), "o.sock", me()).is_ok());
}

#[test]
fn a_regular_file_and_a_fifo_are_refused() {
    let d = scratch("connect", "kinds");
    std::fs::write(d.join("file"), b"x").unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        d.join("fifo").as_path(),
        rustix::fs::FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let root = dir_fd(&d);
    for (name, found, said) in [
        ("file", FileType::RegularFile, "a regular file, not"),
        ("fifo", FileType::Fifo, "a fifo, not"),
    ] {
        let e = check(&root, name, me()).unwrap_err();
        assert_eq!(e, ConnectError::NotSocket(found), "{name}");
        assert!(e.to_string().contains(said), "{e}");
    }
}

/// A root that cannot be opened for another reason than the instance's end is the broker's or the
/// host's fault, not a refusal of what stands beneath it: here `root` is no directory.
#[test]
fn a_root_that_does_not_open_is_not_the_instances_end() {
    let d = scratch("connect", "root");
    std::fs::write(d.join("root"), b"").unwrap();
    let e = instance_root(&dir_fd(&d)).unwrap_err();
    assert_eq!(e, ConnectError::Root(Errno::NOTDIR));
}

/// RT-INF-06 (c), as a unit test: nothing outside the instance can make a socket in its tmpfs
/// under an id other than the engine's (the engine's id is the user's own, keep-id), so the
/// owner check is shown on a socket the test made, against another expected id. Control:
/// in-test, the same socket against its owner's id passes.
#[test]
fn rt_inf_06_a_socket_owned_by_another_id_is_refused() {
    let d = scratch("connect", "owner");
    let _l = UnixListener::bind(d.join("infer.sock")).unwrap();
    assert!(check(&dir_fd(&d), "infer.sock", me()).is_ok(), "control");
    let other = Ids {
        uid: me().uid.wrapping_add(1),
        gid: me().gid,
    };
    let e = check(&dir_fd(&d), "infer.sock", other).unwrap_err();
    assert_eq!(
        e,
        ConnectError::Owner {
            found: me().uid,
            expected: other.uid
        }
    );
}

/// RT-INF-06 (d): the two-step interface. The name is swapped to another listener between the
/// check and the connect; the connect reaches the checked socket. Control: in-test, a fresh
/// check of the name reaches the swapped-in listener.
#[test]
fn rt_inf_06_a_name_swapped_after_the_check_does_not_move_the_connect() {
    let d = scratch("connect", "swap");
    let name = d.join("infer.sock");
    let checked_one = answering(&name, b'c');
    let checked = check(&dir_fd(&d), "infer.sock", me()).unwrap();
    // The name now names another listener; the checked socket is still bound, unnamed here.
    let aside = d.join("aside.sock");
    std::fs::rename(&name, &aside).unwrap();
    let swapped_in = answering(&name, b's');
    assert_eq!(first_byte(connect(&checked).unwrap()), b'c');
    checked_one.join().unwrap();
    // Control: a fresh check of the name reaches the swapped-in listener.
    let fresh = check(&dir_fd(&d), "infer.sock", me()).unwrap();
    assert_eq!(first_byte(connect(&fresh).unwrap()), b's');
    swapped_in.join().unwrap();
}

/// A listener at `p` with a backlog of 0 that never accepts, its queue filled by connects of
/// its own (kept open in the answer).
fn full_listener(p: &Path) -> (OwnedFd, Vec<OwnedFd>) {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let l = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let addr = SocketAddrUnix::new(p).unwrap();
    rustix::net::bind(&l, &addr).unwrap();
    rustix::net::listen(&l, 0).unwrap();
    let mut queued = Vec::new();
    for _ in 0..16 {
        let c = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        match rustix::net::connect(&c, &addr) {
            Ok(()) => queued.push(c),
            Err(Errno::AGAIN) => return (l, queued),
            Err(e) => panic!("filling the queue: {e}"),
        }
    }
    panic!("a backlog of 0 took 16 connects");
}

/// RT-INF-06 (g): an engine that listens and never accepts does not hold the broker's connect.
#[test]
fn rt_inf_06_a_listener_whose_queue_is_full_is_refused_at_once() {
    let d = scratch("connect", "full");
    let p = d.join("infer.sock");
    let (_l, _queued) = full_listener(&p);
    let checked = check(&dir_fd(&d), "infer.sock", me()).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(connect(&checked).map(drop));
    });
    let answer = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the connect waited on a listener that never accepts");
    assert_eq!(answer.unwrap_err(), ConnectError::Busy);
    // Control: a listener that accepts is reached through the same check.
    let ok = d.join("ok.sock");
    let t = answering(&ok, b'2');
    let checked = check(&dir_fd(&d), "ok.sock", me()).unwrap();
    let s = connect(&checked).unwrap();
    let fd_flags = rustix::io::fcntl_getfd(&s).unwrap();
    assert!(
        fd_flags.contains(rustix::io::FdFlags::CLOEXEC),
        "{fd_flags:?}"
    );
    assert_eq!(first_byte(s), b'2');
    t.join().unwrap();
}

/// RT-INF-06 (h), as a unit test: the peer check at the connect. The listener stays open with the
/// test's own ids; an expected uid off by one, then an expected gid off by one, are each refused.
/// Control: in-test, first, the same checked socket connects with the listener's own ids.
#[test]
fn rt_inf_06_a_peer_with_another_id_is_refused() {
    let d = scratch("connect", "peer");
    let _l = UnixListener::bind(d.join("infer.sock")).unwrap();
    let mut checked = check(&dir_fd(&d), "infer.sock", me()).unwrap();
    assert!(connect(&checked).is_ok(), "control");
    let off_by_one = [
        Ids {
            uid: me().uid.wrapping_add(1),
            gid: me().gid,
        },
        Ids {
            uid: me().uid,
            gid: me().gid.wrapping_add(1),
        },
    ];
    for expect in off_by_one {
        checked.expect = expect;
        let e = connect(&checked).expect_err(&format!("{expect:?} was expected"));
        assert_eq!(
            e,
            ConnectError::Peer {
                uid: me().uid,
                gid: me().gid
            }
        );
    }
}
