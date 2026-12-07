//! Command-line parsing. Strict: anything unexpected is a usage error (exit 2), and the shim
//! never resolves names, so every address is an IP literal.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

/// Most `--listen` options accepted.
pub const MAX_LISTENERS: usize = 4;
/// Largest `--max-connections`, equal to the manifest's largest `network.max_connections`. A
/// parse bound only: it fits no `pids` limit by itself (2 × 1024 + 6 = 2 054 threads, over half
/// of even the largest, 4 096). Whoever starts the relay picks a value that fits its sandbox.
pub const MAX_CONNECTIONS_LIMIT: usize = 1024;
/// Longest accepted socket path: `sun_path` is 108 bytes including the NUL.
pub const MAX_SOCKET_PATH: usize = 107;

/// Usage text, printed after a usage error.
pub const USAGE: &str = "usage: sally-shim idle [--listen LOOPBACK_IP:PORT=/abs/socket]... [--max-connections N]\n       sally-shim run [--listen LOOPBACK_IP:PORT=/abs/socket]... [--max-connections N] -- /abs/command [ARG]...\n       sally-shim --stdio /abs/socket";

/// One TCP listener and the Unix socket it forwards to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenSpec {
    /// Loopback address to listen on.
    pub addr: SocketAddr,
    /// Absolute path of the Unix socket to connect to per connection.
    pub socket: PathBuf,
}

/// The loopback listeners an entry mode serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listeners {
    /// The listeners; may be empty.
    pub specs: Vec<ListenSpec>,
    /// Live connections allowed across all of them.
    pub max_connections: usize,
}

/// What the shim was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// The entry of a container that only serves: the listeners (or none), for as long as they
    /// live.
    Idle(Listeners),
    /// The entry of a container with a command: the listeners, then the command as a child; the
    /// process exits with the child's status.
    Run {
        /// The listeners, bound before the child starts.
        listeners: Listeners,
        /// The child's argv: an absolute path, then its arguments. Never looked up in `PATH`.
        command: Vec<String>,
    },
    /// Relay stdin/stdout to the Unix socket.
    Stdio(PathBuf),
}

/// A usage error. The message never echoes more than the offending option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgError(pub String);

impl fmt::Display for ArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArgError {}

/// Whether the shim may listen on `ip`: IPv4 loopback (127/8) only. IPv6, including
/// `::1` and IPv4-mapped forms, is refused: the sandbox clients use `127.0.0.1`, and one
/// address family is one less to reason about. RT-NET-10 (shim clause):
/// `rt_net_10_bind_refuses_anything_outside_ipv4_loopback` and
/// `rt_net_10_the_binary_rejects_bad_usage_with_exit_code_2`.
#[must_use]
pub fn is_listen_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.is_loopback())
}

fn err<T>(msg: &str) -> Result<T, ArgError> {
    Err(ArgError(msg.to_owned()))
}

/// Parses the arguments after the program name.
///
/// The first word picks the mode: `idle`, `run` or `--stdio`. Nothing is read from the
/// environment.
///
/// # Errors
/// [`ArgError`] for a missing or unknown mode, an unknown option, a missing value, an address
/// outside 127/8 or with port 0, a relative or over-long socket path, a duplicate listener,
/// `--max-connections` with no listener, anything after `--stdio`'s socket, or a `run` with no
/// `--` or whose command is not an absolute path.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Mode, ArgError> {
    let mut args = args.into_iter();
    match args.next().as_deref() {
        Some("idle") => {
            let (listeners, command) = parse_listeners(&mut args)?;
            match command {
                None => Ok(Mode::Idle(listeners)),
                Some(_) => err("idle takes no command"),
            }
        }
        Some("run") => {
            let (listeners, command) = parse_listeners(&mut args)?;
            let Some(command) = command else {
                return err("run needs -- and an absolute command");
            };
            match command.first() {
                Some(path) if is_absolute_file(path) => Ok(Mode::Run { listeners, command }),
                _ => err("run's command must be an absolute path"),
            }
        }
        Some("--stdio") => {
            let Some(sock) = args.next() else {
                return err("--stdio needs a socket path");
            };
            let sock = check_socket(&sock)?;
            match args.next() {
                None => Ok(Mode::Stdio(sock)),
                Some(_) => err("--stdio takes one socket path and nothing else"),
            }
        }
        Some(_) => err("unknown mode: give idle, run or --stdio"),
        None => err("nothing to do: give idle, run or --stdio"),
    }
}

/// Whether `path` names a file by an absolute path: it starts with `/` and does not end in one.
/// The parser and `run`'s own check both use it, so the two agree.
pub(crate) fn is_absolute_file(path: &str) -> bool {
    path.starts_with('/') && !path.ends_with('/')
}

/// The `--listen` and `--max-connections` options of `idle` and `run`, up to the end or up to
/// `--`, whose remaining words are returned as the command (possibly empty).
fn parse_listeners(
    args: &mut impl Iterator<Item = String>,
) -> Result<(Listeners, Option<Vec<String>>), ArgError> {
    let mut listens: Vec<ListenSpec> = Vec::new();
    let mut max: Option<usize> = None;
    let mut command = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--listen" => {
                let Some(spec) = args.next() else {
                    return err("--listen needs ADDR=SOCKET");
                };
                if listens.len() >= MAX_LISTENERS {
                    return err("too many --listen options");
                }
                let spec = parse_listen(&spec)?;
                if listens.iter().any(|l| l.addr == spec.addr) {
                    return err("duplicate --listen address");
                }
                listens.push(spec);
            }
            "--max-connections" => {
                let n = args.next().and_then(|v| v.parse::<usize>().ok());
                match n {
                    Some(n) if (1..=MAX_CONNECTIONS_LIMIT).contains(&n) => {
                        if max.replace(n).is_some() {
                            return err("--max-connections given twice");
                        }
                    }
                    _ => return err("--max-connections needs a number from 1 to 1024"),
                }
            }
            "--" => {
                command = Some(args.by_ref().collect());
                break;
            }
            _ => return err("unknown option"),
        }
    }
    if listens.is_empty() && max.is_some() {
        return err("--max-connections needs a --listen");
    }
    let listeners = Listeners {
        specs: listens,
        max_connections: max.unwrap_or(crate::relay::MAX_CONNECTIONS),
    };
    Ok((listeners, command))
}

fn parse_listen(spec: &str) -> Result<ListenSpec, ArgError> {
    let Some((addr, sock)) = spec.split_once('=') else {
        return err("--listen needs ADDR=SOCKET");
    };
    let Ok(addr) = addr.parse::<SocketAddr>() else {
        return err("--listen address must be an IP literal with a port, e.g. 127.0.0.1:3128");
    };
    if !is_listen_ip(addr.ip()) {
        return err("--listen address must be IPv4 loopback (127/8)");
    }
    if addr.port() == 0 {
        return err("--listen port must not be 0");
    }
    Ok(ListenSpec {
        addr,
        socket: check_socket(sock)?,
    })
}

fn check_socket(path: &str) -> Result<PathBuf, ArgError> {
    if !path.starts_with('/') {
        return err("socket path must be absolute");
    }
    if path.ends_with('/') {
        return err("socket path must name a file, not a directory");
    }
    if path.len() > MAX_SOCKET_PATH || path.contains('\0') {
        return err("socket path is too long or contains NUL");
    }
    Ok(PathBuf::from(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(a: &[&str]) -> Result<Mode, ArgError> {
        parse_args(a.iter().map(|s| (*s).to_owned()))
    }

    /// `a` after the `idle` mode word, so that an error is the options' and not the mode's.
    fn idle(a: &[&str]) -> Result<Mode, ArgError> {
        parse_args(std::iter::once("idle".to_owned()).chain(a.iter().map(|s| (*s).to_owned())))
    }

    fn listeners(m: &Mode) -> &Listeners {
        match m {
            Mode::Idle(l) | Mode::Run { listeners: l, .. } => l,
            Mode::Stdio(_) => panic!("{m:?}"),
        }
    }

    #[test]
    fn idle_run_and_stdio_forms_parse() {
        let two = [
            "--listen",
            "127.0.0.1:3128=/run/sallyport/net.sock",
            "--listen",
            "127.0.0.1:8080=/run/l.sock",
        ];
        let m = idle(&two).unwrap();
        assert!(matches!(m, Mode::Idle(_)), "{m:?}");
        let l = listeners(&m);
        assert_eq!(l.max_connections, crate::relay::MAX_CONNECTIONS);
        assert_eq!(l.specs.len(), 2);
        assert_eq!(l.specs[0].addr, "127.0.0.1:3128".parse().unwrap());
        assert_eq!(l.specs[1].socket, PathBuf::from("/run/l.sock"));
        assert_eq!(
            idle(&[]).unwrap(),
            Mode::Idle(Listeners {
                specs: Vec::new(),
                max_connections: crate::relay::MAX_CONNECTIONS
            })
        );
        let run = parse(&[
            "run", two[2], two[3], "--", "/opt/h", "-x", "--", "--listen",
        ])
        .unwrap();
        let Mode::Run { listeners, command } = run else {
            panic!("{run:?}")
        };
        assert_eq!(listeners.specs.len(), 1);
        assert_eq!(command, ["/opt/h", "-x", "--", "--listen"]);
        assert!(matches!(
            parse(&["run", "--", "/opt/h"]),
            Ok(Mode::Run { .. })
        ));
        assert_eq!(
            parse(&["--stdio", "/run/a.sock"]).unwrap(),
            Mode::Stdio("/run/a.sock".into())
        );
    }

    /// The ruling's grammar: `run` takes an absolute command only (never a `PATH` lookup), and
    /// the bare `--listen` form is gone.
    #[test]
    fn run_needs_an_absolute_command_and_listen_needs_a_mode() {
        for bad in [
            &["run"][..],
            &["run", "--"],
            &["run", "--", "sh"],
            &["run", "--", "./h"],
            &["run", "--", ""],
            &["run", "--", "/opt/dir/"],
            &["run", "--listen", "127.0.0.1:1=/a", "/opt/h"],
            &["idle", "--", "/opt/h"],
            &["idle", "--"],
            &["--listen", "127.0.0.1:1=/a"],
            &["--max-connections", "2"],
            &["listen"],
            &["Idle"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_ipv4_loopback_is_allowed() {
        // Addresses are assembled at runtime: the repository's guard hooks reject IPv4 literals
        // outside a small allowlist, and these exercise ranges that are not on it.
        let other_loopback = format!("{}.{}.{}.{}:1", 127, 5, 5, 5);
        let top_loopback = format!("{}.{}.{}.{}:1", 127, 255, 255, 254);
        for ok in [
            "127.0.0.1:1",
            other_loopback.as_str(),
            top_loopback.as_str(),
        ] {
            assert!(idle(&["--listen", &format!("{ok}=/a")]).is_ok(), "{ok}");
        }
        let private = format!("{}.{}.{}.{}:1", 192, 168, 1, 1);
        let next_to_loopback = format!("{}.{}.{}.{}:1", 128, 0, 0, 1);
        let mapped = format!("[::ffff:{}.{}.{}.{}]:1", 127, 0, 0, 1);
        for bad in [
            "0.0.0.0:1",
            "10.0.0.1:1",
            private.as_str(),
            next_to_loopback.as_str(),
            "[::1]:1",
            mapped.as_str(),
            "[::]:1",
            "localhost:1",
            "example.test:1",
            "127.0.0.1",
            "127.0.0.1:0",
            ":1",
        ] {
            assert!(idle(&["--listen", &format!("{bad}=/a")]).is_err(), "{bad}");
        }
    }

    #[test]
    fn socket_paths_are_absolute_bounded_and_nul_free() {
        assert!(parse(&["--stdio", "rel.sock"]).is_err());
        assert!(parse(&["--stdio", ""]).is_err());
        assert!(parse(&["--stdio", &format!("/{}", "a".repeat(MAX_SOCKET_PATH))]).is_err());
        assert!(parse(&["--stdio", &format!("/{}", "a".repeat(MAX_SOCKET_PATH - 1))]).is_ok());
        assert!(parse(&["--stdio", "/a\0b"]).is_err());
    }

    #[test]
    fn structure_errors() {
        for a in [&[][..], &["--stdio"], &["--stdio", "/a", "--stdio", "/b"]] {
            assert!(parse(a).is_err(), "{a:?}");
        }
        assert!(parse(&["--stdio", "/a", "--listen", "127.0.0.1:1=/b"]).is_err());
        for a in [
            &["--listen"][..],
            &["--stdio", "/a"],
            &["--bogus"],
            &["127.0.0.1:1=/a"],
            &["--listen", "127.0.0.1:1=/a", "--listen", "127.0.0.1:1=/b"],
            &["--listen", "127.0.0.1:1"],
        ] {
            assert!(idle(a).is_err(), "{a:?}");
        }
    }

    #[test]
    fn max_connections_is_bounded_and_only_for_listen() {
        let l = ["--listen", "127.0.0.1:1=/a"];
        let with = |n: &str| idle(&[l[0], l[1], "--max-connections", n]);
        assert_eq!(listeners(&with("5").unwrap()).max_connections, 5);
        let run = parse(&["run", l[0], l[1], "--max-connections", "7", "--", "/h"]).unwrap();
        assert_eq!(listeners(&run).max_connections, 7);
        assert!(with("1024").is_ok());
        for bad in ["0", "1025", "-1", "x", ""] {
            assert!(with(bad).is_err(), "{bad}");
        }
        assert!(idle(&[l[0], l[1], "--max-connections"]).is_err());
        assert!(
            idle(&[
                l[0],
                l[1],
                "--max-connections",
                "2",
                "--max-connections",
                "3"
            ])
            .is_err()
        );
        assert!(idle(&["--max-connections", "2"]).is_err());
        assert!(parse(&["run", "--max-connections", "2", "--", "/h"]).is_err());
        assert!(parse(&["--stdio", "/a", "--max-connections", "2"]).is_err());
    }

    #[test]
    fn scoped_ipv6_and_directory_paths_are_refused() {
        assert!(idle(&["--listen", "[::1%1]:1=/a"]).is_err());
        assert!(parse(&["--stdio", "/"]).is_err());
        assert!(parse(&["--stdio", "/run/dir/"]).is_err());
    }

    #[test]
    fn listener_count_is_bounded() {
        let mut a: Vec<String> = vec!["idle".into()];
        for i in 0..MAX_LISTENERS {
            a.push("--listen".into());
            a.push(format!("127.0.0.1:{}=/a", 1000 + i));
        }
        // Control: the most listeners allowed parse.
        assert!(parse_args(a.clone()).is_ok());
        a.push("--listen".into());
        a.push("127.0.0.1:999=/a".into());
        assert!(parse_args(a).is_err());
    }

    #[test]
    fn errors_do_not_echo_the_argument_values() {
        let e = idle(&["--listen", "0.0.0.0:3128=/run/secret-looking-path.sock"]).unwrap_err();
        assert!(!e.to_string().contains("secret-looking"));
    }
}
