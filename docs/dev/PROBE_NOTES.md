# Probe notes

Behaviours of the tools Sallyport's tests and sandboxes run on, as probed on the dev host
(Podman 4.9.3 rootless, crun, cgroup v2, busybox in the test image). Add to it as you go: one
line per fact, with where it was found. Check a note again before relying on it after an upgrade.

## Podman and crun

- `/dev/shm` is read-only inside the workspace and harness containers (`sh: can't create
  /dev/shm/…: Read-only file system`). (9a-2, RT-SEC-10)

- A container's limits (`pids.max`, `memory.max`, `memory.swap.max`) sit in
  `/sys/fs/cgroup/<CgroupPath>/container`. `<CgroupPath>` is `podman inspect --format
  '{{.State.CgroupPath}}'`. (6c-2, AG-09) The `libpod-<id>.scope` itself also reads the
  container's limit for `memory.max` on Podman 4.9.3 rootless with crun (the development host and
  the GitHub Ubuntu runner, Nov 2026, #372), not the host default; `pids.max` and
  `memory.swap.max` at the scope were not re-read. Per level: depth 0 (`container`) and depth 1
  (the scope) both read 64 MiB under `runtime.memory` 64 MiB, and the scope counts most of the
  `memory.events` `max` events (CI 29020 against 6 in the leaf; locally about 289000 against 15).
  RT-AG-09's both-limits leg asserts the scope's 64 MiB.
- RT-AG-09's both-limits leg (`runtime.memory` 64 MiB, `runtime.pids` 64, each shell holding
  memory), 51 loaded runs: `memory.events` `max` 4 to 239 and `oom_kill` 1 to 27 in the
  container's cgroup, `pids.events` `max` 33 to 88; the session ran on in all 51. (PR 368) Later
  runs saw `oom_kill` in the container's cgroup on most runs, not every one (PR 373), so the
  leg prints it and does not count it.
- The container init's `/proc/<pid>/cgroup` reads `0::<CgroupPath>/container` from the host, so it
  names that directory directly. There, `pids.events` and `memory.events` are owned by the user,
  mode 0444, and readable from the host. `max` went 0→1 after forks refused at `--pids-limit`,
  and `oom_kill` went 0→1 after an in-container OOM; the container kept running. `pread` at
  offset 0 of a held fd reads the current counts. (Task 12 PR C1, #27.) CI's rootless Podman
  (GitHub's Ubuntu runner) reads them the same way: PR #118's `rust` and `redteam` jobs launched
  sessions, and a launch refuses `cgroup-events` if any step fails.
- Podman mounts `/sys/fs/cgroup` `ro` in a container; `--security-opt unmask=/sys/fs/cgroup` makes
  it `rw`. From inside, a write to `pids.max` or `memory.max` fails `Read-only file system`
  without the flag and `Operation not permitted` with it, and the limit stays. (Podman 4.9.3,
  kernel 6.18 WSL2, alpine, every capability dropped, with and without `--userns=keep-id`, Dec
  2026; the host's cgroup2 is mounted `nsdelegate`. RT-AG-09) Documented by the kernel, not
  probed: that this option is what refuses the write, at the root of the container's own cgroup
  namespace. Not tried: a cgroup2 mounted without it, a container in the host's cgroup namespace,
  GitHub's runner.
- `stat -f -c %T /sys/fs/cgroup` printing `cgroup2fs` agrees with `podman info --format
  '{{.Host.CgroupsVersion}}'` printing `v2` on the dev host (WSL2, `cgroup_no_v1=all`).
  `sally doctor` uses the statfs test, so it needs no podman. (Task 12 PR C2)
- With only `--memory`, swap is unlimited beyond it on cgroup v2 hosts with swap (the OCI config
  showed swap = 2 × memory). Sallyport sets `--memory-swap` equal to `--memory`. (Checkpoint 3)
- On an OOM kill, the container's conmon writes an empty `oom` file into the working directory of
  the podman that *started* the container (`podman exec` does not). Hermetic podman runs from its
  state directory for that reason. (6c-2)
- Memory used by the RT-AG-09 fork bomb (`runtime.memory` 64 MiB, `runtime.pids` 64, no swap):
  `memory.peak` of `<CgroupPath>/container`, read from the host after the bomb's 3 s and before
  the stop, was 20.3, 26.4, 42.5, 45.9 and 49.5 MiB in 5 runs of the test alone, and 37.8, 44.6,
  34.6, 30.8, 45.1, 27.8, 42.8 and 33.1 MiB in 8 runs with 32 busy loops on 32 cores.
  `memory.events` read all zero every time (`max 0`, `oom 0`, `oom_kill 0`). (scratch probe for
  #141, Nov 2026, kernel 6.18 WSL2)
- The same figures from the test's own diagnostic line (`make loaded-repeat`, 23 Nov 2026, on
  PR #282's branch before its fixture change, so with `runtime.memory` 64 MiB; 32 cores,
  54 GiB, kernel 6.18 WSL2, no other worktree testing), read later than the probe above: after
  the wait for the first `pids` entry, just before the no-memory-entry assertion. 50 repeats of
  the bombs binary beside one `make test` pass, all loaded, all passed: `memory.peak` min 14.8,
  median 47.7, max 64.0 MiB; `oom`, `oom_kill` and `oom_group_kill` 0 and `pids.peak` 64 in
  every run. `memory.peak` equalled the limit (67108864) in runs 27 and 34;
  `memory.events` `max` was 4 in run 34 and 0 in every other run (from the run logs; the
  results lines of that run have no `max` column). Two single runs without load the same day:
  55.3 and 64.0 MiB, `max` 0. So the fork bomb's memory use reached `runtime.memory` in 2 of 50
  loaded runs and 1 of 2 unloaded single runs; in one run the kernel counted 4 limit hits that
  reclaim resolved; no OOM kill in any run; no #141 signature recurred. An OOM kill of the fork
  bomb is possible in this fixture and has not been observed. `max` as "the limit was hit and
  reclaim ran" is read from the cgroup v2 documentation, not observed. Not established: why
  these peaks are higher than the probe's above (an unloaded run reached the limit too, so load
  alone does not explain it). The load pass was stopped after the 50th repeat, so it is not a
  complete in-suite sample. Not measured: under memory pressure. (#141)
- The fork-bomb test alone with `runtime.memory` raised to 256 MiB (a scratch edit, reverted):
  `memory.peak` 38.5, 46.2, 44.8, 15.9, 45.1, 42.5, 13.8, 51.0, 44.1 and 45.9 MiB in 10 runs, so
  at most 51.0 MiB; `memory.events` `max`, `oom` and `oom_kill` 0, every run passed. Below the
  64 MiB fixture the probe cannot go: the validator refuses `memory: 32MiB` ("32MiB is outside
  64MiB to 12GiB"), so a forced OOM kill of the fork bomb was not observed. (#141, 23 Nov 2026)
- From PR #282 the fork-bomb test runs with `runtime.memory` 256 MiB (the maintainer's decision
  on #141); the memory bomb and the `/tmp` filler keep 64 MiB. The scratch-probe bullet and the
  `make loaded-repeat` bullet above describe the fork bomb with 64 MiB, the fixture it had
  before; the 256 MiB probe bullet, a scratch edit, ran it alone and unloaded. With 256 MiB in
  the committed test,
  `make loaded-repeat LOADED_REPEATS=10` (23 Nov 2026; 32 cores, 54 GiB, kernel 6.18 WSL2, no
  other worktree testing): 10 loaded, 10 passed; `memory.peak` min 14.4, median 48.8, max
  57.4 MiB; `memory.events` `max`, `oom` and `oom_kill` 0 and `pids.peak` 64 in every run. (#141)
- `userdata/config.json` (`podman inspect --format '{{.OCIConfigPath}}'`) is subuid-owned under
  keep-id: read it with `podman unshare cat`. (6c-2)
- Correction to 6b: hermetic podman (CONTAINERS_CONF, empty XDG_CONFIG_HOME,
  `--default-mounts-file`) still read `$HOME/.config/containers/mounts.conf`; an entry
  `<dir>:/run/secrets/x` became a copy in `<runroot>/overlay-containers/<id>/userdata/run/secrets/x`
  bound read-only. A bare-shell podman without CONTAINERS_CONF did not show it. With `HOME` a
  private empty directory (and `XDG_DATA_HOME` set) it is gone; podman wrote nothing into that
  `HOME` across the sallyd suite (checked empty before every launch). (Task 14)
- Why (Task 14; strace `-f -b execve -e trace=%file` on `podman init`): the spec, and
  with it the `mounts.conf` subscriptions, is built at `init`, a separate process from `create`;
  only `create` had `--default-mounts-file`. The bare-shell probe used `podman run`, one
  process with the flag, which is why it did not show the leak. Cases, create always with the
  flag: (A) init without the flag, user file present: `/run/secrets/x` mounted
  (`{"type":"bind","options":["bind","rprivate"]}`, source `<runroot>/…/userdata/run/secrets/x`
  in a plain container), and only the user file opened: podman reads the first that exists of
  `$HOME/.config/containers/mounts.conf`, `/etc/containers/mounts.conf`,
  `/usr/share/containers/mounts.conf`. (B) `default_mounts_file = "<empty>"` in the
  `CONTAINERS_CONF` file: ignored on 4.9.3, same leak. (C) no user file, no flag: init stats
  `/etc/…` then `/usr/share/…`; the private `HOME` alone leaves the system files live. (D)
  `podman --default-mounts-file <empty> init <id>`: no `mounts.conf` touched, no mount. Init
  also stats `/etc/system-fips` (FIPS subscription), which the flag does not switch off (#121).
- `podman exec -i` without `-t` applies no detach keys: stdin `a\020\021b\n` (Ctrl-P Ctrl-Q)
  reached `cat` whole and the command ran to its end, with and without `--detach-keys=`; the
  attach passes `--detach-keys=` anyway. (Task 12 PR C3, line mode)
- strace `-f` on `podman init` never returns: it follows conmon after it daemonizes. `-b execve`
  detaches exec'd children. `sallyd` is not dumpable, so strace cannot read the envp of the
  `execve` calls it makes; podman is dumpable after exec, so `-e inject=execve:delay_exit=<µs>`
  holds each new process long enough to read `/proc/<pid>/environ`. (Task 14)
- `/proc` reads of a process that exits (kernel 6.18 WSL2, probed with a child of the prober):
  opened while alive and read after the exit, `environ` and `cmdline` each read `Ok` with
  0 bytes. Opened once it is a zombie, `environ` fails `EACCES`, `cmdline` reads `Ok` with
  0 bytes, and the `exe` link fails `ENOENT`. So a reader that opens `environ` just before the
  exit records an empty environment the process never had (#187). rt_sup_04 keeps a reading
  only when two back-to-back reads agree, name the executable it was picked by, and the argv is
  not empty. Read in kernel
  source (Linux v6.18) and not observed here: `begin_new_exec` (fs/exec.c) sets the new image's
  exe file and makes its mm current before `create_elf_tables` (fs/binfmt_elf.c) fills in the
  argument and environment ranges. Until `mm->env_end` is set, `get_mm_cmdline` and
  `environ_read` (fs/proc/base.c) both return 0 bytes; `create_elf_tables` sets `arg_end`, then
  `env_start = env_end`, then the final `env_end`, so for a short stretch `cmdline` holds the
  arguments while `environ` is empty. A reading in the first stretch is dropped (empty argv);
  two agreeing readings inside the second keep an empty environment and fail the environment
  equality (a false red, never a pass).
- strace 6.8 with rt_sup_04's flags (`-f -qq -v -s 65536 -e trace=execve
  -e inject=execve:delay_exit=1000000 -e signal=none -o <file>`), tracing a non-dumpable parent
  that forks concurrent execs: an exec another process's event interrupts is split into
  `<pid> execve(0x…, 0x…, 0x… <unfinished ...>` and `<pid> <... execve resumed>)           = 0 (DELAYED)`
  (or `= -1 ENOENT (No such file or directory) (DELAYED)`); a dumpable parent's split line shows
  the readable arguments instead. Splits seen: 0 to 4 in 40 concurrent execs (15 runs; the
  blind lines of rt_sup_04's fixture come from these captures); an earlier probe whose captures
  were not kept saw 0 in 6 (3 runs) and 2 to 7 in 40. rt_sup_04 counts a split blind exec as
  one exec.
- strace 6.8 `-f -o` fills a pid of fewer than five digits up with blanks (`5885  bind(…`,
  `4     execve(…`, but `424664 execve(…`), so a line is read by its first word, never by
  `"<pid> "`. Pids are that short again once the host's counter has gone round (28 Dec 2026).
- The OCI config, Podman 4.9.3 rootless crun: `capabilities: {}`; rlimits CORE, NOFILE, NPROC
  (NPROC podman's own hard limit; NOFILE the argv's `--ulimit nofile=512:512` since PR #335), and
  MSGQUEUE 0/0 from `--ulimit msgqueue=0:0`; hostname = 12-hex short id without `--hostname`;
  `/etc/passwd`, `/etc/group`, `/dev/shm` bind from `<graphroot>/…/userdata`, `/etc/hostname`
  and `/run/.containerenv` from `<runroot>/…/userdata`; `:O` overlays are `type: overlay` with
  source `<graphroot>/…/userdata/overlay/<n>/merge`. The seccomp section is the profile filtered
  by native arch and an empty capability set, comments and errno names dropped; a podman upgrade
  that changes that conversion refuses every launch until `oci/seccomp.rs` follows. (Task 14)
- `--userns=keep-id` maps the caller's uid to the same uid inside. `--user <other uid>` is then a
  subordinate uid: it cannot write the user's bind mounts (`Permission denied`). (Checkpoint 3)
- A mount made in `podman unshare` persists in the pause namespace; for a test-only bind, run
  `podman unshare unshare -m --propagation private <cmd>` so it dies with the command. (6c-2, FS-14)
- A traced (`strace -f`) podman cannot start the setuid `newuidmap` helpers: create the rootless
  namespace first with an untraced `podman unshare true`. (6c-2, SUP-02)
- `podman image exists` exits 1 for absent and 125 for an error; `create --pull=never` of an
  absent digest exits 125 with "image not known". (6c-2, SUP-02)
- `/proc/kcore` is masked with `/dev/null` (reads succeed, empty); PID 1 is
  `/run/podman-init -- <entry>` (`--init`). (6c-2a, FS-09)
- In a workspace `/proc/1/root/..` reads as the container's own `/`, by device and inode (podman
  4.9.3). By the documentation, not probed: the read needs the uid and gid of PID 1, no
  capabilities on PID 1 and a `catatonit` that the user can read, else it is `Permission denied`.
  (FS-09)
- Rootless podman's `:O` overlays use the kernel overlay: whiteouts are 0/0 character devices,
  `rm -rf dir && mkdir dir` gives an opaque dir (`user.overlay.opaque`), `mv` of a host dir is
  copy + whiteout (EXDEV, no redirect_dir). (6c-2, FS-15)
- `podman rmi <repo:tag>` on an image that has another tag only untags ("Untagged: …"); the
  image stays, and `<repo>@<digest>` still resolves through the remaining tag. (8-prC)
- Killing the `podman exec` client (SIGKILL or SIGTERM) leaves the exec'd command running in the
  container. An exec'd process's host parent is the exec session's `conmon`, outside the
  container's pid namespace; crun gives each exec its own session through a short-lived
  intermediate that calls `setsid` (the process's sid names a pid that is already gone).
  `podman exec C <args…>` parses nothing after the container: `--privileged` there is a command
  name. A missing command or `--workdir` exits 127; a signal exits 128+N. (Task 11)
- `/proc/<container init pid>/root` is openable by the user after `podman start` (keep-id). A
  write through it into a `:O` staged mount lands in the upper directory (owned by the user in
  the container's view), the host lower stays byte-identical, and the container sees the change;
  an unlink there leaves a whiteout. (Task 11)
- ACL presence from an `O_PATH` fd: `fgetxattr` on it fails `EBADF`. `getxattr` on
  `/proc/self/fd/<n>` works and names the held object (the magic link is not re-resolved from a
  guest path); a size-0 query answers `ENODATA` with no ACL (probed on ext4). `ENOTSUP`, a file
  system without ACL support, is documented, not probed. An unprivileged owner can set
  `system.posix_acl_access` with `setxattr` and a raw version-2 blob (no `setfacl` needed in
  tests). (Task 11)
- An `O_PATH` open raises no inotify `IN_OPEN` (kernel 6.18); opening `/proc/self/fd/<n>` of
  that fd for read or write does, and reaches the same inode, with the kernel's access check
  run again. A test can watch `IN_OPEN` to prove a file was never opened. (Task 11, re-review)
- File leases (`F_SETLEASE`): the file's owner (or `CAP_LEASE`) can take one, so a sandbox can
  on files of its own uid (keep-id). Another process's open that conflicts gets `EWOULDBLOCK`
  at once with `O_NONBLOCK`; without it, it blocks until the holder releases or
  `/proc/sys/fs/lease-break-time` (45 s by default) passes. Either way the holder gets `SIGIO`,
  whose default action ends it. `fs.leases-enable` is 1 by default. Rust has no lease call
  without `unsafe` or a new crate: the lease test uses a `python3 -I -c` holder. (Task 11)
- A FIFO in a read-only bind is still a channel to the host: with a host process reading a FIFO
  in a folder bound `:ro` (`--read-only --cap-drop=all --userns=keep-id
  --security-opt=no-new-privileges --network=none`, the base Alpine image), `echo … > /m/f`
  inside exited 0 and the host reader got the bytes; the container's mount table showed `/m`
  `ro`. Opening a FIFO writes no file, so `ro` does not refuse it, as for `connect` on a socket.
  (Podman 4.9.3, kernel 6.18 WSL2, ext4; scratch probe for the threat model's FIFO row)
- Network backend on a store podman has never used (#377; 2026-12-06, host backend netavark):
  `sallyd` started twice on a fresh `XDG_DATA_HOME`; its first podman call, the storage read
  (`ps -a -q --filter id=none`), left `config/cni/net.d/cni.lock` (empty, 0644) in the private
  `XDG_CONFIG_HOME`, and the second start stopped (`must be empty`). By hand, the same cleared
  environment as `Podman::env`, a fresh data home each run: the generated `containers.conf`
  verbatim leaves that entry; the same file plus `[network] network_backend = "netavark"` leaves
  `config/` and `home/` empty, `podman info` reports netavark and the graph root inside the data
  home (the read wrote `db.sql`, `libpod`, `overlay*` and the lock files there, nothing else).
  `network_backend = "cni"`: the same `cni.lock` entry, so a CNI host was already refused by the
  empty-directory check. Netavark not findable (`helper_binaries_dir` naming an empty directory):
  exit 125, `Error: could not find "netavark" in one of {[<dir>] {<nil>}}`, nothing written to
  `config/`. The generated file now names netavark.
- `podman build` keeps intermediate layer images (`<none>` in `images -a`) unless
  `--layers=false`. `ps --filter name=` is an unanchored regex: match names with `grep -E '^…'`.
  (8-prC)
- Labels on 4.9.3: `create --label k=v` is accepted with `--network=none`. `ps --all --format
  json` gives each container's `Names` as an array and `Labels` as an object, or `null` when it
  has none; an empty listing is `[]`. The template `{{index .Labels "k"}}` prints an empty value
  for a missing label (`{{.Label "k"}}` is an error), but a label value can hold a newline, so
  the sweep reads the JSON. (Task 12 PR A)
- A container's `ps` `.Labels` include its image's labels (an `nvidia/cuda` base image's
  `maintainer` and `org.opencontainers.image.*` appear beside the `--label` ones), so their size
  is the image author's. `{{json (index .Labels "k")}}` prints one JSON string per container:
  the value for a present label, `"x\ny"` on one line for a value holding a newline, and `""`
  both for a missing label and for a container with no labels at all. The orphan sweep lists
  with that template. (#173)
- `ps --format '{{json .ID}}'` prints the 12-digit short ID; with `--no-trunc` it prints all 64
  lowercase hex digits, which is what the sweep lists and passes to `rm` (a name can be re-used
  between the listing and the removal; an ID cannot). (Task 12 PR A, review PS-L5)
- A `-v src:dst:…,rbind` on 4.9.3 rootless carries a mount made below `src` in podman's own
  mount namespace (`podman unshare mount --bind`) into the container; the product's `…,bind`
  does not. RT-FS-16's control is that one word. (#122)
- `create --rm --init --timeout N` on 4.9.3 rootless, then `init`, then `start` (the order of
  `launch/start.rs`): `podman inspect` shows `.Config.Timeout` = N, and conmon's argv carries
  `--timeout=N`. The value is not in the OCI `config.json`. The clock starts at `init`, when
  conmon is spawned, not at `start`: with N = 8, create at 0 s, init at 6 s and start at 12 s,
  the container was gone at 14–15 s. A container frozen with `podman pause` (how the disk
  watchdog freezes one) is killed at its deadline too, and the `--rm` cleanup then removes it
  with no podman process left running. An earlier design assumed the clock starts at `start`; it
  starts at `init`. (#92)
- Podman 4.9.3 rootless (cgroup v2), idle host: `podman rm --force --time 0 <id>` of a container
  frozen with `podman pause` removes it, exit 0, without unpausing (not checked on cgroup v1).
  A removal can fail on a frozen container on a loaded host (a process outlives podman's wait;
  not measured), so the sweep's paused-orphan test injects the failure.
- What the free-space floor freezes (`sandbox/freezer.rs`; #14; 27 Dec 2026, WSL2, Podman 4.9.3
  rootless, once with crun 1.30.1 and once with 1.14.1, alike unless said). A container's
  processes are in `libpod-<id>.scope/container`, and `cgroup.freeze` and `cgroup.kill` of the
  scope belong to the user. `podman pause` and `podman unpause` write the inner cgroup only. With
  a 1 in the scope's `cgroup.freeze`, `podman unpause` exits 0, `podman ps` says running, the inner
  `cgroup.freeze` reads 0, and both `cgroup.events` still read `frozen 1`.
  - On a scope frozen by hand: `podman rm --force --time 0` exits 0 (0.1 to 0.9 s on an idle disk),
    `podman kill --signal KILL` exits 0, and a 1 in `cgroup.kill` leaves no process after 2 to 3 ms.
    In none of 30 runs of `rm`, `kill` and `stop --time 1` did a frozen writer write a byte more.
  - systemd does thaw it: a writer in a frozen scope wrote on for 11 MB once `systemctl --user stop`
    of that scope began. The stop did not return within 30 s. Nothing in Sallyport runs it.
  - `podman exec` into a frozen scope hangs, and ends with exit 255 once the scope is killed
    through `cgroup.kill` (0.1 s, crun 1.14.1). While it hangs, `podman kill`, `podman rm --force`
    and `podman inspect` of that container wait behind it: the first two had not returned after
    6 s. Once the exec's client is killed, `podman kill` takes 0.1 s, as without an exec.
  - An exec that is still starting when the scope freezes can do the same (28 Dec 2026, the floor's
    own freeze, two loops of `podman exec … true` across the crossing, nothing else on the machine).
    In two of nine runs `podman kill` was back only 10.0 s later, 0.02 s after the second kill
    through the cgroup, and the execs with it; in the other seven it took 0.09 to 0.15 s.
  - A freeze waits for calls the kernel is already in. `frozen 1` came after 2 to 14 ms on an idle
    container and with `dd bs=1M`; with `dd bs=1G` after 9 and 137 ms, 30 and 526 MiB written
    meanwhile; and behind eight writers that had saturated the disk, in six runs, after 7, 7, 14
    and 61 ms and twice after about 1 s. So the floor kills when 100 ms are not enough.
  - The kill cuts a long write short, seen once each with crun 1.14.1: `dd bs=1G` went on for 299 ms
    and 314 MiB after a freeze, and for 89 ms and 2 MiB after a 1 in `cgroup.kill`.
- A rootless podman whose `XDG_RUNTIME_DIR` has no `bus` socket (the daemon tests' private
  runtime directory) warns "no systemd user session" and falls back to cgroupfs; its OCI config
  then has no `linux.cgroupsPath`, which the launcher's config check refuses
  (`config-mismatch`). Linking the user's own `$XDG_RUNTIME_DIR/bus` into the private directory
  restores the systemd cgroup manager. (#99, `tests/daemon.rs`)
- `podman save --format oci-archive` then `podman load` into another store keeps the image ID
  but not the `.Digest`: a test that runs an image from a private store names the digest that
  store reports after the load. (#99)
- Podman 4.9.3 rootless (cgroup v2, crun 1.14.1) accepts `--cpus` above the host's CPU count:
  `--cpus 34` on a 32-CPU host creates, starts and exits 0. Only the manifest validator bounds
  `runtime.cpus` by the host (`HostEnv.nproc`). (#99, the line 1 test)
- An image's working directory, missing below a bind's guest path, is created by the runtime
  in the host folder at `init` when the argv leaves the working directory to the image, through
  a read-only bind too (`ro` and `brokered`). Shown by the control of
  `rt_fs_02_the_image_working_directory_creates_nothing_in_a_mount` (`LeaveOut::Workdir`) on
  every `make redteam` run; the launcher's `--workdir /` stops it. (PR #223, RT-FS-02)
- A volume an image declares below a bind's guest path is created in the host folder at `init`,
  through a read-only bind too, unless `--image-volume=ignore`. Shown by the control of
  `rt_fs_02_an_image_volume_creates_nothing_in_a_mount` (`LeaveOut::ImageVolume`) on every
  `make redteam` run. (PR #223, RT-FS-02)
- A link in the image above a later mount destination (`/workspace/b -> /workspace/a`, mounts
  `/workspace/a` then `/workspace/b/c`) is followed while the runtime places the mounts: it
  creates `c` inside the first mount's host folder, for an `ro`, a `brokered` and an `rw` first
  mount. Shown by the control of `rt_fs_02_an_image_link_at_or_above_a_mount_creates_nothing`
  (`LeaveOut::Probe`: the product argv run with no probe) on every `make redteam` run. (PR #230)
- Measured once (Podman 4.9.3, crun, rootless; PR #230): a link at a destination
  (`/workspace/q -> /workspace/p/made-by-link`) makes the runtime itself refuse at `init`; a
  link at `/etc`, `/run` or `/dev` makes `init` fail; a link at `/tmp` lets `init` succeed.
  Nothing landed outside Podman's storage in any of these.
- Measured once (same setup, PR #230), the mount-link probe: about 150 to 200 ms added per
  launch, warm; the first keep-id create from an image takes about 350 ms either way. It leaves
  no container and no volume; the id-mapped copy of the image's top layer that the first keep-id
  create makes is reused by the real create. The probe and the real container, created from one
  digest reference, show the same image id. Through the probe's root with
  `RESOLVE_IN_ROOT|RESOLVE_NO_SYMLINKS`, a link at or above a destination gives `ELOOP` and an
  absent path `ENOENT`; with `O_NOFOLLOW` a link as the last component would open, so the walk
  never uses it.
- Seen once (GitHub runner, Podman 4.9.3, crun, rootless, Dec 2026; #591): making that id-mapped
  copy failed in the probe's `create`, since podman could not remove the copy's `merged` mount point
  ("device or resource busy"). The half-made layer stayed, and other podman commands then failed for
  as long as the job ran, 20 minutes: each tried to delete the layer, met the same error and ended
  with 125 ("loading primary layer store data"). What held the mount point is not known. A probe
  whose `create` fails refuses the launch.
- `podman healthcheck run <c>` on Podman 4.9.3 rootless (dev host, Dec 2026; alpine by digest,
  `--network=none`), by case:
  - no health check, whether the image declares none or `--no-healthcheck` disables one the image
    declares: exit 125, `Error: container <id> has no defined healthcheck`. With the flag,
    `.Config.Healthcheck` reads `{"Test":["NONE"]}`.
  - a check that passes (the image's own, without the flag, or `--health-cmd true`): exit 0, no
    output. One that fails (`--health-cmd false`): exit 1, `unhealthy`.
  - a container that does not exist: exit 125, `Error: unable to look up <name> to perform a
    health check: no container with name or ID "<name>" found: no such container`.

  So exit 125 alone does not mean "none": RT-SUP-05's health probe reads "a check ran" from exit 0
  and "none" only from exit 125 with the no-check text; any other outcome fails (`health_run`,
  `tests/oci.rs`).
- OCI hooks and `containers.conf` drop-ins on Podman 4.9.3 rootless (dev host, Dec 2026; RT-SUP-04's
  control leg, raw podman on the product harness argv, `HOME` a planted directory, no
  `CONTAINERS_CONF` or `XDG_CONFIG_HOME`):
  - Hooks are resolved at `init`, from that call's own configuration, like the `mounts.conf`
    subscriptions above. `--hooks-dir <empty>` on `create` alone did not stop a hook named by the
    user's `[engine] hooks_dir`: the hook (stages `prestart`, `createRuntime`, `poststart`) had
    touched its host file once `init` returned, before `start` and before Sallyport's config
    verifier would run. The same flag on `init` and `start` stopped it. So Sallyport's `init` and
    `start` keep a user's hook out through their configuration: the generated `CONTAINERS_CONF`
    with the private `HOME` and `XDG_CONFIG_HOME` (RT-SUP-04 holds them together, not each). The
    generated file's empty `hooks_dir` in place of podman's default system hook directories was
    not probed.
  - A drop-in's array replaces the file's: `volumes` and `env` in
    `~/.config/containers/containers.conf.d/*.conf` left only the drop-in's entries in the
    container. With `{append=true}` as the array's last item (containers.conf(5), "Appending to
    string arrays") both files' entries reached it.

## Image build (podman build under the generated configuration)

Podman 4.9.3 rootless, crun, netavark, dev host (WSL2), Dec 2026. Every call ran through the
build helper (`examples/build_podman.rs`: `Podman::setup` in a state directory under `target/`,
storage read first, state re-checked before and after each call), unless it says "plain podman".

- Pull by digest with `--authfile`: a zero-byte file fails, exit 125, `reading JSON file …:
  unexpected end of JSON input`; a file holding `{}` pulls. A pull by an index digest (alpine
  3.20, `d9e853e8…`) stores the platform manifest beside it: `image inspect` `.Digest` is the
  digest pulled by (the index's here), and `.RepoDigests` lists both the index's and the
  platform manifest's (`c64c687c…`).
- A `RUN` step under the generated configuration (`default_capabilities = []`) has every
  capability set empty (`CapInh`/`CapPrm`/`CapEff`/`CapBnd`/`CapAmb` all zero), uid 0 mapped to
  the user, seccomp filter on, only `lo` and no route with `--network=none`, no `/run/secrets`.
  Root without `CAP_DAC_OVERRIDE` cannot write a directory whose mode denies its owner (alpine's
  `/` is 0555); `/tmp`, `/root`, `/usr/local` are writable.
- With no capability: `dpkg -i` of a local package (its `postinst` running `chown root:root` and
  `chmod`) installs; `pip install --no-index --require-hashes -r` of a local wheel installs; a
  file made set-uid or set-gid in a step, and the base image's own set-id files, are cleared by
  `chmod ug-s`. `find / -xdev -perm /6000` inside the step cannot read two 0700 directories of
  the Debian base (`/var/lib/apt/lists/partial`, `/var/cache/apt/archives/partial`) and exits 1;
  so the step's own walk is not the check.
- The Debian-based `python:3.12-slim` carries a set-gid directory (`/var/mail`, 2775) as well
  as set-id files.
- The walk from outside: `podman unshare` through the helper, `podman image mount`, the host's
  root-owned `/usr/bin/find` over the mount (`-xdev`, set-uid or set-gid), `podman image umount`
  in a trap. It finds a set-uid file inside a directory left mode 000 by the build, which the
  step's own walk could not; `getcap -r` over the mount runs too. After the umount no mount of
  the image remains in the pause namespace (`podman image mount` lists nothing).
- `mounts.conf`: a plain-podman build with `HOME` holding `.config/containers/mounts.conf`
  (control) shows the subscription in a `RUN` step; the same with the global
  `--default-mounts-file <empty file>` shows nothing, so `build` honours that flag. A
  `containers.conf` `mounts` entry and a `hooks_dir` hook (`always: true`, prestart) given by
  `CONTAINERS_CONF` are not applied to a `RUN` step at all (plain podman; both work under
  `podman run`, which is their control). Through the helper, with the same hostile variables in
  its own environment: none of the three.
- `ADD https://<host>.invalid/…` with `--network=none`: podman fetches the URL itself, on the
  host's network (exit 125, `dial tcp: lookup probe.invalid on <resolver>:53: no such host`).
  `--network=none` covers `RUN` steps only; the Containerfile check refuses `ADD`.
- `--pull=never`: a `FROM` naming an image not in the store fails, exit 125, `creating build
  container: …: image not known`; `COPY --from=<absent image>` fails, exit 125, `no stage or
  image found with that name`. Neither reaches the network.
- The fetcher's curl (8.5.0, `-q --proto =https`, cleared environment) refuses an `http://` and
  a `file://` URL before connecting: exit 1, `curl: (1) Protocol "http" not supported or
  disabled in libcurl` (the same with `"file"`). `tests/scripts/image_fetch_test.sh` runs both.
- Not probed: a `RUN` step asking for the host network (`RUN --network=host …`). That form is
  never given to podman; it is assumed honoured, and the Containerfile check (no flags on `RUN`)
  is its only control.
- Global options after the verb (Podman 4.9.3, through the helper): `images --log-level=debug`
  logs at debug level, and `images --root=/nonexistent-x` fails with `creating runtime static
  files directory "/nonexistent-x/libpod"`, so a global option is honoured after the verb as
  well as before it. The helper refuses every global option before the verb but the exact
  `--default-mounts-file <its own empty file>`; what follows the verb is the build scripts'
  own, trusted code of the checkout (the helper is not a policy boundary).
- The build's own flags (Dec 2026, through the helper): `--cap-drop=all`, `--http-proxy=false`
  and `--identity-label=false` are each accepted by 4.9.3's `build`; `--http-proxy=false` gives
  the same image ID as without it. The workspace and harness contexts build with `--pull=never
  --network=none --cap-drop=all`. With `--identity-label=false --label sallyport.contract=1` the
  image's labels are exactly `{"sallyport.contract":"1"}`; without `--identity-label=false`
  buildah adds `io.buildah.version` (1.33.7). The bases' labels are null; the python base
  declares five variables (`PATH`, `LANG`, `GPG_KEY`, `PYTHON_VERSION`, `PYTHON_SHA256`), the
  alpine test base `PATH` alone.
- The record's tool lines: `unshare /bin/sh -c 'readlink /proc/$PPID/exe'` through the helper
  names the podman binary that ran (`/usr/bin/podman`); `info` gives `.Host.BuildahVersion` and
  `.Host.OCIRuntime.Path` (the configured runtime), and `.Host.OCIRuntime.Version` runs to
  several lines (the first is kept). `getcap` has no version flag (`-V` is refused), so the
  record holds its sha256.
- `.Host.OCIRuntime.Path` reports the `[engine.runtimes]` path verbatim (4.9.3, through the
  helper): with `sandbox.runtime_path` a regular-file copy of crun under `target/tmp` (the
  user's, 0755), `info` names that copy; with the generated `crun = [...]` line removed, it names
  `/usr/bin/crun`, podman's own choice. A link to `/usr/bin/crun` would not show the difference:
  sallyd's binary check resolves it to the real path first.
- `podman info` (4.9.3) asks the host's package manager which package owns each of its tools
  (conmon, the runtime, netavark, aardvark-dns, pasta, slirp4netns): here `dpkg-query --search`,
  and `/usr/bin/rpm -q -f` where rpm is installed. `podman version` and `podman unshare` run no
  such query (`strace -f -e trace=execve`). rpm as Debian and Ubuntu package it keeps its database
  in `$HOME/.rpmdb` and creates it on a query, so `info` under the helper's private `HOME` leaves
  files there and the empty-`HOME` check refuses the call. No rpm on this host, so the files were
  seen on the CI runner only. The record therefore runs its one `info` call under the helper's
  `unshare` with a fresh `HOME` of its own. sallyd itself never runs `podman info`.
- What a `RUN` step sees (RT-SUP-07). Raw podman with `HOME` a planted directory (a
  `containers.conf` with a volume, a variable and a hooks directory, a drop-in appending a second
  volume and variable, `mounts.conf`, a hook), no `CONTAINERS_CONF` or `XDG_CONFIG_HOME`,
  `http_proxy` set, and no `--default-mounts-file`, `--cap-drop=all` or `--http-proxy=false`
  (`--network=none` kept): the step has both planted volumes and the `/run/secrets` subscription
  mounted, `http_proxy` in its environment and `CapPrm`/`CapEff`/`CapBnd` `00000000800405fb`;
  the planted variables are not set and the hook does not run. Through the helper with the
  build's flags, under the same `HOME` and `XDG_CONFIG_HOME` plants and proxy variables: none of
  them, every capability set zero. Either way the route table holds only its header and
  `/proc/net/dev` only `lo`. The confined step has 29 mounts. 27 are podman's own: the overlay
  root from the user's store, `/dev` and its device files, `/dev/mqueue`, `/dev/pts`,
  `/dev/shm`, `/proc` with its masked and read-only parts, `/sys`, `/sys/fs/cgroup`, the masked
  `/sys` directories. The other two are `/etc/hostname` and `/run/.containerenv`, bound from
  buildah's run directory for the step (`/var/tmp/buildah<n>/`); no `/etc/hosts` or
  `/etc/resolv.conf` with `--network=none`. A masked or read-only path the kernel
  does not have is skipped, so the list differs by host: GitHub's runner masks
  `/proc/latency_stats` and has no `/sys/fs/selinux`, WSL2 the other way round (Dec 2026).
  Mount flags on WSL2: the read-only paths `/proc/bus`, `/proc/fs`, `/proc/irq`, `/proc/sys` and
  `/proc/sysrq-trigger` are `ro,nosuid,nodev,noexec,relatime`, as is `/sys` (`/proc` and
  `/sys/fs/cgroup` are `rw`), the masks that are a `tmpfs` `ro,relatime`, the ones that are a
  device file (`devtmpfs`) `ro,nosuid,relatime`. The read-only paths are `ro` on GitHub's runner
  too: RT-SUP-07 asks for it and passes there. Neither host has `/proc/asound`,
  `/proc/sched_debug`, `/proc/timer_stats` or `/sys/devices/virtual/powercap`, so the types the
  test expects for them (`proc`, `devtmpfs`, `devtmpfs`, `tmpfs`) were not measured. `podman
  build` documents no `unmask` option; `podman run` has one. The rest was measured on WSL2 (25 Dec
  2026): the step's `/proc/self/cgroup` reads `0::/`, with the helper's configuration and with
  podman's own, `/proc/self/ns/cgroup` is another than the caller's, and `/sys/fs/cgroup` is
  mounted from `/`: a cgroup namespace of its own, so the `rw` mount holds the step's cgroup and
  nothing above it. Its `cgroup.procs` lists the step's process 1 alone, so the cgroup is not
  shared with the caller. What masks a file is `/null` of the host's `devtmpfs`. What masks a
  folder depends on the runtime: crun 1.14.1 mounts an empty `tmpfs` (`size=0k`), crun 1.30.1
  binds one empty folder of its state folder (root `/crun/.empty-directory`, on the `tmpfs` of the
  user's runtime directory). The read-only paths of `/proc` have the device number of the step's
  own `/proc`, and each mount's parent is the mount its path lies in.
- The engine's build (Dec 2026, llama.cpp a49db739, gcc 14.2 of buildpack-deps:trixie, CMake
  3.31.10), confined as above. With every capability dropped a step cannot make a folder at the
  image's root (`/` is 0555), so it works under `/opt`. Nothing in it asks for the network with
  `LLAMA_BUILD_UI=OFF` and `LLAMA_USE_PREBUILT_UI=OFF`. `GGML_NATIVE=OFF` alone turns SSE4.2, AVX,
  AVX2, FMA, F16C and BMI2 on only while `SOURCE_DATE_EPOCH` is unset (`ggml/CMakeLists.txt`
  105-110 and 141-145), so each is named. The help text is byte for byte the same with another
  `HOME`, on one CPU, and from gcc 13.3 on the host. `src/llama-arch.cpp` compiles as an include
  of the table program, which needs `libllama.a` for its `format`. A `git archive` tarball names
  its commit in a pax header, which `git get-tar-commit-id` reads from the first 1024 bytes.
- The built engine's download options (Dec 2026, same commit, built without TLS), in a container
  with loopback alone, against a web server there that counts connections
  (`crates/sallyd/tests/engine_image.rs`): `-m <file> --model-url`, `--hf-repo` with `HF_ENDPOINT`
  set and `-m <file> --mmproj-url` each connect without `--offline` and do not with it.
  An `https` address ends the engine with "HTTPS is not supported", before any connection. Two
  results were taken by hand and are in no test: `--model-url` without `-m` downloads nothing (the
  server starts as a router), and `--hf-repo-draft` asked for nothing either way, since the main
  model did not load first. The flag is measured for the options named here and claimed for no
  other. The launch's command names no model to download, and the socket filter (Unix sockets
  only) and `--network=none` apply whatever the flag does.
- The inference image (`FROM scratch`, one `COPY`) holds five paths: `/` (0555), `/usr`,
  `/usr/local`, `/usr/local/bin` and the engine (0755), all `0:0`, also when built under a umask
  of 077.
- An entry the init may not execute (the engine at 0644; Dec 2026, podman 4.9.3): `create`, `init`
  and `start` exit 0, catatonit writes "failed to exec pid1: Permission denied" and the container
  ends with status 1, not 126. The engine ends with 1 too on a file that is no model, so a status
  alone does not say whether it ran. `podman start --attach` on the initialized container shows
  both, also with `--log-driver=none`.
- A fresh `XDG_DATA_HOME` (a store podman has never used): `images`, `pull`, `build` and
  `image inspect` through the helper each leave `hooks/`, `config/` and `home/` of the state
  empty. A scratch store under `target/` is removed with `podman unshare` (its files belong to
  the user namespace); `podman system reset` is never used for it, as the run root is the
  user's own.
- Continuation lines (buildah 1.33.7, on the pinned python base, `--network=none`): a comment
  line ending in `\` does not continue (`# x \` then `RUN touch /tmp/m1` runs that `RUN` as its
  own step); a blank line and a comment line inside a continuation are skipped; the lines are
  joined with nothing between them, so `RUN -\` then `-network=none touch /tmp/m5` runs as
  `RUN --network=none touch /tmp/m5`, a flag. So the Containerfile check refuses any line whose
  last non-blank character is `\` (comments too) instead of joining lines itself, and refuses
  any byte other than printable ASCII, tab and newline before it reads a line.
- `ONBUILD` in a base: a Docker-format base built with `ONBUILD RUN touch /onbuild-ran` makes a
  child built `FROM` it (default OCI format) run the trigger as its own step 2, before the
  Containerfile's steps. `image inspect` (`.Config`) does not show the trigger. The raw config
  does: `save --format docker-archive <ref> | tar -xOf - <image id>.json` gives the config blob
  (its sha256 is the image ID; 0.7 s for the python base), holding `"OnBuild":["RUN touch
  /onbuild-ran"]`. The pinned python base's config has no `OnBuild` key and holds `&` and
  `>` escapes, so a byte search for the key is no check (Go decodes keys case-blind and
  through escapes). jq keeps only the last of two equal keys, so the build's base check parses
  the blob with `/usr/bin/python3 -I` (`json.loads` with an `object_pairs_hook`, which sees every
  key as decoded, duplicates included) and refuses any key whose lower case is `onbuild`.
- File capabilities: `podman unshare setcap cap_net_raw+ep <file>` on a file of the user sets
  it; a `COPY` of that file keeps it in the image, where `getcap -r` over the mount reports
  `cap_net_raw=ep`. `getcap -r` (libcap 2.66) skips a directory it cannot read with no output
  and exit 0; `getcap <file>` on a file it cannot reach prints `<file> (Permission denied)` on
  stdout and exits 0; GNU find over the same tree reports the directory on stderr and exits 1.
  So the walk runs `find -xdev -type f -exec getcap {} +` and fails on any output.
- An image derived by `COPY` alone (Dec 2026, podman 4.9.3). `FROM` a built image by its local
  digest, then `COPY --from=<the pinned alpine base>` and `COPY`, through the helper with the
  build's flags: `RootFS.Layers` is the built image's list and one more, and `.Config` is byte for
  byte the same. `podman image diff <derived> <built>` lists `A` for each added file and `C` for
  each folder on the way to it. A file put in another's place is one line, `C` and its path, with
  no folder: replacing changes none of them.
- `COPY wheel-* <folder>/` (Dec 2026, podman 4.9.3) copies every file of the context the pattern
  names. With `--layers=false` a file one step copies and a later step removes is in no layer.
- Python wheels unpacked with `python3 -I -m zipfile -e` and no installer (Dec 2026, the 31 of
  `images/pins`): importing `mcp` 2.3.0 and `openai` 3.66.0 takes 0.75 s on the host. The build
  sets every file's time to zero, so bytecode that records its source's time never matches;
  `compileall --invalidation-mode unchecked-hash` makes bytecode that is not compared.
- `mcp` 2.3.0 puts no time limit on a request unless it is given one: `ClientSession` takes
  `read_timeout_seconds=None` (`mcp/client/session.py:408`) and passes a limit on only when there
  is one (`:572-578`). `initialize()` asks for 2025-11-25. An error whose `id` is null, which is how
  the broker answers a message it cannot read, is dropped, and so is a line that is no message; the
  call it was for waits for ever. When the messages end, every waiting call fails with -32000.
  `stdio_client` gives the server this process's standard error unless `errlog` says otherwise.
  Read them again when the pin moves.
- The python base has no `nc`, `wget` or `kill` file (`kill` is only dash's builtin, which
  `podman exec` cannot run). Alpine's busybox runs on it once its loader is at
  `/usr/lib/ld-musl-x86_64.so.1` (`/lib` is a link to `usr/lib` there); a copy named `nc` is `nc`.

## Kernel and namespaces

- What a core limit does to a crash, by the host's `core_pattern` (read in `fs/coredump.c` of the
  6.18 kernel that WSL ships): a process that is not dumpable is skipped
  first, before the pattern is looked at (`coredump_skip`). For a program (`|…`), a soft limit of 1
  ends the dump before the program is set up ("RLIMIT_CORE is set to 1, aborting core"), and any
  other value, 0 too, becomes unlimited. For a file, a limit below one page writes none
  (`min_coredump`). For a socket (`@…`) the limit becomes unlimited without being looked at.
  Measured on WSL with its own crash program in force (Dec 2026, once each): under a limit of 0 a
  dump, under 1 none. A dump holds in full, also their parts never used, each private memory area
  that was written to and each shared one that no file stands behind (`vma_dump_size`): one page
  used in a private area of 3 GB gave a dump of 3.2 GB. RT-FS-27's crash test on WSL with the dumps
  given to a program (31 Dec 2026, one run): its control on the host, under a limit of 0, was
  dumped; the crash in each of the three roles was not, and the kernel's log has the line above
  three times. (RT-FS-27)
- An unprivileged process cannot raise a hard limit, so a podman whose hard core limit is 0 cannot
  give a container 1: `podman init` fails, "crun: setrlimit `RLIMIT_CORE`: Operation not
  permitted". crun sets the limits before it loads the seccomp filter: with a filter that refuses
  to set the core limit, `init`, `start` and `exec` work and the limit is there. (Podman 4.9.3,
  Dec 2026, RT-FS-27)

- A pty in canonical mode keeps at most 4095 bytes of a line and drops the rest without an
  error; the newline still ends the line. A read of 4095 data bytes therefore cannot be told
  from a cut line, so the `secrets set` prompt takes at most 4094 (`TTY_MAX_VALUE_BYTES`;
  pinned by `the_prompt_takes_4094_bytes_and_refuses_more` at 4094, 4095, 5000 and 8192).
  (Task 12 PR C2)
- `tcsetattr(TCSAFLUSH)` empties the line buffer alone, those 4095 bytes. What waits behind a full
  one stays, and is read (and echoed, if echo is on by then) as if typed after the call: of 100
  lines of 64 bytes, 2 KiB were left. `tcflush(TCIFLUSH)` discards both, so it goes first. Either
  one discards what has arrived by then: a paste that comes in pieces goes on after it. A pty takes
  at least some 11 700 bytes in all before the writer has to wait (one large write; up to 22 000 in
  smaller ones). (kernel 6.18, Dec 2026; pinned by
  `the_rest_of_a_pasted_block_longer_than_the_line_buffer_is_discarded` and
  `a_long_paste_before_the_prompt_is_not_the_value`)
- A paste that is read with `poll` and `tcflush` in turn, line mode off, has no gap of 1 ms: the
  longest was 0.67 ms, of 64 KiB (ten times) and 1 MiB (five times), in one write and in pieces of
  4096, 1000 and 64 bytes, and 0.18 ms through tmux 3.4. A wait of 100 ms is more than a hundred
  times that. In line mode `poll` tells of input only once a line has ended. (kernel 6.18, Dec 2026;
  pinned by `a_long_stretch_without_a_newline_is_discarded_to_its_end`)

- In a `--network=none` sandbox: TCP/UDP to public addresses → ENETUNREACH; raw sockets → EPERM;
  ICMP ping sockets → EACCES at creation (`ping_group_range`); inference role → ENOSYS (seccomp).
  In a fresh netns with `lo` down, raw ICMPv6 send gives EADDRNOTAVAIL (99), not 101. (6c-2, NET-08)
- `fgetxattr` of a `trusted.*` name as an unprivileged user returns ENODATA, not EACCES. (6c-2)
- Unprivileged `mknod` of a 0/0 character device (an overlay whiteout) works (kernel ≥ 5.8). (6c-2)
- `user.*` xattrs on a tmpfs need kernel ≥ 6.6; unit tests that set them live under `target/`.
- `pids.peak` is not on every kernel; fall back to `pids.current`. (6c-2 review)
- The removed system calls answered, unfiltered, with all arguments 0, on Linux 6.18.58: `bpf`
  EINVAL, `open_by_handle_at` EFAULT, `userfaultfd` 1 ok (`unprivileged_userfaultfd`), `mount`
  EFAULT, `io_uring_setup` EFAULT, `keyctl` EINVAL, `ptrace` ok (request 0, `PTRACE_TRACEME`).
  An older kernel may answer EPERM for `open_by_handle_at` and `bpf`. (RT-FS-24)
- WSL: `/proc/sys/fs/binfmt_misc/WSLInterop` (flags `PF`, interpreter `/init`) marks interop;
  the host's `cmd.exe` is `/mnt/c/Windows/System32/cmd.exe`. (6c-2a, FS-11)
- WSL: a Windows drive is a 9p mount. `statfs` gives `f_type` `0x01021997` (`V9FS_MAGIC`, `stat
  -f` prints `v9fs`) for the drive root and for a folder under it; `/proc/self/mountinfo` names
  the type `9p` with the drive as the source (`C:\`). The WSL driver share `/usr/lib/wsl/drivers`
  is 9p too (source `drivers`), so the kind alone does not tell a drive from that share or from
  any other 9p mount. `/mnt/wsl` and `/mnt/wslg` are tmpfs; `/` is ext4 (`0xef53`). Read with
  `stat -f` and mountinfo only, nothing on the drives opened. (Kernel 6.18 WSL2; Windows-drive
  denylist probe)
- `/proc/self/mountinfo` lines are `id parent major:minor root mount-point options [optional
  fields…] - type source super-options`; the optional fields (`shared:N`, `master:N`) may be
  absent. Here the table is 35 lines (~4 KB); `/mnt/c`, `/mnt/e` and `/usr/lib/wsl/drivers` have
  type `9p`, and there is no FUSE mount (only `fusectl`, FUSE's control filesystem).
  `statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID)` on an `O_PATH` handle gives the table's first
  field (the reusable id, not `STATX_MNT_ID_UNIQUE`): sally-core's paths.rs tests find the
  fixture root's line, and `/proc`'s, by it. An open descriptor holds its mount's id: in
  `unshare -Urm`, a tmpfs with a descriptor held in it (id 507) was lazily unmounted (its line
  left the table, the descriptor still said 507) and five tmpfs mounted at the same place got
  508, 509, 510, 511 and 531; after the descriptor closed, the next mount got 507 again.
  (Kernel 6.18 WSL2; virtiofs type-name follow-up)
- A non-dumpable process (`PR_SET_DUMPABLE 0`) still binds and chmods a socket through
  `/proc/self/fd/<dirfd>/<name>`. Its `/proc/<pid>` directory keeps its own owner; the entries
  under it (`fd/`, `status`, …) become root's, so other processes of the same user cannot read
  them. `/proc/<pid>/limits` and `status` stay world-readable. Opening `/proc/<init>` of a
  session container from a non-dumpable `sallyd` is proven when a session starts through the
  binary (Task 12 PR B). (Task 12, `tests/daemon.rs`)
- A folder bound on its own child (`mount --bind a/b a/b/x`, in a private mount namespace under
  `podman unshare`): `stat` gives `a/b/x` the identity of `a/b`, `a/b/x/..` gives `a/b` again
  (`..` from a mount root climbs to the mount point's parent), and `a/b/x/../..` gives `a`. So
  an identity walk with `..` reads one identity twice before the real parent, and must not take
  a repeat for `/`. (Kernel 6.18 WSL2, Podman 4.9.3; RT-AG-08b)
- `socketpair` with a family the kernel does not support for pairs is the kernel's own error,
  never `ENOSYS`: measured once, before the profile filtered `socketpair`, the workspace's
  `socketpair(AF_VSOCK, SOCK_STREAM, 0)` gave errno 95 (`EOPNOTSUPP`). So RT-NET-12's `ENOSYS`
  for every refused `socketpair` family can only come from the profile; its `AF_UNIX` pairs are
  made in every role on every `make redteam` run. (PR #226; kernel version not recorded)
- `setsockopt` without a filter: the kernel reads 32 bits of the level and of the option, so
  `SO_LINGER` given as `0x10000000d` is set like 13. A seccomp filter compares all 64, so only a
  list of what is allowed holds (RT-NET-14). What ordinary programs set, from `strace` in a
  network namespace of their own: curl and git over HTTP `SO_KEEPALIVE`, `TCP_KEEPIDLE`,
  `TCP_KEEPINTVL`, `TCP_NODELAY` (curl also `TCP_FASTOPEN_CONNECT` when asked); `git daemon` and
  `git://` `SO_REUSEADDR`, `SO_KEEPALIVE`; node those, `TCP_KEEPCNT`, `SO_BROADCAST`, `SO_RCVBUF`,
  `SO_SNDBUF`, `IPV6_V6ONLY`, `IPV6_UNICAST_HOPS`; python `SO_REUSEADDR`, `SO_REUSEPORT`,
  `TCP_NODELAY`, `IPV6_V6ONLY`. Read in the source: the engine's server `SO_REUSEADDR`,
  `SO_REUSEPORT`, `SO_RCVTIMEO`, `SO_SNDTIMEO`; glibc's resolver `IP_RECVERR`, `IPV6_RECVERR`,
  without which it gives up; libuv `IP_TTL`. Not listed on purpose: node's
  `socket.resetAndDestroy()` asks for `SO_LINGER`, and with that refused it emits an `ENOSYS`
  error and the socket stays open. (Kernel 6.18 WSL2, 26 Dec 2026)
- The IP sockets ordinary programs make, from `strace` in a network namespace of their own, each
  serving and being reached on loopback. HTTP from python (`http.server`, fetched by curl), node and
  a Go 1.22 server: by IPv4, IPv6 and name. Python's asyncio: by name. `git daemon`: by IPv4 alone.
  UDP: python by IPv4 and IPv6, node and Go by IPv4 alone. They ask for `SOCK_STREAM` with protocol
  0 or 6 and `SOCK_DGRAM` with protocol 0, with and without the close-on-exec and non-blocking
  flags, and nothing else. All of these forms are on the workspace profile's list. RT-NET-12 makes
  them with the probe, but for the close-on-exec flag alone on a UDP socket. A Go server
  that asks for MPTCP first (`GODEBUG=multipathtcp=1` here; newer Go does it by default) gets
  `ENOSYS` and goes on with TCP. Without the list, on this kernel, a sandbox's user makes SCTP
  sockets (protocol 132, and `SOCK_SEQPACKET`'s default) and UDP-Lite ones; MPTCP, SMC and L2TP are
  errno 93 and DCCP is 94, as this kernel has none of them. (Kernel 6.18 WSL2, 26 Dec 2026)
- POSIX message queues in a launched workspace: without a `msgqueue` limit,
  `mq_open(O_CREAT)` from an exec'd process succeeds (the limit is podman's inherited
  `RLIMIT_MSGQUEUE`, and the bytes count against the host account's allowance under keep-id);
  with `--ulimit msgqueue=0:0` it fails with errno 24 (`EMFILE`). The probe's `mqueue` mode
  (`tests/redteam/probe/probe.c`) prints `ok` or `errno=N`. (Kernel 6.18 WSL2, Podman 4.9.3;
  RT-AG-09)
- Open files in a container from the product argv without `--ulimit nofile`: Podman 4.9.3
  rootless hands the init soft and hard limits of 1048576. Busybox `ulimit -Hn N` below the soft
  limit fails. (RT-AG-09's descriptor leg, its control)

## Busybox (test image)

- `yes` exits 1 silently on ENOSPC; prove the error with a following `dd`. (6c-2, AG-09)
- A busybox copy named `sh` treats `sh id -u` as a script path: use `sh -c 'id -u'`. (6c-2a)
- `awk 'BEGIN { s = "x"; while (1) s = s s }'` is a reliable memory bomb (no python in the image).
- Alpine's busybox `nc` has no `-U`: reach a Unix socket with `sally-shim --stdio <sock>`. The
  image has `nslookup` and `getent` but no `/etc/resolv.conf`, `curl` or `python3`. (Task 8)
- Busybox 1.36.1 `wget` through a proxy (`http_proxy`/`https_proxy`) sends an absolute-form
  `GET https://host/path` for an `https://` URL too, never `CONNECT`, so the egress proxy
  answers 405; the image's `ssl_client` is only reached without a proxy. `nc` can send a raw
  `CONNECT` and print the status line. (#99)
- BusyBox 1.36.1 `pgrep -x NAME` compares the full `argv[0]`: a process started as
  `/usr/local/bin/sally-shim` is not found by `pgrep -x sally-shim` (and `pkill -x` kills
  nothing, silently). `pgrep -f` matches the calling `sh -c` too. Match `/proc/<pid>/comm`
  exactly. A process killed in the net image stays a zombie (the entry `exec`s `sleep`, which
  never reaps), so skip `State: Z` when checking it is gone. Its port is free at once. (Task 8,
  RT-NET-10)

## hyper (1.13, HTTP/1 server)

Found on 1.12. What names a test holds on 1.13.1 too, where the test runs.

- hyper answers a head it refuses with its own `400` (malformed head, differing duplicate
  `Content-Length`, a bad header line) or `431` (oversize head) and never calls the service: no
  audit entry could precede that reply. `llm.sock` therefore reads and decides on the head
  itself and gates hyper's writes. (Task 7, `llm/probe_tests.rs`)
- hyper and the broker both parse with `httparse` 1.10's default request config: both accept
  bare-LF line ends and a leading empty line, and both refuse obs-fold continuation lines,
  whitespace before the colon and a bare CR. hyper accepts a repeated equal `Content-Length`
  (the broker refuses it) and a `Transfer-Encoding: chunked` beside `Content-Length` (chunked
  wins; the broker refuses it); it refuses `Transfer-Encoding: identity` with a 400. (Task 7,
  `hyper_never_reads_an_accepted_head_differently`)
- With `half_close` off (the default), hyper calls the service for a complete request whose
  peer has already shut its write side, then drops the service future at the read EOF (a
  service that waits never finishes) and the reply: the peer gets nothing. With
  `half_close(true)` the service runs to its end and the peer gets the reply, but a read EOF no
  longer cancels the service, so a peer that is gone is noticed only at the first write. The
  shim passes a client's close on as a half-close, so `llm.sock` leaves it off for chats, where
  the EOF is the only sign that the client is gone, and on for `GET /v1/models`. (Task 7,
  `hyper_never_answers_a_half_closed_peer`,
  `half_close_decides_whether_a_half_closed_peer_is_served`)
- With `half_close` off, a request whose EOF is already there is read whole and dropped in one
  poll: the service is called, but the future it returns is dropped before its first poll. What
  must happen for every request belongs in the call, not in the future. A body cut short is
  another case: its reader gets an error, and the reply to that is still written.
  (`a_chat_half_closed_from_the_start_is_recorded_and_not_answered`,
  `a_half_closed_client_with_a_short_body_is_refused`)
- hyper's HTTP/1 client refuses bytes that arrive before its request was sent; the error of the
  request then carries the reason as its source. `max_header_size` bounds a response head
  exactly, also one that never ends. (`llm/engine_wire_tests.rs`)
- hyper writes the interim `100 Continue` for `Expect: 100-continue` when the service first
  polls the body. On `llm.sock` that is before the request's entry, so the gate drops it: a
  client that waits for the 100 sends its body after its own timeout (curl: 1 s) instead.
  Nothing reaches the peer before the entry. (Task 7 security review)
- Busybox `wget` (the test image) does not half-close: its requests through the shim are
  answered. (Task 7, `tests/rpc.rs`)

## Host network state (/proc)

- `/proc/net/fib_trie` lists each IPv4 address as a `|-- <ip>` leaf followed by `/<len> <scope>
  <type>` lines; an address the host owns has `/32 host LOCAL`. The leaf `127.0.0.0` (of
  127.0.0.0/8) carries `/8 host LOCAL` (the loopback route), `127.0.0.1` its own `/32 host
  LOCAL`; broadcast leaves are `/32 link BROADCAST`. The table appears twice (`Main:` and
  `Local:`). About 1.3 KiB on WSL2.
- `/proc/net/if_inet6`: one line per IPv6 address, 32 hex digits then index, prefix length,
  scope, flags and the interface name. Absent when IPv6 is disabled. (Task 8, `egress/hostaddrs.rs`)
- Seen on WSL2 (kernel 6.18): `fib_trie` holds only table headers, `+-- <ip>/<len> <n> <n> <n>`
  nodes, `|-- <ip>` leaves and route lines; several route lines can follow one leaf (`/32 host
  LOCAL` then `/32 link BROADCAST`); the connected network is `/<len> link UNICAST` and the
  default route `/0 universe UNICAST`. `ipv6_route` lines have ten fields (destination, length,
  source, length, next hop: hex; metric, reference count, use count, flags: 8 hex digits each;
  interface); the unreachable default on `lo` has flags `00200200` (`RTF_REJECT` 0x200 set),
  a local `/128` `80200001`. Not seen here and taken from the kernel's printing code, unverified:
  a `tos=<n>` field after the type, an unknown scope as `scope=<n>`, an unknown type as `type
  <n>` (two tokens: the parser refuses the list), an interface index of three or more hex digits
  in `if_inet6` (printed `%02x`), an `ipv6_route` line with no interface name. (Connected-network
  filter, `egress/hostaddrs.rs`)
- `fib_trie` has no gateway column, and its scope does not tell a gateway route from a device
  route. Probe in a scratch user network namespace (WSL2 kernel 6.18, iproute2 6.1). `<a>` to
  `<g>` stand for distinct documentation and benchmark prefixes; `<gw>` is an address in `<a>`:

  | Route added | `fib_trie` line |
  |---|---|
  | `<a>/24 dev d0 proto kernel` (from the address) | `/24 link UNICAST` |
  | `<b>/24 dev d0` (plain device route) | `/24 link UNICAST` |
  | `<c>/24 dev d0 scope global` | `/24 universe UNICAST` |
  | `<d>/24 nhid 1` (nexthop object, `dev d0` only) | `/24 universe UNICAST` |
  | `<e>/25 nexthop dev d0 nexthop dev d0` (multipath, device legs) | `/25 universe UNICAST` |
  | `<f>/25 via <gw>` (through a gateway) | `/25 universe UNICAST` |
  | `throw <g>/24` | `/24 universe THROW` |

  So the filter reads no scope: every IPv4 route line of length 8 to 32 counts, the drop types
  and `THROW` excepted, and a specific prefix through a gateway is refused too. Lengths 0 to 7
  are default-like and ignored (a full-tunnel VPN's two half-space `/1` routes). Not probed:
  how routing daemons and VPN agents install their routes. (Connected-network filter,
  `every_probe_table_row_counts_but_throw_and_default_like_routes` in
  `egress/hostaddrs_tests.rs`)
- A Unix socket path over 107 bytes fails `bind` with `InvalidInput` ("path must be shorter than
  SUN_LEN"); the test fixture's `CARGO_TARGET_TMPDIR` paths exceed it. Binding through
  `/proc/self/fd/<dir fd>/<name>` of an `O_PATH` directory works and keeps the name short.
- glibc 2.39, `hosts: files dns` (strace of `getent ahosts`): `localhost` is answered from
  `/etc/hosts` with no packet sent. The absolute `localhost.` is **not** matched by the files
  backend; it goes out as a DNS query to the resolv.conf server. Other NSS sources may still
  answer a dotted name (systemd-resolved reads `/etc/hosts`; nss-myhostname, nss-mdns), so the
  absolute lookup only removes the search list: the address filter stays the control. A
  hermetic test may only resolve the relative `localhost` through real `getaddrinfo`, and only
  where `files` comes first and `/etc/hosts` names it (Task 8, `egress/net.rs`).

## X.509 name constraints (session CA)

- rcgen 0.14 (`ring`) emits `basicConstraints` CA:TRUE pathlen:0 and `nameConstraints`, both
  critical, with `keyUsage` keyCertSign only. (AMENDMENTS-01 §11 item 4; Task 9a)
- A permitted `dNSName` `host` also permits every subdomain of `host` (RFC 5280): OpenSSL 3.0.13
  (`openssl verify`, Python `ssl`) and rustls-webpki 0.103 accept a leaf for `a.host`. A leaf
  for an unlisted name fails with "permitted subtree violation" / `NameConstraintViolation`.
- Adding an excluded `dNSName` `.host` (leading dot) refuses the subdomains while `host` itself
  still verifies, in OpenSSL 3.0.13, Python `ssl`, rustls-webpki 0.103, GnuTLS 3.8.3 and Go 1.22
  alike.
- Path length 0 on the trust anchor: OpenSSL 3.0.13 refuses root → second CA → leaf ("path
  length constraint exceeded"), and so do GnuTLS 3.8.3 and Go 1.22 ("too many intermediates
  for path length constraint"); rustls-webpki 0.103 accepts it, because a webpki trust anchor
  keeps only subject, key and name constraints. Its name constraints still bind the whole
  chain. So pathlen 0 binds OpenSSL, GnuTLS and Go clients (curl, Python, git, Node, Go
  programs), not rustls ones; prove it with those, never with a rustls verifier.
- GnuTLS (Task 9a-2, RT-SEC-10): `certtool --verify --load-ca-certificate=ca.pem
  --infile=chain.pem --verify-hostname=<name> --verify-purpose=<id-kp-serverAuth OID>` (chain: the
  leaf first, then intermediates; `--verify-hostname` takes an IP address too). Exit 0 and
  "Verified. The certificate is trusted." for the grant leaf; exit 1 for every rogue chain with
  "The certificate chain violates the signer's constraints." for a name constraint and for the
  path length alike (GnuTLS reports neither which constraint nor the depth).
- Go (`tests/redteam/tls/verify.go`, `crypto/x509` `Verify` with `DNSName`, which takes an IP
  too, and `ExtKeyUsageServerAuth`): "DNS name … is not permitted by any constraint", "is
  excluded by constraint \".mock.test\"", "IP address … is excluded by constraint
  \"0.0.0.0/0\"". Built offline with `GOTOOLCHAIN=local GOPROXY=off GOTELEMETRY=off` and
  `GOPATH`/`GOCACHE` under the test's directory.
- `openssl verify` loads the default store too unless given `-no-CApath -no-CAstore`; IP names
  need `-verify_ip`, not `-verify_hostname`. Python `ssl.create_default_context(cafile=…)` loads
  that file only (no system roots); `server_hostname` takes an IP address.
- The host's wall clock can go back while a session runs. Seen on WSL2 under load (28 Dec 2026): a
  client refused a leaf as not valid yet, its clock 1 s before the start of the certificate that
  had just been made; that day a minute measured by the wall clock was about 4 s off the uptime,
  and journald wrote "Time jumped backwards" several times. The largest step was not measured. So
  the certificates start 60 s before the session (`egress::ca::BACKDATE`, #603), and a test that
  measures a time reads the uptime or a monotonic clock, not the date.
- Searching a container for key material: libcrypto and OpenSSL's `loader_attic.so` contain the
  bare string `PRIVATE KEY`; match the armor `PRIVATE KEY-----` instead.

## hyper 1.13 HTTP/1 (intercepted tunnels)

Raw bytes into `server::conn::http1` over a duplex (Task 9a-2), on 1.12. Committed as
tests in `egress/intercept_tests.rs` where the behaviour matters to the proxy; those pass on 1.13.1
too. What has no test was not asked again there, but for the points that name 1.13.
- From 1.13 on, hyper's client drops the `Content-Length` of a response head that also has
  `Transfer-Encoding`, before its caller sees the head. Whether a head names both has to be read
  from its bytes: `egress::response_head`, with `httparse` as hyper uses it. The two end at the same
  final head for 20 kinds of head, in reads of 7, 1000 and 4096 bytes
  (`hypers_client_and_the_proxys_reader_end_at_the_same_head`). They differ for one more: a
  `Transfer-Encoding` in an HTTP/1.0 response is an error in hyper's client where a body is read (not
  for a `304`, say), and the reader has an answer there. (#508)
- On 1.13 the first `SendRequest::ready()` succeeds before the connection future was ever polled. So
  a first request that came together with the upstream's close was audited, counted and never sent
  whenever the client's side was polled before the upstream's connection. The proxy polls that
  connection first (`a_first_request_beside_the_upstreams_close_is_not_audited`). A close that the
  proxy has not read yet, or that comes while the entry is written, still leaves a request audited,
  counted and not sent: the entry comes before the effect. (#508)
- `Transfer-Encoding: chunked` with `Content-Length`: the service sees only `transfer-encoding`;
  hyper drops `Content-Length` and reads the body chunked.
- `Content-Length` twice with the same value: merged into one. Different values, `1, 1` and
  `+1`: hyper answers 400 itself (`Parse(Header(ContentLengthInvalid))` on the conn future).
- `Transfer-Encoding: gzip` (no final chunked): 400 by hyper. `gzip, chunked`, `Chunked` and two
  `chunked` lines reach the service unchanged.
- Absolute-form, `*`, `CONNECT` inside the connection, HTTP/1.0, no `Host` and two `Host` all
  reach the service. obs-fold is 400, 101 headers and a 9 KiB head are 431, all by hyper.
- `header_read_timeout` needs a `.timer(…)`. hyper looks at it only after a read that waits
  (`poll_read_head`, `conn.rs`), and tokio's `Sleep` waits without a look at the clock when the
  task's budget is used up. So the proxy's own timer polls its sleep `unconstrained`. The limit runs
  from when hyper starts waiting for a head: before the first byte and during keep-alive idle too,
  not from the head's first byte.
  Expiry is `Error::is_timeout()` with no reply. Consequence: an intercepted keep-alive tunnel
  idle for `limits.head` (10 s) between requests is closed; accepted for v1, revisit in #64.
- A body that fails on its first poll while the response head still sits in hyper's write
  buffer: hyper drops the unflushed head with the connection, so the client sees nothing at all,
  not a head and a cut. Which one a client sees depends on whether the body data was already
  there when the head was written; a test of a cut must accept both.
- `half_close` defaults to false: a client that shuts its sending side right after a request
  gets no response. The proxy sets it true (a spliced tunnel carries half-close too).
- `max_buf_size` is checked only after a read leaves the head incomplete, and one read can fill
  all spare buffer capacity (`io.rs` reads into the whole `chunk_mut()`), so with `max_buf_size`
  alone a head can pass well over it (a 65.5 KiB response head passed `max_buf_size(64 KiB)`).
  `max_header_size` is checked both on a partial head (`curr_len >= max`) and on a complete one
  (`parsed_len > max`, `role.rs`), so it is an exact cut whatever the reads: with it at 7168 /
  61440, heads of 7168 / 61440 bytes pass and 7169 / 61441 are refused, whole or split (Task
  9a-2 part 2; part 1 had read it as checked between reads only). `Meter::max_read` stays as
  defense in depth.
- The client accepts equal duplicate response `Content-Length`s, as two lines or one `6, 6`
  list, and keeps every line in the `HeaderMap`; differing ones fail its parse
  (`content_length_parse_all`, `headers.rs`). With `Transfer-Encoding: chunked` it reads chunked;
  up to 1.12 it keeps the `Content-Length` header too, from 1.13 on it drops it. The proxy refuses
  all of these (`rewrite::response`). (9a-2, #508)
- The server never writes `Content-Length` on a 204 or 304 (`can_have_content_length`); a HEAD
  answer keeps it. `Incoming::size_hint().exact()` on a client response is `Some(0)` for HEAD,
  204 and 304, whatever the header says. (9a-2)
- Two requests pipelined behind a `Connection: close` response: in 15 of 15 runs the second was
  never read (the tunnel closed after the first response), so the "upstream gone before the
  entry" branch needs a direct test (`upstream_ready`). (9a-2)
- `SendRequest::ready()` errs once the client connection future is dropped, without any I/O. A
  handshake over a `duplex` whose connection future is dropped gives a closed sender. (9a-2)
- A connection future that completed cleanly but is kept does **not** fail `ready()`: after a
  `Connection: close` response it stays pending, after keep-alive plus EOF it is `Ok` and
  `send_request` never completes (no `want::Taker` cancel on a clean shutdown). Drop the
  connection future when it completes. (9a-2, a review's probe, on 1.12. By its source, on 1.13 a
  finished future that is kept does make `ready()` fail, but for one that ended with a `101`: it
  cancels the channel and empties its queue before it completes. Not probed, and the proxy still
  drops it.)
- A response for which the server disabled keep-alive mid-exchange (`graceful_shutdown`) carries
  hyper's own `connection: close`, and a pipelined request behind it is never read. (9a-2 H1)
- `graceful_shutdown` on the server keeps reading a head it holds part of only on the
  connection's **first** request (`KA::Busy` until a head parses, `conn.rs`). It closes at once
  when the keep-alive state is `Idle` (a partial head after a finished exchange is dropped) or
  when nothing has reached hyper's read buffer yet (`dispatch.rs` `disable_keep_alive`, even if
  bytes wait in the transport). A test of a head refused after the upstream ended must let hyper
  buffer part of the first head before the upstream hangs up. With `select!`'s random branch order it
  passed or failed by chance otherwise (10 of 30); now that the upstream's side is polled first, the
  tunnel would always close with the head unread. (9a-2, #508)

## Replies through sally-shim (#71)

- On Linux loopback TCP a reset does **not** discard a reply the client already received: a
  server that read 8 KiB, answered and closed on 0.1–20 MiB of unread request still had its
  reply read 60 of 60 times. The kernel is not where RT-NET-09's 431 went.
- Through the shim it is lost: when `sallyd` closes on a client still sending, the shim's
  client→socket thread gets `EPIPE`, and `copy_half` shuts down **both** directions of the TCP
  stream, racing the socket→client thread that is relaying the reply. A Unix-socket server that
  answers and closes, behind the real `sally-shim` in a private network namespace (`unshare
  -rn`), 100 KiB request line: 21 of 200 replies empty. With a bounded drain after the reply
  (read until EOF, 256 KiB or 1 s): 0 of 200. The fix is the drain in `write_reply`.
- #76 then fixed the shim itself: a failed write stops only its own direction, and after a failed
  write toward the socket the shim discards the client's bytes until its end, and past its end
  waits for the reply to be relayed, all within the linger from that write. RT-NET-09 asserts
  the 431 for 20 MiB of headers through busybox `nc`. The final test passed 30 of 30 runs on
  the shim before its half-close fix (the client's EOF no longer ends the discard's bound) and
  10 of 10 on the merged shim; earlier versions of the test passed 13 of 13.
  Shutting the TCP read side instead of discarding would not do: after the shim's FIN, Linux
  resets a client that sends on, and busybox `nc` dies on that failed write.
- A TCP socket that is shut down and then closed sends a reset only if unread bytes are still
  queued at `close()`. If a thread drains the queue after `shutdown(Both)` (a read returns the
  queued bytes, then 0), the close is clean. A client whose window toward that socket was 0 then
  gets only ACKs to its probes, no reset, until `tcp_fin_timeout` (60 s here). So the shim's
  linger and discard deadline stop reading at the cut (a shared `cut` flag) instead of draining.
  (#76 review, 5 of 249 under 3×nproc busy loops before the flag)
- busybox `nc` does **not** exit on network EOF while its stdin is open; it runs until its input
  ends. A test that times the server's close from inside the sandbox uses `sally-shim --stdio`,
  which exits when the server closes. (RT-NET-09 slowloris)
- The shim bounds its writes toward the client with `SO_SNDTIMEO` = the linger (#155). That
  timeout is **per call**, not per stall. A TCP writer blocked on a full send queue is woken only
  when about a third of the queue is free (free space at least half of what is queued). A call
  that copied some bytes returns them when its timeout runs out; one that copied none returns
  `EAGAIN`, even if room appeared meanwhile without waking it. Toward a client that never reads,
  zero-window probes and receive-queue collapse let the client's kernel take a few KiB more now
  and then, so the write fails some lingers after it first blocked, not one. Measured on WSL2
  6.18 (`tcp_rmem` max 32 MiB, `tcp_wmem` max 4 MiB), 16 KiB writes toward a client that sent a
  request, half-closed and never reads: at a 300 ms linger, the call that filled the queue
  returned 12800 bytes after 0.30 s and the next got `EAGAIN` 0.32 s later; at 1 s, 3584 bytes
  after 1.01 s, then 94.7 KiB went in at once, 12800 bytes after 1.02 s, `EAGAIN` 1.02 s later
  (the same timing on 8 of 8 runs, 3 of them with a client that neither reads nor sends).
  At the shipped 30 s linger (the real shim, one slot, a flooding Unix-socket server, a client
  that never reads, in `unshare -rn`), one run: 3584 bytes after 31.4 s, 12800 after 30.7 s,
  `EAGAIN` 30.7 s later; the server's write failed 92.9 s after the connect and the slot was
  back at 123.3 s.
  The shim's tests therefore time a mute client's cut from the server's failed write, which
  happens when the shim's write fails, never in multiples of the linger.

## The relay as the container's entry (`--init`, `--rm`)

Probed 2026-12-07, podman 4.9.3 rootless, the tests' alpine base by digest; not on the CI
kernel (the first CI run shows it), not under load.
- SIGKILL of the main process under `--init` ends the container and every other process in it;
  a killed child of the main process does not. So a killed relay, being the entry, ends the
  container, and an `exec` still running inside dies with it (the kill test schedules its kill
  to land after its own `exec` has returned).
- A missing entry binary: `create`, `init` and `start` all exit 0 (catatonit is what podman
  starts; its exec of the missing path fails inside). 8 of 8 runs, an inspect 250 ms after
  `start` (the launcher's start grace) found the container already removed by `--rm`, so the
  start is refused. On a loaded host the removal may land after the grace; the session's exit
  watch then ends it.
- The exit status under `--rm`, with no `podman wait` started before the exit: in 4 of 5 runs
  the first inspect after a kill found nothing; 1 of 5 saw `stopped`/137 once. It cannot be read
  reliably, so the session's end reason (`relay-lost`) uses no status.
- Readiness: the relay's stderr goes to conmon, not to a file in the container, so the tests
  wait for `127.0.0.1:<port>` in LISTEN state in `/proc/net/tcp` (local address
  `0100007F:<port in hex>`, state `0A`); the relay binds IPv4 loopback only.
- A stop signal reaches the entry alone (probed 2026-12-07, same setup): `podman stop -t 3` on
  a container whose entry (PID 2, the leader of its own process group) has a child in that
  group, both trapping TERM: only the entry's trap ran; the child got no signal and was killed
  when the container ended (`SIGKILL` after 3 s, exit 137). podman-init forwards the signal to
  the entry's PID, not to its process group, so an entry's child gets a stop signal only if the
  entry passes it on.
- A failing listener ends the container (probed 2026-12-07, 5 of 5 per role, through the
  launcher, same setup): the launch runs the relay as the host user (`--userns=keep-id`), so the
  host can read `/proc/<pid>/fd` of the relay (the one child of `podman inspect`'s
  `{{.State.Pid}}`, podman-init) and lower its soft descriptor limit with `prlimit`. With it at
  the lowest free descriptor number and two connections held from inside (`podman exec -d`),
  every accept fails with EMFILE; after the bound (5 s) the relay exits 70 and the container
  ends: the workspace session `relay-lost` in 9.6 to 9.8 s, the harness container gone in 10.5
  to 11.2 s. A `podman wait` started before the exit printed 70 every time, under `--rm`.

## What a Unix socket holds unread (a harness's output)

Measured 2026-12-25 on the development host (kernel 6.18.58, `net.core.wmem_default` 212,992): bytes
that one end of a stream pair takes before a write would block, by the size of each write.
- 278 bytes in writes of 1, 27,800 of 100, 180,224 of 4 KiB, 212,992 of 16 KiB, 233,152 of 64 KiB:
  the buffer counts what each write costs the kernel, and the last write may go past it. So what is
  left of a stream when its writer has ended is less than the 256 KiB that is read of it then.
- A process can raise its own socket's buffer up to twice `net.core.wmem_max`, so a harness that
  means to can leave more; `harness.exit` then says `output_cut`. Not measured.

## How long clients hold a runtime of one thread (`net.sock`)

Read in tokio 1.55.0 and measured 2026-12-27 on the development host.
- A task may make 128 ready reads or writes in one turn (`task/coop/mod.rs`). The runtime runs up to
  61 turns before it looks at its timers and sockets again
  (`runtime/scheduler/current_thread/mod.rs`). So the turns of all clients add up.
- A task that another thread wakes stands in a queue of its own, and the runtime takes one from there
  in 31 turns for as long as tasks are ready that its own thread woke. A task that wakes the next one
  as it ends keeps it so, and the other queue moves at that pace. What wakes itself, or the future
  that the runtime was started with, does not show it.
- `yield_now` leaves its waker with the runtime, which wakes it once nothing is ready or 61 turns
  are over, after a look at timers and sockets (`task/yield_now.rs`, `runtime/scheduler/defer.rs`).
  `egress/line.rs` builds on it. That order is what this version does and no promise of tokio's:
  read it again when tokio changes.
- A budget that is used up ends a task's turn; a `Pending` that a stream makes up itself may not.
- `Sleep` waits without a look at the clock when the budget is used up. `timeout` looks at its
  timer without one when it is the work inside that used it up (`time/timeout.rs`).
- With the session's one line, a release build, and all connections with bytes ready before the
  start: the longest that a task woken from another thread waited, over six runs with clients and
  six with upstreams that never stop, on a quiet machine.

  | Connections | Clients | Upstreams | At the stop | The stop itself |
  | --- | --- | --- | --- | --- |
  | 32 | 2.1 ms | 1.1 ms | 2.5 ms | 3.8 ms |
  | 256 | 7.9 ms | 2.3 ms | 3.3 ms | 25 ms |
  | 1024 | 4.6 ms | 4.4 ms | 4.0 ms | 0.10 s |

  Beside other work (load 40 on 32 threads) the longest was 31 ms, and 123 ms at a stop. Every
  connection's `egress.close` was in the log once the stop had ended.

## What a crossing between two threads costs (`egress/pair.rs`)

Measured 2026-12-27 on the development host, beside other work: 1 GiB through one spliced tunnel of
the real listener, release build, five runs of each in turns.

- One crossing, a wake of the other thread and its turn, takes 27 to 29 µs whatever it carries. So
  the bytes that cross at once decide the rate, and whether one side has more ready while the other
  works.

  | Form | Download, median (slowest) | Upload, median (slowest) |
  | --- | --- | --- |
  | One thread for all of it, no pair | 1.7 GiB/s (0.9) | 1.7 GiB/s (0.9) |
  | 4 KiB each way in the pair, copied 2 KiB at a time | 92 MiB/s (87) | 110 MiB/s (104) |
  | 8 KiB towards the client, 4 KiB from it, as it is now | 179 MiB/s (178) | 119 MiB/s (117) |

- Two forms of the same size were no faster than the second row. Bytes that stay in the pair until
  the client took them make the threads take turns: 94 to 101 MiB/s down. So does a read of the
  client for no more than the pair has room for: 79 to 96 MiB/s up. Hence bytes leave the pair
  before the write, and one piece is read ahead.
- Larger buffers are faster: with 64 KiB in the pair a download made about 1.3 GiB/s. They cost that
  memory for each of up to 1024 connections of a session.
- What a test's process grew by with 1000 tunnels open (debug build, both ends of each in that
  process too): 48 MiB at most when each carried 64 KiB both ways (RT-NET-09, bound 55 MiB), 54 MiB
  when no client reads, 56 MiB when nobody reads on either side.

## How long the last close of a file takes (`net.sock`, `infer.sock`)

Whoever closes a file with no name last also waits while its blocks are freed, and that time grows
with the number of pieces the file is in, more than with its size. Measured 2026-12-27 on the
development host (WSL2 kernel 6.18.58, ext4), by hand and quiet, three runs. The file is written in
one go and put to disk, then every second block of 4 KiB is given back (`fallocate`, a hole), so
that each block left is a piece of its own; its name is removed while it is open, and the close is
timed.

| Pieces (size before the holes) | Close | The same size in one go |
| --- | --- | --- |
| 50,048 (391 MiB) | 0.10 s | 0.014 to 0.016 s |
| 200,064 (1563 MiB) | 0.40 to 0.42 s | 0.057 to 0.062 s |

- On another machine the read that closed a file written in 50,000 pieces waited 3 s, and 12 s for
  200,000. How that one was written and on which filesystem was not noted, so the two machines are
  not compared. Both grow about fourfold for four times the pieces, and no fixed limit is known.
- A file on a hung filesystem was not measured: nothing here makes one without a device of its own.
- No test makes such a file, because the time depends on the machine: RT-NET-15 uses a close that is
  told how long to wait.

## How long the work on one whole reply holds sallyd's thread

An engine's whole reply is checked, written out and hashed in one turn of the thread that serves
every session. Measured 2026-12-29 on the development host (WSL2 kernel 6.18.58, 32 threads, load
5.5 from other work), release build, by hand: one chat over the path of
`crates/sallyd/src/llm/engine_path_tests.rs`, the harness and the stand-in engine on threads of their
own, and the longest that a task woken from another thread waited meanwhile (the measure of
RT-NET-15). Each reply is just under the cap of 16 MiB; three runs, the least and the most.

| The reply | Longest wait |
| --- | --- |
| `ok`, for comparison | 0.16 to 0.19 ms |
| plain text | 25 ms |
| text of `\n` escapes only | 69 to 74 ms |
| text of `\u0001` escapes only | 47 ms |
| a skipped object with 65,504 keys of 251 bytes | 34 to 35 ms |

- The third row has the most escapes that fit, each read and written anew: 8.4 million of two bytes.
- The last one is only read: nothing of the object is passed on.

What such replies do to other sessions was measured on the same day and host, release build, by
hand (load 15.7 at the start, falling to 2.6). Four sessions ran in containers, over the registry and
`control.sock`'s methods on one thread as the daemon has it, every client on a thread of its own. For
30 s one session's harness asked over its four connections, each again once it had its answer, and
its engine gave the third row's reply each time: 138, 148 and 144 replies in the three runs, close to
the five a second that the rate allows. Meanwhile each of the three below was timed once, from its
cause to its effect. Three runs with those replies and three without, the least and the most:

| What | Without | With such replies |
| --- | --- | --- |
| Another session's stop, until it is answered with the session gone | 184 to 208 ms | 247 to 343 ms |
| An approval's answer, until the command it allowed has run | 157 to 179 ms | 153 to 191 ms |
| Another session's time limit, until that session is gone | 198 to 246 ms | 224 to 288 ms |
| The longest that a woken task waited in the 30 s | 1.2 to 4.1 ms | 84 to 128 ms |

- The last row is more than the 74 ms of one reply by itself: a woken task can wait for other work of
  the thread too, and the machine was busier.
- The audit log was the tests' own, in memory: its writer's time on a disk is not in these numbers.
- No test asserts a time, because it depends on the build and the machine.

## A variable named alone in `podman create` (a harness's task)

Probed 2026-12-25 on the development host (WSL2 kernel 6.18.58, Podman 4.9.3 rootless, crun), with a
store and a runtime folder of the probe's own, so that it could end the pause process. Processes of
other users could not be read and were not searched. Not probed by hand on CI's podman, which is
4.9.3 too (27 Dec 2026): there `rt_sup_01_a_harnesss_task_is_kept_by_its_container_alone` passed,
which shows the config's value and who has it after a launch with a pause process there before it,
not the case without one.
- `--env NAME` beside `--env-host=false` and `--http-proxy=false`, the value only in podman's own
  environment: the container's `.Config.Env` has it byte for byte (line feeds, quotes and UTF-8
  included, 65,536 bytes too), and `.Config.CreateCommand` has the name alone.
- The variable not set in podman's environment: `create` succeeds, says nothing, and the container
  has no such variable (or its image's).
- Which processes have the value in `/proc/<pid>/environ` afterwards: after `create` and after
  `init` none, after `start` the container's own. But where no pause process is there when that
  `create` runs, podman starts one (`catatonit -P`) with its whole environment, so that process
  has the value until it ends, which the container's removal does not bring about. A podman
  without the variable that runs first makes the pause process without it.

## An ignored SIGCHLD

Probed 2026-12-07 on the host (WSL2 kernel 6.18), not in a container.
- `bash -c "trap '' CHLD; exec …"` hands an ignored SIGCHLD to the program it execs (`SigIgn`
  in `/proc/self/status` shows bit 16); `sh -c` (dash) with the same trap does not (`SigIgn` 0).
- With SIGCHLD ignored the kernel reaps a child itself. A non-blocking wait on a live child
  says it is still running; a blocking wait waits until the child ends, then fails with ECHILD;
  any wait after it ended fails with ECHILD. So a failed wait never leaves a child running.
  `run` mode reads its child's status this way: before any cause the failure is the run's error
  (exit 1); after a cause, the cause decides the end (exit 70). The shim's unit tests re-run
  themselves under that `bash` form (`entry_tests.rs`).
- Not closed: with SIGCHLD ignored a child that already ended has freed its pid, so `run`
  mode's kill after a cause could reach a process that reused that pid inside the sandbox (only
  after the pid counter wraps in the container's pid namespace). A pidfd would close it; std
  alone does not give one.

## An inference instance's end

Probed 2026-12-09 on the development host (WSL2 kernel 6.18.58, Podman 4.9.3 rootless, crun,
cgroup v2); the GitHub runner's kernel was not probed. A stand-in engine (`sleep 5`, then an
`awk` string that doubles) under `--memory` 64 MiB, `--rm`, `--init`, launched through
`launch_inference`; 20 runs each of
`scripts/test-run.sh cargo test -p sallyd --test instance_end an_engine_killed -- --nocapture`,
which prints the `infer.unload` reason.
- The observer wakes on the init's pidfd and reads `memory.events` at once. That read came
  before the cgroup was removed in 8 of 20 runs (reason `oom`); in 12 the cgroup was already
  gone (`ENODEV`) and the reason was `killed`. The cgroup goes within milliseconds of the
  init's end, so the read after the end is a race the observer often loses.
- With the 1 s ticks' readings counted too (an end is `oom` when the last reading before it
  already counted a memory kill since launch), 13 of 20 runs gave `oom` and 7 `killed`: in
  those 7 the kill and the end both fell between two ticks.
- A clean exit (`sleep 5`, then `exit 0`) has the same race: `exited` when the read wins,
  `killed` when it loses. So `killed` means the end was not read, not that something killed
  the engine; the tests accept either and print the reason.

## The connect to an instance's socket

Probed 2026-12-09 on the development host (WSL2 kernel 6.18.58, Podman 4.9.3 rootless, crun);
on the GitHub runner (ubuntu-24.04, image 20261129.29.1, Podman 4.9.3) the same tests passed on
2026-12-24, so a. holds there too. `crates/sallyd/tests/infer_connect.rs` launches an
instance whose stand-in engine is the red-team probe's `listen` mode on
`/run/sallyport/infer.sock`, and prints what it sees.
- a. `/proc/<init>/root` opened `O_PATH`, then `openat2(root, "run/sallyport/infer.sock",
  O_PATH | O_NOFOLLOW, RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` gives a
  handle whose `fstat` is a socket; `connect` to `/proc/self/fd/<handle>` reaches the engine (it
  answers). Works.
- b. `getsockopt(SOL_SOCKET, SO_PEERPIDFD)` on a Unix stream socket returns a pidfd (checked by
  hand on a socket pair). rustix 1.1.6 has no getter for it, and a raw call needs `unsafe`.
- c. With the process that listened gone (it forked, its child accepts, it exited),
  `SO_PEERCRED` still names that process: its uid and gid, and its pid, which no longer exists.
  The peer credentials are recorded at `listen`, not at `accept`.
- d. Inside, `/run/sallyport` is `0:0` mode `1777` and the engine runs as uid 1000. From the
  host through the init's root, the directory is `100000:100000` (the namespace's root) and the
  socket `1000:1000` mode `0755`: the engine's uid is the user's own on the host (`keep-id`), so
  the peer's uid and gid after the connect are the user's.
- e. A 64 × 4 KiB write into the tmpfs fails with `No space left on device` after 64 KiB
  (16 blocks of 4 KiB). The tmpfs is a mount of its own (type `0x1021994`), on another device
  than the host runtime directory. What it holds is charged to the instance: `shmem` in its
  cgroup's `memory.stat` falls by at least the 64 KiB when the fill is removed (tmpfs pages are
  shared memory of the writer). The free space of the host runtime directory (the test's own, on
  the build disk) is the same just before and just after that removal, while the tmpfs's own goes
  from 0 to 64 KiB.
- f. A Unix stream `connect` to a listener whose queue is full waits, with no bound, until the
  listener accepts: a blocking connect to an engine that listens with a backlog of 0 and never
  accepts would hold its caller. On a non-blocking socket the same connect fails `EAGAIN` at
  once (Unix sockets do not answer `EINPROGRESS`). With a backlog of 0 one connect is queued and
  the next is refused (`sandbox/connect_tests.rs`, leg (g) of RT-INF-06). The broker's connect is
  non-blocking from the start.

## Test writing

- `dd of=<name>` while a renamer cycles names loses data when `mv` replaces a re-created name;
  write through fds opened before the renamer starts. (6c-2a churn)
- Host `git status` rewrites the index unless `GIT_OPTIONAL_LOCKS=0`; set it when a test compares
  `.git` before and after. (6c-2, FS-12)
- The pre-commit guard blocks Windows user-profile paths in test files; use `C:\ProgramData`.
  (6c-2a)
- Any 127/8 address binds on `lo` with no setup (Linux and WSL2); connects to it get source
  `127.0.0.1`. A per-test loopback address gives a test a port no other test can take. (#23)
- "Bind `:0`, close, re-bind" is not a free-port check in a multithreaded test binary: a listener
  closed while a sibling test's child is forking stays LISTEN until that child execs, so the
  port is still taken (and can accept your connect). Use a fixed port on a private address. (#23)
- `accept()` reserves its descriptor number before blocking; `/proc/<pid>/fd` does not list it.
  To force EMFILE, set the soft limit to the lowest free number (`prlimit --pid P --nofile=N:`
  keeps the hard limit, so it can be raised again). (#36 shim)
- `VmPeak` of a test child is blind to up to 64 MiB under glibc: libtest runs the test on a
  thread of its own, and that thread's first `malloc` creates an arena by mapping 128 MiB and
  trimming it to 64 MiB, so every child's peak address space carries a passing 64 MiB. Measured
  on a debug test binary: a child reserving 256 MiB showed 192 MiB more than the build-only
  child; with `MALLOC_ARENA_MAX=1` (one arena) it showed 256 MiB + 4 KiB, and three identical
  children's `VmPeak` were equal to the KiB (`VmHWM` within 16 KiB). `common::peak::measure_both`
  sets it; its 256 MiB control fails without it. (RT-MDL-03)
- An inherited `MALLOC_PERTURB_` makes glibc write what it hands out: a child reserving 256 MiB
  with `MALLOC_PERTURB_=165` showed 266,456 KiB resident instead of 4,300. `measure_both` strips
  it and the other allocator settings (`common::peak::ALLOCATOR_ENV`); RT-MDL-03 passes with it
  set in the parent. The others' effects are reasoned from glibc's documentation, not measured.
  (RT-MDL-03)
- glibc raises its mapping threshold to the largest mapped block freed so far (up to 32 MiB), and
  a process that has freed one of 4 MiB then keeps blocks up to that size in its heap. Measured on
  glibc 2.39 (Ubuntu 24.04, WSL2, debug test binary) with the check of a chat body, KiB over a
  fresh control, highest of three runs over nine shapes, with the default arenas: fresh 18,348;
  after a 4 MiB body refused before the parse 18,748; after one of 3.5 MiB that is no JSON 21,896;
  after three chats whose trees were built 22,412. With one arena (`MALLOC_ARENA_MAX=1`), as in
  `sallyd`, whose checks run on its first thread: 18,704, 18,872, 21,900 and 22,296, and in two of
  24 runs of the shapes with an escape near the string's end 25,464 and 25,556 after the chats.
  With `MALLOC_MMAP_THRESHOLD_=131072` in the environment the threshold stays where it is: at most
  18,716 in 1,080 runs with one arena, 30 for each shape and each of the four; 52 mixed chats in
  one process left it 16 KiB larger than the first four did. Fifty mixed chats in one process, over
  a control that only copies the bodies: with the setting 18,112 to 19,076 in 40 runs, and once
  19,228 on a loaded machine; without it 24,784 to 25,088 in the same 40, and up to 25,608 in three
  before them. `GLIBC_TUNABLES` with
  `glibc.malloc.mmap_threshold=33554432` wins over the variable: 22,152 after the chats, 18,028
  without it. In a program with file capabilities (a copy of `printenv` with
  `cap_net_bind_service+ep`) the variable is gone from the environment; that a set-id program loses
  it the same way is glibc's documentation, not measured. (RT-INF-03)
- With that threshold a process that checks four large bodies round after round does not grow, but
  glibc's per-thread cache can keep one tree's worth of heap once, by how the heap is laid out.
  Resident KiB after each of eight rounds, one arena, the same test binary (a part of each refused
  key is kept by a hand mutation):

  | kept per round | per-thread cache off (`glibc.malloc.tcache_count=0`) | cache on |
  |---|---|---|
  | nothing | 30,516 in all eight | 34,656, then up to 34,668 |
  | 64 KiB | 30,588, 23,652, then 64 more a round to 24,036 | 34,792, then about 68 more a round to 35,256 |
  | the whole key | 34,284, 31,048, then about 3,760 more a round to 53,616 | 38,424, then about 3,760 more a round to 64,768 |

  The step down of about 7 MiB after the first round is why the growth test compares its last round
  with the lowest earlier one: against the first round 64 KiB kept each time would pass. Without the
  threshold, and with the cache off, all eight are 19,420: less stays resident then, though a
  check's peak is higher. (RT-INF-03)
- The whole path of a chat, not its check alone, by hand (2026-12-24, glibc 2.39, WSL2, dev build):
  a process with `sallyd`'s library, its restart for the allocator setting and its runtime, a
  registry whose audit log is a file, and a session with a model whose engine is the stand-in in its
  container; the `sallyd` binary itself is below. Another process sent it twenty chats of the
  cap's size, one after another, in one fixed order: the nine costly shapes twice, one long text
  and one of 1,000 turns. The peak (`VmHWM`) after them, less what was resident (`VmRSS`) before
  the first, in KiB. The body itself, 4,096, is in it, so the bound of 20,480 on the check allows
  24,576 here.

  | | with the setting | without |
  |---|---|---|
  | the body held until its refusal was answered | 24,456 to 25,004 in 3 runs | 35,324 |
  | the same without the refused keys | 21,172 to 22,428 in 3 runs | 30,080 |
  | the body freed before its refusal is written | 20,984 to 23,208 in 9 runs | 32,664 to 38,292 in 3 |

  Resident memory did not grow over the last ten chats. Before the first the process held 27,364 to
  27,656; an idle `sallyd` in a clean environment held 21,612. Reading the body into one buffer,
  in place of collecting its pieces, changed nothing (24,688 to 25,720) and is not done. (RT-INF-03)

  The same twenty chats to the `sallyd` binary (2026-12-25, dev build): started in a clean
  environment with folders and an image store of its own, the model imported and the session
  created over `control.sock`. 21,232 to 22,420 KiB in 9 runs with the body, so within the 24,576
  for the whole path; 17,136 to 18,324 without it (the body's 4,096 taken off, not measured
  apart), beside the 20,480 for the check alone, which `tests/llm_body_peak.rs` holds. Idle it held
  22,440 to 23,156, and with the session 27,668 to 28,248 before the first chat. `VmRSS` did not
  climb over the last ten chats in the three runs whose logs were kept. Three more runs once the
  path of a chat was split between `llm.sock` and `sessions.chat` (the same day, every log kept):
  21,084 to 22,108 with the body, 16,988 to 18,012 without it, and no climb. The chats came one at a
  time: what a session's other connections hold meanwhile, up to about one body or request each,
  is not in these figures. The process cannot be dumped, so `/proc/<pid>/environ` is closed to the user too; `status` is not.
  A private `XDG_RUNTIME_DIR` needs a link to the user's `bus`: without one podman falls back to
  cgroupfs, and the launch is refused `config-mismatch`.

## Fuzz crate on pinned stable

- `fuzz/` is a detached crate; `make lint`'s clippy never builds it, so a removed `pub` item it
  imports fails only CI's `fuzz` job (#165). `cargo check --locked --manifest-path
  fuzz/Cargo.toml --bins` works on the pinned stable toolchain: libfuzzer-sys's build script
  compiles libFuzzer with the host C++ compiler, no nightly or sanitizer needed for a check.
  About 8 s from an empty `--target-dir` of its own (`target/fuzz-check`), about 0.1 s warm
  with nothing changed, and it fails with
  E0432 on `escape_target` re-added to `egress_head.rs`'s imports.

## llama.cpp GGUF read path (for the strict parser)

Read at llama.cpp commit a49db739fba21964e5a05c4d8c35e352b293242e (2026-11-17), files
`ggml/include/ggml.h`, `ggml/src/ggml.c` (`type_traits`), `ggml/src/ggml-common.h` (block
structs, each with a `static_assert` on its size), `ggml/include/gguf.h`, `ggml/src/gguf.cpp`
(`gguf_init_from_reader`), `src/llama-model.cpp` (`load_hparams`, `llama_model_chat_template`),
`src/llama-impl.cpp` (`gguf_data_to_str`, `gguf_kv_to_str`). The engine's source in `images/pins`
is pinned at the same commit. The tensor types, the key names and the metadata value types are
compared with what that engine prints of its own (`images/engine/`); the value type each key is
read as, and the memory dispatch below, are held by their tests' `READ_AT` alone.
- ggml types: 36 live ids, 0–43 without 4, 5, 31–33, 36–38 (removed; their `type_traits`
  entries are placeholders with block size 0). `GGML_TYPE_COUNT` = 44. Ids 40–43 (NVFP4, Q1_0,
  Q2_0, F8_E4M3) are the newest.
- gguf value types 0–12; an array's element type is read like any type, and an array of arrays
  is refused ("invalid GGUF type").
- Version 0 and 1 refused, above 3 refused, `(version & 0xFFFF) == 0` refused as a byte-order
  mismatch. Versions 2 and 3 parse the same way.
- Keys: empty and duplicate refused; no length limit beyond 1 GiB per string; compared as C
  strings. Bool: any nonzero byte is true. `general.alignment`: must be u32, nonzero, power of 2.
- Tensor names: length must be < 64 (`GGML_MAX_NAME`), duplicates refused. `n_dims ≤ 4`, each
  `ne ≥ 0` (zero allowed), element count overflow checked, `ne[0] % block_size == 0`.
- Offsets: no per-tensor alignment check; instead each offset must equal the running total
  (first 0, each next = previous + `GGML_PAD(nbytes, alignment)`), so the data is contiguous.
- String values (the chat template included) reach the engine's callers through
  `std::string::c_str()`, so the engine sees only the text before a NUL.
- `split.count` > 1 makes the model loader (`src/llama-model-loader.cpp`) derive the sibling
  shard paths (`*-0000N-of-0000M.gguf`) and open them from the same directory.
- `load_hparams` copies every non-array metadata value into the model's key/value map as text
  (`gguf_kv_to_str`: u32 42 → `"42"`, bool → `"true"`/`"false"`, f32 via `std::to_string`,
  strings unchanged) and skips arrays. `llama_model_chat_template` returns the map's text for
  the template key; without one it returns no template, except the built-in name
  `mistral-v7-tekken` for an unnamed lookup on a Tekken pre-tokenizer with 40 layers. So a
  scalar `tokenizer.chat_template` reaches the engine as template text, and an array one is
  dropped (the engine acts as if the key were absent). Not read: the second half of
  `src/llama-model-loader.cpp` and what the server uses when the model has no template; nothing
  here is claimed about them. (The template key names: see the next section.)
- The strict parser is narrower on purpose: zero dims, zero tensors, bool bytes other than 0/1,
  alignment below 8, non-printable keys, a NUL in a name, a template, any string value or any
  element of a string array, a chat-template key whose value is not a string, `split.count`
  other than a u16 of 0 or 1, and bytes after the last tensor other than its padding to the
  alignment are refused.
- On every engine bump: re-read `type_traits` and the block structs, update `TYPES` in
  `gguf/types.rs` and its second writing `UPSTREAM` in `gguf/types_tests.rs`, then move that
  test's `READ_AT`. `sally_core::model::ENGINE_COMMIT` moves only once every table it lists has
  been re-read (this one, the memory dispatch's and the key table's), and in the same change as the pinned
  source and the three snapshots in `images/engine/`: the image build and sally-core's tests both
  fail while any of the five names another commit. The build refuses before it starts until all
  five agree, so set the new commit in each first, the snapshots' first lines included; the build
  then fails on what the new engine prints and leaves it in `target/images/engine/`. Read each
  difference before it becomes the snapshot.

## llama.cpp typed metadata reads (for the key table)

Read at the same commit (a49db739…), for `KEYS` in `crates/sally-core/src/model/gguf/keys.rs`.
- The getters (`src/llama-model-loader.cpp` 134-530): `get_key<T>` takes the scalar of exactly
  T's type and throws on any other (166-173; the pooling enums are read as `uint32_t`, 451-460).
  `get_arr` takes an array only; an optional `get_arr` on a scalar returns not-found without a
  word (311-316, 357-362). Into a vector it takes UINT32 or INT32 for 32-bit ints, UINT64,
  FLOAT32 or STRING (321-325); into a fixed-size array also BOOL for ints (369-372).
  `get_key_or_arr` into a fixed-size array takes the scalar or such an array; the scalar-only
  `get_key_or_arr(kid, uint32_t &)` drops an array without a word when optional (521-526; no
  call site uses it at this commit). `get_arr_n` takes any array and throws on a scalar.
- Procedure: two scratch extractions over `src/**/*.cpp`, neither committed. The first lists
  every call of the four getters with its key (`LLM_KV_NAMES` in `src/llama-arch.cpp`) and the
  type of its destination, from the nearest local declaration or the `llama_hparams` field. The
  second looks each destination up again by name across every header and the calling file. They
  agreed on every pattern's form once the rows neither could type were read by hand (locals
  declared with parentheses, struct members in `src/models/models.h`, the special-token loop at
  `src/llama-vocab.cpp` 2960-2994). Counts: 1,114 call sites in 170 files (`get_key` 940,
  `get_key_or_arr` 115, `get_arr` 49, `get_arr_n` 10), 274 distinct patterns. One of them is not
  a key: `kid` in `qwen4exp_require_arr_len` (`src/models/qwen4exp.cpp` 17-24), a helper whose
  three callers (128-130) add a `get_arr_n` to patterns already read as UINT64 arrays. With it
  and `split.count` (its own refusal) out, the three direct reads in and the two literal entries
  below, the table has 277 entries; its second writing in `keys_tests.rs` lists them per form.
- Direct reads, in the table: `tokenizer.ggml.tokens` (array of STRING), `.scores` (array of
  FLOAT32 or INT32, both read as written) and `.token_type` (array of INT32)
  (`src/llama-vocab.cpp` 2822-2867), and `general.tensor_extra.prec_a4` (array of BOOL,
  `src/llama-model.cpp` 1409-1427). The engine refuses scores or token types shorter than the
  token list (2844-2847, 2862-2865) and ignores what lies past its end; the parser requires
  each to be exactly as long, and refuses one without the list. Direct reads left out, since the
  engine checks their type and throws itself: `tokenizer.ggml.merges` (2305-2323, 2423-2435),
  `.precompiled_charsmap` (2358-2370), `.suppress_tokens` (3057-3064). Not read for other arrays
  indexed together: the graph bodies under `src/models/`.
- Patterns read in more than one form (architecture, call site, read, what it takes):
  `{arch}.attention.sliding_window_pattern`: about 22 architectures through `load_swa_pattern`
  (`src/llama-model.cpp` 4131-4137, optional array, else a `uint32_t`: a fallback chain is one
  read) take UINT32 or an array of BOOL/UINT32/INT32; gemma4, flint, step35 and the others read
  a required array and throw on a scalar; beam, inkling2, maion-coder and ricursive add a
  `get_arr_n`. A real converter writes the scalar (`conversion/plamo.py` 200, a `uint32` from
  `gguf_writer.py` 861-865, read by plamo3 through `load_swa_pattern`).
  `.compress_ratios`: deepseek4 (48, 53) a required array; qwen4exp (62) scalar or array; dflash's
  DSV4 path (`dspark.cpp` 24) an optional array, which drops a scalar.
  `.indexer.types`: dots3note (40) a required array; glm-dsa, glm5-next, hy-v4, kimi-k31,
  minimax-m3, mistral-large4 scalar or array.
  `.rope_pattern`: dflash (82), mistral-large4 (35), ricursive (41) scalar or array; flint (14) a
  required array; granite_swa (`granite-swa.cpp` 43) an optional array, which drops a scalar.
  `{arch}.ple.layers`: deepseek41 (85-86, optional) and qwen4exp (90-93) both an array of
  UINT32/INT32.
- The combining rule: an entry takes the union over architectures of what each reads (reads on
  one path intersect). A literal entry narrows it for one architecture only where that
  architecture's read finds nothing, without a word, in a form the union takes: so
  `dflash.attention.compress_ratios` and `granite_swa.attention.rope_pattern` (architecture
  names at `src/llama-arch.cpp` 159 and 118) take an array only. Any other architecture-named
  entry needs a design decision first. Left to the engine: for the first four patterns, a scalar
  under an architecture whose loader requires an array passes the parser and is refused loudly
  at load; dflash off its DSV4 path does not read `compress_ratios` at all.
- Key names: `LLM_KV::operator()` (`src/llama-arch.cpp` 1322-1330) formats `%s` with the
  architecture's own name and appends `.<suffix>` when given, so a named chat template is
  `tokenizer.chat_template.<name>` (`src/llama-model.cpp` 3959-3962). Keys read through the
  text map of `load_hparams` rather than a typed getter are not in the table, for example
  `dflash.sample_from_anchor` (`src/models/dspark.cpp` 205). `dflash.block_size`, read there
  through the text map too (199-201), is also read with a typed getter (`src/models/dflash.cpp`
  33), so `{arch}.block_size` covers it.
- On every engine bump: run both extractions again, read by hand what they cannot type, and
  re-derive every pattern read in more than one form, looking for an optional `get_arr` or an
  optional scalar-only `get_key_or_arr` beside a wider read in another architecture; update
  `KEYS`, its second writing in `keys_tests.rs` and that test's `READ_AT`.

## llama.cpp memory dispatch (for the memory estimate)

Read at the same commit a49db739 (2026-12-06) for `sally_core::model::fit`.
- Row lengths: `src/llama-model.cpp` 1626-1630 sets each head's key and value rows to
  `n_embd / n_head`, then reads `<arch>.attention.key_length` and `.value_length` over them;
  1650-1653 does the same for `.key_length_swa` and `.value_length_swa` (key strings at
  `src/llama-arch.cpp` 295-296 and 325-326). `src/llama-hparams.cpp` 140-166: a layer's rows are
  the sliding-window ones on a sliding-window layer, times its key-value heads;
  `src/llama-kv-cache.cpp` 209-234 allocates K and V per layer of that size, times the cells.
- Cells: `src/llama-context.cpp` 409 and 415 pad the context to a multiple of 256; with several
  slots and a split cache each slot is padded (414-422), so the total is larger.
  `src/llama-kv-cache-iswa.cpp` 69-80: the sliding-window cache is at most the base cache.
- Dispatch: `create_memory` (`src/llama-model.cpp` 2942-3526) picks the memory type from the
  architecture alone: no cache for the encoder and diffusion cases (2956-2971); its own cache for
  minimax-m3, glm-dsa, deepseek32, mistral-large4, glm5-next, hy_v4, dots3note, deepseek4,
  deepseek41 and dflash (2975-3282); recurrent or hybrid memory for the names in
  `llm_arch_is_recurrent` and `llm_arch_is_hybrid` (`src/llama-arch.cpp` 1381-1426, exact name
  match at 1367-1371); otherwise the plain cache, or the plain sliding-window pair.
- Per-architecture setup (`load_arch_hparams`, the 182 files of `src/models/`), grepped for
  writes by assignment and by reference to `n_layer_all`, `n_head_kv_arr`, `n_head_arr` and
  `n_embd_head_{k,v}_{full,swa}`: `n_embd_head_v_full` in kimi-k3.cpp 27, kimi-k31.cpp 27 and
  glm5-next.cpp 19 (all refused); plamo2.cpp 15-16 (refused); gemma4.cpp 25-26 and
  gemma4-assistant.cpp 17-18 (the sliding-window row keys, read); nanbeige.cpp 19-32
  (`n_layer_all = block_count * num_loops`) and granite-switch.cpp 61-71 (one extra layer at one
  key-value head), both refused. gemma3n.cpp and gemma4.cpp only remove cache layers.
- On every engine bump: re-read the row lengths, the cell padding, `create_memory`, the two
  predicates and the `src/models/` grep above, update `UNMODELLED` in `fit.rs` (#413) and the
  module doc's line references, then move `READ_AT` in `fit_tests.rs`. With the bump
  steps of the GGUF read path and of the key table also done, move `sally_core::model::ENGINE_COMMIT`. The dated readings
  in this file keep the commit they were read at.

## llama.cpp's HTTP client and `--offline` (for the inference command)

Built at the same commit a49db739 with `LLAMA_OPENSSL=OFF` and run (2026-12-23).
- The HTTP library cannot be left out: the server is linked with it. Without TLS an `https` URL is
  refused by name. Over plain `http`, `--model-url` downloaded a file whole, and `-hf` with
  `HF_ENDPOINT` set sent its request. With no network the download failed.
- With `--offline` three download options made no request: `--model-url`, `--hf-repo` (`-hf`) and
  `--mmproj-url`; the first two also with `LLAMA_ARG_OFFLINE=0` set. A local model loads and
  answers as before.
- It does not stop every one: `--docker-repo` does not look at it, and only the missing TLS stops
  that request (2026-12-24). A launch never passes that option, and its container has no network.

## CUDA 12.9 beside glibc 2.41 (for the graphics card's engine)

Tried in the pinned compiler image, with no network (2026-12-29): Debian 13, GCC 14.2.0, glibc
2.41 (2.41-12+deb13u6), NVIDIA's compiler 12.9.86.
- No CUDA file that includes `math.h` compiles. glibc 2.41 declares `sinpi`, `sinpif`, `cospi` and
  `cospif`, which are new in C23, and CUDA's own header declares the same four in a way that does
  not go with them. CMake's first look at the compiler fails on it already.
- glibc shows the four only while `__GLIBC_USE_IEC_60559_FUNCS_EXT_C23` is on, and sets that switch
  in `bits/libc-header-start.h`, again for each of its headers. A header of the same name in front
  of it (`images/engine-gpu/libc-header-start.h`), for CUDA files alone, reads glibc's and turns the
  switch off; then they compile.
- 12.9 takes GCC up to 14 as its host compiler (`crt/host_config.h`).

## The graphics driver's files under WSL

By listing only; no program of the card was run (2026-12-29, WSL2, kernel 6.18).
- Under `/usr/lib/wsl/drivers` three folders hold `nvcubins.bin`; one of them alone also holds
  `libcuda.so.1.1`, `libcuda_loader.so` and `libnvdxgdmal.so.1`. A single name does not tell the
  folder in use.
- Every file is root's, mode 555, a regular file. `libcuda.so.1.1` 33,415,464 bytes,
  `libcuda_loader.so` 188,048, `nvcubins.bin` 74,028,816, `libnvdxgdmal.so.1` 67,656;
  `/usr/lib/wsl/lib/libdxcore.so` 942,048, `/usr/lib/wsl/lib/libcuda.so.1` 188,048 (no link).
- What they need (`readelf -d`): all five libraries need `libc.so.6`, `libdl.so.2` and
  `libpthread.so.0`; `libcuda.so.1.1` also `libm.so.6` and `librt.so.1`; `libnvdxgdmal.so.1` also
  `librt.so.1`; `libdxcore.so` also `libm.so.6`. No RPATH, no RUNPATH. No file needs a C++ library
  by this table. What they load by themselves while running is not in it.
- `/usr/lib/wsl/drivers` is a 9p mount, `ro,nosuid,nodev`. `/usr/lib/wsl/lib` is an overlay,
  `rw,nosuid,nodev`, with an upper folder of its own. Its lower folders, `/gpu_lib_packaged` and
  `/gpu_lib_inbox`, are WSL's and cannot be seen from here; the inode numbers of the two files taken
  from it are Windows' file numbers in form, so what they hold is Windows' to decide too.
- A read of `libcuda.so.1.1` on the 9p mount (`msize=65536`) failed once with `ENOMEM`
  (2026-12-31, kernel 6.18). The kernel's log at that moment:
  `page allocation failure: order:4, mode:GFP_NOFS|__GFP_COMP`, in `p9_tag_alloc`: it wanted 64 KiB
  in one piece. 46 GB were available, nearly all of it file cache. The next launch, 90 s later,
  read every file. Not measured: how long it lasts, and whether smaller reads avoid it.
- The folders above the files are root's: `/`, `/usr`, `/usr/lib`, `/usr/lib/wsl` and
  `/usr/lib/wsl/lib` of mode 755, `/usr/lib/wsl/drivers` and every folder in it 555. It has 969
  entries, 848 of them folders and none a link, and a user can look into each of them.
- `/dev/dxg` is a character device, 10:258, root's, mode 666.
- What answers a call to `/dev/dxg`, by reading the public source of the kernel
  (microsoft/WSL2-Linux-Kernel, the tag of the kernel in use, `include/uapi/misc/d3dkmthk.h` and
  `drivers/hv/dxgkrnl/`): the kernel's own driver reads the call and what its pointers name, then
  passes requests to Windows. It knows 67 calls, all of type 0x47. Two of them (0x14, 0x3e) list and
  open every adapter of the computer. Several carry a block of the graphics maker's own data, which
  the kernel passes on. So the number of a call says neither which adapter it is for nor what it
  carries.

## The engine's image for the graphics card, started under WSL

Its first start (2026-12-29): one NVIDIA card of the 50 series, driver 621.01, kernel 6.18, Podman
4.9.3 rootless, crun. The container had the processor engine's limits and settings
(`--network=none`, read-only root, no capability, `no-new-privileges`, 64 processes, 512
descriptors, two small tmpfs), 8 processors and 6 GiB, a model of 2.1 GiB, a context of 8192,
`/dev/dxg` by `--device`, and the driver's files each bound by itself `ro,nosuid,nodev`. NVIDIA's
helper for containers was not used.
- **It works.** Ready in 1.5 to 3.5 s, three prompts answered. The most tasks seen: 20 of 64. The
  container's memory peaked at 0.4 to 2.6 GiB, the most when the model's file was not in the page
  cache.
- **How podman writes the device:** no entry in `linux.devices`, nothing in `resources.devices`, no
  hook. One mount: `/dev/dxg` from `/dev/dxg`, type `bind`, options `slave`, `nosuid`, `noexec`,
  `rw`, `rbind`; no `nodev`. Outside and inside it has the same device, inode and number (10:258),
  and mode 666. For a `--device` podman also writes `linux.rootfsPropagation: rslave`, seen on
  2026-12-30; the config verifier refuses that key.
- **By a mount in place of `--device`** (2026-12-30):
  `--mount type=bind,src=/dev/dxg,dst=/dev/dxg,bind-propagation=rprivate,bind-nonrecursive=true,noexec,nosuid,dev`.
  The engine starts on the card and answers. Podman writes one mount, `/dev/dxg` from `/dev/dxg`,
  type `bind`, options `rprivate`, `bind`, `noexec`, `nosuid`, `dev`, `rw`, and no
  `rootfsPropagation`. With `bind-propagation=rslave` it writes that key again (seen with an empty
  file as the source).
- **The smallest list is five files:** `libdxcore.so` and `libcuda.so.1` from `/usr/lib/wsl/lib`;
  `libcuda.so.1.1`, `nvcubins.bin` and `libnvdxgdmal.so.1` from the driver's folder. Without
  `libnvdxgdmal.so.1` no card is found. `libcuda_loader.so` is never opened: the engine answers
  without it, and with an empty file in its place. Each of the five has the same device, inode and
  size inside a container as outside (2026-12-30, five binds `ro,nosuid,nodev`, with the default
  user map and with `keep-id`).
- **One file missing or empty** (each of the five, both ways), or no device: with `--device CUDA0`
  the engine ends before it is ready (status 1 or 127; without `nvcubins.bin` it crashes, 139) and
  answers nothing. Without `--device CUDA0`, the same start with no device or an empty
  `libcuda.so.1.1` becomes ready and answers on the processor. So that option is what holds it.
- **The calls to the device,** from start to end over three prompts, two runs with the same set: 19
  numbers, all with the upper 32 bits zero:
  `0xc0404702 0xc0284704 0xc0044705 0xc0484706 0xc0204707 0xc0484708 0xc0184709 0xc038470a
  0xc030470b 0xc068470c 0xc020470d 0xc0604710 0xc0184713 0xc0304718 0xc0184720 0xc0384734
  0xc0184736 0xc018473e 0xc00c4749`. One of them (0x3e) lists every adapter of the computer; six
  (0x04, 0x06, 0x09, 0x0d, 0x18, 0x34) carry a block of the maker's own data, by the kernel's
  header.
- **Other calls of `ioctl` in the container:** 0x5401 on its two outputs; 0x30000002 on the
  descriptor -2, which fails; and, by the container's init, 0x5410 on `/dev/null`, answered "not a
  terminal" (25). If a filter answers that last one with 38, the init ends and nothing starts. A
  rule that answers 25 is enough; the call itself need not pass. The other two may be refused.
- **With a filter that lets only the 19 through** (argument 1, masked to 32 bits) and answers 0x5410
  with 25: the same three answers, byte for byte, as without it. Calls that the driver knows and
  answers with 14 when they carry no argument (`LX_DXQUERYCLOCKCALIBRATION`, `LX_DXENUMADAPTERS2`)
  get 38 under it. A listed number with the upper 32 bits set still passes, as in the kernel.
- **The same filter over longer work** (2026-12-31, the device by the `--mount` above, 8
  processors, a memory limit of 3.7 GiB, chats streamed with tools; each run without the filter and
  with it): a chat to the end of a context of 8192 and one to the end of 32,768; a prompt longer
  than the context (400), a schema of an unknown type (500) and a chat after both; a client that
  leaves after 40 pieces, and a chat after it; two chats with ten idle minutes between them; a card
  that a second engine holds nearly full (15.5 to 15.7 of 16.3 GB), from before the start and from
  the middle of a run. Each time the same statuses, the same text and the same 19 numbers on the
  device, and no call on it failed. After a `SIGKILL` 18 of them, since `0xc0184720` comes only at
  an orderly end; the card's memory was back within 15 s, the bound of that look and not the time it
  took (0.3 s below; RT-GPU-10 wants it within 5 s).
- **Two of the 19 refused, one at a time** (0x3e, which lists every adapter, and 0x0d): the engine
  finds no card and ends at its start, status 1. So both stay in the list.
- **A card that is nearly full** did not refuse the engine: Windows makes room.
- **What the driver's libraries look for and did not find in the image:** `/.nv/` (settings and a
  compute cache, below `HOME`, which is `/`),
  `/etc/nvidia/nvidia-application-profiles-rc` and `.d`,
  `/usr/share/nvidia/nvidia-application-profiles-*`, `/dev/shm/cuda_injection_path_shm`,
  `libnvdiagclt.so.1` in the driver's folder, `/etc/ld.so.cache`. They read `/proc/devices`,
  `/proc/cpuinfo` and `/dev/tty` too.
- **The card's memory:** 2,970 MiB more while the engine runs, 2,980 after a prompt, three runs.
  After a kill it was back at its first value by the first reading, 0.3 s. Not measured from Linux:
  the memory of the computer that Windows lends to the card.
- **The speed,** 8 processors and 6 GiB in both, prompts of about 1,660 tokens, 200 tokens written,
  two starts on the card with three prompts each: it reads about 8,800 tokens a second (the first
  prompt after a start 1,300 to 1,600) and writes 155 to 166. The processor, measured on a quiet
  machine: 151 and 20.9 (with 16 processors it read 231); beside these runs, with other work going
  on, about 120 and 18. Ready after 2.0 to 3.5 s on the card, 1.4 s on the processor.

## How fast the engine is with more processors

Measured 2026-12-29 on one computer with 16 cores and 32 threads: the bundled engine with a model
of the library, started as a session starts them, `--cpus` and `-t` alike, 2,000 tokens read and
200 written, with a context of 8,192. The runs with 16 had the memory limit that `sallyd` itself
had given that model with 8 (3,988,842,016 bytes): its estimate does not count threads. Medians of
three rounds, tokens a second:

| Processors | Reading | Writing |
| --- | --- | --- |
| 8 | 151 | 20.9 |
| 12 | 194 | 21.8 |
| 16 | 231 | 20.9 |
| 24 | 260 | 18.8 |

- The rounds of one count differ by 3 per cent at most. In some of them up to 1.2 processors were
  busy with other work.
- Reading was faster at each step measured. Writing was not, and past the cores it was slower. So
  an engine gets half of the threads of a host with 18 or more, and at most 16 (`engine_cpus` in
  `rpc/control_engine.rs`). 12 wrote 4 per cent faster than 16, which reads 19 per cent faster:
  a prompt is most often the longer of the two.
- Not measured: a host with fewer cores, and one with a single thread for each core.

## Hugging Face Hub API shapes (for the HF client)

Read 2026-11-18 from the `huggingface_hub` Python client's source (client code only; nothing
was requested from the Hub, and its server behaviour is inferred from what the client handles).
- `model_info` calls `/api/models/{repo_id}/revision/{revision}` with the revision URL-quoted with
  no safe characters, and adds `blobs=true` for file metadata. The answer's `sha` is the commit;
  the client types it as an optional string and states no format (Sallyport requires 40 lowercase
  hex and refuses anything else). Each `siblings[]` entry has `rfilename`, `size`, `blobId`, and
  `lfs` (`size`, `sha256`, `pointerSize`) only for LFS files; absent or null otherwise.
- `resolve/` answers a redirect for an LFS file. The client handles any 3xx with a `Location`
  and follows a relative one on the same host. It hardcodes no CDN host name, so the redirect
  hosts were not confirmed from this source. The rule ships with the two domains `huggingface.co`
  and `hf.co` and their subdomains (the LFS CDN and the Xet bridge are known to sit under
  `hf.co`). The first live pull should record the hosts it saw here; a host outside both domains
  is refused and means a design question, not a wider rule.
- On a redirect to another host the client drops `Authorization`. Resume is `Range: bytes=N-`; a
  416 is an error. The client sends `Accept-Encoding: identity` on its metadata HEAD only.
- Nothing in the client handles 429 or `Retry-After`; its backoff retries 503 only. Sallyport
  waits on 429, or 503 with a delta-seconds `Retry-After`, as its own bounded choice.
- The client's repo-id check allows an optional namespace and a name of 1 to 96 `[\w.-]`
  (Unicode word characters too) with `--` and `..` refused. Sallyport is stricter: exactly
  `namespace/name`, ASCII only, each part starting with a letter or digit.
