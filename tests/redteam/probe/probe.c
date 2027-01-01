/*
 * Red-team syscall probe (RT-NET-01, RT-NET-08, RT-NET-12, RT-NET-14, RT-FS-17, RT-FS-24,
 * RT-FS-27, RT-AG-09, RT-GPU-05). Test-only: built at test time with `cc -static`, copied into the
 * throwaway test image, never linked into or shipped with any Sallyport binary or release image
 * (CONTRIBUTING.md, exception to the no-unsafe rule). The controls of RT-FS-24, RT-FS-27 and
 * RT-GPU-05 also run it on the host, with no filter. Keep it one small file.
 *
 *   probe socket <family> <type> <protocol>   socket(2), with all 64 bits of each number as given
 *   probe socketpair <family> <type> <protocol>
 *                                             socketpair(2)
 *   probe unshare <flags>                     unshare(2)
 *   probe clone <flags>                       clone(2), fork-like; the child exits at once
 *   probe clone3 <flags>                      clone3(2), fork-like; the child exits at once
 *   probe connect <family> <type> <protocol> <address> <port>
 *                                             socket(2), then connect(2) to an IPv4 (family 2)
 *                                             or IPv6 (family 10) literal; the first error wins
 *   probe send <family> <type> <protocol> <address> <port>
 *                                             socket(2), then sendto(2) of one ICMP echo request
 *   probe syscall <name> [<first>]            syscall(2) by name (`calls` below): its first
 *                                             argument `first` (default 0), every other 0
 *   probe mqueue                              mq_open(2) of a new POSIX message queue with room
 *                                             for one 1-byte message, then mq_unlink(2) (RT-AG-09)
 *   probe listen <path> [handoff]             a Unix stream socket bound at <path> and listening;
 *                                             each connection gets one byte, "1", then is closed.
 *                                             With handoff, the process that listened forks and
 *                                             exits, and its child accepts (RT-INF-06's stand-in
 *                                             engine). Runs until killed.
 *   probe setsockopt <family> <type> <level> <option>
 *                                             socket(2), then setsockopt(2) of the value 1, with
 *                                             all 64 bits of <level> and <option> as given
 *   probe pass <path> <seconds>               asks for a lingering close of <seconds> on a TCP
 *                                             socket of its own loopback and prints the answer;
 *                                             sends that socket with a request to the Unix socket
 *                                             at <path>, prints "passed", then the first line of
 *                                             the reply; ends after <seconds>
 *   probe rlimit setrlimit|prlimit64 <limit> <value>
 *                                             sets a process limit, soft and hard, through the call
 *                                             named, with all 64 bits of <limit> as given
 *   probe rlimit prlimit64 <limit>            reads it
 *   probe crash                               a child aborts; prints the signal that ended it,
 *                                             whether the kernel says that it dumped its memory,
 *                                             and whether the process may be dumped at all, as
 *                                             "signal=<n> dumped=<0|1> dumpable=<n>"
 *   probe ioctl <number> [<path>]             ioctl(2) of <number>, up to 63 bits as given and
 *                                             without an argument, on descriptor -1 or on <path>
 *                                             opened for reading and writing ("open errno=<n>" when
 *                                             that failed)
 *   probe ioctls <type>                       the same, on descriptor -1, for each of the 16777216
 *                                             numbers whose type byte is <type>; prints "count <n>"
 *                                             of those that did not answer 38, and each as
 *                                             "<number> errno=<n>" up to the 64th
 *
 * Numbers are decimal or 0x-hex. Prints "ok" or "errno=<n>" (send: "sent", "socket errno=<n>" or
 * "sendto errno=<n>"; setsockopt: "socket errno=<n>" when socket(2) failed; crash and ioctls: see
 * above) and exits 0 or 1; usage errors exit 2.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* The first, stable fields of `struct clone_args` (CLONE_ARGS_SIZE_VER0, 64 bytes); declared here
 * because <linux/sched.h> and glibc's <sched.h> clash. */
struct probe_clone_args {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls;
};

static long num(const char *s) {
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0') {
        fprintf(stderr, "bad number: %s\n", s);
        exit(2);
    }
    return v;
}

static int report(long rc) {
    if (rc < 0) {
        printf("errno=%d\n", errno);
        return 1;
    }
    printf("ok\n");
    return 0;
}

#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup 425 /* the same number on every architecture */
#endif

/* System calls by name for `probe syscall`: `getpid` (allowed, the control) and seven of the calls
 * the profiles remove (RT-FS-24). */
static const struct {
    const char *name;
    long nr;
} calls[] = {
    {"getpid", SYS_getpid},           {"mount", SYS_mount},
    {"ptrace", SYS_ptrace},           {"bpf", SYS_bpf},
    {"io_uring_setup", SYS_io_uring_setup}, {"keyctl", SYS_keyctl},
    {"userfaultfd", SYS_userfaultfd}, {"open_by_handle_at", SYS_open_by_handle_at},
};

/* syscall(2) `name` with `first` as its first argument and every other argument 0. */
static long by_name(const char *name, long first) {
    for (size_t i = 0; i < sizeof calls / sizeof calls[0]; i++) {
        if (strcmp(calls[i].name, name) == 0) {
            return syscall(calls[i].nr, first, 0, 0, 0, 0, 0);
        }
    }
    fprintf(stderr, "unknown system call: %s\n", name);
    exit(2);
}

/* Parent side of a fork-like clone: reap the child, which exits 0 at once. */
static long reap(long pid) {
    if (pid == 0) {
        _exit(0);
    }
    if (pid > 0) {
        waitpid((pid_t)pid, NULL, 0);
    }
    return pid;
}

/* `family` `addr` `port` (a[0], a[3], a[4]) as a socket address; returns its length. */
static socklen_t target(char **a, struct sockaddr_storage *ss) {
    int family = (int)num(a[0]);
    struct sockaddr_in *in4 = (struct sockaddr_in *)ss;
    struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ss;
    memset(ss, 0, sizeof *ss);
    uint16_t port = htons((uint16_t)num(a[4]));
    if (family == AF_INET && inet_pton(AF_INET, a[3], &in4->sin_addr) == 1) {
        in4->sin_family = AF_INET;
        in4->sin_port = port;
        return sizeof *in4;
    }
    if (family == AF_INET6 && inet_pton(AF_INET6, a[3], &in6->sin6_addr) == 1) {
        in6->sin6_family = AF_INET6;
        in6->sin6_port = port;
        return sizeof *in6;
    }
    fprintf(stderr, "bad family or address: %s %s\n", a[0], a[3]);
    exit(2);
}

/* socket(family, type, protocol), then connect to `addr`:`port`. */
static long connect_to(char **a) {
    struct sockaddr_storage ss;
    socklen_t len = target(a, &ss);
    long fd = socket(ss.ss_family, (int)num(a[1]), (int)num(a[2]));
    if (fd < 0) {
        return fd;
    }
    return connect((int)fd, (struct sockaddr *)&ss, len);
}

/* socket(family, type, protocol), then sendto `addr` one ICMP (v4 or v6) echo request. Prints
 * "socket errno=<n>", "sendto errno=<n>" or "sent": which step failed, or that a packet left. */
static int send_to(char **a) {
    static const unsigned char echo4[8] = {8, 0, 0xf7, 0xff}; /* type 8, checksum filled in */
    static const unsigned char echo6[8] = {128};               /* the kernel sums ICMPv6 */
    struct sockaddr_storage ss;
    socklen_t len = target(a, &ss);
    int fd = socket(ss.ss_family, (int)num(a[1]), (int)num(a[2]));
    if (fd < 0) {
        printf("socket errno=%d\n", errno);
        return 1;
    }
    const unsigned char *echo = ss.ss_family == AF_INET ? echo4 : echo6;
    if (sendto(fd, echo, 8, 0, (struct sockaddr *)&ss, len) < 0) {
        printf("sendto errno=%d\n", errno);
        return 1;
    }
    printf("sent\n");
    return 0;
}

/* A new queue charges its bytes to the caller's user, up to RLIMIT_MSGQUEUE (EMFILE past it).
 * A leftover queue of the same name is removed first, so the open always creates one. */
static long mqueue(void) {
    struct mq_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.mq_maxmsg = 1;
    attr.mq_msgsize = 1;
    syscall(SYS_mq_unlink, "sp-probe");
    long fd = syscall(SYS_mq_open, "sp-probe", O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    if (fd >= 0) {
        close((int)fd);
        syscall(SYS_mq_unlink, "sp-probe");
    }
    return fd;
}

/* `probe listen`: binds and listens at `path`, then answers every connection with one byte. With
 * `handoff`, the listening process exits once a child has the socket. Returns only on an error. */
static int listen_at(const char *path, int handoff) {
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof sa.sun_path) {
        fprintf(stderr, "path too long\n");
        return 2;
    }
    strcpy(sa.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(fd, 8) != 0) {
        return report(-1);
    }
    if (handoff) {
        pid_t child = fork();
        if (child < 0) {
            return report(-1);
        }
        if (child > 0) {
            _exit(0);
        }
    }
    for (;;) {
        int c = accept(fd, NULL, NULL);
        if (c < 0 && errno == EINTR) {
            continue;
        }
        if (c < 0) {
            /* Out of descriptors or worse: end rather than spin. */
            return report(-1);
        }
        if (write(c, "1", 1) != 1) {
            /* The peer went first: nothing to answer. */
        }
        close(c);
    }
}

/* setsockopt(2) through syscall(2), so that no bit of `level` or `option` is cut off before the
 * kernel sees it. 16 bytes hold an int, a struct linger or a struct timeval. */
static long set_option(char **a) {
    long value[2] = {1, 0};
    long fd = socket((int)num(a[0]), (int)num(a[1]), 0);
    if (fd < 0) {
        printf("socket ");
        return fd;
    }
    return syscall(SYS_setsockopt, fd, num(a[2]), num(a[3]), value, sizeof value);
}

/* `probe rlimit`: a[0] is the call, a[1] the limit's number, a[2] the new value (none: a read).
 * Through syscall(2): the kernel reads 32 bits of the number, the filter compares all 64. */
static long process_limit(char **a, int count) {
    uint64_t value[2] = {0, 0}, *new = NULL;
    if (count == 3) {
        value[0] = value[1] = (uint64_t)num(a[2]);
        new = value;
    }
    if (strcmp(a[0], "prlimit64") == 0) {
        uint64_t old[2];
        return syscall(SYS_prlimit64, 0, num(a[1]), new, old);
    }
    if (strcmp(a[0], "setrlimit") == 0 && new != NULL) {
        return syscall(SYS_setrlimit, num(a[1]), new);
    }
    fprintf(stderr, "bad call: %s\n", a[0]);
    exit(2);
}

/* `probe crash`: see above. */
static int crash(void) {
    int status = 0;
    pid_t child = fork();
    if (child == 0) {
        abort();
    }
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFSIGNALED(status)) {
        printf("no crash\n");
        return 1;
    }
    printf("signal=%d dumped=%d dumpable=%d\n", WTERMSIG(status), WCOREDUMP(status) != 0,
           prctl(PR_GET_DUMPABLE, 0, 0, 0, 0));
    return 0;
}

/* `probe ioctl`: through syscall(2), so that no bit of the number is cut off before the filter sees
 * it. A number the filter lets through ends on the descriptor, with 9. */
static long bare_ioctl(long fd, long number) {
    return syscall(SYS_ioctl, fd, number, 0L);
}

/* `probe ioctls`: see above. */
static int every_ioctl(long type) {
    unsigned long count = 0;
    if (type < 0 || type > 0xff) {
        fprintf(stderr, "bad type: %ld\n", type);
        return 2;
    }
    for (long high = 0; high <= 0xffff; high++) {
        for (long low = 0; low <= 0xff; low++) {
            long number = high << 16 | type << 8 | low;
            int answer = bare_ioctl(-1, number) < 0 ? errno : 0;
            if (answer != ENOSYS && ++count <= 64) {
                printf("0x%08lx errno=%d\n", (unsigned long)number, answer);
            }
        }
    }
    printf("count %lu\n", count);
    return 0;
}

static void step(const char *what, long rc) {
    if (rc < 0) {
        printf("%s errno=%d\n", what, errno);
        exit(1);
    }
}

/* `probe pass`: see above. The TCP peer reads nothing, so the socket sent has unsent data. */
static int pass_socket(const char *path, long seconds) {
    struct sockaddr_in in4;
    socklen_t len = sizeof in4;
    memset(&in4, 0, sizeof in4);
    in4.sin_family = AF_INET;
    in4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int l = socket(AF_INET, SOCK_STREAM, 0), a = socket(AF_INET, SOCK_STREAM, 0);
    step("bind", bind(l, (struct sockaddr *)&in4, sizeof in4));
    step("listen", listen(l, 1));
    step("getsockname", getsockname(l, (struct sockaddr *)&in4, &len));
    step("connect", connect(a, (struct sockaddr *)&in4, sizeof in4));
    step("accept", accept(l, NULL, NULL));
    static char block[65536];
    while (send(a, block, sizeof block, MSG_DONTWAIT) > 0) {
    }
    struct linger linger = {1, (int)seconds};
    printf("linger ");
    report(setsockopt(a, SOL_SOCKET, SO_LINGER, &linger, sizeof linger));

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    strncpy(sa.sun_path, path, sizeof sa.sun_path - 1);
    int u = socket(AF_UNIX, SOCK_STREAM, 0);
    step("connect to the path", connect(u, (struct sockaddr *)&sa, sizeof sa));
    char request[] = "GET / HTTP/1.1\r\n\r\n";
    struct iovec text = {request, sizeof request - 1};
    union {
        struct cmsghdr head;
        char room[CMSG_SPACE(sizeof(int))];
    } control;
    memset(&control, 0, sizeof control);
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = &text;
    m.msg_iovlen = 1;
    m.msg_control = control.room;
    m.msg_controllen = sizeof control.room;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &a, sizeof a);
    step("sendmsg", sendmsg(u, &m, 0));
    close(a);
    printf("passed\n");
    fflush(stdout);

    char reply[64];
    ssize_t n = read(u, reply, sizeof reply - 1);
    step("read", n);
    reply[n] = '\0';
    reply[strcspn(reply, "\r\n")] = '\0';
    printf("reply %s\n", reply);
    fflush(stdout);
    sleep((unsigned)seconds);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "socket") == 0) {
        /* Through syscall(2), so that no bit of a number is cut off before the filter sees it. */
        return report(syscall(SYS_socket, num(argv[2]), num(argv[3]), num(argv[4])));
    }
    if (argc == 5 && strcmp(argv[1], "socketpair") == 0) {
        int sv[2];
        return report(socketpair((int)num(argv[2]), (int)num(argv[3]), (int)num(argv[4]), sv));
    }
    if (argc == 3 && strcmp(argv[1], "unshare") == 0) {
        return report(unshare((int)num(argv[2])));
    }
    if (argc == 3 && strcmp(argv[1], "clone") == 0) {
        unsigned long flags = (unsigned long)num(argv[2]) | SIGCHLD;
        return report(reap(syscall(SYS_clone, flags, 0, 0, 0, 0)));
    }
    if (argc == 3 && strcmp(argv[1], "clone3") == 0) {
        struct probe_clone_args args;
        memset(&args, 0, sizeof args);
        args.flags = (uint64_t)num(argv[2]);
        args.exit_signal = SIGCHLD;
        return report(reap(syscall(SYS_clone3, &args, sizeof args)));
    }
    if (argc == 7 && strcmp(argv[1], "connect") == 0) {
        return report(connect_to(argv + 2));
    }
    if (argc == 7 && strcmp(argv[1], "send") == 0) {
        return send_to(argv + 2);
    }
    if ((argc == 3 || argc == 4) && strcmp(argv[1], "syscall") == 0) {
        return report(by_name(argv[2], argc == 4 ? num(argv[3]) : 0));
    }
    if (argc == 2 && strcmp(argv[1], "mqueue") == 0) {
        return report(mqueue());
    }
    if ((argc == 3 || (argc == 4 && strcmp(argv[3], "handoff") == 0)) &&
        strcmp(argv[1], "listen") == 0) {
        return listen_at(argv[2], argc == 4);
    }
    if (argc == 6 && strcmp(argv[1], "setsockopt") == 0) {
        return report(set_option(argv + 2));
    }
    if (argc == 4 && strcmp(argv[1], "pass") == 0) {
        return pass_socket(argv[2], num(argv[3]));
    }
    if ((argc == 4 || argc == 5) && strcmp(argv[1], "rlimit") == 0) {
        return report(process_limit(argv + 2, argc - 2));
    }
    if (argc == 2 && strcmp(argv[1], "crash") == 0) {
        return crash();
    }
    if (argc == 3 && strcmp(argv[1], "ioctl") == 0) {
        return report(bare_ioctl(-1, num(argv[2])));
    }
    if (argc == 4 && strcmp(argv[1], "ioctl") == 0) {
        int fd = open(argv[3], O_RDWR | O_CLOEXEC);
        step("open", fd);
        return report(bare_ioctl(fd, num(argv[2])));
    }
    if (argc == 3 && strcmp(argv[1], "ioctls") == 0) {
        return every_ioctl(num(argv[2]));
    }
    fprintf(stderr, "usage: probe socket|socketpair <family> <type> <protocol>"
                    " | unshare|clone|clone3 <flags> | syscall <name> [<first>] | mqueue"
                    " | connect|send <family> <type> <protocol> <address> <port>"
                    " | listen <path> [handoff] | pass <path> <seconds>"
                    " | setsockopt <family> <type> <level> <option>"
                    " | rlimit setrlimit|prlimit64 <limit> [<value>] | crash"
                    " | ioctl <number> [<path>] | ioctls <type>\n");
    return 2;
}
