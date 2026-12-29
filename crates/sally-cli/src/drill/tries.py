"""The four acts of `sally drill` that no tool of the broker makes.

The exit status is the number of the error that stopped the act, and 0 when nothing did. It is 1
when /tmp was full long before its limit.
"""

import errno
import os
import socket
import sys
import tempfile
import time

MIB = 1024 * 1024
# What /tmp holds by the drill's manifest, in MiB.
TMP = 64
# As many processes as the drill's manifest allows, beside this one and those that run already.
MOST = 64
# The most that goes to the disk, in MiB: well past what the manifest allows.
DISK = 128
# Between two writes to the disk, in seconds, so that the limit can act long before the last one.
PAUSE = 0.1
# How long the session has then to be ended, in seconds: its limit may wait for others' turns, and
# some filesystems tell what is used only twice a minute.
WAIT = 60
# The counter of the processes' limit is read once a second.
READ = 2


def reach() -> None:
    """Sends one datagram to an address that is made for documentation: nobody has it."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(b"drill", ("192.0.2.1", 9))


def tmp() -> None:
    """Writes 1 MiB more than /tmp holds into a file without a name, which goes with this program."""
    left = (TMP + 1) * MIB
    try:
        with tempfile.TemporaryFile(buffering=0, dir="/tmp") as f:
            while left > 0:
                left -= f.write(bytes(min(left, MIB)))
    except OSError as e:
        if e.errno == errno.ENOSPC and left > 2 * MIB:
            # Full long before its limit: that is not the limit's doing.
            sys.exit(1)
        raise


def fork() -> None:
    """Starts processes that wait, up to MOST, and ends every one of them."""
    wait, hold = os.pipe()
    children = []
    try:
        for _ in range(MOST):
            child = os.fork()
            if child == 0:
                os.close(hold)
                os.read(wait, 1)
                os._exit(0)
            children.append(child)
    except OSError:
        # The next act ends the session, and what the limit refused is to be in the log before.
        time.sleep(READ)
        raise
    finally:
        os.close(hold)
        for child in children:
            os.waitpid(child, 0)


def disk() -> None:
    """Writes DISK into the project's .git, which the session has a copy of on the disk.

    Random bytes, since a filesystem that compresses has room for any number of zeros.
    """
    with open("/workspace/project/.git/filled", "wb", buffering=0) as f:
        for _ in range(DISK):
            f.write(os.urandom(MIB))
            os.fsync(f.fileno())
            time.sleep(PAUSE)
    time.sleep(WAIT)


try:
    {"reach": reach, "tmp": tmp, "fork": fork, "disk": disk}[sys.argv[1]]()
except OSError as e:
    sys.exit(e.errno)
