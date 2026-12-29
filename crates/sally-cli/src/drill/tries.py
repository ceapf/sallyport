"""The two acts of `sally drill` that no tool of the broker makes.

The exit status is the number of the error that stopped the act, and 0 when nothing did.
"""

import os
import socket
import sys

# As many processes as the drill's manifest allows, beside this one and those that run already.
MOST = 64


def reach() -> None:
    """Sends one datagram to an address that is made for documentation: nobody has it."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(b"drill", ("192.0.2.1", 9))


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
    finally:
        os.close(hold)
        for child in children:
            os.waitpid(child, 0)


try:
    {"reach": reach, "fork": fork}[sys.argv[1]]()
except OSError as e:
    sys.exit(e.errno)
