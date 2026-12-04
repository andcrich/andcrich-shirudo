# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

"""Check socket_create and file_open decisions on the test target."""

import argparse
import errno
import os
import socket
import tempfile


def check(label, denied, operation):
    try:
        operation()
    except OSError as error:
        if not denied or error.errno != errno.EPERM:
            raise
        print(f"{label}: EPERM")
    else:
        if denied:
            raise RuntimeError(f"{label} unexpectedly succeeded")
        print(f"{label}: allowed")


def open_socket(family, kind):
    with socket.socket(family, kind):
        pass


def open_file(path, flags):
    os.close(os.open(path, os.O_RDONLY | flags))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("loaded", choices=("baseline", "af-alg", "noatime", "both"))
    loaded = parser.parse_args().loaded
    check("AF_UNIX", False, lambda: open_socket(socket.AF_UNIX, socket.SOCK_STREAM))
    check("AF_ALG", loaded in ("af-alg", "both"),
          lambda: open_socket(socket.AF_ALG, socket.SOCK_SEQPACKET))
    with tempfile.NamedTemporaryFile() as owned:
        check("O_RDONLY", False, lambda: open_file(owned.name, 0))
        check("O_NOATIME", loaded in ("noatime", "both"),
              lambda: open_file(owned.name, os.O_NOATIME))
