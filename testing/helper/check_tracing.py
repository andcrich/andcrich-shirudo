# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

"""Check the tracing upatches on the test target."""

import argparse
import ctypes
import errno
import json
import os
import subprocess
import tempfile


USERNS = "rust-userns-unshare-counter"
FALLOCATE = "rust-fentry-fexit"
TEST_LEN = 1_234_567
TEST_OFFSET = 2 ** 63 - TEST_LEN


def upatch_json(shirudo, *args):
    return json.loads(subprocess.check_output([shirudo, "upatch", *args, "--json"]))


def read_map(shirudo, upatch, locations, name):
    state = upatch_json(shirudo, "get", upatch)["upatch"]
    assert sorted(p["location"] for p in state["programs"]) == locations, state
    return next(m for m in state["maps"] if m["name"] == name)


def unshare_control():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def unshare_userns():
    subprocess.run(["unshare", "--user", "true"], check=True)


def userns_count(shirudo):
    counter = read_map(shirudo, USERNS, ["fentry/ksys_unshare"], "userns_unshare")
    assert counter["max_entries"] == 1, counter
    entry, = counter["entries"]
    assert int(str(entry["key"]), 0) == 0, entry
    assert len(entry["values_per_cpu"]) == counter["n_cpus"], counter
    count = int(entry["sum"], 0)
    assert count == sum(int(value, 0) for value in entry["values_per_cpu"]), entry

    metric, = upatch_json(shirudo, "map", USERNS, "userns_unshare")
    assert metric["name"] == "kernel_obs.userns_unshare_calls", metric
    point, = metric["sum"]["dataPoints"]
    assert int(point["asInt"]) == count, metric
    return count


def check_userns(shirudo, loaded):
    if loaded:
        before = userns_count(shirudo)
    unshare_control()
    if loaded:
        assert userns_count(shirudo) == before
    unshare_userns()
    if loaded:
        after = userns_count(shirudo)
        assert after == before + 1, (before, after)
        print(f"userns_unshare map and metric count {before} -> {after}")


def fallocate_calls():
    with tempfile.TemporaryFile() as file:
        fd = file.fileno()
        os.posix_fallocate(fd, 0, TEST_LEN)
        os.posix_fallocate(fd, 0, 4096)
        try:
            os.posix_fallocate(fd, TEST_OFFSET, TEST_LEN)
        except OSError as error:
            if error.errno != errno.EFBIG:
                raise
        else:
            raise RuntimeError("allocation past the largest offset succeeded")
        return os.fstat(fd).st_ino


def check_fallocate(shirudo, loaded, name):
    inode = fallocate_calls()
    if loaded:
        seen = read_map(
            shirudo, name,
            ["fentry/vfs_fallocate", "fexit/vfs_fallocate"], "seen",
        )
        values = {int(str(entry["key"]), 0): int(str(entry["value"]), 0)
                  for entry in seen["entries"]}
        assert values == dict(enumerate((2, inode, 1, 1, errno.EFBIG, TEST_OFFSET))), values
        print(f"fentry and fexit recorded two matching calls for inode {inode}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upatch", choices=(USERNS, FALLOCATE, "shirudo-test-fentry-fexit"))
    parser.add_argument("--unloaded", action="store_true")
    parser.add_argument("--shirudo", default="shirudo")
    args = parser.parse_args()

    present = any(row["name"] == args.upatch
                  for row in upatch_json(args.shirudo, "list")["upatches"])
    assert present != args.unloaded, (args.upatch, present)
    if args.upatch == USERNS:
        check_userns(args.shirudo, present)
    else:
        check_fallocate(args.shirudo, present, args.upatch)
    print(f"{args.upatch} {'loaded' if present else 'unloaded'} checks passed")
