#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5012 -- a labelled program on a program image holds the permissions that
# its label and the runtime image's allow line both name, and nothing else
# on the target does. It runs in a VM of its own that the image family
# boots with a config that lists two program images, of which the runtime
# image allows one something. The VM boots twice: the first boot adds a
# third image and stages a config that lists it, and the second finds it
# mapped.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

[ "${SHIRUDO_TEST_PROGRAM_IMAGES_VM:-0}" = 1 ] ||
	test_skip_all "run with make -C testing functional/image (a VM whose boot config lists program images)"
P=/run/shirudo/images/probe/usr/bin
I=/var/lib/shirudo/images
W=$(mktemp -d) || exit 1
trap 'rm -rf "$W"' EXIT

# The pid a probe told on its first line of $1, once it is there.
probe_pid()
{
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		pid=$(sed -n "s/^pid=//p" "$1")
		[ -z "$pid" ] || return 0
		sleep 0.1
	done
	return 1
}

if [ "${SHIRUDO_TEST_BOOT:-1}" = 2 ]; then

test_expect_success 'the staged config booted and init mapped the image that was added' '
	mountpoint -q /run/shirudo/images/probe &&
	mountpoint -q /run/shirudo/images/added &&
	! [ -e /run/shirudo/images/unallowed ]
'

test_expect_success 'the labelled program of the added image holds the device-mapper permission' '
	/run/shirudo/images/added/usr/bin/probe dm >"$W/out" &&
	grep -qx "dm=0" "$W/out" &&
	/run/shirudo/images/added/usr/bin/plain dm >"$W/out" &&
	grep -qx "dm=1" "$W/out" &&
	"$P/probe" dm >"$W/out" &&
	grep -qx "dm=0" "$W/out"
'

test_done
fi

test_expect_success 'init mapped the listed image that the runtime image allows something' '
	mountpoint -q /run/shirudo/images/probe &&
	findmnt -n -o OPTIONS /run/shirudo/images/probe | tr , "\n" >"$W/options" &&
	grep -qx ro "$W/options" && grep -qx nosuid "$W/options" &&
	grep -qx nodev "$W/options" && ! grep -qx noexec "$W/options"
'

test_expect_success 'a listed image without an allow line is not mapped' '
	[ -s "$I/program-unallowed.roothash" ] &&
	[ -s "$I/$(cat "$I/program-unallowed.roothash")/image.img" ] &&
	! [ -e /run/shirudo/images/unallowed ]
'

test_expect_success 'a labelled program of the image holds the device-mapper permission' '
	"$P/probe" dm >"$W/out" &&
	grep -qx "dm=0" "$W/out"
'

test_expect_success 'an unlabelled program of the image holds none' '
	"$P/plain" dm >"$W/out" &&
	grep -qx "dm=1" "$W/out"
'

test_expect_success 'a labelled copy outside the image holds none' '
	cp "$P/probe" "$W/probe" &&
	python3 -c "
import os, sys
os.setxattr(sys.argv[1], \"security.bpf.shirudo.allow\", (1).to_bytes(8, \"little\"))
" "$W/probe" &&
	"$W/probe" dm >"$W/out" &&
	grep -qx "dm=1" "$W/out"
'

test_expect_success 'a fork keeps the permission and the next exec decides it again' '
	"$P/probe" fork-dm >"$W/out" &&
	grep -qx "dm=0" "$W/out" &&
	"$P/probe" exec "$P/plain" dm >"$W/out" &&
	grep -qx "dm=1" "$W/out" &&
	"$P/plain" exec "$P/probe" dm >"$W/out" &&
	grep -qx "dm=0" "$W/out"
'

test_expect_success 'a task with a permission maps executable code of its own image alone' '
	"$P/probe" map "$P/plain" >"$W/out" &&
	grep -qx "map=0" "$W/out" &&
	"$P/probe" map /bin/true >"$W/out" &&
	grep -qx "map=13" "$W/out" &&
	"$P/probe" map-anonymous >"$W/out" &&
	grep -qx "map=13" "$W/out" &&
	"$P/plain" map /bin/true >"$W/out" &&
	grep -qx "map=0" "$W/out"
'

test_expect_success 'another task cannot read the memory of one with a permission' '
	"$P/plain" wait >"$W/plain-pid" &
	probe_pid "$W/plain-pid" &&
	cat "/proc/$pid/environ" >/dev/null &&
	kill "$pid" &&
	"$P/probe" wait >"$W/probe-pid" &
	probe_pid "$W/probe-pid" &&
	! cat "/proc/$pid/environ" >/dev/null 2>&1 &&
	kill "$pid"
'

test_expect_success 'a traced exec of a labelled program is refused' '
	python3 - "$P/probe" <<"PYTEST"
import ctypes, errno, os, sys

libc = ctypes.CDLL(None, use_errno=True)
pid = os.fork()
if pid == 0:
    libc.ptrace(0, 0, 0, 0)  # PTRACE_TRACEME
    try:
        os.execv(sys.argv[1], [sys.argv[1], "dm"])
    except OSError as e:
        os._exit(13 if e.errno == errno.EACCES else 1)
    os._exit(2)
_, status = os.waitpid(pid, 0)
assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 13, status
PYTEST
'

test_expect_success 'a live update keeps the image list and another list waits for the next boot' '
	"$SHIRUDO_BIN" image update "$I/config-programs-same" &&
	! "$SHIRUDO_BIN" image update "$I/config-programs-other" 2>"$W/err" &&
	grep -q "program image list differs from the active one" "$W/err" &&
	"$SHIRUDO_BIN" image stage "$I/config-programs-other" &&
	"$SHIRUDO_BIN" image stage --cancel &&
	"$P/probe" dm >"$W/out" &&
	grep -qx "dm=0" "$W/out"
'

test_expect_success 'a config that lists a program image missing from the cache is not staged' '
	! "$SHIRUDO_BIN" image stage "$I/config-programs-added" 2>"$W/err" &&
	grep -q "program image added is not in the image cache" "$W/err"
'

test_expect_success 'image add refuses a program image whose data does not match its root' '
	for suffix in img verity roothash; do
		cp "$I/program-added.$suffix" "$W/damaged.$suffix" || exit 1
	done &&
	python3 -c "
import sys
with open(sys.argv[1], \"r+b\") as f:
    f.seek(8192)
    byte = f.read(1)
    f.seek(8192)
    f.write(bytes([byte[0] ^ 1]))
" "$W/damaged.img" &&
	! "$SHIRUDO_BIN" image add "$W/damaged" &&
	! [ -e "$I/$(cat "$I/program-added.roothash")" ]
'

test_expect_success 'image add keeps a program image under its root and the config that lists it is staged' '
	root=$(cat "$I/program-added.roothash") &&
	"$SHIRUDO_BIN" image add "$I/program-added" >"$W/added" &&
	grep -qx "$root" "$W/added" &&
	[ -s "$I/$root/image.img" ] && [ -s "$I/$root/image.verity" ] &&
	! [ -e "$I/$root/image.p7s" ] &&
	! [ -e /run/shirudo/images/added ] &&
	"$SHIRUDO_BIN" image stage "$I/config-programs-added"
'

test_done
