#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3118 -- live fentry and fexit programs on one function: both links
# attach, the load and get name each kind, the fentry program sees a call
# with its arguments and follows a pointer among them, the fexit program
# sees a call that succeeded and a call the kernel refused, each with the
# arguments as passed and the value returned, and an unload detaches
# both.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-fentry-fexit
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
DIR="/run/shirudo/bpffs/upatches/$NAME"
WORK=$(mktemp -d)
trap 'if [ -e "$DIR/link_0" ]; then "$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck >/dev/null 2>&1 || true; fi; rm -rf "$WORK"' EXIT

for fixture in "$LOAD" "$UNLOAD"; do
	[ -s "$fixture" ] || test_skip_all "missing fentry and fexit fixture: $fixture"
done

test_expect_success 'both links are pinned, and the load names each kind' '
	"$SHIRUDO_BIN" upatch load "$LOAD" --no-precheck >"$WORK/load.log" 2>&1 &&
	[ -e "$DIR/link_0" ] && [ -e "$DIR/link_1" ] &&
	grep -q "program 0 (fentry) pinned at $DIR/link_0" "$WORK/load.log" &&
	grep -q "program 1 (fexit) pinned at $DIR/link_1" "$WORK/load.log"
'

test_expect_success 'both programs report the function, arguments and results' '
	python3 helper/check_tracing.py "$NAME" --shirudo "$SHIRUDO_BIN"
'

test_expect_success 'unload removes the links' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck >/dev/null 2>&1 &&
	[ ! -e "$DIR/link_0" ] && [ ! -e "$DIR/link_1" ]
'

test_done
