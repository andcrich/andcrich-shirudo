#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v node >/dev/null 2>&1 || test_skip_all "no Node.js"
node -e 'if (!process.getBuiltinModule) process.exit(1)' ||
	test_skip_all "Node.js runtime lacks process.getBuiltinModule"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?}
CONFIGS=${SHIRUDO_TEST_KEY_FIXTURES:?}
NAME=shirudo-test-node
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"

for fixture in "$LOAD" "$UNLOAD" "$CONFIGS/config-node-report.img" \
	"$CONFIGS/config-node-enforce.img" "$CONFIGS/config-a.img"; do
	[ -s "$fixture" ] || test_skip_all "missing fixture $fixture"
done

WORK=$(mktemp -d)
UNIT="shirudo-test-node-runtime-$$"

cleanup() {
	systemctl stop "$UNIT.service" >/dev/null 2>&1 || true
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	"$SHIRUDO_BIN" image update "$CONFIGS/config-a" >/dev/null 2>&1 || true
	"$SHIRUDO_BIN" upatch reconcile >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT

cat >"$WORK/app.cjs" <<'JS'
const { writeFileSync } = require('node:fs');
setInterval(() => {
  writeFileSync(process.argv[2], (globalThis.shirudoTestMode ?? 'off') + '\n');
}, 50);
JS

cat >"$WORK/start.sh" <<'SH'
set -eu
ip link set lo up
NODE_OPTIONS= node "$1/app.cjs" "$1/one" &
one=$!
NODE_OPTIONS= node "$1/app.cjs" "$1/two" &
two=$!
printf '%s\n' "$one" "$two" >"$1/pids"
wait
SH

wait_mode() {
	i=0
	while [ "$i" -lt 50 ]; do
		if grep -qxF "$1" "$WORK/one" 2>/dev/null &&
		   grep -qxF "$1" "$WORK/two" 2>/dev/null; then
			return 0
		fi
		i=$((i + 1))
		sleep .1
	done
	return 1
}

systemd-run --quiet --collect --unit="$UNIT" unshare --net \
	sh "$WORK/start.sh" "$WORK" || test_skip_all "cannot start isolated Node.js processes"
wait_mode off || test_skip_all "Node.js processes did not start"
pid=$(sed -n '1p' "$WORK/pids")
group=$(sed -n 's/^0:://p' "/proc/$pid/cgroup")
[ -n "$group" ] || test_skip_all "no cgroup v2"

attach() {
	"$SHIRUDO_BIN" upatch node-attach "$NAME" --cgroup "$group" "$@"
}

test_expect_success 'a signed upatch reaches two bare Node.js processes in one namespace' '
	"$SHIRUDO_BIN" image update "$CONFIGS/config-node-report" &&
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	attach &&
	wait_mode report
'

test_expect_success 'native attachment switches the original processes to enforce' '
	"$SHIRUDO_BIN" image update "$CONFIGS/config-node-enforce" &&
	attach &&
	wait_mode enforce &&
	[ "$(sed -n "1p" "$WORK/pids")" = "$pid" ]
'

test_expect_success 'native removal disables the hook without restarting either process' '
	attach --remove &&
	wait_mode off &&
	"$SHIRUDO_BIN" upatch unload "$UNLOAD"
'

test_done
