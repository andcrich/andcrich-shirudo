#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?}
CONFIGS=${SHIRUDO_TEST_KEY_FIXTURES:?}
NAME=shirudo-test-node
NODE_DIR=/run/shirudo-node
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
ARCHIVE="/var/lib/shirudo/upatches/$NAME.upatch"

for fixture in "$LOAD" "$UNLOAD" "$CONFIGS/config-node-report.img" \
	"$CONFIGS/config-node-enforce.img" "$CONFIGS/config-a.img"; do
	[ -s "$fixture" ] || test_skip_all "missing fixture $fixture"
done

digest=$("$SHIRUDO_BIN" upatch info --json "$LOAD" | report_field payload_sha256)
[ -n "$digest" ] || test_skip_all "no fixture payload digest"

cleanup() {
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	"$SHIRUDO_BIN" image update "$CONFIGS/config-a" >/dev/null 2>&1 || true
	"$SHIRUDO_BIN" upatch reconcile >/dev/null 2>&1 || true
}
trap cleanup EXIT

last_event() {
	tail -n 1 /var/lib/shirudo/eventlog | report_field type
}

mode() {
	report_field mode <"$NODE_DIR/modules.json"
}

append_module() {
	printf x >>"$1"
}

test_expect_success 'a signed Node.js load is measured and published for reporting' '
	"$SHIRUDO_BIN" image update "$CONFIGS/config-node-report" &&
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	test "$(last_event)" = node_load &&
	test "$(mode)" = report &&
	cmp "$NODE_DIR/$digest.cjs" "$FIXTURES/$NAME.cjs" &&
	cmp "$ARCHIVE" "$LOAD" &&
	test -r "$NODE_DIR/startup.cjs" &&
	! append_module "$NODE_DIR/$digest.cjs" 2>/dev/null
'

test_expect_success 'reconcile publishes the enforcing mode' '
	"$SHIRUDO_BIN" image update "$CONFIGS/config-node-enforce" &&
	"$SHIRUDO_BIN" upatch reconcile &&
	test "$(mode)" = enforce &&
	cmp "$NODE_DIR/$digest.cjs" "$FIXTURES/$NAME.cjs"
'

test_expect_success 'the signed unload advances the register and retires the module' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" &&
	test "$(last_event)" = node_unload &&
	test ! -e "$NODE_DIR/$digest.cjs" &&
	test ! -e "$ARCHIVE" &&
	! grep -q "$digest" "$NODE_DIR/modules.json"
'

test_done
