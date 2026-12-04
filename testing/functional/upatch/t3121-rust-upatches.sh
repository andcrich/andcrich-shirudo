#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
fixtures="${SHIRUDO_TEST_FIXTURES_DIR:?}/rust"

check_behavior() {
	case "$1" in
	af-alg|rust-noatime)
		mode=baseline
		if [ "$2" = loaded ]; then
			mode=${1#rust-}
		fi
		python3 "$work/check_socket_file.py" "$mode" ;;
	*)
		if [ "$2" = loaded ]; then
			set -- "$1"
		else
			set -- "$1" --unloaded
		fi
		python3 helper/check_tracing.py "$@" --shirudo "$SHIRUDO_BIN" ;;
	esac
}

exercise_fixture() (
	name=$1
	check_behavior "$name" unloaded || exit 1
	"$SHIRUDO_BIN" upatch load "$fixtures/$name.upatch" || exit 1
	trap '"$SHIRUDO_BIN" upatch unload "$fixtures/$name.unload.upatch" || :' EXIT
	check_behavior "$name" loaded || exit 1
	"$SHIRUDO_BIN" upatch unload "$fixtures/$name.unload.upatch" || exit 1
	trap - EXIT
	check_behavior "$name" unloaded
)

work=$(mktemp -d)
trap 'rm -rf "$work" || :' EXIT
# Reading the lower layer of the guest checkout can open it with O_NOATIME.
cp helper/check_socket_file.py "$work/"
for name in af-alg rust-noatime rust-userns-unshare-counter rust-fentry-fexit; do
	test_expect_success "$name passes its load, behavior and unload checks" '
		exercise_fixture "$name"
	'
done

test_expect_success 'the eight Rust fixture events match their payloads and the TPM chain' '
	"$SHIRUDO_BIN" status --json --include-eventlog >"$work/status" &&
	python3 - "$work/status" "$fixtures" "$SHIRUDO_BIN" <<-PYTHON
	import json
	import pathlib
	import subprocess
	import sys
	with open(sys.argv[1]) as f:
	    status = json.load(f)
	assert status["tpm"]["chain_matches_eventlog"] is True
	expected = []
	for name in ("af-alg", "rust-noatime", "rust-userns-unshare-counter", "rust-fentry-fexit"):
	    path = pathlib.Path(sys.argv[2]) / (name + ".upatch")
	    info = json.loads(subprocess.check_output([sys.argv[3], "upatch", "info", "--json", path]))
	    expected.extend((op, name, info["payload_sha256"]) for op in ("upatch_load", "upatch_unload"))
	events = [(e["type"], e["upatch"]["name"], e["upatch"]["payload_sha256"])
	          for e in status["tpm"]["eventlog"]["events"] if e["type"] in ("upatch_load", "upatch_unload")]
	assert events[-8:] == expected, events[-8:]
	PYTHON
'
test_done
