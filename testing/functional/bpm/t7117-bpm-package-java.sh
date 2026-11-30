#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7117 -- a package with a Java upatch reaches the JVMs that run: an
# install whose load was already done, as one retried after a stop, still
# asks them, so that a JVM started since takes the agent and one that has
# it is left alone.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v java >/dev/null 2>&1 || test_skip_all "no java"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
WORK=$(mktemp -d)
PKG=java-fixture
NAME=shirudo-test-java-watch
VERSION=1.0.0
ARCHIVE=$PKG-$VERSION
TREE=$WORK/$ARCHIVE
REPO=$WORK/registry/test/$PKG
REF=oci://127.0.0.1:5443/test/$PKG:$VERSION
JAR=$WORK/idle-agent.jar
TREE_SERVER_PID=
PIDS=

for f in "$FIXTURES/$NAME.upatch" "$FIXTURES/$NAME.unload.upatch" "$FIXTURES/idle-agent.jar"; do
	[ -s "$f" ] || test_skip_all "missing fixture $f"
done

cleanup() {
	for pid in $PIDS; do
		kill -9 "$pid" 2>/dev/null || true
	done
	"$SHIRUDO_BIN" bpm uninstall "$PKG" >/dev/null 2>&1 || true
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$NAME.unload.upatch" \
		--no-precheck >/dev/null 2>&1 || true
	tree_registry_stop
	rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$TREE/upatches" "$REPO/manifests" "$REPO/blobs"
cp /var/lib/shirudo/keys/cert.der "$TREE/"
cp "$FIXTURES/$NAME.upatch" "$FIXTURES/$NAME.unload.upatch" "$TREE/upatches/"
printf '[package]\nname = "%s"\n' "$PKG" >"$TREE/Beefile"
tar --format=ustar -czf "$WORK/package.bee" -C "$WORK" "$ARCHIVE"
digest=sha256:$(sha256sum "$WORK/package.bee" | cut -d' ' -f1)
size=$(wc -c <"$WORK/package.bee")
mv "$WORK/package.bee" "$REPO/blobs/$digest"
cat >"$REPO/manifests/$VERSION" <<EOF
{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.shirudo.bpm.package.v1+gzip",
"digest":"$digest","size":$size}]}
EOF
cp "$FIXTURES/idle-agent.jar" "$JAR"

tree_registry_start "$WORK/registry" "$WORK"
export BPM_OCI_SCHEME=http NO_PROXY=127.0.0.1 no_proxy=127.0.0.1

# idle_jvm <var>: a JVM that idles, what it prints in $WORK/<var>.log.
idle_jvm() {
	env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS java -cp "$JAR" shirudo.test.Idle \
		>"$WORK/$1.log" 2>&1 &
	eval "$1=$!"
	PIDS="$PIDS $!"
}

eventually() {
	i=0
	while [ $i -lt 60 ]; do
		"$@" && return 0
		sleep 0.5
		i=$((i + 1))
	done
	return 1
}

# The JVM installs its SIGQUIT handler while it starts.
catches_quit() {
	python3 -c '
import sys
for line in open("/proc/%s/status" % sys.argv[1]):
    if line.startswith("SigCgt:"):
        sys.exit(0 if int(line.split()[1], 16) & (1 << 2) else 1)
sys.exit(1)' "$1"
}

idle_jvm FIRST

test_expect_success 'a load has the JVM that runs take the agent' '
	eventually catches_quit "$FIRST" &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$NAME.upatch" --no-precheck \
		>/dev/null 2>"$WORK/load.err" &&
	grep -q "agent loaded into running JVM $FIRST\$" "$WORK/load.err"
'

# The load is done and the package has no record, as after a stop between
# the two. The install finds the payload loaded and asks the JVMs again.
idle_jvm SINCE

test_expect_success 'an install over that load reaches the JVM started since' '
	eventually catches_quit "$SINCE" &&
	"$SHIRUDO_BIN" bpm install "$REF" >"$WORK/install.out" 2>&1 &&
	grep -q "$NAME is already loaded with this payload" "$WORK/install.out" &&
	grep -q "agent loaded into running JVM $SINCE\$" "$WORK/install.out" &&
	! grep -q "agent loaded into running JVM $FIRST\$" "$WORK/install.out" &&
	grep -qx "idle agent 1 installed" "$WORK/SINCE.log" &&
	[ "$(grep -cx "idle agent 1 installed" "$WORK/FIRST.log")" = 1 ] &&
	"$SHIRUDO_BIN" bpm list | grep -q "$PKG"
'

test_done
