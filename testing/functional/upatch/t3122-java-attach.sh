#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3122 -- the load of a Java upatch has the JVMs already running load its
# agent: one of root's and one of another user's take it, one started
# without the attach mechanism is reported as not reached and keeps
# running, one that handles no SIGQUIT is not signalled and keeps running,
# as does a process that is no JVM, and no trigger file is left in /tmp. A
# later load of the same payload finds the agent's property in the JVMs
# that took it and asks none of them again, and a load of another payload
# under the name reports the earlier agent in them. A JVM started with
# options of another version starts without the agent. A jar that names no
# Agent-Class is attached to nothing.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"
command -v setpriv >/dev/null 2>&1 || test_skip_all "no setpriv"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
AGENT=shirudo-test-java-watch
STARTUP=shirudo-test-java
SEALED=/run/shirudo-java/$AGENT.jar
WORK=$(mktemp -d)
JAR="$WORK/idle-agent.jar"
PIDS=

for f in "$FIXTURES/$AGENT.upatch" "$FIXTURES/$AGENT.unload.upatch" \
	"$FIXTURES/$STARTUP.upatch" "$FIXTURES/$STARTUP.unload.upatch" \
	"$FIXTURES/$AGENT-next.upatch" "$FIXTURES/$AGENT-next.unload.upatch" \
	"$FIXTURES/idle-agent.jar"; do
	[ -s "$f" ] || test_skip_all "missing fixture $f"
done
chmod 755 "$WORK"
cp "$FIXTURES/idle-agent.jar" "$JAR"
chmod 644 "$JAR"

restore() {
	for pid in $PIDS; do
		kill -9 "$pid" 2>/dev/null || true
	done
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$AGENT.unload.upatch" \
		--no-precheck >/dev/null 2>&1 || true
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$AGENT-next.unload.upatch" \
		--no-precheck >/dev/null 2>&1 || true
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$STARTUP.unload.upatch" \
		--no-precheck >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

# start <var> <command>...: run it without Java options from the
# environment, and keep its pid in <var>.
start() {
	var=$1
	shift
	env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS "$@" >/dev/null 2>&1 &
	eval "$var=$!"
	PIDS="$PIDS $!"
}

# idle_jvm <var> <command>...: a JVM that idles, what it prints in
# $WORK/<var>.log.
idle_jvm() {
	var=$1
	shift
	env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS "$@" -cp "$JAR" shirudo.test.Idle \
		>"$WORK/$var.log" 2>&1 &
	eval "$var=$!"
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

is_jvm() {
	grep -q libjvm.so "/proc/$1/maps"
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

alive() {
	kill -0 "$1" 2>/dev/null
}

# attach_count <report> <key>: a count of the report's java_attach.
attach_count() {
	python3 -c '
import json, sys
print(json.load(open(sys.argv[1]))["java_attach"][sys.argv[2]])' "$1" "$2"
}

idle_jvm ROOT java
idle_jvm OTHER setpriv --reuid=65534 --regid=65534 --clear-groups java
idle_jvm DISABLED java -XX:+DisableAttachMechanism
idle_jvm UNSIGNALLED java -Xrs
start NOJVM sleep 600

test_expect_success 'the JVMs run before the Java upatch loads' '
	eventually catches_quit "$ROOT" &&
	eventually catches_quit "$OTHER" &&
	eventually catches_quit "$DISABLED" &&
	eventually is_jvm "$UNSIGNALLED" &&
	sleep 2 &&
	! catches_quit "$UNSIGNALLED"
'

test_expect_success 'the load reports the JVMs it reached and the one it did not' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$AGENT.upatch" --no-precheck \
		--report="$WORK/report.json" >/dev/null 2>"$WORK/load.err" &&
	[ "$(attach_count "$WORK/report.json" attached)" -ge 2 ] &&
	[ "$(attach_count "$WORK/report.json" unreached)" -ge 1 ] &&
	grep -q "agent loaded into running JVM $ROOT\$" "$WORK/load.err" &&
	grep -q "agent loaded into running JVM $OTHER\$" "$WORK/load.err" &&
	grep -q "JVM $DISABLED runs without the agent" "$WORK/load.err" &&
	grep -qx "idle agent 1 installed" "$WORK/ROOT.log" &&
	grep -qx "idle agent 1 installed" "$WORK/OTHER.log"
'

# A JVM started with -Xrs has no handler for SIGQUIT, which would end it.
# A current one opens its listener when it starts and takes the agent; an
# older one is not reached.
test_expect_success 'what was not signalled or not reached keeps running' '
	alive "$DISABLED" &&
	alive "$UNSIGNALLED" &&
	grep -q "JVM $UNSIGNALLED" "$WORK/load.err" &&
	alive "$NOJVM" &&
	! grep -q "JVM $NOJVM" "$WORK/load.err"
'

test_expect_success 'no trigger file stays in /tmp' '
	[ -z "$(ls -A /tmp | grep "^\.attach_pid")" ]
'

# The agent set its property in the JVMs that took it, which an unload
# leaves there.
test_expect_success 'a later load of the payload asks no JVM that has the agent' '
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$AGENT.unload.upatch" \
		--no-precheck >/dev/null 2>&1 &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$AGENT.upatch" --no-precheck \
		--report="$WORK/again.json" >/dev/null 2>"$WORK/again.err" &&
	[ "$(attach_count "$WORK/again.json" present)" -ge 2 ] &&
	[ "$(attach_count "$WORK/again.json" attached)" = 0 ] &&
	! grep -q "agent loaded into running JVM" "$WORK/again.err" &&
	[ "$(grep -cx "idle agent 1 installed" "$WORK/ROOT.log")" = 1 ]
'

# A JVM keeps the classes of the agent it has, so the agent of another
# payload under the name cannot take its place.
test_expect_success 'a load of another payload reports the earlier agent in a JVM' '
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$AGENT.unload.upatch" \
		--no-precheck >/dev/null 2>&1 &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$AGENT-next.upatch" --no-precheck \
		--report="$WORK/next.json" >/dev/null 2>"$WORK/next.err" &&
	[ "$(attach_count "$WORK/next.json" attached)" = 0 ] &&
	[ "$(attach_count "$WORK/next.json" present)" = 0 ] &&
	[ "$(attach_count "$WORK/next.json" unreached)" -ge 2 ] &&
	grep -q "JVM $ROOT runs an earlier agent of this name" "$WORK/next.err" &&
	grep -q "JVM $OTHER runs an earlier agent of this name" "$WORK/next.err" &&
	! grep -q "idle agent 2 installed" "$WORK/ROOT.log" &&
	alive "$ROOT" &&
	alive "$OTHER"
'

# The options start with their version. An agent handed one it does not
# know leaves the JVM without what it installs, and without the property.
idle_jvm FUTURE java "-javaagent:$SEALED=2:shirudo.agent.$AGENT=00"

test_expect_success 'a JVM started with options of another version starts without the agent' '
	eventually grep -qxF \
		"idle agent: options are not of Shirudo-Agent-Version 1: 2:shirudo.agent.$AGENT=00" \
		"$WORK/FUTURE.log" &&
	eventually catches_quit "$FUTURE" &&
	! grep -q "installed" "$WORK/FUTURE.log"
'

test_expect_success 'a jar without an Agent-Class is attached to nothing' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$STARTUP.upatch" --no-precheck \
		--report="$WORK/startup.json" >/dev/null 2>&1 &&
	python3 -c "
import json, sys
r = json.load(open(sys.argv[1]))
assert r[\"result\"] == \"ok\" and \"java_attach\" not in r, r
" "$WORK/startup.json" &&
	alive "$ROOT"
'

test_done
