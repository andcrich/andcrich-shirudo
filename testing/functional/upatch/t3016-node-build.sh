#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj "/CN=t3016" \
	>/dev/null 2>&1 || test_skip_all "openssl ML-DSA keygen failed (needs OpenSSL >= 3.5)"
chmod 600 "$WORK/k.pem"

build() {
	"$SHB" "$@" --key "$WORK/k.pem" --cert "$WORK/c.der"
}

field() {
	python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$@"
}

test_expect_success 'a CommonJS module becomes a signed Node.js load' '
	printf "%s\n" "module.exports = {};" >"$WORK/agent.cjs" &&
	build "$WORK/agent.cjs" &&
	"$S" upatch info --json "$WORK/agent.upatch" >"$WORK/load.json" &&
	test "$(field "$WORK/load.json" payload_type)" = node &&
	test "$(field "$WORK/load.json" type)" = load &&
	test "$(field "$WORK/load.json" signed_name)" = agent &&
	test "$(field "$WORK/load.json" loader_insns_len)" = 0 &&
	test "$(field "$WORK/load.json" module_len)" -eq "$(wc -c <"$WORK/agent.cjs")"
'

test_expect_success 'the signature covers the signed type and module' '
	python3 -I - "$WORK" <<-PY &&
	import json
	import pathlib
	import sys

	root = pathlib.Path(sys.argv[1])
	artifact = (root / "agent.upatch").read_bytes()
	metadata = json.loads((root / "load.json").read_bytes())
	data = metadata["data_off"]
	sig = metadata["signature_off"]
	body = artifact[data:data + metadata["data_len"]]
	assert b"PTYP" in body
	assert (root / "agent.cjs").read_bytes() in body
	(root / "data.bin").write_bytes(body)
	(root / "signature.der").write_bytes(artifact[sig:sig + metadata["signature_len"]])
	PY
	openssl x509 -inform DER -in "$WORK/c.der" -out "$WORK/c.pem" &&
	openssl cms -verify -binary -inform DER -in "$WORK/signature.der" \
		-content "$WORK/data.bin" -certfile "$WORK/c.pem" -nointern \
		-noverify -out /dev/null
'

test_expect_success 'the Node.js unload directive names the digest of the load' '
	digest=$(field "$WORK/load.json" payload_sha256) &&
	build --unload agent --node --payload-sha256 "$digest" -o "$WORK/unload.upatch" &&
	"$S" upatch info --json "$WORK/unload.upatch" >"$WORK/unload.json" &&
	test "$(field "$WORK/unload.json" type)" = unload &&
	test "$(field "$WORK/unload.json" payload_type)" = node &&
	test "$(field "$WORK/unload.json" unload_payload_sha256)" = "$digest"
'

test_expect_success 'empty modules and modules containing NUL are refused' '
	: >"$WORK/empty.cjs" &&
	printf "\000" >"$WORK/nul.cjs" &&
	! build "$WORK/empty.cjs" &&
	! build "$WORK/nul.cjs" &&
	test ! -e "$WORK/empty.upatch" &&
	test ! -e "$WORK/nul.upatch"
'

command -v tar >/dev/null 2>&1 || test_done
REPO=$(cd .. && pwd)
mkdir -p "$WORK/pkg" "$WORK/keys"
cp "$WORK/agent.cjs" "$WORK/pkg/agent.cjs"
cp "$WORK/k.pem" "$WORK/keys/signing_key.pem"
cp "$WORK/c.der" "$WORK/keys/cert.der"
cat >"$WORK/pkg/Beefile" <<-TOML
	[package]
	name = "node-agent"
	description = "t3016"
	license = "BSD-2-Clause"

	[[upatches]]
	type = "node"
	source = "agent.cjs"
TOML

test_expect_success 'bpm build packages the module and its signed unload directive' '
	( cd "$WORK" && SHIRUDO_BUILD="$REPO/tools/shirudo-build/shirudo-build" \
		"$REPO/shirudo" bpm build pkg --version 1.0.0 --keys-dir "$WORK/keys" ) &&
	tar -xOf "$WORK/node-agent-1.0.0.bee" \
		node-agent-1.0.0/upatches/agent.upatch >"$WORK/pkg.upatch" &&
	tar -xOf "$WORK/node-agent-1.0.0.bee" \
		node-agent-1.0.0/upatches/agent.unload.upatch >"$WORK/pkg.unload.upatch" &&
	"$S" upatch info --json "$WORK/pkg.upatch" >"$WORK/pkg.load.json" &&
	"$S" upatch info --json "$WORK/pkg.unload.upatch" >"$WORK/pkg.unload.json" &&
	test "$(field "$WORK/pkg.load.json" payload_type)" = node &&
	test "$(field "$WORK/pkg.unload.json" payload_type)" = node &&
	test "$(field "$WORK/pkg.load.json" payload_sha256)" = \
	     "$(field "$WORK/pkg.unload.json" unload_payload_sha256)"
'

test_done
