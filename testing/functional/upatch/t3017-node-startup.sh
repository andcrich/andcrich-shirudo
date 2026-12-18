#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./test-lib.sh

command -v node >/dev/null 2>&1 || test_skip_all "no Node.js"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

DIGEST=0000000000000000000000000000000000000000000000000000000000000001
cp ../util/node-startup.cjs "$WORK/startup.cjs"
cat >"$WORK/app.cjs" <<'JS'
console.log(globalThis.patchMode ?? 'untouched');
JS
cat >"$WORK/$DIGEST.cjs" <<'JS'
exports.apply = ({ mode, require }) => {
  const real = require('node:fs').realpathSync(process.argv[1]);
  require('node:assert/strict').equal(require.resolve('./app.cjs'), real);
  globalThis.patchMode = mode;
  return 'applied';
};
JS

manifest() {
	printf '{"mode":"%s","modules":[{"name":"example","payload":"%s"}]}\n' \
		"$1" "$DIGEST" >"$WORK/modules.json"
}

run_node() {
	NODE_OPTIONS= node --require "$WORK/startup.cjs" "$WORK/app.cjs" \
		>"$WORK/application.out" 2>"$WORK/activation.out"
}

test_expect_success 'startup is disabled with the off manifest' '
	manifest off &&
	run_node &&
	grep -qxF untouched "$WORK/application.out" &&
	test ! -s "$WORK/activation.out"
'

test_expect_success 'the module applies in reporting mode before the entry point' '
	manifest report &&
	run_node &&
	grep -qxF report "$WORK/application.out" &&
	grep -qF \"status\":\"applied\" "$WORK/activation.out"
'

test_expect_success 'a later launch uses enforcing mode' '
	manifest enforce &&
	run_node &&
	grep -qxF enforce "$WORK/application.out" &&
	grep -qF \"mode\":\"enforce\" "$WORK/activation.out"
'

test_expect_success 'a missing module reports failure and the application starts' '
	rm "$WORK/$DIGEST.cjs" &&
	run_node &&
	grep -qxF untouched "$WORK/application.out" &&
	grep -qF \"status\":\"failed\" "$WORK/activation.out"
'

test_done
