#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./test-lib.sh
S=../shirudo
SHIRUDO_BUILD=$(pwd)/../tools/shirudo-build/shirudo-build
H=helper/test-keys
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHIRUDO_BUILD" ] || test_skip_all "shirudo-build not built"
[ -x "$H" ] || test_skip_all "test-keys helper not built"
export SHIRUDO_BUILD
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
test_expect_success 'ML-DSA-87 remains available for the primary' '
	$S genkey --keys-dir "$W/primary" &&
	"$SHIRUDO_BUILD" keys check "$W/primary/cert.der" &&
	"$SHIRUDO_BUILD" keys check-artifact "$W/primary/cert.der"
'

lms_supported=0
if [ "${SHIRUDO_TEST_LMS:-0}" = 1 ] ||
	"$SHIRUDO_BUILD" keys check-artifact fixtures/lms-shake.der >/dev/null 2>&1; then
	lms_supported=1
fi

test_lms_profile()
{
	local fixture="$1" profile="$2" dir="$W/$1"
	local payload="fixtures/lms-$1.data" signature="fixtures/lms-$1.p7s"

	mkdir "$dir"
	cp "fixtures/lms-$fixture.der" "$dir/lms.der"

	test_expect_success "$profile HSS/LMS cannot serve as the primary" '
		! "$SHIRUDO_BUILD" keys check "$dir/lms.der"
	'

	if [ "$lms_supported" = 0 ]; then
		test_expect_success "a build without HSS/LMS support refuses $profile" '
			! "$SHIRUDO_BUILD" keys check-artifact "$dir/lms.der" &&
			! $S keys vouch "$dir/lms.der" --keys-dir "$W/primary" &&
			! [ -e "$dir/lms.der.vouch" ] &&
			! $H verify-artifact "$dir/lms.der" "$payload" "$signature"
		'
		return
	fi

	test_expect_success "the ML-DSA-87 primary can vouch for a $profile LMS key" '
		mkdir "$dir/keys" &&
		cp "$W/primary/cert.der" "$dir/keys/cert.der" &&
		$S keys vouch "$dir/lms.der" --keys-dir "$W/primary" &&
		$S keys add "$dir/lms.der" --vouch "$dir/lms.der.vouch" --keys-dir "$dir/keys" &&
		$H load "$dir/keys" | grep -qx "n=2 revoked=0 unvouched=0" &&
		$H image "$dir/keys" | grep -qx "n=2 revoked=0 unvouched=0"
	'

	test_expect_success "a missing or mismatched vouch does not admit $profile" '
		fp=$($S bpm key fingerprint "$dir/lms.der") &&
		mkdir -p "$dir/other/trusted" &&
		cp "$W/primary/cert.der" "$dir/other/cert.der" &&
		cp "$dir/lms.der" "$dir/other/trusted/$fp.der" &&
		$H image "$dir/other" | grep -qx "n=1 revoked=0 unvouched=1" &&
		cp "$W/primary/cert.der" "$dir/other/trusted/$fp.vouch" &&
		$H image "$dir/other" | grep -qx "n=1 revoked=0 unvouched=1"
	'

	test_expect_success "artifact verification pins the $profile certificate" '
		$H verify-artifact "$dir/lms.der" "$payload" "$signature" &&
		! $H verify-signature "$dir/keys" "$payload" "$signature" &&
		printf altered >"$dir/altered" &&
		! $H verify-artifact "$dir/lms.der" "$dir/altered" "$signature"
	'

	test_expect_success "revoking the $profile LMS key removes it from the set" '
		fp=$($S bpm key fingerprint "$dir/lms.der") &&
		mkdir "$dir/keys/revoked" &&
		cp "$dir/lms.der" "$dir/keys/revoked/$fp.der" &&
		$H image "$dir/keys" | grep -qx "n=1 revoked=1 unvouched=0" &&
		! $S keys add "$dir/lms.der" --vouch "$dir/lms.der.vouch" --keys-dir "$dir/keys"
	'
}

test_lms_profile shake SHAKE256/256
test_lms_profile sha256 SHA-256

test_done
