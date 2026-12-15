#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./test-lib.sh
B=../tools/shirudo-build/shirudo-build
module=${SHIRUDO_TEST_SOFTHSM_MODULE:-}
softutil=${SHIRUDO_TEST_SOFTHSM_UTIL:-softhsm2-util}
[ -n "$module" ] || test_skip_all "set SHIRUDO_TEST_SOFTHSM_MODULE to an ML-DSA SoftHSM module"
[ -x "$B" ] || test_skip_all "shirudo-build not built"
command -v "$softutil" >/dev/null || test_skip_all "no softhsm2-util"
command -v openssl >/dev/null || test_skip_all "no openssl"

umask 077
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir "$W/tokens"
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\n' "$W" >"$W/softhsm.conf"
export SOFTHSM2_CONF="$W/softhsm.conf"
pin=$(openssl rand -hex 6)
so_pin=$(openssl rand -hex 6)
printf '%s\n' "$pin" >"$W/user.pin"
digest=$(printf '%064d' 0)
uri='pkcs11:token=Shirudo%20test;object=Standard%20signing%20key;id=%01%02;type=private'

cat >"$W/openssl.cnf" <<EOF
openssl_conf = init
[init]
providers = providers
[providers]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
activate = 1
pkcs11-module-path = $module
pkcs11-module-token-pin = file:$W/user.pin
EOF

make_key()
{
	openssl req -new -x509 -newkey ML-DSA-87 -noenc \
		-keyout "$W/$1.pem" -out "$W/$1.der" -outform DER -days 2 \
		-subj "/CN=$1" -addext subjectKeyIdentifier=hash
}

build()
{
	SHIRUDO_SIGN_OPENSSL_CONF="$W/openssl.cnf" \
		"$B" --unload pkcs11-test --payload-sha256 "$digest" "$@"
}

test_expect_success 'a standard PKCS #11 ML-DSA token signs an upatch directive' '
	make_key matching &&
	"$softutil" --module "$module" --init-token --free --label "Shirudo test" \
		--so-pin "$so_pin" --pin "$pin" &&
	"$softutil" --module "$module" --import "$W/matching.pem" --token "Shirudo test" \
		--label "Standard signing key" --id 0102 --pin "$pin" &&
	build --key "$uri" --cert "$W/matching.der" -o "$W/signed.upatch" &&
	test -s "$W/signed.upatch"
'

test_expect_success 'a certificate for another key fails before artifact output' '
	make_key other &&
	! build --key "$uri" --cert "$W/other.der" -o "$W/mismatch.upatch" >"$W/error" 2>&1 &&
	test ! -e "$W/mismatch.upatch"
'

test_expect_success 'a URI for an absent private key is refused' '
	! build --key "pkcs11:token=Shirudo%20test;object=missing;type=private" \
		--cert "$W/matching.der" -o "$W/missing.upatch" >"$W/error" 2>&1 &&
	grep -Fq "could not load a unique PKCS #11 private key" "$W/error" &&
	test ! -e "$W/missing.upatch"
'

test_expect_success 'the ordinary OpenSSL config does not enable token signing' '
	! SHIRUDO_SIGN_OPENSSL_CONF= OPENSSL_CONF="$W/openssl.cnf" \
		"$B" --unload pkcs11-test --payload-sha256 "$digest" --key "$uri" \
		--cert "$W/matching.der" -o "$W/implicit.upatch" >"$W/error" 2>&1 &&
	grep -Fq "set SHIRUDO_SIGN_OPENSSL_CONF to load a PKCS #11 provider" "$W/error" &&
	test ! -e "$W/implicit.upatch"
'

test_done
