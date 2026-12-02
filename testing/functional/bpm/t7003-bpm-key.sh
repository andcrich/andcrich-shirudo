#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./test-lib.sh

SHIRUDO=${SHIRUDO:-../shirudo}

command -v python3 >/dev/null 2>&1 || test_skip_all 'python3 unavailable'
command -v openssl >/dev/null 2>&1 || test_skip_all 'openssl unavailable'
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"

# key add and config register add write under /var/lib and /etc. The
# helper installs for real only where it can give each command a private
# mount namespace, which root can, CI included.
if unshare --mount --propagation private true 2>/dev/null; then
	test_expect_success 'bpm installs a key and a repository certificate in private directories' '
		python3 helper/test-bpm-key.py "$SHIRUDO" --isolated-keys
	'
else
	echo "# no private mount namespace: key add and config register add install nothing here"
	test_expect_success 'bpm keys fingerprint certificates, packages, and OCI references' '
		python3 helper/test-bpm-key.py "$SHIRUDO"
	'
fi

test_done
