#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5010 -- a boot config that vouches for a signer whose key is not
# ML-DSA-87, here an RSA one, is refused by init in the initrd before it
# enrolls a certificate, and the target comes up without enforcement. It
# runs in a VM of its own that the image family boots with that config.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

[ "${SHIRUDO_TEST_SIGNER_ALGORITHM_VM:-0}" = 1 ] ||
	test_skip_all "run with make -C testing functional/image (a VM whose boot config vouches for an RSA signer)"
W=$(mktemp -d) || exit 1
trap 'rm -rf "$W"' EXIT
journalctl -b -u shirudo-initrd.service --no-pager -o cat >"$W/journal" 2>&1

test_expect_success 'the initrd init refuses the trust set for its RSA signer' '
	grep -Eq "keys/trusted/[0-9a-f]{64}\.der is RSA; artifact signing needs ML-DSA-87" \
		"$W/journal" &&
	grep -q "image trust set: load certificates: " "$W/journal" &&
	! grep -q "enrolled and sealed" "$W/journal"
'

test_expect_success 'the bpf keyring holds no certificate' '
	grep -Eq "keyring +\.bpf: empty" /proc/keys &&
	! grep -q "shirudo-test-rsa-signer" /proc/keys
'

test_expect_success 'the target runs without enforcement' '
	[ ! -e /run/shirudo/bpffs/lsm_link ] &&
	! mountpoint -q /run/shirudo/runtime
'

test_done
