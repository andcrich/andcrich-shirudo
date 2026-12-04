#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# One TLS handshake of each kind against https://127.0.0.1:<port>/, run
# in a node by t9115: a line per kind with the protocol and the group of
# the handshake, or the alert that ended it.

set -eu

port=$1
for kind in default x25519 p384 tls12; do
	case $kind in
	default) set -- ;;
	x25519)	set -- --curves X25519 ;;
	p384)	set -- --curves P-384:X25519 ;;
	tls12)	set -- --tls-max 1.2 ;;
	esac
	out=$(curl -vsk -o /dev/null --max-time 5 "$@" \
		"https://127.0.0.1:$port/" 2>&1) || :
	result=$(printf '%s\n' "$out" | sed -n \
		-e 's/^\* SSL connection using \([^ ]*\) \/ [^/]* \/ \([^ ]*\) .*/\1 \2/p' \
		-e 's/^\* TLSv[0-9.]* (IN), TLS alert, \([a-z ]*\) ([0-9]*):$/alert \1/p' |
		head -n 1)
	printf '%s %s\n' "$kind" "${result:-none}"
done
