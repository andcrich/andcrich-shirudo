#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
mkdir -p /sysroot/var/lib/shirudo/images /sysroot/etc/shirudo
cp /shirudo-test-images/*.img /shirudo-test-images/*.verity \
	/shirudo-test-images/*.roothash /shirudo-test-images/*.p7s \
	/sysroot/var/lib/shirudo/images/
# init looks a program image up in the cache under its root hash. The
# one a test adds with image add is left out.
for root in /shirudo-test-images/program-*.roothash; do
	[ -e "$root" ] || continue
	prefix=${root%.roothash}
	[ "${prefix##*/}" != program-added ] || continue
	cache=/sysroot/var/lib/shirudo/images/$(cat "$root")
	mkdir -p "$cache"
	for suffix in img verity roothash; do
		cp "$prefix.$suffix" "$cache/image.$suffix"
	done
done
cp /shirudo-test-images/bootstrap.conf /sysroot/etc/shirudo/shirudo.conf
