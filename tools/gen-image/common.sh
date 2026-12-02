# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# shellcheck shell=bash

die()
{
	printf '%s: %s\n' "${0##*/}" "$*" >&2
	exit 1
}

require_command()
{
	command -v "$1" >/dev/null || die "$2"
}

# A target takes only ML-DSA-87 certificates and refuses any other at
# boot, when it no longer comes up protected: have the helper find one
# among the certificates while the image is still being made.
check_certificates()
{
	local builder=$1

	shift
	[ $# -eq 0 ] || "$builder" keys check "$@" ||
		die 'an image takes only ML-DSA-87 certificates'
}

require_new_output()
{
	[ ! -e "$1" ] && [ ! -L "$1" ] ||
		die "${2:-output} already exists: $1"
}

check_image_options()
{
	local output=$1 keys_dir=$2 size=$3 suffix

	[ -n "$output" ] || die '--output is required'
	[ -n "$keys_dir" ] && [ -d "$keys_dir" ] ||
		die '--keys-dir needs a directory'
	case "$size" in ''|*[!0-9]*) die '--size must be an integer in MiB' ;; esac
	[ "${#size}" -le 7 ] && [ "$size" -ge 1 ] && [ "$size" -le 1048576 ] ||
		die '--size must be between 1 and 1048576 MiB'
	for suffix in .img .verity .roothash .p7s; do
		require_new_output "$output$suffix"
	done
}

# A runtime image holds static executables only: an executable (or a PIE
# with the PIE flag) without a program interpreter, shared libraries or a
# library search path. A dynamic loader is a shared object without the PIE
# flag, so it is refused too. Any of them in the verified image could start
# another binary with the role the image's executables receive.
check_static_executable()
{
	local file=$1 label=$2 header programs dynamic

	header=$(LC_ALL=C readelf -hW "$file" 2>/dev/null) ||
		die "$label is not ELF: $file"
	programs=$(LC_ALL=C readelf -lW "$file") &&
		dynamic=$(LC_ALL=C readelf -dW "$file") ||
		die "$label: cannot read its ELF headers: $file"
	if grep -Eq '[[:space:]]INTERP[[:space:]]' <<<"$programs" ||
	   grep -Eq '\((NEEDED|RPATH|RUNPATH)\)' <<<"$dynamic"; then
		die "$label is dynamically linked; a runtime image holds static executables only: $file"
	fi
	grep -Eq 'Type:[[:space:]]+EXEC' <<<"$header" ||
		{ grep -Eq 'Type:[[:space:]]+DYN' <<<"$header" &&
		  grep -Eq '\(FLAGS_1\).*PIE' <<<"$dynamic"; } ||
		die "$label is a shared object, not a static executable: $file"
}
