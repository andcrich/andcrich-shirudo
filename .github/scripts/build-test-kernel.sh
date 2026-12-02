#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/build-test-kernel.sh -- install what a CI runner needs to
# build a kernel and run kernel/build-kernel.sh; options after
# the architecture go to it, --profile full for the production kernel.
#
#   .github/scripts/build-test-kernel.sh <arch> [<build-kernel.sh option>...]

set -euo pipefail

sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc
sudo apt-get update
sudo apt-get install --no-install-recommends -y \
	bc bison build-essential gnu-coreutils cpio debhelper dpkg-dev \
	fakeroot flex libelf-dev libncurses-dev libssl-dev \
	lsb-release make pahole pkg-config python3 rsync xz-utils zstd
sudo sh .github/scripts/install-clang.sh lld-23 llvm-23-dev

# Ubuntu 26.04's uutils install -D races under parallel dtbs_install.
mkdir -p "$RUNNER_TEMP/gnu-coreutils-bin"
ln -sf /usr/bin/gnuinstall "$RUNNER_TEMP/gnu-coreutils-bin/install"
arch=$1
shift
PATH="$RUNNER_TEMP/gnu-coreutils-bin:$PATH" \
	kernel/build-kernel.sh --llvm 23 --arch "$arch" "$@"
