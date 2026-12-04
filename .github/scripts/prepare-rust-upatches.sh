#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
cd "$(git rev-parse --show-toplevel)"
version=nightly-2026-09-17
target=bpfel-unknown-none
mkdir -p build
work=$(mktemp -d "$PWD/build/rust-ci.XXXXXXXX")
sysroot="$work/sysroot"
lib="$sysroot/lib/rustlib/$target/lib"

if ! rustup component list --toolchain "$version" --installed 2>/dev/null | grep -Fxq rust-src; then
	rustup toolchain install "$version" --profile minimal --component rust-src
fi
RUSTFLAGS='-C target-cpu=v4 -C jump-tables=no' \
	cargo "+$version" build --manifest-path testing/Cargo.toml --lib --locked \
	--release --target "$target" --target-dir "$work/target" -Z build-std=core
mkdir -p "$lib"
deps="$work/target/$target/release/build"
for ext in rlib rmeta; do
	cp "$deps"/core/*/out/libcore-*."$ext" \
		"$deps"/compiler_builtins/*/out/libcompiler_builtins-*."$ext" "$lib/"
done
RUSTFLAGS="--sysroot=$sysroot" make -C testing rust-upatches \
	CARGO="cargo +$version" BUILD_STD= OUT="$work/objects"

rustc=$(rustup which --toolchain "$version" rustc)
{
	printf 'TEST_BPF_RUSTC=%s\n' "$rustc"
	printf 'TEST_BPF_SYSROOT=%s\n' "$sysroot"
	printf 'TEST_VM_RUST_OBJECTS=%s\n' "$work/objects"
} >>"${GITHUB_ENV:?}"
