#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Prepare the immutable runtime image used as the backing image for test VMs.
# --setup-script runs a script in the image after the packages, in the same
# network environment.

set -euo pipefail

VM_DIR="$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=testing/vm/arch.sh
. "$VM_DIR/arch.sh"
# shellcheck source=testing/vm/guestfs.sh
. "$VM_DIR/guestfs.sh"

ROOTFS=
CACHE_DIR=
PACKAGE_FILE=
SETUP_SCRIPT=
RUNTIME_KEY=
KEY_OUTPUT=
RUNTIME_DISK_SIZE=${TEST_VM_RUNTIME_DISK_SIZE:-8G}

die() { printf '[test-vm-runtime] error: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
	case "$1" in
	--rootfs) ROOTFS=$2; shift 2 ;;
	--cache-dir) CACHE_DIR=$2; shift 2 ;;
	--package-file) PACKAGE_FILE=$2; shift 2 ;;
	--setup-script) SETUP_SCRIPT=$2; shift 2 ;;
	--runtime-key) RUNTIME_KEY=$2; shift 2 ;;
	--runtime-disk-size) RUNTIME_DISK_SIZE=$2; shift 2 ;;
	--key-output) KEY_OUTPUT=$2; shift 2 ;;
	*) die "unknown argument '$1'" ;;
	esac
done

[[ -s "$ROOTFS" ]] || die "base rootfs is missing: $ROOTFS"
[[ -s "$PACKAGE_FILE" ]] || die "runtime package manifest is missing: $PACKAGE_FILE"
[[ -z "$SETUP_SCRIPT" || -s "$SETUP_SCRIPT" ]] || die "setup script is missing: $SETUP_SCRIPT"
[[ -n "$CACHE_DIR" && -n "$RUNTIME_KEY" && -n "$KEY_OUTPUT" ]] ||
	die "rootfs, cache directory, runtime key, and key output are required"
[[ "$RUNTIME_DISK_SIZE" =~ ^[1-9][0-9]*(K|M|G|T)$ ]] ||
	die "runtime disk size must be a positive QEMU size such as 4G or 512M"

command -v qemu-img >/dev/null 2>&1 ||
	die "qemu-img is required; install it with: $(test_vm_install_cmd "$(test_vm_pkg qemu-utils qemu-img)")"
command -v virt-customize >/dev/null 2>&1 ||
	die "virt-customize is required; install it with: $(test_vm_install_cmd "$(test_vm_pkg libguestfs-tools guestfs-tools)")"

IMAGE="$CACHE_DIR/$RUNTIME_KEY.qcow2"
if [[ -s "$IMAGE" ]]; then
	printf '%s\n' "$RUNTIME_KEY" >"$KEY_OUTPUT"
	exit 0
fi

mkdir -p "$CACHE_DIR" "$(dirname "$KEY_OUTPUT")"
guestfs_setup

TMP_IMAGE="$CACHE_DIR/.${RUNTIME_KEY}.tmp.$$"
WORK_DIR=
cleanup() {
	rm -f -- "$TMP_IMAGE" || true
	[[ -z "$WORK_DIR" ]] || rm -rf -- "$WORK_DIR" || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
WORK_DIR="$(mktemp -d "${TMP_IMAGE}.XXXXXX")"
MARKER="$WORK_DIR/marker"
INPUTS="$WORK_DIR/shirudo-runtime-setup"
mkdir -m 0700 "$INPUTS"

# Started as root, passt changes to nobody before it writes its PID file
# into the directory libguestfs keeps for root, and the appliance never
# starts. libguestfs takes passt to be missing when "passt --help" exits
# with neither 0 nor 1, and then networks the appliance through qemu.
if [[ "$EUID" == 0 ]]; then
	NO_PASST="$WORK_DIR/no-passt"
	mkdir -p -- "$NO_PASST"
	printf '%s\n' '#!/bin/sh' 'exit 127' >"$NO_PASST/passt"
	chmod +x -- "$NO_PASST/passt"
	PATH="$NO_PASST:$PATH"
fi

# The cloud image is intentionally small.  Enlarge the backing overlay and
# grow its existing root partition before installing the runtime packages.
qemu-img create -q -f qcow2 -F qcow2 -b "$ROOTFS" "$TMP_IMAGE"
qemu-img resize -q "$TMP_IMAGE" "$RUNTIME_DISK_SIZE"
printf 'shirudo-test-vm-runtime-v1 %s\n' "$RUNTIME_KEY" >"$MARKER"
cp -- "$PACKAGE_FILE" "$INPUTS/packages"

# Supply host resolvers that the appliance can reach.
awk '$1 == "nameserver" && $2 !~ /^(127\.|::1$|fe80:)/ { print "nameserver " $2 }' \
	"${TEST_VM_RESOLV_CONF:-/etc/resolv.conf}" >"$INPUTS/nameservers" 2>/dev/null ||
	: >"$INPUTS/nameservers"
# The appliance does not inherit the caller's proxy; pass it to apt.
# TEST_VM_APT_PROXY overrides http_proxy and https_proxy.
APT_HTTP_PROXY="${TEST_VM_APT_PROXY:-${http_proxy:-${HTTP_PROXY:-}}}"
APT_HTTPS_PROXY="${TEST_VM_APT_PROXY:-${https_proxy:-${HTTPS_PROXY:-$APT_HTTP_PROXY}}}"
for proxy_url in "$APT_HTTP_PROXY" "$APT_HTTPS_PROXY"; do
	[[ -z "$proxy_url" || "$proxy_url" =~ ^https?://[]A-Za-z0-9._:@%/[-]+$ ]] ||
		die "the apt proxy must be a plain http:// or https:// URL"
done
printf '%s\n' "$APT_HTTP_PROXY" "$APT_HTTPS_PROXY" >"$INPUTS/proxies"
date +%s >"$INPUTS/time"
if [[ -n "$SETUP_SCRIPT" ]]; then
	cp -- "$SETUP_SCRIPT" "$INPUTS/setup.sh"
fi

printf '[test-vm-runtime] preparing %s\n' "$IMAGE" >&2
CUSTOMIZE_LOG="$WORK_DIR/virt-customize.log"
if ! guestfs_run virt-customize \
	-a "$TMP_IMAGE" --network --no-selinux-relabel \
	--copy-in "$INPUTS:/root" \
	--run "$VM_DIR/files/customize-runtime.sh" \
	--delete /root/shirudo-runtime-setup \
	--upload "$MARKER:/etc/shirudo-test-vm-runtime" \
	>"$CUSTOMIZE_LOG" 2>&1; then
	printf '[test-vm-runtime] error: could not start or customize the libguestfs appliance\n' >&2
	if grep -q 'no.*kernel\|cannot.*kernel\|vmlinuz.*Permission denied' "$CUSTOMIZE_LOG"; then
		printf '[test-vm-runtime] check: virt-customize needs a readable host vmlinuz; set SUPERMIN_KERNEL or fix /boot permissions\n' >&2
	fi
	if grep -q 'KVM.*disabled\|failed to initialize KVM' "$CUSTOMIZE_LOG"; then
		printf '[test-vm-runtime] check: KVM is unavailable; TCG should work but may be slower\n' >&2
	fi
	if grep -q 'Attempted to kill init\|Kernel panic.*not syncing' "$CUSTOMIZE_LOG"; then
		printf '[test-vm-runtime] check: the selected kernel booted but is not compatible with the libguestfs appliance; use a distribution host kernel via SUPERMIN_KERNEL\n' >&2
	fi
	if grep -q '^\(Err\|W\):' "$CUSTOMIZE_LOG"; then
		printf '[test-vm-runtime] apt could not fetch:\n' >&2
		grep -A1 '^\(Err\|W\):' "$CUSTOMIZE_LOG" | head -40 >&2
	fi
	printf '[test-vm-runtime] last diagnostics:\n' >&2
	tail -20 "$CUSTOMIZE_LOG" >&2
	exit 1
fi

mv -- "$TMP_IMAGE" "$IMAGE"
printf '%s\n' "$RUNTIME_KEY" >"$KEY_OUTPUT"
printf '[test-vm-runtime] ready: %s\n' "$IMAGE" >&2
