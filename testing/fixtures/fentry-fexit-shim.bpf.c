// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

/* libbpf requires external linkage for maps after llvm-link. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 6);
	__type(key, __u32);
	__type(value, __u64);
} seen SEC(".maps") __attribute__((retain));

__attribute__((always_inline))
__u64 *rust_fallocate_seen(__u32 slot)
{
	return bpf_map_lookup_elem(&seen, &slot);
}

/* Rust's BPF target exposes atomic loads and stores but no fetch-add. */
__attribute__((always_inline))
void rust_fallocate_count(__u32 slot)
{
	__u64 *value = rust_fallocate_seen(slot);

	if (value)
		__sync_fetch_and_add(value, 1);
}

__attribute__((always_inline))
__u64 rust_file_inode(const struct file *file)
{
	return file->f_inode->i_ino;
}
