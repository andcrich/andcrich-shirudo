// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "decoder.h"

const struct decoder_manifest userns_unshare_decoder SEC(".rodata") = {
	.magic = DECODER_MANIFEST_MAGIC,
	.version = UPATCH_DECODER_VERSION,
	.language = UPATCH_DECODER_LANG_LUA,
	.api_version = 1,
	.input_format = UPATCH_DECODER_INPUT_MAP_V1,
	.export_signal = UPATCH_DECODER_EXPORT_METRIC,
	.upatch = "rust-userns-unshare-counter",
	.map = "userns_unshare",
	.source = "decoders/userns_unshare.lua",
	.entrypoint = "decode",
};

/* libbpf requires external linkage for maps after llvm-link. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} userns_unshare SEC(".maps") __attribute__((retain));

__attribute__((always_inline))
__u64 *rust_userns_count(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&userns_unshare, &key);
}
