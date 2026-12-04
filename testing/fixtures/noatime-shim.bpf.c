// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "vmlinux.h"

/* A local offset of zero makes relocation visible in the test. */
struct file___rust_noatime {
	__u32 f_flags;
} __attribute__((preserve_access_index));

__attribute__((always_inline))
__u32 rust_file_flags(const struct file___rust_noatime *file)
{
	return file->f_flags;
}
