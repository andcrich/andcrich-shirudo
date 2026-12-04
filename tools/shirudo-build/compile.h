/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Operator-side compilation of BPF sources.
 */

#ifndef SHIRUDO_BUILD_COMPILE_H
#define SHIRUDO_BUILD_COMPILE_H

#define RUSTC_PATH "/usr/bin/rustc"

int build_compile(const char *source, const char *output,
		  const char *vmlinux_h,
		  const char *extra_cflags,
		  const char *shirudo_bpf_incdir);

int build_compile_rust(const char *source, const char *output,
		       const char *rustc, const char *sysroot);

#endif /* SHIRUDO_BUILD_COMPILE_H */
