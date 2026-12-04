// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Operator-side BPF compilation. The helper build sets the clang and llc
 * paths. At invocation, --rustc can override /usr/bin/rustc with an
 * absolute path.
 */

#include <errno.h>
#include <limits.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "compile.h"
#include "log.h"
#include "malloc.h"

#ifndef CLANG_PATH
#define CLANG_PATH	"/usr/bin/clang"
#endif

#ifndef BPF_INCDIR
#define BPF_INCDIR	"/usr/share/shirudo/bpf/include"
#endif

#define BUILD_MAX_ARGS	64

static int run_compiler(const char *path, const char *const *argv)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0) {
		int err = errno;

		pr_err("fork: %s", strerror(err));
		return -err;
	}
	if (!pid) {
		execv(path, (char *const *)argv);
		fprintf(stderr, "exec %s: %s\n", path, strerror(errno));
		_exit(127);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -errno;
	}
	if (WIFEXITED(status) && !WEXITSTATUS(status))
		return 0;
	if (WIFSIGNALED(status)) {
		pr_err("%s killed by signal %d", path, WTERMSIG(status));
		return -EINTR;
	}
	pr_err("%s exited with status %d", path, WEXITSTATUS(status));
	return -EIO;
}

static int push(const char **argv, int *n, const char *arg)
{
	if (*n >= BUILD_MAX_ARGS - 1)
		return -E2BIG;
	argv[(*n)++] = arg;
	return 0;
}

static const char *locate_bpf_headers(void)
{
	static const char installed[] = "-I" BPF_INCDIR;
	static const char in_tree[] = "-I./vendor/libbpf";
	struct stat st;

	if (stat("./vendor/libbpf/bpf/bpf_helpers.h", &st) == 0)
		return in_tree;
	if (stat(BPF_INCDIR "/bpf/bpf_helpers.h", &st) == 0)
		return installed;
	return NULL;
}

static const char *locate_shirudo_bpf_headers(void)
{
	static const char in_tree[] = "-I./bpf/lib";
	static const char installed[] = "-I" BPF_INCDIR;
	struct stat st;

	if (stat("./bpf/lib/serializer.h", &st) == 0)
		return in_tree;
	if (stat(BPF_INCDIR "/serializer.h", &st) == 0)
		return installed;
	return NULL;
}

int build_compile(const char *source, const char *output,
		  const char *vmlinux_h, const char *extra_cflags,
		  const char *shirudo_bpf_incdir)
{
	const char *argv[BUILD_MAX_ARGS] = {};
	char inc_vmlinux[1024 + 8];
	char inc_shirudo_bpf_buf[PATH_MAX + 8];
	char vmlinux_dir[1024];
	char *cf_copy = NULL;
	int ret = 0;
	int n = 0;

	if (access(CLANG_PATH, X_OK) != 0) {
		pr_err("clang not at hardcoded path %s: %s",
		       CLANG_PATH, strerror(errno));
		return -ENOENT;
	}

	if (strscpy(vmlinux_dir, vmlinux_h, sizeof(vmlinux_dir)) < 0) {
		pr_err("vmlinux.h path too long: %s", vmlinux_h);
		return -ENAMETOOLONG;
	}
	{
		char *slash = strrchr(vmlinux_dir, '/');

		if (slash)
			*slash = '\0';
		else
			strscpy_literal(vmlinux_dir, ".");
	}
	if (strsprintf(inc_vmlinux, sizeof(inc_vmlinux), "-I%s",
		       vmlinux_dir) < 0)
		return -ENAMETOOLONG;

	push(argv, &n, CLANG_PATH);
	push(argv, &n, "-target");
	push(argv, &n, "bpf");
	/*
	 * The newest instruction set, which every kernel with signed BPF
	 * loaders runs, and not -mcpu=probe: the operator builds for its
	 * targets, not for the kernel it runs on.
	 */
	push(argv, &n, "-mcpu=v4");
	/*
	 * A switch stays in branches: clang 23 otherwise reads its results
	 * from a table in .rodata at an offset the verifier cannot bound.
	 */
	push(argv, &n, "-fno-jump-tables");
	push(argv, &n, "-O2");
	push(argv, &n, "-g");
	push(argv, &n, "-Wall");
	push(argv, &n, "-Wextra");
	push(argv, &n, "-Wshadow");
	push(argv, &n, "-Wtype-limits");
	/*
	 * vmlinux.h dumps anonymous struct forward declarations that
	 * trip -Wmissing-declarations -- unfixable upstream of us;
	 * BPF_PROG() macro expansion produces named-but-unused params
	 * that trip -Wunused-parameter. Both are pure noise; operators
	 * can re-enable via --extra-cflags if they want.
	 */
	push(argv, &n, "-Wno-missing-declarations");
	push(argv, &n, "-Wno-unused-parameter");
	push(argv, &n, inc_vmlinux);
	{
		const char *inc_bpf = locate_bpf_headers();

		if (inc_bpf)
			push(argv, &n, inc_bpf);
	}
	{
		const char *inc_shirudo_bpf = locate_shirudo_bpf_headers();

		if (shirudo_bpf_incdir) {
			if (strsprintf(inc_shirudo_bpf_buf,
				       sizeof(inc_shirudo_bpf_buf), "-I%s",
				       shirudo_bpf_incdir) < 0)
				return -ENAMETOOLONG;
			inc_shirudo_bpf = inc_shirudo_bpf_buf;
		}

		if (inc_shirudo_bpf)
			push(argv, &n, inc_shirudo_bpf);
	}
	push(argv, &n, "-c");
	push(argv, &n, source);
	push(argv, &n, "-o");
	push(argv, &n, output);

	if (extra_cflags && extra_cflags[0]) {
		size_t len;
		char *tok;

		cf_copy = xstrdup(extra_cflags);
		if (!cf_copy)
			return -ENOMEM;
		for_each_token(tok, len, cf_copy, strlen(cf_copy), " \t\n") {
			tok[len] = '\0';
			ret = push(argv, &n, tok);
			if (ret) {
				xstrfree(cf_copy);
				return ret;
			}
		}
	}
	argv[n] = NULL;

	ret = run_compiler(CLANG_PATH, argv);
	xstrfree(cf_copy);
	return ret;
}

static int compiler_executable(const char *name, const char *path)
{
	int err;

	if (!access(path, X_OK))
		return 0;
	err = errno;
	pr_err("cannot execute %s at %s: %s", name, path, strerror(err));
	return -err;
}

int build_compile_rust(const char *source, const char *output,
		       const char *rustc, const char *sysroot)
{
	char bitcode[] = "/tmp/shirudo-build-XXXXXX.bc";
	const char *rust_args[BUILD_MAX_ARGS] = {
		rustc, "--edition=2024", "--crate-type=lib",
		"--crate-name", "shirudo_upatch", "--target", "bpfel-unknown-none",
		"-Ctarget-cpu=v4", "-Cjump-tables=no", "-Copt-level=2",
		"-Cdebuginfo=2", "-Cpanic=abort", "--emit=llvm-bc", "-o", bitcode,
	};
	const char *const llc_args[] = {
		LLC_PATH, "-march=bpfel", "-mcpu=v4", "-O=2", "-filetype=obj",
		"-o", output, bitcode, NULL,
	};
	size_t n = 0;
	int fd, ret;

	ret = compiler_executable("rustc", rustc);
	if (ret)
		return ret;
	ret = compiler_executable("llc", LLC_PATH);
	if (ret)
		return ret;
	fd = mkstemps(bitcode, 3);
	if (fd < 0) {
		ret = -errno;
		pr_err("cannot create temporary Rust bitcode %s: %s", bitcode,
		       strerror(-ret));
		return ret;
	}
	close(fd);
	while (rust_args[n])
		n++;
	if (sysroot) {
		rust_args[n++] = "--sysroot";
		rust_args[n++] = sysroot;
	}
	rust_args[n++] = "--";
	rust_args[n] = source;
	ret = run_compiler(rustc, rust_args);
	if (!ret)
		ret = run_compiler(LLC_PATH, llc_args);
	unlink(bitcode);
	return ret;
}
