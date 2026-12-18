// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Sole exec site in the core shirudo binary: dispatch to the
 * operator-only shirudo-build helper.
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "builtin.h"
#include "util/help.h"
#include "util/log.h"
#include "util/malloc.h"

#ifndef LIBEXEC_DIR
#define LIBEXEC_DIR	"/usr/local/libexec/shirudo"
#endif

/* What build --help prints where the helper, which has the options, is not. */
static const struct help build_help = {
	.usage	 = "shirudo build <input.bpf.c|.bpf.o|.jar|.cjs> [-o <path>] "
		   "[options]\n"
		   "       shirudo build --unload <upatch-name> [-o <path>] "
		   "[options]",
	.summary = "Compile and sign a .upatch on the operator host, or "
		   "with --bpf embed an\nunsigned BPF object in one. The "
		   "shirudo-build helper does the work and\nlists the "
		   "options, and this host has none: shirudo looks for it "
		   "in\nSHIRUDO_BUILD, then at " LIBEXEC_DIR
		   "/shirudo-build,\nthen on PATH.",
	.footer	 = "Examples:\n"
		   "  SHIRUDO_BUILD=./shirudo-build shirudo build --help",
};

/*
 * SHIRUDO_BUILD (possibly empty, which the callers reject), the
 * compiled-in libexec path, then a bare name for PATH lookup.
 */
static const char *resolve_helper(bool *use_path)
{
	const char *override = getenv("SHIRUDO_BUILD");
	const char *installed = LIBEXEC_DIR "/shirudo-build";

	*use_path = false;
	if (override)
		return override;
	if (access(installed, X_OK) == 0)
		return installed;
	*use_path = true;
	return "shirudo-build";
}

static bool on_path(const char *name)
{
	const char *path = getenv("PATH");

	while (path && *path) {
		const char *end = strchr(path, ':');
		char candidate[PATH_MAX];
		size_t len;

		if (!end)
			end = path + strlen(path);
		len = (size_t)(end - path);
		if (len && len + 1 < sizeof(candidate)) {
			memcpy(candidate, path, len);
			candidate[len] = '/';
			if (strscpy(candidate + len + 1, name,
				    sizeof(candidate) - len - 1) >= 0 &&
			    access(candidate, X_OK) == 0)
				return true;
		}
		path = *end ? end + 1 : end;
	}
	return false;
}

bool build_available(void)
{
	bool use_path;
	const char *helper = resolve_helper(&use_path);

	if (!*helper)
		return false;
	return use_path ? on_path(helper) : access(helper, X_OK) == 0;
}

int build_exec(const char *label, const char **argv)
{
	bool use_path;
	const char *path = resolve_helper(&use_path);

	if (!*path) {
		pr_err("%s: SHIRUDO_BUILD is empty; name the shirudo-build helper in it, or unset it",
		       label);
		return 127;
	}
	if (!use_path && access(path, X_OK) != 0) {
		pr_err("%s: runs on the operator, and the shirudo-build helper %s is not executable; set SHIRUDO_BUILD to the helper or put it on PATH",
		       label, path);
		return 127;
	}
	argv[0] = path;
	if (use_path)
		execvp(path, (char *const *)argv);
	else
		execv(path, (char *const *)argv);
	if (errno == ENOENT)
		pr_err("%s: runs on the operator, and no shirudo-build helper is on PATH; install the operator package or set SHIRUDO_BUILD to the helper",
		       label);
	else
		pr_err("%s: run the shirudo-build helper %s: %s", label, path,
		       strerror(errno));
	return 127;
}

int build_forward(const char *label, const char *const words[], int argc,
		  const char **argv)
{
	const char **helper;
	size_t n = 0, count, i;
	int ret;

	while (words[n])
		n++;
	count = n + (size_t)argc + 2;
	helper = xcalloc(count, sizeof(*helper));
	if (!helper) {
		pr_err("'%s': %s", label, strerror(ENOMEM));
		return 1;
	}
	for (i = 0; i < n; i++)
		helper[1 + i] = words[i];
	for (i = 0; i < (size_t)argc; i++)
		helper[1 + n + i] = argv[i];
	ret = build_exec(label, helper);
	xfree(helper, count * sizeof(*helper));
	return ret;
}

int cmd_build(int argc, const char **argv)
{
	if (argc >= 2 && is_help(argv[1]) && !build_available()) {
		print_help(&build_help);
		return 0;
	}
	return build_exec("build", argv);
}
