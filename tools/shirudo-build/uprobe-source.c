// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The file the builder reads for the binary a uprobe section names:
 * --uprobe-file <path>=<file>, else <path> inside --sysroot, else <path>.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/openat2.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "log.h"
#include "malloc.h"
#include "uprobe-source.h"

void uprobe_source_init(struct uprobe_source *src)
{
	memset(src, 0, sizeof(*src));
	src->sysroot_fd = -1;
}

void uprobe_source_free(struct uprobe_source *src)
{
	__u32 i;

	for (i = 0; i < src->nr_files; i++)
		xstrfree(src->files[i].file);
	xstrfree(src->sysroot);
	if (src->sysroot_fd >= 0)
		close(src->sysroot_fd);
	uprobe_source_init(src);
}

static bool uprobe_file_matches(const struct uprobe_file *f,
				const char *target, size_t target_len)
{
	return f->target_len == target_len &&
	       !memcmp(f->target, target, target_len);
}

int uprobe_source_add_file(struct uprobe_source *src, const char *value)
{
	struct uprobe_file *f = &src->files[src->nr_files];
	const char *eq = strchr(value, '=');
	char file[PATH_MAX];
	struct stat st;
	__u32 i;

	if (src->nr_files == UPROBE_FILES_MAX || !eq || value[0] != '/' ||
	    !eq[1] || (size_t)(eq - value) >= UPATCH_UPROBE_PATH_MAX)
		return 1;
	for (i = 0; i < src->nr_files; i++)
		if (uprobe_file_matches(&src->files[i], value,
					(size_t)(eq - value)))
			return 1;
	if (!realpath(eq + 1, file))
		return -errno;
	if (stat(file, &st))
		return -errno;
	if (!S_ISREG(st.st_mode))
		return -EINVAL;
	f->file = xstrdup(file);
	if (!f->file)
		return -ENOMEM;
	f->target = value;
	f->target_len = (size_t)(eq - value);
	f->used = false;
	src->nr_files++;
	return 0;
}

int uprobe_source_set_sysroot(struct uprobe_source *src, const char *dir)
{
	char path[PATH_MAX];
	int fd;

	if (!realpath(dir, path))
		return -errno;
	fd = open(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	src->sysroot = xstrdup(path);
	if (!src->sysroot) {
		close(fd);
		return -ENOMEM;
	}
	src->sysroot_fd = fd;
	return 0;
}

/*
 * A link inside the sysroot resolves as it would on the target, so an
 * absolute one does not lead back into the build host's root.
 */
static int open_in_sysroot(int rootfd, const char *target)
{
	struct open_how how = {
		.flags = O_RDONLY | O_CLOEXEC,
		.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
	};
	struct stat st;
	long fd;

	fd = syscall(SYS_openat2, rootfd, target, &how, sizeof(how));
	if (fd < 0)
		return -errno;
	if (fstat((int)fd, &st) || !S_ISREG(st.st_mode)) {
		close((int)fd);
		return -EINVAL;
	}
	return (int)fd;
}

static int read_from_sysroot(const struct uprobe_source *src,
			     const char *target, struct uprobe_read *rd)
{
	int fd;

	if (strsprintf(rd->shown, sizeof(rd->shown), "%s%s", src->sysroot,
		       target) < 0)
		return -ENAMETOOLONG;
	fd = open_in_sysroot(src->sysroot_fd, target);
	if (fd < 0)
		return fd;
	rd->fd = fd;
	/* libbpf's symbol lookup opens a path, so it gets the descriptor's. */
	if (strsprintf(rd->path, sizeof(rd->path), "/proc/self/fd/%d",
		       fd) < 0) {
		uprobe_read_close(rd);
		return -ENAMETOOLONG;
	}
	return 0;
}

int uprobe_source_open(struct uprobe_source *src, const char *target,
		       struct uprobe_read *rd)
{
	size_t target_len = strlen(target);
	__u32 i;
	int ret;

	rd->fd = -1;
	rd->path[0] = '\0';
	rd->shown[0] = '\0';
	for (i = 0; src && i < src->nr_files; i++) {
		struct uprobe_file *f = &src->files[i];

		if (!uprobe_file_matches(f, target, target_len))
			continue;
		f->used = true;
		if (strscpy(rd->path, f->file, sizeof(rd->path)) < 0 ||
		    strscpy(rd->shown, f->file, sizeof(rd->shown)) < 0)
			return -ENAMETOOLONG;
		pr_info("uprobe target %s: reading %s", target, rd->shown);
		return 0;
	}
	if (src && src->sysroot_fd >= 0) {
		ret = read_from_sysroot(src, target, rd);
		if (ret)
			return ret;
		pr_info("uprobe target %s: reading %s", target, rd->shown);
		return 0;
	}
	if (strscpy(rd->path, target, sizeof(rd->path)) < 0 ||
	    strscpy(rd->shown, target, sizeof(rd->shown)) < 0)
		return -ENAMETOOLONG;
	return 0;
}

int uprobe_source_check_used(const struct uprobe_source *src,
			     const char *cmd)
{
	int ret = 0;
	__u32 i;

	for (i = 0; i < src->nr_files; i++) {
		const struct uprobe_file *f = &src->files[i];

		if (f->used)
			continue;
		pr_err("%s: --uprobe-file %.*s names no binary a uprobe section probes",
		       cmd, (int)f->target_len, f->target);
		ret = -ENOENT;
	}
	return ret;
}
