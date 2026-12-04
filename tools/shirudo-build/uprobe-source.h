/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The file the builder reads for the binary a uprobe section names.
 */

#ifndef SHIRUDO_BUILD_UPROBE_SOURCE_H
#define SHIRUDO_BUILD_UPROBE_SOURCE_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <unistd.h>

#include <shirudo/misc.h>

#define UPROBE_FILES_MAX	64

/* --uprobe-file <path>=<file>: read file for the target path. */
struct uprobe_file {
	const char	*target;
	size_t		target_len;
	char		*file;
	bool		used;
};

/*
 * --sysroot and --uprobe-file of one build; a file wins over the sysroot.
 * With one_upatch, the packager refuses a file no section of the upatch
 * reads before it writes the upatch.
 */
struct uprobe_source {
	int			sysroot_fd;
	char			*sysroot;
	struct uprobe_file	files[UPROBE_FILES_MAX];
	__u32			nr_files;
	bool			one_upatch;
};

/* The file to read for one target, and the name messages give it. */
struct uprobe_read {
	int	fd;
	char	path[PATH_MAX];
	char	shown[PATH_MAX];
};

void uprobe_source_init(struct uprobe_source *src);
void uprobe_source_free(struct uprobe_source *src);

/*
 * One --uprobe-file value: 1 when it is a usage error, -errno when the
 * file is no regular file.
 */
int uprobe_source_add_file(struct uprobe_source *src, const char *value);

/* --sysroot: 0 or -errno when dir is no directory. */
int uprobe_source_set_sysroot(struct uprobe_source *src, const char *dir);

/*
 * The file to read for the absolute target path: a --uprobe-file for it,
 * else target resolved inside the sysroot, else target itself. A NULL
 * src reads target. 0 or -errno; close rd with uprobe_read_close().
 */
int uprobe_source_open(struct uprobe_source *src, const char *target,
		       struct uprobe_read *rd);

static inline void uprobe_read_close(struct uprobe_read *rd)
{
	if (rd->fd >= 0)
		close(rd->fd);
	rd->fd = -1;
}

/* 0 when every --uprobe-file matched a target, else -ENOENT. */
int uprobe_source_check_used(const struct uprobe_source *src,
			     const char *cmd);

#endif /* SHIRUDO_BUILD_UPROBE_SOURCE_H */
