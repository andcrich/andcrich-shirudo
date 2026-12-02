/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The names of the permissions a labelled program on a program image can
 * hold, as an allow line and the image tools spell them.
 */

#ifndef SHIRUDO_UTIL_PERMISSION_H
#define SHIRUDO_UTIL_PERMISSION_H

#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/permission.h>

/*
 * The permissions the len bytes at text name, as words separated by
 * spaces or tabs. -EINVAL for no word, an unknown one or one named twice.
 */
int permissions_parse(const char *text, size_t len, __u64 *permissions);

#endif /* SHIRUDO_UTIL_PERMISSION_H */
