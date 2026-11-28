// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The lines of /proc/<pid>/status and /proc/<pid>/maps as
 * util/java_attach_wire.c reads them, on every line of LEN bytes, which
 * the process's user shapes: a status line is taken or refused, one that
 * is no Uid, Gid, Tgid, NSpid or SigCgt line marks nothing seen, no line this
 * short is a JVM's mapping, and nothing past the line is read.
 * java_proc_status_parse() walks the lines with for_each_token(), which
 * string-tokens proves.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/java_attach_wire.c"

void harness(void)
{
	const char *line = any_bytes(LEN);
	struct java_proc_status st = {};
	__u32 seen = 0;
	int ret;

	ret = status_line(line, LEN, &st, &seen);
	__CPROVER_assert(ret == 0 || ret == -EPROTO, "taken or refused");
	if (LEN < 4 || (line[0] != 'U' && line[0] != 'G' && line[0] != 'T' && line[0] != 'N' &&
			line[0] != 'S'))
		__CPROVER_assert(!ret && !seen, "another line marks nothing");
	__CPROVER_assert(!java_maps_line_is_libjvm(line, LEN),
			 "a line too short for five fields and a path is no JVM's");
}
