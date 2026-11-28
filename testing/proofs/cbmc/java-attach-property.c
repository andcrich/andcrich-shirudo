// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * java_attach_property_parse() of util/java_attach_wire.c on every answer
 * of LEN bytes, which a JVM's user writes and a reader may have cut: a
 * value found lies inside the answer, follows the key and its '=' at the
 * start of a line and ends at a newline, so the start of a cut value is
 * never taken for it, an answer that does not open with a status of 0 has
 * no property, and nothing past the answer is read.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/java_attach_wire.c"

void harness(void)
{
	const char *s = any_bytes(LEN);
	const char *val;
	size_t len;
	int ret;

	ret = java_attach_property_parse(s, LEN, "k", &val, &len);
	__CPROVER_assert(ret == 0 || ret == -ENOENT || ret == -ENOTSUP || ret == -EPROTO,
			 "found, absent, refused or no answer");
	if (LEN == 0 || !((s[0] >= '0' && s[0] <= '9') || s[0] == '-'))
		__CPROVER_assert(ret == -EPROTO, "no status, no answer");
	if (ret)
		return;
	__CPROVER_assert(s[0] == '0' || s[0] == '-', "only a status of 0 has properties");
	__CPROVER_assert(val >= s + 4 && len < LEN && (size_t)(val - s) < LEN - len,
			 "the value and its newline inside the answer");
	__CPROVER_assert(val[len] == '\n', "the value ends its line");
	__CPROVER_assert(val[-1] == '=' && val[-2] == 'k' && val[-3] == '\n',
			 "the value follows the key at the start of a line");
}
