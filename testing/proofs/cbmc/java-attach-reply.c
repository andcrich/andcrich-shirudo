// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * java_attach_reply_parse() of util/java_attach_wire.c on every answer
 * of LEN bytes, which a JVM's user writes: one that does not open with a
 * number is refused, the text of one that parses lies inside it, a load
 * succeeded only with no code and failed only with one, a status of 0 is
 * no refusal, and nothing past the answer is read.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/java_attach_wire.c"

static bool is_digit(char c)
{
	return c >= '0' && c <= '9';
}

static void reply(const char *s)
{
	struct java_attach_reply r;
	int ret;

	ret = java_attach_reply_parse(s, LEN, &r);
	__CPROVER_assert(ret == 0 || ret == -EPROTO, "parsed or refused");
	if (LEN == 0 || !(is_digit(s[0]) || s[0] == '-'))
		__CPROVER_assert(ret == -EPROTO, "no status, no answer");
	if (ret)
		return;
	__CPROVER_assert(r.text >= s && r.text_len <= LEN &&
			 (size_t)(r.text - s) <= LEN - r.text_len,
			 "the text inside the answer");
	__CPROVER_assert(r.outcome != JAVA_ATTACH_LOADED || !r.code,
			 "a load that succeeded has no code");
	__CPROVER_assert((r.outcome != JAVA_ATTACH_REFUSED &&
			  r.outcome != JAVA_ATTACH_AGENT_FAILED) || r.code,
			 "a failure has its code");
	if (s[0] == '0' && (LEN == 1 || s[1] == '\n'))
		__CPROVER_assert(r.outcome != JAVA_ATTACH_REFUSED, "a status of 0 is no refusal");
}

void harness(void)
{
	reply(any_bytes(LEN));
}
