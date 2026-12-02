// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * permissions_parse() of util/permission.c on every text of up to LEN_MAX
 * bytes: it accepts exactly the texts that are the one permission name
 * between blanks, gives its bit for them and leaves the mask alone for
 * every other text. LEN_MAX is the name and two more bytes, so no text
 * here holds two names.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/permission.c"

#define NAME	"device-mapper"
#define NAME_LEN	(sizeof(NAME) - 1)
#define LEN_MAX	(NAME_LEN + 2)
#define UNTOUCHED	0xa5a5a5a5a5a5a5a5ULL

static bool blank(char c)
{
	return c == ' ' || c == '\t';
}

void harness(void)
{
	__u64 permissions = UNTOUCHED;
	size_t len, lead, i;
	bool named = true;
	char *text;
	int ret;

	__CPROVER_assume(len <= LEN_MAX);
	text = any_bytes(len);
	for (lead = 0; lead < len && blank(text[lead]); lead++)
		;
	if (len - lead < NAME_LEN) {
		named = false;
	} else {
		for (i = 0; i < NAME_LEN; i++)
			named = named && text[lead + i] == NAME[i];
		for (i = lead + NAME_LEN; i < len; i++)
			named = named && blank(text[i]);
	}
	ret = permissions_parse(text, len, &permissions);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "accepted or refused");
	__CPROVER_assert((ret == 0) == named,
			 "exactly the one name between blanks is accepted");
	__CPROVER_assert(permissions ==
			 (ret ? UNTOUCHED : PERMISSION_DEVICE_MAPPER),
			 "the name's bit, or the mask as it was");
}
