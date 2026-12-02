// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * image_name_valid() of util/image_list.c, which vets the name of a
 * program image in an allow line and in a config's image list, on every
 * name of up to LEN_MAX bytes: it accepts exactly 1 to 31 lowercase
 * letters, digits and hyphens that neither start nor end with a hyphen.
 */

#include <stdbool.h>

#include "proof.h"
#include "../../../util/malloc.c"
#include "../../../util/string.c"
#include "../../../util/hex.c"
#include "../../../util/json.c"
#include "../../../util/image_list.c"

#define LEN_MAX	(IMAGE_NAME_MAX + 1)

void harness(void)
{
	size_t len, i;
	bool valid;
	char *name;

	__CPROVER_assume(len <= LEN_MAX);
	name = any_bytes(len);
	valid = len >= 1 && len < IMAGE_NAME_MAX && name[0] != '-' &&
		name[len - 1] != '-';
	for (i = 0; i < len; i++)
		valid = valid && ((name[i] >= 'a' && name[i] <= 'z') ||
				  (name[i] >= '0' && name[i] <= '9') ||
				  name[i] == '-');
	__CPROVER_assert(image_name_valid(name, len) == valid,
			 "1 to 31 name bytes with no hyphen at either end");
}
