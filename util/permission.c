// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include <errno.h>
#include <string.h>

#include "permission.h"

static const struct {
	const char *name;
	__u64 bit;
} permission_names[] = {
	{ "device-mapper", PERMISSION_DEVICE_MAPPER },
};

static __u64 permission_bit(const char *name, size_t len)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(permission_names); i++)
		if (strlen(permission_names[i].name) == len &&
		    !memcmp(permission_names[i].name, name, len))
			return permission_names[i].bit;
	return 0;
}

int permissions_parse(const char *text, size_t len, __u64 *permissions)
{
	__u64 named = 0, bit;
	const char *word;
	size_t word_len;

	for_each_token(word, word_len, text, len, " \t") {
		bit = permission_bit(word, word_len);
		if (!bit || (named & bit))
			return -EINVAL;
		named |= bit;
	}
	if (!named)
		return -EINVAL;
	*permissions = named;
	return 0;
}
