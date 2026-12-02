// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include <errno.h>
#include <string.h>

#include "hex.h"
#include "image_list.h"
#include "json.h"

enum {
	ENTRY_NAME,
	ENTRY_ROOT_HASH,
	ENTRY_FIELDS,
};

struct list_parse {
	struct image_list *list;
	struct json_field *entry;
	char name[IMAGE_NAME_MAX];
	char root_hash[65];
};

bool image_name_valid(const char *name, size_t len)
{
	size_t i;

	if (!len || len >= IMAGE_NAME_MAX || name[0] == '-' ||
	    name[len - 1] == '-')
		return false;
	for (i = 0; i < len; i++)
		if (!(name[i] >= 'a' && name[i] <= 'z') &&
		    !(name[i] >= '0' && name[i] <= '9') && name[i] != '-')
			return false;
	return true;
}

static int list_add(void *ctx)
{
	struct list_parse *parse = ctx;
	struct image_list *list = parse->list;
	struct image_list_entry *image;
	size_t i;

	if (!parse->entry[ENTRY_NAME].seen ||
	    !parse->entry[ENTRY_ROOT_HASH].seen ||
	    !image_name_valid(parse->name, strlen(parse->name)) ||
	    strlen(parse->root_hash) != 64 ||
	    !hex_is_lower(parse->root_hash, 64))
		return -EINVAL;
	if (list->n == IMAGE_PROGRAMS_MAX)
		return -E2BIG;
	image = &list->images[list->n];
	if (hex_decode(parse->root_hash, image->root_hash, 32))
		return -EINVAL;
	for (i = 0; i < list->n; i++)
		if (!strcmp(list->images[i].name, parse->name) ||
		    !memcmp(list->images[i].root_hash, image->root_hash, 32))
			return -EEXIST;
	if (strscpy(image->name, parse->name, sizeof(image->name)) < 0)
		return -EINVAL;
	list->n++;
	return 0;
}

int image_list_parse(const char *json, size_t len, struct image_list *list)
{
	char format[sizeof(IMAGE_LIST_FORMAT)] = {};
	struct list_parse parse = { .list = list };
	struct json_array images = { .on_elem = list_add, .ctx = &parse };
	struct json_field entry[ENTRY_FIELDS] = {
		[ENTRY_NAME] = {
			.key = "name", .type = JSON_T_STRING,
			.dst = parse.name, .dst_cap = sizeof(parse.name),
		},
		[ENTRY_ROOT_HASH] = {
			.key = "root_hash", .type = JSON_T_STRING,
			.dst = parse.root_hash,
			.dst_cap = sizeof(parse.root_hash),
		},
	};
	struct json_field fields[] = {
		{
			.key = "format", .type = JSON_T_STRING,
			.dst = format, .dst_cap = sizeof(format),
		},
		{
			.key = "images", .type = JSON_T_ARRAY, .dst = &images,
			.sub = entry, .n_sub = ARRAY_SIZE(entry),
		},
	};
	int ret;

	memset(list, 0, sizeof(*list));
	if (len > IMAGE_LIST_MAX_BYTES)
		return -E2BIG;
	parse.entry = entry;
	ret = json_parse(json, len, fields, ARRAY_SIZE(fields));
	if (ret == -ENOSPC)
		ret = -EINVAL;
	if (!ret && (!fields[0].seen || !fields[1].seen ||
		     strcmp(format, IMAGE_LIST_FORMAT)))
		ret = -EINVAL;
	if (ret)
		memset(list, 0, sizeof(*list));
	return ret;
}

static bool list_holds(const struct image_list *list,
		       const struct image_list_entry *image)
{
	size_t i;

	for (i = 0; i < list->n; i++)
		if (!strcmp(list->images[i].name, image->name))
			return !memcmp(list->images[i].root_hash,
				       image->root_hash, 32);
	return false;
}

bool image_list_equal(const struct image_list *a, const struct image_list *b)
{
	size_t i;

	if (a->n != b->n)
		return false;
	for (i = 0; i < a->n; i++)
		if (!list_holds(b, &a->images[i]))
			return false;
	return true;
}
