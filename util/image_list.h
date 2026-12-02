/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The list of program images a config image carries in
 * etc/shirudo/images.json: which root hash goes by which name.
 */

#ifndef SHIRUDO_IMAGE_LIST_H
#define SHIRUDO_IMAGE_LIST_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>

#define IMAGE_LIST_FORMAT	"shirudo.images.v1"
#define IMAGE_LIST_MAX_BYTES	8192u
/* Program images a config can list, and the size a name fits with its NUL. */
#define IMAGE_PROGRAMS_MAX	16
#define IMAGE_NAME_MAX		32

struct image_list_entry {
	char name[IMAGE_NAME_MAX];
	__u8 root_hash[32];
};

struct image_list {
	struct image_list_entry images[IMAGE_PROGRAMS_MAX];
	size_t n;
};

/* Lowercase letters, digits and inner hyphens, shorter than IMAGE_NAME_MAX. */
bool image_name_valid(const char *name, size_t len);

/*
 * -EINVAL for a document that is malformed, of another format, or with an
 * image that lacks a valid name or a root hash of 64 lowercase digits,
 * -EEXIST for a name or a root hash listed twice, -E2BIG for more than
 * IMAGE_LIST_MAX_BYTES or IMAGE_PROGRAMS_MAX images.
 */
int image_list_parse(const char *json, size_t len, struct image_list *list);
/* Whether both lists give the same names the same roots, in any order. */
bool image_list_equal(const struct image_list *a, const struct image_list *b);

#endif /* SHIRUDO_IMAGE_LIST_H */
