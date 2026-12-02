// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "image_list.h"
#include "unit.h"

#define ROOT_A "41d7c9a05e3b8f12c6a4097de1b25f83a07c6e9d54f1b2380ac7e65d9013bf4e"
#define ROOT_B "8c1f0b6e2a94d7735be0c41a9f62d3078e5ab94c1d20f6a7b3c85e11490dfa26"
#define ROOT_A_UPPER \
	"41D7C9A05E3B8F12C6A4097DE1B25F83A07C6E9D54F1B2380AC7E65D9013BF4E"
#define HEAD "{\"format\":\"shirudo.images.v1\",\"images\":["
#define IMAGE(name, root) "{\"name\":\"" name "\",\"root_hash\":\"" root "\"}"

static int parse(const char *json, struct image_list *list)
{
	return image_list_parse(json, strlen(json), list);
}

static void images_keep_their_order_names_and_roots(void)
{
	static const __u8 root_b[4] = { 0x8c, 0x1f, 0x0b, 0x6e };
	struct image_list list;

	ASSERT_EQ(parse(HEAD IMAGE("storage", ROOT_A) ","
			IMAGE("node-agent-2", ROOT_B) "]}", &list), 0);
	ASSERT_EQ(list.n, 2);
	EXPECT_STREQ(list.images[0].name, "storage");
	EXPECT_EQ(list.images[0].root_hash[0], 0x41);
	EXPECT_EQ(list.images[0].root_hash[31], 0x4e);
	EXPECT_STREQ(list.images[1].name, "node-agent-2");
	EXPECT_MEMEQ(list.images[1].root_hash, root_b, sizeof(root_b));
}

static void an_empty_list_is_valid(void)
{
	struct image_list list;

	ASSERT_EQ(parse(HEAD "]}", &list), 0);
	EXPECT_EQ(list.n, 0);
}

static void the_format_may_follow_the_images(void)
{
	struct image_list list;

	ASSERT_EQ(parse("{\"images\":[" IMAGE("storage", ROOT_A) "],"
			"\"format\":\"shirudo.images.v1\"}", &list), 0);
	EXPECT_EQ(list.n, 1);
}

static void another_or_no_format_is_refused(void)
{
	struct image_list list;

	EXPECT_EQ(parse("{\"format\":\"shirudo.images.v2\",\"images\":[]}",
			&list), -EINVAL);
	EXPECT_EQ(parse("{\"format\":\"shirudo.images.v10\",\"images\":[]}",
			&list), -EINVAL);
	EXPECT_EQ(parse("{\"images\":[]}", &list), -EINVAL);
	EXPECT_EQ(parse("{\"format\":\"shirudo.images.v1\"}", &list), -EINVAL);
	EXPECT_EQ(parse("[]", &list), -EINVAL);
	EXPECT_EQ(parse("", &list), -EINVAL);
}

static void an_image_needs_a_valid_name_and_root(void)
{
	struct image_list list;

	EXPECT_EQ(parse(HEAD "{\"name\":\"storage\"}]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD "{\"root_hash\":\"" ROOT_A "\"}]}", &list),
		  -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("Storage", ROOT_A) "]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("", ROOT_A) "]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("a/b", ROOT_A) "]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("0123456789012345678901234567890a", ROOT_A)
			"]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("storage", "41d7") "]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("storage", ROOT_A "00") "]}", &list),
		  -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("storage", ROOT_A_UPPER) "]}", &list),
		  -EINVAL);
	EXPECT_EQ(parse(HEAD "\"storage\"]}", &list), -EINVAL);
	EXPECT_EQ(list.n, 0);
}

static void a_name_or_root_listed_twice_is_refused(void)
{
	struct image_list list;

	EXPECT_EQ(parse(HEAD IMAGE("storage", ROOT_A) ","
			IMAGE("storage", ROOT_B) "]}", &list), -EEXIST);
	EXPECT_EQ(parse(HEAD IMAGE("storage", ROOT_A) ","
			IMAGE("other", ROOT_A) "]}", &list), -EEXIST);
	EXPECT_EQ(list.n, 0);
}

static void the_list_and_its_size_are_bounded(void)
{
	static char json[IMAGE_LIST_MAX_BYTES + 2];
	struct image_list list;
	size_t len, i;
	int n;

	len = strlen(HEAD);
	memcpy(json, HEAD, len);
	for (i = 0; i <= IMAGE_PROGRAMS_MAX; i++) {
		n = snprintf(json + len, sizeof(json) - len,
			     "%s{\"name\":\"image-%zu\",\"root_hash\":\"%062d%02zx\"}",
			     i ? "," : "", i, 0, i);
		ASSERT_TRUE(n > 0 && (size_t)n < sizeof(json) - len);
		len += n;
		if (i == IMAGE_PROGRAMS_MAX - 1) {
			memcpy(json + len, "]}", 3);
			ASSERT_EQ(parse(json, &list), 0);
			EXPECT_EQ(list.n, IMAGE_PROGRAMS_MAX);
		}
	}
	memcpy(json + len, "]}", 3);
	EXPECT_EQ(parse(json, &list), -E2BIG);
	memset(json, ' ', sizeof(json) - 1);
	json[sizeof(json) - 1] = 0;
	EXPECT_EQ(parse(json, &list), -E2BIG);
}

static void lists_are_equal_in_any_order(void)
{
	struct image_list a, b, c, d;

	ASSERT_EQ(parse(HEAD IMAGE("storage", ROOT_A) ","
			IMAGE("other", ROOT_B) "]}", &a), 0);
	ASSERT_EQ(parse(HEAD IMAGE("other", ROOT_B) ","
			IMAGE("storage", ROOT_A) "]}", &b), 0);
	ASSERT_EQ(parse(HEAD IMAGE("storage", ROOT_B) ","
			IMAGE("other", ROOT_A) "]}", &c), 0);
	ASSERT_EQ(parse(HEAD IMAGE("storage", ROOT_A) "]}", &d), 0);
	EXPECT_TRUE(image_list_equal(&a, &a));
	EXPECT_TRUE(image_list_equal(&a, &b));
	EXPECT_FALSE(image_list_equal(&a, &c));
	EXPECT_FALSE(image_list_equal(&a, &d));
	EXPECT_FALSE(image_list_equal(&d, &a));
}

static const struct unit_case cases[] = {
	UNIT_CASE(images_keep_their_order_names_and_roots),
	UNIT_CASE(an_empty_list_is_valid),
	UNIT_CASE(the_format_may_follow_the_images),
	UNIT_CASE(another_or_no_format_is_refused),
	UNIT_CASE(an_image_needs_a_valid_name_and_root),
	UNIT_CASE(a_name_or_root_listed_twice_is_refused),
	UNIT_CASE(the_list_and_its_size_are_bounded),
	UNIT_CASE(lists_are_equal_in_any_order),
	{}
};

UNIT_SUITE(image_list, cases);
