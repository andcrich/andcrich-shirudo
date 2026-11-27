// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include "cert_test.h"
#include "keys.h"
#include "unit.h"

static struct trusted_set set;

static void member_is_found_by_fingerprint(void)
{
	__u8 absent[32];

	memset(&set, 0, sizeof(set));
	set.n = 2;
	memset(set.certs[0].fingerprint, 0x11, 32);
	memset(set.certs[1].fingerprint, 0x22, 32);
	memset(absent, 0x33, sizeof(absent));

	EXPECT_TRUE(keys_member(&set, set.certs[1].fingerprint) ==
		    &set.certs[1]);
	EXPECT_TRUE(!keys_member(&set, absent));
}

/* Entries past n are a stale tail, not members. */
static void member_past_the_count_is_none(void)
{
	__u8 stale[32];

	memset(&set, 0, sizeof(set));
	set.n = 1;
	memset(set.certs[1].fingerprint, 0x22, 32);
	memset(stale, 0x22, sizeof(stale));

	EXPECT_TRUE(!keys_member(&set, stale));
}

static int required_of(const char *algorithm)
{
	struct test_signer s;
	int ret;

	ASSERT_TRUE(test_signer_new(&s, algorithm));
	ret = keys_require_mldsa87(s.der, s.der_len, algorithm);
	test_signer_free(&s);
	return ret;
}

static void only_an_mldsa87_certificate_is_taken(void)
{
	static const __u8 junk[] = "no certificate";
	int ret;

	EXPECT_EQ(required_of("ML-DSA-87"), 0);
	EXPECT_EQ(required_of("ML-DSA-65"), -EKEYREJECTED);
	EXPECT_EQ(required_of("RSA"), -EKEYREJECTED);
	ret = keys_require_mldsa87(junk, sizeof(junk), "junk");
	EXPECT_TRUE(ret && ret != -EKEYREJECTED);
}

static const struct unit_case cases[] = {
	UNIT_CASE(member_is_found_by_fingerprint),
	UNIT_CASE(member_past_the_count_is_none),
	UNIT_CASE(only_an_mldsa87_certificate_is_taken),
	{}
};

UNIT_SUITE(keys, cases);
