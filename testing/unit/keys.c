// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cert_test.h"

#include <shirudo/string.h>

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

static char set_dir[PATH_MAX];

static void set_path(char path[PATH_MAX], const char *name)
{
	ASSERT_TRUE(strsprintf(path, PATH_MAX, "%s/%s", set_dir, name) > 0);
}

static void put(const char *name, const void *data, size_t len)
{
	char path[PATH_MAX];
	int fd;

	set_path(path, name);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write(fd, data, len), (ssize_t)len);
	ASSERT_EQ(close(fd), 0);
}

static void put_dir(const char *name)
{
	char path[PATH_MAX];

	set_path(path, name);
	ASSERT_EQ(mkdir(path, 0755), 0);
}

static void drop(const char *name)
{
	char path[PATH_MAX];

	set_path(path, name);
	if (unlink(path))
		rmdir(path);
}

/*
 * A keys directory: the certificate of primary, and under trusted/ the
 * certificate of member with the primary's vouch for it.
 */
static void make_set(const char *primary, const char *member)
{
	static const char prefix[] = KEYS_VOUCH_PREFIX;
	static __u8 payload[sizeof(prefix) + KEYS_DER_MAX];
	const char *tmp = getenv("TMPDIR");
	struct test_signer p, m;
	size_t vouch_len;
	__u8 *vouch;

	ASSERT_TRUE(strsprintf(set_dir, sizeof(set_dir),
			       "%s/shirudo-unit-keys-XXXXXX",
			       tmp && tmp[0] ? tmp : "/tmp") > 0);
	ASSERT_TRUE(mkdtemp(set_dir));
	ASSERT_TRUE(test_signer_new(&p, primary));
	ASSERT_TRUE(test_signer_new(&m, member));
	ASSERT_TRUE(sizeof(prefix) + m.der_len <= sizeof(payload));
	memcpy(payload, prefix, sizeof(prefix));
	memcpy(payload + sizeof(prefix), m.der, m.der_len);
	ASSERT_TRUE(test_sign(&p, payload, sizeof(prefix) + m.der_len, &vouch,
			      &vouch_len));
	put("cert.der", p.der, p.der_len);
	put_dir("trusted");
	put("trusted/member.der", m.der, m.der_len);
	put("trusted/member.vouch", vouch, vouch_len);
	OPENSSL_free(vouch);
	test_signer_free(&m);
	test_signer_free(&p);
}

static void drop_set(void)
{
	drop("trusted/member.vouch");
	drop("trusted/member.der");
	drop("trusted");
	drop("cert.der");
	rmdir(set_dir);
}

/* What a host keys directory of these two loads as: its members, or -errno. */
static int host_set_of(const char *primary, const char *member)
{
	int ret;

	make_set(primary, member);
	ret = keys_load(set_dir, NULL, true, &set);
	drop_set();
	return ret ? ret : (int)set.n;
}

/* The same for a config image, whose keys/ is that directory. */
static int image_set_of(const char *primary, const char *member)
{
	char cert[PATH_MAX];
	int fd, ret;

	make_set(primary, member);
	set_path(cert, "cert.der");
	fd = open(set_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ASSERT_TRUE(fd >= 0);
	ret = keys_load_image_at(cert, fd, true, &set);
	close(fd);
	drop_set();
	return ret ? ret : (int)set.n;
}

static void a_host_set_takes_mldsa87_alone(void)
{
	EXPECT_EQ(host_set_of("ML-DSA-87", "ML-DSA-87"), 2);
	EXPECT_EQ(host_set_of("ML-DSA-87", "ML-DSA-65"), -EKEYREJECTED);
	EXPECT_EQ(host_set_of("ML-DSA-87", "RSA"), -EKEYREJECTED);
	EXPECT_EQ(host_set_of("RSA", "ML-DSA-87"), -EKEYREJECTED);
}

static void an_image_set_takes_mldsa87_alone(void)
{
	EXPECT_EQ(image_set_of("ML-DSA-87", "ML-DSA-87"), 2);
	EXPECT_EQ(image_set_of("ML-DSA-87", "ML-DSA-65"), -EKEYREJECTED);
	EXPECT_EQ(image_set_of("ML-DSA-87", "RSA"), -EKEYREJECTED);
	EXPECT_EQ(image_set_of("ML-DSA-65", "ML-DSA-87"), -EKEYREJECTED);
}

/* A revoked certificate is only named, so it may hold the key it was made with. */
static void a_revoked_certificate_keeps_any_key(void)
{
	struct test_signer rsa;

	make_set("ML-DSA-87", "ML-DSA-87");
	ASSERT_TRUE(test_signer_new(&rsa, "RSA"));
	put_dir("revoked");
	put("revoked/retired.der", rsa.der, rsa.der_len);
	test_signer_free(&rsa);
	EXPECT_EQ(keys_load(set_dir, NULL, true, &set), 0);
	EXPECT_EQ(set.n, 2);
	EXPECT_EQ(set.n_revoked, 1);
	drop("revoked/retired.der");
	drop("revoked");
	drop_set();
}

static const struct unit_case cases[] = {
	UNIT_CASE(member_is_found_by_fingerprint),
	UNIT_CASE(member_past_the_count_is_none),
	UNIT_CASE(only_an_mldsa87_certificate_is_taken),
	UNIT_CASE(a_host_set_takes_mldsa87_alone),
	UNIT_CASE(an_image_set_takes_mldsa87_alone),
	UNIT_CASE(a_revoked_certificate_keeps_any_key),
	{}
};

UNIT_SUITE(keys, cases);
