// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "cert_test.h"
#include "crypto.h"
#include "hex.h"
#include "unit.h"

static void sha256_matches_fips_180_vector(void)
{
	static const char want[] =
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
	char hex[2 * CRYPTO_SHA256_LEN + 1];
	__u8 d[CRYPTO_SHA256_LEN];

	ASSERT_EQ(sha256_buffer("abc", 3, d), 0);
	hex_encode(d, sizeof(d), hex);
	EXPECT_STREQ(hex, want);
}

static void sha256_buffer_zeroes_a_failed_digest(void)
{
	__u8 out[CRYPTO_SHA256_LEN], zero[CRYPTO_SHA256_LEN] = {};

	memset(out, 0xff, sizeof(out));
	EXPECT_NE(sha256_buffer(NULL, 3, out), 0);
	EXPECT_MEMEQ(out, zero, sizeof(out));
}

/* The existing corpus entry holds a certificate and its detached CMS. */
static void signers_need_a_complete_envelope(void)
{
	const char *path = "fuzz/corpus/cms/cert-and-signature";
	static __u8 data[32768];
	struct cert cert = {};
	size_t size, der_len, sig_len;
	__u8 *sig;
	FILE *f;

	f = fopen(path, "rb");
	if (!f)
		f = fopen("testing/fuzz/corpus/cms/cert-and-signature", "rb");
	ASSERT_TRUE(f);
	size = fread(data, 1, sizeof(data), f);
	fclose(f);
	ASSERT_TRUE(size > 2 && size < sizeof(data));
	der_len = data[0] | (size_t)data[1] << 8;
	ASSERT_TRUE(der_len < size - 2);
	ASSERT_EQ(cert_read_der(data + 2, der_len, &cert), 0);
	sig = data + 2 + der_len;
	sig_len = size - 2 - der_len;
	EXPECT_EQ(cms_check_signers(sig, sig_len), 0);
	EXPECT_EQ(cms_signed_by(sig, sig_len, &cert), 1);
	data[size] = 0;
	EXPECT_EQ(cms_check_signers(sig, sig_len + 1), -EBADMSG);
	EXPECT_EQ(cms_signed_by(sig, sig_len + 1, &cert), -EINVAL);
	cert_free(&cert);
}

static bool is_mldsa87(const char *algorithm)
{
	struct cert cert = {};
	struct test_signer s;
	bool is;

	ASSERT_TRUE(test_signer_new(&s, algorithm));
	ASSERT_EQ(cert_read_der(s.der, s.der_len, &cert), 0);
	is = cert_is_mldsa87(&cert);
	EXPECT_EQ(cert_der_is_mldsa87(s.der, s.der_len), is);
	cert_free(&cert);
	test_signer_free(&s);
	return is;
}

static void only_an_mldsa87_certificate_is_one(void)
{
	static const __u8 junk[] = "no certificate";
	struct cert none = {};

	EXPECT_TRUE(is_mldsa87("ML-DSA-87"));
	EXPECT_FALSE(is_mldsa87("ML-DSA-65"));
	EXPECT_FALSE(is_mldsa87("ML-DSA-44"));
	EXPECT_FALSE(is_mldsa87("RSA"));
	EXPECT_FALSE(is_mldsa87("EC"));
	EXPECT_FALSE(is_mldsa87("ED25519"));
	EXPECT_FALSE(cert_is_mldsa87(NULL));
	EXPECT_FALSE(cert_is_mldsa87(&none));
	EXPECT_FALSE(cert_der_is_mldsa87(junk, sizeof(junk)));
}

#define SIGNED	"signed for a target"

/* What verify_detached() says of SIGNED under a signature over payload. */
static int verified_under(const char *algorithm, const char *payload)
{
	struct cert cert = {};
	struct test_signer s;
	size_t sig_len;
	__u8 *sig;
	int ret;

	ASSERT_TRUE(test_signer_new(&s, algorithm));
	ASSERT_TRUE(test_sign(&s, payload, strlen(payload), &sig, &sig_len));
	ASSERT_EQ(cert_read_der(s.der, s.der_len, &cert), 0);
	ret = verify_detached((const __u8 *)SIGNED, strlen(SIGNED), sig,
			      sig_len, &cert);
	cert_free(&cert);
	OPENSSL_free(sig);
	test_signer_free(&s);
	return ret;
}

static void a_signature_verifies_under_mldsa87_alone(void)
{
	EXPECT_EQ(verified_under("ML-DSA-87", SIGNED), 0);
	EXPECT_EQ(verified_under("ML-DSA-87", "signed for another"), -EINVAL);
	EXPECT_EQ(verified_under("ML-DSA-65", SIGNED), -EKEYREJECTED);
	EXPECT_EQ(verified_under("ML-DSA-44", SIGNED), -EKEYREJECTED);
	EXPECT_EQ(verified_under("RSA", SIGNED), -EKEYREJECTED);
	EXPECT_EQ(verified_under("EC", SIGNED), -EKEYREJECTED);
	EXPECT_EQ(verified_under("ED25519", SIGNED), -EKEYREJECTED);
}

static const struct unit_case cases[] = {
	UNIT_CASE(signers_need_a_complete_envelope),
	UNIT_CASE(sha256_matches_fips_180_vector),
	UNIT_CASE(sha256_buffer_zeroes_a_failed_digest),
	UNIT_CASE(only_an_mldsa87_certificate_is_one),
	UNIT_CASE(a_signature_verifies_under_mldsa87_alone),
	{}
};

UNIT_SUITE(crypto_openssl, cases);
