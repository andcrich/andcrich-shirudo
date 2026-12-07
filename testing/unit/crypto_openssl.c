// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/pem.h>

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
	cert_free(&cert);
	test_signer_free(&s);
	return is;
}

static void only_an_mldsa87_certificate_is_one(void)
{
	struct cert none = {};

	EXPECT_TRUE(is_mldsa87("ML-DSA-87"));
	EXPECT_FALSE(is_mldsa87("ML-DSA-65"));
	EXPECT_FALSE(is_mldsa87("ML-DSA-44"));
	EXPECT_FALSE(is_mldsa87("RSA"));
	EXPECT_FALSE(is_mldsa87("EC"));
	EXPECT_FALSE(is_mldsa87("ED25519"));
	EXPECT_FALSE(cert_is_mldsa87(NULL));
	EXPECT_FALSE(cert_is_mldsa87(&none));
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

#define ISSUERS	"issuers.pem"

/* Verify leaf against a bundle that contains only issuer. */
static int chain_verdict(const struct test_signer *leaf,
			 const struct test_signer *issuer)
{
	struct unit_tmpdir tmpdir;
	const char *reason = NULL;
	struct cert cert = {};
	BIO *bundle;
	int ret;

	unit_tmpdir_enter(&tmpdir, "shirudo-unit-chain");
	bundle = BIO_new_file(ISSUERS, "w");
	ASSERT_TRUE(bundle);
	ASSERT_EQ(PEM_write_bio_X509(bundle, issuer->x509), 1);
	ASSERT_EQ(BIO_free(bundle), 1);
	ASSERT_EQ(cert_read_der(leaf->der, leaf->der_len, &cert), 0);
	ret = cert_verify_chain(&cert, ISSUERS, &reason);
	EXPECT_TRUE(ret ? reason && *reason : reason && !*reason);
	cert_free(&cert);
	EXPECT_EQ(unlink(ISSUERS), 0);
	unit_tmpdir_leave(&tmpdir);
	return ret;
}

static void a_certificate_chains_to_its_issuer_alone(void)
{
	struct test_signer issuer, other, ec_leaf, rsa_leaf;

	ASSERT_TRUE(test_signer_issue(&issuer, "RSA", NULL, EVP_sha256(),
				      true));
	ASSERT_TRUE(test_signer_issue(&other, "RSA", NULL, EVP_sha256(),
				      true));
	ASSERT_TRUE(test_signer_issue(&ec_leaf, "EC", &issuer, EVP_sha256(),
				      false));
	ASSERT_TRUE(test_signer_issue(&rsa_leaf, "RSA", &issuer, EVP_sha256(),
				      false));
	EXPECT_EQ(chain_verdict(&ec_leaf, &issuer), 0);
	EXPECT_EQ(chain_verdict(&rsa_leaf, &issuer), 0);
	EXPECT_EQ(chain_verdict(&ec_leaf, &other), -EKEYREJECTED);
	test_signer_free(&rsa_leaf);
	test_signer_free(&ec_leaf);
	test_signer_free(&other);
	test_signer_free(&issuer);
}

static void a_chain_under_an_rsa_1024_issuer_is_refused(void)
{
	struct test_signer issuer, leaf;

	ASSERT_TRUE(test_signer_issue(&issuer, "RSA-1024", NULL, EVP_sha256(),
				      true));
	ASSERT_TRUE(test_signer_issue(&leaf, "EC", &issuer, EVP_sha256(),
				      false));
	EXPECT_EQ(chain_verdict(&leaf, &issuer), -EKEYREJECTED);
	test_signer_free(&leaf);
	test_signer_free(&issuer);
}

/*
 * Verify a certificate that its issuer signed with md. The case is
 * skipped if libcrypto does not sign with md.
 */
static int verdict_signed_with(const EVP_MD *md)
{
	struct test_signer issuer, leaf;
	int ret;

	ASSERT_TRUE(test_signer_issue(&issuer, "RSA", NULL, EVP_sha256(),
				      true));
	if (!test_signer_issue(&leaf, "EC", &issuer, md, false))
		unit_skip("libcrypto does not sign with this digest");
	ret = chain_verdict(&leaf, &issuer);
	test_signer_free(&leaf);
	test_signer_free(&issuer);
	return ret;
}

static void a_chain_signed_with_sha1_or_md5_is_refused(void)
{
	EXPECT_EQ(verdict_signed_with(EVP_sha1()), -EKEYREJECTED);
	EXPECT_EQ(verdict_signed_with(EVP_md5()), -EKEYREJECTED);
}

/* The self-signature of a trust anchor is not checked. */
static void an_issuer_self_signed_with_sha1_is_trusted(void)
{
	struct test_signer issuer, leaf;

	if (!test_signer_issue(&issuer, "RSA", NULL, EVP_sha1(), true))
		unit_skip("libcrypto does not sign with SHA-1");
	ASSERT_TRUE(test_signer_issue(&leaf, "EC", &issuer, EVP_sha256(),
				      false));
	EXPECT_EQ(chain_verdict(&leaf, &issuer), 0);
	test_signer_free(&leaf);
	test_signer_free(&issuer);
}

/* An ECDSA signature by key over digest, as r and s of 48 bytes. */
static void p384_sign(EVP_PKEY *key, const __u8 digest[CRYPTO_SHA256_LEN],
		      __u8 r[CRYPTO_P384_LEN], __u8 s[CRYPTO_P384_LEN])
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
	size_t der_len = 128;
	const __u8 *p;
	ECDSA_SIG *sig;
	__u8 der[128];

	ASSERT_TRUE(ctx);
	ASSERT_TRUE(EVP_PKEY_sign_init(ctx) == 1);
	ASSERT_TRUE(EVP_PKEY_sign(ctx, der, &der_len, digest,
				  CRYPTO_SHA256_LEN) == 1);
	p = der;
	sig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
	ASSERT_TRUE(sig);
	ASSERT_EQ(BN_bn2binpad(ECDSA_SIG_get0_r(sig), r, CRYPTO_P384_LEN),
		  CRYPTO_P384_LEN);
	ASSERT_EQ(BN_bn2binpad(ECDSA_SIG_get0_s(sig), s, CRYPTO_P384_LEN),
		  CRYPTO_P384_LEN);
	ECDSA_SIG_free(sig);
	EVP_PKEY_CTX_free(ctx);
}

static void p384_point(EVP_PKEY *key, __u8 x[CRYPTO_P384_LEN],
		       __u8 y[CRYPTO_P384_LEN])
{
	BIGNUM *bx = NULL, *by = NULL;

	ASSERT_EQ(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &bx), 1);
	ASSERT_EQ(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &by), 1);
	ASSERT_EQ(BN_bn2binpad(bx, x, CRYPTO_P384_LEN), CRYPTO_P384_LEN);
	ASSERT_EQ(BN_bn2binpad(by, y, CRYPTO_P384_LEN), CRYPTO_P384_LEN);
	BN_free(bx);
	BN_free(by);
}

static void ecdsa_p384_verifies_its_digest_under_its_key_alone(void)
{
	EVP_PKEY *key = EVP_EC_gen("P-384"), *other = EVP_EC_gen("P-384");
	__u8 x[CRYPTO_P384_LEN], y[CRYPTO_P384_LEN];
	__u8 ox[CRYPTO_P384_LEN], oy[CRYPTO_P384_LEN];
	__u8 r[CRYPTO_P384_LEN], s[CRYPTO_P384_LEN];
	__u8 digest[CRYPTO_SHA256_LEN];

	ASSERT_TRUE(key && other);
	p384_point(key, x, y);
	p384_point(other, ox, oy);
	memset(digest, 0x5a, sizeof(digest));
	p384_sign(key, digest, r, s);

	EXPECT_EQ(ecdsa_p384_verify(x, y, digest, r, s), 0);
	EXPECT_EQ(ecdsa_p384_verify(ox, oy, digest, r, s), -EKEYREJECTED);
	digest[31] ^= 1;
	EXPECT_EQ(ecdsa_p384_verify(x, y, digest, r, s), -EKEYREJECTED);
	digest[31] ^= 1;
	r[0] ^= 1;
	EXPECT_EQ(ecdsa_p384_verify(x, y, digest, r, s), -EKEYREJECTED);
	r[0] ^= 1;
	x[CRYPTO_P384_LEN - 1] ^= 1;
	EXPECT_EQ(ecdsa_p384_verify(x, y, digest, r, s), -EINVAL);
	EVP_PKEY_free(other);
	EVP_PKEY_free(key);
}

static void sha384_matches_fips_180_vector(void)
{
	static const __u8 want[CRYPTO_SHA384_LEN] = {
		0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b,
		0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
		0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63,
		0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
		0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23,
		0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
	};
	__u8 d[CRYPTO_SHA384_LEN];

	ASSERT_EQ(sha384_buffer("abc", 3, d), 0);
	EXPECT_MEMEQ(d, want, sizeof(want));
}

/* RFC 4231, test case 1. */
static void hmac_sha384_matches_rfc_4231(void)
{
	static const __u8 want[CRYPTO_SHA384_LEN] = {
		0xaf, 0xd0, 0x39, 0x44, 0xd8, 0x48, 0x95, 0x62,
		0x6b, 0x08, 0x25, 0xf4, 0xab, 0x46, 0x90, 0x7f,
		0x15, 0xf9, 0xda, 0xdb, 0xe4, 0x10, 0x1e, 0xc6,
		0x82, 0xaa, 0x03, 0x4c, 0x7c, 0xeb, 0xc5, 0x9c,
		0xfa, 0xea, 0x9e, 0xa9, 0x07, 0x6e, 0xde, 0x7f,
		0x4a, 0xf1, 0x52, 0xe8, 0xb2, 0xfa, 0x9c, 0xb6,
	};
	__u8 key[20], mac[CRYPTO_SHA384_LEN];

	memset(key, 0x0b, sizeof(key));
	ASSERT_EQ(hmac_sha384(key, sizeof(key), "Hi There", 8, mac), 0);
	EXPECT_MEMEQ(mac, want, sizeof(want));
}

/* As Python's cryptography encrypts it, with the zero IV. */
static void aes256_cfb_encrypts_with_a_zero_iv(void)
{
	static const char plain[] = "shirudo credential, 34 bytes long!";
	static const char want[] =
		"81f869c45f2df0f0ca81ff0eb84003e9fc12de7c11f94e0068f81027ad0826b07d83";
	__u8 key[32], out[sizeof(plain) - 1];
	char hex[2 * sizeof(out) + 1];
	size_t i;

	for (i = 0; i < sizeof(key); i++)
		key[i] = (__u8)i;
	ASSERT_EQ(aes256_cfb_encrypt(key, (const __u8 *)plain, sizeof(out),
				     out), 0);
	hex_encode(out, sizeof(out), hex);
	EXPECT_STREQ(hex, want);
}

static void ecdh_p384_agrees_with_the_peer_alone(void)
{
	__u8 x[CRYPTO_P384_LEN], y[CRYPTO_P384_LEN], z[CRYPTO_P384_LEN];
	__u8 ex[CRYPTO_P384_LEN], ey[CRYPTO_P384_LEN], zero[CRYPTO_P384_LEN] = {};
	__u8 peer_z[CRYPTO_P384_LEN];
	EVP_PKEY *key = EVP_EC_gen("P-384"), *eph = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	size_t len = sizeof(peer_z);
	OSSL_PARAM params[3];
	__u8 point[1 + 2 * CRYPTO_P384_LEN];

	ASSERT_TRUE(key);
	p384_point(key, x, y);
	ASSERT_EQ(ecdh_p384_ephemeral(x, y, ex, ey, z), 0);

	point[0] = 0x04;
	memcpy(point + 1, ex, sizeof(ex));
	memcpy(point + 1 + sizeof(ex), ey, sizeof(ey));
	params[0] = OSSL_PARAM_construct_utf8_string("group", (char *)"P-384",
						     0);
	params[1] = OSSL_PARAM_construct_octet_string("pub", point,
						      sizeof(point));
	params[2] = OSSL_PARAM_construct_end();
	ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	ASSERT_TRUE(ctx && EVP_PKEY_fromdata_init(ctx) == 1 &&
		    EVP_PKEY_fromdata(ctx, &eph, EVP_PKEY_PUBLIC_KEY,
				      params) == 1);
	EVP_PKEY_CTX_free(ctx);
	ctx = EVP_PKEY_CTX_new(key, NULL);
	ASSERT_TRUE(ctx && EVP_PKEY_derive_init(ctx) == 1 &&
		    EVP_PKEY_derive_set_peer(ctx, eph) == 1 &&
		    EVP_PKEY_derive(ctx, peer_z, &len) == 1 &&
		    len == sizeof(peer_z));
	EXPECT_MEMEQ(z, peer_z, sizeof(z));

	x[CRYPTO_P384_LEN - 1] ^= 1;
	EXPECT_EQ(ecdh_p384_ephemeral(x, y, ex, ey, z), -EINVAL);
	EXPECT_MEMEQ(z, zero, sizeof(z));
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(eph);
	EVP_PKEY_free(key);
}

static void cert_pubkey_takes_an_rsa_or_a_p384_key(void)
{
	struct test_signer ec, rsa;
	struct cert cert = {};
	struct cert_pubkey pub;
	__u8 x[CRYPTO_P384_LEN], y[CRYPTO_P384_LEN];

	ASSERT_TRUE(test_signer_new(&ec, "EC"));
	ASSERT_TRUE(test_signer_new(&rsa, "RSA"));
	p384_point(ec.key, x, y);
	ASSERT_EQ(cert_read_der(ec.der, ec.der_len, &cert), 0);
	EXPECT_EQ(cert_pubkey(&cert, &pub), 0);
	EXPECT_MEMEQ(pub.x, x, sizeof(x));
	EXPECT_MEMEQ(pub.y, y, sizeof(y));
	cert_free(&cert);
	ASSERT_EQ(cert_read_der(rsa.der, rsa.der_len, &cert), 0);
	EXPECT_EQ(cert_pubkey(&cert, &pub), 0);
	EXPECT_TRUE(pub.rsa);
	EXPECT_UEQ(pub.n_len, 256);
	cert_free(&cert);
	test_signer_free(&ec);
	test_signer_free(&rsa);
}

static const struct unit_case cases[] = {
	UNIT_CASE(signers_need_a_complete_envelope),
	UNIT_CASE(sha256_matches_fips_180_vector),
	UNIT_CASE(sha256_buffer_zeroes_a_failed_digest),
	UNIT_CASE(only_an_mldsa87_certificate_is_one),
	UNIT_CASE(a_signature_verifies_under_mldsa87_alone),
	UNIT_CASE(ecdsa_p384_verifies_its_digest_under_its_key_alone),
	UNIT_CASE(sha384_matches_fips_180_vector),
	UNIT_CASE(hmac_sha384_matches_rfc_4231),
	UNIT_CASE(aes256_cfb_encrypts_with_a_zero_iv),
	UNIT_CASE(ecdh_p384_agrees_with_the_peer_alone),
	UNIT_CASE(cert_pubkey_takes_an_rsa_or_a_p384_key),
	UNIT_CASE(a_certificate_chains_to_its_issuer_alone),
	UNIT_CASE(a_chain_under_an_rsa_1024_issuer_is_refused),
	UNIT_CASE(a_chain_signed_with_sha1_or_md5_is_refused),
	UNIT_CASE(an_issuer_self_signed_with_sha1_is_trusted),
	{}
};

UNIT_SUITE(crypto_openssl, cases);
