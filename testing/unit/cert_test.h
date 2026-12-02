/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Certificates and detached signatures of any key algorithm, for the
 * suites that check what shirudo does with one that is not ML-DSA-87,
 * and certificates under an issuer, for those that check a chain.
 */

#ifndef SHIRUDO_TEST_CERT_H
#define SHIRUDO_TEST_CERT_H

#include <stdbool.h>
#include <string.h>

#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <linux/types.h>

struct test_signer {
	EVP_PKEY	*key;
	X509		*x509;
	__u8		*der;
	size_t		der_len;
};

static inline void test_signer_free(struct test_signer *s)
{
	OPENSSL_free(s->der);
	X509_free(s->x509);
	EVP_PKEY_free(s->key);
	*s = (struct test_signer){};
}

static inline EVP_PKEY *test_key(const char *algorithm)
{
	if (!strcmp(algorithm, "RSA"))
		return EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
	if (!strcmp(algorithm, "RSA-1024"))
		return EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)1024);
	if (!strcmp(algorithm, "EC"))
		return EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
	return EVP_PKEY_Q_keygen(NULL, NULL, algorithm);
}

/*
 * A key of algorithm and its certificate, signed with md by issuer, or
 * by the key itself where issuer is NULL. ca marks a certificate that
 * may issue others. False when it fails.
 */
static inline bool test_signer_issue(struct test_signer *s,
				     const char *algorithm,
				     const struct test_signer *issuer,
				     const EVP_MD *md, bool ca)
{
	const __u8 *cn = (const __u8 *)(issuer ? "issued" : algorithm);
	BASIC_CONSTRAINTS may_issue = { .ca = 0xff };
	X509_NAME *name;
	int len;

	*s = (struct test_signer){};
	s->key = test_key(algorithm);
	s->x509 = X509_new();
	if (!s->key || !s->x509)
		goto fail;
	name = X509_get_subject_name(s->x509);
	if (!X509_set_version(s->x509, X509_VERSION_3) ||
	    !ASN1_INTEGER_set(X509_get_serialNumber(s->x509), 1) ||
	    !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, cn, -1, -1,
					0) ||
	    !X509_set_issuer_name(s->x509, issuer ?
				  X509_get_subject_name(issuer->x509) : name) ||
	    !X509_gmtime_adj(X509_getm_notBefore(s->x509), 0) ||
	    !X509_gmtime_adj(X509_getm_notAfter(s->x509), 86400) ||
	    !X509_set_pubkey(s->x509, s->key) ||
	    (ca && X509_add1_ext_i2d(s->x509, NID_basic_constraints,
				     &may_issue, 1, X509V3_ADD_DEFAULT) != 1) ||
	    !X509_sign(s->x509, issuer ? issuer->key : s->key, md))
		goto fail;
	len = i2d_X509(s->x509, &s->der);
	if (len <= 0)
		goto fail;
	s->der_len = (size_t)len;
	return true;
fail:
	test_signer_free(s);
	return false;
}

/* A key of algorithm and its self-signed certificate; false when it fails. */
static inline bool test_signer_new(struct test_signer *s,
				   const char *algorithm)
{
	/* Ed25519 and ML-DSA hash the message themselves. */
	const EVP_MD *md = !strcmp(algorithm, "RSA") ||
			   !strcmp(algorithm, "EC") ? EVP_sha256() : NULL;

	return test_signer_issue(s, algorithm, NULL, md, false);
}

/*
 * A detached CMS signature of s over the payload, with signed attributes
 * and SHA-512 as shirudo-build writes one with OpenSSL 3, into *sig for
 * OPENSSL_free(); false when it fails.
 */
static inline bool test_sign(const struct test_signer *s, const void *payload,
			     size_t len, __u8 **sig, size_t *sig_len)
{
	const __u32 flags = CMS_DETACHED | CMS_BINARY | CMS_NOCERTS |
			    CMS_NOSMIMECAP;
	CMS_ContentInfo *cms;
	bool ok = false;
	BIO *data;
	int n;

	*sig = NULL;
	data = BIO_new_mem_buf(payload, (int)len);
	cms = CMS_sign(NULL, NULL, NULL, NULL, flags | CMS_PARTIAL);
	if (!data || !cms ||
	    !CMS_add1_signer(cms, s->x509, s->key, EVP_sha512(), flags) ||
	    !CMS_final(cms, data, NULL, flags))
		goto out;
	n = i2d_CMS_ContentInfo(cms, sig);
	if (n > 0) {
		*sig_len = (size_t)n;
		ok = true;
	}
out:
	CMS_ContentInfo_free(cms);
	BIO_free(data);
	return ok;
}

#endif /* SHIRUDO_TEST_CERT_H */
