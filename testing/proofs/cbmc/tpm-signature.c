// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tpm_ecdsa_signature_parse() of util/tpm_wire.c, on the signatures of
 * evidence, for inputs of every size: it reads nothing past its input and
 * accepts exactly a TPMT_SIGNATURE of ECDSA over SHA-256 with 48-byte r and
 * s, which it returns as they stand.
 */

#include "proof.h"
#include "../../../util/tpm_wire.c"

#define SIG_LEN	TPM_ECDSA_SIGNATURE_LEN

void harness(void)
{
	__u8 r[TPM_P384_BYTES], s[TPM_P384_BYTES];
	bool well_formed;
	size_t len, i;
	__u8 *buf;
	int ret;

	buf = any_bytes(min(len, SIG_LEN));
	ret = tpm_ecdsa_signature_parse(buf, len, r, s);
	if (len != SIG_LEN) {
		__CPROVER_assert(ret, "nothing but the signature");
		return;
	}
	well_formed = get_be16(buf) == TPM_ALG_ECDSA &&
		      get_be16(buf + 2) == TPM_ALG_SHA256 &&
		      get_be16(buf + 4) == TPM_P384_BYTES &&
		      get_be16(buf + 6 + TPM_P384_BYTES) == TPM_P384_BYTES;
	__CPROVER_assert(!ret == well_formed,
			 "accepts exactly ECDSA, SHA-256, 48-byte r and s");
	/* Any one byte stands for all of them, far cheaper than a loop. */
	__CPROVER_assume(i < TPM_P384_BYTES);
	if (!ret)
		__CPROVER_assert(r[i] == buf[6 + i] &&
				 s[i] == buf[8 + TPM_P384_BYTES + i],
				 "r and s as the signature holds them");
}
