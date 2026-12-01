// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * pcr_reply_selection() of util/tpm.c on every mask and every reply the
 * tpm2-tss unmarshaler accepts: it takes a reply exactly when the reply
 * has at most one selection, the SHA-256 PCRs that selection names in its
 * bytes lie in the mask, and it carries one 32-byte digest for each, and
 * then returns those PCRs; a reply without a SHA-256 selection returns
 * none. A reply it refuses is -EPROTO and leaves what it returns alone.
 */

#include <tss2/tss2_esys.h>

#include "proof.h"

#include <shirudo/misc.h>

#include "tpm_wire.h"

#define UNSET	0xffffffffu

static __u32 proof_bits(__u32 v)
{
	__u32 n = 0;

	for (; v; v &= v - 1)
		n++;
	return n;
}

void pr_err(const char *fmt, ...)
{
}

#pragma CPROVER check push
#pragma CPROVER check disable "conversion"
#include "../../../util/tpm.c"
#pragma CPROVER check pop

void harness(void)
{
	__u32 mask, want = 0, returned = UNSET, i;
	const TPMS_PCR_SELECTION *s;
	TPML_PCR_SELECTION got;
	TPML_DIGEST values;
	bool sizes = true;
	int ret;

	s = &got.pcrSelections[0];
	__CPROVER_assume(got.count <= TPM2_NUM_PCR_BANKS);
	__CPROVER_assume(s->sizeofSelect <= TPM2_PCR_SELECT_MAX);
	__CPROVER_assume(values.count <= ARRAY_SIZE(values.digests));
	for (i = 0; i < values.count; i++) {
		__CPROVER_assume(values.digests[i].size <=
				 sizeof(values.digests[i].buffer));
		sizes = sizes && values.digests[i].size == TPM_DIGEST_LEN;
	}
	if (got.count == 1 && s->hash == TPM2_ALG_SHA256) {
		for (i = 0; i < s->sizeofSelect; i++)
			want |= (__u32)s->pcrSelect[i] << (8 * i);
	}

	ret = pcr_reply_selection(mask, &got, &values, &returned);

	if (got.count <= 1 && !(want & ~mask) &&
	    values.count == proof_bits(want) && sizes)
		__CPROVER_assert(!ret && returned == want,
				 "a reply of its own PCRs is taken");
	else
		__CPROVER_assert(ret == -EPROTO && returned == UNSET,
				 "any other reply is refused");
}
