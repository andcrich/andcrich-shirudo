// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tpm_pcr_read_mask() of util/tpm.c on the masks of PROOF_MASKS, one run
 * per mask: each command asks for at most eight PCRs of the mask that no
 * earlier reply returned, the read ends, and a read that succeeds holds
 * in each PCR of the mask the digest the TPM returned for it and leaves
 * every other entry alone. A reply selects any PCRs of the request and
 * has any count, bank and digests; tpm-pcr-reply proves that a reply
 * selecting others is refused. With PROOF_FULL_REPLIES, as
 * tpm-pcr-read-wide has it, every reply returns all it was asked for, so
 * that masks wider than eight PCRs end within the bound.
 */

#include <tss2/tss2_esys.h>

/* The copy of a digest reads the reply at a place the selection decides. */
#define PROOF_MEMCPY_BYTEWISE
#include "proof.h"

#include <shirudo/misc.h>

#include "tpm_wire.h"

#define UNTOUCHED	0xaa

#ifndef PROOF_MASKS
/* None, one past PCR 23, either end, two next to each other, the chain's. */
#define PROOF_MASKS	{ 0, 1u << TPM_PCR_COUNT, 0x000001, 0x800000, \
			  0x000003, 0x000a00 }
#endif

static __u32 proof_mask, proof_returned, proof_commands;
static __u8 proof_digest[TPM_PCR_COUNT];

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

void Esys_Free(void *ptr)
{
	free(ptr);
}

/*
 * The digest at place n of the reply to command c. Its bytes do not
 * steer the code, so each holds this one value, and a PCR read from the
 * wrong command or the wrong place holds another.
 */
static __u8 proof_value(__u32 c, __u32 n)
{
	return (__u8)(c * 8 + n + 1);
}

/*
 * A reply TPM2_PCR_Read may give: one SHA-256 selection of PCRs it asked
 * for and a 32-byte digest for each, the n-th for the n-th PCR of that
 * selection. Its PCRs count as returned.
 */
static void proof_record(__u32 c, __u32 asked, const TPML_PCR_SELECTION *sel,
			 const TPML_DIGEST *values)
{
	const TPMS_PCR_SELECTION *s = &sel->pcrSelections[0];
	__u32 got = 0, i, n;

	if (sel->count != 1 || s->hash != TPM2_ALG_SHA256)
		return;
	for (i = 0; i < s->sizeofSelect; i++)
		got |= (__u32)s->pcrSelect[i] << (8 * i);
	if ((got & ~asked) || values->count != proof_bits(got))
		return;
	for (i = 0; i < values->count; i++) {
		if (values->digests[i].size != TPM_DIGEST_LEN)
			return;
	}
	for (i = 0, n = 0; i < TPM_PCR_COUNT; i++) {
		if (!(got & (1u << i)))
			continue;
		proof_digest[i] = proof_value(c, n);
		n++;
	}
	proof_returned |= got;
}

/*
 * The reply to command c for the PCRs asked: a selection of any of them,
 * in TPM_PCR_SELECT_LEN bytes, and any count, bank and digest sizes the
 * tpm2-tss unmarshaler accepts. The digests' bytes are proof_value().
 */
static void proof_reply(__u32 c, __u32 asked, TPML_PCR_SELECTION *sel,
			TPML_DIGEST *values)
{
	TPMS_PCR_SELECTION *s = &sel->pcrSelections[0];
	UINT16 hash, sizes[ARRAY_SIZE(values->digests)];
	UINT8 select[TPM_PCR_SELECT_LEN];
	UINT32 count, digests;
	__u32 i;

#ifdef PROOF_FULL_REPLIES
	count = 1;
	hash = TPM2_ALG_SHA256;
	digests = proof_bits(asked);
	for (i = 0; i < TPM_PCR_SELECT_LEN; i++)
		select[i] = 0xff;
	for (i = 0; i < ARRAY_SIZE(sizes); i++)
		sizes[i] = TPM_DIGEST_LEN;
#endif
	__CPROVER_assume(count <= TPM2_NUM_PCR_BANKS);
	__CPROVER_assume(digests <= ARRAY_SIZE(values->digests));
	sel->count = count;
	s->hash = hash;
	s->sizeofSelect = TPM_PCR_SELECT_LEN;
	for (i = 0; i < TPM_PCR_SELECT_LEN; i++)
		s->pcrSelect[i] = select[i] & ((asked >> (8 * i)) & 0xff);
	values->count = digests;
	for (i = 0; i < ARRAY_SIZE(values->digests); i++) {
		__CPROVER_assume(sizes[i] <= sizeof(values->digests[i].buffer));
		values->digests[i].size = sizes[i];
		memset(values->digests[i].buffer, proof_value(c, i),
		       TPM_DIGEST_LEN);
	}
}

TSS2_RC Esys_PCR_Read(ESYS_CONTEXT *esys, ESYS_TR shandle1, ESYS_TR shandle2,
		      ESYS_TR shandle3, const TPML_PCR_SELECTION *in,
		      UINT32 *counter, TPML_PCR_SELECTION **sel_out,
		      TPML_DIGEST **values_out)
{
	const TPMS_PCR_SELECTION *ask = &in->pcrSelections[0];
	__u32 asked, c = proof_commands++;
	TPML_PCR_SELECTION *sel;
	TPML_DIGEST *values;
	TSS2_RC rc;

	__CPROVER_assert(in->count == 1 && ask->hash == TPM2_ALG_SHA256 &&
			 ask->sizeofSelect == TPM_PCR_SELECT_LEN,
			 "one SHA-256 selection of three bytes");
	asked = (__u32)ask->pcrSelect[0] | (__u32)ask->pcrSelect[1] << 8 |
		(__u32)ask->pcrSelect[2] << 16;
	__CPROVER_assert(asked && !(asked & ~proof_mask),
			 "asks for PCRs of the mask");
	__CPROVER_assert(!(asked & proof_returned),
			 "asks for no PCR a reply returned");
	__CPROVER_assert(proof_bits(asked) <= 8, "asks for at most eight");
	if (rc != TSS2_RC_SUCCESS)
		return rc;

	sel = malloc(sizeof(*sel));
	values = malloc(sizeof(*values));
	__CPROVER_assume(sel && values);
	proof_reply(c, asked, sel, values);
	proof_record(c, asked, sel, values);
	*sel_out = sel;
	*values_out = values;
	return TSS2_RC_SUCCESS;
}

#pragma CPROVER check push
#pragma CPROVER check disable "conversion"
#include "../../../util/tpm.c"
#pragma CPROVER check pop

void harness(void)
{
	static const __u32 masks[] = PROOF_MASKS;
	__u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN];
	__u32 mask = masks[LEN], i;
	struct tpm t;
	int ret;

	memset(out, UNTOUCHED, sizeof(out));
	proof_mask = mask;
	ret = tpm_pcr_read_mask(&t, mask, out);

	__CPROVER_assert(ret == 0 || ret == -EINVAL || ret == -EIO ||
			 ret == -ENOENT || ret == -EPROTO, "a documented error");
	if (!mask || mask >> TPM_PCR_COUNT)
		__CPROVER_assert(ret == -EINVAL && !proof_commands,
				 "a bad mask sends no command");
	if (ret)
		return;
	__CPROVER_assert(proof_returned == mask, "every PCR returned");
	for (i = 0; i < TPM_PCR_COUNT; i++) {
		if (!(mask & (1u << i))) {
			__CPROVER_assert(out[i][0] == UNTOUCHED &&
					 out[i][TPM_DIGEST_LEN - 1] == UNTOUCHED,
					 "other entries untouched");
			continue;
		}
		__CPROVER_assert(out[i][0] == proof_digest[i] &&
				 out[i][TPM_DIGEST_LEN - 1] == proof_digest[i],
				 "each PCR holds its digest");
	}
}
