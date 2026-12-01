// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tpm-pcr-read on masks wider than the eight PCRs a reply holds: nine,
 * the fewest that take two commands, the 14 of attest's default mask and
 * all 24, against a TPM that returns every PCR it is asked for. No
 * command asks for more than eight.
 */

#define PROOF_FULL_REPLIES
#define PROOF_MASKS	{ 0x0001ff, 0x00faff, 0xffffff }

#include "tpm-pcr-read.c"
