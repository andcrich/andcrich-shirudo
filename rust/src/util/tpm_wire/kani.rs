// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The attestation key signer and signature checks with modeled cryptography.

use core::ffi::c_int;

use super::{
    ALG_ECDSA, ALG_SHA256, DIGEST_LEN, NAME_LEN, RH_ENDORSEMENT, TpmAttest, attest_signer,
    attest_verify,
};
use crate::errno::{EBADMSG, EINVAL, EIO, EKEYREJECTED};

#[derive(Clone, Copy)]
struct HashCall {
    input: [u8; 4 + NAME_LEN],
    digest: [u8; DIGEST_LEN],
    succeeded: bool,
    called: bool,
}

static mut HASH_CALL: HashCall = HashCall {
    input: [0; 4 + NAME_LEN],
    digest: [0; DIGEST_LEN],
    succeeded: false,
    called: false,
};

fn record_sha256(data: &[u8]) -> Result<[u8; DIGEST_LEN], c_int> {
    assert_eq!(data.len(), 4 + NAME_LEN);
    let mut input = [0u8; 4 + NAME_LEN];
    input.copy_from_slice(data);
    let digest: [u8; DIGEST_LEN] = kani::any();
    let succeeded: bool = kani::any();

    // SAFETY: this single-threaded proof reads the record after the call.
    unsafe {
        HASH_CALL = HashCall {
            input,
            digest,
            succeeded,
            called: true,
        };
    }
    if succeeded { Ok(digest) } else { Err(-EIO) }
}

// Main's tpm-signer harness checks any signer and key name of at most
// 34 bytes. Rust port acc136843 keeps the signer check in attest_signer().
#[kani::proof]
#[kani::stub(crate::util::crypto_openssl::sha256, record_sha256)]
fn tpm_attest_signer_name() {
    let ak_name: [u8; NAME_LEN] = kani::any();
    let attest = TpmAttest {
        ty: kani::any(),
        signer: kani::any(),
        signer_len: kani::any(),
        extra: core::ptr::without_provenance(kani::any()),
        extra_len: kani::any(),
        clock: kani::any(),
        reset_count: kani::any(),
        restart_count: kani::any(),
        safe: kani::any(),
        firmware_version: kani::any(),
        pcr_mask: kani::any(),
        pcr_digest: kani::any(),
        index_name: kani::any(),
        index_name_len: kani::any(),
        offset: kani::any(),
        nv_data: core::ptr::without_provenance(kani::any()),
        nv_len: kani::any(),
    };
    kani::assume(attest.signer_len <= NAME_LEN);

    // SAFETY: this single-threaded proof resets the call record.
    unsafe {
        HASH_CALL.called = false;
    }
    let actual = attest_signer(&attest, &ak_name);

    // SAFETY: the hash stub wrote this record before attest_signer returned.
    let call = unsafe { HASH_CALL };
    assert!(call.called);
    assert_eq!(call.input[..4], RH_ENDORSEMENT.to_be_bytes());
    assert_eq!(call.input[4..], ak_name);
    let expected = attest.signer_len == NAME_LEN
        && attest.signer[..2] == ALG_SHA256.to_be_bytes()
        && attest.signer[2..] == call.digest;
    if call.succeeded {
        assert_eq!(actual, Ok(expected));
    } else {
        assert_eq!(actual, Err(-EIO));
    }
    kani::cover!(!call.succeeded);
    kani::cover!(call.succeeded && expected);
    kani::cover!(call.succeeded && expected && attest.safe && !attest.extra.is_null());
    kani::cover!(call.succeeded && attest.signer_len < NAME_LEN);
    kani::cover!(
        call.succeeded
            && attest.signer_len == NAME_LEN
            && attest.signer[..2] != ALG_SHA256.to_be_bytes()
    );
    kani::cover!(
        call.succeeded
            && attest.signer_len == NAME_LEN
            && attest.signer[..2] == ALG_SHA256.to_be_bytes()
            && attest.signer[2..] != call.digest
    );
}

const SIGNATURE_LEN: usize = 2 + 2 + 2 + 32 + 2 + 32;
const ATTEST_LEN: usize = 16;

#[derive(Clone, Copy)]
struct AttestHashCall {
    data: *const u8,
    len: usize,
    digest: [u8; DIGEST_LEN],
    succeeded: bool,
    called: bool,
}

static mut ATTEST_HASH_CALL: AttestHashCall = AttestHashCall {
    data: core::ptr::null(),
    len: 0,
    digest: [0; DIGEST_LEN],
    succeeded: false,
    called: false,
};

fn record_attest_sha256(data: &[u8]) -> Result<[u8; DIGEST_LEN], c_int> {
    let digest: [u8; DIGEST_LEN] = kani::any();
    let succeeded: bool = kani::any();

    // SAFETY: this single-threaded proof reads the record after the call.
    unsafe {
        ATTEST_HASH_CALL = AttestHashCall {
            data: data.as_ptr(),
            len: data.len(),
            digest,
            succeeded,
            called: true,
        };
    }
    if succeeded { Ok(digest) } else { Err(-EIO) }
}

#[derive(Clone, Copy)]
struct SignatureCheckCall {
    x: [u8; 32],
    y: [u8; 32],
    digest: [u8; DIGEST_LEN],
    r: [u8; 32],
    s: [u8; 32],
    verdict: c_int,
    called: bool,
}

static mut SIGNATURE_CHECK_CALL: SignatureCheckCall = SignatureCheckCall {
    x: [0; 32],
    y: [0; 32],
    digest: [0; DIGEST_LEN],
    r: [0; 32],
    s: [0; 32],
    verdict: 0,
    called: false,
};

fn record_signature_check(
    x: &[u8; 32],
    y: &[u8; 32],
    digest: &[u8; DIGEST_LEN],
    r: &[u8; 32],
    s: &[u8; 32],
) -> c_int {
    let verdict: c_int = kani::any();

    // SAFETY: this single-threaded proof reads the record after the call.
    unsafe {
        SIGNATURE_CHECK_CALL = SignatureCheckCall {
            x: *x,
            y: *y,
            digest: *digest,
            r: *r,
            s: *s,
            verdict,
            called: true,
        };
    }
    verdict
}

// Main's tpm-signer harness checks attestations up to 16 bytes and
// signatures up to 72 bytes. Rust port acc136843 verifies the parsed
// signature over exactly the attestation slice.
#[kani::proof]
#[kani::stub(crate::util::crypto_openssl::sha256, record_attest_sha256)]
#[kani::stub(crate::util::crypto_openssl::ecdsa_p256_verify, record_signature_check)]
#[kani::unwind(80)]
fn tpm_attest_signature() {
    let attest: [u8; ATTEST_LEN] = kani::any();
    let attest_len: u8 = kani::any();
    kani::assume(usize::from(attest_len) <= ATTEST_LEN);
    let sig: [u8; SIGNATURE_LEN] = kani::any();
    let sig_len: u8 = kani::any();
    kani::assume(usize::from(sig_len) <= SIGNATURE_LEN);
    let x: [u8; 32] = kani::any();
    let y: [u8; 32] = kani::any();
    let message = &attest[..usize::from(attest_len)];
    let signature = &sig[..usize::from(sig_len)];

    // SAFETY: this single-threaded proof resets the hash call record.
    unsafe {
        ATTEST_HASH_CALL.called = false;
    }
    // SAFETY: this single-threaded proof resets the signature call record.
    unsafe {
        SIGNATURE_CHECK_CALL.called = false;
    }
    let actual = attest_verify(message, signature, &x, &y);

    // SAFETY: the hash stub wrote this record before attest_verify returned.
    let hash = unsafe { ATTEST_HASH_CALL };
    // SAFETY: the verifier stub wrote this record before attest_verify returned.
    let check = unsafe { SIGNATURE_CHECK_CALL };
    let well_formed = signature.len() == SIGNATURE_LEN
        && sig[..2] == ALG_ECDSA.to_be_bytes()
        && sig[2..4] == ALG_SHA256.to_be_bytes()
        && sig[4..6] == 32u16.to_be_bytes()
        && sig[38..40] == 32u16.to_be_bytes();
    if !well_formed {
        assert_eq!(actual, -EBADMSG);
        assert!(!hash.called);
        assert!(!check.called);
    } else {
        assert!(hash.called);
        assert!(core::ptr::eq(hash.data, message.as_ptr()));
        assert_eq!(hash.len, message.len());
        if !hash.succeeded {
            assert_eq!(actual, -EIO);
            assert!(!check.called);
        } else {
            assert!(check.called);
            assert_eq!(check.x, x);
            assert_eq!(check.y, y);
            assert_eq!(check.digest, hash.digest);
            assert_eq!(check.r, sig[6..38]);
            assert_eq!(check.s, sig[40..72]);
            assert_eq!(
                actual,
                if check.verdict == -EINVAL {
                    -EKEYREJECTED
                } else {
                    check.verdict
                }
            );
            assert_ne!(actual, -EINVAL);
        }
    }
    kani::cover!(!well_formed);
    kani::cover!(well_formed && !hash.succeeded);
    kani::cover!(well_formed && hash.succeeded && check.verdict == 0);
    kani::cover!(well_formed && hash.succeeded && check.verdict == -EINVAL);
}
