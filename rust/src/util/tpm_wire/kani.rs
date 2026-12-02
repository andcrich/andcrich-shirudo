// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The attestation key signer check, with SHA-256 modeled as any digest.

use core::ffi::c_int;

use super::{ALG_SHA256, DIGEST_LEN, NAME_LEN, RH_ENDORSEMENT, TpmAttest, attest_signer};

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
// The signature-verification half of that C harness remains open.
#[kani::proof]
#[kani::stub(crate::util::crypto_openssl::sha256, record_sha256)]
#[kani::unwind(40)]
fn tpm_attest_signer_name() {
    let ak_name: [u8; NAME_LEN] = kani::any();
    let mut attest = TpmAttest::zeroed();
    attest.signer = kani::any();
    attest.signer_len = kani::any();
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
