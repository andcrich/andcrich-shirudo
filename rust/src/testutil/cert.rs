// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Certificates and CMS signatures for tests of the accepted key type.

use core::ffi::c_int;
use core::ptr;
use std::ffi::CString;

use foreign_types::ForeignType;
use openssl::asn1::Asn1Time;
use openssl::cms::CmsContentInfo;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509Extension, X509NameBuilder};
use openssl_sys as ffi;

use crate::sys::openssl::{CMS_NO_SIGNING_TIME, CMS_add1_signer, CMS_final};

pub(crate) struct Signer {
    pub(crate) key: PKey<Private>,
    pub(crate) cert: X509,
    pub(crate) der: Vec<u8>,
}

fn key_for(algorithm: &str) -> PKey<Private> {
    if algorithm == "EC" {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        return PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    }
    if algorithm == "RSA" {
        return PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    }
    let name = CString::new(algorithm).unwrap();
    // SAFETY: the name is NUL terminated and no library context is needed.
    let key = unsafe { ffi::EVP_PKEY_Q_keygen(ptr::null_mut(), ptr::null(), name.as_ptr()) };
    assert!(
        !key.is_null(),
        "{algorithm}: {:?}",
        openssl::error::ErrorStack::get()
    );
    // SAFETY: EVP_PKEY_Q_keygen returned a new owned key.
    unsafe { PKey::from_ptr(key) }
}

pub(crate) fn signer(name: &str) -> Signer {
    signer_with_algorithm(name, "ML-DSA-87")
}

pub(crate) fn signer_with_algorithm(name: &str, algorithm: &str) -> Signer {
    let key = key_for(algorithm);
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&subject).unwrap();
    cert.set_issuer_name(&subject).unwrap();
    cert.set_pubkey(&key).unwrap();
    let ski = {
        let context = cert.x509v3_context(None, None);
        #[allow(deprecated)]
        X509Extension::new_nid(None, Some(&context), Nid::SUBJECT_KEY_IDENTIFIER, "hash").unwrap()
    };
    cert.append_extension(ski).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let digest = if algorithm == "EC" || algorithm == "RSA" {
        MessageDigest::sha256()
    } else {
        // SAFETY: X509_sign takes a null digest for a key that hashes internally.
        unsafe { MessageDigest::from_ptr(ptr::null()) }
    };
    cert.sign(&key, digest).unwrap();
    let cert = cert.build();
    let der = cert.to_der().unwrap();
    Signer { key, cert, der }
}

/// A detached CMS signature with the form used by shirudo-build.
pub(crate) fn sign_detached(by: &Signer, payload: &[u8]) -> Vec<u8> {
    struct Input(*mut ffi::BIO);

    impl Drop for Input {
        fn drop(&mut self) {
            // SAFETY: BIO_new_mem_buf returned this input BIO.
            unsafe { ffi::BIO_free_all(self.0) };
        }
    }

    let len = c_int::try_from(payload.len()).unwrap();
    // SAFETY: payload remains live while Input borrows it.
    let input = Input(unsafe { ffi::BIO_new_mem_buf(payload.as_ptr().cast(), len) });
    assert!(!input.0.is_null());
    // SAFETY: no signer yet, so the partial CMS structure owns no input BIO.
    let cms = unsafe {
        ffi::CMS_sign(
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ffi::CMS_NOCERTS
                | ffi::CMS_PARTIAL
                | ffi::CMS_BINARY
                | ffi::CMS_DETACHED
                | ffi::CMS_STREAM,
        )
    };
    assert!(!cms.is_null());
    // SAFETY: CMS_sign returned a new CMS structure.
    let cms = unsafe { CmsContentInfo::from_ptr(cms) };
    let mut flags = ffi::CMS_NOCERTS
        | ffi::CMS_BINARY
        | ffi::CMS_NOSMIMECAP
        | ffi::CMS_USE_KEYID
        | CMS_NO_SIGNING_TIME;
    let mut digest = MessageDigest::sha256();
    if by.key.is_a(openssl::pkey::KeyType::ML_DSA_87)
        || by.key.is_a(openssl::pkey::KeyType::ML_DSA_65)
        || by.key.is_a(openssl::pkey::KeyType::ML_DSA_44)
    {
        if (0x3000_0000..0x4000_0000).contains(&openssl::version::number()) {
            digest = MessageDigest::sha512();
        } else {
            flags |= ffi::CMS_NOATTR;
        }
    } else if by.key.is_a(openssl::pkey::KeyType::ED25519) {
        digest = MessageDigest::sha512();
    } else {
        flags |= ffi::CMS_NOATTR;
    }
    // SAFETY: the CMS, certificate, key and digest are live.
    let signer = unsafe {
        CMS_add1_signer(
            cms.as_ptr(),
            by.cert.as_ptr(),
            by.key.as_ptr(),
            digest.as_ptr(),
            flags,
        )
    };
    assert!(!signer.is_null(), "{:?}", openssl::error::ErrorStack::get());
    // SAFETY: the CMS and input BIO are live until this call finishes.
    let finished = unsafe {
        CMS_final(
            cms.as_ptr(),
            input.0,
            ptr::null_mut(),
            ffi::CMS_NOCERTS | ffi::CMS_BINARY,
        )
    };
    assert_eq!(finished, 1, "{:?}", openssl::error::ErrorStack::get());
    cms.to_der().unwrap()
}
