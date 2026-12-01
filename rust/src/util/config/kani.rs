// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Bounded checks of configuration value interpretation.

use core::ffi::CStr;

use super::{Config, OWNER_AUTH_MAX, set_owner_auth};

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn model_hex_byte(hex: &[u8], index: usize) -> Option<u8> {
    let hi = hex_digit(hex[index * 2])?;
    let lo = hex_digit(hex[index * 2 + 1])?;
    Some((hi << 4) | lo)
}

// Main's config-auth harness makes its first eight bytes symbolic and
// fills the rest with 'p' at longer lengths. This Rust proof for port
// 281dbdef4 covers every C string of length 0..16, using interior
// NULs to select shorter inputs. It samples an arbitrary earlier
// owner-auth byte. Warnings are outside this state property, as in
// main's pr_warn stub.
fn ignore_warning(_msg: &[u8]) {}

fn ignore_warning_format(_: core::fmt::Arguments<'_>) -> String {
    String::new()
}

fn ignore_scratch_scrub(_buf: &mut [u8]) {}

#[kani::proof]
#[kani::stub(crate::log::warn, ignore_warning)]
#[kani::stub(std::fmt::format, ignore_warning_format)]
#[kani::stub(crate::sys::libc::scrub, ignore_scratch_scrub)]
#[kani::unwind(20)]
fn config_owner_auth_short() {
    let mut input: [u8; 17] = kani::any();
    input[16] = 0;
    let Ok(val) = CStr::from_bytes_until_nul(&input) else {
        unreachable!();
    };
    let bytes = val.to_bytes();

    let mut cfg = Config::zeroed();
    let index: usize = kani::any();
    kani::assume(index < OWNER_AUTH_MAX);
    // The setter never reads the old bytes, so only the sampled byte
    // needs an arbitrary earlier value.
    cfg.tpm_owner_auth[index] = kani::any();
    cfg.tpm_owner_auth_len = kani::any();
    kani::assume(cfg.tpm_owner_auth_len <= OWNER_AUTH_MAX);
    let old_len = cfg.tpm_owner_auth_len;
    let old_byte = cfg.tpm_owner_auth[index];

    set_owner_auth(&mut cfg, val);

    if let Some(hex) = bytes.strip_prefix(b"hex:") {
        let valid = hex.len() % 2 == 0
            && hex.len() / 2 <= OWNER_AUTH_MAX
            && hex.iter().all(|&c| hex_digit(c).is_some());
        if valid {
            assert_eq!(cfg.tpm_owner_auth_len, hex.len() / 2);
            if index < hex.len() / 2 {
                assert_eq!(Some(cfg.tpm_owner_auth[index]), model_hex_byte(hex, index));
            }
        } else {
            assert_eq!(cfg.tpm_owner_auth_len, old_len);
            assert_eq!(cfg.tpm_owner_auth[index], old_byte);
        }
        kani::cover!(valid);
        kani::cover!(!valid);
    } else {
        assert_eq!(cfg.tpm_owner_auth_len, bytes.len());
        if index < bytes.len() {
            assert_eq!(cfg.tpm_owner_auth[index], bytes[index]);
        }
        kani::cover!(bytes.is_empty());
        kani::cover!(bytes.len() > 0 && index < bytes.len());
    }
}

// Main's config-auth-long harness and Rust port 281dbdef4 check the
// 256-byte passphrase limit at lengths 255..258. Its first eight bytes
// vary but cannot be NUL; the rest are 'p'. A hex: prefix is invalid
// because of those 'p' bytes.
fn check_owner_auth_long<const LEN: usize>() {
    let mut input = [b'p'; 259];
    for c in &mut input[..8] {
        *c = kani::any();
        kani::assume(*c != 0);
    }
    input[LEN] = 0;
    let Ok(val) = CStr::from_bytes_until_nul(&input) else {
        unreachable!();
    };

    let mut cfg = Config::zeroed();
    let index: usize = kani::any();
    kani::assume(index < OWNER_AUTH_MAX);
    cfg.tpm_owner_auth[index] = kani::any();
    cfg.tpm_owner_auth_len = kani::any();
    kani::assume(cfg.tpm_owner_auth_len <= OWNER_AUTH_MAX);
    let old_len = cfg.tpm_owner_auth_len;
    let old_byte = cfg.tpm_owner_auth[index];

    set_owner_auth(&mut cfg, val);

    kani::cover!(input.starts_with(b"hex:"));
    kani::cover!(!input.starts_with(b"hex:"));
    if LEN > OWNER_AUTH_MAX || input.starts_with(b"hex:") {
        assert_eq!(cfg.tpm_owner_auth_len, old_len);
        assert_eq!(cfg.tpm_owner_auth[index], old_byte);
    } else {
        assert_eq!(cfg.tpm_owner_auth_len, LEN);
        if index < LEN {
            assert_eq!(cfg.tpm_owner_auth[index], input[index]);
        }
    }
}

#[kani::proof]
#[kani::stub(crate::log::warn, ignore_warning)]
#[kani::stub(std::fmt::format, ignore_warning_format)]
#[kani::stub(crate::sys::libc::scrub, ignore_scratch_scrub)]
#[kani::unwind(18)]
fn config_owner_auth_len_255() {
    check_owner_auth_long::<255>();
}

#[kani::proof]
#[kani::stub(crate::log::warn, ignore_warning)]
#[kani::stub(std::fmt::format, ignore_warning_format)]
#[kani::stub(crate::sys::libc::scrub, ignore_scratch_scrub)]
#[kani::unwind(18)]
fn config_owner_auth_len_256() {
    check_owner_auth_long::<256>();
}

#[kani::proof]
#[kani::stub(crate::log::warn, ignore_warning)]
#[kani::stub(std::fmt::format, ignore_warning_format)]
#[kani::stub(crate::sys::libc::scrub, ignore_scratch_scrub)]
#[kani::unwind(18)]
fn config_owner_auth_len_257() {
    check_owner_auth_long::<257>();
}

#[kani::proof]
#[kani::stub(crate::log::warn, ignore_warning)]
#[kani::stub(std::fmt::format, ignore_warning_format)]
#[kani::stub(crate::sys::libc::scrub, ignore_scratch_scrub)]
#[kani::unwind(18)]
fn config_owner_auth_len_258() {
    check_owner_auth_long::<258>();
}
