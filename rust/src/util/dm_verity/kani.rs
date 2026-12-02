// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{dm_device, dm_name_ok};
use crate::errno::EINVAL;

fn name_byte(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.')
}

// Main's dm-names harness at 36d6243ed, dm_name_ok().
#[kani::proof]
#[kani::unwind(10)]
fn dm_name_short() {
    let name: [u8; 7] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= name.len());
    let name = &name[..len];
    let expected =
        !name.is_empty() && name != b"." && name != b".." && name.iter().copied().all(name_byte);
    let accepted = dm_name_ok(name);
    assert_eq!(accepted, expected);
    kani::cover!(accepted && len == 7);
    kani::cover!(!accepted && name == b".");
    kani::cover!(!accepted && name == b"..");
    kani::cover!(!accepted && len != 0 && name.contains(&0));
}

// Main's dm-names harness at 36d6243ed, the 127- and 128-byte names.
#[kani::proof]
#[kani::unwind(130)]
fn dm_name_long() {
    let prefix: [u8; 7] = kani::any();
    let too_long: bool = kani::any();
    let mut name = [b'a'; 128];
    name[..prefix.len()].copy_from_slice(&prefix);
    let len = 127 + usize::from(too_long);
    let accepted = dm_name_ok(&name[..len]);
    let allowed = prefix.into_iter().all(name_byte);
    assert_eq!(accepted, allowed && !too_long);
    kani::cover!(accepted);
    kani::cover!(allowed && too_long && !accepted);
    kani::cover!(!allowed && !too_long && !accepted);
}

fn decimal(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let mut n = 0;
    for &byte in text {
        if !matches!(byte, b'0'..=b'9') {
            return None;
        }
        n = n * 10 + u64::from(byte - b'0');
    }
    Some(n)
}

fn device(token: &[u8]) -> Option<u64> {
    let mut parts = token.split(|&byte| byte == b':');
    let major = decimal(parts.next()?)?;
    let minor = decimal(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(
        (major % 4096) * 256 + (major / 4096) * (1 << 44) + minor % 256 + (minor / 256) * (1 << 20),
    )
}

fn check_device_number(before: u64) {
    let token: [u8; 7] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= token.len());
    let token = &token[..len];
    let mut result = before;
    let ret = dm_device(token, &mut result);

    if let Some(expected) = device(token) {
        assert_eq!(ret, 0);
        assert_eq!(result, expected);
    } else {
        assert_eq!(ret, -EINVAL);
        assert_eq!(result, before);
    }
    kani::cover!(ret == 0);
    kani::cover!(ret == 0 && result >= 1 << 44);
    kani::cover!(ret == -EINVAL && token.contains(&0));
}

// Main's dm-names harness at 36d6243ed, dm_device().
#[kani::proof]
#[kani::unwind(10)]
fn dm_device_numbers() {
    check_device_number(u64::from_ne_bytes([0xa5; 8]));
}

// The C harness leaves its output slot arbitrary.
#[kani::proof]
#[kani::unwind(10)]
fn dm_device_symbolic_output() {
    check_device_number(kani::any());
}
