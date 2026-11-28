// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{BLOCK, CHKSUM, archive_rel_ok, header_ok, octal};
use core::ffi::c_int;

use crate::errno::EINVAL;

// A tar field has one run of octal digits, with only blanks around it.
// The reference trims both ends before it reads the digits.
fn expected_octal(field: &[u8]) -> Result<u64, c_int> {
    let blank = |&c: &u8| c == b' ' || c == 0;
    let Some(first) = field.iter().position(|c| !blank(c)) else {
        return Err(-EINVAL);
    };
    let last = field.iter().rposition(|c| !blank(c)).unwrap_or(first) + 1;
    let digits = &field[first..last];
    if !digits.iter().all(|&c| (b'0'..=b'7').contains(&c)) {
        return Err(-EINVAL);
    }
    let mut value = 0u64;
    for &digit in digits {
        value = value * 8 + u64::from(digit - b'0');
    }
    Ok(value)
}

#[kani::proof]
fn bpm_tar_octal_8() {
    let field: [u8; 8] = kani::any();
    assert_eq!(octal(&field), expected_octal(&field));
}

#[kani::proof]
fn bpm_tar_octal_12() {
    let field: [u8; 12] = kani::any();
    assert_eq!(octal(&field), expected_octal(&field));
}

// Reference: Shirudo.ArchivePath.relOk and relOk_iff in
// testing/proofs/lean4/Shirudo/ArchivePath.lean. Its plain-component
// rule is checked by looking at each possible start of a dot component,
// rather than by copying the Rust component walk under test.
fn dot_component(name: &[u8], at: usize) -> bool {
    if at > 0 && name[at - 1] != b'/' {
        return false;
    }
    let rest = &name[at..];
    (rest.starts_with(b".") && (rest.len() == 1 || rest[1] == b'/'))
        || (rest.starts_with(b"..") && (rest.len() == 2 || rest[2] == b'/'))
}

fn expected_relative(name: &[u8]) -> bool {
    if name.is_empty() || name[0] == b'/' {
        return false;
    }
    for at in 0..name.len() {
        if name[at] == b'/' && at + 1 < name.len() && name[at + 1] == b'/' {
            return false;
        }
        if dot_component(name, at) {
            return false;
        }
    }
    true
}

// An invalid octal checksum cannot be accepted, regardless of the
// remaining header bytes.
#[kani::proof]
fn bpm_tar_header_bad_checksum() {
    let header: [u8; BLOCK] = kani::any();
    if expected_octal(&header[CHKSUM]).is_err() {
        assert!(!header_ok(&header));
    }
}

#[kani::proof]
fn bpm_archive_relative() {
    let name: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= name.len() && !name[..len].contains(&0));
    assert_eq!(
        archive_rel_ok(&name[..len]),
        expected_relative(&name[..len])
    );
}
