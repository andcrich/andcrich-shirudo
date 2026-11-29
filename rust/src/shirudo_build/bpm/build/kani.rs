// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{add_target, target_ok, version_ok};
use crate::errno::EEXIST;
use crate::util::bpm_oci;
use crate::util::bpm_package::{archive_rel_ok, semver_valid};
use core::ffi::CStr;

// A path is below a directory when it begins with the whole directory
// followed by a slash and at least one more byte.
fn below_model(dir: &[u8], path: &[u8]) -> bool {
    if path.len() <= dir.len() {
        return false;
    }
    for i in 0..dir.len() {
        if path[i] != dir[i] {
            return false;
        }
    }
    path[dir.len()] == b'/'
}

#[kani::proof]
#[kani::unwind(12)]
fn bpm_beefile_target_add_empty() {
    let raw: [u8; 4] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let target = &raw[..usize::from(len)];
    kani::assume(!target.contains(&0));

    let mut seen = Vec::new();
    let result = add_target(&mut seen, target);
    assert_eq!(result.is_ok(), target_ok(target));
    if result.is_ok() {
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0], target);
    } else {
        assert!(seen.is_empty());
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn bpm_beefile_target_add_one() {
    let old_raw: [u8; 4] = kani::any();
    let target_raw: [u8; 4] = kani::any();
    let old_len: u8 = kani::any();
    let target_len: u8 = kani::any();
    kani::assume(usize::from(old_len) <= old_raw.len());
    kani::assume(usize::from(target_len) <= target_raw.len());
    let old = &old_raw[..usize::from(old_len)];
    let target = &target_raw[..usize::from(target_len)];
    kani::assume(!old.contains(&0) && !target.contains(&0));

    let mut seen = vec![old.to_vec()];
    let expected = target_ok(target)
        && old != target
        && !below_model(old, target)
        && !below_model(target, old);
    let result = add_target(&mut seen, target);
    kani::cover!(result.is_ok());
    assert_eq!(result.is_ok(), expected);
    assert_eq!(seen[0], old);
    if expected {
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1], target);
    } else {
        assert_eq!(seen.len(), 1);
    }
}

// The old C table proof names these four package-owned entries and one
// child beneath each. Both choices must leave the target list empty.
fn check_own_member(target: &[u8]) {
    let mut seen = Vec::new();
    assert_eq!(add_target(&mut seen, target), Err(-EEXIST));
    assert!(seen.is_empty());
}

#[kani::proof]
#[kani::unwind(35)]
fn bpm_beefile_own_members_refused() {
    let child: bool = kani::any();
    kani::cover!(child);
    kani::cover!(!child);
    if child {
        check_own_member(b"Beefile/a");
        check_own_member(b"README.md/a");
        check_own_member(b"cert.der/a");
        check_own_member(b"build-environment.json/a");
    } else {
        check_own_member(b"Beefile");
        check_own_member(b"README.md");
        check_own_member(b"cert.der");
        check_own_member(b"build-environment.json");
    }
}

// Every accepted SemVer has this shape at the proved 11-byte bound.
// Returning true for more strings than SemVer accepts makes the builder
// implication harder to satisfy.
fn safe_version_chars(s: &[u8]) -> bool {
    s.first().is_some_and(u8::is_ascii_digit)
        && s.iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
}

fn stub_semver_valid(s: &[u8]) -> bool {
    safe_version_chars(s)
}

#[kani::proof]
#[kani::unwind(16)]
#[kani::stub(semver_valid, stub_semver_valid)]
fn bpm_beefile_version() {
    let mut raw: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    let name: u8 = kani::any();
    kani::assume((5..=9).contains(&len));
    kani::assume(name.is_ascii_alphanumeric());
    let end = usize::from(len);
    kani::assume(!raw[..end].contains(&0));
    raw[end] = 0;
    let version = CStr::from_bytes_with_nul(&raw[..end + 1]);
    assert!(version.is_ok());
    let Ok(version) = version else {
        return;
    };
    let accepted = version_ok(version);
    kani::cover!(accepted);
    kani::cover!(!accepted);
    if !accepted {
        return;
    }

    assert!(bpm_oci::version_ok(version.to_bytes()));
    let mut path = [0u8; 11];
    path[0] = name;
    path[1] = b'-';
    path[2..end + 2].copy_from_slice(version.to_bytes());
    let path = &path[..end + 2];
    assert!(archive_rel_ok(path));
    assert!(!path.contains(&b'/'));
}
