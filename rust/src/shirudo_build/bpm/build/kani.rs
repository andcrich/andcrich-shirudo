// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{add_target, target_ok};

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
