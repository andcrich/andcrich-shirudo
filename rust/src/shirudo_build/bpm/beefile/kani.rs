// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{fix_id_ok, name_ok, target_ok};
use crate::util::bpm_oci::package_name_ok;
use crate::util::bpm_package::archive_rel_ok;

#[kani::proof]
#[kani::unwind(12)]
fn bpm_beefile_target_path() {
    let raw: [u8; 8] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let target = &raw[..usize::from(len)];
    kani::assume(!target.contains(&0));
    let expected = archive_rel_ok(target) && !target.ends_with(b"/");
    assert_eq!(target_ok(target), expected);
}

#[kani::proof]
#[kani::unwind(131)]
fn bpm_beefile_name_matches_registry() {
    let raw: [u8; 129] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let name = &raw[..usize::from(len)];
    assert_eq!(name_ok(name), package_name_ok(name));
}

#[kani::proof]
#[kani::unwind(4)]
fn bpm_beefile_fix_id() {
    let raw: [u8; 2] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let id = &raw[..usize::from(len)];
    let expected = !id.is_empty()
        && id.iter().all(|&c| {
            c.is_ascii_alphanumeric() || c == b'.' || c == b'_' || c == b':' || c == b'-'
        });
    assert_eq!(fix_id_ok(id), expected);
}
