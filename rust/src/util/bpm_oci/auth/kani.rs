// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::challenge_params;

// Compare each ASCII scheme byte without using eq_ignore_ascii_case()
// from the code under test.
fn lower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        c - b'A' + b'a'
    } else {
        c
    }
}

fn bearer_params(header: &[u8]) -> Option<&[u8]> {
    if header.len() < 6 {
        return None;
    }
    for i in 0..6 {
        if lower(header[i]) != b"bearer"[i] {
            return None;
        }
    }
    if header.len() > 6 && header[6] != b' ' {
        return None;
    }
    Some(&header[6..])
}

#[kani::proof]
#[kani::unwind(20)]
fn bpm_oci_challenge_scheme() {
    let raw: [u8; 17] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let header = &raw[..usize::from(len)];
    kani::assume(!header.contains(&0));
    assert_eq!(challenge_params(header, b"Bearer"), bearer_params(header));
}
