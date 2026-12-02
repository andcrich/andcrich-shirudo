// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::ecdsa_signature_parse;
use crate::errno::EINVAL;

const SIGNATURE_LEN: usize = 72;

// tpm_ecdsa_signature_parse() in main 36d6243ed, at all input lengths.
#[kani::proof]
fn tpm_ecdsa_signature_parse() {
    let input = kani::arbitrary::any_slice_ref_unbounded::<u8>();
    let r_before: [u8; 32] = kani::any();
    let s_before: [u8; 32] = kani::any();
    let (mut r, mut s) = (r_before, s_before);
    let ret = ecdsa_signature_parse(input, &mut r, &mut s);

    let has_r = input.len() >= 38 && input[..6] == [0, 0x18, 0, 0x0b, 0, 32];
    let has_s = has_r && input.len() >= SIGNATURE_LEN && input[38..40] == [0, 32];
    let valid = input.len() == SIGNATURE_LEN && has_s;
    assert_eq!(ret, if valid { 0 } else { -EINVAL });
    if has_r {
        assert_eq!(r, input[6..38]);
    } else {
        assert_eq!(r, r_before);
    }
    if has_s {
        assert_eq!(s, input[40..72]);
    } else {
        assert_eq!(s, s_before);
    }

    kani::cover!(valid && ret == 0);
    kani::cover!(input.len() == SIGNATURE_LEN && !has_r && ret == -EINVAL);
    kani::cover!(input.len() == SIGNATURE_LEN - 1 && has_r && ret == -EINVAL);
    kani::cover!(input.len() == SIGNATURE_LEN + 1 && has_s && ret == -EINVAL);
    kani::cover!(input.len() == isize::MAX as usize && has_s && ret == -EINVAL);
}
