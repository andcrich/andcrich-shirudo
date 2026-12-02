// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::prefix_matches;

// Main's kernel-release harness at 36d6243ed,
// kernel_release_prefix_matches().
#[kani::proof]
#[kani::unwind(10)]
fn kernel_release_prefix() {
    let release: [u8; 8] = kani::any();
    let prefix: [u8; 8] = kani::any();
    let rlen: usize = kani::any();
    let plen: usize = kani::any();
    kani::assume(rlen <= release.len() && plen <= prefix.len());

    let expected = plen == 0
        || (plen <= rlen
            && (0..plen).all(|i| release[i] == prefix[i])
            && (plen == rlen || matches!(release[plen], b'.' | b'-' | 0)));
    let actual = prefix_matches(&release[..rlen], &prefix[..plen]);

    assert_eq!(actual, expected);
    kani::cover!(actual && plen == 0 && rlen != 0);
    kani::cover!(actual && plen != 0 && plen == rlen);
    kani::cover!(actual && plen != 0 && plen < rlen && release[plen] == 0);
    kani::cover!(actual && plen != 0 && plen < rlen && release[plen] == b'.');
    kani::cover!(actual && plen != 0 && plen < rlen && release[plen] == b'-');
    kani::cover!(!actual);
}
