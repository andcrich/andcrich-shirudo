// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use crate::errno::EFBIG;

const HEADER_BYTES: usize = 512;
const DATA_BLOCK_MAX: u64 = 1 << 28;

fn supported_layout(h: &[u8; HEADER_BYTES]) -> bool {
    &h[..16] == b"verity\0\0\x01\0\0\0\x01\0\0\0"
        && &h[32..38] == b"sha256"
        && h[38..64] == [0; 26]
        && h[64..72] == [0, 16, 0, 0, 0, 16, 0, 0]
        && h[80..82] == [32, 0]
}

fn verity_tree_blocks(n: u64) -> u64 {
    let mut blocks = 1;
    for level in 0..4 {
        if n > 1 << (7 * level) {
            blocks += 1 + ((n - 1) >> (7 * (level + 1)));
        }
    }
    blocks
}

// Main's config-image harness at 36d6243ed, validate_superblock().
#[kani::proof]
fn config_image_superblock_layout() {
    let header: [u8; HEADER_BYTES] = kani::any();
    let supported = super::superblock_ok(&header);

    assert_eq!(supported, supported_layout(&header));
    kani::cover!(supported);
    kani::cover!(!supported);
}

// Main's config-image harness at 36d6243ed, verity_hash_blocks().
#[kani::proof]
#[kani::unwind(7)]
fn config_image_hash_blocks() {
    let blocks: u64 = kani::any();
    let result = super::hash_blocks(blocks);

    if (1..=DATA_BLOCK_MAX).contains(&blocks) {
        assert_eq!(result, Ok(verity_tree_blocks(blocks)));
    } else {
        assert_eq!(result, Err(-EFBIG));
    }
    kani::cover!(blocks == 1 && result == Ok(1));
    kani::cover!(blocks == DATA_BLOCK_MAX && result.is_ok());
    kani::cover!(blocks == 0 && result == Err(-EFBIG));
    kani::cover!(blocks > DATA_BLOCK_MAX && result == Err(-EFBIG));
}
