// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{KconfigValues, TreeSelectorKv, first_slot};

// Check the 128-slot index against a scan that returns the first
// matching pair. Duplicate keys and hash collisions must not change
// which pair is returned.
#[kani::proof]
#[kani::unwind(6)]
fn bpm_tree_state_options() {
    let first: [u8; 2] = kani::any();
    let second: [u8; 2] = kani::any();
    let wanted: [u8; 2] = kani::any();
    let first_len: u8 = kani::any();
    let second_len: u8 = kani::any();
    let wanted_len: u8 = kani::any();
    kani::assume(first_len <= 2 && second_len <= 2 && wanted_len <= 2);

    let pairs = [
        TreeSelectorKv {
            key: first[..usize::from(first_len)].to_vec(),
            values: Vec::new(),
        },
        TreeSelectorKv {
            key: second[..usize::from(second_len)].to_vec(),
            values: Vec::new(),
        },
    ];
    let key = &wanted[..usize::from(wanted_len)];
    let mut expected = None;
    for (i, pair) in pairs.iter().enumerate() {
        if pair.key == key {
            expected = Some(i);
            break;
        }
    }
    let actual = KconfigValues::new(&pairs).find(key);
    assert_eq!(actual, expected);
    kani::cover!(actual.is_none());
    kani::cover!(pairs[0].key == pairs[1].key && key == pairs[0].key && actual == Some(0));
    kani::cover!(
        pairs[0].key != pairs[1].key
            && first_slot(&pairs[0].key) == first_slot(&pairs[1].key)
            && key == pairs[1].key
            && actual == Some(1)
    );
}
