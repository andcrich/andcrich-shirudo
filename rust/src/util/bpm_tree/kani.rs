// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Ports tree_publication_follows(), tree_segment_precedes() and
//! tree_walk_within() from main 36d6243ed.

use super::{
    FOLLOWS_WALK, MAX_JOIN_OPS, MAX_WALK_OPS, TreePublication, TreeState, publication_follows,
    segment_precedes, walk_within,
};
use crate::errno::{E2BIG, EINVAL, ERANGE};

fn field<const N: usize>(bytes: &[u8; 2]) -> [u8; N] {
    let mut result: [u8; N] = kani::any();
    result[..2].copy_from_slice(bytes);
    result[2] = 0;
    result
}

fn field_value(bytes: &[u8; 2]) -> &[u8] {
    match *bytes {
        [0, _] => &[],
        [_, 0] => &bytes[..1],
        _ => bytes,
    }
}

fn counted(bytes: &[u8; 2]) -> &[u8] {
    let len: u8 = kani::any();
    kani::assume(len <= 2);
    &bytes[..usize::from(len)]
}

#[kani::proof]
fn bpm_tree_publication_follows() {
    let tree_id = kani::any();
    let previous_tree_id = kani::any();
    let parent = kani::any();
    let previous_manifest = kani::any();
    let manifest_bytes = kani::any();
    let manifest = counted(&manifest_bytes);
    let p = TreePublication {
        tree_id: field(&tree_id),
        parent_manifest_digest: field(&parent),
        generation: kani::any(),
        base_seq: kani::any(),
        head_seq: kani::any(),
        ..TreePublication::default()
    };
    let s = TreeState {
        tree_id: field(&previous_tree_id),
        manifest_digest: field(&previous_manifest),
        generation: kani::any(),
        last_seq: kani::any(),
        ..TreeState::default()
    };
    let have_state: bool = kani::any();
    let previous = field_value(&previous_manifest);
    let parent = field_value(&parent);

    let cursor = if have_state { s.last_seq } else { 0 };
    let base_needs_walk = if have_state {
        p.base_seq > cursor
    } else {
        p.base_seq != 0
    };
    let tree_matches = field_value(&tree_id) == field_value(&previous_tree_id);
    let same_manifest = previous == manifest;
    let advance = i128::from(p.generation) - i128::from(s.generation);
    let known_parent = parent.is_empty() || parent == previous;
    let extends_history =
        p.head_seq >= cursor && (same_manifest || (advance > 0 && (advance > 1 || known_parent)));
    let expected = match (have_state, tree_matches, extends_history, base_needs_walk) {
        (true, false, _, _) => -EINVAL,
        (true, true, false, _) => -ERANGE,
        (_, _, _, true) => FOLLOWS_WALK,
        _ => 0,
    };

    let actual = publication_follows(&p, have_state.then_some(&s), manifest);
    assert_eq!(actual, expected);
    kani::cover!(!have_state && actual == 0);
    kani::cover!(!have_state && actual == FOLLOWS_WALK);
    kani::cover!(have_state && actual == -EINVAL);
    kani::cover!(have_state && actual == FOLLOWS_WALK);
    kani::cover!(have_state && actual == 0 && p.head_seq == cursor);
    kani::cover!(have_state && actual == 0 && same_manifest && advance < 0);
    kani::cover!(
        have_state
            && tree_matches
            && p.head_seq >= cursor
            && !same_manifest
            && advance == 1
            && !known_parent
            && actual == -ERANGE
    );
}

#[kani::proof]
fn bpm_tree_segment_precedes() {
    let predecessor_tree = kani::any();
    let successor_tree = kani::any();
    let predecessor_digest = kani::any();
    let successor_digest = kani::any();
    let predecessor_digest = counted(&predecessor_digest);
    let pred = TreePublication {
        tree_id: field(&predecessor_tree),
        generation: kani::any(),
        head_seq: kani::any(),
        ..TreePublication::default()
    };
    let succ = TreePublication {
        tree_id: field(&successor_tree),
        segment_manifest_digest: field(&successor_digest),
        generation: kani::any(),
        base_seq: kani::any(),
        ..TreePublication::default()
    };
    let same_tree = field_value(&predecessor_tree) == field_value(&successor_tree);
    let named_segment = field_value(&successor_digest) == predecessor_digest;
    let candidate = (pred.head_seq, true, true, true);
    let required = (
        succ.base_seq,
        succ.base_seq > 0 && pred.generation < succ.generation,
        same_tree,
        named_segment,
    );
    let expected = if candidate == required { 0 } else { -ERANGE };

    let actual = segment_precedes(&pred, predecessor_digest, &succ);
    assert_eq!(actual, expected);
    kani::cover!(actual == 0);
    kani::cover!(actual == -ERANGE);
}

#[kani::proof]
fn bpm_tree_walk_within() {
    let base: i64 = kani::any();
    let cursor: i64 = kani::any();
    let distance = i128::from(base) - i128::from(cursor);
    let limit = i128::from(if cursor == 0 {
        MAX_JOIN_OPS
    } else {
        MAX_WALK_OPS
    });
    let expected = match (base >= 0 && cursor >= 0, distance <= limit) {
        (false, _) => -EINVAL,
        (true, true) => 0,
        (true, false) => -E2BIG,
    };

    let actual = walk_within(base, cursor);
    assert_eq!(actual, expected);
    kani::cover!(actual == -EINVAL);
    kani::cover!(cursor == 0 && distance == limit && actual == 0);
    kani::cover!(cursor == 0 && distance == limit + 1 && actual == -E2BIG);
    kani::cover!(cursor > 0 && distance == limit && actual == 0);
    kani::cover!(cursor > 0 && distance == limit + 1 && actual == -E2BIG);
    kani::cover!(base < cursor && actual == 0);
}
