// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;

#[test]
fn prepare_matches_name_and_version_up_to_the_nul() {
    let mut installed = BpmStateEntry::new();
    installed.name[..3].copy_from_slice(b"fix");
    installed.name[4] = b'x';
    installed.version[0] = b'1';
    installed.version[2] = b'x';
    let mut next = BpmStateEntry::new();
    next.name[..3].copy_from_slice(b"fix");
    next.version[0] = b'1';
    let mut state = vec![installed];

    assert_eq!(
        package_resume_entry(&mut state, None, &next, PendingPhase::Prepare),
        Err(-ESTALE)
    );
    assert_eq!(state.len(), 1);
    assert_eq!(state[0].name[4], b'x');
    assert_eq!(state[0].version[2], b'x');
}
