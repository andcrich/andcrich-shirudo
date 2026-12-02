// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::path_valid;

// Main's image-path harness at 36d6243ed, image_path_valid().
#[kani::proof]
#[kani::unwind(10)]
fn image_bootstrap_path_valid() {
    let path: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= path.len());
    let path = &path[..len];

    let accepted = path_valid(path);
    if len <= 1 || path[0] != b'/' {
        assert!(!accepted);
        kani::cover!(!accepted);
        return;
    }
    let mut plain = !path.ends_with(b"/");
    let mut safe = true;
    for at in 1..len {
        if path[at - 1] != b'/' {
            continue;
        }
        let first = path[at];
        let second = path.get(at + 1).copied().unwrap_or(b'/');
        let third = path.get(at + 2).copied().unwrap_or(b'/');
        let parent = first == b'.' && second == b'.' && third == b'/';
        safe &= first != b'/' && !parent;
        plain &= first != b'/' && !parent && !(first == b'.' && second == b'/');
    }
    assert!(!accepted || safe);
    assert!(!plain || accepted);
    kani::cover!(plain && accepted);
    kani::cover!(!safe && !accepted);
    kani::cover!(path.ends_with(b"/") && accepted);
}
