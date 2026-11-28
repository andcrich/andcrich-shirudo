// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::entry_name;

#[kani::proof]
#[kani::unwind(12)]
fn bpm_beefile_member_join() {
    let top: [u8; 2] = kani::any();
    let raw: [u8; 6] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let member = &raw[..usize::from(len)];
    let path = entry_name(&top, member);
    kani::cover!(member.len() == 6);
    assert!(path.is_ok());
    if let Ok(path) = path {
        assert_eq!(path.len(), 3 + member.len());
        assert_eq!(&path[..2], &top);
        assert_eq!(path[2], b'/');
        assert_eq!(&path[3..], member);
    }
}

// The same independent relative-path model used by bpm_archive_relative.
fn dot_component(name: &[u8], at: usize) -> bool {
    if at > 0 && name[at - 1] != b'/' {
        return false;
    }
    let rest = &name[at..];
    (rest.starts_with(b".") && (rest.len() == 1 || rest[1] == b'/'))
        || (rest.starts_with(b"..") && (rest.len() == 2 || rest[2] == b'/'))
}

fn expected_relative(name: &[u8]) -> bool {
    if name.is_empty() || name[0] == b'/' {
        return false;
    }
    for at in 0..name.len() {
        if name[at] == b'/' && at + 1 < name.len() && name[at + 1] == b'/' {
            return false;
        }
        if dot_component(name, at) {
            return false;
        }
    }
    true
}

#[kani::proof]
#[kani::unwind(32)]
fn bpm_beefile_member_path() {
    let top: [u8; 2] = kani::any();
    let raw: [u8; 6] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let member = &raw[..usize::from(len)];
    kani::assume(!top.contains(&0) && !member.contains(&0));
    kani::assume(expected_relative(&top) && !top.ends_with(b"/"));
    kani::assume(member.is_empty() || (expected_relative(member) && !member.ends_with(b"/")));
    let mut path = [0u8; 9];
    path[..2].copy_from_slice(&top);
    path[2] = b'/';
    path[3..3 + member.len()].copy_from_slice(member);
    kani::cover!(!member.is_empty());
    assert!(expected_relative(&path[..3 + member.len()]));
}
