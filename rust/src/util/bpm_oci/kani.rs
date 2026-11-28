// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{name_ok, package_name_ok, version_ok};

// The BPM name grammar allows ASCII letters, digits, dot, underscore and
// dash. Versions also allow plus. A name has 1 to 127 bytes.
fn allowed(c: u8, plus: bool) -> bool {
    c.is_ascii_alphabetic()
        || (b'0'..=b'9').contains(&c)
        || matches!(c, b'.' | b'_' | b'-')
        || (plus && c == b'+')
}

fn name_grammar(s: &[u8], plus: bool) -> bool {
    if s.is_empty() || s.len() >= 128 || s[0] == b'.' {
        return false;
    }
    for &c in s {
        if !allowed(c, plus) {
            return false;
        }
    }
    true
}

fn package_grammar(s: &[u8]) -> bool {
    if s.is_empty() || s.len() >= 128 || !s[0].is_ascii_alphanumeric() {
        return false;
    }
    for &c in s {
        if !allowed(c, false) {
            return false;
        }
    }
    true
}

#[kani::proof]
#[kani::unwind(131)]
fn bpm_name_full() {
    let raw: [u8; 129] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let name = &raw[..usize::from(len)];
    assert_eq!(name_ok(name), name_grammar(name, false));
}

#[kani::proof]
#[kani::unwind(131)]
fn bpm_version_full() {
    let raw: [u8; 129] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let name = &raw[..usize::from(len)];
    assert_eq!(version_ok(name), name_grammar(name, true));
}

#[kani::proof]
#[kani::unwind(131)]
fn bpm_package_name_full() {
    let raw: [u8; 129] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let name = &raw[..usize::from(len)];
    assert_eq!(package_name_ok(name), package_grammar(name));
}
