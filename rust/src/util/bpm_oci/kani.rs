// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{copy_string, digest_matches, name_ok, package_name_ok, trim, version_ok};
use crate::errno::E2BIG;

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

fn blank(c: u8) -> bool {
    c == b' ' || (b'\t'..=b'\r').contains(&c)
}

fn trim_bounds(s: &[u8]) -> (usize, usize) {
    let mut first = 0;
    while first < s.len() && blank(s[first]) {
        first += 1;
    }
    let mut last = s.len();
    while last > first && blank(s[last - 1]) {
        last -= 1;
    }
    (first, last)
}

#[kani::proof]
#[kani::unwind(9)]
fn bpm_oci_trim() {
    let raw: [u8; 6] = kani::any();
    let len: u8 = kani::any();
    let cap: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len() && cap <= 4);
    let s = &raw[..usize::from(len)];
    kani::assume(!s.contains(&0));
    let (first, last) = trim_bounds(s);
    let mut out = [0xa5; 4];
    let rc = trim(s, &mut out[..usize::from(cap)]);
    if cap == 0 {
        assert_eq!(rc, Err(-E2BIG));
        assert_eq!(out, [0xa5; 4]);
        return;
    }
    let copied = (last - first).min(usize::from(cap) - 1);
    assert_eq!(
        rc,
        if copied == last - first {
            Ok(())
        } else {
            Err(-E2BIG)
        }
    );
    assert_eq!(&out[..copied], &s[first..first + copied]);
    assert_eq!(out[copied], 0);
}

#[kani::proof]
#[kani::unwind(9)]
fn bpm_oci_copy_string() {
    let raw: [u8; 6] = kani::any();
    let len: u8 = kani::any();
    let cap: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len() && cap > 0 && cap <= 4);
    let s = &raw[..usize::from(len)];
    kani::assume(!s.contains(&0));
    let mut out = [0xa5; 4];
    copy_string(&mut out[..usize::from(cap)], s);
    let copied = s.len().min(usize::from(cap) - 1);
    assert_eq!(&out[..copied], &s[..copied]);
    assert_eq!(out[copied], 0);
}

fn lower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        c - b'A' + b'a'
    } else {
        c
    }
}

fn expected_digest(want: &[u8], hex: &[u8]) -> bool {
    if want.len() != hex.len() + 7 || &want[..7] != b"sha256:" {
        return false;
    }
    for i in 0..hex.len() {
        if lower(want[7 + i]) != lower(hex[i]) {
            return false;
        }
    }
    true
}

#[kani::proof]
#[kani::unwind(16)]
fn bpm_oci_digest_matches() {
    let want: [u8; 13] = kani::any();
    let hex: [u8; 6] = kani::any();
    let want_len: u8 = kani::any();
    let hex_len: u8 = kani::any();
    kani::assume(usize::from(want_len) <= want.len() && usize::from(hex_len) <= hex.len());
    let want = &want[..usize::from(want_len)];
    let hex = &hex[..usize::from(hex_len)];
    kani::assume(!want.contains(&0) && !hex.contains(&0));
    assert_eq!(digest_matches(want, hex), expected_digest(want, hex));
    assert!(!digest_matches(&[], hex));
}
