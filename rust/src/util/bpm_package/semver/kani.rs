// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{identifiers, parse, parse_core};

// Two dots leave at most nine digits in a field at the 11-byte bound.
// The longer overflow cases are unit tests, not part of this proof.
fn number(s: &[u8]) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s[0] == b'0') {
        return None;
    }
    let mut value = 0u64;
    for &byte in s {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u64::from(byte - b'0');
    }
    Some(value)
}

// Find the two separators first, then validate the three fields. This
// models the core grammar independently of the parser's digit-run walk.
fn expected_core(s: &[u8]) -> Option<([u64; 3], usize)> {
    let first = s.iter().position(|&byte| byte == b'.')?;
    let second = s[first + 1..].iter().position(|&byte| byte == b'.')? + first + 1;
    let mut end = second + 1;
    while end < s.len() && s[end].is_ascii_digit() {
        end += 1;
    }
    Some((
        [
            number(&s[..first])?,
            number(&s[first + 1..second])?,
            number(&s[second + 1..end])?,
        ],
        end,
    ))
}

#[kani::proof]
#[kani::unwind(16)]
fn bpm_semver_core() {
    let raw: [u8; 11] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let input = &raw[..usize::from(len)];
    let parsed = parse_core(input);
    let expected = expected_core(input);

    kani::cover!(parsed.is_some());
    kani::cover!(parsed.is_none());
    kani::cover!(parsed.is_some_and(|(_, end)| end < input.len()));
    assert_eq!(parsed.is_some(), expected.is_some());
    if let (Some((actual, actual_end)), Some((want, want_end))) = (parsed, expected) {
        assert_eq!(actual_end, want_end);
        for i in 0..3 {
            assert_eq!(actual[i], want[i]);
        }
    }
}

// A one-pass grammar model keeps the current field's length, first
// byte and whether every byte so far is a digit.
fn expected_identifiers(s: &[u8], prerelease: bool) -> bool {
    let mut field_len = 0;
    let mut first_zero = false;
    let mut numeric = true;

    for &byte in s {
        if byte == b'.' {
            if field_len == 0 || (prerelease && first_zero && numeric && field_len > 1) {
                return false;
            }
            field_len = 0;
            first_zero = false;
            numeric = true;
            continue;
        }
        if !byte.is_ascii_alphanumeric() && byte != b'-' {
            return false;
        }
        if field_len == 0 {
            first_zero = byte == b'0';
        }
        field_len += 1;
        numeric &= byte.is_ascii_digit();
    }
    field_len > 0 && !(prerelease && first_zero && numeric && field_len > 1)
}

fn check_identifiers<const PRERELEASE: bool>() {
    let raw: [u8; 11] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let input = &raw[..usize::from(len)];
    let actual = super::identifiers(input, PRERELEASE);
    let expected = expected_identifiers(input, PRERELEASE);

    kani::cover!(actual);
    kani::cover!(!actual);
    assert_eq!(actual, expected);
}

#[kani::proof]
#[kani::unwind(16)]
fn bpm_semver_prerelease_identifiers() {
    check_identifiers::<true>();
}

#[kani::proof]
#[kani::unwind(16)]
fn bpm_semver_build_identifiers() {
    check_identifiers::<false>();
}

// The two stub targets are proved separately at this same bound.
fn stub_core(s: &[u8]) -> Option<([u64; 3], usize)> {
    expected_core(s)
}

fn stub_identifiers(s: &[u8], prerelease: bool) -> bool {
    expected_identifiers(s, prerelease)
}

// Find the suffix separators independently of parse()'s control flow.
fn expected_version(s: &[u8]) -> Option<([u64; 3], Option<(usize, usize)>)> {
    let (core, core_end) = expected_core(s)?;
    let plus = s.iter().position(|&byte| byte == b'+').unwrap_or(s.len());
    let minus = s[..plus]
        .iter()
        .position(|&byte| byte == b'-')
        .unwrap_or(plus);
    if core_end != minus {
        return None;
    }
    let pre = if minus < plus {
        let start = minus + 1;
        if !expected_identifiers(&s[start..plus], true) {
            return None;
        }
        Some((start, plus))
    } else {
        None
    };
    if plus < s.len() && !expected_identifiers(&s[plus + 1..], false) {
        return None;
    }
    Some((core, pre))
}

#[kani::proof]
#[kani::unwind(16)]
#[kani::stub(parse_core, stub_core)]
#[kani::stub(identifiers, stub_identifiers)]
fn bpm_semver_valid() {
    let raw: [u8; 11] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let input = &raw[..usize::from(len)];
    let actual = parse(input);
    let expected = expected_version(input);

    kani::cover!(actual.is_some());
    kani::cover!(actual.is_none());
    kani::cover!(actual.as_ref().is_some_and(|v| !v.pre.is_empty()));
    kani::cover!(actual.is_some() && input.contains(&b'+'));
    kani::cover!(actual.as_ref().is_some_and(|v| !v.pre.is_empty()) && input.contains(&b'+'));
    assert_eq!(actual.is_some(), expected.is_some());
    if actual.is_some() {
        assert!(input.first().is_some_and(u8::is_ascii_digit));
        assert!(
            input.iter().all(|&byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+')
            })
        );
    }
    if let (Some(version), Some((core, pre))) = (actual, expected) {
        for (part, want) in version.core.iter().zip(core.iter()) {
            assert_eq!(part, want);
        }
        if let Some((start, end)) = pre {
            assert!(core::ptr::eq(version.pre, &input[start..end]));
        } else {
            assert!(version.pre.is_empty());
        }
    }
}
