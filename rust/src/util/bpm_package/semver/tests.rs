// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::parse_core;

#[test]
fn core_has_three_numeric_parts_and_leaves_the_suffix() {
    assert_eq!(parse_core(b"0.1.2"), Some(([0, 1, 2], 5)));
    assert_eq!(parse_core(b"1.2.3-rc"), Some(([1, 2, 3], 5)));
    assert_eq!(parse_core(b"1.2.3+build"), Some(([1, 2, 3], 5)));
    assert_eq!(parse_core(b"1.2.3.4"), Some(([1, 2, 3], 5)));
    assert_eq!(
        parse_core(b"18446744073709551615.0.0"),
        Some(([u64::MAX, 0, 0], 24))
    );
}

#[test]
fn core_refuses_missing_zero_padded_and_overflowing_parts() {
    for version in [
        b"".as_slice(),
        b"1",
        b"1.2",
        b".1.2",
        b"1..2",
        b"1.2.",
        b"a.1.2",
        b"1.x.3",
        b"01.2.3",
        b"1.02.3",
        b"1.2.03",
        b"18446744073709551616.0.0",
        b"0.18446744073709551616.0",
        b"0.0.18446744073709551616",
    ] {
        assert_eq!(parse_core(version), None, "{version:?}");
    }
}

#[test]
fn prerelease_slice_ends_before_build_metadata() {
    let input = b"1.2.3-rc.1+build";
    let Some(version) = super::parse(input) else {
        panic!("valid version was refused");
    };
    assert_eq!(version.pre, b"rc.1");
    assert!(core::ptr::eq(version.pre, &input[6..10]));
}
