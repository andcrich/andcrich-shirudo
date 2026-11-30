// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{
    contains, digits, find, name_glob_match, name_has_suffix, parse_s64, parse_u64, parse_x64,
    sanitize, strscpy, utf8_width,
};
use crate::errno::{E2BIG, EINVAL, ERANGE};

// A wildcard definition filled from the ends. A literal consumes its
// own byte, ? consumes one byte, and * consumes none or one followed
// by the same pattern position. This is independent of the matcher.
fn defined_glob_match(pattern: &[u8], name: &[u8]) -> bool {
    let mut rest = [[false; 6]; 6];
    for i in 0..=name.len() {
        rest[pattern.len()][i] = i == name.len();
    }
    for p in (0..pattern.len()).rev() {
        for i in (0..=name.len()).rev() {
            rest[p][i] = if pattern[p] == b'*' {
                rest[p + 1][i] || (i < name.len() && rest[p][i + 1])
            } else {
                i < name.len()
                    && rest[p + 1][i + 1]
                    && (pattern[p] == b'?' || pattern[p] == name[i])
            };
        }
    }
    rest[0][0]
}

#[kani::proof]
#[kani::unwind(17)]
fn string_glob() {
    let pattern: [u8; 5] = kani::any();
    let name: [u8; 5] = kani::any();
    let pattern_len: usize = kani::any();
    let name_len: usize = kani::any();
    kani::assume(pattern_len <= pattern.len());
    kani::assume(name_len <= name.len());
    for i in 0..pattern.len() {
        if i < pattern_len {
            kani::assume(pattern[i] != 0);
        }
    }
    let pattern = &pattern[..pattern_len];
    let name = &name[..name_len];
    let dots = matches!(name, b"." | b"..");
    let expected = !dots && defined_glob_match(pattern, name);
    let actual = name_glob_match(pattern, name);
    assert_eq!(actual, expected);
    kani::cover!(actual && !pattern.contains(&b'*') && !pattern.contains(&b'?'));
    kani::cover!(!actual && !dots);
    kani::cover!(actual && pattern.contains(&b'?'));
    kani::cover!(actual && pattern.contains(&b'*') && name.is_empty());
    kani::cover!(actual && pattern.contains(&b'*') && !name.is_empty());
    kani::cover!(dots && !actual);
}

// Main's string-suffix harness covered names of at most six bytes and
// suffixes of at most three. A suffix needs a nonempty stem.
#[kani::proof]
fn string_suffix() {
    let name: [u8; 6] = kani::any();
    let suffix: [u8; 3] = kani::any();
    let name_len: usize = kani::any();
    let suffix_len: usize = kani::any();
    kani::assume(name_len <= name.len());
    kani::assume(suffix_len <= suffix.len());

    let mut expected = name_len > suffix_len;
    if expected {
        for i in 0..suffix.len() {
            if i < suffix_len && name[name_len - suffix_len + i] != suffix[i] {
                expected = false;
            }
        }
    }
    assert_eq!(
        name_has_suffix(&name[..name_len], &suffix[..suffix_len]),
        expected
    );
}

// Main's string-copy harness checked complete and truncated copies with
// source and destination lengths up to eight bytes.
#[kani::proof]
fn string_copy() {
    let src: [u8; 8] = kani::any();
    let mut dst: [u8; 8] = kani::any();
    let before = dst;
    let src_len: usize = kani::any();
    let dst_len: usize = kani::any();
    kani::assume(src_len <= src.len());
    kani::assume(dst_len <= dst.len());

    let result = strscpy(&mut dst[..dst_len], &src[..src_len]);
    let expected = if dst_len == 0 || src_len >= dst_len {
        Err(-E2BIG)
    } else {
        Ok(src_len)
    };
    assert_eq!(result, expected);

    let copied = if dst_len == 0 {
        0
    } else {
        src_len.min(dst_len - 1)
    };
    for i in 0..dst.len() {
        if i < copied {
            assert_eq!(dst[i], src[i]);
        } else if i == copied && dst_len > 0 {
            assert_eq!(dst[i], 0);
        } else {
            assert_eq!(dst[i], before[i]);
        }
    }
}

// Table 3-7 of the Unicode Standard, stated by its allowed byte ranges.
// This is separate from utf8_width's code point calculation.
fn utf8_table(s: &[u8]) -> usize {
    let Some(&first) = s.first() else { return 0 };
    let tail = |n: usize| s.get(n).is_some_and(|&b| (0x80..=0xbf).contains(&b));
    match first {
        0x00..=0x7f => 1,
        0xc2..=0xdf if tail(1) => 2,
        0xe0 if s.get(1).is_some_and(|&b| (0xa0..=0xbf).contains(&b)) && tail(2) => 3,
        0xe1..=0xec | 0xee..=0xef if tail(1) && tail(2) => 3,
        0xed if s.get(1).is_some_and(|&b| (0x80..=0x9f).contains(&b)) && tail(2) => 3,
        0xf0 if s.get(1).is_some_and(|&b| (0x90..=0xbf).contains(&b)) && tail(2) && tail(3) => 4,
        0xf1..=0xf3 if tail(1) && tail(2) && tail(3) => 4,
        0xf4 if s.get(1).is_some_and(|&b| (0x80..=0x8f).contains(&b)) && tail(2) && tail(3) => 4,
        _ => 0,
    }
}

// Four bytes contain every UTF-8 sequence. The fifth byte checks that
// a longer suffix cannot change the width of a complete first sequence.
#[kani::proof]
fn string_utf8() {
    let bytes: [u8; 5] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 4);
    assert_eq!(utf8_width(&bytes[..len]), utf8_table(&bytes[..len]));
    assert_eq!(utf8_width(&bytes[..4]), utf8_width(&bytes));
}

// Unicode Table 3-7 decides the width before the display rule decides
// whether a whole character is kept. This model reads only the original text.
fn sanitize_reference(input: &[u8; 6], len: usize, lines: bool) -> [u8; 6] {
    let mut output = *input;
    let mut at = 0;
    while at < len {
        let width = utf8_table(&input[at..len]);
        let keep = match width {
            0 => false,
            1 => {
                let c = input[at];
                (c >= 0x20 && c != 0x7f)
                    || (lines
                        && (matches!(c, b'\t' | b'\n')
                            || (c == b'\r' && at + 1 < len && input[at + 1] == b'\n')))
            }
            2 => input[at] != 0xc2 || input[at + 1] >= 0xa0,
            _ => true,
        };
        let count = width.max(1);
        if !keep {
            output[at..at + count].fill(b'?');
        }
        at += count;
    }
    output
}

#[kani::proof]
#[kani::unwind(8)]
fn string_sanitize() {
    let before: [u8; 6] = kani::any();
    let len: usize = kani::any();
    let lines: bool = kani::any();
    kani::assume(len <= before.len());

    let expected = sanitize_reference(&before, len, lines);
    let mut actual = before;
    sanitize(&mut actual[..len], lines);
    assert_eq!(actual, expected);

    kani::cover!(len >= 1 && before[0] == 0x80 && actual[0] == b'?');
    kani::cover!(
        len >= 2
            && before[0] == 0xc2
            && before[1] == 0x80
            && actual[0] == b'?'
            && actual[1] == b'?'
    );
    kani::cover!(
        len >= 2
            && before[0] == 0xc2
            && before[1] == 0xa0
            && actual[0] == 0xc2
            && actual[1] == 0xa0
    );
    kani::cover!(
        len >= 3
            && before[0] == 0xe2
            && before[1] == 0x82
            && before[2] == 0xac
            && actual[0] == 0xe2
            && actual[1] == 0x82
            && actual[2] == 0xac
    );
    kani::cover!(
        len >= 4
            && before[0] == 0xf0
            && before[1] == 0x90
            && before[2] == 0x80
            && before[3] == 0x80
            && actual[0] == 0xf0
            && actual[1] == 0x90
            && actual[2] == 0x80
            && actual[3] == 0x80
    );
    kani::cover!(
        lines
            && len >= 2
            && before[0] == b'\r'
            && before[1] == b'\n'
            && actual[0] == b'\r'
            && actual[1] == b'\n'
    );
    kani::cover!(
        lines
            && len >= 1
            && before[0] == b'\r'
            && (len == 1 || before[1] != b'\n')
            && actual[0] == b'?'
    );
    kani::cover!(!lines && len >= 1 && before[0] == b'\t' && actual[0] == b'?');
    kani::cover!(!lines && len >= 1 && before[0] == b'\n' && actual[0] == b'?');
}

// The reference enumerates every possible starting position without
// calling windows() or the production search function.
#[kani::proof]
fn string_search() {
    let haystack: [u8; 5] = kani::any();
    let needle: [u8; 2] = kani::any();
    let haystack_len: usize = kani::any();
    let needle_len: usize = kani::any();
    kani::assume(haystack_len <= haystack.len());
    kani::assume(needle_len <= needle.len());

    let expected = if needle_len == 0 {
        Some(0)
    } else {
        let mut first = None;
        for start in 0..=haystack.len() {
            if first.is_none() && start + needle_len <= haystack_len {
                let mut equal = true;
                for offset in 0..needle.len() {
                    if offset < needle_len && haystack[start + offset] != needle[offset] {
                        equal = false;
                    }
                }
                if equal {
                    first = Some(start);
                }
            }
        }
        first
    };
    let haystack = &haystack[..haystack_len];
    let needle = &needle[..needle_len];
    assert_eq!(find(haystack, needle), expected);
    assert_eq!(contains(haystack, needle), expected.is_some());
}

// A 22-byte input reaches beyond every decimal u64 value.
#[kani::proof]
#[kani::unwind(24)]
fn string_leading_digits_22() {
    let bytes: [u8; 22] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());

    let n = digits(&bytes[..len]);
    assert!(n <= len);
    for i in 0..bytes.len() {
        if i < n {
            assert!(matches!(bytes[i], b'0'..=b'9'));
        }
    }
    if n < len {
        assert!(!matches!(bytes[n], b'0'..=b'9'));
    }
    kani::cover!(n == 0 && len > 0);
    kani::cover!(n == len && len == 22);
    kani::cover!(n > 0 && n < len);
}

#[kani::proof]
#[kani::unwind(24)]
fn string_u64_22() {
    let bytes: [u8; 22] = kani::any();
    let len: usize = kani::any();
    let max: u64 = kani::any();
    kani::assume(len <= bytes.len());

    let valid = len > 0 && bytes[..len].iter().all(|&c| matches!(c, b'0'..=b'9'));
    let actual = parse_u64(&bytes[..len], max);
    assert_eq!(matches!(actual, Err(error) if error == -EINVAL), !valid);
    match actual {
        Ok(value) => assert!(value <= max),
        Err(error) => assert!(error == -EINVAL || error == -ERANGE),
    }
    kani::cover!(actual.is_ok());
    kani::cover!(actual == Err(-EINVAL));
    kani::cover!(actual == Err(-ERANGE));
}

#[kani::proof]
#[kani::unwind(24)]
fn string_x64_22() {
    let bytes: [u8; 22] = kani::any();
    let len: usize = kani::any();
    let max: u64 = kani::any();
    kani::assume(len <= bytes.len());

    let valid = len > 0
        && bytes[..len]
            .iter()
            .all(|&c| matches!(c, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F'));
    let actual = parse_x64(&bytes[..len], max);
    assert_eq!(matches!(actual, Err(error) if error == -EINVAL), !valid);
    match actual {
        Ok(value) => assert!(value <= max),
        Err(error) => assert!(error == -EINVAL || error == -ERANGE),
    }
    kani::cover!(actual.is_ok());
    kani::cover!(actual == Err(-EINVAL));
    kani::cover!(actual == Err(-ERANGE));
}

#[kani::proof]
#[kani::unwind(24)]
fn string_s64_22() {
    let bytes: [u8; 22] = kani::any();
    let len: usize = kani::any();
    let min: i64 = kani::any();
    let max: i64 = kani::any();
    kani::assume(len <= bytes.len());

    let negative = len > 0 && bytes[0] == b'-';
    let number = &bytes[usize::from(negative)..len];
    let valid = !number.is_empty() && number.iter().all(|&c| matches!(c, b'0'..=b'9'));
    let actual = parse_s64(&bytes[..len], min, max);
    assert_eq!(matches!(actual, Err(error) if error == -EINVAL), !valid);
    match actual {
        Ok(value) => {
            assert!(value >= min && value <= max);
            assert!(if negative { value <= 0 } else { value >= 0 });
        }
        Err(error) => assert!(error == -EINVAL || error == -ERANGE),
    }
    kani::cover!(actual.is_ok());
    kani::cover!(actual == Err(-EINVAL));
    kani::cover!(actual == Err(-ERANGE));
}

// Shirudo.Number.parse_exact in testing/proofs/lean4/Shirudo/Number.lean
// relates the checked fold to valueFrom. Twenty-two decimal digits fit
// in u128, so this reference calculates the whole value independently.
#[kani::proof]
#[kani::unwind(24)]
fn string_u64_value_22() {
    let bytes: [u8; 22] = kani::any();
    let len: usize = kani::any();
    let max: u64 = kani::any();
    kani::assume(len <= bytes.len());

    let valid = len > 0 && bytes[..len].iter().all(|&c| matches!(c, b'0'..=b'9'));
    let mut value = 0u128;
    if valid {
        for &c in &bytes[..len] {
            value = value * 10 + u128::from(c - b'0');
        }
    }
    let expected = if !valid {
        Err(-EINVAL)
    } else if value > u128::from(max) {
        Err(-ERANGE)
    } else {
        match u64::try_from(value) {
            Ok(number) => Ok(number),
            Err(_) => panic!("value at most max must fit u64"),
        }
    };
    let actual = parse_u64(&bytes[..len], max);
    assert_eq!(actual, expected);
    kani::cover!(len == 20 && &bytes[..20] == b"18446744073709551615" && actual == Ok(u64::MAX));
    kani::cover!(
        len == 20
            && &bytes[..20] == b"18446744073709551616"
            && max == u64::MAX
            && actual == Err(-ERANGE)
    );
    kani::cover!(len == 22 && bytes[0] == b'0' && bytes[1] == b'0' && actual.is_ok());
    kani::cover!(valid && value == u128::from(max) + 1 && actual == Err(-ERANGE));
}

// Twenty-two hex digits fit in u128. The table is independent of
// parse_x64's char conversion.
#[kani::proof]
#[kani::unwind(24)]
fn string_x64_value_22() {
    let bytes: [u8; 22] = kani::any();
    let len: usize = kani::any();
    let max: u64 = kani::any();
    kani::assume(len <= bytes.len());

    let valid = len > 0
        && bytes[..len]
            .iter()
            .all(|&c| matches!(c, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F'));
    let mut value = 0u128;
    if valid {
        for &c in &bytes[..len] {
            let digit = match c {
                b'0'..=b'9' => u128::from(c - b'0'),
                b'a'..=b'f' => u128::from(c - b'a' + 10),
                b'A'..=b'F' => u128::from(c - b'A' + 10),
                _ => panic!("valid hex has no other digit"),
            };
            value = value * 16 + digit;
        }
    }
    let expected = if !valid {
        Err(-EINVAL)
    } else if value > u128::from(max) {
        Err(-ERANGE)
    } else {
        match u64::try_from(value) {
            Ok(number) => Ok(number),
            Err(_) => panic!("value at most max must fit u64"),
        }
    };
    let actual = parse_x64(&bytes[..len], max);
    assert_eq!(actual, expected);
    kani::cover!(len == 16 && &bytes[..16] == b"ffffffffffffffff" && actual == Ok(u64::MAX));
    kani::cover!(
        len == 17
            && &bytes[..17] == b"10000000000000000"
            && max == u64::MAX
            && actual == Err(-ERANGE)
    );
}

#[kani::proof]
#[kani::unwind(24)]
fn string_s64_value_22() {
    let bytes: [u8; 22] = kani::any();
    let len: usize = kani::any();
    let min: i64 = kani::any();
    let max: i64 = kani::any();
    kani::assume(len <= bytes.len());

    let negative = len > 0 && bytes[0] == b'-';
    let number = &bytes[usize::from(negative)..len];
    let valid = !number.is_empty() && number.iter().all(|&c| matches!(c, b'0'..=b'9'));
    let mut magnitude = 0u128;
    if valid {
        for &c in number {
            magnitude = magnitude * 10 + u128::from(c - b'0');
        }
    }
    let signed = match i128::try_from(magnitude) {
        Ok(value) if negative => -value,
        Ok(value) => value,
        Err(_) => panic!("22 decimal digits must fit i128"),
    };
    let expected = if !valid {
        Err(-EINVAL)
    } else if signed < i128::from(min)
        || signed > i128::from(max)
        || signed < i128::from(i64::MIN)
        || signed > i128::from(i64::MAX)
    {
        Err(-ERANGE)
    } else {
        match i64::try_from(signed) {
            Ok(value) => Ok(value),
            Err(_) => panic!("range-checked number must fit i64"),
        }
    };
    let actual = parse_s64(&bytes[..len], min, max);
    assert_eq!(actual, expected);
    kani::cover!(len == 20 && &bytes[..20] == b"-9223372036854775808" && actual == Ok(i64::MIN));
    kani::cover!(len == 19 && &bytes[..19] == b"9223372036854775807" && actual == Ok(i64::MAX));
    kani::cover!(len == 1 && bytes[0] == b'-' && actual == Err(-EINVAL));
}

// Shirudo.Number.valueFrom in Number.lean folds digits as value * base
// + digit. Inputs of at most four bytes cannot overflow u64.
#[kani::proof]
fn string_number_model() {
    let bytes: [u8; 4] = kani::any();
    let len: usize = kani::any();
    let max: u64 = kani::any();
    let hex: bool = kani::any();
    kani::assume(len <= bytes.len());

    let mut value = 0u64;
    let mut valid = len != 0;
    let base = if hex { 16u64 } else { 10u64 };
    for &c in &bytes[..len] {
        let digit = match c {
            b'0'..=b'9' => Some(u64::from(c - b'0')),
            b'a'..=b'f' if hex => Some(u64::from(c - b'a') + 10),
            b'A'..=b'F' if hex => Some(u64::from(c - b'A') + 10),
            _ => None,
        };
        if let Some(digit) = digit {
            value = value * base + digit;
        } else {
            valid = false;
        }
    }
    let expected = if !valid {
        Err(-EINVAL)
    } else if value > max {
        Err(-ERANGE)
    } else {
        Ok(value)
    };
    let actual = if hex {
        parse_x64(&bytes[..len], max)
    } else {
        parse_u64(&bytes[..len], max)
    };
    assert_eq!(actual, expected);
}
