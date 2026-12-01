// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{
    At, MAX_ENTRIES, MAX_POLICIES, MAX_RODATA, MAX_VALUE, STRING_MAX, Spec, bare_key, fix_id_ok,
    header, name_ok, parse_array_element, parse_string, parse_string_array,
    parse_string_array_with, parse_value, raw_array_element, strip_comment, table_slot, target_ok,
    trim,
};
use crate::errno::{E2BIG, EINVAL, ENAMETOOLONG};
use crate::util::bpm_oci::package_name_ok;
use crate::util::bpm_package::archive_rel_ok;
use core::ffi::c_int;

fn check_table_slot<const MAX: usize>() {
    let count: usize = kani::any();
    kani::assume(count <= MAX);
    let expected = if count == MAX { Err(-E2BIG) } else { Ok(count) };
    kani::cover!(count < MAX);
    kani::cover!(count == MAX);
    assert_eq!(table_slot(count, MAX), expected);
}

#[kani::proof]
fn bpm_beefile_table_entries() {
    check_table_slot::<MAX_ENTRIES>();
}

#[kani::proof]
fn bpm_beefile_table_rodata() {
    check_table_slot::<MAX_RODATA>();
}

#[kani::proof]
fn bpm_beefile_table_policies() {
    check_table_slot::<MAX_POLICIES>();
}

#[kani::proof]
#[kani::unwind(55)]
fn bpm_beefile_stray_tables() {
    let mut spec = Spec::default();
    let mut section = Vec::new();
    let mut at = At::Nothing;
    let mut owner = None;
    let mut tree_section = false;

    assert_eq!(
        header(
            &mut spec,
            b"[[upatches.rodata]]",
            &mut section,
            &mut at,
            &mut owner,
            &mut tree_section,
        ),
        Err(-E2BIG)
    );
    assert!(spec.upatches.is_empty());
    assert_eq!(
        header(
            &mut spec,
            b"[[upatches.policy]]",
            &mut section,
            &mut at,
            &mut owner,
            &mut tree_section,
        ),
        Err(-E2BIG)
    );
    assert!(spec.upatches.is_empty());
    assert_eq!(
        header(
            &mut spec,
            b"[upatches.tree]",
            &mut section,
            &mut at,
            &mut owner,
            &mut tree_section,
        ),
        Err(-EINVAL)
    );
    assert!(spec.upatches.is_empty());
}

#[kani::proof]
#[kani::unwind(12)]
fn bpm_beefile_target_path() {
    let raw: [u8; 8] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let target = &raw[..usize::from(len)];
    kani::assume(!target.contains(&0));
    let expected = archive_rel_ok(target) && !target.ends_with(b"/");
    assert_eq!(target_ok(target), expected);
}

#[kani::proof]
#[kani::unwind(131)]
fn bpm_beefile_name_matches_registry() {
    let raw: [u8; 129] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let name = &raw[..usize::from(len)];
    assert_eq!(name_ok(name), package_name_ok(name));
}

#[kani::proof]
#[kani::unwind(4)]
fn bpm_beefile_fix_id() {
    let raw: [u8; 2] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let id = &raw[..usize::from(len)];
    let expected = !id.is_empty()
        && id.iter().all(|&c| {
            c.is_ascii_alphanumeric() || c == b'.' || c == b'_' || c == b':' || c == b'-'
        });
    assert_eq!(fix_id_ok(id), expected);
}

fn bare_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

#[kani::proof]
#[kani::unwind(13)]
fn bpm_beefile_bare_key() {
    let raw: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    let dots: bool = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let key = &raw[..usize::from(len)];

    let expected = if dots {
        key.split(|&c| c == b'.')
            .all(|part| !part.is_empty() && part.iter().copied().all(bare_char))
    } else {
        !key.is_empty() && key.iter().copied().all(bare_char)
    };
    assert_eq!(bare_key(key, dots), expected);
}

// Model quotes with three states instead of the parser's flags.
fn comment_end(line: &[u8]) -> usize {
    let mut mode = 0u8; // outside, basic string, literal string
    let mut escaped = false;
    for (i, &c) in line.iter().enumerate() {
        match mode {
            1 if escaped => escaped = false,
            1 if c == b'\\' => escaped = true,
            1 if c == b'"' => mode = 0,
            2 if c == b'\'' => mode = 0,
            0 if c == b'"' => mode = 1,
            0 if c == b'\'' => mode = 2,
            0 if c == b'#' => return i,
            _ => {}
        }
    }
    line.len()
}

#[kani::proof]
#[kani::unwind(12)]
fn bpm_beefile_comment_cut() {
    let raw: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let line = &raw[..usize::from(len)];
    kani::cover!(comment_end(line) < line.len());
    assert_eq!(strip_comment(line), &line[..comment_end(line)]);
}

#[kani::proof]
#[kani::unwind(16)]
fn bpm_beefile_comment_string_kept() {
    let raw: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    let tail: [u8; 2] = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let value = &raw[..usize::from(len)];
    kani::assume(parse_string(value, 11).is_ok());

    let mut line = [0u8; 13];
    line[..value.len()].copy_from_slice(value);
    line[value.len()] = b'#';
    line[value.len() + 1..value.len() + 3].copy_from_slice(&tail);
    kani::cover!(value.len() == 10);
    assert_eq!(strip_comment(&line[..value.len() + 3]), value);
}

fn c_blank(c: u8) -> bool {
    c == b' ' || (b'\t'..=b'\r').contains(&c)
}

#[kani::proof]
#[kani::unwind(12)]
fn bpm_beefile_trim_line() {
    let raw: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let line = &raw[..usize::from(len)];
    let mut first = 0;
    while first < line.len() && c_blank(line[first]) {
        first += 1;
    }
    let mut last = line.len();
    while last > first && c_blank(line[last - 1]) {
        last -= 1;
    }
    assert_eq!(trim(line), &line[first..last]);
}

fn literal_value(value: &[u8], cap: usize) -> Result<&[u8], i32> {
    let start = value
        .iter()
        .position(|&c| !c_blank(c))
        .unwrap_or(value.len());
    if value.get(start) != Some(&b'\'') {
        return Err(-EINVAL);
    }
    let rest = &value[start + 1..];
    let end = rest.iter().position(|&c| c == b'\'');
    let body_len = end.unwrap_or(rest.len());
    if body_len > 0 && body_len >= cap {
        return Err(-ENAMETOOLONG);
    }
    let end = end.ok_or(-EINVAL)?;
    let body = &rest[..end];
    if rest[end + 1..].iter().any(|&c| !c_blank(c)) {
        return Err(-EINVAL);
    }
    Ok(body)
}

#[kani::proof]
#[kani::unwind(15)]
fn bpm_beefile_literal_string() {
    let raw: [u8; 12] = kani::any();
    let len: u8 = kani::any();
    let cap: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len() && cap <= 13);
    let value = &raw[..usize::from(len)];
    let start = value
        .iter()
        .position(|&c| !c_blank(c))
        .unwrap_or(value.len());
    kani::assume(value.get(start) == Some(&b'\''));

    let expected = literal_value(value, usize::from(cap));
    let result = parse_string(value, usize::from(cap));
    kani::cover!(result.is_ok());
    kani::cover!(result == Err(-ENAMETOOLONG));
    match result {
        Ok(actual) => {
            assert!(expected.is_ok());
            if let Ok(body) = expected {
                assert_eq!(actual.as_slice(), body);
            }
        }
        Err(err) => assert_eq!(expected, Err(err)),
    }
}

fn basic_value(value: &[u8], cap: usize) -> Result<(usize, [u8; 12]), i32> {
    let start = value
        .iter()
        .position(|&c| !c_blank(c))
        .unwrap_or(value.len());
    if value.get(start) != Some(&b'"') {
        return Err(-EINVAL);
    }
    let mut out = [0u8; 12];
    let mut n = 0;
    let mut i = start + 1;
    let mut closed = false;
    while i < value.len() {
        let mut c = value[i];
        i += 1;
        if c == b'"' {
            closed = true;
            break;
        }
        if c == b'\\' {
            if i == value.len() {
                return Err(-EINVAL);
            }
            c = match value[i] {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'\\' => b'\\',
                b'"' => b'"',
                _ => return Err(-EINVAL),
            };
            i += 1;
        }
        if n + 1 >= cap {
            return Err(-ENAMETOOLONG);
        }
        out[n] = c;
        n += 1;
    }
    if !closed || value[i..].iter().any(|&c| !c_blank(c)) {
        return Err(-EINVAL);
    }
    Ok((n, out))
}

#[kani::proof]
#[kani::unwind(16)]
fn bpm_beefile_basic_string() {
    let raw: [u8; 12] = kani::any();
    let len: u8 = kani::any();
    let cap: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len() && cap <= 13);
    let value = &raw[..usize::from(len)];
    let start = value
        .iter()
        .position(|&c| !c_blank(c))
        .unwrap_or(value.len());
    kani::assume(value.get(start) == Some(&b'"'));

    let expected = basic_value(value, usize::from(cap));
    let result = parse_string(value, usize::from(cap));
    kani::cover!(result.is_ok());
    kani::cover!(result == Err(-ENAMETOOLONG));
    match result {
        Ok(actual) => {
            assert!(expected.is_ok());
            if let Ok((n, bytes)) = expected {
                assert_eq!(actual.as_slice(), &bytes[..n]);
            }
        }
        Err(err) => assert!(matches!(expected, Err(e) if e == err)),
    }
}

#[kani::proof]
#[kani::unwind(15)]
fn bpm_beefile_string_prefix() {
    let raw: [u8; 12] = kani::any();
    let len: u8 = kani::any();
    let cap: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len() && cap <= 13);
    let value = &raw[..usize::from(len)];
    let start = value
        .iter()
        .position(|&c| !c_blank(c))
        .unwrap_or(value.len());
    kani::assume(!matches!(value.get(start), Some(b'"' | b'\'')));
    assert_eq!(parse_string(value, usize::from(cap)), Err(-EINVAL));
}

#[kani::proof]
#[kani::unwind(15)]
fn bpm_beefile_ignored_value_prefix() {
    let raw: [u8; 12] = kani::any();
    let len: u8 = kani::any();
    let cap: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len() && cap <= 13);
    let value = &raw[..usize::from(len)];
    let start = value
        .iter()
        .position(|&c| !c_blank(c))
        .unwrap_or(value.len());
    kani::assume(!matches!(value.get(start), Some(b'"' | b'\'' | b'[')));
    kani::cover!(value.get(start) == Some(&b'x'));
    assert_eq!(parse_value(value, usize::from(cap), true), Err(-EINVAL));
}

// The first literal closing quote ends the element. At this bound the
// element fits the copy and the 256-byte string row.
fn expected_literal_element(p: &[u8], limit_reached: bool) -> Result<(&[u8], &[u8]), i32> {
    let Some(end) = p[1..].iter().position(|&c| c == b'\'') else {
        return Err(-EINVAL);
    };
    let end = end + 1;
    if limit_reached {
        return Err(-E2BIG);
    }
    let mut next = end + 1;
    while next < p.len() && c_blank(p[next]) {
        next += 1;
    }
    match p.get(next) {
        Some(b',') => Ok((&p[1..end], &p[next + 1..])),
        Some(b']') => Ok((&p[1..end], &p[next..])),
        _ => Err(-EINVAL),
    }
}

#[kani::proof]
#[kani::unwind(14)]
fn bpm_beefile_array_literal_element() {
    let raw: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    let limit_reached: bool = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let p = &raw[..usize::from(len)];
    kani::assume(p.first() == Some(&b'\''));
    let expected = expected_literal_element(p, limit_reached);
    let actual = parse_array_element(p, limit_reached);
    kani::cover!(actual.is_ok());
    kani::cover!(matches!(actual, Err(e) if e == -E2BIG));
    match (actual, expected) {
        (Ok((value, rest)), Ok((body, next))) => {
            assert_eq!(value.as_slice(), body);
            assert_eq!(rest, next);
        }
        (Err(actual), Err(expected)) => assert_eq!(actual, expected),
        _ => panic!("array element differs from literal model"),
    }
}

// Skip escaped quotes to find the end, then decode with the separately
// checked basic-string model.
fn expected_basic_element(p: &[u8], limit_reached: bool) -> Result<(usize, [u8; 12], &[u8]), i32> {
    let mut escaped = false;
    let mut close = None;
    for (at, &c) in p.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
        } else if c == b'\\' {
            escaped = true;
        } else if c == b'"' {
            close = Some(at);
            break;
        }
    }
    let end = close.ok_or(-EINVAL)?;
    if limit_reached {
        return Err(-E2BIG);
    }
    let (len, bytes) = basic_value(&p[..=end], STRING_MAX).map_err(|_| -EINVAL)?;
    let mut next = end + 1;
    while next < p.len() && c_blank(p[next]) {
        next += 1;
    }
    match p.get(next) {
        Some(b',') => Ok((len, bytes, &p[next + 1..])),
        Some(b']') => Ok((len, bytes, &p[next..])),
        _ => Err(-EINVAL),
    }
}

#[kani::proof]
#[kani::unwind(14)]
fn bpm_beefile_array_basic_element() {
    let raw: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    let limit_reached: bool = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let p = &raw[..usize::from(len)];
    kani::assume(p.first() == Some(&b'"'));
    let expected = expected_basic_element(p, limit_reached);
    let actual = parse_array_element(p, limit_reached);
    kani::cover!(actual.is_ok());
    kani::cover!(matches!(actual, Err(e) if e == -E2BIG));
    match (actual, expected) {
        (Ok((value, rest)), Ok((len, bytes, next))) => {
            assert_eq!(value.as_slice(), &bytes[..len]);
            assert_eq!(rest, next);
        }
        (Err(actual), Err(expected)) => assert_eq!(actual, expected),
        _ => panic!("array element differs from basic model"),
    }
}

#[kani::proof]
#[kani::unwind(13)]
fn bpm_beefile_array_element_prefix() {
    let raw: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    let limit_reached: bool = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let p = &raw[..usize::from(len)];
    kani::assume(!matches!(p.first(), Some(b'"' | b'\'')));
    kani::cover!(p.is_empty());
    kani::cover!(p.first() == Some(&b'x'));
    assert_eq!(parse_array_element(p, limit_reached), Err(-EINVAL));
}

// Each marker represents one abstract element: a parses, ! fails before
// the count check. The returned tail consumes exactly that marker.
fn abstract_array_element(p: &[u8], limit_reached: bool) -> Result<(Vec<u8>, &[u8]), i32> {
    let Some((&marker, rest)) = p.split_first() else {
        return Err(-EINVAL);
    };
    if marker != b'a' {
        return Err(-EINVAL);
    }
    if limit_reached {
        return Err(-E2BIG);
    }
    Ok((vec![b'a'], rest))
}

#[kani::proof]
#[kani::unwind(6)]
fn bpm_beefile_array_count() {
    let first_fails: bool = kani::any();
    let second_fails: bool = kani::any();
    let max: u8 = kani::any();
    kani::assume(max <= 2);
    let value = [
        b'[',
        if first_fails { b'!' } else { b'a' },
        if second_fails { b'!' } else { b'a' },
        b']',
    ];
    let actual = parse_string_array_with(&value, usize::from(max), abstract_array_element);
    kani::cover!(actual.is_ok());
    kani::cover!(actual == Err(-E2BIG));
    kani::cover!(actual == Err(-EINVAL));

    if first_fails || (max > 0 && second_fails) {
        assert_eq!(actual, Err(-EINVAL));
    } else if max < 2 {
        assert_eq!(actual, Err(-E2BIG));
    } else {
        assert_eq!(actual, Ok(vec![vec![b'a'], vec![b'a']]));
    }
    assert_eq!(
        parse_string_array_with(b"[]", usize::from(max), abstract_array_element),
        Err(-EINVAL)
    );
}

// A marker stands for an element whose separately checked parser
// consumes it and returns the remaining input.
fn expected_array_frame(value: &[u8], max: usize) -> Result<usize, i32> {
    let mut cursor = 0;
    while value.get(cursor).is_some_and(|&c| c_blank(c)) {
        cursor += 1;
    }
    if value.get(cursor) != Some(&b'[') {
        return Err(-EINVAL);
    }
    cursor += 1;
    let mut count = 0;
    loop {
        while value.get(cursor).is_some_and(|&c| c_blank(c)) {
            cursor += 1;
        }
        match value.get(cursor) {
            Some(b']') => {
                cursor += 1;
                break;
            }
            Some(b'a') => {
                if count >= max {
                    return Err(-E2BIG);
                }
                count += 1;
                cursor += 1;
            }
            _ => return Err(-EINVAL),
        }
    }
    if count == 0 || value[cursor..].iter().any(|&c| !c_blank(c)) {
        return Err(-EINVAL);
    }
    Ok(count)
}

#[kani::proof]
#[kani::unwind(14)]
fn bpm_beefile_array_frame_two() {
    let raw: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    let max: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len() && (max == 1 || max == 2));
    let value = &raw[..usize::from(len)];
    let expected = expected_array_frame(value, usize::from(max));
    let actual = parse_string_array_with(value, usize::from(max), abstract_array_element);
    kani::cover!(matches!(expected, Ok(1)));
    kani::cover!(matches!(expected, Ok(2)));
    kani::cover!(expected == Err(-E2BIG));
    kani::cover!(expected == Err(-EINVAL));
    match (actual, expected) {
        (Ok(items), Ok(count)) => {
            assert_eq!(items.len(), count);
            assert!(items.iter().all(|item| item.as_slice() == b"a"));
        }
        (Err(actual), Err(expected)) => assert_eq!(actual, expected),
        _ => panic!("array frame differs from marker model"),
    }
}

#[kani::proof]
#[kani::unwind(15)]
fn bpm_beefile_array_value() {
    let raw: [u8; 12] = kani::any();
    let len: u8 = kani::any();
    let cap: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len() && cap <= 13);
    let value = &raw[..usize::from(len)];
    let start = value
        .iter()
        .position(|&c| !c_blank(c))
        .unwrap_or(value.len());
    kani::assume(value.get(start) == Some(&b'['));
    let rest = &value[start..];
    let expected = rest
        .iter()
        .rposition(|&c| c == b']')
        .map_or(Err(-EINVAL), |end| {
            if rest[end + 1..].iter().all(|&c| c_blank(c)) {
                Ok(())
            } else {
                Err(-EINVAL)
            }
        });
    let result = parse_value(value, usize::from(cap), true);
    kani::cover!(result.is_ok());
    match result {
        Ok(bytes) => {
            assert_eq!(expected, Ok(()));
            assert!(bytes.is_empty());
        }
        Err(err) => assert_eq!(expected, Err(err)),
    }
}

// This model tracks an escaped byte explicitly, separately from the
// parser's cursor that skips past a backslash pair.
fn expected_raw_array_end(p: &[u8], limit_reached: bool) -> Result<usize, c_int> {
    let Some(&quote) = p.first() else {
        return Err(-EINVAL);
    };
    if quote != b'"' && quote != b'\'' {
        return Err(-EINVAL);
    }
    let mut escaped = false;
    let mut end = None;
    for (i, &byte) in p.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
        } else if quote == b'"' && byte == b'\\' {
            escaped = true;
        } else if byte == quote {
            end = Some(i + 1);
            break;
        }
    }
    let Some(end) = end else {
        return Err(-EINVAL);
    };
    if end >= MAX_VALUE {
        return Err(-ENAMETOOLONG);
    }
    if limit_reached {
        return Err(-E2BIG);
    }
    Ok(end)
}

#[kani::proof]
#[kani::unwind(14)]
fn bpm_beefile_array_raw_span() {
    let bytes: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    let limit_reached: bool = kani::any();
    kani::assume(usize::from(len) <= bytes.len());
    let input = &bytes[..usize::from(len)];
    let expected = expected_raw_array_end(input, limit_reached);
    let actual = raw_array_element(input, limit_reached);
    kani::cover!(expected.is_ok());
    kani::cover!(expected == Err(-E2BIG));
    kani::cover!(expected == Err(-EINVAL));
    match (actual, expected) {
        (Ok((raw, tail)), Ok(end)) => {
            assert_eq!(raw, &input[..end]);
            assert_eq!(tail, &input[end..]);
        }
        (Err(actual), Err(expected)) => assert_eq!(actual, expected),
        _ => panic!("raw array span differs from escape-state model"),
    }
}

// A complete one-element array accepts only blanks after its closing
// bracket. The element is real, not the abstract count-loop marker.
#[kani::proof]
#[kani::unwind(12)]
fn bpm_beefile_array_trailing_bytes() {
    let tail: [u8; 3] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= tail.len());
    let trailing = &tail[..usize::from(len)];
    let mut input = [0u8; 8];
    input[..5].copy_from_slice(b"[\"a\"]");
    input[5..].copy_from_slice(&tail);

    let expected = if trailing.iter().all(|&c| c_blank(c)) {
        Ok(vec![b"a".to_vec()])
    } else {
        Err(-EINVAL)
    };
    let actual = parse_string_array(&input[..5 + trailing.len()], 1);
    kani::cover!(trailing.is_empty());
    kani::cover!(!trailing.is_empty() && expected.is_ok());
    kani::cover!(expected.is_err());
    assert_eq!(actual, expected);
}
