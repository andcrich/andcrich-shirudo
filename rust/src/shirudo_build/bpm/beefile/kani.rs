// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{
    bare_key, fix_id_ok, name_ok, parse_string, parse_value, strip_comment, target_ok, trim,
};
use crate::errno::{EINVAL, ENAMETOOLONG};
use crate::util::bpm_oci::package_name_ok;
use crate::util::bpm_package::archive_rel_ok;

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
