// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{bare_key, fix_id_ok, name_ok, parse_string, strip_comment, target_ok, trim};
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
    assert_eq!(strip_comment(line), &line[..comment_end(line)]);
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
    match parse_string(value, usize::from(cap)) {
        Ok(actual) => {
            assert!(expected.is_ok());
            if let Ok(body) = expected {
                assert_eq!(actual.as_slice(), body);
            }
        }
        Err(err) => assert_eq!(expected, Err(err)),
    }
}
