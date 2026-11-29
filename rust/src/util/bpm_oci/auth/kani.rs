// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{
    CHALLENGE_CAPS, ChallengeField, ChallengeKey, challenge_params, next_challenge_field_with_caps,
};
use crate::errno::{EINVAL, ENAMETOOLONG};

// Compare each ASCII scheme byte without using eq_ignore_ascii_case()
// from the code under test.
fn lower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        c - b'A' + b'a'
    } else {
        c
    }
}

fn bearer_params(header: &[u8]) -> Option<&[u8]> {
    if header.len() < 6 {
        return None;
    }
    for i in 0..6 {
        if lower(header[i]) != b"bearer"[i] {
            return None;
        }
    }
    if header.len() > 6 && header[6] != b' ' {
        return None;
    }
    Some(&header[6..])
}

#[kani::proof]
#[kani::unwind(20)]
fn bpm_oci_challenge_scheme() {
    let raw: [u8; 17] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let header = &raw[..usize::from(len)];
    kani::assume(!header.contains(&0));
    assert_eq!(challenge_params(header, b"Bearer"), bearer_params(header));
}

// Independent byte-index model for one challenge parameter.
enum ModelField<'a> {
    Known(u8, &'a [u8], &'a [u8]),
    Skip(&'a [u8]),
    End,
}

fn model_field(params: &[u8]) -> Result<ModelField<'_>, i32> {
    let mut first = 0;
    while first < params.len() && matches!(params[first], b' ' | b',') {
        first += 1;
    }
    let params = &params[first..];
    let (kind, prefix, cap) = if params.starts_with(b"realm=\"") {
        (1, 7, 4096)
    } else if params.starts_with(b"service=\"") {
        (2, 9, 256)
    } else if params.starts_with(b"scope=\"") {
        (3, 7, 512)
    } else {
        return Ok(match params.iter().position(|&c| c == b',') {
            Some(comma) => ModelField::Skip(&params[comma + 1..]),
            None => ModelField::End,
        });
    };
    let mut end = prefix;
    while end < params.len() && params[end] != b'\"' {
        end += 1;
    }
    if end == params.len() {
        return Err(-EINVAL);
    }
    if end - prefix >= cap {
        return Err(-ENAMETOOLONG);
    }
    Ok(ModelField::Known(
        kind,
        &params[prefix..end],
        &params[end + 1..],
    ))
}

#[kani::proof]
#[kani::unwind(20)]
fn bpm_oci_challenge_field() {
    let raw: [u8; 17] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let params = &raw[..usize::from(len)];
    kani::assume(!params.contains(&0));

    let actual = next_challenge_field_with_caps(params, CHALLENGE_CAPS);
    kani::cover!(matches!(&actual, Ok(ChallengeField::Known { .. })));
    kani::cover!(matches!(&actual, Ok(ChallengeField::Skip(_))));
    kani::cover!(matches!(&actual, Ok(ChallengeField::End)));
    kani::cover!(actual.is_err());
    match (actual, model_field(params)) {
        (Err(actual), Err(expected)) => assert_eq!(actual, expected),
        (
            Ok(ChallengeField::Known { key, value, rest }),
            Ok(ModelField::Known(kind, expected_value, expected_rest)),
        ) => {
            let actual_kind = match key {
                ChallengeKey::Realm => 1,
                ChallengeKey::Service => 2,
                ChallengeKey::Scope => 3,
            };
            assert_eq!(actual_kind, kind);
            assert_eq!(value, expected_value);
            assert_eq!(rest, expected_rest);
        }
        (Ok(ChallengeField::Skip(actual)), Ok(ModelField::Skip(expected))) => {
            assert_eq!(actual, expected);
        }
        (Ok(ChallengeField::End), Ok(ModelField::End)) => {}
        _ => panic!("challenge field differs from byte-index model"),
    }
}
