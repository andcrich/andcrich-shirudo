// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{
    CHALLENGE_CAPS, ChallengeCaps, ChallengeField, ChallengeKey, challenge_params,
    next_challenge_field_with_caps, parse_challenge_fields_with,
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

fn model_field_with_caps(params: &[u8], caps: ChallengeCaps) -> Result<ModelField<'_>, i32> {
    let mut first = 0;
    while first < params.len() && matches!(params[first], b' ' | b',') {
        first += 1;
    }
    let params = &params[first..];
    let (kind, prefix, cap) = if params.starts_with(b"realm=\"") {
        (1, 7, caps.realm)
    } else if params.starts_with(b"service=\"") {
        (2, 9, caps.service)
    } else if params.starts_with(b"scope=\"") {
        (3, 7, caps.scope)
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

fn model_field(params: &[u8]) -> Result<ModelField<'_>, i32> {
    model_field_with_caps(
        params,
        ChallengeCaps {
            realm: 4096,
            service: 256,
            scope: 512,
        },
    )
}

fn check_field(actual: Result<ChallengeField<'_>, i32>, expected: Result<ModelField<'_>, i32>) {
    match (actual, expected) {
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
    check_field(actual, model_field(params));
}

#[kani::proof]
#[kani::unwind(20)]
fn bpm_oci_challenge_tiny_field() {
    let raw: [u8; 17] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let params = &raw[..usize::from(len)];
    kani::assume(!params.contains(&0));
    let caps = ChallengeCaps {
        realm: 2,
        service: 3,
        scope: 1,
    };

    let actual = next_challenge_field_with_caps(params, caps);
    kani::cover!(matches!(&actual, Ok(ChallengeField::Known { .. })));
    kani::cover!(matches!(&actual, Ok(ChallengeField::Skip(_))));
    kani::cover!(matches!(&actual, Ok(ChallengeField::End)));
    kani::cover!(matches!(&actual, Err(err) if *err == -EINVAL));
    kani::cover!(matches!(&actual, Err(err) if *err == -ENAMETOOLONG));
    check_field(actual, model_field_with_caps(params, caps));
}

// Marker steps isolate the loop from the byte parser proved above. A
// known marker stores its own byte; a digit stores an empty value.
// Every other step consumes one byte, except End and an error.
fn abstract_challenge_field(input: &[u8]) -> Result<ChallengeField<'_>, i32> {
    let Some((&marker, rest)) = input.split_first() else {
        return Ok(ChallengeField::End);
    };
    let key = match marker {
        b'a' | b'b' | b'0' => ChallengeKey::Realm,
        b'c' | b'd' | b'1' => ChallengeKey::Service,
        b'e' | b'f' | b'2' => ChallengeKey::Scope,
        b'.' => return Ok(ChallengeField::End),
        b'!' => return Err(-EINVAL),
        _ => return Ok(ChallengeField::Skip(rest)),
    };
    let value = if marker.is_ascii_digit() {
        &input[..0]
    } else {
        &input[..1]
    };
    Ok(ChallengeField::Known { key, value, rest })
}

// Independent expected state: the last marker of each kind wins;
// a zero-length realm, an absent realm, or an error refuses the input.
fn model_challenge_assembly(input: &[u8]) -> Result<[Option<u8>; 3], i32> {
    let mut fields = [None; 3];
    for &marker in input {
        match marker {
            b'a' | b'b' => fields[0] = Some(marker),
            b'0' => fields[0] = None,
            b'c' | b'd' => fields[1] = Some(marker),
            b'1' => fields[1] = None,
            b'e' | b'f' => fields[2] = Some(marker),
            b'2' => fields[2] = None,
            b'.' => break,
            b'!' => return Err(-EINVAL),
            _ => {}
        }
    }
    fields[0].ok_or(-EINVAL)?;
    Ok(fields)
}

fn check_abstract_value(actual: &[u8], expected: Option<u8>) {
    match expected {
        Some(byte) => assert_eq!(actual, &[byte]),
        None => assert!(actual.is_empty()),
    }
}

#[kani::proof]
#[kani::unwind(20)]
fn bpm_oci_challenge_assembly() {
    let raw: [u8; 17] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let input = &raw[..usize::from(len)];

    let actual = parse_challenge_fields_with(input, abstract_challenge_field);
    let expected = model_challenge_assembly(input);
    kani::cover!(actual.is_ok());
    kani::cover!(input.starts_with(b"ab") && actual.as_ref().is_ok_and(|v| v.realm == b"b"));
    kani::cover!(input.starts_with(b"a0") && actual.is_err());
    kani::cover!(input.starts_with(b"a.c") && actual.as_ref().is_ok_and(|v| v.service.is_empty()));
    match (actual, expected) {
        (Ok(actual), Ok(expected)) => {
            check_abstract_value(actual.realm, expected[0]);
            check_abstract_value(actual.service, expected[1]);
            check_abstract_value(actual.scope, expected[2]);
        }
        (Err(actual), Err(expected)) => assert_eq!(actual, expected),
        _ => panic!("challenge assembly differs from marker model"),
    }
}
