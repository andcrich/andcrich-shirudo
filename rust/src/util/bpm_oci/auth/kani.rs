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

// This step allows every shape the real field parser can return. A
// known value can be any subslice; a successful step always makes
// progress by returning a strict suffix. Errors and End stop the loop.
fn abstract_challenge_field(params: &[u8]) -> Result<ChallengeField<'_>, i32> {
    let action: u8 = kani::any();
    kani::assume(action <= 6);
    match action {
        0..=2 => {
            let key = match action {
                0 => ChallengeKey::Realm,
                1 => ChallengeKey::Service,
                _ => ChallengeKey::Scope,
            };
            let start: u8 = kani::any();
            let end: u8 = kani::any();
            kani::assume(start <= end && usize::from(end) <= params.len());
            let value = &params[usize::from(start)..usize::from(end)];
            let at: u8 = kani::any();
            kani::assume(at > 0 && usize::from(at) <= params.len());
            Ok(ChallengeField::Known {
                key,
                value,
                rest: &params[usize::from(at)..],
            })
        }
        3 => {
            let at: u8 = kani::any();
            kani::assume(at > 0 && usize::from(at) <= params.len());
            Ok(ChallengeField::Skip(&params[usize::from(at)..]))
        }
        4 => Ok(ChallengeField::End),
        5 => Err(-EINVAL),
        _ => Err(-ENAMETOOLONG),
    }
}

fn check_returned_slice(actual: &[u8], expected: Option<&[u8]>) {
    match expected {
        Some(value) => assert!(core::ptr::eq(actual, value)),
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
    let mut expected: [Option<&[u8]>; 3] = [None; 3];
    let mut next = input;
    let mut ended = false;
    let mut expected_error = None;
    let mut saw_skip = false;

    let actual = parse_challenge_fields_with(input, |params| {
        assert!(!ended && expected_error.is_none());
        assert!(core::ptr::eq(params, next));
        let step = abstract_challenge_field(params);
        match &step {
            Ok(ChallengeField::Known { key, value, rest }) => {
                let slot = match key {
                    ChallengeKey::Realm => 0,
                    ChallengeKey::Service => 1,
                    ChallengeKey::Scope => 2,
                };
                expected[slot] = Some(value);
                next = rest;
            }
            Ok(ChallengeField::Skip(rest)) => {
                saw_skip = true;
                next = rest;
            }
            Ok(ChallengeField::End) => ended = true,
            Err(error) => expected_error = Some(*error),
        }
        step
    });
    assert!(next.is_empty() || ended || expected_error.is_some());
    kani::cover!(actual.is_ok());
    kani::cover!(saw_skip);
    kani::cover!(expected_error == Some(-ENAMETOOLONG));
    kani::cover!(input.first() == Some(&b'!') && expected_error == Some(-EINVAL));

    if let Some(error) = expected_error {
        assert_eq!(actual.err(), Some(error));
        return;
    }
    if expected[0].is_none_or(<[u8]>::is_empty) {
        assert_eq!(actual.err(), Some(-EINVAL));
        return;
    }
    let Ok(actual) = actual else {
        panic!("nonempty realm was refused");
    };
    check_returned_slice(actual.realm, expected[0]);
    check_returned_slice(actual.service, expected[1]);
    check_returned_slice(actual.scope, expected[2]);
}
