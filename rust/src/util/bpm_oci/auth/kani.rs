// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{
    CHALLENGE_CAPS, ChallengeCaps, ChallengeField, ChallengeKey, challenge_params,
    next_challenge_field_with_caps, parse_challenge_fields_with, parse_challenge_with_caps,
};
use crate::errno::{EINVAL, ENAMETOOLONG};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicUsize, Ordering};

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
    match (challenge_params(header, b"Bearer"), bearer_params(header)) {
        (Some(actual), Some(expected)) => assert!(core::ptr::eq(actual, expected)),
        (None, None) => {}
        _ => panic!("challenge scheme differs from byte-index model"),
    }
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
            assert!(core::ptr::eq(value, expected_value));
            assert!(core::ptr::eq(rest, expected_rest));
        }
        (Ok(ChallengeField::Skip(actual)), Ok(ModelField::Skip(expected))) => {
            assert!(core::ptr::eq(actual, expected));
        }
        (Ok(ChallengeField::End), Ok(ModelField::End)) => {}
        _ => panic!("challenge field differs from byte-index model"),
    }
}

fn field_slice_is_within(params: &[u8], value: &[u8]) -> bool {
    (0..=params.len()).any(|start| {
        value.len() <= params.len() - start
            && core::ptr::eq(value, &params[start..start + value.len()])
    })
}

fn field_rest_is_strict_suffix(params: &[u8], rest: &[u8]) -> bool {
    (1..=params.len()).any(|at| core::ptr::eq(rest, &params[at..]))
}

fn check_field_shape(params: &[u8], actual: &Result<ChallengeField<'_>, i32>) {
    match actual {
        Ok(ChallengeField::Known { value, rest, .. }) => {
            assert!(field_slice_is_within(params, value));
            assert!(field_rest_is_strict_suffix(params, rest));
        }
        Ok(ChallengeField::Skip(rest)) => assert!(field_rest_is_strict_suffix(params, rest)),
        Ok(ChallengeField::End) | Err(_) => {}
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
    check_field_shape(params, &actual);
    check_field(actual, model_field(params));
}

#[kani::proof]
#[kani::unwind(20)]
fn bpm_oci_challenge_tiny_field() {
    let raw: [u8; 17] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= raw.len());
    let params = &raw[..usize::from(len)];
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
    check_field_shape(params, &actual);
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
    let mut saw_overwrite = false;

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
                saw_overwrite |= expected[slot].is_some();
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
    kani::cover!(ended && actual.is_ok());
    kani::cover!(saw_overwrite && actual.is_ok());
    kani::cover!(saw_skip);
    kani::cover!(expected_error == Some(-ENAMETOOLONG));
    kani::cover!(expected_error == Some(-EINVAL));
    kani::cover!(input.is_empty());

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

// The stubs record the slices and limits handed across the wrapper.
// The scheme and one-field parsers are proved separately above.
static WRAPPER_HEADER: [u8; 17] = *b"Bearer xxxxxxxxxx";
static WRAPPER_SCHEME_CALLS: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_SCHEME_OK: AtomicBool = AtomicBool::new(false);
static WRAPPER_HEADER_PTR: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static WRAPPER_HEADER_LEN: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_PARAMS_PRESENT: AtomicBool = AtomicBool::new(false);
static WRAPPER_PARAMS_AT: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_PARAMS_PTR: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static WRAPPER_PARAMS_LEN: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_NEXT_PTR: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static WRAPPER_NEXT_LEN: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_FIELD_CALLS: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_ENDED: AtomicBool = AtomicBool::new(false);
static WRAPPER_ERROR: AtomicI32 = AtomicI32::new(0);
static WRAPPER_REALM_PTR: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static WRAPPER_REALM_LEN: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_SERVICE_PTR: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static WRAPPER_SERVICE_LEN: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_SCOPE_PTR: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static WRAPPER_SCOPE_LEN: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_REALM_CAP: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_SERVICE_CAP: AtomicUsize = AtomicUsize::new(0);
static WRAPPER_SCOPE_CAP: AtomicUsize = AtomicUsize::new(0);

fn record_wrapper_slice(ptr: &AtomicPtr<u8>, len: &AtomicUsize, slice: &[u8]) {
    ptr.store(slice.as_ptr().cast_mut(), Ordering::SeqCst);
    len.store(slice.len(), Ordering::SeqCst);
}

fn stub_challenge_params<'a>(header: &'a [u8], scheme: &[u8]) -> Option<&'a [u8]> {
    assert_eq!(WRAPPER_SCHEME_CALLS.fetch_add(1, Ordering::SeqCst), 0);
    assert!(core::ptr::eq(header, &WRAPPER_HEADER[..]));
    record_wrapper_slice(&WRAPPER_HEADER_PTR, &WRAPPER_HEADER_LEN, header);
    WRAPPER_SCHEME_OK.store(scheme == b"Bearer", Ordering::SeqCst);

    let present: bool = kani::any();
    WRAPPER_PARAMS_PRESENT.store(present, Ordering::SeqCst);
    if !present {
        return None;
    }
    let at: u8 = kani::any();
    kani::assume(usize::from(at) <= header.len());
    let params = &header[usize::from(at)..];
    WRAPPER_PARAMS_AT.store(usize::from(at), Ordering::SeqCst);
    record_wrapper_slice(&WRAPPER_PARAMS_PTR, &WRAPPER_PARAMS_LEN, params);
    record_wrapper_slice(&WRAPPER_NEXT_PTR, &WRAPPER_NEXT_LEN, params);
    Some(params)
}

fn stub_challenge_field(params: &[u8], caps: ChallengeCaps) -> Result<ChallengeField<'_>, i32> {
    WRAPPER_FIELD_CALLS.fetch_add(1, Ordering::SeqCst);
    assert!(!WRAPPER_ENDED.load(Ordering::SeqCst));
    assert_eq!(WRAPPER_ERROR.load(Ordering::SeqCst), 0);
    assert_eq!(
        params.as_ptr().cast_mut(),
        WRAPPER_NEXT_PTR.load(Ordering::SeqCst)
    );
    assert_eq!(params.len(), WRAPPER_NEXT_LEN.load(Ordering::SeqCst));
    assert_eq!(caps.realm, WRAPPER_REALM_CAP.load(Ordering::SeqCst));
    assert_eq!(caps.service, WRAPPER_SERVICE_CAP.load(Ordering::SeqCst));
    assert_eq!(caps.scope, WRAPPER_SCOPE_CAP.load(Ordering::SeqCst));

    let step = abstract_challenge_field(params);
    match &step {
        Ok(ChallengeField::Known { key, value, rest }) => {
            let (ptr, len) = match key {
                ChallengeKey::Realm => (&WRAPPER_REALM_PTR, &WRAPPER_REALM_LEN),
                ChallengeKey::Service => (&WRAPPER_SERVICE_PTR, &WRAPPER_SERVICE_LEN),
                ChallengeKey::Scope => (&WRAPPER_SCOPE_PTR, &WRAPPER_SCOPE_LEN),
            };
            record_wrapper_slice(ptr, len, value);
            record_wrapper_slice(&WRAPPER_NEXT_PTR, &WRAPPER_NEXT_LEN, rest);
        }
        Ok(ChallengeField::Skip(rest)) => {
            record_wrapper_slice(&WRAPPER_NEXT_PTR, &WRAPPER_NEXT_LEN, rest);
        }
        Ok(ChallengeField::End) => WRAPPER_ENDED.store(true, Ordering::SeqCst),
        Err(error) => WRAPPER_ERROR.store(*error, Ordering::SeqCst),
    }
    step
}

fn reset_wrapper(caps: ChallengeCaps) {
    WRAPPER_SCHEME_CALLS.store(0, Ordering::SeqCst);
    WRAPPER_SCHEME_OK.store(false, Ordering::SeqCst);
    WRAPPER_PARAMS_PRESENT.store(false, Ordering::SeqCst);
    WRAPPER_PARAMS_AT.store(0, Ordering::SeqCst);
    WRAPPER_FIELD_CALLS.store(0, Ordering::SeqCst);
    WRAPPER_ENDED.store(false, Ordering::SeqCst);
    WRAPPER_ERROR.store(0, Ordering::SeqCst);
    for (ptr, len) in [
        (&WRAPPER_HEADER_PTR, &WRAPPER_HEADER_LEN),
        (&WRAPPER_PARAMS_PTR, &WRAPPER_PARAMS_LEN),
        (&WRAPPER_NEXT_PTR, &WRAPPER_NEXT_LEN),
        (&WRAPPER_REALM_PTR, &WRAPPER_REALM_LEN),
        (&WRAPPER_SERVICE_PTR, &WRAPPER_SERVICE_LEN),
        (&WRAPPER_SCOPE_PTR, &WRAPPER_SCOPE_LEN),
    ] {
        ptr.store(core::ptr::null_mut(), Ordering::SeqCst);
        len.store(0, Ordering::SeqCst);
    }
    WRAPPER_REALM_CAP.store(caps.realm, Ordering::SeqCst);
    WRAPPER_SERVICE_CAP.store(caps.service, Ordering::SeqCst);
    WRAPPER_SCOPE_CAP.store(caps.scope, Ordering::SeqCst);
}

fn check_recorded_slice(actual: &[u8], ptr: &AtomicPtr<u8>, len: &AtomicUsize) {
    let expected_ptr = ptr.load(Ordering::SeqCst);
    if expected_ptr.is_null() {
        assert!(actual.is_empty());
    } else {
        assert_eq!(actual.as_ptr().cast_mut(), expected_ptr);
        assert_eq!(actual.len(), len.load(Ordering::SeqCst));
    }
}

fn check_wrapper(caps: ChallengeCaps, public: bool) {
    reset_wrapper(caps);
    let actual = if public {
        super::parse_challenge(&WRAPPER_HEADER)
    } else {
        super::parse_challenge_with_caps(&WRAPPER_HEADER, caps)
    };

    assert_eq!(WRAPPER_SCHEME_CALLS.load(Ordering::SeqCst), 1);
    assert!(WRAPPER_SCHEME_OK.load(Ordering::SeqCst));
    assert_eq!(
        WRAPPER_HEADER_PTR.load(Ordering::SeqCst),
        WRAPPER_HEADER.as_ptr().cast_mut()
    );
    assert_eq!(
        WRAPPER_HEADER_LEN.load(Ordering::SeqCst),
        WRAPPER_HEADER.len()
    );

    let present = WRAPPER_PARAMS_PRESENT.load(Ordering::SeqCst);
    kani::cover!(!present);
    kani::cover!(actual.is_ok());
    if !present {
        assert_eq!(WRAPPER_FIELD_CALLS.load(Ordering::SeqCst), 0);
        assert_eq!(actual.err(), Some(-EINVAL));
        return;
    }
    let at = WRAPPER_PARAMS_AT.load(Ordering::SeqCst);
    let params = &WRAPPER_HEADER[at..];
    assert_eq!(
        WRAPPER_PARAMS_PTR.load(Ordering::SeqCst),
        params.as_ptr().cast_mut()
    );
    assert_eq!(WRAPPER_PARAMS_LEN.load(Ordering::SeqCst), params.len());
    let calls = WRAPPER_FIELD_CALLS.load(Ordering::SeqCst);
    kani::cover!(params.is_empty());
    kani::cover!(calls >= 3);
    kani::cover!(WRAPPER_ERROR.load(Ordering::SeqCst) == -EINVAL);
    kani::cover!(WRAPPER_ENDED.load(Ordering::SeqCst) && actual.is_ok());
    if params.is_empty() {
        assert_eq!(calls, 0);
    } else {
        assert!(calls > 0);
    }
    let error = WRAPPER_ERROR.load(Ordering::SeqCst);
    assert!(
        WRAPPER_NEXT_LEN.load(Ordering::SeqCst) == 0
            || WRAPPER_ENDED.load(Ordering::SeqCst)
            || error != 0
    );
    if error != 0 {
        assert_eq!(actual.err(), Some(error));
        return;
    }
    if WRAPPER_REALM_LEN.load(Ordering::SeqCst) == 0 {
        assert_eq!(actual.err(), Some(-EINVAL));
        return;
    }

    let Ok(parsed) = actual else {
        panic!("nonempty realm was refused");
    };
    check_recorded_slice(parsed.realm, &WRAPPER_REALM_PTR, &WRAPPER_REALM_LEN);
    check_recorded_slice(parsed.service, &WRAPPER_SERVICE_PTR, &WRAPPER_SERVICE_LEN);
    check_recorded_slice(parsed.scope, &WRAPPER_SCOPE_PTR, &WRAPPER_SCOPE_LEN);
}

#[kani::proof]
#[kani::unwind(20)]
#[kani::stub(challenge_params, stub_challenge_params)]
#[kani::stub(next_challenge_field_with_caps, stub_challenge_field)]
fn bpm_oci_challenge_wrapper_caps() {
    let caps = ChallengeCaps {
        realm: kani::any(),
        service: kani::any(),
        scope: kani::any(),
    };
    check_wrapper(caps, false);
}

#[kani::proof]
#[kani::unwind(20)]
#[kani::stub(challenge_params, stub_challenge_params)]
#[kani::stub(next_challenge_field_with_caps, stub_challenge_field)]
fn bpm_oci_challenge_wrapper_default() {
    check_wrapper(CHALLENGE_CAPS, true);
}

fn stub_field(params: &[u8], caps: ChallengeCaps) -> Result<ChallengeField<'_>, i32> {
    assert!(params.len() <= 17);
    assert!(caps.realm == 2 && caps.service == 3 && caps.scope == 1);
    Ok(match model_field_with_caps(params, caps)? {
        ModelField::Known(kind, value, rest) => ChallengeField::Known {
            key: match kind {
                1 => ChallengeKey::Realm,
                2 => ChallengeKey::Service,
                3 => ChallengeKey::Scope,
                _ => unreachable!(),
            },
            value,
            rest,
        },
        ModelField::Skip(rest) => ChallengeField::Skip(rest),
        ModelField::End => ChallengeField::End,
    })
}

// A one-byte realm can start only at offsets 6 to 8 in a
// 17-byte header with a complete Bearer scheme.
fn quoted_realm(header: &[u8], value: &[u8]) -> bool {
    if value.len() != 1 {
        return false;
    }
    for start in 6..=8 {
        if header.len() >= start + 9
            && header[start..start + 7] == *b"realm=\""
            && header[start + 7] == value[0]
            && header[start + 8] == b'"'
        {
            return true;
        }
    }
    false
}

// Join the real scheme matcher to the field-step model at tiny caps.
// Each model step returns a strict suffix or stops. The stub asserts
// that every field call has the length and caps checked by the separate
// tiny-field proof, which covers every byte value.
#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(next_challenge_field_with_caps, stub_field)]
fn bpm_oci_challenge_scheme_join() {
    let suffix: [u8; 10] = kani::any();
    let len: u8 = kani::any();
    kani::assume(usize::from(len) <= suffix.len());
    let mut bytes = [0u8; 17];
    bytes[..7].copy_from_slice(b"Bearer ");
    bytes[7..].copy_from_slice(&suffix);
    let header = &bytes[..7 + usize::from(len)];
    let caps = ChallengeCaps {
        realm: 2,
        service: 3,
        scope: 1,
    };
    let actual = parse_challenge_with_caps(header, caps);

    kani::cover!(actual.is_ok());
    kani::cover!(matches!(&actual, Err(err) if *err == -EINVAL));
    kani::cover!(matches!(&actual, Err(err) if *err == -ENAMETOOLONG));
    if let Ok(fields) = actual {
        assert!(bearer_params(header).is_some());
        assert!(!fields.realm.is_empty());
        assert!(fields.realm.len() < caps.realm);
        assert!(fields.service.len() < caps.service);
        assert!(fields.scope.len() < caps.scope);
        assert!(quoted_realm(header, fields.realm));
        assert!(fields.service.is_empty());
        assert!(fields.scope.is_empty());
    }
}
