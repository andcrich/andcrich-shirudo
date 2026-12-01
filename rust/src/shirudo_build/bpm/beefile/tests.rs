// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;

#[test]
fn table_headers_stop_at_their_limits() {
    assert_eq!(MAX_ENTRIES, 128);
    assert_eq!(MAX_RODATA, 16);
    assert_eq!(MAX_POLICIES, 64);

    let check = |name: &[u8], limit: usize, count: fn(&Spec) -> usize, owner: Option<usize>| {
        let mut spec = Spec::default();
        if owner.is_some() {
            spec.upatches.push(Upatch::default());
        }
        let mut section = Vec::new();
        let mut at = At::Nothing;
        let mut owner = owner;
        let mut tree_section = false;

        for expected in 1..=limit {
            assert_eq!(
                header(
                    &mut spec,
                    name,
                    &mut section,
                    &mut at,
                    &mut owner,
                    &mut tree_section,
                ),
                Ok(())
            );
            assert_eq!(count(&spec), expected);
        }
        assert_eq!(
            header(
                &mut spec,
                name,
                &mut section,
                &mut at,
                &mut owner,
                &mut tree_section,
            ),
            Err(-E2BIG)
        );
        assert_eq!(count(&spec), limit);
    };

    check(b"[[files]]", MAX_ENTRIES, |spec| spec.files.len(), None);
    check(
        b"[[upatches]]",
        MAX_ENTRIES,
        |spec| spec.upatches.len(),
        None,
    );
    check(
        b"[[upatches.rodata]]",
        MAX_RODATA,
        |spec| spec.upatches[0].rodata.len(),
        Some(0),
    );
    check(
        b"[[upatches.policy]]",
        MAX_POLICIES,
        |spec| spec.upatches[0].policies.len(),
        Some(0),
    );
}

#[test]
fn array_items_and_limits() {
    assert_eq!(
        parse_string_array(b"[ \"a\", 'b' ]", 2),
        Ok(vec![b"a".to_vec(), b"b".to_vec()])
    );
    assert_eq!(parse_string_array(b"['a',]", 1), Ok(vec![b"a".to_vec()]));
    assert_eq!(parse_string_array(b"[]", 2), Err(-EINVAL));
    assert_eq!(parse_string_array(b"['a', 'b']", 1), Err(-E2BIG));
    assert_eq!(parse_string_array(b"['a' 'b']", 2), Err(-EINVAL));
    assert_eq!(parse_string_array(b"[\"\\q\"]", 2), Err(-EINVAL));
    assert_eq!(parse_string_array(b"['a']extra", 2), Err(-EINVAL));
    assert_eq!(parse_string_array(b"[a,", 2), Err(-EINVAL));
    assert_eq!(parse_string_array(b"['a,", 2), Err(-EINVAL));
    assert_eq!(parse_string_array(b"['a',", 2), Err(-EINVAL));
    assert_eq!(parse_string_array(b"[,]", 2), Err(-EINVAL));
    assert_eq!(
        parse_string_array(b"[\"a\\\"b\"]", 2),
        Ok(vec![b"a\"b".to_vec()])
    );
    assert_eq!(parse_string_array(b"[\"a\\", 2), Err(-EINVAL));
}

#[test]
fn array_item_length_precedes_the_item_limit() {
    let array = |body_len| {
        let mut value = vec![b'[', b'\"'];
        value.extend(vec![b'x'; body_len]);
        value.extend_from_slice(b"\"]");
        value
    };

    assert_eq!(parse_string_array(&array(1021), 1), Err(-EINVAL));
    assert_eq!(parse_string_array(&array(1022), 1), Err(-ENAMETOOLONG));
    assert_eq!(parse_string_array(&array(1023), 1), Err(-ENAMETOOLONG));
    assert_eq!(parse_string_array(&array(1021), 0), Err(-E2BIG));
    assert_eq!(parse_string_array(&array(1022), 0), Err(-ENAMETOOLONG));
}

#[test]
fn raw_array_element_keeps_the_input_span() {
    let input = b"\"a\\\"b\", next";
    let (raw, tail) = raw_array_element(input, false).unwrap();
    assert_eq!(raw, b"\"a\\\"b\"");
    assert_eq!(tail, b", next");
    assert!(core::ptr::eq(raw.as_ptr(), input.as_ptr()));
}

#[test]
fn array_element_error_order() {
    use std::cell::Cell;

    let mut unterminated = vec![b'"'];
    unterminated.extend(vec![b'x'; MAX_VALUE]);
    assert_eq!(
        parse_array_element_with(&unterminated, true, |_, _| panic!("decode ran")),
        Err(-EINVAL)
    );

    let mut too_long = vec![b'"'];
    too_long.extend(vec![b'x'; MAX_VALUE - 2]);
    too_long.push(b'"');
    assert_eq!(
        parse_array_element_with(&too_long, true, |_, _| panic!("decode ran")),
        Err(-ENAMETOOLONG)
    );

    assert_eq!(
        parse_array_element_with(b"\"\\q\"!", true, |_, _| panic!("decode ran")),
        Err(-E2BIG)
    );

    let decoded = Cell::new(false);
    assert_eq!(
        parse_array_element_with(b"\"\\q\"!", false, |raw, cap| {
            decoded.set(true);
            parse_string(raw, cap)
        }),
        Err(-EINVAL)
    );
    assert!(decoded.get());

    decoded.set(false);
    assert_eq!(
        parse_array_element_with(b"\"x\"!", false, |raw, cap| {
            decoded.set(true);
            parse_string(raw, cap)
        }),
        Err(-EINVAL)
    );
    assert!(decoded.get());
}
