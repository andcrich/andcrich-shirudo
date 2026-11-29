// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;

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
