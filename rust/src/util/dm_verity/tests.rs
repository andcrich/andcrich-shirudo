// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;

#[test]
fn owned_uuid_names_only_the_requested_mapping() {
    let uuid = owned_uuid(b"shirudo-runtime").expect("owned UUID");
    assert_eq!(cstr(&uuid), b"shirudo:shirudo-runtime");
    assert!(
        uuid[b"shirudo:shirudo-runtime".len()..]
            .iter()
            .all(|&byte| byte == 0)
    );
}

#[test]
fn owned_uuid_stops_at_the_device_mapper_limit() {
    assert!(owned_uuid(&[b'a'; 120]).is_ok());
    assert_eq!(owned_uuid(&[b'a'; 121]), Err(-ENAMETOOLONG));
}
