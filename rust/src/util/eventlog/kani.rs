// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::FileBuf;
use crate::errno::EINVAL;

const LOG_MAX: usize = 32;

// log_records() in main 36d6243ed, on every log of 0 to 32 bytes.
#[kani::proof]
fn eventlog_records() {
    let bytes: [u8; LOG_MAX + 1] = kani::any();
    let len = usize::from(kani::any::<u8>());
    kani::assume(len <= LOG_MAX);
    let mut storage = bytes.to_vec();
    storage.truncate(len);
    let mut file = FileBuf::of(Ok(storage)).unwrap();
    let result = file.records();

    let mut has_nul = false;
    let mut whole_len = 0;
    for (i, &byte) in bytes[..len].iter().enumerate() {
        has_nul |= byte == 0;
        if byte == b'\n' {
            whole_len = i + 1;
        }
    }

    assert_eq!(result, if has_nul { -EINVAL } else { 0 });
    let output = file.bytes();
    assert_eq!(output.len(), len + 1);
    let index = usize::from(kani::any::<u8>());
    if index <= len {
        let original = if index == len { 0 } else { bytes[index] };
        let expected = if !has_nul && index == whole_len {
            0
        } else {
            original
        };
        assert_eq!(output[index], expected);
    }

    kani::cover!(has_nul && result == -EINVAL);
    kani::cover!(len == 0 && result == 0);
    kani::cover!(len == LOG_MAX && whole_len == len && result == 0);
    kani::cover!(len == LOG_MAX && (1..len).contains(&whole_len) && result == 0);
    kani::cover!(len == LOG_MAX && whole_len == 0 && result == 0);
}
