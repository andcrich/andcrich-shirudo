// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use core::cell::Cell;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering::Relaxed};

use super::{event, sha256};
use crate::errno::{EINVAL, EIO};

struct HashInput {
    kind: i32,
    root: [u8; 32],
    answer: Result<[u8; 32], i32>,
    called: Cell<bool>,
}

static INPUT: AtomicPtr<HashInput> = AtomicPtr::new(ptr::null_mut());

fn hash_event(data: &[u8]) -> Result<[u8; 32], i32> {
    // SAFETY: the harness holds the model during the synchronous hash.
    let input = unsafe { &*INPUT.load(Relaxed) };
    assert!(!input.called.replace(true));
    let fields = data
        .strip_prefix(b"shirudo-config-root-v1\0")
        .expect("domain and its NUL");
    assert!(matches!(input.kind, 1 | 2));
    assert_eq!(&fields[..4], &input.kind.to_be_bytes());
    assert_eq!(&fields[4..], &input.root);
    input.answer
}

// Main's config-evidence-verify harness at 36d6243ed,
// config_measure_event().
#[kani::proof]
#[kani::stub(sha256, hash_event)]
#[kani::unwind(34)]
fn config_measure_event_digest() {
    let input = HashInput {
        kind: kani::any(),
        root: kani::any(),
        answer: if kani::any() {
            Ok(kani::any())
        } else {
            Err(-EIO)
        },
        called: Cell::new(false),
    };
    INPUT.store(ptr::from_ref(&input).cast_mut(), Relaxed);
    let got = event(input.kind, &input.root);
    INPUT.store(ptr::null_mut(), Relaxed);

    let valid = matches!(input.kind, 1 | 2);
    assert_eq!(input.called.get(), valid);
    assert_eq!(got, if valid { input.answer } else { Err(-EINVAL) });
    kani::cover!(input.kind == 1 && got.is_ok());
    kani::cover!(input.kind == 2 && got.is_ok());
    kani::cover!(got == Err(-EIO));
    kani::cover!(got == Err(-EINVAL));
}
