// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The journal event relation against ConfigActivation's Follows model.

use super::{ConfigUpdateRecord, event_follows, same_event};
use crate::errno::EUCLEAN;
use crate::util::config_measure::{EVENT_BOOT, EVENT_UPDATE};

fn arbitrary_record() -> ConfigUpdateRecord {
    let mut record = ConfigUpdateRecord::zeroed();
    record.target.prefix = kani::any();
    record.target.root_hash = kani::any();
    record.initial_pcr = kani::any();
    record.sequence = kani::any();
    record.reset_count = kani::any();
    record.restart_count = kani::any();
    record.pcr = kani::any();
    record.kind = kani::any();
    record.pending = kani::any();
    record
}

fn decoded_record() -> ConfigUpdateRecord {
    let record = arbitrary_record();
    kani::assume(record.sequence > 0 && record.sequence <= i64::MAX as u64);
    kani::assume(record.kind == EVENT_BOOT || record.kind == EVENT_UPDATE);
    kani::assume(record.pcr < 16);
    record
}

// Main's config-update-follows harness, Rust port b96d624f0, and
// ConfigActivation.Follows: one boot event begins a history; later
// events either update the same TPM boot and register, or boot a new one.
// The TPM boot is reset_count; restart_count is not part of that identity.
fn model_follows(previous: &ConfigUpdateRecord, record: &ConfigUpdateRecord, have: bool) -> bool {
    if record.sequence != previous.sequence + 1 {
        return false;
    }
    if !have || previous.reset_count != record.reset_count {
        return record.kind == EVENT_BOOT;
    }
    record.kind == EVENT_UPDATE
        && previous.pcr == record.pcr
        && previous.initial_pcr == record.initial_pcr
}

#[kani::proof]
#[kani::unwind(36)]
fn config_update_follows() {
    let have: bool = kani::any();
    let previous = if have {
        decoded_record()
    } else {
        ConfigUpdateRecord::zeroed()
    };
    let record = decoded_record();
    let expected = model_follows(&previous, &record, have);
    let got = event_follows(&previous, &record);

    assert_eq!(got.is_ok(), expected);
    if !expected {
        assert_eq!(got, Err(-EUCLEAN));
    }
    kani::cover!(!have && expected);
    kani::cover!(have && previous.reset_count == record.reset_count && expected);
    kani::cover!(have && previous.reset_count != record.reset_count && expected);
    kani::cover!(!expected);
}

#[kani::proof]
#[kani::unwind(36)]
fn config_update_same_event() {
    let a = arbitrary_record();
    let b = arbitrary_record();
    let expected = a.reset_count == b.reset_count
        && a.sequence == b.sequence
        && a.pcr == b.pcr
        && a.kind == b.kind
        && a.initial_pcr == b.initial_pcr
        && a.target.root_hash == b.target.root_hash;

    assert_eq!(same_event(&a, &b), expected);
    kani::cover!(a.restart_count != b.restart_count && expected);
    kani::cover!(!expected);
}
