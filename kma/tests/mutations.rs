// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

//! Deterministic mutation harness for the parser and canonical digest.
//!
//! This is the bounded, dependency-free counterpart of a libFuzzer target:
//! every mutation must return a `KmaError` or a valid value, never panic.

use kma::{Limits, Module, canonical_digest};

const DEMO: &[u8] = include_bytes!("../fixtures/demo.kmod");

#[test]
fn mutations_never_panic() {
    let limits = Limits::default();
    let mut index = 0;
    while index < DEMO.len() {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut data = DEMO.to_vec();
            data[index] ^= mask;
            let _ = Module::parse(&data, &limits);
            let _ = canonical_digest(&data);
        }
        index += 13;
    }

    let mut length = 0;
    while length < DEMO.len() {
        let _ = Module::parse(&DEMO[..length], &limits);
        let _ = canonical_digest(&DEMO[..length]);
        length += 31;
    }
}
