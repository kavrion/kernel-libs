// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use kma::{fnv1a_32, symbol_version};

#[test]
fn fnv1a_matches_published_vectors() {
    assert_eq!(fnv1a_32(b""), 0x811c_9dc5);
    assert_eq!(fnv1a_32(b"a"), 0xe40c_292c);
    assert_eq!(fnv1a_32(b"foobar"), 0xbf9c_f968);
}

#[test]
fn symbol_version_hashes_the_frozen_signature() {
    assert_eq!(
        symbol_version("fn:kma_add(u64,u64)->u64"),
        fnv1a_32(b"fn:kma_add(u64,u64)->u64")
    );
    assert_eq!(
        symbol_version("data:kma_kernel_magic:u64"),
        fnv1a_32(b"data:kma_kernel_magic:u64")
    );
    assert_ne!(
        symbol_version("fn:kma_add(u64,u64)->u64"),
        symbol_version("fn:kma_add(u32,u32)->u32")
    );
}
