// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

//! Deterministic mutation harness for the parser, validator and digest.
//!
//! This is the bounded, dependency-free counterpart of a libFuzzer target:
//! every mutation must return a typed `KmaError` or a valid value, never
//! panic.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use core::mem::offset_of;

use std::vec::Vec;

use common::{Fixture, FixtureOptions, RelocSpec, put_u16, put_u64};
use kma::{
    Elf, KMA_ABI_MAJOR, KMA_ABI_MINOR, KmaError, KmaMetaHeader, Limits, Module, canonical_digest,
};

const DEMO: &[u8] = include_bytes!("../fixtures/demo.kmod");
const DEMO_IMPORTS: &[u8] = include_bytes!("../fixtures/demo-imports.kmod");

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() as usize) % bound
        }
    }

    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
}

fn mutate(base: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut data = base.to_vec();
    let operations = 1 + rng.below(5);
    for _ in 0..operations {
        match rng.below(5) {
            0 => {
                if !data.is_empty() {
                    let index = rng.below(data.len());
                    data[index] ^= 1u8 << rng.below(8);
                }
            }
            1 => {
                if !data.is_empty() {
                    let index = rng.below(data.len());
                    data[index] = rng.byte();
                }
            }
            2 => {
                if data.len() > 1 {
                    let length = rng.below(data.len());
                    data.truncate(length);
                }
            }
            3 => {
                let index = rng.below(data.len().saturating_add(1));
                data.insert(index, rng.byte());
            }
            _ => {
                let extra = 1 + rng.below(16);
                for _ in 0..extra {
                    data.push(rng.byte());
                }
            }
        }
    }
    data
}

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

#[test]
fn deterministic_random_mutations_never_panic() {
    let limits = Limits::default();
    let mut rng = Rng::new(0x9e37_79b9_7f4a_7c15);
    for base in [DEMO, DEMO_IMPORTS] {
        for _ in 0..512 {
            let data = mutate(base, &mut rng);
            let _ = Elf::parse(&data, &limits);
            let _ = canonical_digest(&data);
            if let Ok(module) = Module::parse(&data, &limits) {
                let _ = module.check_abi(KMA_ABI_MAJOR, KMA_ABI_MINOR);
                let _ = module.check_vermagic(0x4b4d_4130);
                let _ = module.check_imports_against(&[]);
                let _ = module.bind_imports(&[]);
                let _ = module.resolve(&[], &[]);
            }
        }
    }
}

#[test]
fn malformed_headers_counts_and_overlaps_return_typed_errors() {
    let limits = Limits::default();
    for (offset, patch) in [
        (0usize, &b"\x7fELX"[..]),
        (4, &[1][..]),
        (5, &[2][..]),
        (6, &[2][..]),
        (16, &[2, 0][..]),
        (18, &[0, 0][..]),
        (24, &[1][..]),
        (48, &[1][..]),
    ] {
        let mut bytes = DEMO.to_vec();
        bytes[offset..offset + patch.len()].copy_from_slice(patch);
        assert!(Module::parse(&bytes, &limits).is_err());
    }

    let mut bytes = DEMO.to_vec();
    put_u16(&mut bytes, 56, 1);
    assert!(matches!(
        Elf::parse(&bytes, &limits),
        Err(KmaError::ProgramHeadersUnsupported)
    ));

    let mut bytes = DEMO.to_vec();
    put_u16(&mut bytes, 60, u16::MAX);
    assert!(matches!(
        Elf::parse(&bytes, &limits),
        Err(KmaError::TooManySections { .. })
    ));

    let mut bytes = DEMO.to_vec();
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    put_u16(&mut bytes, 60, 0);
    put_u64(&mut bytes, shoff + 32, u64::MAX);
    assert!(matches!(
        Elf::parse(&bytes, &limits),
        Err(KmaError::TooManySections { .. }) | Err(KmaError::ArithmeticOverflow)
    ));

    let mut fixture = Fixture::valid();
    fixture.set_section_size(fixture.indices.text, 9);
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::SectionOverlap)
    ));

    let mut fixture = Fixture::valid();
    fixture.set_section_flags(fixture.indices.text, 0x2 | 0x1 | 0x4);
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::UnsafeSectionFlags)
    ));

    let mut fixture = Fixture::valid();
    fixture.set_section_size(fixture.indices.bss, 64 * 1024 * 1024);
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::SectionTooLarge { .. })
    ));
}

#[test]
fn malformed_relocations_signature_and_meta_return_typed_errors() {
    let limits = Limits::default();

    let mut fixture = Fixture::with_relocation(RelocSpec::default());
    let rela = fixture.rela_text_offset.expect("rela section");
    put_u64(&mut fixture.bytes, rela + 8, (2u64 << 32) | 8);
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::BadRelocationType(8))
    ));

    let mut fixture = Fixture::with_relocation(RelocSpec::default());
    let rela = fixture.rela_text_offset.expect("rela section");
    put_u64(&mut fixture.bytes, rela + 8, 1);
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::BadRelocationSymbol(0))
    ));

    let fixture = Fixture::with_relocation(RelocSpec {
        offset: 4,
        kind: 1,
        symbol: 3,
        addend: 0,
    });
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::RelocationOutOfBounds)
    ));

    let fixture = Fixture::with_relocation(RelocSpec {
        addend: i64::MAX,
        ..RelocSpec::default()
    });
    let module = Module::parse(&fixture.bytes, &limits).unwrap();
    let placement = vec![
        kma::SectionPlacement {
            index: fixture.indices.text,
            addr: 0x1000,
        },
        kma::SectionPlacement {
            index: fixture.indices.data,
            addr: 0x2000,
        },
    ];
    let import = [kma::Import {
        name: "kma_import",
        version: 7,
        kind: kma::ExportKind::Opaque,
        addr: 0x3000,
    }];
    assert!(matches!(
        module.resolve(&import, &placement),
        Err(KmaError::RelocationRange)
    ));

    let mut fixture = Fixture::valid();
    let signature = fixture.indices.signature.expect("signature");
    fixture.set_section_size(signature, 79);
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::BadSignatureSize { actual: 79 })
    ));

    let mut fixture = Fixture::valid();
    fixture.bytes[fixture.meta_offset] = b'X';
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::BadMetaMagic)
    ));

    let mut fixture = Fixture::valid();
    put_u16(
        &mut fixture.bytes,
        fixture.meta_offset + offset_of!(KmaMetaHeader, meta_version),
        2,
    );
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::UnsupportedMetaVersion(2))
    ));

    let mut fixture = Fixture::valid();
    put_u16(
        &mut fixture.bytes,
        fixture.meta_offset + offset_of!(KmaMetaHeader, header_len),
        99,
    );
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::BadMetaHeader)
    ));

    let mut fixture = Fixture::valid();
    put_u16(
        &mut fixture.bytes,
        fixture.meta_offset + offset_of!(KmaMetaHeader, depends_len),
        u16::MAX,
    );
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::TooManyDependencies { .. }) | Err(KmaError::BadMetaHeader)
    ));

    let mut fixture = Fixture::valid();
    put_u16(
        &mut fixture.bytes,
        fixture.meta_offset + offset_of!(KmaMetaHeader, params_len),
        u16::MAX,
    );
    assert!(matches!(
        Module::parse(&fixture.bytes, &limits),
        Err(KmaError::TooManyParams { .. }) | Err(KmaError::BadMetaHeader)
    ));

    let fixture = build_signedless();
    let len = fixture.bytes.len();
    for cut in [0usize, 1, 4, 16, 63, 64, 100, len / 2, len - 1] {
        assert!(Module::parse(&fixture.bytes[..cut], &limits).is_err());
    }
}

fn build_signedless() -> Fixture {
    common::build(&FixtureOptions {
        signed: false,
        ..FixtureOptions::default()
    })
}
