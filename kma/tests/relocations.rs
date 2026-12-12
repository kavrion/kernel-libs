// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Fixture, RelocSpec, put_u64};
use kma::{
    ExportKind, Import, KmaError, Limits, Module, RelocKind, ResolveReport, SectionPlacement,
};

fn import() -> Import<'static> {
    Import {
        name: "kma_import",
        version: 7,
        kind: ExportKind::Function,
        addr: 0x8000,
    }
}

fn placements(fixture: &Fixture) -> Vec<SectionPlacement> {
    vec![
        SectionPlacement {
            index: fixture.indices.meta,
            addr: 0x2000,
        },
        SectionPlacement {
            index: fixture.indices.rodata,
            addr: 0x3000,
        },
        SectionPlacement {
            index: fixture.indices.data,
            addr: 0x4000,
        },
        SectionPlacement {
            index: fixture.indices.bss,
            addr: 0x5000,
        },
        SectionPlacement {
            index: fixture.indices.text,
            addr: 0x1000,
        },
    ]
}

#[test]
fn relocation_is_validated_and_resolved() {
    let fixture = Fixture::with_relocation(RelocSpec::default());
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();

    assert_eq!(module.relocations().len(), 1);
    let relocation = module.relocations()[0];
    assert_eq!(relocation.kind, RelocKind::Pc32);
    assert_eq!(relocation.target_section, fixture.indices.text);
    assert_eq!(relocation.symbol, 2);

    let report = module.resolve(&[import()], &placements(&fixture)).unwrap();
    assert_eq!(
        report,
        ResolveReport {
            relocations: 1,
            imports_used: 1
        }
    );
}

#[test]
fn missing_import_is_reported() {
    let fixture = Fixture::with_relocation(RelocSpec::default());
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();

    assert_eq!(
        module.check_imports(&[]).unwrap_err(),
        KmaError::MissingSymbol(2)
    );
}

#[test]
fn duplicate_import_is_reported() {
    let fixture = Fixture::with_relocation(RelocSpec::default());
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();

    assert_eq!(
        module.check_imports(&[import(), import()]).unwrap_err(),
        KmaError::DuplicateImport
    );
}

#[test]
fn relocation_past_section_end_is_rejected() {
    let fixture = Fixture::with_relocation(RelocSpec {
        offset: 4,
        kind: 1,
        symbol: 3,
        addend: 0,
    });
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::RelocationOutOfBounds
    );
}

#[test]
fn relocation_type_outside_whitelist_is_rejected() {
    let mut fixture = Fixture::with_relocation(RelocSpec::default());
    let rela = fixture.rela_text_offset.unwrap();
    put_u64(&mut fixture.bytes, rela + 8, (u64::from(2u32) << 32) | 8);
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::BadRelocationType(8)
    );
}

#[test]
fn relocation_range_overflow_is_rejected() {
    let fixture = Fixture::with_relocation(RelocSpec {
        addend: i64::MAX,
        ..RelocSpec::default()
    });
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();
    assert_eq!(
        module
            .resolve(&[import()], &placements(&fixture))
            .unwrap_err(),
        KmaError::RelocationRange
    );
}

#[test]
fn missing_placement_is_reported() {
    let fixture = Fixture::with_relocation(RelocSpec::default());
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();
    assert_eq!(
        module.resolve(&[import()], &[]).unwrap_err(),
        KmaError::MissingPlacement(fixture.indices.text)
    );
}

#[test]
fn misaligned_placement_is_reported() {
    let fixture = Fixture::with_relocation(RelocSpec::default());
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();
    let mut placement = placements(&fixture);
    placement[4].addr = 0x1001;
    assert_eq!(
        module.resolve(&[import()], &placement).unwrap_err(),
        KmaError::BadPlacement(fixture.indices.text)
    );
}

#[test]
fn overlapping_placements_are_reported() {
    let fixture = Fixture::with_relocation(RelocSpec::default());
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();
    let mut placement = placements(&fixture);
    placement[0].addr = 0x1000;
    assert_eq!(
        module.resolve(&[import()], &placement).unwrap_err(),
        KmaError::OverlappingPlacement(fixture.indices.meta, fixture.indices.text)
    );
}
