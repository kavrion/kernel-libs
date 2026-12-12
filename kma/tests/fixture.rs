// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

//! Host test for the committed M0 demo fixture.
//!
//! `fixtures/demo.kmod` is regenerated with `fixtures/regenerate.sh` and
//! embedded by the kernel. This test keeps the binary honest: it must parse
//! as a KMA module, expose exactly one `kma_module`, have no imports and
//! resolve its three local relocations against page-aligned placements.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kma::{
    KMA_ABI_MAJOR, KMA_ABI_MINOR, Limits, Module, RelocKind, SectionPlacement, SymbolBinding,
    SymbolKind, SymbolSection, SymbolVisibility,
};

const DEMO: &[u8] = include_bytes!("../fixtures/demo.kmod");
/// Must match `kernel_core::kma::KMA_M0_VERMAGIC` and `make_meta.py`.
const DEMO_VERMAGIC: u32 = 0x4b4d_4130;
/// Must match `kernel_core::kma::KMA_IMAGE_BASE`.
const WINDOW_BASE: u64 = 0xffff_9000_0000_0000;

#[test]
fn committed_demo_fixture_is_valid() {
    let module = Module::parse(DEMO, &Limits::default()).expect("demo fixture must parse");

    let meta = module.meta();
    assert_eq!(meta.name, "kma-demo");
    assert_eq!(meta.version, "0.1.0");
    assert_eq!(meta.license, "GPL-3.0-or-later");
    assert_eq!(meta.author, "Kavrion");
    assert_eq!((meta.abi_major, meta.abi_minor), (1, 0));
    assert_eq!(meta.flags, 0);
    assert!(meta.dependencies.is_empty());
    assert!(meta.parameters.is_empty());
    assert_eq!(meta.vermagic, DEMO_VERMAGIC);

    assert!(module.signature().is_some());
    module.check_abi(KMA_ABI_MAJOR, KMA_ABI_MINOR).unwrap();
    module.check_vermagic(DEMO_VERMAGIC).unwrap();
    module.check_imports(&[]).unwrap();
    assert!(
        module
            .symbols()
            .iter()
            .skip(1)
            .all(|symbol| !symbol.is_undefined())
    );
}

#[test]
fn committed_demo_exposes_the_m0_module_object() {
    let module = Module::parse(DEMO, &Limits::default()).expect("demo fixture must parse");

    let symbols: Vec<_> = module
        .symbols()
        .iter()
        .filter(|symbol| symbol.name == "kma_module")
        .collect();
    assert_eq!(symbols.len(), 1);

    let symbol = symbols[0];
    assert_eq!(symbol.binding, SymbolBinding::Global);
    assert_eq!(symbol.kind, SymbolKind::Object);
    assert_eq!(symbol.visibility, SymbolVisibility::Default);
    assert_eq!(symbol.value, 0);
    assert_eq!(symbol.size, 40);
    let SymbolSection::Section(section) = symbol.section else {
        panic!("kma_module must be defined in a section");
    };
    assert_eq!(
        module.elf().section_by_index(section).unwrap().name,
        ".data"
    );
}

#[test]
fn committed_demo_relocations_resolve_in_the_loader_window() {
    let module = Module::parse(DEMO, &Limits::default()).expect("demo fixture must parse");
    assert_eq!(module.relocations().len(), 3);

    // Reproduce the loader layout: one page per mandatory alloc section.
    let mut placements = Vec::new();
    let mut address = WINDOW_BASE;
    for name in [".text", ".rodata", ".data", ".bss", ".kma.meta"] {
        let section = module.elf().section(name).unwrap();
        placements.push(SectionPlacement {
            index: section.index,
            addr: address,
        });
        address += section.size.max(1).div_ceil(4096) * 4096;
    }

    let report = module
        .resolve(&[], &placements)
        .expect("local relocations must resolve");
    assert_eq!(report.relocations, 3);
    assert_eq!(report.imports_used, 0);
    assert!(
        module
            .relocations()
            .iter()
            .all(|relocation| relocation.kind == RelocKind::Abs64)
    );
}

#[test]
fn committed_demo_has_no_imports_to_resolve() {
    let module = Module::parse(DEMO, &Limits::default()).expect("demo fixture must parse");
    let undefined: Vec<_> = module
        .symbols()
        .iter()
        .filter(|symbol| symbol.index != 0 && symbol.is_undefined())
        .collect();
    assert!(undefined.is_empty());
    module.check_imports(&[]).unwrap();
}
