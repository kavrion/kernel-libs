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
    ExportKind, KMA_ABI_MAJOR, KMA_ABI_MINOR, KmaExport, Limits, Module, RelocKind,
    SectionPlacement, SymbolBinding, SymbolKind, SymbolSection, SymbolVisibility,
};

const DEMO: &[u8] = include_bytes!("../fixtures/demo.kmod");
const DEMO_IMPORTS: &[u8] = include_bytes!("../fixtures/demo-imports.kmod");
/// Must match `kernel_core::kma::KMA_M0_VERMAGIC` and `make_meta.py`.
const DEMO_VERMAGIC: u32 = 0x4b4d_4130;
/// Must match `kernel_core::kma::KMA_IMAGE_BASE`.
const WINDOW_BASE: u64 = 0xffff_9000_0000_0000;
/// Frozen signatures published by `kernel_core::kma` (duplicated here because
/// the parser crate cannot depend on the kernel).
const KMA_ADD_SIGNATURE: &str = "fn:kma_add(u64,u64)->u64";
const KMA_KERNEL_MAGIC_SIGNATURE: &str = "data:kma_kernel_magic:u64";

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

fn demo_imports_exports() -> [KmaExport; 2] {
    [
        KmaExport {
            name: "kma_add",
            version: kma::symbol_version(KMA_ADD_SIGNATURE),
            kind: ExportKind::Function,
            addr: 0xffff_8000_1000_0000,
        },
        KmaExport {
            name: "kma_kernel_magic",
            version: kma::symbol_version(KMA_KERNEL_MAGIC_SIGNATURE),
            kind: ExportKind::Data,
            addr: 0xffff_8000_2000_0000,
        },
    ]
}

fn window_placements(module: &Module<'_>) -> Vec<SectionPlacement> {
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
    placements
}

#[test]
fn committed_imports_fixture_is_valid() {
    let module = Module::parse(DEMO_IMPORTS, &Limits::default()).expect("imports fixture parses");
    let meta = module.meta();
    assert_eq!(meta.name, "kma-demo-imports");
    assert_eq!(meta.version, "0.1.0");
    assert!(meta.dependencies.is_empty());
    assert!(meta.parameters.is_empty());
    assert_eq!(meta.vermagic, DEMO_VERMAGIC);
    assert!(module.signature().is_some());
    module.check_abi(KMA_ABI_MAJOR, KMA_ABI_MINOR).unwrap();
    module.check_vermagic(DEMO_VERMAGIC).unwrap();

    let mut imports: Vec<_> = module
        .symbols()
        .iter()
        .filter(|symbol| symbol.index != 0 && symbol.is_undefined())
        .collect();
    imports.sort_by_key(|symbol| symbol.name);
    assert_eq!(imports.len(), 2);
    assert_eq!(imports[0].name, "kma_add");
    assert_eq!(imports[0].binding, SymbolBinding::Global);
    assert_eq!(imports[1].name, "kma_kernel_magic");
    assert_eq!(imports[1].binding, SymbolBinding::Global);
}

#[test]
fn committed_imports_fixture_resolves_against_exports() {
    let module = Module::parse(DEMO_IMPORTS, &Limits::default()).expect("imports fixture parses");
    let exports = demo_imports_exports();

    module.check_imports_against(&exports).unwrap();
    let imports = module.bind_imports(&exports).unwrap();
    assert_eq!(imports.len(), 2);
    assert!(imports.iter().any(|import| import.name == "kma_add"
        && import.version == exports[0].version
        && import.addr == exports[0].addr));
    assert!(
        imports
            .iter()
            .any(|import| import.name == "kma_kernel_magic"
                && import.version == exports[1].version
                && import.addr == exports[1].addr)
    );
    module.check_imports_versioned(&imports, &exports).unwrap();

    let (report, resolved) = module
        .resolve_against(&exports, &window_placements(&module))
        .expect("imports resolve in the loader window");
    assert_eq!(report.imports_used, 2);
    assert_eq!(resolved.len(), 2);
    assert_eq!(module.relocations().len(), 8);
    assert!(
        module
            .relocations()
            .iter()
            .filter(|relocation| relocation.kind == RelocKind::Abs64)
            .count()
            >= 5
    );
}

#[test]
fn committed_imports_fixture_rejects_missing_or_stale_exports() {
    let module = Module::parse(DEMO_IMPORTS, &Limits::default()).expect("imports fixture parses");
    let exports = demo_imports_exports();

    let missing = [exports[0]];
    assert!(matches!(
        module.check_imports_against(&missing),
        Err(kma::KmaError::MissingSymbol(_))
    ));

    let stale = [
        KmaExport {
            version: exports[0].version.wrapping_add(1),
            ..exports[0]
        },
        exports[1],
    ];
    let imports = module.bind_imports(&exports).unwrap();
    let add_index = imports
        .iter()
        .position(|import| import.name == "kma_add")
        .expect("kma_add bound");
    assert_eq!(
        module
            .check_imports_versioned(&imports, &stale)
            .unwrap_err(),
        kma::KmaError::ImportVersionMismatch(add_index)
    );
}

const DEMO_DEPS: &[u8] = include_bytes!("../fixtures/demo-deps.kmod");

#[test]
fn committed_dependency_fixture_declares_a_range() {
    let module = Module::parse(DEMO_DEPS, &Limits::default()).expect("deps fixture parses");
    let meta = module.meta();
    assert_eq!(meta.name, "kma-demo-deps");
    assert_eq!(meta.version, "0.1.0");
    assert_eq!(meta.dependencies.len(), 1);
    assert_eq!(meta.dependencies[0].name, "kma-base");
    assert_eq!(meta.dependencies[0].version_requirement, ">=1.0.0");

    let requirement = kma::VersionReq::parse(meta.dependencies[0].version_requirement).unwrap();
    assert!(requirement.matches(&kma::Version::new(1, 0, 0)));
    assert!(requirement.matches(&kma::Version::new(1, 9, 3)));
    assert!(!requirement.matches(&kma::Version::new(0, 9, 9)));

    assert!(module.signature().is_some());
    module.check_abi(KMA_ABI_MAJOR, KMA_ABI_MINOR).unwrap();
    module.check_vermagic(DEMO_VERMAGIC).unwrap();
}
