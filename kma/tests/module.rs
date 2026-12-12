// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use core::mem::offset_of;

use common::{
    Fixture, FixtureOptions, MetaSpec, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, build,
    put_u16, put_u32, put_u64,
};
use kma::{
    KMA_FLAG_NO_UNLOAD, KMA_FLAG_SMP, KMA_META_HEADER_LEN, KmaError, KmaMetaHeader, Limits, Module,
    SymbolKind, SymbolSection,
};

#[test]
fn valid_module_parses() {
    let fixture = Fixture::valid();
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();

    assert_eq!(module.meta().name, "demo");
    assert_eq!(module.meta().version, "0.1.0");
    assert_eq!(module.meta().license, "GPL-3.0-or-later");
    assert_eq!(module.meta().author, "Kavrion");
    assert_eq!(module.meta().description, "KMA test module");
    assert_eq!(module.meta().abi_major, 1);
    assert_eq!(module.meta().abi_minor, 0);
    assert_eq!(module.meta().build_id, [0x42; 32]);
    assert_eq!(module.meta().vermagic, 0x1234_5678);
    assert_eq!(module.meta().header_len, KMA_META_HEADER_LEN as u16);

    let signature = module.require_signature().unwrap();
    assert_eq!(signature.signature[0], 0x5A);
    assert_eq!(signature.key_id[0], 0xA5);

    module.check_abi(1, 0).unwrap();
    module.check_abi(1, 1).unwrap();
    assert_eq!(
        module.check_abi(2, 0).unwrap_err(),
        KmaError::AbiMajorMismatch {
            module: 1,
            kernel: 2
        }
    );
    module.check_vermagic(0x1234_5678).unwrap();
    assert_eq!(
        module.check_vermagic(0).unwrap_err(),
        KmaError::VermagicMismatch {
            module: 0x1234_5678,
            kernel: 0
        }
    );

    assert_eq!(
        module.symbol("kma_module").unwrap().kind,
        SymbolKind::Object
    );
    assert_eq!(
        module.symbol("kma_import").unwrap().section,
        SymbolSection::Undefined
    );
    assert!(module.relocations().is_empty());
}

#[test]
fn metadata_dependencies_and_parameters() {
    let meta = MetaSpec {
        dependencies: vec![
            (String::from("base"), String::from("^1.0")),
            (String::from("net"), String::from("~2.1")),
        ],
        parameters: vec![
            (String::from("debug"), 0, 0),
            (String::from("dma_size"), 3, 1),
        ],
        flags: KMA_FLAG_SMP | KMA_FLAG_NO_UNLOAD,
        ..MetaSpec::default()
    };
    let fixture = build(&FixtureOptions {
        meta,
        ..FixtureOptions::default()
    });
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();

    assert_eq!(module.meta().dependencies.len(), 2);
    assert_eq!(module.meta().dependencies[0].name, "base");
    assert_eq!(module.meta().dependencies[0].version_requirement, "^1.0");
    assert_eq!(module.meta().dependencies[1].name, "net");
    assert_eq!(module.meta().parameters.len(), 2);
    assert_eq!(module.meta().parameters[1].name, "dma_size");
    assert_eq!(module.meta().parameters[1].flags, 1);
    assert!(module.meta().requires_smp());
    assert!(module.meta().is_no_unload());
}

#[test]
fn extended_section_numbering_is_supported() {
    let mut fixture = Fixture::valid();
    let null_header = fixture.section_header_offset(0);
    put_u16(&mut fixture.bytes, 60, 0);
    put_u64(
        &mut fixture.bytes,
        null_header + 32,
        fixture.section_count as u64,
    );
    put_u16(&mut fixture.bytes, 62, 0xffff);
    put_u32(
        &mut fixture.bytes,
        null_header + 40,
        fixture.indices.shstrtab as u32,
    );

    let elf = kma::Elf::parse(&fixture.bytes, &Limits::default()).unwrap();
    assert_eq!(elf.header().section_count, fixture.section_count);
    assert_eq!(elf.header().shstrndx, fixture.indices.shstrtab);
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();
    assert_eq!(module.meta().name, "demo");
}

#[test]
fn bad_metadata_magic_is_rejected() {
    let mut fixture = Fixture::valid();
    let magic = fixture.meta_offset + offset_of!(KmaMetaHeader, magic);
    fixture.bytes[magic] = b'X';
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::BadMetaMagic
    );
}

#[test]
fn bad_metadata_version_is_rejected() {
    let mut fixture = Fixture::valid();
    put_u16(
        &mut fixture.bytes,
        fixture.meta_offset + offset_of!(KmaMetaHeader, meta_version),
        2,
    );
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::UnsupportedMetaVersion(2)
    );
}

#[test]
fn bad_header_len_is_rejected() {
    let mut fixture = Fixture::valid();
    put_u16(
        &mut fixture.bytes,
        fixture.meta_offset + offset_of!(KmaMetaHeader, header_len),
        99,
    );
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::BadMetaHeader
    );
}

#[test]
fn bad_abi_is_detected_by_check_abi() {
    let fixture = build(&FixtureOptions {
        meta: MetaSpec {
            abi_major: 2,
            ..MetaSpec::default()
        },
        ..FixtureOptions::default()
    });
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();
    assert_eq!(
        module.check_abi(1, 0).unwrap_err(),
        KmaError::AbiMajorMismatch {
            module: 2,
            kernel: 1
        }
    );

    let fixture = build(&FixtureOptions {
        meta: MetaSpec {
            abi_minor: 3,
            ..MetaSpec::default()
        },
        ..FixtureOptions::default()
    });
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();
    assert_eq!(
        module.check_abi(1, 2).unwrap_err(),
        KmaError::AbiMinorTooNew {
            module: 3,
            kernel: 2
        }
    );
}

#[test]
fn bad_metadata_strings_are_rejected() {
    let mut fixture = Fixture::valid();
    fixture.bytes[fixture.meta_offset + KMA_META_HEADER_LEN] = 0xFF;
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::BadMetaString
    );

    let mut fixture = Fixture::valid();
    put_u16(
        &mut fixture.bytes,
        fixture.meta_offset + offset_of!(KmaMetaHeader, name_len),
        200,
    );
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::MetaStringTooLong {
            field: "name",
            limit: 64,
            actual: 200
        }
    );
}

#[test]
fn truncations_never_panic() {
    let fixture = Fixture::valid();
    let len = fixture.bytes.len();
    for cut in [0, 1, 4, 16, 63, 64, 100, len / 2, len - 1] {
        assert!(
            Module::parse(&fixture.bytes[..cut], &Limits::default()).is_err(),
            "prefix of {cut} bytes unexpectedly parsed"
        );
    }
}

#[test]
fn writable_executable_section_is_rejected() {
    let mut fixture = Fixture::valid();
    fixture.set_section_flags(fixture.indices.text, SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR);
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::UnsafeSectionFlags
    );
}

#[test]
fn overlapping_sections_are_rejected() {
    let mut fixture = Fixture::valid();
    fixture.set_section_size(fixture.indices.text, 9);
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::SectionOverlap
    );
}

#[test]
fn oversized_bss_is_rejected() {
    let mut fixture = Fixture::valid();
    fixture.set_section_size(fixture.indices.bss, 64 * 1024 * 1024);
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::SectionTooLarge {
            limit: 32 * 1024 * 1024,
            actual: 64 * 1024 * 1024
        }
    );
}

#[test]
fn tls_section_is_rejected() {
    let mut fixture = Fixture::valid();
    fixture.set_section_flags(fixture.indices.rodata, SHF_ALLOC | SHF_TLS);
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::TlsUnsupported
    );
}

#[test]
fn init_array_section_is_rejected() {
    let mut fixture = Fixture::valid();
    fixture.set_section_type(fixture.indices.rodata, 14);
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::UnsupportedSectionType(14)
    );
}

#[test]
fn wrong_mandatory_section_flags_are_rejected() {
    let mut fixture = Fixture::valid();
    fixture.set_section_flags(fixture.indices.text, SHF_ALLOC);
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::BadSectionFlags(".text")
    );
}

#[test]
fn bad_section_alignment_is_rejected() {
    let mut fixture = Fixture::valid();
    fixture.set_section_addralign(fixture.indices.text, 3);
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::BadSectionHeader
    );
}

#[test]
fn section_out_of_bounds_is_rejected() {
    let mut fixture = Fixture::valid();
    fixture.set_section_size(fixture.indices.meta, 0xffff_ffff);
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::SectionOutOfBounds
    );
}

#[test]
fn unsigned_module_is_parseable_but_require_signature_fails() {
    let fixture = build(&FixtureOptions {
        signed: false,
        ..FixtureOptions::default()
    });
    let module = Module::parse(&fixture.bytes, &Limits::default()).unwrap();
    assert!(module.signature().is_none());
    assert_eq!(
        module.require_signature().unwrap_err(),
        KmaError::SignatureMissing
    );
}

#[test]
fn bad_signature_size_is_rejected() {
    let mut fixture = Fixture::valid();
    fixture.set_section_size(fixture.indices.signature.unwrap(), 79);
    assert_eq!(
        Module::parse(&fixture.bytes, &Limits::default()).unwrap_err(),
        KmaError::BadSignatureSize { actual: 79 }
    );
}
