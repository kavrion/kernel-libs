// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use alloc::vec::Vec;

use crate::KmaError;
use crate::Limits;
use crate::elf::{
    Elf, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB,
    Section,
};
use crate::meta::{ModuleMeta, parse_meta};
use crate::signature::{Signature, parse_signature};
use crate::symbol::{
    Import, KmaExport, Relocation, ResolveReport, SectionPlacement, Symbol, SymbolTable,
    bind_imports, check_imports, check_imports_against, check_imports_versioned,
    resolve_relocations,
};
use crate::{
    KMA_BSS_SECTION, KMA_DATA_SECTION, KMA_META_SECTION, KMA_RODATA_SECTION, KMA_SIGNATURE_SECTION,
    KMA_TEXT_SECTION,
};

/// A fully parsed and KMA-validated module image.
///
/// `Module::parse` runs the ELF structural checks, the mandatory-section
/// checks and the metadata/signature/symbol/relocation structural checks.
/// Import resolution and address range simulation are separate so the loader
/// can decide when to build a placement map.
#[derive(Debug)]
pub struct Module<'a> {
    elf: Elf<'a>,
    meta: ModuleMeta<'a>,
    signature: Option<Signature<'a>>,
    symbols: SymbolTable<'a>,
    relocations: Vec<Relocation>,
}

impl<'a> Module<'a> {
    /// Parses a complete `.kmod` image.
    pub fn parse(data: &'a [u8], limits: &Limits) -> Result<Self, KmaError> {
        let elf = Elf::parse(data, limits)?;

        let meta_section = require_section(&elf, KMA_META_SECTION)?;
        expect_section(meta_section, SHT_PROGBITS, SHF_ALLOC, KMA_META_SECTION)?;
        let meta = parse_meta(meta_section.data(), limits)?;

        let signature = match elf.section(KMA_SIGNATURE_SECTION) {
            Some(section) => {
                expect_section(*section, SHT_PROGBITS, 0, KMA_SIGNATURE_SECTION)?;
                Some(parse_signature(section.data())?)
            }
            None => None,
        };

        let text = require_section(&elf, KMA_TEXT_SECTION)?;
        expect_section(
            text,
            SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
            KMA_TEXT_SECTION,
        )?;
        if text.size == 0 {
            return Err(KmaError::EmptySection(KMA_TEXT_SECTION));
        }

        let rodata = require_section(&elf, KMA_RODATA_SECTION)?;
        expect_section(rodata, SHT_PROGBITS, SHF_ALLOC, KMA_RODATA_SECTION)?;

        let data_section = require_section(&elf, KMA_DATA_SECTION)?;
        expect_section(
            data_section,
            SHT_PROGBITS,
            SHF_ALLOC | SHF_WRITE,
            KMA_DATA_SECTION,
        )?;

        let bss = require_section(&elf, KMA_BSS_SECTION)?;
        expect_section(bss, SHT_NOBITS, SHF_ALLOC | SHF_WRITE, KMA_BSS_SECTION)?;

        validate_sections(
            &elf,
            [text.index, rodata.index, data_section.index, bss.index],
        )?;

        let symbols = elf.symbol_table()?;
        let relocations = elf.relocations_with(&symbols)?;

        Ok(Self {
            elf,
            meta,
            signature,
            symbols,
            relocations,
        })
    }

    /// Underlying ELF image.
    pub fn elf(&self) -> &Elf<'a> {
        &self.elf
    }

    /// Decoded metadata.
    pub fn meta(&self) -> &ModuleMeta<'a> {
        &self.meta
    }

    /// Signature envelope, if `.kma.signature` is present.
    pub fn signature(&self) -> Option<&Signature<'a>> {
        self.signature.as_ref()
    }

    /// Requires `.kma.signature` to be present.
    pub fn require_signature(&self) -> Result<&Signature<'a>, KmaError> {
        self.signature.as_ref().ok_or(KmaError::SignatureMissing)
    }

    /// Symbol table.
    pub fn symbol_table(&self) -> &SymbolTable<'a> {
        &self.symbols
    }

    /// All symbols, including index 0.
    pub fn symbols(&self) -> &[Symbol<'a>] {
        self.symbols.symbols()
    }

    /// First symbol with an exact name.
    pub fn symbol(&self, name: &str) -> Option<&Symbol<'a>> {
        self.symbols.find(name)
    }

    /// Validated relocations.
    pub fn relocations(&self) -> &[Relocation] {
        &self.relocations
    }

    /// Checks the module ABI against a kernel ABI.
    pub fn check_abi(&self, kernel_major: u16, kernel_minor: u16) -> Result<(), KmaError> {
        self.meta.check_abi(kernel_major, kernel_minor)
    }

    /// Checks the module `vermagic` against the running kernel value.
    pub fn check_vermagic(&self, kernel_vermagic: u32) -> Result<(), KmaError> {
        self.meta.check_vermagic(kernel_vermagic)
    }

    /// Verifies that every relocation import is present and kind-compatible.
    ///
    /// This is the M0 entry point: it preserves the existing behaviour and
    /// does not compare [`Import::version`]. Use
    /// [`Self::check_imports_versioned`] or [`Self::check_imports_against`]
    /// when a kernel export table is available.
    pub fn check_imports(&self, imports: &[Import<'_>]) -> Result<(), KmaError> {
        check_imports(&self.relocations, &self.symbols, imports)
    }

    /// Checks every undefined relocation symbol against a kernel export table.
    ///
    /// Only name and kind are compared; use [`Self::bind_imports`] to build a
    /// versioned import table and [`Self::check_imports_versioned`] to enforce
    /// the exact version.
    pub fn check_imports_against(&self, exports: &[KmaExport]) -> Result<(), KmaError> {
        check_imports_against(&self.relocations, &self.symbols, exports)
    }

    /// Builds the loader import table from a kernel export table.
    ///
    /// Every undefined relocation symbol must have an export with a
    /// compatible kind. Versions and addresses are copied from the exports.
    pub fn bind_imports(&self, exports: &[KmaExport]) -> Result<Vec<Import<'a>>, KmaError> {
        bind_imports(&self.relocations, &self.symbols, exports)
    }

    /// Validates an import table against the kernel exports.
    ///
    /// On top of [`Self::check_imports`], every import must match an export
    /// with the same name, the exact version and a compatible kind.
    pub fn check_imports_versioned(
        &self,
        imports: &[Import<'_>],
        exports: &[KmaExport],
    ) -> Result<(), KmaError> {
        check_imports_versioned(&self.relocations, &self.symbols, imports, exports)
    }

    /// Binds imports from `exports` and resolves the module relocations.
    ///
    /// Returns the imports alongside the simulated resolve report so a loader
    /// can apply the addresses without repeating the lookup.
    pub fn resolve_against(
        &self,
        exports: &[KmaExport],
        placements: &[SectionPlacement],
    ) -> Result<(ResolveReport, Vec<Import<'a>>), KmaError> {
        let imports = self.bind_imports(exports)?;
        self.check_imports_versioned(&imports, exports)?;
        let report = self.resolve(&imports, placements)?;
        Ok((report, imports))
    }

    /// Simulates relocation application against an import and placement table.
    ///
    /// No bytes are written: the method validates symbol resolution, section
    /// bounds, placement alignment/overlap and 32-bit relocation ranges.
    pub fn resolve(
        &self,
        imports: &[Import<'_>],
        placements: &[SectionPlacement],
    ) -> Result<ResolveReport, KmaError> {
        resolve_relocations(
            self.elf.sections(),
            &self.relocations,
            &self.symbols,
            imports,
            placements,
        )
    }
}

fn require_section<'a>(elf: &Elf<'a>, name: &'static str) -> Result<Section<'a>, KmaError> {
    elf.section(name)
        .copied()
        .ok_or(KmaError::MissingSection(name))
}

fn expect_section(
    section: Section<'_>,
    sh_type: u32,
    flags: u64,
    name: &'static str,
) -> Result<(), KmaError> {
    if section.sh_type != sh_type {
        return Err(KmaError::BadSectionType(name));
    }
    if section.flags != flags {
        return Err(KmaError::BadSectionFlags(name));
    }
    Ok(())
}

fn validate_sections(elf: &Elf<'_>, data_sections: [usize; 4]) -> Result<(), KmaError> {
    for section in elf.sections() {
        if section.index == 0 {
            continue;
        }
        match section.name {
            KMA_META_SECTION
            | KMA_SIGNATURE_SECTION
            | KMA_TEXT_SECTION
            | KMA_RODATA_SECTION
            | KMA_DATA_SECTION
            | KMA_BSS_SECTION => {}
            ".symtab" => expect_section(*section, SHT_SYMTAB, 0, ".symtab")?,
            ".strtab" => expect_section(*section, SHT_STRTAB, 0, ".strtab")?,
            ".shstrtab" => expect_section(*section, SHT_STRTAB, 0, ".shstrtab")?,
            name => {
                let target_name = name
                    .strip_prefix(".rela")
                    .ok_or(KmaError::ForbiddenSection)?;
                if target_name.is_empty() {
                    return Err(KmaError::BadSectionName);
                }
                let target_index =
                    usize::try_from(section.info).map_err(|_| KmaError::BadSectionLink)?;
                let target = elf
                    .section_by_index(target_index)
                    .ok_or(KmaError::BadSectionLink)?;
                if target.name != target_name {
                    return Err(KmaError::BadSectionName);
                }
                if !data_sections.contains(&target.index) {
                    return Err(KmaError::ForbiddenSection);
                }
                if section.flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR) != 0 {
                    return Err(KmaError::ForbiddenSection);
                }
            }
        }
    }
    Ok(())
}
