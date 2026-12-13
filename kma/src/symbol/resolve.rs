// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use alloc::vec::Vec;

use crate::KmaError;
use crate::elf::Section;

use super::reloc::{RelocKind, Relocation};
use super::table::{SymbolKind, SymbolSection, SymbolTable};

/// A kernel export available to modules.
///
/// The layout lives in this crate so [`Module::check_imports_against`] can
/// consume it. `kernel_core::kma` re-exports the type and builds the default
/// kernel table with `DEFAULT_EXPORTS`.
///
/// `version` is the FNV-1a 32-bit hash of the frozen symbol signature (see
/// [`crate::symbol_version`]). The loader resolves every undefined relocation
/// symbol against a table of these entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmaExport {
    /// Symbol name as it appears in the module symbol table.
    pub name: &'static str,
    /// FNV-1a hash of the frozen signature.
    pub version: u32,
    /// Export kind used for compatibility checks.
    pub kind: ExportKind,
    /// Runtime address of the exported function or data object.
    pub addr: u64,
}

/// A kernel export available to modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Import<'a> {
    /// Symbol name.
    pub name: &'a str,
    /// FNV-1a hash of the frozen signature, carried for loader/policy checks.
    ///
    /// [`check_imports`] preserves the M0 behaviour and does not compare the
    /// version. [`check_imports_versioned`] compares it against a
    /// [`KmaExport`] table, and [`Module::check_imports_against`] binds
    /// imports from that table.
    pub version: u32,
    /// Export kind used for compatibility checks.
    pub kind: ExportKind,
    /// Runtime address assigned by the kernel.
    pub addr: u64,
}

impl Import<'_> {
    /// Checks that this resolved import satisfies a kernel export exactly:
    /// name, version and kind must match.
    pub fn matches_export(&self, export: &KmaExport) -> bool {
        self.name == export.name
            && self.version == export.version
            && export_kinds_compatible(self.kind, export.kind)
    }
}

/// Kind of a kernel export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    /// Function pointer.
    Function,
    /// Data object.
    Data,
    /// Opaque symbol, compatible with every ELF symbol kind.
    Opaque,
}

/// Runtime address chosen for one ELF section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionPlacement {
    /// Section index.
    pub index: usize,
    /// Load address.
    pub addr: u64,
}

/// Result of a simulated relocation pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolveReport {
    /// Number of relocations checked.
    pub relocations: usize,
    /// Number of distinct imports referenced.
    pub imports_used: usize,
}

pub(crate) fn check_imports(
    relocations: &[Relocation],
    symbols: &SymbolTable<'_>,
    imports: &[Import<'_>],
) -> Result<(), KmaError> {
    for (index, import) in imports.iter().enumerate() {
        if import.name.is_empty() {
            return Err(KmaError::BadImport);
        }
        if imports
            .iter()
            .take(index)
            .any(|other| other.name == import.name)
        {
            return Err(KmaError::DuplicateImport);
        }
    }

    for relocation in relocations {
        let symbol = symbols
            .get(relocation.symbol)
            .ok_or(KmaError::BadRelocationSymbol(relocation.symbol))?;
        if symbol.is_undefined() {
            let import = find_import(imports, symbol.name)
                .ok_or(KmaError::MissingSymbol(relocation.symbol))?;
            if !kind_compatible(symbol.kind, import.kind) {
                return Err(KmaError::SymbolKindMismatch(relocation.symbol));
            }
        }
    }
    Ok(())
}

/// Checks every undefined relocation symbol against the kernel export table.
///
/// Only name and ELF-kind compatibility are compared; version binding happens
/// in [`check_imports_versioned`] and [`bind_imports`].
pub(crate) fn check_imports_against(
    relocations: &[Relocation],
    symbols: &SymbolTable<'_>,
    exports: &[KmaExport],
) -> Result<(), KmaError> {
    validate_exports(exports)?;
    for relocation in relocations {
        let symbol = symbols
            .get(relocation.symbol)
            .ok_or(KmaError::BadRelocationSymbol(relocation.symbol))?;
        if symbol.is_undefined() {
            let export = find_export(exports, symbol.name)
                .ok_or(KmaError::MissingSymbol(relocation.symbol))?;
            if !kind_compatible(symbol.kind, export.kind) {
                return Err(KmaError::SymbolKindMismatch(relocation.symbol));
            }
        }
    }
    Ok(())
}

/// Builds the loader import table from the kernel export table.
///
/// Every undefined symbol referenced by a relocation must have an export with
/// a compatible kind. The resulting [`Import`] entries carry the kernel
/// version and address, so the loader can hand them to
/// [`resolve_relocations`] unchanged.
pub(crate) fn bind_imports<'a>(
    relocations: &[Relocation],
    symbols: &SymbolTable<'a>,
    exports: &[KmaExport],
) -> Result<Vec<Import<'a>>, KmaError> {
    validate_exports(exports)?;
    let mut imports: Vec<Import<'a>> = Vec::new();
    for relocation in relocations {
        let symbol = symbols
            .get(relocation.symbol)
            .ok_or(KmaError::BadRelocationSymbol(relocation.symbol))?;
        if !symbol.is_undefined() || imports.iter().any(|import| import.name == symbol.name) {
            continue;
        }
        let export =
            find_export(exports, symbol.name).ok_or(KmaError::MissingSymbol(relocation.symbol))?;
        if !kind_compatible(symbol.kind, export.kind) {
            return Err(KmaError::SymbolKindMismatch(relocation.symbol));
        }
        imports.push(Import {
            name: symbol.name,
            version: export.version,
            kind: export.kind,
            addr: export.addr,
        });
    }
    Ok(imports)
}

/// Validates a loader import table against the kernel exports.
///
/// Adds the version comparison on top of [`check_imports`]: every import must
/// match an export with the same name, version and compatible kind.
pub(crate) fn check_imports_versioned(
    relocations: &[Relocation],
    symbols: &SymbolTable<'_>,
    imports: &[Import<'_>],
    exports: &[KmaExport],
) -> Result<(), KmaError> {
    validate_exports(exports)?;
    check_imports(relocations, symbols, imports)?;
    for (index, import) in imports.iter().enumerate() {
        let export = find_export(exports, import.name).ok_or(KmaError::MissingExport(index))?;
        if import.version != export.version {
            return Err(KmaError::ImportVersionMismatch(index));
        }
        if !export_kinds_compatible(import.kind, export.kind) {
            return Err(KmaError::ExportKindMismatch(index));
        }
    }
    Ok(())
}

fn validate_exports(exports: &[KmaExport]) -> Result<(), KmaError> {
    for (index, export) in exports.iter().enumerate() {
        if export.name.is_empty() {
            return Err(KmaError::BadExport);
        }
        if exports
            .iter()
            .take(index)
            .any(|other| other.name == export.name)
        {
            return Err(KmaError::DuplicateExport);
        }
    }
    Ok(())
}

pub(crate) fn resolve_relocations(
    sections: &[Section<'_>],
    relocations: &[Relocation],
    symbols: &SymbolTable<'_>,
    imports: &[Import<'_>],
    placements: &[SectionPlacement],
) -> Result<ResolveReport, KmaError> {
    check_imports(relocations, symbols, imports)?;
    validate_placements(sections, placements)?;

    let mut used = alloc::vec![false; imports.len()];
    for relocation in relocations {
        let target = sections
            .get(relocation.target_section)
            .ok_or(KmaError::MissingPlacement(relocation.target_section))?;
        let target_base = placement_address(placements, relocation.target_section)
            .ok_or(KmaError::MissingPlacement(relocation.target_section))?;
        let end = relocation
            .offset
            .checked_add(relocation.kind.width())
            .ok_or(KmaError::RelocationOutOfBounds)?;
        if end > target.size {
            return Err(KmaError::RelocationOutOfBounds);
        }

        let symbol = symbols
            .get(relocation.symbol)
            .ok_or(KmaError::BadRelocationSymbol(relocation.symbol))?;
        let (symbol_address, import_index) = match symbol.section {
            SymbolSection::Undefined => {
                let import_index = imports
                    .iter()
                    .position(|import| import.name == symbol.name)
                    .ok_or(KmaError::MissingSymbol(relocation.symbol))?;
                let import = imports
                    .get(import_index)
                    .ok_or(KmaError::MissingSymbol(relocation.symbol))?;
                if !kind_compatible(symbol.kind, import.kind) {
                    return Err(KmaError::SymbolKindMismatch(relocation.symbol));
                }
                (import.addr, Some(import_index))
            }
            SymbolSection::Absolute => (symbol.value, None),
            SymbolSection::Section(index) => {
                let base = placement_address(placements, index)
                    .ok_or(KmaError::MissingPlacement(index))?;
                let address = base
                    .checked_add(symbol.value)
                    .ok_or(KmaError::RelocationRange)?;
                (address, None)
            }
        };
        if let Some(index) = import_index
            && let Some(slot) = used.get_mut(index)
        {
            *slot = true;
        }

        let addend = i128::from(relocation.addend);
        let value = i128::from(symbol_address)
            .checked_add(addend)
            .ok_or(KmaError::RelocationRange)?;
        match relocation.kind {
            RelocKind::Abs64 => {
                if value < 0 || value > i128::from(u64::MAX) {
                    return Err(KmaError::RelocationRange);
                }
            }
            RelocKind::Abs32 => {
                if value < 0 || value > i128::from(u32::MAX) {
                    return Err(KmaError::RelocationRange);
                }
            }
            RelocKind::Abs32S => {
                if value < i128::from(i32::MIN) || value > i128::from(i32::MAX) {
                    return Err(KmaError::RelocationRange);
                }
            }
            RelocKind::Pc32 | RelocKind::Plt32 => {
                let place = target_base
                    .checked_add(relocation.offset)
                    .ok_or(KmaError::RelocationRange)?;
                let delta = value
                    .checked_sub(i128::from(place))
                    .ok_or(KmaError::RelocationRange)?;
                if delta < i128::from(i32::MIN) || delta > i128::from(i32::MAX) {
                    return Err(KmaError::RelocationRange);
                }
            }
        }
    }

    Ok(ResolveReport {
        relocations: relocations.len(),
        imports_used: used.iter().filter(|used| **used).count(),
    })
}

fn validate_placements(
    sections: &[Section<'_>],
    placements: &[SectionPlacement],
) -> Result<(), KmaError> {
    for (position, placement) in placements.iter().enumerate() {
        let section = sections
            .get(placement.index)
            .ok_or(KmaError::BadPlacement(placement.index))?;
        if placements
            .iter()
            .take(position)
            .any(|other| other.index == placement.index)
        {
            return Err(KmaError::DuplicatePlacement(placement.index));
        }
        if section.addralign > 1 && placement.addr % section.addralign != 0 {
            return Err(KmaError::BadPlacement(placement.index));
        }
        let end = placement
            .addr
            .checked_add(section.size)
            .ok_or(KmaError::BadPlacement(placement.index))?;

        for other in placements.iter().take(position) {
            let other_section = sections
                .get(other.index)
                .ok_or(KmaError::BadPlacement(other.index))?;
            if section.size == 0 || other_section.size == 0 {
                continue;
            }
            let other_end = other
                .addr
                .checked_add(other_section.size)
                .ok_or(KmaError::BadPlacement(other.index))?;
            if placement.addr < other_end && other.addr < end {
                return Err(KmaError::OverlappingPlacement(other.index, placement.index));
            }
        }
    }
    Ok(())
}

fn placement_address(placements: &[SectionPlacement], index: usize) -> Option<u64> {
    placements
        .iter()
        .find(|placement| placement.index == index)
        .map(|placement| placement.addr)
}

fn find_import<'a, 'b>(imports: &'a [Import<'b>], name: &str) -> Option<&'a Import<'b>> {
    imports.iter().find(|import| import.name == name)
}

fn find_export<'a>(exports: &'a [KmaExport], name: &str) -> Option<&'a KmaExport> {
    exports.iter().find(|export| export.name == name)
}

fn kind_compatible(symbol: SymbolKind, export: ExportKind) -> bool {
    matches!(
        (symbol, export),
        (_, ExportKind::Opaque)
            | (
                SymbolKind::NoType | SymbolKind::Section | SymbolKind::File,
                _
            )
            | (SymbolKind::Function, ExportKind::Function)
            | (SymbolKind::Object, ExportKind::Data)
    )
}

fn export_kinds_compatible(import: ExportKind, export: ExportKind) -> bool {
    matches!(
        (import, export),
        (_, ExportKind::Opaque)
            | (ExportKind::Opaque, _)
            | (ExportKind::Function, ExportKind::Function)
            | (ExportKind::Data, ExportKind::Data)
    )
}
