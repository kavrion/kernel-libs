// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use crate::KmaError;
use crate::elf::Section;

use super::reloc::{RelocKind, Relocation};
use super::table::{SymbolKind, SymbolSection, SymbolTable};

/// A kernel export available to modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Import<'a> {
    /// Symbol name.
    pub name: &'a str,
    /// FNV-1a hash of the frozen signature, carried for loader/policy checks.
    ///
    /// KMA v1 symbols do not encode a required version, so this parser does
    /// not compare it.
    pub version: u32,
    /// Export kind used for compatibility checks.
    pub kind: ExportKind,
    /// Runtime address assigned by the kernel.
    pub addr: u64,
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
