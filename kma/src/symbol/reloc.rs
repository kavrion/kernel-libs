// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use alloc::vec::Vec;

use crate::KmaError;
use crate::elf::{Elf, SHT_RELA};
use crate::read::{i64_at, u64_at};

use super::table::{SymbolBinding, SymbolTable};

const ELF64_RELA_SIZE: usize = 24;

/// Supported `R_X86_64_*` relocation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelocKind {
    /// `R_X86_64_64`, 64-bit absolute.
    Abs64,
    /// `R_X86_64_PC32`, 32-bit PC-relative.
    Pc32,
    /// `R_X86_64_PLT32`, 32-bit PC-relative (static link semantics).
    Plt32,
    /// `R_X86_64_32`, 32-bit zero-extended absolute.
    Abs32,
    /// `R_X86_64_32S`, 32-bit sign-extended absolute.
    Abs32S,
}

impl RelocKind {
    /// Decodes an `ELF64_R_TYPE`.
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Abs64),
            2 => Some(Self::Pc32),
            4 => Some(Self::Plt32),
            10 => Some(Self::Abs32),
            11 => Some(Self::Abs32S),
            _ => None,
        }
    }

    /// Returns the wire encoding of this relocation kind.
    pub fn raw(self) -> u32 {
        match self {
            Self::Abs64 => 1,
            Self::Pc32 => 2,
            Self::Plt32 => 4,
            Self::Abs32 => 10,
            Self::Abs32S => 11,
        }
    }

    /// Number of bytes written by this relocation.
    pub fn width(self) -> u64 {
        match self {
            Self::Abs64 => 8,
            Self::Pc32 | Self::Plt32 | Self::Abs32 | Self::Abs32S => 4,
        }
    }

    /// Returns whether the relocation is PC-relative.
    pub fn is_pc_relative(self) -> bool {
        matches!(self, Self::Pc32 | Self::Plt32)
    }
}

/// A validated relocation entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    /// Index of the `SHT_RELA` section that contains this entry.
    pub section_index: usize,
    /// Section patched by the relocation (`sh_info`).
    pub target_section: usize,
    /// Offset inside the target section.
    pub offset: u64,
    /// Relocation kind.
    pub kind: RelocKind,
    /// Symbol table index.
    pub symbol: usize,
    /// Addend.
    pub addend: i64,
}

impl<'a> Elf<'a> {
    /// Parses every `SHT_RELA` section using a fresh symbol table.
    pub fn relocations(&self) -> Result<Vec<Relocation>, KmaError> {
        let symbols = self.symbol_table()?;
        self.relocations_with(&symbols)
    }

    pub(crate) fn relocations_with(
        &self,
        symbols: &SymbolTable<'a>,
    ) -> Result<Vec<Relocation>, KmaError> {
        let symtab_index = self.symtab_index().ok_or(KmaError::BadSymbolTable)?;
        let mut relocations = Vec::new();

        for section in self.sections() {
            if section.sh_type != SHT_RELA {
                continue;
            }
            let link = usize::try_from(section.link).map_err(|_| KmaError::BadRelocationTable)?;
            if link != symtab_index {
                return Err(KmaError::BadRelocationTable);
            }
            let target_index =
                usize::try_from(section.info).map_err(|_| KmaError::BadRelocationTable)?;
            let target = self
                .section_by_index(target_index)
                .ok_or(KmaError::BadRelocationTable)?;
            if target_index == 0 || target.sh_type == 0 {
                return Err(KmaError::BadRelocationTable);
            }
            let bytes = section.data();
            if section.entsize != ELF64_RELA_SIZE as u64 || bytes.len() % ELF64_RELA_SIZE != 0 {
                return Err(KmaError::BadRelocationTable);
            }
            let count = bytes.len() / ELF64_RELA_SIZE;
            relocations
                .try_reserve(count)
                .map_err(|_| KmaError::AllocationFailed)?;

            for index in 0..count {
                let base = index
                    .checked_mul(ELF64_RELA_SIZE)
                    .ok_or(KmaError::ArithmeticOverflow)?;
                let offset = u64_at(bytes, base)?;
                let info = u64_at(bytes, base + 8)?;
                let addend = i64_at(bytes, base + 16)?;
                let raw_kind =
                    u32::try_from(info & 0xffff_ffff).map_err(|_| KmaError::BadRelocationTable)?;
                let kind =
                    RelocKind::from_raw(raw_kind).ok_or(KmaError::BadRelocationType(raw_kind))?;
                let symbol_index =
                    usize::try_from(info >> 32).map_err(|_| KmaError::BadRelocationSymbol(0))?;
                if symbol_index == 0 {
                    return Err(KmaError::BadRelocationSymbol(symbol_index));
                }
                let symbol = symbols
                    .get(symbol_index)
                    .ok_or(KmaError::BadRelocationSymbol(symbol_index))?;
                if symbol.is_undefined() && symbol.binding == SymbolBinding::Local {
                    return Err(KmaError::BadRelocationSymbol(symbol_index));
                }

                let end = offset
                    .checked_add(kind.width())
                    .ok_or(KmaError::RelocationOutOfBounds)?;
                if end > target.size {
                    return Err(KmaError::RelocationOutOfBounds);
                }

                relocations.push(Relocation {
                    section_index: section.index,
                    target_section: target_index,
                    offset,
                    kind,
                    symbol: symbol_index,
                    addend,
                });
            }
        }

        Ok(relocations)
    }
}

#[cfg(test)]
mod tests {
    use super::RelocKind;

    #[test]
    fn relocation_whitelist_matches_x86_64_numbers() {
        assert_eq!(RelocKind::Abs64.raw(), 1);
        assert_eq!(RelocKind::Pc32.raw(), 2);
        assert_eq!(RelocKind::Plt32.raw(), 4);
        assert_eq!(RelocKind::Abs32.raw(), 10);
        assert_eq!(RelocKind::Abs32S.raw(), 11);
        assert_eq!(RelocKind::Abs64.width(), 8);
        assert_eq!(RelocKind::Pc32.width(), 4);
        assert!(RelocKind::Pc32.is_pc_relative());
        assert!(RelocKind::Plt32.is_pc_relative());
        assert!(!RelocKind::Abs64.is_pc_relative());
        assert_eq!(RelocKind::from_raw(3), None);
        assert_eq!(RelocKind::from_raw(12), None);
    }
}
