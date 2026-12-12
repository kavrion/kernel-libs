// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use alloc::vec::Vec;

use crate::KmaError;
use crate::elf::{Elf, SHT_STRTAB};
use crate::read::{c_str_at, u32_at, u64_at, usize_from_u64};

const ELF64_SYMBOL_SIZE: usize = 24;
const MAX_SYMBOL_NAME_LEN: usize = 4096;

const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;
const SHN_COMMON: u16 = 0xfff2;
const SHN_XINDEX: u16 = 0xffff;
const SHN_LORESERVE: u16 = 0xff00;

/// ELF symbol binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolBinding {
    /// `STB_LOCAL`.
    Local,
    /// `STB_GLOBAL`.
    Global,
    /// `STB_WEAK`.
    Weak,
}

/// ELF symbol type accepted by KMA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    /// `STT_NOTYPE`.
    NoType,
    /// `STT_OBJECT`.
    Object,
    /// `STT_FUNC`.
    Function,
    /// `STT_SECTION`.
    Section,
    /// `STT_FILE`.
    File,
}

/// ELF symbol visibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolVisibility {
    /// `STV_DEFAULT`.
    Default,
    /// `STV_INTERNAL`.
    Internal,
    /// `STV_HIDDEN`.
    Hidden,
    /// `STV_PROTECTED`.
    Protected,
}

/// Where a defined symbol lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolSection {
    /// Undefined import.
    Undefined,
    /// Absolute value (`SHN_ABS`).
    Absolute,
    /// Offset inside the given section index.
    Section(usize),
}

/// A validated `.symtab` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Symbol<'a> {
    /// Index in `.symtab`.
    pub index: usize,
    /// Symbol name (`""` only for the null symbol or anonymous sections).
    pub name: &'a str,
    /// Binding.
    pub binding: SymbolBinding,
    /// Type.
    pub kind: SymbolKind,
    /// Visibility.
    pub visibility: SymbolVisibility,
    /// Section association.
    pub section: SymbolSection,
    /// Section-relative value, or absolute value for `SHN_ABS`.
    pub value: u64,
    /// Symbol size.
    pub size: u64,
}

impl Symbol<'_> {
    /// Returns whether this symbol is an undefined import.
    pub fn is_undefined(&self) -> bool {
        self.section == SymbolSection::Undefined
    }
}

/// Validated symbol table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolTable<'a> {
    symbols: Vec<Symbol<'a>>,
    first_global: usize,
}

impl<'a> SymbolTable<'a> {
    /// All symbols, including index 0.
    pub fn symbols(&self) -> &[Symbol<'a>] {
        &self.symbols
    }

    /// Symbol by table index.
    pub fn get(&self, index: usize) -> Option<&Symbol<'a>> {
        self.symbols.get(index)
    }

    /// Index of the first non-local symbol (`sh_info`).
    pub fn first_global(&self) -> usize {
        self.first_global
    }

    /// First symbol with an exact name.
    pub fn find(&self, name: &str) -> Option<&Symbol<'a>> {
        self.symbols.iter().find(|symbol| symbol.name == name)
    }
}

impl<'a> Elf<'a> {
    /// Parses and validates `.symtab` and its linked string table.
    pub fn symbol_table(&self) -> Result<SymbolTable<'a>, KmaError> {
        let symtab_index = self.symtab_index().ok_or(KmaError::BadSymbolTable)?;
        let symtab = self
            .section_by_index(symtab_index)
            .ok_or(KmaError::BadSymbolTable)?;
        let strtab_index = usize::try_from(symtab.link).map_err(|_| KmaError::BadSymbolTable)?;
        let strtab = self
            .section_by_index(strtab_index)
            .ok_or(KmaError::BadSymbolTable)?;
        if strtab.sh_type != SHT_STRTAB {
            return Err(KmaError::BadSymbolTable);
        }

        let bytes = symtab.data();
        if symtab.entsize != ELF64_SYMBOL_SIZE as u64 || bytes.len() % ELF64_SYMBOL_SIZE != 0 {
            return Err(KmaError::BadSymbolTable);
        }
        let count = bytes.len() / ELF64_SYMBOL_SIZE;
        if count == 0 {
            return Err(KmaError::BadSymbolTable);
        }
        let first_global = usize::try_from(symtab.info).map_err(|_| KmaError::BadSymbolTable)?;
        if first_global == 0 || first_global > count {
            return Err(KmaError::BadSymbolTable);
        }

        let strtab_data = strtab.data();
        let mut symbols = Vec::with_capacity(count);
        for index in 0..count {
            let base = index
                .checked_mul(ELF64_SYMBOL_SIZE)
                .ok_or(KmaError::ArithmeticOverflow)?;
            let st_name = u32_at(bytes, base)?;
            let st_info = bytes.get(base + 4).copied().ok_or(KmaError::Truncated)?;
            let st_other = bytes.get(base + 5).copied().ok_or(KmaError::Truncated)?;
            let st_shndx = u16::from_le_bytes(
                bytes
                    .get(base + 6..base + 8)
                    .and_then(|value| value.try_into().ok())
                    .ok_or(KmaError::Truncated)?,
            );
            let st_value = u64_at(bytes, base + 8)?;
            let st_size = u64_at(bytes, base + 16)?;

            let binding = match st_info >> 4 {
                0 => SymbolBinding::Local,
                1 => SymbolBinding::Global,
                2 => SymbolBinding::Weak,
                _ => return Err(KmaError::BadSymbol),
            };
            if (index < first_global) != (binding == SymbolBinding::Local) {
                return Err(KmaError::BadSymbol);
            }

            let kind = match st_info & 0x0f {
                0 => SymbolKind::NoType,
                1 => SymbolKind::Object,
                2 => SymbolKind::Function,
                3 => SymbolKind::Section,
                4 => SymbolKind::File,
                6 => return Err(KmaError::TlsUnsupported),
                _ => return Err(KmaError::BadSymbol),
            };

            let visibility = match st_other & 0x03 {
                0 => SymbolVisibility::Default,
                1 => SymbolVisibility::Internal,
                2 => SymbolVisibility::Hidden,
                3 => SymbolVisibility::Protected,
                _ => return Err(KmaError::BadSymbol),
            };
            if st_other & !0x03 != 0 {
                return Err(KmaError::BadSymbol);
            }

            if index == 0
                && (st_name != 0
                    || st_info != 0
                    || st_other != 0
                    || st_shndx != 0
                    || st_value != 0
                    || st_size != 0)
            {
                return Err(KmaError::BadSymbol);
            }

            let name = if st_name == 0 {
                ""
            } else {
                let name_offset = usize_from_u64(u64::from(st_name))?;
                c_str_at(strtab_data, name_offset, MAX_SYMBOL_NAME_LEN)
                    .map_err(|_| KmaError::BadSymbol)?
            };
            if index != 0 && name.is_empty() && kind != SymbolKind::Section {
                return Err(KmaError::BadSymbol);
            }

            let section = match st_shndx {
                SHN_UNDEF => {
                    if st_value != 0 || st_size != 0 {
                        return Err(KmaError::BadSymbol);
                    }
                    if matches!(kind, SymbolKind::Section | SymbolKind::File) {
                        return Err(KmaError::BadSymbol);
                    }
                    SymbolSection::Undefined
                }
                SHN_ABS => SymbolSection::Absolute,
                SHN_COMMON | SHN_XINDEX => return Err(KmaError::BadSymbol),
                raw if raw >= SHN_LORESERVE => return Err(KmaError::BadSymbol),
                raw => {
                    let section_index = usize::from(raw);
                    if section_index == 0 {
                        return Err(KmaError::BadSymbol);
                    }
                    let target = self
                        .section_by_index(section_index)
                        .ok_or(KmaError::BadSymbol)?;
                    let end = st_value
                        .checked_add(st_size)
                        .ok_or(KmaError::SymbolOutOfBounds)?;
                    if st_value > target.size || end > target.size {
                        return Err(KmaError::SymbolOutOfBounds);
                    }
                    if kind == SymbolKind::Section && (st_value != 0 || st_size != 0) {
                        return Err(KmaError::BadSymbol);
                    }
                    SymbolSection::Section(section_index)
                }
            };
            if kind == SymbolKind::File && section != SymbolSection::Absolute {
                return Err(KmaError::BadSymbol);
            }

            symbols.push(Symbol {
                index,
                name,
                binding,
                kind,
                visibility,
                section,
                value: st_value,
                size: st_size,
            });
        }

        Ok(SymbolTable {
            symbols,
            first_global,
        })
    }
}
