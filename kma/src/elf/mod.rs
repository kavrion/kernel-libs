// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use alloc::vec::Vec;

use crate::KmaError;
use crate::Limits;
use crate::read::{c_str_at, slice_at, u16_at, u32_at, u64_at, usize_from_u64};

mod section;

pub use section::Section;
use section::validate_section;

pub(crate) const ELF_HEADER_SIZE: usize = 64;
pub(crate) const ELF_SECTION_HEADER_SIZE: usize = 64;

pub(crate) const SHT_PROGBITS: u32 = 1;
pub(crate) const SHT_SYMTAB: u32 = 2;
pub(crate) const SHT_STRTAB: u32 = 3;
pub(crate) const SHT_RELA: u32 = 4;
pub(crate) const SHT_NOBITS: u32 = 8;

pub(crate) const SHF_WRITE: u64 = 0x1;
pub(crate) const SHF_ALLOC: u64 = 0x2;
pub(crate) const SHF_EXECINSTR: u64 = 0x4;

const MAX_SECTION_NAME_LEN: usize = 1024;

const ET_REL: u16 = 1;
const EM_X86_64: u16 = 62;
const SHN_XINDEX: u16 = 0xffff;

/// Decoded ELF64 header fields relevant to KMA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfHeader {
    /// `EI_OSABI`.
    pub os_abi: u8,
    /// `EI_ABIVERSION`.
    pub abi_version: u8,
    /// `e_type` (`ET_REL` for a valid module).
    pub elf_type: u16,
    /// `e_machine` (`EM_X86_64` for a valid module).
    pub machine: u16,
    /// `e_version`.
    pub version: u32,
    /// `e_entry` (must be zero for `ET_REL`).
    pub entry: u64,
    /// `e_flags`.
    pub flags: u32,
    /// `e_ehsize`.
    pub ehsize: u16,
    /// `e_phentsize` (must be zero).
    pub phentsize: u16,
    /// `e_phnum` (must be zero).
    pub phnum: u16,
    /// `e_shentsize`.
    pub shentsize: u16,
    /// `e_shoff`.
    pub shoff: u64,
    /// Effective section count, including extended numbering.
    pub section_count: usize,
    /// Effective section-name string table index.
    pub shstrndx: usize,
}

/// Parsed and structurally validated ELF64 `ET_REL` image.
#[derive(Debug)]
pub struct Elf<'a> {
    data: &'a [u8],
    header: ElfHeader,
    sections: Vec<Section<'a>>,
    symtab: Option<usize>,
}

impl<'a> Elf<'a> {
    /// Parses and validates an ELF64 `ET_REL` / `EM_X86_64` image.
    ///
    /// This performs structural validation only: KMA-specific mandatory
    /// sections and metadata are checked by [`crate::Module::parse`].
    pub fn parse(data: &'a [u8], limits: &Limits) -> Result<Self, KmaError> {
        if data.len() > limits.max_file_size {
            return Err(KmaError::InputTooLarge {
                limit: limits.max_file_size,
                actual: data.len(),
            });
        }
        if data.len() < ELF_HEADER_SIZE {
            return Err(KmaError::Truncated);
        }

        let ident = data.get(..ELF_HEADER_SIZE).ok_or(KmaError::Truncated)?;
        if ident.get(..4) != Some(b"\x7fELF") {
            return Err(KmaError::BadElfMagic);
        }
        if ident.get(4).copied() != Some(2) {
            return Err(KmaError::BadElfClass);
        }
        if ident.get(5).copied() != Some(1) {
            return Err(KmaError::BadElfData);
        }
        if ident.get(6).copied() != Some(1) {
            return Err(KmaError::BadElfIdent);
        }
        let os_abi = ident.get(7).copied().ok_or(KmaError::Truncated)?;
        if os_abi != 0 && os_abi != 3 {
            return Err(KmaError::BadElfIdent);
        }
        let abi_version = ident.get(8).copied().ok_or(KmaError::Truncated)?;
        if abi_version != 0 {
            return Err(KmaError::BadElfIdent);
        }
        if ident.get(9..16) != Some(&[0u8; 7][..]) {
            return Err(KmaError::BadElfIdent);
        }

        let elf_type = u16_at(data, 16)?;
        let machine = u16_at(data, 18)?;
        let version = u32_at(data, 20)?;
        let entry = u64_at(data, 24)?;
        let phoff = u64_at(data, 32)?;
        let shoff_raw = u64_at(data, 40)?;
        let flags = u32_at(data, 48)?;
        let ehsize = u16_at(data, 52)?;
        let phentsize = u16_at(data, 54)?;
        let phnum = u16_at(data, 56)?;
        let shentsize = u16_at(data, 58)?;
        let shnum_raw = u16_at(data, 60)?;
        let shstrndx_raw = u16_at(data, 62)?;

        if elf_type != ET_REL {
            return Err(KmaError::BadElfType);
        }
        if machine != EM_X86_64 {
            return Err(KmaError::BadElfMachine);
        }
        if version != 1 || entry != 0 || flags != 0 {
            return Err(KmaError::BadElfHeader);
        }
        if ehsize as usize != ELF_HEADER_SIZE || shentsize as usize != ELF_SECTION_HEADER_SIZE {
            return Err(KmaError::BadElfHeader);
        }
        if phoff != 0 || phnum != 0 || phentsize != 0 {
            return Err(KmaError::ProgramHeadersUnsupported);
        }
        if shoff_raw == 0 {
            return Err(KmaError::BadSectionTable);
        }

        let shoff = usize_from_u64(shoff_raw)?;
        if shoff < ELF_HEADER_SIZE || shoff % 8 != 0 {
            return Err(KmaError::BadSectionTable);
        }

        let section0 = RawSection::parse(data, shoff)?;
        validate_null_section(&section0)?;

        let section_count = if shnum_raw == 0 {
            usize_from_u64(section0.size)?
        } else {
            usize::from(shnum_raw)
        };
        if section_count == 0 {
            return Err(KmaError::BadSectionTable);
        }
        if section_count > limits.max_sections {
            return Err(KmaError::TooManySections {
                limit: limits.max_sections,
                actual: section_count,
            });
        }

        let shstrndx = if shstrndx_raw == SHN_XINDEX {
            usize::try_from(section0.link).map_err(|_| KmaError::BadSectionTable)?
        } else {
            if shstrndx_raw >= 0x8000 {
                return Err(KmaError::BadSectionTable);
            }
            usize::from(shstrndx_raw)
        };
        if shstrndx == 0 || shstrndx >= section_count {
            return Err(KmaError::BadSectionTable);
        }

        let table_size = section_count
            .checked_mul(ELF_SECTION_HEADER_SIZE)
            .ok_or(KmaError::ArithmeticOverflow)?;
        let table_end = shoff
            .checked_add(table_size)
            .ok_or(KmaError::ArithmeticOverflow)?;
        if table_end > data.len() {
            return Err(KmaError::Truncated);
        }

        let mut raw_sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let offset = index
                .checked_mul(ELF_SECTION_HEADER_SIZE)
                .and_then(|value| shoff.checked_add(value))
                .ok_or(KmaError::ArithmeticOverflow)?;
            raw_sections.push(RawSection::parse(data, offset)?);
        }

        let shstr_raw = raw_sections
            .get(shstrndx)
            .ok_or(KmaError::BadSectionTable)?;
        if shstr_raw.sh_type != SHT_STRTAB {
            return Err(KmaError::BadSectionTable);
        }
        let shstr_data = section_file_slice(data, shstr_raw)?;

        let mut sections = Vec::with_capacity(section_count);
        for (index, raw) in raw_sections.iter().enumerate() {
            let name = if index == 0 {
                if raw.name_off != 0 {
                    return Err(KmaError::BadSectionName);
                }
                ""
            } else {
                let name_offset = usize_from_u64(u64::from(raw.name_off))?;
                c_str_at(shstr_data, name_offset, MAX_SECTION_NAME_LEN)
                    .map_err(|_| KmaError::BadSectionName)?
            };
            let section = Section {
                index,
                name,
                sh_type: raw.sh_type,
                flags: raw.flags,
                addr: raw.addr,
                offset: raw.offset,
                size: if index == 0 { 0 } else { raw.size },
                link: if index == 0 { 0 } else { raw.link },
                info: if index == 0 { 0 } else { raw.info },
                addralign: raw.addralign,
                entsize: raw.entsize,
                data: if index == 0 {
                    &[]
                } else {
                    section_file_slice(data, raw)?
                },
            };
            validate_section(&section, &sections, limits, data.len(), shoff, table_end)?;
            sections.push(section);
        }

        let symtab = validate_links(&sections, limits)?;

        Ok(Self {
            data,
            header: ElfHeader {
                os_abi,
                abi_version,
                elf_type,
                machine,
                version,
                entry,
                flags,
                ehsize,
                phentsize,
                phnum,
                shentsize,
                shoff: shoff_raw,
                section_count,
                shstrndx,
            },
            sections,
            symtab,
        })
    }

    /// Raw input bytes.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Decoded ELF header.
    pub fn header(&self) -> &ElfHeader {
        &self.header
    }

    /// Validated sections in header order, including the null section.
    pub fn sections(&self) -> &[Section<'a>] {
        &self.sections
    }

    /// Looks up a section by exact name.
    pub fn section(&self, name: &str) -> Option<&Section<'a>> {
        self.sections.iter().find(|section| section.name == name)
    }

    /// Looks up a section by index.
    pub fn section_by_index(&self, index: usize) -> Option<&Section<'a>> {
        self.sections.get(index)
    }

    pub(crate) fn symtab_index(&self) -> Option<usize> {
        self.symtab
    }
}

#[derive(Debug, Clone, Copy)]
struct RawSection {
    name_off: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
}

impl RawSection {
    fn parse(data: &[u8], offset: usize) -> Result<Self, KmaError> {
        Ok(Self {
            name_off: u32_at(data, offset)?,
            sh_type: u32_at(data, offset + 4)?,
            flags: u64_at(data, offset + 8)?,
            addr: u64_at(data, offset + 16)?,
            offset: u64_at(data, offset + 24)?,
            size: u64_at(data, offset + 32)?,
            link: u32_at(data, offset + 40)?,
            info: u32_at(data, offset + 44)?,
            addralign: u64_at(data, offset + 48)?,
            entsize: u64_at(data, offset + 56)?,
        })
    }
}

fn validate_null_section(section: &RawSection) -> Result<(), KmaError> {
    if section.name_off != 0
        || section.sh_type != 0
        || section.flags != 0
        || section.addr != 0
        || section.offset != 0
        || section.addralign != 0
        || section.entsize != 0
    {
        return Err(KmaError::BadSectionHeader);
    }
    Ok(())
}

fn section_file_slice<'a>(data: &'a [u8], raw: &RawSection) -> Result<&'a [u8], KmaError> {
    let offset = usize_from_u64(raw.offset)?;
    if raw.sh_type == SHT_NOBITS {
        if offset > data.len() {
            return Err(KmaError::SectionOutOfBounds);
        }
        return Ok(&[]);
    }
    let len = usize_from_u64(raw.size)?;
    slice_at(data, offset, len).map_err(|_| KmaError::SectionOutOfBounds)
}

fn validate_links(sections: &[Section<'_>], limits: &Limits) -> Result<Option<usize>, KmaError> {
    let mut symtab = None;
    let mut relocations = 0usize;

    for section in sections {
        let link = usize::try_from(section.link).map_err(|_| KmaError::BadSectionLink)?;
        let info = usize::try_from(section.info).map_err(|_| KmaError::BadSectionLink)?;

        match section.sh_type {
            SHT_SYMTAB => {
                if symtab.is_some() {
                    return Err(KmaError::BadSymbolTable);
                }
                let target = sections.get(link).ok_or(KmaError::BadSectionLink)?;
                if link == 0 || target.sh_type != SHT_STRTAB {
                    return Err(KmaError::BadSectionLink);
                }
                let count = entry_count(section, 24)?;
                if count == 0 {
                    return Err(KmaError::BadSymbolTable);
                }
                if count > limits.max_symbols {
                    return Err(KmaError::TooManySymbols {
                        limit: limits.max_symbols,
                        actual: count,
                    });
                }
                if info == 0 || info > count {
                    return Err(KmaError::BadSectionLink);
                }
                symtab = Some(section.index);
            }
            SHT_RELA => {
                let target_symtab = sections.get(link).ok_or(KmaError::BadSectionLink)?;
                if target_symtab.sh_type != SHT_SYMTAB {
                    return Err(KmaError::BadSectionLink);
                }
                let target = sections.get(info).ok_or(KmaError::BadSectionLink)?;
                if info == 0 || target.sh_type == 0 {
                    return Err(KmaError::BadSectionLink);
                }
                let count = entry_count(section, 24)?;
                relocations = relocations
                    .checked_add(count)
                    .ok_or(KmaError::ArithmeticOverflow)?;
            }
            _ => {}
        }
    }

    if relocations > limits.max_relocations {
        return Err(KmaError::TooManyRelocations {
            limit: limits.max_relocations,
            actual: relocations,
        });
    }

    Ok(symtab)
}

fn entry_count(section: &Section<'_>, expected_entsize: u64) -> Result<usize, KmaError> {
    if section.entsize != expected_entsize || !section.size.is_multiple_of(expected_entsize) {
        return Err(KmaError::BadSectionHeader);
    }
    usize_from_u64(section.size / expected_entsize)
}
