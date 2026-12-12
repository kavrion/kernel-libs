// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use crate::{KmaError, Limits};

use super::{
    ELF_HEADER_SIZE, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_RELA, SHT_STRTAB,
    SHT_SYMTAB,
};

const SHT_DYNAMIC: u32 = 6;
const SHT_NOTE: u32 = 7;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHT_INIT_ARRAY: u32 = 14;
const SHT_FINI_ARRAY: u32 = 15;
const SHT_PREINIT_ARRAY: u32 = 16;
const SHT_SYMTAB_SHNDX: u32 = 18;
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;

const SHF_TLS: u64 = 0x400;
const SHF_COMPRESSED: u64 = 0x800;

const FORBIDDEN_SECTION_NAMES: &[&str] = &[
    ".interp",
    ".dynamic",
    ".dynsym",
    ".dynstr",
    ".hash",
    ".gnu.hash",
    ".gnu.version",
    ".gnu.version_d",
    ".gnu.version_r",
    ".got",
    ".got.plt",
    ".plt",
    ".plt.got",
    ".init_array",
    ".fini_array",
    ".preinit_array",
    ".tdata",
    ".tbss",
    ".ctors",
    ".dtors",
];

/// A validated ELF section with its name and file bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section<'a> {
    /// Index in the section header table.
    pub index: usize,
    /// NUL-terminated UTF-8 name.
    pub name: &'a str,
    /// `sh_type`.
    pub sh_type: u32,
    /// `sh_flags`.
    pub flags: u64,
    /// `sh_addr` (zero for `ET_REL`).
    pub addr: u64,
    /// `sh_offset`.
    pub offset: u64,
    /// `sh_size`.
    pub size: u64,
    /// `sh_link`.
    pub link: u32,
    /// `sh_info`.
    pub info: u32,
    /// `sh_addralign`.
    pub addralign: u64,
    /// `sh_entsize`.
    pub entsize: u64,
    pub(crate) data: &'a [u8],
}

impl<'a> Section<'a> {
    /// File bytes of the section. Always empty for `SHT_NOBITS`.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Returns whether `SHF_ALLOC` is set.
    pub fn is_alloc(&self) -> bool {
        self.flags & SHF_ALLOC != 0
    }

    /// Returns whether `SHF_WRITE` is set.
    pub fn is_writable(&self) -> bool {
        self.flags & SHF_WRITE != 0
    }

    /// Returns whether `SHF_EXECINSTR` is set.
    pub fn is_executable(&self) -> bool {
        self.flags & SHF_EXECINSTR != 0
    }

    /// Half-open file range `[start, end)` for sections with file bytes.
    pub fn file_range(&self) -> Option<(u64, u64)> {
        if self.sh_type == SHT_NOBITS || self.size == 0 {
            return None;
        }
        self.offset
            .checked_add(self.size)
            .map(|end| (self.offset, end))
    }
}

pub(super) fn validate_section(
    section: &Section<'_>,
    existing: &[Section<'_>],
    limits: &Limits,
    data_len: usize,
    shoff: usize,
    table_end: usize,
) -> Result<(), KmaError> {
    if section.index == 0 {
        if !section.name.is_empty() {
            return Err(KmaError::BadSectionName);
        }
        return Ok(());
    }
    if section.name.is_empty() {
        return Err(KmaError::BadSectionName);
    }
    if section.addr != 0 {
        return Err(KmaError::BadSectionHeader);
    }
    if section.size > limits.max_section_size {
        return Err(KmaError::SectionTooLarge {
            limit: limits.max_section_size,
            actual: section.size,
        });
    }
    if section.flags & SHF_TLS != 0 {
        return Err(KmaError::TlsUnsupported);
    }
    if section.flags & SHF_COMPRESSED != 0 {
        return Err(KmaError::CompressedSection);
    }
    if section.flags & (SHF_WRITE | SHF_EXECINSTR) == (SHF_WRITE | SHF_EXECINSTR) {
        return Err(KmaError::UnsafeSectionFlags);
    }
    if FORBIDDEN_SECTION_NAMES.contains(&section.name) {
        return Err(KmaError::ForbiddenSection);
    }
    match section.sh_type {
        SHT_DYNAMIC | SHT_DYNSYM | SHT_REL | SHT_INIT_ARRAY | SHT_FINI_ARRAY
        | SHT_PREINIT_ARRAY | SHT_SYMTAB_SHNDX | SHT_GNU_VERDEF | SHT_GNU_VERNEED
        | SHT_GNU_VERSYM => {
            return Err(KmaError::UnsupportedSectionType(section.sh_type));
        }
        SHT_NOTE if section.flags & SHF_EXECINSTR != 0 => {
            return Err(KmaError::ForbiddenSection);
        }
        _ => {}
    }

    if section.sh_type == SHT_NOBITS && section.offset > data_len as u64 {
        return Err(KmaError::SectionOutOfBounds);
    }

    if section.addralign != 0 {
        if !section.addralign.is_power_of_two() || section.addralign > limits.max_section_align {
            return Err(KmaError::BadSectionHeader);
        }
        if section.sh_type != SHT_NOBITS && !section.offset.is_multiple_of(section.addralign) {
            return Err(KmaError::SectionMisaligned);
        }
    }

    if section.entsize != 0 && !section.size.is_multiple_of(section.entsize) {
        return Err(KmaError::BadSectionHeader);
    }
    match section.sh_type {
        SHT_SYMTAB | SHT_RELA if section.entsize != 24 => {
            return Err(KmaError::BadSectionHeader);
        }
        SHT_STRTAB if section.entsize != 0 => {
            return Err(KmaError::BadSectionHeader);
        }
        SHT_NOBITS if section.entsize != 0 => {
            return Err(KmaError::BadSectionHeader);
        }
        _ => {}
    }

    for other in existing {
        if other.name == section.name {
            return Err(KmaError::DuplicateSection);
        }
        if let (Some((a_start, a_end)), Some((b_start, b_end))) =
            (section.file_range(), other.file_range())
            && a_start < b_end
            && b_start < a_end
        {
            return Err(KmaError::SectionOverlap);
        }
    }

    if let Some((start, end)) = section.file_range() {
        let header_end = ELF_HEADER_SIZE as u64;
        let table_start = shoff as u64;
        let table_end = table_end as u64;
        if start < header_end && end > 0 {
            return Err(KmaError::SectionOverlap);
        }
        if start < table_end && table_start < end {
            return Err(KmaError::SectionOverlap);
        }
    }

    Ok(())
}
