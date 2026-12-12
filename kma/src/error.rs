// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use core::fmt;

/// Typed errors produced by the KMA parser and validator.
///
/// Variants carry indices or small numeric values instead of borrowed strings
/// so the error type stays `Copy` and independent from the input lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KmaError {
    /// The input ended before a required field could be read.
    Truncated,
    /// An offset or length computation overflowed.
    ArithmeticOverflow,
    /// A bounded parser allocation failed.
    AllocationFailed,
    /// The input exceeds [`crate::Limits::max_file_size`].
    InputTooLarge { limit: usize, actual: usize },
    /// `.kma.meta` exceeds [`crate::Limits::max_meta_len`].
    MetaTooLarge { limit: usize, actual: usize },

    /// ELF identification bytes are not `\x7fELF`.
    BadElfMagic,
    /// `EI_CLASS` is not `ELFCLASS64`.
    BadElfClass,
    /// `EI_DATA` is not `ELFDATA2LSB`.
    BadElfData,
    /// `EI_VERSION`, OS ABI, ABI version or ident padding is invalid.
    BadElfIdent,
    /// `e_type` is not `ET_REL`.
    BadElfType,
    /// `e_machine` is not `EM_X86_64`.
    BadElfMachine,
    /// A fixed ELF header field has an invalid value.
    BadElfHeader,
    /// Program headers are not allowed in a KMA module.
    ProgramHeadersUnsupported,
    /// The section header table is missing or malformed.
    BadSectionTable,
    /// The ELF has more sections than the configured limit.
    TooManySections { limit: usize, actual: usize },
    /// A section header field is invalid.
    BadSectionHeader,
    /// A section is larger than the configured limit.
    SectionTooLarge { limit: u64, actual: u64 },
    /// A section name is empty, malformed or not UTF-8.
    BadSectionName,
    /// Two sections share a name.
    DuplicateSection,
    /// Section file data lies outside the input.
    SectionOutOfBounds,
    /// Two sections overlap in the file, or a section overlaps ELF metadata.
    SectionOverlap,
    /// A section alignment is not a power of two or does not match its offset.
    SectionMisaligned,
    /// A section is writable and executable at the same time.
    UnsafeSectionFlags,
    /// The section type or name is explicitly forbidden by KMA.
    ForbiddenSection,
    /// A section type is known but unsupported by KMA.
    UnsupportedSectionType(u32),
    /// Compressed sections are not supported.
    CompressedSection,
    /// A section `sh_link`/`sh_info` reference is invalid.
    BadSectionLink,
    /// A string table entry is not NUL-terminated UTF-8.
    BadStringTable,

    /// `.symtab` is missing, duplicated or malformed.
    BadSymbolTable,
    /// The symbol table exceeds the configured limit.
    TooManySymbols { limit: usize, actual: usize },
    /// A symbol entry has invalid fields.
    BadSymbol,
    /// A symbol value or size lies outside its section.
    SymbolOutOfBounds,

    /// A relocation section is malformed.
    BadRelocationTable,
    /// Relocations exceed the configured limit.
    TooManyRelocations { limit: usize, actual: usize },
    /// The relocation type is not in the KMA whitelist.
    BadRelocationType(u32),
    /// A relocation references an invalid or local undefined symbol.
    BadRelocationSymbol(usize),
    /// A relocation write exceeds the bounds of its target section.
    RelocationOutOfBounds,
    /// A relocation result does not fit its 32-bit field.
    RelocationRange,
    /// An undefined symbol has no entry in the import table.
    MissingSymbol(usize),
    /// The import kind does not match the ELF symbol kind.
    SymbolKindMismatch(usize),
    /// The import table contains two entries with the same name.
    DuplicateImport,
    /// An import has an empty name.
    BadImport,
    /// A kernel export has an empty name.
    BadExport,
    /// Two kernel exports share a name.
    DuplicateExport,
    /// An import has no matching kernel export.
    MissingExport(usize),
    /// The import version does not match the kernel export version.
    ImportVersionMismatch(usize),
    /// The import kind does not match the kernel export kind.
    ExportKindMismatch(usize),

    /// A mandatory module section is missing.
    MissingSection(&'static str),
    /// A mandatory module section has unexpected flags.
    BadSectionFlags(&'static str),
    /// A mandatory module section has an unexpected type.
    BadSectionType(&'static str),
    /// A mandatory module section is empty when it must not be.
    EmptySection(&'static str),

    /// The same section index appears twice in the placement list.
    DuplicatePlacement(usize),
    /// A relocation needs a section placement that was not provided.
    MissingPlacement(usize),
    /// A section placement is unknown, overflows or is not aligned.
    BadPlacement(usize),
    /// Two placed section ranges overlap.
    OverlappingPlacement(usize, usize),

    /// `.kma.meta` does not start with `KMA\0KMA\0`.
    BadMetaMagic,
    /// The metadata version is not supported.
    UnsupportedMetaVersion(u16),
    /// A metadata header field is inconsistent.
    BadMetaHeader,
    /// Metadata flags contain bits that v1 does not define.
    BadMetaFlags(u32),
    /// A metadata string is out of bounds, contains NUL or is not UTF-8.
    BadMetaString,
    /// A metadata string exceeds its field limit.
    MetaStringTooLong {
        field: &'static str,
        limit: usize,
        actual: usize,
    },
    /// Too many dependencies for the configured limit.
    TooManyDependencies { limit: usize, actual: usize },
    /// Too many parameters for the configured limit.
    TooManyParams { limit: usize, actual: usize },
    /// A parameter kind is not defined by KMA v1.
    BadParamKind(u16),

    /// The module ABI major does not match the kernel ABI major.
    AbiMajorMismatch { module: u16, kernel: u16 },
    /// The module needs a newer ABI minor than the kernel provides.
    AbiMinorTooNew { module: u16, kernel: u16 },
    /// The module `vermagic` does not match the running kernel.
    VermagicMismatch { module: u32, kernel: u32 },

    /// TLS sections or symbols are not allowed.
    TlsUnsupported,
    /// The signature envelope must be exactly 80 bytes.
    BadSignatureSize { actual: usize },
    /// A signature is required by policy but absent from the module.
    SignatureMissing,
}

impl fmt::Display for KmaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::ArithmeticOverflow => f.write_str("offset or length overflow"),
            Self::AllocationFailed => f.write_str("parser allocation failed"),
            Self::InputTooLarge { limit, actual } => {
                write!(f, "input too large: {actual} bytes (limit {limit})")
            }
            Self::MetaTooLarge { limit, actual } => {
                write!(f, "metadata too large: {actual} bytes (limit {limit})")
            }
            Self::BadElfMagic => f.write_str("not an ELF file"),
            Self::BadElfClass => f.write_str("ELF is not 64-bit"),
            Self::BadElfData => f.write_str("ELF is not little-endian"),
            Self::BadElfIdent => f.write_str("invalid ELF identification"),
            Self::BadElfType => f.write_str("ELF is not ET_REL"),
            Self::BadElfMachine => f.write_str("ELF is not EM_X86_64"),
            Self::BadElfHeader => f.write_str("invalid ELF header"),
            Self::ProgramHeadersUnsupported => f.write_str("program headers are not allowed"),
            Self::BadSectionTable => f.write_str("invalid section header table"),
            Self::TooManySections { limit, actual } => {
                write!(f, "too many sections: {actual} (limit {limit})")
            }
            Self::BadSectionHeader => f.write_str("invalid section header"),
            Self::SectionTooLarge { limit, actual } => {
                write!(f, "section too large: {actual} bytes (limit {limit})")
            }
            Self::BadSectionName => f.write_str("invalid section name"),
            Self::DuplicateSection => f.write_str("duplicate section name"),
            Self::SectionOutOfBounds => f.write_str("section data out of bounds"),
            Self::SectionOverlap => f.write_str("overlapping sections"),
            Self::SectionMisaligned => f.write_str("misaligned section"),
            Self::UnsafeSectionFlags => f.write_str("section is writable and executable"),
            Self::ForbiddenSection => f.write_str("section forbidden by KMA"),
            Self::UnsupportedSectionType(sh_type) => {
                write!(f, "unsupported section type {sh_type:#x}")
            }
            Self::CompressedSection => f.write_str("compressed sections are unsupported"),
            Self::BadSectionLink => f.write_str("invalid section link or info"),
            Self::BadStringTable => f.write_str("invalid string table entry"),
            Self::BadSymbolTable => f.write_str("missing or malformed symbol table"),
            Self::TooManySymbols { limit, actual } => {
                write!(f, "too many symbols: {actual} (limit {limit})")
            }
            Self::BadSymbol => f.write_str("invalid symbol"),
            Self::SymbolOutOfBounds => f.write_str("symbol outside its section"),
            Self::BadRelocationTable => f.write_str("malformed relocation table"),
            Self::TooManyRelocations { limit, actual } => {
                write!(f, "too many relocations: {actual} (limit {limit})")
            }
            Self::BadRelocationType(kind) => {
                write!(f, "relocation type {kind} not allowed")
            }
            Self::BadRelocationSymbol(index) => {
                write!(f, "invalid relocation symbol {index}")
            }
            Self::RelocationOutOfBounds => f.write_str("relocation write out of bounds"),
            Self::RelocationRange => f.write_str("relocation result out of range"),
            Self::MissingSymbol(index) => {
                write!(f, "undefined symbol {index} is not exported")
            }
            Self::SymbolKindMismatch(index) => {
                write!(f, "symbol {index} kind does not match its import")
            }
            Self::DuplicateImport => f.write_str("duplicate import name"),
            Self::BadImport => f.write_str("invalid import"),
            Self::BadExport => f.write_str("invalid kernel export"),
            Self::DuplicateExport => f.write_str("duplicate kernel export name"),
            Self::MissingExport(index) => {
                write!(f, "import {index} has no matching kernel export")
            }
            Self::ImportVersionMismatch(index) => {
                write!(f, "import {index} version does not match the kernel export")
            }
            Self::ExportKindMismatch(index) => {
                write!(f, "import {index} kind does not match the kernel export")
            }
            Self::MissingSection(name) => write!(f, "missing mandatory section {name}"),
            Self::BadSectionFlags(name) => write!(f, "unexpected flags on section {name}"),
            Self::BadSectionType(name) => write!(f, "unexpected type on section {name}"),
            Self::EmptySection(name) => write!(f, "mandatory section {name} is empty"),
            Self::DuplicatePlacement(index) => {
                write!(f, "section {index} placed more than once")
            }
            Self::MissingPlacement(index) => {
                write!(f, "section {index} has no placement")
            }
            Self::BadPlacement(index) => write!(f, "invalid placement for section {index}"),
            Self::OverlappingPlacement(first, second) => {
                write!(f, "sections {first} and {second} overlap when placed")
            }
            Self::BadMetaMagic => f.write_str("bad KMA metadata magic"),
            Self::UnsupportedMetaVersion(version) => {
                write!(f, "unsupported KMA metadata version {version}")
            }
            Self::BadMetaHeader => f.write_str("invalid KMA metadata header"),
            Self::BadMetaFlags(flags) => {
                write!(f, "unsupported KMA metadata flags {flags:#x}")
            }
            Self::BadMetaString => f.write_str("invalid KMA metadata string"),
            Self::MetaStringTooLong {
                field,
                limit,
                actual,
            } => write!(
                f,
                "metadata field {field} too long: {actual} bytes (limit {limit})"
            ),
            Self::TooManyDependencies { limit, actual } => {
                write!(f, "too many dependencies: {actual} (limit {limit})")
            }
            Self::TooManyParams { limit, actual } => {
                write!(f, "too many parameters: {actual} (limit {limit})")
            }
            Self::BadParamKind(kind) => write!(f, "unknown parameter kind {kind}"),
            Self::AbiMajorMismatch { module, kernel } => {
                write!(f, "ABI major mismatch: module {module}, kernel {kernel}")
            }
            Self::AbiMinorTooNew { module, kernel } => write!(
                f,
                "module needs ABI minor {module}, kernel provides {kernel}"
            ),
            Self::VermagicMismatch { module, kernel } => write!(
                f,
                "vermagic mismatch: module {module:#010x}, kernel {kernel:#010x}"
            ),
            Self::TlsUnsupported => f.write_str("TLS is not supported"),
            Self::BadSignatureSize { actual } => {
                write!(f, "signature envelope is {actual} bytes, expected 80")
            }
            Self::SignatureMissing => f.write_str("module is not signed"),
        }
    }
}

impl core::error::Error for KmaError {}
