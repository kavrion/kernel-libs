// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

//! Parser and validator for the Kavrion Module ABI (KMA) file format.
//!
//! This crate implements the host-testable part of KMA-M0 described in
//! `kernel-meta/docs/24-abi-modulos-kavrion.md`:
//!
//! - bounded ELF64 `ET_REL` / `EM_X86_64` validation;
//! - `.kma.meta` v1 decoding;
//! - `.kma.signature` envelope validation;
//! - SHA-512 and strict Ed25519 primitives for KMA-M1;
//! - symbol table and relocation validation with simulated import
//!   resolution;
//! - versioned kernel export binding and dependency semver parsing for
//!   KMA-M2.
//!
//! The library is `no_std` plus `alloc` outside tests, has no external
//! dependencies, forbids `unsafe`, and never panics on parser input: every
//! malformed field is reported through [`KmaError`].
//!
//! # Example
//!
//! ```no_run
//! use kma::{Limits, Module};
//!
//! let bytes = std::fs::read("demo.kmod")?;
//! let module = Module::parse(&bytes, &Limits::default())?;
//! module.meta().check_abi(kma::KMA_ABI_MAJOR, kma::KMA_ABI_MINOR)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod crypto;
pub mod semver;

mod elf;
mod error;
mod meta;
mod module;
mod read;
mod signature;
mod symbol;

pub use crypto::{ed25519, sha512};
pub use elf::{Elf, ElfHeader, Section};
pub use error::KmaError;
pub use meta::{
    KMA_ABI_MAJOR, KMA_ABI_MINOR, KMA_DEP_ENTRY_LEN, KMA_FLAG_NO_UNLOAD, KMA_FLAG_SMP,
    KMA_META_HEADER_LEN, KMA_META_MAGIC, KMA_META_VERSION, KMA_PARAM_ENTRY_LEN, KmaDepEntry,
    KmaMetaHeader, KmaParamEntry, ModuleDependency, ModuleMeta, ModuleParam, ParamKind,
};
pub use module::Module;
pub use semver::{SemverError, Version, VersionOp, VersionReq};
pub use signature::{KMA_KEY_ID_LEN, KMA_SIGNATURE_BYTES, KMA_SIGNATURE_LEN, Signature};
pub use symbol::{
    ExportKind, Import, KmaExport, RelocKind, Relocation, ResolveReport, SectionPlacement, Symbol,
    SymbolBinding, SymbolKind, SymbolSection, SymbolTable, SymbolVisibility,
};

/// Section that carries the KMA metadata header and its strings.
pub const KMA_META_SECTION: &str = ".kma.meta";
/// Section that carries the Ed25519 signature envelope.
pub const KMA_SIGNATURE_SECTION: &str = ".kma.signature";
/// Module code, mapped read/execute.
pub const KMA_TEXT_SECTION: &str = ".text";
/// Read-only module data, mapped read-only.
pub const KMA_RODATA_SECTION: &str = ".rodata";
/// Initialised writable module data.
pub const KMA_DATA_SECTION: &str = ".data";
/// Zero-initialised writable module data.
pub const KMA_BSS_SECTION: &str = ".bss";

/// Default upper bound for a `.kmod` file (32 MiB).
pub const DEFAULT_MAX_FILE_SIZE: usize = 32 * 1024 * 1024;

/// FNV-1a 32-bit hash.
///
/// KMA versions frozen symbol signatures with this function: the kernel
/// publishes each [`KmaExport`] with the hash of its signature string, and the
/// loader binds imports against that value.
pub const fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    let mut index = 0;
    while index < bytes.len() {
        hash ^= bytes[index] as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        index += 1;
    }
    hash
}

/// Version of a frozen symbol signature: FNV-1a 32-bit over its UTF-8 bytes.
pub const fn symbol_version(signature: &str) -> u32 {
    fnv1a_32(signature.as_bytes())
}

/// SHA-512 digest of the module with the `.kma.signature` payload zeroed.
///
/// Signing and verification both use this canonical message, so the signature
/// covers the ELF headers, every section, the metadata and the relocation
/// tables while remaining independent from the signature bytes themselves.
pub fn canonical_digest(data: &[u8]) -> Result<[u8; 64], KmaError> {
    let limits = Limits::default();
    let elf = Elf::parse(data, &limits)?;
    let range = elf
        .section(KMA_SIGNATURE_SECTION)
        .and_then(Section::file_range);
    let mut hasher = crypto::sha512::Sha512::new();
    match range {
        Some((start, end)) => {
            let start = usize::try_from(start).map_err(|_| KmaError::ArithmeticOverflow)?;
            let end = usize::try_from(end).map_err(|_| KmaError::ArithmeticOverflow)?;
            if start > end || end > data.len() {
                return Err(KmaError::SectionOutOfBounds);
            }
            hasher.update(&data[..start]);
            hasher.update(&alloc::vec![0u8; end - start]);
            hasher.update(&data[end..]);
        }
        None => hasher.update(data),
    }
    Ok(hasher.finalize())
}

/// Parser resource bounds.
///
/// The loader must choose these from policy; the defaults match the KMA-M0
/// document and are deliberately conservative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum accepted input size in bytes.
    pub max_file_size: usize,
    /// Maximum number of ELF section headers.
    pub max_sections: usize,
    /// Maximum number of entries in `.symtab`.
    pub max_symbols: usize,
    /// Maximum size of any single ELF section, including `SHT_NOBITS`.
    pub max_section_size: u64,
    /// Maximum number of relocation entries across all `SHT_RELA` sections.
    pub max_relocations: usize,
    /// Maximum size of the `.kma.meta` section in bytes.
    pub max_meta_len: usize,
    /// Maximum length of any metadata string in bytes.
    pub max_string_len: usize,
    /// Maximum number of module dependencies.
    pub max_dependencies: usize,
    /// Maximum number of module parameters.
    pub max_params: usize,
    /// Maximum section alignment accepted by the parser.
    pub max_section_align: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            max_sections: 256,
            max_symbols: 8192,
            max_section_size: 32 * 1024 * 1024,
            max_relocations: 65_536,
            max_meta_len: 64 * 1024,
            max_string_len: 1024,
            max_dependencies: 64,
            max_params: 64,
            max_section_align: 4096,
        }
    }
}
