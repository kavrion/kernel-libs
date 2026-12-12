// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use alloc::vec::Vec;
use core::mem::{offset_of, size_of};

use crate::KmaError;
use crate::Limits;
use crate::read::{u16_at, u32_at};

/// KMA metadata magic, including the embedded NUL bytes.
pub const KMA_META_MAGIC: [u8; 8] = *b"KMA\0KMA\0";
/// Metadata format version implemented by this crate.
pub const KMA_META_VERSION: u16 = 1;
/// ABI major implemented by this crate.
pub const KMA_ABI_MAJOR: u16 = 1;
/// ABI minor implemented by this crate.
pub const KMA_ABI_MINOR: u16 = 0;

/// Module requires SMP.
pub const KMA_FLAG_SMP: u32 = 1 << 0;
/// Module cannot be unloaded.
pub const KMA_FLAG_NO_UNLOAD: u32 = 1 << 1;
const KMA_FLAGS_KNOWN: u32 = KMA_FLAG_SMP | KMA_FLAG_NO_UNLOAD;

const MAX_NAME_LEN: usize = 64;
const MAX_VERSION_LEN: usize = 32;
const MAX_LICENSE_LEN: usize = 64;
const MAX_AUTHOR_LEN: usize = 96;
const MAX_DESCRIPTION_LEN: usize = 512;
const MAX_DEPENDENCY_NAME_LEN: usize = 64;
const MAX_DEPENDENCY_RANGE_LEN: usize = 32;
const MAX_PARAM_NAME_LEN: usize = 64;
const MAX_DEPENDENCIES: usize = 64;
const MAX_PARAMS: usize = 64;

/// v1 `.kma.meta` header, exactly 100 bytes, little-endian, `#[repr(C)]`.
///
/// Offsets are relative to the start of the `.kma.meta` section. Strings are
/// UTF-8 without NUL and must start at or after `header_len`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmaMetaHeader {
    /// `KMA\0KMA\0`.
    pub magic: [u8; 8],
    /// Metadata version, currently 1.
    pub meta_version: u16,
    /// Size of this header in bytes (at least 100).
    pub header_len: u16,
    /// ABI major required by the module.
    pub abi_major: u16,
    /// ABI minor required by the module.
    pub abi_minor: u16,
    /// Module flags (`KMA_FLAG_*`).
    pub flags: u32,
    /// Offset of the module name.
    pub name_off: u32,
    /// Offset of the module semver.
    pub version_off: u32,
    /// Offset of the SPDX license expression.
    pub license_off: u32,
    /// Offset of the author string.
    pub author_off: u32,
    /// Offset of the description string.
    pub desc_off: u32,
    /// Offset of the dependency array.
    pub depends_off: u32,
    /// Offset of the parameter array.
    pub params_off: u32,
    /// Length of the module name.
    pub name_len: u16,
    /// Length of the module semver.
    pub version_len: u16,
    /// Length of the license string.
    pub license_len: u16,
    /// Length of the author string.
    pub author_len: u16,
    /// Length of the description string.
    pub desc_len: u16,
    /// Number of `KmaDepEntry` records.
    pub depends_len: u16,
    /// Number of `KmaParamEntry` records.
    pub params_len: u16,
    /// Reserved, must be zero in v1.
    pub reserved: u16,
    /// Hash of the module build.
    pub build_id: [u8; 32],
    /// Kernel version/ABI/config hash.
    pub vermagic: u32,
}

/// Size of [`KmaMetaHeader`] in bytes.
pub const KMA_META_HEADER_LEN: usize = size_of::<KmaMetaHeader>();

/// v1 dependency record, 12 bytes, little-endian.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmaDepEntry {
    /// Offset of the dependency name.
    pub name_off: u32,
    /// Offset of the semver requirement.
    pub range_off: u32,
    /// Length of the dependency name.
    pub name_len: u16,
    /// Length of the semver requirement.
    pub range_len: u16,
}

/// Size of [`KmaDepEntry`] in bytes.
pub const KMA_DEP_ENTRY_LEN: usize = size_of::<KmaDepEntry>();

/// v1 parameter record, 12 bytes, little-endian.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmaParamEntry {
    /// Offset of the parameter name.
    pub name_off: u32,
    /// Parameter flags (module-defined in v1).
    pub flags: u32,
    /// Length of the parameter name.
    pub name_len: u16,
    /// Parameter kind (`ParamKind`).
    pub kind: u16,
}

/// Size of [`KmaParamEntry`] in bytes.
pub const KMA_PARAM_ENTRY_LEN: usize = size_of::<KmaParamEntry>();

/// A declared module dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleDependency<'a> {
    /// Dependency module name.
    pub name: &'a str,
    /// Semver requirement string.
    pub version_requirement: &'a str,
}

/// Parameter kind encoded in `.kma.meta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParamKind {
    /// Boolean parameter.
    Bool,
    /// Unsigned 32-bit parameter.
    U32,
    /// Signed 32-bit parameter.
    I32,
    /// Unsigned 64-bit parameter.
    U64,
    /// Bounded UTF-8 string parameter.
    String,
}

impl ParamKind {
    /// Decodes a raw v1 parameter kind.
    pub fn from_raw(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::Bool),
            1 => Some(Self::U32),
            2 => Some(Self::I32),
            3 => Some(Self::U64),
            4 => Some(Self::String),
            _ => None,
        }
    }

    /// Returns the wire encoding of this parameter kind.
    pub fn raw(self) -> u16 {
        match self {
            Self::Bool => 0,
            Self::U32 => 1,
            Self::I32 => 2,
            Self::U64 => 3,
            Self::String => 4,
        }
    }
}

/// A declared module parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleParam<'a> {
    /// Parameter name.
    pub name: &'a str,
    /// Parameter kind.
    pub kind: ParamKind,
    /// Raw parameter flags.
    pub flags: u32,
}

/// Decoded and validated `.kma.meta` v1 payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleMeta<'a> {
    /// Metadata version (always 1 after a successful parse).
    pub meta_version: u16,
    /// Effective header length.
    pub header_len: u16,
    /// ABI major required by the module.
    pub abi_major: u16,
    /// ABI minor required by the module.
    pub abi_minor: u16,
    /// Module flags.
    pub flags: u32,
    /// Module name.
    pub name: &'a str,
    /// Module semver.
    pub version: &'a str,
    /// SPDX license expression.
    pub license: &'a str,
    /// Author string, possibly empty.
    pub author: &'a str,
    /// Description string, possibly empty.
    pub description: &'a str,
    /// Declared dependencies.
    pub dependencies: Vec<ModuleDependency<'a>>,
    /// Declared parameters.
    pub parameters: Vec<ModuleParam<'a>>,
    /// Build hash.
    pub build_id: [u8; 32],
    /// Kernel version/ABI/config hash.
    pub vermagic: u32,
}

impl ModuleMeta<'_> {
    /// Checks the module ABI against a kernel ABI.
    ///
    /// The major must match exactly; the kernel minor must be greater than or
    /// equal to the module minor.
    pub fn check_abi(&self, kernel_major: u16, kernel_minor: u16) -> Result<(), KmaError> {
        if self.abi_major != kernel_major {
            return Err(KmaError::AbiMajorMismatch {
                module: self.abi_major,
                kernel: kernel_major,
            });
        }
        if self.abi_minor > kernel_minor {
            return Err(KmaError::AbiMinorTooNew {
                module: self.abi_minor,
                kernel: kernel_minor,
            });
        }
        Ok(())
    }

    /// Checks the module `vermagic` against the running kernel value.
    pub fn check_vermagic(&self, kernel_vermagic: u32) -> Result<(), KmaError> {
        if self.vermagic != kernel_vermagic {
            return Err(KmaError::VermagicMismatch {
                module: self.vermagic,
                kernel: kernel_vermagic,
            });
        }
        Ok(())
    }

    /// Returns whether the module requires SMP.
    pub fn requires_smp(&self) -> bool {
        self.flags & KMA_FLAG_SMP != 0
    }

    /// Returns whether the module is marked as not unloadable.
    pub fn is_no_unload(&self) -> bool {
        self.flags & KMA_FLAG_NO_UNLOAD != 0
    }
}

pub(crate) fn parse_meta<'a>(data: &'a [u8], limits: &Limits) -> Result<ModuleMeta<'a>, KmaError> {
    if data.len() > limits.max_meta_len {
        return Err(KmaError::MetaTooLarge {
            limit: limits.max_meta_len,
            actual: data.len(),
        });
    }
    if data.len() < KMA_META_HEADER_LEN {
        return Err(KmaError::Truncated);
    }

    let magic: [u8; 8] = data
        .get(0..8)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(KmaError::Truncated)?;
    if magic != KMA_META_MAGIC {
        return Err(KmaError::BadMetaMagic);
    }

    let meta_version = u16_at(data, offset_of!(KmaMetaHeader, meta_version))?;
    if meta_version != KMA_META_VERSION {
        return Err(KmaError::UnsupportedMetaVersion(meta_version));
    }

    let header_len_raw = u16_at(data, offset_of!(KmaMetaHeader, header_len))?;
    let header_len = usize::from(header_len_raw);
    if header_len < KMA_META_HEADER_LEN || header_len > data.len() {
        return Err(KmaError::BadMetaHeader);
    }

    let abi_major = u16_at(data, offset_of!(KmaMetaHeader, abi_major))?;
    let abi_minor = u16_at(data, offset_of!(KmaMetaHeader, abi_minor))?;
    if abi_major == 0 {
        return Err(KmaError::BadMetaHeader);
    }

    let flags = u32_at(data, offset_of!(KmaMetaHeader, flags))?;
    if flags & !KMA_FLAGS_KNOWN != 0 {
        return Err(KmaError::BadMetaFlags(flags));
    }

    let reserved = u16_at(data, offset_of!(KmaMetaHeader, reserved))?;
    if reserved != 0 {
        return Err(KmaError::BadMetaHeader);
    }

    let string_limit = limits.max_string_len;
    let name = bounded_string(
        data,
        u32_at(data, offset_of!(KmaMetaHeader, name_off))?,
        u16_at(data, offset_of!(KmaMetaHeader, name_len))?,
        header_len,
        MAX_NAME_LEN.min(string_limit),
        "name",
        true,
    )?;
    let version = bounded_string(
        data,
        u32_at(data, offset_of!(KmaMetaHeader, version_off))?,
        u16_at(data, offset_of!(KmaMetaHeader, version_len))?,
        header_len,
        MAX_VERSION_LEN.min(string_limit),
        "version",
        true,
    )?;
    let license = bounded_string(
        data,
        u32_at(data, offset_of!(KmaMetaHeader, license_off))?,
        u16_at(data, offset_of!(KmaMetaHeader, license_len))?,
        header_len,
        MAX_LICENSE_LEN.min(string_limit),
        "license",
        true,
    )?;
    let author = bounded_string(
        data,
        u32_at(data, offset_of!(KmaMetaHeader, author_off))?,
        u16_at(data, offset_of!(KmaMetaHeader, author_len))?,
        header_len,
        MAX_AUTHOR_LEN.min(string_limit),
        "author",
        false,
    )?;
    let description = bounded_string(
        data,
        u32_at(data, offset_of!(KmaMetaHeader, desc_off))?,
        u16_at(data, offset_of!(KmaMetaHeader, desc_len))?,
        header_len,
        MAX_DESCRIPTION_LEN.min(string_limit),
        "description",
        false,
    )?;

    let dependencies = parse_dependencies(data, header_len, limits)?;
    let parameters = parse_parameters(data, header_len, limits)?;

    let build_id: [u8; 32] = data
        .get(offset_of!(KmaMetaHeader, build_id)..offset_of!(KmaMetaHeader, build_id) + 32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(KmaError::Truncated)?;
    let vermagic = u32_at(data, offset_of!(KmaMetaHeader, vermagic))?;

    Ok(ModuleMeta {
        meta_version,
        header_len: header_len_raw,
        abi_major,
        abi_minor,
        flags,
        name,
        version,
        license,
        author,
        description,
        dependencies,
        parameters,
        build_id,
        vermagic,
    })
}

fn parse_dependencies<'a>(
    data: &'a [u8],
    header_len: usize,
    limits: &Limits,
) -> Result<Vec<ModuleDependency<'a>>, KmaError> {
    let count = usize::from(u16_at(data, offset_of!(KmaMetaHeader, depends_len))?);
    let max = limits.max_dependencies.min(MAX_DEPENDENCIES);
    if count > max {
        return Err(KmaError::TooManyDependencies {
            limit: max,
            actual: count,
        });
    }
    let offset = u32_at(data, offset_of!(KmaMetaHeader, depends_off))?;
    if count == 0 {
        if offset != 0 {
            return Err(KmaError::BadMetaHeader);
        }
        return Ok(Vec::new());
    }

    let start = usize::try_from(offset).map_err(|_| KmaError::BadMetaHeader)?;
    if start < header_len {
        return Err(KmaError::BadMetaHeader);
    }
    let length = count
        .checked_mul(KMA_DEP_ENTRY_LEN)
        .ok_or(KmaError::ArithmeticOverflow)?;
    let end = start
        .checked_add(length)
        .ok_or(KmaError::ArithmeticOverflow)?;
    let entries = data.get(start..end).ok_or(KmaError::BadMetaHeader)?;

    let string_limit = limits.max_string_len;
    let mut dependencies = Vec::with_capacity(count);
    for index in 0..count {
        let base = index
            .checked_mul(KMA_DEP_ENTRY_LEN)
            .ok_or(KmaError::ArithmeticOverflow)?;
        let name = bounded_string(
            data,
            u32_at(entries, base + offset_of!(KmaDepEntry, name_off))?,
            u16_at(entries, base + offset_of!(KmaDepEntry, name_len))?,
            header_len,
            MAX_DEPENDENCY_NAME_LEN.min(string_limit),
            "dependency name",
            true,
        )?;
        let version_requirement = bounded_string(
            data,
            u32_at(entries, base + offset_of!(KmaDepEntry, range_off))?,
            u16_at(entries, base + offset_of!(KmaDepEntry, range_len))?,
            header_len,
            MAX_DEPENDENCY_RANGE_LEN.min(string_limit),
            "dependency range",
            true,
        )?;
        if dependencies
            .iter()
            .take(index)
            .any(|dependency: &ModuleDependency<'_>| dependency.name == name)
        {
            return Err(KmaError::BadMetaHeader);
        }
        dependencies.push(ModuleDependency {
            name,
            version_requirement,
        });
    }
    Ok(dependencies)
}

fn parse_parameters<'a>(
    data: &'a [u8],
    header_len: usize,
    limits: &Limits,
) -> Result<Vec<ModuleParam<'a>>, KmaError> {
    let count = usize::from(u16_at(data, offset_of!(KmaMetaHeader, params_len))?);
    let max = limits.max_params.min(MAX_PARAMS);
    if count > max {
        return Err(KmaError::TooManyParams {
            limit: max,
            actual: count,
        });
    }
    let offset = u32_at(data, offset_of!(KmaMetaHeader, params_off))?;
    if count == 0 {
        if offset != 0 {
            return Err(KmaError::BadMetaHeader);
        }
        return Ok(Vec::new());
    }

    let start = usize::try_from(offset).map_err(|_| KmaError::BadMetaHeader)?;
    if start < header_len {
        return Err(KmaError::BadMetaHeader);
    }
    let length = count
        .checked_mul(KMA_PARAM_ENTRY_LEN)
        .ok_or(KmaError::ArithmeticOverflow)?;
    let end = start
        .checked_add(length)
        .ok_or(KmaError::ArithmeticOverflow)?;
    let entries = data.get(start..end).ok_or(KmaError::BadMetaHeader)?;

    let string_limit = limits.max_string_len;
    let mut parameters = Vec::with_capacity(count);
    for index in 0..count {
        let base = index
            .checked_mul(KMA_PARAM_ENTRY_LEN)
            .ok_or(KmaError::ArithmeticOverflow)?;
        let name = bounded_string(
            data,
            u32_at(entries, base + offset_of!(KmaParamEntry, name_off))?,
            u16_at(entries, base + offset_of!(KmaParamEntry, name_len))?,
            header_len,
            MAX_PARAM_NAME_LEN.min(string_limit),
            "parameter name",
            true,
        )?;
        let raw_kind = u16_at(entries, base + offset_of!(KmaParamEntry, kind))?;
        let kind = ParamKind::from_raw(raw_kind).ok_or(KmaError::BadParamKind(raw_kind))?;
        let flags = u32_at(entries, base + offset_of!(KmaParamEntry, flags))?;
        if parameters
            .iter()
            .take(index)
            .any(|parameter: &ModuleParam<'_>| parameter.name == name)
        {
            return Err(KmaError::BadMetaHeader);
        }
        parameters.push(ModuleParam { name, kind, flags });
    }
    Ok(parameters)
}

fn bounded_string<'a>(
    data: &'a [u8],
    offset: u32,
    len: u16,
    minimum_offset: usize,
    limit: usize,
    field: &'static str,
    required: bool,
) -> Result<&'a str, KmaError> {
    let len = usize::from(len);
    if len == 0 {
        if required || offset != 0 {
            return Err(KmaError::BadMetaString);
        }
        return Ok("");
    }
    if len > limit {
        return Err(KmaError::MetaStringTooLong {
            field,
            limit,
            actual: len,
        });
    }
    let start = usize::try_from(offset).map_err(|_| KmaError::BadMetaString)?;
    if start < minimum_offset {
        return Err(KmaError::BadMetaString);
    }
    let end = start.checked_add(len).ok_or(KmaError::BadMetaString)?;
    let bytes = data.get(start..end).ok_or(KmaError::BadMetaString)?;
    if bytes.contains(&0) {
        return Err(KmaError::BadMetaString);
    }
    core::str::from_utf8(bytes).map_err(|_| KmaError::BadMetaString)
}

#[cfg(test)]
mod tests {
    use super::{
        KMA_DEP_ENTRY_LEN, KMA_META_HEADER_LEN, KMA_PARAM_ENTRY_LEN, KmaDepEntry, KmaMetaHeader,
        KmaParamEntry,
    };
    use core::mem::offset_of;

    #[test]
    fn meta_v1_layout_is_stable() {
        assert_eq!(KMA_META_HEADER_LEN, 100);
        assert_eq!(offset_of!(KmaMetaHeader, magic), 0);
        assert_eq!(offset_of!(KmaMetaHeader, meta_version), 8);
        assert_eq!(offset_of!(KmaMetaHeader, header_len), 10);
        assert_eq!(offset_of!(KmaMetaHeader, abi_major), 12);
        assert_eq!(offset_of!(KmaMetaHeader, abi_minor), 14);
        assert_eq!(offset_of!(KmaMetaHeader, flags), 16);
        assert_eq!(offset_of!(KmaMetaHeader, name_off), 20);
        assert_eq!(offset_of!(KmaMetaHeader, params_off), 44);
        assert_eq!(offset_of!(KmaMetaHeader, name_len), 48);
        assert_eq!(offset_of!(KmaMetaHeader, reserved), 62);
        assert_eq!(offset_of!(KmaMetaHeader, build_id), 64);
        assert_eq!(offset_of!(KmaMetaHeader, vermagic), 96);
    }

    #[test]
    fn entry_layouts_are_stable() {
        assert_eq!(KMA_DEP_ENTRY_LEN, 12);
        assert_eq!(offset_of!(KmaDepEntry, name_off), 0);
        assert_eq!(offset_of!(KmaDepEntry, range_off), 4);
        assert_eq!(offset_of!(KmaDepEntry, name_len), 8);
        assert_eq!(offset_of!(KmaDepEntry, range_len), 10);
        assert_eq!(KMA_PARAM_ENTRY_LEN, 12);
        assert_eq!(offset_of!(KmaParamEntry, name_off), 0);
        assert_eq!(offset_of!(KmaParamEntry, flags), 4);
        assert_eq!(offset_of!(KmaParamEntry, name_len), 8);
        assert_eq!(offset_of!(KmaParamEntry, kind), 10);
    }
}
