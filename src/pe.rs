//! Minimal PE/COFF reader for images already loaded in memory.
//!
//! The parser reads the DOS, COFF and optional headers field by field with
//! bounds-checked slicing and returns typed errors. It is used by the UEFI
//! stub to locate the embedded initramfs of a Kavrion Boot Image (KBI) inside
//! the memory range reported by the `LoadedImage` protocol.
//!
//! PE section names are limited to eight bytes. The KBI contract calls the
//! section `.kavrion.initrd`, but the on-image field can only store its first
//! eight bytes: [`KAVRION_INITRD_SECTION`] (`".kavrion"`). `objcopy` truncates
//! the name when it adds the section.
//!
//! The module contains no `unsafe` and never assumes host struct layout:
//! every field is read from the byte slice at its documented offset.

/// DOS header magic (`MZ`).
pub const DOS_MAGIC: u16 = 0x5a4d;
/// PE signature (`PE\0\0`).
pub const PE_SIGNATURE: [u8; 4] = *b"PE\0\0";
/// Optional header magic for PE32 images.
pub const PE32_MAGIC: u16 = 0x10b;
/// Optional header magic for PE32+ images.
pub const PE32_PLUS_MAGIC: u16 = 0x20b;
/// Size of one PE section header.
pub const SECTION_HEADER_SIZE: usize = 40;
/// Maximum size of a PE section name (the raw field is eight bytes).
pub const MAX_SECTION_NAME: usize = 8;
/// On-image name of the embedded KBI initramfs section.
pub const KAVRION_INITRD_SECTION: &[u8; 8] = b".kavrion";

/// Errors produced while parsing a PE image or locating a section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeError {
    /// The image ends before the structure at `offset`.
    Truncated {
        offset: usize,
        needed: usize,
        found: usize,
    },
    /// `e_magic` is not `MZ`.
    BadDosMagic,
    /// The signature at `e_lfanew` is not `PE\0\0`.
    BadPeSignature,
    /// `SizeOfOptionalHeader` is too small to hold the required fields.
    OptionalHeaderTooSmall { size: u16, minimum: usize },
    /// The optional header magic is neither PE32 nor PE32+.
    BadOptionalHeaderMagic(u16),
    /// `SectionAlignment` is zero or not a power of two.
    BadSectionAlignment(u32),
    /// `FileAlignment` is zero or not a power of two.
    BadFileAlignment(u32),
    /// The section table does not fit in the image.
    SectionTableOutOfBounds { needed: usize, found: usize },
    /// A section index is outside the section table.
    SectionIndexOutOfRange { index: usize, count: usize },
    /// An offset, size or conversion to `usize` overflowed.
    Overflow,
    /// A section extends past `SizeOfImage` or the provided slice.
    SectionOutOfBounds {
        index: usize,
        end: u64,
        image_len: usize,
    },
    /// The requested name is empty or longer than eight bytes.
    InvalidName { len: usize },
    /// No section with the requested name exists.
    SectionNotFound,
}

/// Parsed PE headers for an image that is already loaded in memory.
///
/// The struct borrows the whole image slice; section data is addressed by RVA
/// because the loader maps it at `image_base + virtual_address`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeImage<'a> {
    bytes: &'a [u8],
    machine: u16,
    image_base: u64,
    size_of_image: u32,
    section_alignment: u32,
    file_alignment: u32,
    section_table: usize,
    section_count: usize,
    is_pe32_plus: bool,
}

impl<'a> PeImage<'a> {
    /// Parse and validate the headers of a loaded PE image.
    ///
    /// The image must cover the headers and the complete section table. It
    /// does not have to cover every section, but [`PeImage::find_section`]
    /// checks the section it returns against both `SizeOfImage` and the slice
    /// length.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PeError> {
        if read_u16(bytes, 0)? != DOS_MAGIC {
            return Err(PeError::BadDosMagic);
        }
        let pe_offset = usize::try_from(read_u32(bytes, 0x3c)?).map_err(|_| PeError::Overflow)?;
        let signature = read_array::<4>(bytes, pe_offset)?;
        if signature != PE_SIGNATURE {
            return Err(PeError::BadPeSignature);
        }

        let coff = pe_offset.checked_add(4).ok_or(PeError::Overflow)?;
        let machine = read_u16(bytes, coff)?;
        let section_count = usize::from(read_u16(
            bytes,
            coff.checked_add(2).ok_or(PeError::Overflow)?,
        )?);
        let optional_size = usize::from(read_u16(
            bytes,
            coff.checked_add(16).ok_or(PeError::Overflow)?,
        )?);
        let optional = coff.checked_add(20).ok_or(PeError::Overflow)?;

        if optional_size < 2 {
            return Err(PeError::OptionalHeaderTooSmall {
                size: optional_size as u16,
                minimum: 2,
            });
        }
        let magic = read_u16(bytes, optional)?;
        let minimum = match magic {
            PE32_MAGIC => 96,
            PE32_PLUS_MAGIC => 112,
            other => return Err(PeError::BadOptionalHeaderMagic(other)),
        };
        if optional_size < minimum {
            return Err(PeError::OptionalHeaderTooSmall {
                size: optional_size as u16,
                minimum,
            });
        }

        let optional_end = optional
            .checked_add(optional_size)
            .ok_or(PeError::Overflow)?;
        if optional_end > bytes.len() {
            return Err(PeError::Truncated {
                offset: optional,
                needed: optional_end,
                found: bytes.len(),
            });
        }

        let section_table = optional_end;
        let table_size = section_count
            .checked_mul(SECTION_HEADER_SIZE)
            .ok_or(PeError::Overflow)?;
        let table_end = section_table
            .checked_add(table_size)
            .ok_or(PeError::Overflow)?;
        if table_end > bytes.len() {
            return Err(PeError::SectionTableOutOfBounds {
                needed: table_end,
                found: bytes.len(),
            });
        }

        let is_pe32_plus = magic == PE32_PLUS_MAGIC;
        let image_base = if is_pe32_plus {
            read_u64(bytes, optional.checked_add(24).ok_or(PeError::Overflow)?)?
        } else {
            u64::from(read_u32(
                bytes,
                optional.checked_add(28).ok_or(PeError::Overflow)?,
            )?)
        };
        let section_alignment =
            read_u32(bytes, optional.checked_add(32).ok_or(PeError::Overflow)?)?;
        let file_alignment = read_u32(bytes, optional.checked_add(36).ok_or(PeError::Overflow)?)?;
        let size_of_image = read_u32(bytes, optional.checked_add(56).ok_or(PeError::Overflow)?)?;

        if section_alignment == 0 || !section_alignment.is_power_of_two() {
            return Err(PeError::BadSectionAlignment(section_alignment));
        }
        if file_alignment == 0 || !file_alignment.is_power_of_two() {
            return Err(PeError::BadFileAlignment(file_alignment));
        }

        Ok(Self {
            bytes,
            machine,
            image_base,
            size_of_image,
            section_alignment,
            file_alignment,
            section_table,
            section_count,
            is_pe32_plus,
        })
    }

    /// Full image slice borrowed by the parser.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// COFF machine type (`0x8664` for x86_64, `0xaa64` for AArch64).
    pub const fn machine(&self) -> u16 {
        self.machine
    }

    /// Preferred load address from the optional header.
    pub const fn image_base(&self) -> u64 {
        self.image_base
    }

    /// `SizeOfImage`, the mapped span starting at [`PeImage::image_base`].
    pub const fn size_of_image(&self) -> u32 {
        self.size_of_image
    }

    /// `SectionAlignment` from the optional header.
    pub const fn section_alignment(&self) -> u32 {
        self.section_alignment
    }

    /// `FileAlignment` from the optional header.
    pub const fn file_alignment(&self) -> u32 {
        self.file_alignment
    }

    /// Number of entries in the section table.
    pub const fn section_count(&self) -> usize {
        self.section_count
    }

    /// Whether the image uses the PE32+ (64-bit) optional header.
    pub const fn is_pe32_plus(&self) -> bool {
        self.is_pe32_plus
    }

    /// Parse section header `index`.
    pub fn section(&self, index: usize) -> Result<SectionHeader, PeError> {
        if index >= self.section_count {
            return Err(PeError::SectionIndexOutOfRange {
                index,
                count: self.section_count,
            });
        }
        let delta = index
            .checked_mul(SECTION_HEADER_SIZE)
            .ok_or(PeError::Overflow)?;
        let offset = self
            .section_table
            .checked_add(delta)
            .ok_or(PeError::Overflow)?;
        SectionHeader::parse(self.bytes, offset)
    }

    /// Iterate over the section table.
    pub const fn sections(&self) -> Sections<'a> {
        Sections {
            image: *self,
            index: 0,
        }
    }

    /// Find the first section named `name` and return its mapped range.
    ///
    /// The name is at most eight bytes and is compared against the raw header
    /// field, which is zero padded when shorter. The returned offset is the
    /// distance from the start of the image slice (the load address), so the
    /// caller can slice the image directly.
    pub fn find_section(&self, name: &[u8]) -> Result<SectionRange, PeError> {
        if name.is_empty() || name.len() > MAX_SECTION_NAME {
            return Err(PeError::InvalidName { len: name.len() });
        }
        for (index, section) in self.sections().enumerate() {
            let section = section?;
            if section.name_matches(name) {
                return self.section_range(&section, index);
            }
        }
        Err(PeError::SectionNotFound)
    }

    fn section_range(
        &self,
        section: &SectionHeader,
        index: usize,
    ) -> Result<SectionRange, PeError> {
        let size = section.size();
        let offset = usize::try_from(section.virtual_address).map_err(|_| PeError::Overflow)?;
        let len = usize::try_from(size).map_err(|_| PeError::Overflow)?;
        let end = offset.checked_add(len).ok_or(PeError::Overflow)?;
        let end_u64 = u64::from(section.virtual_address)
            .checked_add(u64::from(size))
            .ok_or(PeError::Overflow)?;
        if end_u64 > u64::from(self.size_of_image) || end > self.bytes.len() {
            return Err(PeError::SectionOutOfBounds {
                index,
                end: end_u64,
                image_len: self.bytes.len(),
            });
        }
        Ok(SectionRange {
            rva: section.virtual_address,
            offset,
            size: len,
        })
    }
}

/// One parsed PE section header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionHeader {
    /// Raw eight-byte name field, zero padded.
    pub name: [u8; MAX_SECTION_NAME],
    /// Size of the section contents in memory (`VirtualSize`).
    pub virtual_size: u32,
    /// RVA of the section from the image base.
    pub virtual_address: u32,
    /// Size of the file-backed bytes (`SizeOfRawData`).
    pub size_of_raw_data: u32,
    /// File offset of the raw bytes (unused for in-memory images).
    pub pointer_to_raw_data: u32,
    /// `IMAGE_SCN_*` characteristics.
    pub characteristics: u32,
}

impl SectionHeader {
    fn parse(bytes: &[u8], offset: usize) -> Result<Self, PeError> {
        let at = |delta: usize| offset.checked_add(delta).ok_or(PeError::Overflow);
        let mut name = [0u8; MAX_SECTION_NAME];
        name.copy_from_slice(&read_array::<MAX_SECTION_NAME>(bytes, offset)?);
        Ok(Self {
            name,
            virtual_size: read_u32(bytes, at(8)?)?,
            virtual_address: read_u32(bytes, at(12)?)?,
            size_of_raw_data: read_u32(bytes, at(16)?)?,
            pointer_to_raw_data: read_u32(bytes, at(20)?)?,
            characteristics: read_u32(bytes, at(36)?)?,
        })
    }

    /// Section contents size: `VirtualSize`, or `SizeOfRawData` when the
    /// former is zero (some linkers leave it unset).
    pub const fn size(&self) -> u32 {
        if self.virtual_size != 0 {
            self.virtual_size
        } else {
            self.size_of_raw_data
        }
    }

    /// Whether the raw name field matches `name`.
    ///
    /// A requested name shorter than eight bytes only matches when the
    /// remaining header bytes are zero.
    pub fn name_matches(&self, name: &[u8]) -> bool {
        if name.is_empty() || name.len() > MAX_SECTION_NAME {
            return false;
        }
        self.name[..name.len()] == *name && self.name[name.len()..].iter().all(|&byte| byte == 0)
    }
}

/// Iterator over the section table of a [`PeImage`].
#[derive(Clone, Debug)]
pub struct Sections<'a> {
    image: PeImage<'a>,
    index: usize,
}

impl Iterator for Sections<'_> {
    type Item = Result<SectionHeader, PeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.image.section_count {
            return None;
        }
        let item = self.image.section(self.index);
        self.index += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.image.section_count - self.index;
        (remaining, Some(remaining))
    }
}

/// Mapped range of a section inside the loaded image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionRange {
    /// Section RVA from the image base.
    pub rva: u32,
    /// Offset from the start of the image slice to the section contents.
    pub offset: usize,
    /// Section contents size in bytes.
    pub size: usize,
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], PeError> {
    let end = offset.checked_add(N).ok_or(PeError::Overflow)?;
    let slice = bytes.get(offset..end).ok_or(PeError::Truncated {
        offset,
        needed: end,
        found: bytes.len(),
    })?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, PeError> {
    Ok(u16::from_le_bytes(read_array(bytes, offset)?))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PeError> {
    Ok(u32::from_le_bytes(read_array(bytes, offset)?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, PeError> {
    Ok(u64::from_le_bytes(read_array(bytes, offset)?))
}

#[cfg(test)]
mod tests;
