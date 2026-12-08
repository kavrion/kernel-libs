//! Minimal ELF64 parsing, validation and segment loading.
//!
//! The loader accepts little-endian x86_64 `ET_EXEC` and `ET_DYN` images with
//! `PT_LOAD` segments, matching the contract in the project internal ABI documentation.
//!
//! All parsing is performed field by field on the byte slice, so the module
//! contains no `unsafe` and never relies on struct layout for reads. The
//! `repr(C)` structs exist for callers that need the canonical layout.

/// Size of `e_ident`.
pub const EI_NIDENT: usize = 16;

/// `EI_CLASS` index.
pub const EI_CLASS: usize = 4;
/// `EI_DATA` index.
pub const EI_DATA: usize = 5;
/// `EI_VERSION` index.
pub const EI_VERSION: usize = 6;

/// `e_ident[0..4]`.
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// `ELFCLASS64`.
pub const ELFCLASS64: u8 = 2;
/// `ELFDATA2LSB`.
pub const ELFDATA2LSB: u8 = 1;
/// `EV_CURRENT`.
pub const EV_CURRENT: u32 = 1;

/// `ET_EXEC`.
pub const ET_EXEC: u16 = 2;
/// `ET_DYN`.
pub const ET_DYN: u16 = 3;

/// `EM_X86_64`.
pub const EM_X86_64: u16 = 62;

/// `PT_LOAD`.
pub const PT_LOAD: u32 = 1;
/// `PT_INTERP`.
pub const PT_INTERP: u32 = 3;
/// `PT_TLS`.
pub const PT_TLS: u32 = 7;
/// `PT_GNU_STACK`.
pub const PT_GNU_STACK: u32 = 0x6474_e551;

/// Segment is executable.
pub const PF_X: u32 = 1;
/// Segment is writable.
pub const PF_W: u32 = 2;
/// Segment is readable.
pub const PF_R: u32 = 4;

/// `sizeof(Elf64_Ehdr)`.
pub const EHDR_SIZE: usize = 64;
/// `sizeof(Elf64_Phdr)`.
pub const PHDR_SIZE: usize = 56;

/// Errors produced while parsing or validating an ELF image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    /// The input is shorter than the requested structure.
    Truncated { needed: usize, found: usize },
    /// `e_ident` does not start with `\x7fELF`.
    BadMagic,
    /// `EI_CLASS` is not `ELFCLASS64`.
    NotElf64,
    /// `EI_DATA` is not `ELFDATA2LSB`.
    NotLittleEndian,
    /// Unsupported ELF version.
    UnsupportedVersion(u32),
    /// Machine is not `EM_X86_64`.
    WrongMachine(u16),
    /// Type is not `ET_EXEC` or `ET_DYN`.
    UnsupportedType(u16),
    /// `e_ehsize` is not 64.
    BadHeaderSize(u16),
    /// `e_phentsize` is not 56.
    BadProgramHeaderSize(u16),
    /// There is no program header table.
    NoProgramHeaders,
    /// Program header index is outside the table.
    ProgramHeaderIndex { index: usize, count: usize },
    /// A 64-bit offset or size computation overflowed.
    Overflow,
    /// A `PT_LOAD` segment extends past the end of the file.
    SegmentOutOfBounds { index: usize },
    /// A segment has inconsistent sizes.
    InvalidSegment { index: usize },
    /// A segment alignment is not zero, one or a power of two, or is violated.
    InvalidAlignment { index: usize },
    /// The image has no `PT_LOAD` segment.
    NoLoadSegments,
    /// `e_entry` is not inside any loadable segment.
    EntryNotMapped(u64),
    /// The destination ran out of memory.
    NoMemory,
}

/// Destination for the `PT_LOAD` segments of an ELF image.
///
/// A loader supplies an implementation that maps `vaddr` into the target
/// address space. [`write`](SegmentSink::write) receives the file-backed bytes
/// of a segment and [`zero`](SegmentSink::zero) fills the `.bss` tail that has
/// no file contents.
pub trait SegmentSink {
    /// Copy `data` to `vaddr`.
    fn write(&mut self, vaddr: u64, data: &[u8]) -> Result<(), ElfError>;

    /// Fill `len` bytes at `vaddr` with zeroes.
    fn zero(&mut self, vaddr: u64, len: u64) -> Result<(), ElfError>;
}

/// ELF64 file header.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_snake_case)]
pub struct Elf64Header {
    pub e_ident: [u8; EI_NIDENT],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

impl Elf64Header {
    /// Entry point (`e_entry`) recorded in the image.
    pub const fn entry(&self) -> u64 {
        self.e_entry
    }

    /// Parse the 64-byte header from `bytes`.
    ///
    /// Only the identification bytes and field widths are checked here; call
    /// [`Elf64Header::validate`] or [`Elf64Header::validate_image`] for the
    /// executable checks.
    pub fn parse(bytes: &[u8]) -> Result<Self, ElfError> {
        if bytes.len() < EHDR_SIZE {
            return Err(ElfError::Truncated {
                needed: EHDR_SIZE,
                found: bytes.len(),
            });
        }

        let mut e_ident = [0u8; EI_NIDENT];
        e_ident.copy_from_slice(&bytes[..EI_NIDENT]);

        if e_ident[..4] != ELF_MAGIC {
            return Err(ElfError::BadMagic);
        }
        if e_ident[EI_CLASS] != ELFCLASS64 {
            return Err(ElfError::NotElf64);
        }
        if e_ident[EI_DATA] != ELFDATA2LSB {
            return Err(ElfError::NotLittleEndian);
        }
        if u32::from(e_ident[EI_VERSION]) != EV_CURRENT {
            return Err(ElfError::UnsupportedVersion(u32::from(e_ident[EI_VERSION])));
        }

        Ok(Self {
            e_ident,
            e_type: read_u16(bytes, 16)?,
            e_machine: read_u16(bytes, 18)?,
            e_version: read_u32(bytes, 20)?,
            e_entry: read_u64(bytes, 24)?,
            e_phoff: read_u64(bytes, 32)?,
            e_shoff: read_u64(bytes, 40)?,
            e_flags: read_u32(bytes, 48)?,
            e_ehsize: read_u16(bytes, 52)?,
            e_phentsize: read_u16(bytes, 54)?,
            e_phnum: read_u16(bytes, 56)?,
            e_shentsize: read_u16(bytes, 58)?,
            e_shnum: read_u16(bytes, 60)?,
            e_shstrndx: read_u16(bytes, 62)?,
        })
    }

    /// Check the header-level executable contract.
    ///
    /// This does not touch the segment table; use
    /// [`Elf64Header::validate_image`] for that.
    pub fn validate(&self) -> Result<(), ElfError> {
        if self.e_machine != EM_X86_64 {
            return Err(ElfError::WrongMachine(self.e_machine));
        }
        if self.e_type != ET_EXEC && self.e_type != ET_DYN {
            return Err(ElfError::UnsupportedType(self.e_type));
        }
        if self.e_version != EV_CURRENT {
            return Err(ElfError::UnsupportedVersion(self.e_version));
        }
        if usize::from(self.e_ehsize) != EHDR_SIZE {
            return Err(ElfError::BadHeaderSize(self.e_ehsize));
        }
        if usize::from(self.e_phentsize) != PHDR_SIZE {
            return Err(ElfError::BadProgramHeaderSize(self.e_phentsize));
        }
        if self.e_phnum == 0 {
            return Err(ElfError::NoProgramHeaders);
        }

        let table_size = u64::from(self.e_phnum)
            .checked_mul(PHDR_SIZE as u64)
            .ok_or(ElfError::Overflow)?;
        self.e_phoff
            .checked_add(table_size)
            .ok_or(ElfError::Overflow)?;

        Ok(())
    }

    /// Parse program header `index`.
    pub fn program_header(&self, bytes: &[u8], index: usize) -> Result<ProgramHeader, ElfError> {
        let count = usize::from(self.e_phnum);
        if index >= count {
            return Err(ElfError::ProgramHeaderIndex { index, count });
        }

        let base = usize::try_from(self.e_phoff).map_err(|_| ElfError::Overflow)?;
        let stride = usize::from(self.e_phentsize);
        if stride != PHDR_SIZE {
            return Err(ElfError::BadProgramHeaderSize(self.e_phentsize));
        }
        let offset = index
            .checked_mul(stride)
            .and_then(|delta| base.checked_add(delta))
            .ok_or(ElfError::Overflow)?;

        ProgramHeader::parse_at(bytes, offset)
    }

    /// Iterate over the program header table.
    pub fn program_headers<'a>(&self, bytes: &'a [u8]) -> Result<ProgramHeaders<'a>, ElfError> {
        if usize::from(self.e_phentsize) != PHDR_SIZE {
            return Err(ElfError::BadProgramHeaderSize(self.e_phentsize));
        }
        let base = usize::try_from(self.e_phoff).map_err(|_| ElfError::Overflow)?;
        Ok(ProgramHeaders {
            bytes,
            base,
            stride: PHDR_SIZE,
            count: usize::from(self.e_phnum),
            index: 0,
        })
    }

    /// Validate the header and the loadable image.
    ///
    /// Checks that the program header table and every `PT_LOAD` file range fit
    /// in `bytes`, that at least one loadable segment exists, that alignments
    /// are sane and that `e_entry` lies inside a loadable segment.
    pub fn validate_image(&self, bytes: &[u8]) -> Result<(), ElfError> {
        self.validate()?;

        let table_size = u64::from(self.e_phnum)
            .checked_mul(PHDR_SIZE as u64)
            .ok_or(ElfError::Overflow)?;
        let table_end = self
            .e_phoff
            .checked_add(table_size)
            .ok_or(ElfError::Overflow)?;
        if table_end > bytes.len() as u64 {
            return Err(ElfError::Truncated {
                needed: table_end as usize,
                found: bytes.len(),
            });
        }

        let mut has_load = false;
        let mut entry_mapped = false;

        for index in 0..usize::from(self.e_phnum) {
            let ph = self.program_header(bytes, index)?;
            if ph.p_type != PT_LOAD {
                continue;
            }

            has_load = true;

            let file_end = ph
                .p_offset
                .checked_add(ph.p_filesz)
                .ok_or(ElfError::Overflow)?;
            if file_end > bytes.len() as u64 {
                return Err(ElfError::SegmentOutOfBounds { index });
            }
            if ph.p_filesz > ph.p_memsz {
                return Err(ElfError::InvalidSegment { index });
            }
            if ph.p_align > 1 {
                if !ph.p_align.is_power_of_two() {
                    return Err(ElfError::InvalidAlignment { index });
                }
                if ph.p_vaddr % ph.p_align != ph.p_offset % ph.p_align {
                    return Err(ElfError::InvalidAlignment { index });
                }
            }

            let mem_end = ph.p_vaddr.saturating_add(ph.p_memsz);
            if self.e_entry >= ph.p_vaddr && self.e_entry < mem_end {
                entry_mapped = true;
            }
        }

        if !has_load {
            return Err(ElfError::NoLoadSegments);
        }
        if !entry_mapped {
            return Err(ElfError::EntryNotMapped(self.e_entry));
        }

        Ok(())
    }

    /// Validate the image and copy every `PT_LOAD` segment into `sink`.
    ///
    /// Returns the entry point on success. The header and all loadable
    /// segments are checked before the first sink call, so a malformed image
    /// leaves `sink` untouched. A sink error stops the load; earlier writes are
    /// not rolled back.
    ///
    /// For each segment, `p_filesz` bytes are copied from `p_offset` to
    /// `p_vaddr` and the following `p_memsz - p_filesz` bytes (`.bss`) are
    /// zeroed. Empty writes and zeroes are skipped.
    pub fn load_segments<S>(&self, bytes: &[u8], sink: &mut S) -> Result<u64, ElfError>
    where
        S: SegmentSink + ?Sized,
    {
        self.validate_image(bytes)?;

        for index in 0..usize::from(self.e_phnum) {
            let ph = self.program_header(bytes, index)?;
            if ph.is_load() {
                check_load_segment(&ph, index)?;
            }
        }

        for index in 0..usize::from(self.e_phnum) {
            let ph = self.program_header(bytes, index)?;
            if !ph.is_load() {
                continue;
            }

            let data = segment_bytes(bytes, &ph, index)?;
            if !data.is_empty() {
                sink.write(ph.p_vaddr, data)?;
            }

            let bss_len = ph.p_memsz - ph.p_filesz;
            if bss_len != 0 {
                let bss_start = ph
                    .p_vaddr
                    .checked_add(ph.p_filesz)
                    .ok_or(ElfError::Overflow)?;
                sink.zero(bss_start, bss_len)?;
            }
        }

        Ok(self.e_entry)
    }
}

/// ELF64 program header.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_snake_case)]
pub struct ProgramHeader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

impl ProgramHeader {
    /// Parse a program header stored at `offset`.
    pub fn parse_at(bytes: &[u8], offset: usize) -> Result<Self, ElfError> {
        let at = |delta: usize| offset.checked_add(delta).ok_or(ElfError::Overflow);
        Ok(Self {
            p_type: read_u32(bytes, at(0)?)?,
            p_flags: read_u32(bytes, at(4)?)?,
            p_offset: read_u64(bytes, at(8)?)?,
            p_vaddr: read_u64(bytes, at(16)?)?,
            p_paddr: read_u64(bytes, at(24)?)?,
            p_filesz: read_u64(bytes, at(32)?)?,
            p_memsz: read_u64(bytes, at(40)?)?,
            p_align: read_u64(bytes, at(48)?)?,
        })
    }

    /// Whether this is a `PT_LOAD` segment.
    pub const fn is_load(&self) -> bool {
        self.p_type == PT_LOAD
    }

    /// Whether the segment is executable.
    pub const fn is_executable(&self) -> bool {
        self.p_flags & PF_X != 0
    }

    /// Whether the segment is writable.
    pub const fn is_writable(&self) -> bool {
        self.p_flags & PF_W != 0
    }

    /// Whether the segment is readable.
    pub const fn is_readable(&self) -> bool {
        self.p_flags & PF_R != 0
    }

    /// Exclusive end of the file range, if it does not overflow.
    pub const fn file_end(&self) -> Option<u64> {
        self.p_offset.checked_add(self.p_filesz)
    }

    /// Exclusive end of the memory range, if it does not overflow.
    pub const fn memory_end(&self) -> Option<u64> {
        self.p_vaddr.checked_add(self.p_memsz)
    }
}

/// Iterator over an ELF64 program header table.
pub struct ProgramHeaders<'a> {
    bytes: &'a [u8],
    base: usize,
    stride: usize,
    count: usize,
    index: usize,
}

impl Iterator for ProgramHeaders<'_> {
    type Item = Result<ProgramHeader, ElfError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.count {
            return None;
        }
        let index = self.index;
        self.index += 1;

        let offset = index
            .checked_mul(self.stride)
            .and_then(|delta| self.base.checked_add(delta));
        match offset {
            Some(offset) => Some(ProgramHeader::parse_at(self.bytes, offset)),
            None => Some(Err(ElfError::Overflow)),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.count - self.index;
        (remaining, Some(remaining))
    }
}

fn check_load_segment(ph: &ProgramHeader, index: usize) -> Result<(), ElfError> {
    if ph.p_filesz > ph.p_memsz {
        return Err(ElfError::InvalidSegment { index });
    }
    ph.file_end().ok_or(ElfError::Overflow)?;
    ph.memory_end().ok_or(ElfError::Overflow)?;
    usize::try_from(ph.p_offset).map_err(|_| ElfError::Overflow)?;
    usize::try_from(ph.p_filesz).map_err(|_| ElfError::Overflow)?;
    Ok(())
}

fn segment_bytes<'a>(
    bytes: &'a [u8],
    ph: &ProgramHeader,
    index: usize,
) -> Result<&'a [u8], ElfError> {
    let offset = usize::try_from(ph.p_offset).map_err(|_| ElfError::Overflow)?;
    let filesz = usize::try_from(ph.p_filesz).map_err(|_| ElfError::Overflow)?;
    let end = offset.checked_add(filesz).ok_or(ElfError::Overflow)?;
    bytes
        .get(offset..end)
        .ok_or(ElfError::SegmentOutOfBounds { index })
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], ElfError> {
    let end = offset.checked_add(N).ok_or(ElfError::Overflow)?;
    let slice = bytes.get(offset..end).ok_or(ElfError::Truncated {
        needed: end,
        found: bytes.len(),
    })?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, ElfError> {
    Ok(u16::from_le_bytes(read_array(bytes, offset)?))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, ElfError> {
    Ok(u32::from_le_bytes(read_array(bytes, offset)?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, ElfError> {
    Ok(u64::from_le_bytes(read_array(bytes, offset)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn build_image(e_type: u16, e_machine: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; EHDR_SIZE + PHDR_SIZE];

        bytes[..4].copy_from_slice(&ELF_MAGIC);
        bytes[EI_CLASS] = ELFCLASS64;
        bytes[EI_DATA] = ELFDATA2LSB;
        bytes[EI_VERSION] = EV_CURRENT as u8;

        put_u16(&mut bytes, 16, e_type);
        put_u16(&mut bytes, 18, e_machine);
        put_u32(&mut bytes, 20, EV_CURRENT);
        put_u64(&mut bytes, 24, 0x0040_0000);
        put_u64(&mut bytes, 32, EHDR_SIZE as u64);
        put_u16(&mut bytes, 52, EHDR_SIZE as u16);
        put_u16(&mut bytes, 54, PHDR_SIZE as u16);
        put_u16(&mut bytes, 56, 1);

        let ph = EHDR_SIZE;
        put_u32(&mut bytes, ph, PT_LOAD);
        put_u32(&mut bytes, ph + 4, PF_R | PF_X);
        put_u64(&mut bytes, ph + 8, 0);
        put_u64(&mut bytes, ph + 16, 0x0040_0000);
        put_u64(&mut bytes, ph + 24, 0x0040_0000);
        put_u64(&mut bytes, ph + 32, EHDR_SIZE as u64);
        put_u64(&mut bytes, ph + 40, EHDR_SIZE as u64);
        put_u64(&mut bytes, ph + 48, 0x1000);

        bytes
    }

    const DATA_OFFSET: usize = 0x1000;
    const FIRST_VADDR: u64 = 0x0040_0000;
    const SECOND_VADDR: u64 = 0x0040_1000;
    const FILE_DATA: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
    const BSS_LEN: u64 = 12;

    fn build_two_segment_image(e_type: u16, e_machine: u16) -> Vec<u8> {
        let table_end = EHDR_SIZE + 2 * PHDR_SIZE;
        let mut bytes = vec![0u8; DATA_OFFSET + FILE_DATA.len()];

        bytes[..4].copy_from_slice(&ELF_MAGIC);
        bytes[EI_CLASS] = ELFCLASS64;
        bytes[EI_DATA] = ELFDATA2LSB;
        bytes[EI_VERSION] = EV_CURRENT as u8;

        put_u16(&mut bytes, 16, e_type);
        put_u16(&mut bytes, 18, e_machine);
        put_u32(&mut bytes, 20, EV_CURRENT);
        put_u64(&mut bytes, 24, FIRST_VADDR);
        put_u64(&mut bytes, 32, EHDR_SIZE as u64);
        put_u16(&mut bytes, 52, EHDR_SIZE as u16);
        put_u16(&mut bytes, 54, PHDR_SIZE as u16);
        put_u16(&mut bytes, 56, 2);

        let first = EHDR_SIZE;
        put_u32(&mut bytes, first, PT_LOAD);
        put_u32(&mut bytes, first + 4, PF_R | PF_X);
        put_u64(&mut bytes, first + 8, 0);
        put_u64(&mut bytes, first + 16, FIRST_VADDR);
        put_u64(&mut bytes, first + 24, FIRST_VADDR);
        put_u64(&mut bytes, first + 32, table_end as u64);
        put_u64(&mut bytes, first + 40, table_end as u64);
        put_u64(&mut bytes, first + 48, 0x1000);

        let second = EHDR_SIZE + PHDR_SIZE;
        put_u32(&mut bytes, second, PT_LOAD);
        put_u32(&mut bytes, second + 4, PF_R | PF_W);
        put_u64(&mut bytes, second + 8, DATA_OFFSET as u64);
        put_u64(&mut bytes, second + 16, SECOND_VADDR);
        put_u64(&mut bytes, second + 24, SECOND_VADDR);
        put_u64(&mut bytes, second + 32, FILE_DATA.len() as u64);
        put_u64(&mut bytes, second + 40, FILE_DATA.len() as u64 + BSS_LEN);
        put_u64(&mut bytes, second + 48, 0x1000);

        bytes[DATA_OFFSET..DATA_OFFSET + FILE_DATA.len()].copy_from_slice(&FILE_DATA);
        bytes
    }

    #[derive(Default)]
    struct MockSink {
        writes: Vec<(u64, Vec<u8>)>,
        zeroes: Vec<(u64, u64)>,
    }

    impl SegmentSink for MockSink {
        fn write(&mut self, vaddr: u64, data: &[u8]) -> Result<(), ElfError> {
            self.writes.push((vaddr, data.to_vec()));
            Ok(())
        }

        fn zero(&mut self, vaddr: u64, len: u64) -> Result<(), ElfError> {
            self.zeroes.push((vaddr, len));
            Ok(())
        }
    }

    #[test]
    fn struct_layouts_match_elf64() {
        assert_eq!(core::mem::size_of::<Elf64Header>(), 64);
        assert_eq!(core::mem::align_of::<Elf64Header>(), 8);
        assert_eq!(core::mem::size_of::<ProgramHeader>(), 56);
        assert_eq!(core::mem::offset_of!(ProgramHeader, p_flags), 4);
        assert_eq!(core::mem::offset_of!(ProgramHeader, p_offset), 8);
    }

    #[test]
    fn parses_and_validates_synthetic_exec() {
        let bytes = build_image(ET_EXEC, EM_X86_64);
        let header = Elf64Header::parse(&bytes).expect("header");
        assert_eq!(header.e_entry, 0x0040_0000);
        assert_eq!(header.e_phnum, 1);
        header.validate().expect("header contract");
        header.validate_image(&bytes).expect("loadable image");

        let ph = header.program_header(&bytes, 0).expect("phdr");
        assert!(ph.is_load());
        assert!(ph.is_executable());
        assert!(ph.is_readable());
        assert!(!ph.is_writable());
        assert_eq!(ph.file_end(), Some(64));
    }

    #[test]
    fn program_header_iteration() {
        let bytes = build_image(ET_DYN, EM_X86_64);
        let header = Elf64Header::parse(&bytes).expect("header");
        let mut count = 0;
        for ph in header.program_headers(&bytes).expect("iter") {
            let ph = ph.expect("phdr");
            assert_eq!(ph.p_type, PT_LOAD);
            count += 1;
        }
        assert_eq!(count, 1);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = build_image(ET_EXEC, EM_X86_64);
        bytes[0] = 0;
        assert_eq!(Elf64Header::parse(&bytes), Err(ElfError::BadMagic));
    }

    #[test]
    fn rejects_truncated_header() {
        let bytes = [0u8; 16];
        assert_eq!(
            Elf64Header::parse(&bytes),
            Err(ElfError::Truncated {
                needed: EHDR_SIZE,
                found: 16
            })
        );
    }

    #[test]
    fn rejects_wrong_machine() {
        let bytes = build_image(ET_EXEC, 3);
        let header = Elf64Header::parse(&bytes).expect("header");
        assert_eq!(header.validate(), Err(ElfError::WrongMachine(3)));
    }

    #[test]
    fn rejects_non_executable_type() {
        let bytes = build_image(1, EM_X86_64);
        let header = Elf64Header::parse(&bytes).expect("header");
        assert_eq!(header.validate(), Err(ElfError::UnsupportedType(1)));
    }

    #[test]
    fn rejects_bad_program_header_size() {
        let mut bytes = build_image(ET_EXEC, EM_X86_64);
        put_u16(&mut bytes, 54, 32);
        let header = Elf64Header::parse(&bytes).expect("header");
        assert_eq!(header.validate(), Err(ElfError::BadProgramHeaderSize(32)));
    }

    #[test]
    fn rejects_segment_outside_file() {
        let mut bytes = build_image(ET_EXEC, EM_X86_64);
        put_u64(&mut bytes, EHDR_SIZE + 32, 4096);
        let header = Elf64Header::parse(&bytes).expect("header");
        assert_eq!(
            header.validate_image(&bytes),
            Err(ElfError::SegmentOutOfBounds { index: 0 })
        );
    }

    #[test]
    fn rejects_unmapped_entry() {
        let mut bytes = build_image(ET_EXEC, EM_X86_64);
        put_u64(&mut bytes, 24, 0xdead_beef);
        let header = Elf64Header::parse(&bytes).expect("header");
        assert_eq!(
            header.validate_image(&bytes),
            Err(ElfError::EntryNotMapped(0xdead_beef))
        );
    }

    #[test]
    fn loads_two_segments_and_zeroes_bss() {
        let bytes = build_two_segment_image(ET_EXEC, EM_X86_64);
        let header = Elf64Header::parse(&bytes).expect("header");
        assert_eq!(header.entry(), FIRST_VADDR);

        let mut sink = MockSink::default();
        let entry = header.load_segments(&bytes, &mut sink).expect("load");
        assert_eq!(entry, FIRST_VADDR);

        assert_eq!(sink.writes.len(), 2);
        assert_eq!(sink.writes[0].0, FIRST_VADDR);
        assert_eq!(
            sink.writes[0].1.as_slice(),
            &bytes[..EHDR_SIZE + 2 * PHDR_SIZE]
        );
        assert_eq!(sink.writes[1].0, SECOND_VADDR);
        assert_eq!(sink.writes[1].1.as_slice(), &FILE_DATA[..]);

        assert_eq!(sink.zeroes, vec![(SECOND_VADDR + 4, BSS_LEN)]);
    }

    #[test]
    fn loads_et_dyn_images() {
        let bytes = build_two_segment_image(ET_DYN, EM_X86_64);
        let header = Elf64Header::parse(&bytes).expect("header");

        let mut sink = MockSink::default();
        assert_eq!(header.load_segments(&bytes, &mut sink), Ok(FIRST_VADDR));
        assert_eq!(sink.writes.len(), 2);
        assert_eq!(sink.zeroes.len(), 1);
    }

    #[test]
    fn rejects_load_segment_outside_file() {
        let mut bytes = build_two_segment_image(ET_EXEC, EM_X86_64);
        let second = EHDR_SIZE + PHDR_SIZE;
        put_u64(&mut bytes, second + 8, 0x2000);
        let header = Elf64Header::parse(&bytes).expect("header");

        let mut sink = MockSink::default();
        assert_eq!(
            header.load_segments(&bytes, &mut sink),
            Err(ElfError::SegmentOutOfBounds { index: 1 })
        );
        assert!(sink.writes.is_empty());
        assert!(sink.zeroes.is_empty());
    }

    #[test]
    fn rejects_load_offset_overflow() {
        let mut bytes = build_two_segment_image(ET_EXEC, EM_X86_64);
        let second = EHDR_SIZE + PHDR_SIZE;
        put_u64(&mut bytes, second + 8, u64::MAX);
        let header = Elf64Header::parse(&bytes).expect("header");

        let mut sink = MockSink::default();
        assert_eq!(
            header.load_segments(&bytes, &mut sink),
            Err(ElfError::Overflow)
        );
        assert!(sink.writes.is_empty());
        assert!(sink.zeroes.is_empty());
    }

    #[test]
    fn rejects_load_memory_overflow_before_writing() {
        let mut bytes = build_two_segment_image(ET_EXEC, EM_X86_64);
        let second = EHDR_SIZE + PHDR_SIZE;
        put_u64(&mut bytes, second + 16, 0xffff_ffff_ffff_f000);
        put_u64(&mut bytes, second + 40, 0x1000);
        let header = Elf64Header::parse(&bytes).expect("header");

        let mut sink = MockSink::default();
        assert_eq!(
            header.load_segments(&bytes, &mut sink),
            Err(ElfError::Overflow)
        );
        assert!(sink.writes.is_empty());
        assert!(sink.zeroes.is_empty());
    }

    #[test]
    fn rejects_load_on_wrong_machine() {
        let bytes = build_two_segment_image(ET_EXEC, 3);
        let header = Elf64Header::parse(&bytes).expect("header");

        let mut sink = MockSink::default();
        assert_eq!(
            header.load_segments(&bytes, &mut sink),
            Err(ElfError::WrongMachine(3))
        );
        assert!(sink.writes.is_empty());
        assert!(sink.zeroes.is_empty());
    }
}
