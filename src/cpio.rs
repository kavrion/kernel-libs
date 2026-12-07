//! Newc (SVR4) cpio parsing and building for initramfs images.
//!
//! A newc archive is a sequence of records followed by a `TRAILER!!!` record.
//! Each record starts with a 110-byte ASCII header (`070701` magic plus
//! thirteen eight-digit hexadecimal fields), then a NUL-terminated name, the
//! file payload and four-byte padding. Parsing borrows names and payloads from
//! the input slice; building appends records into an owned buffer.
//!
//! All offsets and sizes are checked, so malformed images return a
//! [`CpioError`] instead of panicking. The module contains no `unsafe`.

use alloc::vec::Vec;
use core::{slice, str};

/// ASCII magic of an `070701` newc header.
pub const MAGIC: &[u8; 6] = b"070701";

/// Size of a newc header, including magic and all fields.
pub const HEADER_SIZE: usize = 110;

/// Name of the trailer record.
pub const TRAILER_NAME: &str = "TRAILER!!!";

/// File type mask (`S_IFMT`).
pub const S_IFMT: u32 = 0o170000;
/// Regular file (`S_IFREG`).
pub const S_IFREG: u32 = 0o100000;
/// Directory (`S_IFDIR`).
pub const S_IFDIR: u32 = 0o040000;
/// Symbolic link (`S_IFLNK`).
pub const S_IFLNK: u32 = 0o120000;

/// Default regular-file mode (`S_IFREG | 0644`).
pub const DEFAULT_FILE_MODE: u32 = S_IFREG | 0o644;
/// Default directory mode (`S_IFDIR | 0755`).
pub const DEFAULT_DIR_MODE: u32 = S_IFDIR | 0o755;
/// Default symlink mode (`S_IFLNK | 0777`).
pub const DEFAULT_SYMLINK_MODE: u32 = S_IFLNK | 0o777;

/// Size of the trailer name including its terminating NUL.
const TRAILER_NAMESIZE: u32 = 11;

/// Errors produced while parsing a cpio image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpioError {
    /// The input ended before the requested region; `needed` is the exclusive
    /// end offset of that region.
    Truncated { needed: usize, found: usize },
    /// A header does not start with `070701`.
    BadMagic,
    /// A header field is not exactly eight ASCII hexadecimal digits.
    BadHex { field: &'static str },
    /// A record or its padding is not four-byte aligned, or padding is not zero.
    BadAlignment { offset: usize },
    /// A name is empty, unterminated, contains a NUL, or is not UTF-8.
    BadName,
    /// The archive ended without a `TRAILER!!!` record.
    MissingTrailer,
    /// A trailer record carries a payload.
    BadTrailer,
    /// Non-zero bytes follow the trailer record.
    TrailingGarbage { offset: usize },
    /// A size or offset computation overflowed.
    Overflow,
}

/// One entry of a parsed cpio archive.
///
/// `name` and `data` borrow from the archive image. The header device fields
/// are validated while parsing but are not exposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpioEntry<'a> {
    /// Entry path, without a terminating NUL.
    pub name: &'a str,
    /// Inode number.
    pub ino: u32,
    /// Full `st_mode` value, including the file type bits.
    pub mode: u32,
    /// Owner user id.
    pub uid: u32,
    /// Owner group id.
    pub gid: u32,
    /// Number of hard links.
    pub nlink: u32,
    /// Modification time, seconds since the Unix epoch.
    pub mtime: u32,
    /// File payload; empty for directories.
    pub data: &'a [u8],
}

impl CpioEntry<'_> {
    /// Whether the entry is a regular file.
    pub const fn is_file(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }

    /// Whether the entry is a directory.
    pub const fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    /// Whether the entry is a symbolic link.
    pub const fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
}

/// A fully validated cpio archive borrowing from the input image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpioArchive<'a> {
    entries: Vec<CpioEntry<'a>>,
}

impl<'a> CpioArchive<'a> {
    /// Parse and validate a complete newc image.
    ///
    /// The trailer is required. Zero bytes after the trailer record are
    /// accepted as block padding; any other trailing data is rejected.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, CpioError> {
        let mut entries = Vec::new();
        let mut offset = 0usize;

        loop {
            if !offset.is_multiple_of(4) {
                return Err(CpioError::BadAlignment { offset });
            }
            if offset >= bytes.len() {
                return Err(CpioError::MissingTrailer);
            }

            let header = Header::parse(bytes, offset)?;
            if header.namesize == 0 {
                return Err(CpioError::BadName);
            }

            let namesize = usize::try_from(header.namesize).map_err(|_| CpioError::Overflow)?;
            let name_start = offset.checked_add(HEADER_SIZE).ok_or(CpioError::Overflow)?;
            let name_end = name_start
                .checked_add(namesize)
                .ok_or(CpioError::Overflow)?;
            if name_end > bytes.len() {
                return Err(CpioError::Truncated {
                    needed: name_end,
                    found: bytes.len(),
                });
            }

            let name_field = &bytes[name_start..name_end];
            if name_field.last() != Some(&0) {
                return Err(CpioError::BadName);
            }
            let name_bytes = &name_field[..name_field.len() - 1];
            if name_bytes.is_empty() || name_bytes.contains(&0) {
                return Err(CpioError::BadName);
            }
            let name = str::from_utf8(name_bytes).map_err(|_| CpioError::BadName)?;

            if name == TRAILER_NAME {
                if header.filesize != 0 {
                    return Err(CpioError::BadTrailer);
                }
                let record_end = align4(name_end)?;
                check_padding(bytes, name_end, record_end)?;
                if let Some(index) = bytes[record_end..].iter().position(|&byte| byte != 0) {
                    return Err(CpioError::TrailingGarbage {
                        offset: record_end + index,
                    });
                }
                return Ok(Self { entries });
            }

            let data_start = align4(name_end)?;
            check_padding(bytes, name_end, data_start)?;

            let filesize = usize::try_from(header.filesize).map_err(|_| CpioError::Overflow)?;
            let data_end = data_start
                .checked_add(filesize)
                .ok_or(CpioError::Overflow)?;
            if data_end > bytes.len() {
                return Err(CpioError::Truncated {
                    needed: data_end,
                    found: bytes.len(),
                });
            }

            let next = align4(data_end)?;
            check_padding(bytes, data_end, next)?;

            entries.push(CpioEntry {
                name,
                ino: header.ino,
                mode: header.mode,
                uid: header.uid,
                gid: header.gid,
                nlink: header.nlink,
                mtime: header.mtime,
                data: &bytes[data_start..data_end],
            });

            offset = next;
        }
    }

    /// Iterate over the entries in archive order.
    pub fn entries(&self) -> slice::Iter<'_, CpioEntry<'a>> {
        self.entries.iter()
    }

    /// Return the first entry named `name`.
    ///
    /// Duplicate names are preserved in the archive; this returns the first.
    pub fn find(&self, name: &str) -> Option<&CpioEntry<'a>> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// Number of entries, excluding the trailer.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the archive has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<'a, 'b> IntoIterator for &'b CpioArchive<'a> {
    type Item = &'b CpioEntry<'a>;
    type IntoIter = slice::Iter<'b, CpioEntry<'a>>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

/// Incremental newc archive builder.
///
/// Records are appended in insertion order and inode numbers are assigned
/// automatically starting at one. [`CpioBuilder::finish`] writes the trailer
/// and returns the image.
#[derive(Debug)]
pub struct CpioBuilder {
    data: Vec<u8>,
    next_ino: u32,
}

impl CpioBuilder {
    /// Create an empty builder.
    pub fn new() -> Self {
        Self {
            data: Vec::new(),
            next_ino: 1,
        }
    }

    /// Append a regular file with an explicit full `mode`.
    ///
    /// `mode` should include the `S_IFREG` type bits, for example
    /// [`DEFAULT_FILE_MODE`].
    pub fn add_file(&mut self, name: &str, mode: u32, data: &[u8]) -> Result<(), CpioError> {
        self.add_entry(name, mode, 1, data)
    }

    /// Append a directory with [`DEFAULT_DIR_MODE`] and two links.
    pub fn add_dir(&mut self, name: &str) -> Result<(), CpioError> {
        self.add_entry(name, DEFAULT_DIR_MODE, 2, &[])
    }

    /// Append a symbolic link whose payload is `target`.
    pub fn add_symlink(&mut self, name: &str, target: &str) -> Result<(), CpioError> {
        self.add_entry(name, DEFAULT_SYMLINK_MODE, 1, target.as_bytes())
    }

    /// Write the trailer record and return the archive image.
    pub fn finish(mut self) -> Vec<u8> {
        Header {
            ino: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            filesize: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            namesize: TRAILER_NAMESIZE,
            check: 0,
        }
        .write(&mut self.data);
        push_name(&mut self.data, TRAILER_NAME);
        self.data
    }

    fn add_entry(
        &mut self,
        name: &str,
        mode: u32,
        nlink: u32,
        data: &[u8],
    ) -> Result<(), CpioError> {
        if name.is_empty() || name == TRAILER_NAME || name.as_bytes().contains(&0) {
            return Err(CpioError::BadName);
        }

        let namesize_end = name.len().checked_add(1).ok_or(CpioError::Overflow)?;
        let namesize = u32::try_from(namesize_end).map_err(|_| CpioError::Overflow)?;
        let filesize = u32::try_from(data.len()).map_err(|_| CpioError::Overflow)?;

        if !self.data.len().is_multiple_of(4) {
            return Err(CpioError::BadAlignment {
                offset: self.data.len(),
            });
        }

        let ino = self.next_ino;
        self.next_ino = self.next_ino.checked_add(1).ok_or(CpioError::Overflow)?;

        Header {
            ino,
            mode,
            uid: 0,
            gid: 0,
            nlink,
            mtime: 0,
            filesize,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            namesize,
            check: 0,
        }
        .write(&mut self.data);
        push_name(&mut self.data, name);
        self.data.extend_from_slice(data);
        pad4(&mut self.data);
        Ok(())
    }
}

impl Default for CpioBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Internal representation of the fields of a newc header.
struct Header {
    ino: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime: u32,
    filesize: u32,
    devmajor: u32,
    devminor: u32,
    rdevmajor: u32,
    rdevminor: u32,
    namesize: u32,
    check: u32,
}

impl Header {
    fn parse(bytes: &[u8], offset: usize) -> Result<Self, CpioError> {
        let end = offset.checked_add(HEADER_SIZE).ok_or(CpioError::Overflow)?;
        let header = bytes.get(offset..end).ok_or(CpioError::Truncated {
            needed: end,
            found: bytes.len(),
        })?;

        if !header.starts_with(MAGIC) {
            return Err(CpioError::BadMagic);
        }

        Ok(Self {
            ino: parse_field(header, 6, "ino")?,
            mode: parse_field(header, 14, "mode")?,
            uid: parse_field(header, 22, "uid")?,
            gid: parse_field(header, 30, "gid")?,
            nlink: parse_field(header, 38, "nlink")?,
            mtime: parse_field(header, 46, "mtime")?,
            filesize: parse_field(header, 54, "filesize")?,
            devmajor: parse_field(header, 62, "devmajor")?,
            devminor: parse_field(header, 70, "devminor")?,
            rdevmajor: parse_field(header, 78, "rdevmajor")?,
            rdevminor: parse_field(header, 86, "rdevminor")?,
            namesize: parse_field(header, 94, "namesize")?,
            check: parse_field(header, 102, "check")?,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(MAGIC);
        for value in [
            self.ino,
            self.mode,
            self.uid,
            self.gid,
            self.nlink,
            self.mtime,
            self.filesize,
            self.devmajor,
            self.devminor,
            self.rdevmajor,
            self.rdevminor,
            self.namesize,
            self.check,
        ] {
            push_hex(out, value);
        }
    }
}

fn parse_field(header: &[u8], offset: usize, field: &'static str) -> Result<u32, CpioError> {
    let end = offset.checked_add(8).ok_or(CpioError::Overflow)?;
    let digits = header.get(offset..end).ok_or(CpioError::Truncated {
        needed: end,
        found: header.len(),
    })?;
    parse_hex(digits).ok_or(CpioError::BadHex { field })
}

fn parse_hex(digits: &[u8]) -> Option<u32> {
    if digits.len() != 8 {
        return None;
    }

    let mut value = 0u32;
    for &byte in digits {
        let digit = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'a'..=b'f' => u32::from(byte - b'a') + 10,
            b'A'..=b'F' => u32::from(byte - b'A') + 10,
            _ => return None,
        };
        value = (value << 4) | digit;
    }
    Some(value)
}

fn push_hex(out: &mut Vec<u8>, value: u32) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for shift in [28, 24, 20, 16, 12, 8, 4, 0] {
        let digit = ((value >> shift) & 0xf) as usize;
        out.push(HEX[digit]);
    }
}

fn push_name(out: &mut Vec<u8>, name: &str) {
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    pad4(out);
}

fn pad4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn align4(value: usize) -> Result<usize, CpioError> {
    value
        .checked_add(3)
        .map(|aligned| aligned & !3)
        .ok_or(CpioError::Overflow)
}

fn check_padding(bytes: &[u8], start: usize, end: usize) -> Result<(), CpioError> {
    let padding = bytes.get(start..end).ok_or(CpioError::Truncated {
        needed: end,
        found: bytes.len(),
    })?;
    match padding.iter().position(|&byte| byte != 0) {
        Some(index) => Err(CpioError::BadAlignment {
            offset: start + index,
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_hex_field(out: &mut Vec<u8>, value: u32) {
        push_hex(out, value);
    }

    fn push_raw_header(
        out: &mut Vec<u8>,
        ino: u32,
        mode: u32,
        nlink: u32,
        filesize: u32,
        namesize: u32,
    ) {
        out.extend_from_slice(MAGIC);
        for value in [ino, mode, 0, 0, nlink, 0, filesize, 0, 0, 0, 0, namesize, 0] {
            push_hex_field(out, value);
        }
    }

    fn push_raw_record(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
        let namesize = u32::try_from(name.len() + 1).expect("name fits");
        let filesize = u32::try_from(data.len()).expect("data fits");
        push_raw_header(out, 7, mode, 1, filesize, namesize);
        push_name(out, name);
        out.extend_from_slice(data);
        pad4(out);
    }

    fn push_raw_trailer(out: &mut Vec<u8>) {
        push_raw_header(out, 0, 0, 1, 0, TRAILER_NAMESIZE);
        push_name(out, TRAILER_NAME);
    }

    #[test]
    fn parses_synthetic_archive() {
        let mut bytes = Vec::new();
        push_raw_record(&mut bytes, "init", 0o100755, b"#!/bin/sh\n");
        push_raw_record(&mut bytes, "etc", 0o040755, &[]);
        push_raw_record(&mut bytes, "etc/motd", 0o100644, b"hola\n");
        push_raw_trailer(&mut bytes);

        let archive = CpioArchive::parse(&bytes).expect("archive");
        assert_eq!(archive.len(), 3);
        assert!(!archive.is_empty());

        let names: Vec<_> = archive.entries().map(|entry| entry.name).collect();
        assert_eq!(names, ["init", "etc", "etc/motd"]);

        let init = archive.find("init").expect("init entry");
        assert_eq!(init.ino, 7);
        assert_eq!(init.mode, 0o100755);
        assert_eq!(init.nlink, 1);
        assert_eq!(init.data, b"#!/bin/sh\n");
        assert!(init.is_file());
        assert!(!init.is_dir());
        assert!(!init.is_symlink());

        assert!(archive.find("missing").is_none());

        let count = archive.into_iter().count();
        assert_eq!(count, 3);
    }

    #[test]
    fn builder_roundtrip() {
        let mut builder = CpioBuilder::new();
        builder
            .add_file("bin/sh", DEFAULT_FILE_MODE, b"echo hi\n")
            .expect("file");
        builder.add_dir("usr").expect("dir");
        builder.add_symlink("bin/sh-link", "sh").expect("symlink");
        let bytes = builder.finish();

        let archive = CpioArchive::parse(&bytes).expect("roundtrip");
        assert_eq!(archive.len(), 3);

        let file = archive.find("bin/sh").expect("file entry");
        assert!(file.is_file());
        assert_eq!(file.mode, DEFAULT_FILE_MODE);
        assert_eq!(file.data, b"echo hi\n");

        let dir = archive.find("usr").expect("dir entry");
        assert!(dir.is_dir());
        assert_eq!(dir.mode, DEFAULT_DIR_MODE);
        assert_eq!(dir.nlink, 2);
        assert!(dir.data.is_empty());

        let link = archive.find("bin/sh-link").expect("symlink entry");
        assert!(link.is_symlink());
        assert_eq!(link.mode, DEFAULT_SYMLINK_MODE);
        assert_eq!(link.data, b"sh");

        assert_eq!(archive.entries().last().expect("last").name, "bin/sh-link");
    }

    #[test]
    fn builder_assigns_distinct_inodes() {
        let mut builder = CpioBuilder::new();
        builder.add_dir("a").expect("a");
        builder.add_dir("b").expect("b");
        builder.add_dir("c").expect("c");
        let bytes = builder.finish();
        let archive = CpioArchive::parse(&bytes).expect("archive");

        let inos: Vec<_> = archive.entries().map(|entry| entry.ino).collect();
        assert_eq!(inos, [1, 2, 3]);
    }

    #[test]
    fn parses_nested_and_utf8_names() {
        let mut builder = CpioBuilder::new();
        builder
            .add_file("usr/share/doc/notas.txt", DEFAULT_FILE_MODE, b"doc")
            .expect("nested");
        builder
            .add_file("ruta/añandú.txt", DEFAULT_FILE_MODE, b"utf8")
            .expect("utf8");
        let bytes = builder.finish();
        let archive = CpioArchive::parse(&bytes).expect("archive");

        assert_eq!(archive.len(), 2);
        assert_eq!(
            archive
                .find("usr/share/doc/notas.txt")
                .expect("nested")
                .data,
            b"doc"
        );
        assert_eq!(
            archive.find("ruta/añandú.txt").expect("utf8").name,
            "ruta/añandú.txt"
        );
    }

    #[test]
    fn empty_builder_finishes_with_trailer() {
        let bytes = CpioBuilder::new().finish();
        let archive = CpioArchive::parse(&bytes).expect("archive");
        assert!(archive.is_empty());
        assert_eq!(archive.len(), 0);
    }

    #[test]
    fn rejects_truncated_header() {
        let mut bytes = Vec::new();
        push_raw_header(&mut bytes, 1, 0o100644, 1, 4, 2);
        let cut = &bytes[..40];
        assert_eq!(
            CpioArchive::parse(cut),
            Err(CpioError::Truncated {
                needed: HEADER_SIZE,
                found: 40
            })
        );
    }

    #[test]
    fn rejects_truncated_name_and_data() {
        let mut bytes = Vec::new();
        push_raw_header(&mut bytes, 1, 0o100644, 1, 4, 2);

        let header = bytes.clone();
        bytes.extend_from_slice(b"a");
        assert_eq!(
            CpioArchive::parse(&bytes),
            Err(CpioError::Truncated {
                needed: HEADER_SIZE + 2,
                found: HEADER_SIZE + 1
            })
        );
        assert!(matches!(
            CpioArchive::parse(&header),
            Err(CpioError::Truncated { .. })
        ));

        bytes.push(0);
        bytes.extend_from_slice(b"da");
        assert_eq!(
            CpioArchive::parse(&bytes),
            Err(CpioError::Truncated {
                needed: HEADER_SIZE + 2 + 4,
                found: HEADER_SIZE + 2 + 2
            })
        );
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = Vec::new();
        push_raw_record(&mut bytes, "init", 0o100644, b"x");
        push_raw_trailer(&mut bytes);
        bytes[..6].copy_from_slice(b"070702");
        assert_eq!(CpioArchive::parse(&bytes), Err(CpioError::BadMagic));
    }

    #[test]
    fn rejects_bad_hex_field() {
        let mut bytes = Vec::new();
        push_raw_record(&mut bytes, "init", 0o100644, b"x");
        push_raw_trailer(&mut bytes);
        bytes[6] = b'g';
        assert_eq!(
            CpioArchive::parse(&bytes),
            Err(CpioError::BadHex { field: "ino" })
        );

        let mut other = Vec::new();
        push_raw_record(&mut other, "init", 0o100644, b"x");
        push_raw_trailer(&mut other);
        other[94] = b' ';
        assert_eq!(
            CpioArchive::parse(&other),
            Err(CpioError::BadHex { field: "namesize" })
        );
    }

    #[test]
    fn rejects_bad_alignment_padding() {
        let mut bytes = Vec::new();
        push_raw_header(&mut bytes, 1, 0o100644, 1, 0, 3);
        bytes.extend_from_slice(b"ab\0");
        bytes.extend_from_slice(&[0, 0, 0]);
        assert_eq!(bytes.len(), HEADER_SIZE + 6);

        bytes[HEADER_SIZE + 3] = 1;
        assert_eq!(
            CpioArchive::parse(&bytes),
            Err(CpioError::BadAlignment {
                offset: HEADER_SIZE + 3
            })
        );
    }

    #[test]
    fn rejects_invalid_names() {
        let mut zero_size = Vec::new();
        push_raw_header(&mut zero_size, 1, 0o100644, 1, 0, 0);
        assert_eq!(CpioArchive::parse(&zero_size), Err(CpioError::BadName));

        let mut unterminated = Vec::new();
        push_raw_header(&mut unterminated, 1, 0o100644, 1, 0, 3);
        unterminated.extend_from_slice(b"abc");
        assert_eq!(CpioArchive::parse(&unterminated), Err(CpioError::BadName));

        let mut empty = Vec::new();
        push_raw_header(&mut empty, 1, 0o100644, 1, 0, 1);
        empty.push(0);
        assert_eq!(CpioArchive::parse(&empty), Err(CpioError::BadName));

        let mut invalid_utf8 = Vec::new();
        push_raw_header(&mut invalid_utf8, 1, 0o100644, 1, 0, 2);
        invalid_utf8.extend_from_slice(&[0xff, 0]);
        invalid_utf8.extend_from_slice(&[0, 0]);
        assert_eq!(CpioArchive::parse(&invalid_utf8), Err(CpioError::BadName));

        let mut oversized = Vec::new();
        push_raw_header(&mut oversized, 1, 0o100644, 1, 0, 0xffff_ffff);
        assert_eq!(
            CpioArchive::parse(&oversized),
            Err(CpioError::Truncated {
                needed: HEADER_SIZE + 0xffff_ffff,
                found: HEADER_SIZE
            })
        );
    }

    #[test]
    fn rejects_missing_trailer_and_trailing_garbage() {
        let mut no_trailer = Vec::new();
        push_raw_record(&mut no_trailer, "init", 0o100644, b"x");
        assert_eq!(
            CpioArchive::parse(&no_trailer),
            Err(CpioError::MissingTrailer)
        );
        assert_eq!(CpioArchive::parse(&[]), Err(CpioError::MissingTrailer));

        let mut archive = Vec::new();
        push_raw_record(&mut archive, "init", 0o100644, b"x");
        push_raw_trailer(&mut archive);
        let mut padded = archive.clone();
        padded.extend_from_slice(&[0; 12]);
        let parsed = CpioArchive::parse(&padded).expect("zero padding is allowed");
        assert_eq!(parsed.len(), 1);

        let mut garbage = archive.clone();
        garbage.extend_from_slice(b"junk");
        assert_eq!(
            CpioArchive::parse(&garbage),
            Err(CpioError::TrailingGarbage {
                offset: archive.len()
            })
        );

        let mut bad_trailer = Vec::new();
        push_raw_header(&mut bad_trailer, 0, 0, 1, 3, TRAILER_NAMESIZE);
        push_name(&mut bad_trailer, TRAILER_NAME);
        assert_eq!(CpioArchive::parse(&bad_trailer), Err(CpioError::BadTrailer));
    }

    #[test]
    fn builder_rejects_invalid_names() {
        let mut builder = CpioBuilder::new();
        assert_eq!(
            builder.add_file("", DEFAULT_FILE_MODE, b""),
            Err(CpioError::BadName)
        );
        assert_eq!(
            builder.add_file(TRAILER_NAME, DEFAULT_FILE_MODE, b""),
            Err(CpioError::BadName)
        );
        assert_eq!(
            builder.add_file("a\0b", DEFAULT_FILE_MODE, b""),
            Err(CpioError::BadName)
        );
        assert_eq!(builder.add_symlink("", "target"), Err(CpioError::BadName));
    }

    #[test]
    fn parses_header_fields_and_padding() {
        let mut bytes = Vec::new();
        push_raw_header(&mut bytes, 42, 0o100640, 3, 5, 5);
        push_name(&mut bytes, "file");
        bytes.extend_from_slice(b"hello");
        bytes.push(0);
        bytes.push(0);
        bytes.push(0);
        push_raw_trailer(&mut bytes);

        let archive = CpioArchive::parse(&bytes).expect("archive");
        let entry = archive.find("file").expect("entry");
        assert_eq!(entry.ino, 42);
        assert_eq!(entry.mode, 0o100640);
        assert_eq!(entry.uid, 0);
        assert_eq!(entry.gid, 0);
        assert_eq!(entry.nlink, 3);
        assert_eq!(entry.mtime, 0);
        assert_eq!(entry.data, b"hello");
    }
}
