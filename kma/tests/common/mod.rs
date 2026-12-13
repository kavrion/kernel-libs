// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use core::mem::offset_of;

use kma::{KMA_META_HEADER_LEN, KMA_META_MAGIC, KmaDepEntry, KmaMetaHeader, KmaParamEntry};

pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
pub const SHT_NOBITS: u32 = 8;

pub const SHF_WRITE: u64 = 0x1;
pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;
pub const SHF_INFO_LINK: u64 = 0x40;
pub const SHF_TLS: u64 = 0x400;

const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;

#[derive(Clone)]
pub struct MetaSpec {
    pub name: String,
    pub version: String,
    pub license: String,
    pub author: String,
    pub description: String,
    pub dependencies: Vec<(String, String)>,
    pub parameters: Vec<(String, u16, u32)>,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub flags: u32,
    pub build_id: [u8; 32],
    pub vermagic: u32,
    pub meta_version: u16,
}

impl Default for MetaSpec {
    fn default() -> Self {
        Self {
            name: String::from("demo"),
            version: String::from("0.1.0"),
            license: String::from("GPL-3.0-or-later"),
            author: String::from("Kavrion"),
            description: String::from("KMA test module"),
            dependencies: Vec::new(),
            parameters: Vec::new(),
            abi_major: 1,
            abi_minor: 0,
            flags: 0,
            build_id: [0x42; 32],
            vermagic: 0x1234_5678,
            meta_version: 1,
        }
    }
}

impl MetaSpec {
    pub fn build(&self) -> Vec<u8> {
        let mut out = vec![0u8; KMA_META_HEADER_LEN];
        let dep_base = out.len();
        out.resize(dep_base + self.dependencies.len() * 12, 0);
        let param_base = out.len();
        out.resize(param_base + self.parameters.len() * 12, 0);

        for (index, (name, range)) in self.dependencies.iter().enumerate() {
            let (name_off, name_len) = push_string(&mut out, name);
            let (range_off, range_len) = push_string(&mut out, range);
            let base = dep_base + index * 12;
            put_u32(&mut out, base + offset_of!(KmaDepEntry, name_off), name_off);
            put_u32(
                &mut out,
                base + offset_of!(KmaDepEntry, range_off),
                range_off,
            );
            put_u16(&mut out, base + offset_of!(KmaDepEntry, name_len), name_len);
            put_u16(
                &mut out,
                base + offset_of!(KmaDepEntry, range_len),
                range_len,
            );
        }

        for (index, (name, kind, flags)) in self.parameters.iter().enumerate() {
            let (name_off, name_len) = push_string(&mut out, name);
            let base = param_base + index * 12;
            put_u32(
                &mut out,
                base + offset_of!(KmaParamEntry, name_off),
                name_off,
            );
            put_u32(&mut out, base + offset_of!(KmaParamEntry, flags), *flags);
            put_u16(
                &mut out,
                base + offset_of!(KmaParamEntry, name_len),
                name_len,
            );
            put_u16(&mut out, base + offset_of!(KmaParamEntry, kind), *kind);
        }

        let (name_off, name_len) = push_string(&mut out, &self.name);
        let (version_off, version_len) = push_string(&mut out, &self.version);
        let (license_off, license_len) = push_string(&mut out, &self.license);
        let (author_off, author_len) = push_optional_string(&mut out, &self.author);
        let (desc_off, desc_len) = push_optional_string(&mut out, &self.description);

        out[..8].copy_from_slice(&KMA_META_MAGIC);
        put_u16(
            &mut out,
            offset_of!(KmaMetaHeader, meta_version),
            self.meta_version,
        );
        put_u16(
            &mut out,
            offset_of!(KmaMetaHeader, header_len),
            KMA_META_HEADER_LEN as u16,
        );
        put_u16(
            &mut out,
            offset_of!(KmaMetaHeader, abi_major),
            self.abi_major,
        );
        put_u16(
            &mut out,
            offset_of!(KmaMetaHeader, abi_minor),
            self.abi_minor,
        );
        put_u32(&mut out, offset_of!(KmaMetaHeader, flags), self.flags);
        put_u32(&mut out, offset_of!(KmaMetaHeader, name_off), name_off);
        put_u32(
            &mut out,
            offset_of!(KmaMetaHeader, version_off),
            version_off,
        );
        put_u32(
            &mut out,
            offset_of!(KmaMetaHeader, license_off),
            license_off,
        );
        put_u32(&mut out, offset_of!(KmaMetaHeader, author_off), author_off);
        put_u32(&mut out, offset_of!(KmaMetaHeader, desc_off), desc_off);
        put_u32(
            &mut out,
            offset_of!(KmaMetaHeader, depends_off),
            if self.dependencies.is_empty() {
                0
            } else {
                dep_base as u32
            },
        );
        put_u32(
            &mut out,
            offset_of!(KmaMetaHeader, params_off),
            if self.parameters.is_empty() {
                0
            } else {
                param_base as u32
            },
        );
        put_u16(&mut out, offset_of!(KmaMetaHeader, name_len), name_len);
        put_u16(
            &mut out,
            offset_of!(KmaMetaHeader, version_len),
            version_len,
        );
        put_u16(
            &mut out,
            offset_of!(KmaMetaHeader, license_len),
            license_len,
        );
        put_u16(&mut out, offset_of!(KmaMetaHeader, author_len), author_len);
        put_u16(&mut out, offset_of!(KmaMetaHeader, desc_len), desc_len);
        put_u16(
            &mut out,
            offset_of!(KmaMetaHeader, depends_len),
            self.dependencies.len() as u16,
        );
        put_u16(
            &mut out,
            offset_of!(KmaMetaHeader, params_len),
            self.parameters.len() as u16,
        );
        out[offset_of!(KmaMetaHeader, build_id)..offset_of!(KmaMetaHeader, build_id) + 32]
            .copy_from_slice(&self.build_id);
        put_u32(&mut out, offset_of!(KmaMetaHeader, vermagic), self.vermagic);
        out
    }
}

fn push_string(out: &mut Vec<u8>, value: &str) -> (u32, u16) {
    let offset = out.len() as u32;
    out.extend_from_slice(value.as_bytes());
    (offset, value.len() as u16)
}

fn push_optional_string(out: &mut Vec<u8>, value: &str) -> (u32, u16) {
    if value.is_empty() {
        (0, 0)
    } else {
        push_string(out, value)
    }
}

#[derive(Clone, Copy)]
pub struct RelocSpec {
    pub offset: u64,
    pub kind: u32,
    pub symbol: u32,
    pub addend: i64,
}

impl Default for RelocSpec {
    fn default() -> Self {
        Self {
            offset: 1,
            kind: 2,
            symbol: 2,
            addend: -4,
        }
    }
}

pub struct FixtureOptions {
    pub meta: MetaSpec,
    pub signed: bool,
    pub text_flags: u64,
    pub text: Vec<u8>,
    pub relocations: Vec<RelocSpec>,
    pub import_name: String,
    pub import_kind: u8,
}

impl Default for FixtureOptions {
    fn default() -> Self {
        Self {
            meta: MetaSpec::default(),
            signed: true,
            text_flags: SHF_ALLOC | SHF_EXECINSTR,
            text: vec![0xE8, 0, 0, 0, 0, 0x90, 0x90, 0xC3],
            relocations: Vec::new(),
            import_name: String::from("kma_import"),
            import_kind: STT_NOTYPE,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Indices {
    pub meta: usize,
    pub signature: Option<usize>,
    pub text: usize,
    pub rodata: usize,
    pub data: usize,
    pub bss: usize,
    pub strtab: usize,
    pub symtab: usize,
    pub rela_text: Option<usize>,
    pub shstrtab: usize,
}

pub struct Fixture {
    pub bytes: Vec<u8>,
    pub indices: Indices,
    pub shoff: usize,
    pub section_count: usize,
    pub meta_offset: usize,
    pub text_offset: usize,
    pub signature_offset: Option<usize>,
    pub rela_text_offset: Option<usize>,
}

impl Fixture {
    pub fn valid() -> Self {
        build(&FixtureOptions::default())
    }

    pub fn with_relocation(relocation: RelocSpec) -> Self {
        build(&FixtureOptions {
            relocations: vec![relocation],
            ..FixtureOptions::default()
        })
    }

    pub fn section_header_offset(&self, index: usize) -> usize {
        self.shoff + index * 64
    }

    pub fn set_section_flags(&mut self, index: usize, flags: u64) {
        let offset = self.section_header_offset(index) + 8;
        put_u64(&mut self.bytes, offset, flags);
    }

    pub fn set_section_type(&mut self, index: usize, sh_type: u32) {
        let offset = self.section_header_offset(index) + 4;
        put_u32(&mut self.bytes, offset, sh_type);
    }

    pub fn set_section_size(&mut self, index: usize, size: u64) {
        let offset = self.section_header_offset(index) + 32;
        put_u64(&mut self.bytes, offset, size);
    }

    pub fn set_section_addralign(&mut self, index: usize, align: u64) {
        let offset = self.section_header_offset(index) + 48;
        put_u64(&mut self.bytes, offset, align);
    }

    pub fn read_u32(&self, offset: usize) -> u32 {
        u32::from_le_bytes(self.bytes[offset..offset + 4].try_into().unwrap())
    }
}

struct BuildSection {
    name: &'static str,
    sh_type: u32,
    flags: u64,
    data: Vec<u8>,
    size: u64,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
}

pub fn build(options: &FixtureOptions) -> Fixture {
    let mut sections = vec![BuildSection {
        name: "",
        sh_type: 0,
        flags: 0,
        data: Vec::new(),
        size: 0,
        link: 0,
        info: 0,
        addralign: 0,
        entsize: 0,
    }];

    let meta = options.meta.build();
    let meta_index = sections.len();
    sections.push(plain(".kma.meta", SHT_PROGBITS, SHF_ALLOC, meta, 8));

    let signature_index = if options.signed {
        let index = sections.len();
        let mut payload = vec![0x5Au8; 80];
        payload[64..].fill(0xA5);
        sections.push(plain(".kma.signature", SHT_PROGBITS, 0, payload, 8));
        Some(index)
    } else {
        None
    };

    let text_index = sections.len();
    sections.push(plain(
        ".text",
        SHT_PROGBITS,
        options.text_flags,
        options.text.clone(),
        16,
    ));

    let rodata_index = sections.len();
    sections.push(plain(
        ".rodata",
        SHT_PROGBITS,
        SHF_ALLOC,
        b"KMA\0".to_vec(),
        8,
    ));

    let data_index = sections.len();
    sections.push(plain(
        ".data",
        SHT_PROGBITS,
        SHF_ALLOC | SHF_WRITE,
        vec![0u8; 24],
        8,
    ));

    let bss_index = sections.len();
    sections.push(BuildSection {
        name: ".bss",
        sh_type: SHT_NOBITS,
        flags: SHF_ALLOC | SHF_WRITE,
        data: Vec::new(),
        size: 16,
        link: 0,
        info: 0,
        addralign: 8,
        entsize: 0,
    });

    let mut strtab = vec![0u8];
    let kma_module_name = string_offset(&mut strtab, "kma_module");
    let kma_import_name = string_offset(&mut strtab, &options.import_name);
    let kma_entry_name = string_offset(&mut strtab, "kma_entry");
    let strtab_index = sections.len();
    sections.push(plain(".strtab", SHT_STRTAB, 0, strtab, 1));

    let mut symtab = Vec::new();
    push_symbol(&mut symtab, 0, STB_LOCAL, STT_NOTYPE, 0, 0, 0);
    push_symbol(
        &mut symtab,
        kma_module_name,
        STB_GLOBAL,
        STT_OBJECT,
        data_index as u16,
        0,
        24,
    );
    push_symbol(
        &mut symtab,
        kma_import_name,
        STB_GLOBAL,
        options.import_kind,
        0,
        0,
        0,
    );
    push_symbol(
        &mut symtab,
        kma_entry_name,
        STB_GLOBAL,
        STT_FUNC,
        text_index as u16,
        0,
        options.text.len() as u64,
    );
    let symtab_index = sections.len();
    sections.push(BuildSection {
        name: ".symtab",
        sh_type: SHT_SYMTAB,
        flags: 0,
        data: symtab,
        size: 0,
        link: strtab_index as u32,
        info: 1,
        addralign: 8,
        entsize: 24,
    });

    let rela_index = if options.relocations.is_empty() {
        None
    } else {
        let mut rela = Vec::new();
        for relocation in &options.relocations {
            rela.extend_from_slice(&relocation.offset.to_le_bytes());
            let info = (u64::from(relocation.symbol) << 32) | u64::from(relocation.kind);
            rela.extend_from_slice(&info.to_le_bytes());
            rela.extend_from_slice(&relocation.addend.to_le_bytes());
        }
        let index = sections.len();
        sections.push(BuildSection {
            name: ".rela.text",
            sh_type: SHT_RELA,
            flags: SHF_INFO_LINK,
            data: rela,
            size: 0,
            link: symtab_index as u32,
            info: text_index as u32,
            addralign: 8,
            entsize: 24,
        });
        Some(index)
    };

    let shstrtab_index = sections.len();
    sections.push(BuildSection {
        name: ".shstrtab",
        sh_type: SHT_STRTAB,
        flags: 0,
        data: Vec::new(),
        size: 0,
        link: 0,
        info: 0,
        addralign: 1,
        entsize: 0,
    });

    let mut shstrtab = vec![0u8];
    let mut name_offsets = Vec::with_capacity(sections.len());
    name_offsets.push(0);
    for section in sections.iter().skip(1) {
        name_offsets.push(string_offset(&mut shstrtab, section.name));
    }
    sections[shstrtab_index].data = shstrtab;

    let mut cursor = 64usize;
    let mut data_offsets = Vec::with_capacity(sections.len());
    for section in &sections {
        let align = usize::try_from(section.addralign.max(1)).unwrap();
        cursor = align_up(cursor, align);
        data_offsets.push(cursor);
        if section.sh_type != SHT_NOBITS {
            cursor += section.data.len();
        }
    }
    let shoff = align_up(cursor, 8);
    let file_len = shoff + sections.len() * 64;
    let mut bytes = vec![0u8; file_len];

    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 1);
    put_u16(&mut bytes, 18, 62);
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 24, 0);
    put_u64(&mut bytes, 32, 0);
    put_u64(&mut bytes, 40, shoff as u64);
    put_u32(&mut bytes, 48, 0);
    put_u16(&mut bytes, 52, 64);
    put_u16(&mut bytes, 54, 0);
    put_u16(&mut bytes, 56, 0);
    put_u16(&mut bytes, 58, 64);
    put_u16(&mut bytes, 60, sections.len() as u16);
    put_u16(&mut bytes, 62, shstrtab_index as u16);

    for (index, section) in sections.iter().enumerate() {
        if section.sh_type != SHT_NOBITS && index != 0 {
            bytes[data_offsets[index]..data_offsets[index] + section.data.len()]
                .copy_from_slice(&section.data);
        }
        let header = shoff + index * 64;
        put_u32(&mut bytes, header, name_offsets[index]);
        put_u32(&mut bytes, header + 4, section.sh_type);
        put_u64(&mut bytes, header + 8, section.flags);
        put_u64(&mut bytes, header + 16, 0);
        let offset = if index == 0 { 0 } else { data_offsets[index] };
        put_u64(&mut bytes, header + 24, offset as u64);
        let size = if section.sh_type == SHT_NOBITS {
            section.size
        } else {
            section.data.len() as u64
        };
        put_u64(&mut bytes, header + 32, size);
        put_u32(&mut bytes, header + 40, section.link);
        put_u32(&mut bytes, header + 44, section.info);
        put_u64(&mut bytes, header + 48, section.addralign);
        put_u64(&mut bytes, header + 56, section.entsize);
    }

    Fixture {
        bytes,
        indices: Indices {
            meta: meta_index,
            signature: signature_index,
            text: text_index,
            rodata: rodata_index,
            data: data_index,
            bss: bss_index,
            strtab: strtab_index,
            symtab: symtab_index,
            rela_text: rela_index,
            shstrtab: shstrtab_index,
        },
        shoff,
        section_count: sections.len(),
        meta_offset: data_offsets[meta_index],
        text_offset: data_offsets[text_index],
        signature_offset: signature_index.map(|index| data_offsets[index]),
        rela_text_offset: rela_index.map(|index| data_offsets[index]),
    }
}

fn plain(
    name: &'static str,
    sh_type: u32,
    flags: u64,
    data: Vec<u8>,
    addralign: u64,
) -> BuildSection {
    BuildSection {
        name,
        sh_type,
        flags,
        data,
        size: 0,
        link: 0,
        info: 0,
        addralign,
        entsize: 0,
    }
}

fn push_symbol(
    out: &mut Vec<u8>,
    name: u32,
    binding: u8,
    kind: u8,
    shndx: u16,
    value: u64,
    size: u64,
) {
    out.extend_from_slice(&name.to_le_bytes());
    out.push((binding << 4) | (kind & 0x0f));
    out.push(0);
    out.extend_from_slice(&shndx.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
}

fn string_offset(out: &mut Vec<u8>, value: &str) -> u32 {
    let offset = out.len() as u32;
    out.extend_from_slice(value.as_bytes());
    out.push(0);
    offset
}

fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

pub fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

pub fn section_header_flags(bytes: &[u8], shoff: usize, index: usize) -> u64 {
    let offset = shoff + index * 64 + 8;
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}
