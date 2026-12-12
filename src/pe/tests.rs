use super::*;
use alloc::vec;
use alloc::vec::Vec;

const PE_OFFSET: usize = 0x40;
const PE32_OPTIONAL_SIZE: usize = 224;
const PE32_PLUS_OPTIONAL_SIZE: usize = 240;
const HEADERS_SIZE: usize = 0x200;
const FIRST_RVA: usize = 0x1000;
const SECOND_RVA: usize = 0x2000;
const IMAGE_SIZE: usize = 0x3000;
const PAYLOAD: [u8; 8] = *b"KAVRION!";

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_section(
    bytes: &mut [u8],
    offset: usize,
    name: &[u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
) {
    bytes[offset..offset + 8].copy_from_slice(name);
    put_u32(bytes, offset + 8, virtual_size);
    put_u32(bytes, offset + 12, virtual_address);
    put_u32(bytes, offset + 16, raw_size);
    put_u32(bytes, offset + 20, raw_pointer);
    put_u32(bytes, offset + 36, 0x4000_0040);
}

fn build_image(pe32_plus: bool) -> Vec<u8> {
    let optional_size = if pe32_plus {
        PE32_PLUS_OPTIONAL_SIZE
    } else {
        PE32_OPTIONAL_SIZE
    };
    let section_table = PE_OFFSET + 4 + 20 + optional_size;
    let mut bytes = vec![0u8; IMAGE_SIZE];

    put_u16(&mut bytes, 0, DOS_MAGIC);
    put_u32(&mut bytes, 0x3c, PE_OFFSET as u32);
    bytes[PE_OFFSET..PE_OFFSET + 4].copy_from_slice(&PE_SIGNATURE);

    let coff = PE_OFFSET + 4;
    put_u16(&mut bytes, coff, 0x8664);
    put_u16(&mut bytes, coff + 2, 2);
    put_u16(&mut bytes, coff + 16, optional_size as u16);

    let optional = coff + 20;
    if pe32_plus {
        put_u16(&mut bytes, optional, PE32_PLUS_MAGIC);
        put_u64(&mut bytes, optional + 24, 0x1_4000_0000);
    } else {
        put_u16(&mut bytes, optional, PE32_MAGIC);
        put_u32(&mut bytes, optional + 28, 0x0040_0000);
    }
    put_u32(&mut bytes, optional + 32, 0x1000);
    put_u32(&mut bytes, optional + 36, 0x200);
    put_u32(&mut bytes, optional + 56, IMAGE_SIZE as u32);
    put_u32(&mut bytes, optional + 60, HEADERS_SIZE as u32);

    write_section(
        &mut bytes,
        section_table,
        KAVRION_INITRD_SECTION,
        PAYLOAD.len() as u32,
        FIRST_RVA as u32,
        PAYLOAD.len() as u32,
        HEADERS_SIZE as u32,
    );
    write_section(
        &mut bytes,
        section_table + SECTION_HEADER_SIZE,
        b".text\0\0\0",
        0x20,
        SECOND_RVA as u32,
        0x200,
        (HEADERS_SIZE + 0x200) as u32,
    );

    bytes[FIRST_RVA..FIRST_RVA + PAYLOAD.len()].copy_from_slice(&PAYLOAD);
    bytes
}

fn section_table_offset(pe32_plus: bool) -> usize {
    let optional_size = if pe32_plus {
        PE32_PLUS_OPTIONAL_SIZE
    } else {
        PE32_OPTIONAL_SIZE
    };
    PE_OFFSET + 4 + 20 + optional_size
}

#[test]
fn parses_pe32_plus_and_finds_embedded_section() {
    let bytes = build_image(true);
    let image = PeImage::parse(&bytes).expect("image");
    assert!(image.is_pe32_plus());
    assert_eq!(image.machine(), 0x8664);
    assert_eq!(image.image_base(), 0x1_4000_0000);
    assert_eq!(image.size_of_image(), IMAGE_SIZE as u32);
    assert_eq!(image.section_alignment(), 0x1000);
    assert_eq!(image.file_alignment(), 0x200);
    assert_eq!(image.section_count(), 2);

    let range = image
        .find_section(KAVRION_INITRD_SECTION)
        .expect("embedded section");
    assert_eq!(range.rva, FIRST_RVA as u32);
    assert_eq!(range.offset, FIRST_RVA);
    assert_eq!(range.size, PAYLOAD.len());
    assert_eq!(&bytes[range.offset..range.offset + range.size], &PAYLOAD);

    let text = image.find_section(b".text").expect("text section");
    assert_eq!(text.rva, SECOND_RVA as u32);
    assert_eq!(
        image.find_section(b"missing"),
        Err(PeError::SectionNotFound)
    );
}

#[test]
fn parses_pe32_images() {
    let bytes = build_image(false);
    let image = PeImage::parse(&bytes).expect("image");
    assert!(!image.is_pe32_plus());
    assert_eq!(image.image_base(), 0x0040_0000);
    let range = image
        .find_section(KAVRION_INITRD_SECTION)
        .expect("embedded section");
    assert_eq!(range.offset, FIRST_RVA);
}

#[test]
fn section_iteration_and_indices() {
    let bytes = build_image(true);
    let image = PeImage::parse(&bytes).expect("image");
    let names: Vec<_> = image
        .sections()
        .map(|section| section.expect("section").name)
        .collect();
    assert_eq!(names, [*KAVRION_INITRD_SECTION, *b".text\0\0\0"]);
    assert_eq!(
        image.section(2),
        Err(PeError::SectionIndexOutOfRange { index: 2, count: 2 })
    );
}

#[test]
fn falls_back_to_raw_size_when_virtual_size_is_zero() {
    let mut bytes = build_image(true);
    let table = section_table_offset(true);
    put_u32(&mut bytes, table + 8, 0);
    let image = PeImage::parse(&bytes).expect("image");
    let range = image.find_section(KAVRION_INITRD_SECTION).expect("section");
    assert_eq!(range.size, PAYLOAD.len());
}

#[test]
fn zero_padded_names_match() {
    let bytes = build_image(true);
    let image = PeImage::parse(&bytes).expect("image");
    assert!(image.find_section(b".text").is_ok());
    assert_eq!(
        image.find_section(b""),
        Err(PeError::InvalidName { len: 0 })
    );
    assert_eq!(
        image.find_section(b".kavrion.initrd"),
        Err(PeError::InvalidName { len: 15 })
    );
}

#[test]
fn rejects_truncated_dos_header() {
    let mut bytes = [0u8; 16];
    put_u16(&mut bytes, 0, DOS_MAGIC);
    assert_eq!(
        PeImage::parse(&bytes),
        Err(PeError::Truncated {
            offset: 0x3c,
            needed: 0x40,
            found: 16,
        })
    );
}

#[test]
fn rejects_bad_dos_magic() {
    let mut bytes = build_image(true);
    bytes[0] = 0;
    assert_eq!(PeImage::parse(&bytes), Err(PeError::BadDosMagic));
}

#[test]
fn rejects_bad_pe_signature() {
    let mut bytes = build_image(true);
    bytes[PE_OFFSET] = b'X';
    assert_eq!(PeImage::parse(&bytes), Err(PeError::BadPeSignature));
}

#[test]
fn rejects_bad_optional_magic_and_small_header() {
    let mut wrong = build_image(true);
    put_u16(&mut wrong, PE_OFFSET + 4 + 20, 0x999);
    assert_eq!(
        PeImage::parse(&wrong),
        Err(PeError::BadOptionalHeaderMagic(0x999))
    );

    let mut small = build_image(true);
    put_u16(&mut small, PE_OFFSET + 4 + 16, 64);
    assert_eq!(
        PeImage::parse(&small),
        Err(PeError::OptionalHeaderTooSmall {
            size: 64,
            minimum: 112,
        })
    );

    let mut tiny = build_image(true);
    put_u16(&mut tiny, PE_OFFSET + 4 + 16, 1);
    assert_eq!(
        PeImage::parse(&tiny),
        Err(PeError::OptionalHeaderTooSmall {
            size: 1,
            minimum: 2,
        })
    );
}

#[test]
fn rejects_bad_alignment() {
    let mut bytes = build_image(true);
    put_u32(&mut bytes, PE_OFFSET + 4 + 20 + 32, 0x1800);
    assert_eq!(
        PeImage::parse(&bytes),
        Err(PeError::BadSectionAlignment(0x1800))
    );

    let mut file = build_image(true);
    put_u32(&mut file, PE_OFFSET + 4 + 20 + 36, 0);
    assert_eq!(PeImage::parse(&file), Err(PeError::BadFileAlignment(0)));
}

#[test]
fn rejects_truncated_optional_header_and_section_table() {
    let bytes = build_image(true);
    let optional_end = PE_OFFSET + 4 + 20 + PE32_PLUS_OPTIONAL_SIZE;
    let cut = &bytes[..optional_end - 4];
    assert_eq!(
        PeImage::parse(cut),
        Err(PeError::Truncated {
            offset: PE_OFFSET + 4 + 20,
            needed: optional_end,
            found: optional_end - 4,
        })
    );

    let table_end = section_table_offset(true) + 2 * SECTION_HEADER_SIZE;
    let cut = &bytes[..table_end - 1];
    assert_eq!(
        PeImage::parse(cut),
        Err(PeError::SectionTableOutOfBounds {
            needed: table_end,
            found: table_end - 1,
        })
    );
}

#[test]
fn rejects_section_outside_image() {
    let mut beyond_header = build_image(true);
    let table = section_table_offset(true);
    put_u32(&mut beyond_header, table + 12, IMAGE_SIZE as u32 - 4);
    let image = PeImage::parse(&beyond_header).expect("image");
    assert!(matches!(
        image.find_section(KAVRION_INITRD_SECTION),
        Err(PeError::SectionOutOfBounds {
            index: 0,
            end,
            image_len: IMAGE_SIZE,
        }) if end == IMAGE_SIZE as u64 + 4
    ));

    let mut beyond_slice = build_image(true);
    let optional = PE_OFFSET + 4 + 20;
    put_u32(&mut beyond_slice, optional + 56, IMAGE_SIZE as u32 + 0x1000);
    put_u32(&mut beyond_slice, table + 12, IMAGE_SIZE as u32 - 4);
    beyond_slice.truncate(IMAGE_SIZE - 2);
    let image = PeImage::parse(&beyond_slice).expect("image");
    assert!(matches!(
        image.find_section(KAVRION_INITRD_SECTION),
        Err(PeError::SectionOutOfBounds { index: 0, .. })
    ));
}

#[test]
fn rejects_section_past_size_of_image() {
    let mut bytes = build_image(true);
    let optional = PE_OFFSET + 4 + 20;
    put_u32(&mut bytes, optional + 56, FIRST_RVA as u32);
    let image = PeImage::parse(&bytes).expect("image");
    assert!(matches!(
        image.find_section(KAVRION_INITRD_SECTION),
        Err(PeError::SectionOutOfBounds { index: 0, .. })
    ));
}

#[test]
fn rejects_huge_lfanew_without_panicking() {
    let mut bytes = build_image(true);
    put_u32(&mut bytes, 0x3c, u32::MAX);
    assert!(matches!(
        PeImage::parse(&bytes),
        Err(PeError::Overflow) | Err(PeError::Truncated { .. })
    ));
}

#[test]
fn header_struct_is_not_layout_dependent() {
    let bytes = build_image(true);
    let image = PeImage::parse(&bytes).expect("image");
    let section = image.section(0).expect("section");
    assert_eq!(section.name, *KAVRION_INITRD_SECTION);
    assert_eq!(section.characteristics, 0x4000_0040);
    assert!(section.name_matches(b".kavrion"));
    assert!(!section.name_matches(b".kavrio"));
    assert!(!section.name_matches(b".kavrion."));
}
