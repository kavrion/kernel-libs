# Interfaces principales

Detalle canónico: [tecnica.md](tecnica.md) (índice) y, para el subcrate, [kma/README.md](../kma/README.md).

| Módulo | API |
|---|---|
| `cpio` | `CpioArchive::{parse, entries, find, len, is_empty}`, `CpioEntry` (`is_file`, `is_dir`, `is_symlink`), `CpioBuilder::{new, add_file, add_dir, add_symlink, finish}`, `CpioError`, constantes `MAGIC`, `HEADER_SIZE`, `S_IF*` y `DEFAULT_*_MODE` |
| `elf` | `Elf64Header::{parse, validate, validate_image, entry, load_segments, program_header, program_headers}`, `SegmentSink`, `ProgramHeader`, `ProgramHeaders`, `ElfError`, constantes `ET_*`, `PT_*`, `PF_*` |
| `pe` | `PeImage::{parse, find_section, section, sections, bytes, image_base, size_of_image, section_alignment, file_alignment, machine, section_count, is_pe32_plus}`, `SectionHeader`, `SectionRange`, `Sections`, `PeError`, `KAVRION_INITRD_SECTION`, constantes `DOS_MAGIC`, `PE_SIGNATURE`, `PE32_MAGIC`, `PE32_PLUS_MAGIC`, `SECTION_HEADER_SIZE`, `MAX_SECTION_NAME` |
| `kma` | subcrate `kma/`: `Module::{parse, meta, signature, symbols, resolve}`, `Elf`, `Limits`, `KmaError`; ver [`kma/README.md`](../kma/README.md) |
| `text` | `utf8_len`, `truncate_at`, `char_width`, `display_width`, `split_whitespace`, `parse_u64`, `escape`, `escape_into` |
| `term` | `Terminal::{new, write_str, put_char, line, row_text, cursor, sgr, scrollback_len, scrollback_line, scrollback_lines}`, `Sgr`, `AnsiColor`, `TermError` |
