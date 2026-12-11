# kernel-libs

Bibliotecas puras de kernel: cpio, ELF (parseo, validación y carga), texto y
modelo de terminal. Sin dependencias externas, sin `unsafe` y utilizables tanto
en el kernel como en tests de host.

Documentación: [`docs/README.md`](docs/README.md) (índice y estado),
[`docs/tecnica.md`](docs/tecnica.md) (diseño y cobertura) y
[`docs/estructura.md`](docs/estructura.md) (árbol y límites del repo).

## Propósito

Proporcionar la lógica compartida que no necesita privilegios ni hardware:

- **Cpio newc**: parseo y construcción de imágenes initramfs (`070701`), con
  validación estricta de cabeceras, nombres, alineación y trailer.
- **ELF64**: parseo, validación y carga de segmentos para el camino de
  `execve` (la documentación interna del proyecto (ABI)). La carga copia cada
  `PT_LOAD` y pone a cero el resto `.bss` mediante un `SegmentSink` que el
  cargador implementa.
- **Texto**: utilidades UTF-8 (ancho de pantalla, truncado seguro, separación
  por espacios, `parse_u64` y escape de cadenas).
- **Terminal**: modelo de pantalla con cursor, wrapping, scroll y scrollback
  acotado, más un parser SGR básico para atributos ANSI.

## Capa

Biblioteca de apoyo, por encima de `kernel-abi` conceptualmente pero sin depender
de ella. No toca hardware, no hace syscalls y no contiene estado global.

## Interfaces principales

| Módulo | API |
|---|---|
| `cpio` | `CpioArchive::{parse, entries, find, len, is_empty}`, `CpioEntry` (`is_file`, `is_dir`, `is_symlink`), `CpioBuilder::{new, add_file, add_dir, add_symlink, finish}`, `CpioError`, constantes `MAGIC`, `HEADER_SIZE`, `S_IF*` y `DEFAULT_*_MODE` |
| `elf` | `Elf64Header::{parse, validate, validate_image, entry, load_segments, program_header, program_headers}`, `SegmentSink`, `ProgramHeader`, `ProgramHeaders`, `ElfError`, constantes `ET_*`, `PT_*`, `PF_*` |
| `text` | `utf8_len`, `truncate_at`, `char_width`, `display_width`, `split_whitespace`, `parse_u64`, `escape`, `escape_into` |
| `term` | `Terminal::{new, write_str, put_char, line, row_text, cursor, sgr, scrollback_len, scrollback_line, scrollback_lines}`, `Sgr`, `AnsiColor`, `TermError` |

## Dependencias

- Rust `no_std` + `alloc` (entradas cpio, grid y scrollback).
- Ningún crate externo.
- Tests con `std` gracias a `#![cfg_attr(not(test), no_std)]`.

## Estado

Implementado y probado en host con 46 tests (14 cpio, 16 ELF, 9 terminal,
7 texto):

- Cpio newc: parseo de cabeceras `070701`, nombres NUL y UTF-8, alineación a
  4 bytes, trailer obligatorio y rechazo de truncados, hex inválido, padding
  distinto de cero y cola no nula. Constructor incremental con inodos
  automáticos, ficheros, directorios y symlinks.
- Cabeceras ELF64 sintéticas: parseo, validación de máquina/tipo/tamaños,
  segmentos `PT_LOAD`, rangos de fichero, alineación y entrada mapeada.
- Carga ELF64 con `SegmentSink`: dos `PT_LOAD`, copia de `p_filesz`, puesta a
  cero del `.bss`, retorno de `e_entry`, `ET_EXEC` y `ET_DYN`, y rechazo de
  offsets fuera de rango o con desbordamiento antes de escribir.
- Helpers de texto con casos UTF-8 y de números con prefijos y overflow.
- Terminal con wrapping diferido, salto de línea, scroll, anillo de scrollback
  acotado y SGR básico (negrita, atenuado, inverso, 16 colores).

Limitaciones conocidas: cpio solo soporta newc `070701` (no CRC `070702`), los
nombres deben ser UTF-8 y los tamaños son de 32 bits (límite del formato). En
terminal, un `char` por celda (los caracteres anchos ocupan una celda), sin
secuencias de cursor (`CUP`, `ED`, `EL`) y sin colores de 256.

## Cómo probar

```sh
cargo test -p kernel-libs --offline
cargo clippy -p kernel-libs --all-targets --offline -- -D warnings
```

## Próximos pasos

- Integrar `CpioArchive` en el cargador de initramfs de `kernel`.
- Reconstruir hardlinks por `(dev, ino)` y añadir helpers para nodos de
  dispositivo (`devmajor`/`devminor`/`rdev*`).
- Cursor addressing y borrado de pantalla/línea (`ESC [ ... H/J/K`).
- Colores indexados (256) y secuencias `38;5;n` / `38;2;r;g;b`.
- Validación de `PT_INTERP`/`PT_TLS` y de `e_entry` para `ET_DYN`.
- Integrar `load_segments` con el mapeo de páginas del cargador de `kernel`.

## License

Doble licencia: GPL-3.0-or-later o comercial Kavrion - X - Xscriptor. Copyright (C) 2026 Kavrion - X - Xscriptor <x@xscriptor.com>. See `LICENSE`, `LICENSE-GPL-3.0` and `COMMERCIAL.md`.

## Workspace

This repository is part of the Kavrion kernel workspace. The crate has no
cross-repo dependencies; check out the full workspace to run `cargo test` from
the workspace root.
