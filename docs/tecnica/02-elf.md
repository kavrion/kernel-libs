# 2. Módulo `elf`

## 2.1 Formatos soportados

- ELF64, little-endian, `e_ident` válido (`\x7fELF`, clase 64, datos LSB,
  versión 1).
- Tipos `ET_EXEC` y `ET_DYN`.
- Máquina `EM_X86_64` (62).
- Segmentos `PT_LOAD`; se exponen además `PT_INTERP`, `PT_TLS` y
  `PT_GNU_STACK` para consumidores.

## 2.2 Parseo

`Elf64Header::parse` lee campo a campo desde `&[u8]`; no hace casts ni asume
alineación. Los offsets se comprueban con `checked_add` y los rangos con
`get`, de modo que una entrada truncada devuelve `ElfError::Truncated` en vez
de provocar un pánico. Los structs `#[repr(C)]` (`Elf64Header`,
`ProgramHeader`) existen para interoperar y sus tamaños (64 y 56 bytes) se
verifican en tests.

`ProgramHeader::parse_at` y el iterador `ProgramHeaders` siguen la misma
política. `ProgramHeader` expone `is_load`, `is_executable`, `is_writable`,
`is_readable`, `file_end` y `memory_end`.

## 2.3 Validación

`Elf64Header::validate` comprueba:

- máquina `EM_X86_64`;
- tipo `ET_EXEC`/`ET_DYN`;
- `e_ehsize == 64`, `e_phentsize == 56`, `e_phnum > 0`;
- que el tamaño de la tabla de segmentos no desborde 64 bits.

`Elf64Header::validate_image` añade:

- que la tabla de program headers quepa en el fichero;
- que cada `PT_LOAD` tenga `p_filesz <= p_memsz` y su rango de fichero quepa;
- que `p_align` sea 0, 1 o potencia de dos y respete
  `p_vaddr ≡ p_offset (mod p_align)`;
- que exista al menos un `PT_LOAD`;
- que `e_entry` caiga dentro de algún `PT_LOAD`.

## 2.4 Carga de segmentos

`Elf64Header::load_segments(bytes, sink)` implementa el contrato del cargador:

- llama primero a `validate_image`, de modo que cabecera, tabla, rangos de
  fichero, alineación y entrada se comprueban antes de tocar el destino;
- recorre los `PT_LOAD` en orden y, por cada uno, entrega a
  `sink.write(p_vaddr, ...)` los `p_filesz` bytes del fichero;
- después pide `sink.zero(p_vaddr + p_filesz, p_memsz - p_filesz)` para el
  `.bss` (se omite si la longitud es cero);
- rechaza desbordamientos de `p_offset + p_filesz`, `p_vaddr + p_memsz` y de
  las conversiones a `usize`, así como rangos fuera de `bytes`
  (`SegmentOutOfBounds`, `Overflow`);
- devuelve `e_entry`, también accesible con `Elf64Header::entry`.

Una pasada de preflight sobre todos los `PT_LOAD` comprueba esos
desbordamientos antes de la primera escritura: una imagen malformada deja el
sink intacto. Un error devuelto por el sink detiene la carga, pero las
escrituras anteriores no se deshacen (la carga no es transaccional).

`SegmentSink` declara `write(&mut self, vaddr, data)` y
`zero(&mut self, vaddr, len)`, ambos devolviendo `Result<(), ElfError>`. La
función es genérica (`S: SegmentSink + ?Sized`), por lo que admite sinks
concretos y `&mut dyn SegmentSink`. En imágenes `ET_DYN`, `p_vaddr` y `e_entry`
son direcciones relativas a la base de carga; aplicar esa base queda en manos
del sink.

## 2.5 Errores

`ElfError` es `Copy` y `PartialEq`; cada variante identifica el fallo
(`BadMagic`, `WrongMachine`, `UnsupportedType`, `BadProgramHeaderSize`,
`SegmentOutOfBounds`, `EntryNotMapped`, etc.). El llamador decide si aborta
`execve` o registra el motivo.

Volver al índice: [`tecnica.md`](../tecnica.md).
