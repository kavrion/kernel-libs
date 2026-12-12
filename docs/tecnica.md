# kernel-libs — documentación técnica

**Versión:** 0.3 · **Estado:** implementado en host, 61 tests

Documentación relacionada: [`README.md`](../README.md) (API y estado),
[`estructura.md`](estructura.md) (árbol y límites) y
[`README.md` de docs](README.md) (índice).

## 1. Alcance

`kernel-libs` agrupa lógica pura que el resto de kernel necesita pero que no puede
vivir en `kernel-abi` (contrato) ni en `kernel-core` (privilegios). El crate es
`#![no_std]` fuera de tests, usa `alloc` para las estructuras dinámicas y no
contiene `unsafe`.

## 2. Módulo `elf`

### 2.1 Formatos soportados

- ELF64, little-endian, `e_ident` válido (`\x7fELF`, clase 64, datos LSB,
  versión 1).
- Tipos `ET_EXEC` y `ET_DYN`.
- Máquina `EM_X86_64` (62).
- Segmentos `PT_LOAD`; se exponen además `PT_INTERP`, `PT_TLS` y
  `PT_GNU_STACK` para consumidores.

### 2.2 Parseo

`Elf64Header::parse` lee campo a campo desde `&[u8]`; no hace casts ni asume
alineación. Los offsets se comprueban con `checked_add` y los rangos con
`get`, de modo que una entrada truncada devuelve `ElfError::Truncated` en vez
de provocar un pánico. Los structs `#[repr(C)]` (`Elf64Header`,
`ProgramHeader`) existen para interoperar y sus tamaños (64 y 56 bytes) se
verifican en tests.

`ProgramHeader::parse_at` y el iterador `ProgramHeaders` siguen la misma
política. `ProgramHeader` expone `is_load`, `is_executable`, `is_writable`,
`is_readable`, `file_end` y `memory_end`.

### 2.3 Validación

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

### 2.4 Carga de segmentos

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

### 2.5 Errores

`ElfError` es `Copy` y `PartialEq`; cada variante identifica el fallo
(`BadMagic`, `WrongMachine`, `UnsupportedType`, `BadProgramHeaderSize`,
`SegmentOutOfBounds`, `EntryNotMapped`, etc.). El llamador decide si aborta
`execve` o registra el motivo.

## 3. Módulo `text`

- `utf8_len(first)` valida la longitud de la secuencia UTF-8 a partir del
  primer byte (útil en parsers de bytes).
- `truncate_at(input, max)` recorta sin partir un codepoint.
- `char_width` / `display_width` aproximan el ancho de terminal: 0 para
  control y combinantes, 2 para rangos CJK/emoji/fullwidth, 1 para el resto.
- `split_whitespace` devuelve un iterador con nombre (`Whitespace`) y usa la
  definición Unicode de espacio de Rust.
- `parse_u64` acepta decimal, `0x`, `0o`, `0b`, separadores `_`, ignora
  espacios exteriores y rechaza signos, cadenas vacías y overflow.
- `escape` / `escape_into` producen una forma imprimible: `\n`, `\r`, `\t`,
  `\\`, comillas y `\u{XXXX}` para controles.

## 4. Módulo `cpio`

### 4.1 Formato soportado

Se implementa newc (SVR4, magia ASCII `070701`), el formato que usa el
initramfs de Linux. Cada registro consta de:

- una cabecera de 110 bytes: 6 de magia y 13 campos de 8 dígitos hexadecimales
  en mayúsculas o minúsculas (`ino`, `mode`, `uid`, `gid`, `nlink`, `mtime`,
  `filesize`, `devmajor`, `devminor`, `rdevmajor`, `rdevminor`, `namesize`,
  `check`);
- el nombre seguido de un NUL;
- padding de ceros hasta el siguiente múltiplo de 4;
- `filesize` bytes de datos y su padding a 4;
- un registro final `TRAILER!!!` con `filesize = 0`.

Los tamaños son de 32 bits, como impone el formato. No se soporta la variante
con CRC (`070702`).

### 4.2 Parseo y validación

`CpioArchive::parse` recorre la imagen de forma secuencial y construye una
lista de `CpioEntry`. Los nombres y los datos se prestan del slice de entrada
(no se copian); solo la lista de entradas usa `alloc`.

Se comprueba:

- que cada cabecera empiece en un offset múltiplo de 4;
- que existan los 110 bytes de cabecera y que la magia sea `070701`;
- que los 13 campos sean exactamente 8 dígitos hexadecimales;
- que `namesize >= 1`, quepa en la imagen, termine en NUL, no tenga NUL
  interiores, no esté vacío y sea UTF-8 válido;
- que `filesize` quepa en la imagen, con sumas y redondeos mediante
  `checked_add` (si desbordan, `Overflow`);
- que los bytes de padding entre nombre/datos y entre registros sean cero
  (`BadAlignment` en caso contrario);
- que exista `TRAILER!!!` con `filesize = 0`; después del trailer se admiten
  ceros (padding de bloque) pero cualquier otro byte produce
  `TrailingGarbage`.

Una imagen vacía o sin trailer devuelve `MissingTrailer`. `CpioError` es
`Copy` y `PartialEq`, de modo que el cargador puede comparar y registrar el
motivo sin asignar.

### 4.3 API de consulta

`CpioEntry<'a>` expone `name: &'a str`, `ino`, `mode`, `uid`, `gid`, `nlink`,
`mtime` y `data: &'a [u8]`, además de `is_file`, `is_dir` e `is_symlink`
(comparan `mode & S_IFMT`).

`CpioArchive` ofrece:

- `entries()`: iterador `core::slice::Iter` en orden de archivo;
- `find(name)`: primera entrada con ese nombre (los duplicados se conservan);
- `len()` / `is_empty()`: número de entradas, sin contar el trailer;
- `IntoIterator for &CpioArchive`, para recorrerlo con `for entry in &archive`.

### 4.4 Constructor

`CpioBuilder` escribe los registros de forma incremental en un `Vec<u8>` y
asigna inodos desde 1. `add_file(name, mode, data)` recibe el `mode` completo
(tipo y permisos), `add_dir(name)` usa `S_IFDIR | 0755` con `nlink = 2`, y
`add_symlink(name, target)` usa `S_IFLNK | 0777` y guarda el destino como
payload. `finish()` consume el constructor, añade el trailer (`namesize = 11`)
y devuelve la imagen.

Se rechazan nombres vacíos, con NUL interior o iguales a `TRAILER!!!`
(`BadName`). Los tamaños se convierten a `u32` con `try_from`; si no caben se
devuelve `Overflow`. `uid`, `gid`, `mtime` y los campos de dispositivo se
escriben a cero.

### 4.5 Errores

| Variante | Causa |
|---|---|
| `Truncated { needed, found }` | La imagen termina antes del final de cabecera, nombre, datos o padding. |
| `BadMagic` | La cabecera no empieza por `070701`. |
| `BadHex { field }` | Un campo no son 8 dígitos hexadecimales. |
| `BadAlignment { offset }` | Offset no alineado o padding distinto de cero. |
| `BadName` | Nombre vacío, sin NUL final, con NUL interior o UTF-8 inválido. |
| `MissingTrailer` | La imagen termina sin `TRAILER!!!`. |
| `BadTrailer` | El trailer lleva payload. |
| `TrailingGarbage { offset }` | Hay bytes no nulos después del trailer. |
| `Overflow` | Desbordamiento en un tamaño u offset. |

## 5. Módulo `term`

### 5.1 Modelo

`Terminal` guarda una rejilla `Vec<Vec<char>>` de `rows x cols`, el cursor, un
flag `wrap_pending`, los atributos SGR y un `VecDeque<Vec<char>>` de
scrollback acotado. `Terminal::new` valida geometría y limita `rows * cols` a
`MAX_CELLS` (1 048 576 celdas) para evitar asignaciones absurdas.

### 5.2 Comportamiento

- **Wrapping diferido:** al escribir en la última columna el cursor se queda
  allí con `wrap_pending = true`; el siguiente carácter provoca el salto.
- **`\n`:** lleva el cursor al inicio de la línea siguiente; si ya está en la
  última fila, hace scroll.
- **`\r`:** columna 0.
- **`\x08`:** retroceso con saturación.
- **`\t`:** rellena espacios hasta el siguiente múltiplo de 8.
- **Scroll:** la fila superior pasa al scrollback (si el límite es > 0) y se
  descarta la más antigua cuando el anillo está lleno. El cursor queda en la
  última fila.
- **SGR:** el parser reconoce `ESC [ ... m` con parámetros separados por `;`
  o `:`; soporta reset, negrita, atenuado, inverso, colores básicos y brillantes
  (30–37, 39, 40–47, 49, 90–97, 100–107). Las secuencias extendidas `38`/`48`
  se consumen y se ignoran. Cualquier secuencia CSI desconocida se descarta sin
  imprimir caracteres.

### 5.3 API

`write_str`, `put_char`, `line`, `row_text`, `cursor`, `wrap_pending`, `sgr`,
`scrollback_len`, `scrollback_line` y `scrollback_lines`. `row_text` incluye
los espacios finales; los tests comparan la rejilla completa.

## 6. Módulo `pe` y contrato KBI

### 6.1 Formato y uso

`pe` lee una imagen PE/COFF **ya cargada en memoria**, como el rango que el
stub UEFI obtiene de `LoadedImage`. A diferencia de un lector de fichero, no
usa `PointerToRawData`: las secciones están mapeadas en
`image_base + VirtualAddress`, y el offset devuelto es relativo al inicio del
slice cargado. Soporta optional header PE32 (`0x10b`) y PE32+ (`0x20b`); el
stub x86_64 usa PE32+.

El campo de nombre de una sección PE mide ocho bytes. El contrato del Kavrion
Boot Image (KBI) llama `.kavrion.initrd` a la sección lógica, pero la imagen
solo puede guardar `.kavrion`; `KAVRION_INITRD_SECTION` expone ese nombre y el
stub busca exactamente esos ocho bytes. `objcopy` trunca el nombre al añadir
la sección.

### 6.2 Parseo y validación

`PeImage::parse` lee campo a campo, sin casts ni suposiciones de alineación:

- DOS: `e_magic == MZ` y `e_lfanew` dentro del slice;
- PE: firma `PE\0\0`, `Machine`, `NumberOfSections`, `SizeOfOptionalHeader`;
- optional header: magia PE32/PE32+, tamaño mínimo (96/112 bytes),
  `ImageBase` (u32/u64), `SectionAlignment`, `FileAlignment` y
  `SizeOfImage`; las dos alineaciones deben ser potencias de dos;
- tabla de secciones: `SizeOfOptionalHeader` y `NumberOfSections * 40`
  deben caber en el slice.

`SectionHeader` expone el nombre crudo de ocho bytes, `VirtualSize`,
`VirtualAddress`, `SizeOfRawData`, `PointerToRawData` y `Characteristics`.
`size()` usa `VirtualSize` y cae a `SizeOfRawData` si el primero es cero.

### 6.3 Búsqueda de sección

`find_section(name)` exige un nombre de 1 a 8 bytes y compara el campo con
cola de ceros (`.text` casa con `.text\0\0\0`). Devuelve:

```text
SectionRange { rva, offset, size }
```

donde `offset` es la distancia desde el inicio del slice (la base de carga),
`size` es el tamaño de contenido y `rva == offset` en una imagen mapeada. El
rango se rechaza si `RVA + size` desborda, supera `SizeOfImage` o supera el
slice recibido. La búsqueda solo valida el rango de la sección que devuelve; la
tabla completa ya se comprobó en `parse`.

### 6.4 Errores

| Variante | Causa |
|---|---|
| `Truncated { offset, needed, found }` | Falta una cabecera o el optional header dentro del slice. |
| `BadDosMagic` / `BadPeSignature` | No empieza por `MZ` o falta `PE\0\0` en `e_lfanew`. |
| `OptionalHeaderTooSmall { size, minimum }` | El optional header no llega a los campos requeridos. |
| `BadOptionalHeaderMagic(u16)` | Magia distinta de PE32/PE32+. |
| `BadSectionAlignment` / `BadFileAlignment` | Alineación cero o no potencia de dos. |
| `SectionTableOutOfBounds { needed, found }` | La tabla de secciones no cabe. |
| `SectionIndexOutOfRange { index, count }` | Índice fuera de la tabla. |
| `Overflow` | Desbordamiento en una suma o conversión a `usize`. |
| `SectionOutOfBounds { index, end, image_len }` | La sección sale de `SizeOfImage` o del slice. |
| `InvalidName { len }` | Nombre vacío o de más de ocho bytes. |
| `SectionNotFound` | Ninguna sección casa con el nombre. |

### 6.5 Contrato del Kavrion Boot Image

Un KBI es el PE del kernel (el mismo `BOOTX64.EFI`) con una sección
`.kavrion.initrd` que contiene el initramfs `newc`. El stub UEFI:

1. obtiene base y tamaño de `LoadedImage`;
2. parsea el PE y busca `.kavrion`;
3. si existe y no está vacía, copia los bytes a un `Vec` antes de
   `ExitBootServices` y registra `initrd: embedded size=<n>`;
4. si no existe, cae a `EFI\BOOT\initramfs.cpio` y registra
   `initrd: file size=<n>`; si tampoco hay fichero, `initrd: read error`.

El kernel recibe el `Vec` como `BootInfo.initrd` y registra
`kernel: initrd len=<n>`, así que el arranque no depende de que el firmware
mantenga mapeada la imagen después del handoff. La copia duplica el initramfs
durante el arranque (sección mapeada + `Vec`): con el heap de 64 MiB del stub
y el fixture de ~21 MiB cabe, pero un cpio mayor exige subir `HEAP_SIZE` o
evitar la copia.

El comando de construcción recomendado (equivalente a
`repos/kernel-tests/qemu/build-kbi.sh`) es:

```sh
objcopy \
  --add-section .kavrion.initrd=initramfs.cpio \
  --set-section-flags .kavrion.initrd=alloc,load,readonly,data \
  --change-section-vma .kavrion.initrd=<ImageBase + align_up(SizeOfImage, SectionAlignment)> \
  esp/EFI/BOOT/BOOTX64.EFI /tmp/kbi.efi
```

`--change-section-vma` es obligatorio: sin él, GNU objcopy coloca la sección
en una VMA por debajo de la base (por ejemplo `0xc0000000`) y no actualiza
`SizeOfImage`, con lo que el cargador UEFI no la mapea. Con la VMA explícita,
objcopy reordena la sección al final, actualiza `SizeOfImage` y conserva
`Subsystem = EFI application`. Los flags `alloc,load,readonly,data` producen
`CONTENTS, ALLOC, LOAD, READONLY, DATA`. La sección no necesita una VMA
concreta más allá de estar alineada a `SectionAlignment` y cubierta por
`SizeOfImage`.

## 7. Dependencias y capas

`kernel-libs` no depende de ningún crate, ni siquiera `kernel-abi`; el cargador y el
shell adaptan sus tipos. El crate puede compilarse para `x86_64-unknown-none`
con `alloc`.

## 8. Pruebas

```sh
cargo test -p kernel-libs --offline
cargo clippy -p kernel-libs --all-targets --offline -- -D warnings
```

Cobertura actual: 61 tests de host (15 PE, 14 cpio, 16 ELF, 9 terminal,
7 texto).

- PE: imágenes sintéticas PE32 y PE32+, búsqueda de `.kavrion` y `.text`,
  iteración de secciones, `VirtualSize` cero con fallback a `SizeOfRawData`,
  nombres con cola de ceros y rechazo de DOS/PE/optional/alineación inválidos,
  cabeceras y tablas truncadas, sección fuera de `SizeOfImage` o del slice,
  `e_lfanew` enorme y nombres de más de ocho bytes;
- cpio: parseo sintético, roundtrip constructor/parser, nombres anidados y
  UTF-8, inodos automáticos, trailer con padding de ceros, imagen vacía y
  rechazo de truncados, magia/hex inválidos, padding distinto de cero, nombres
  inválidos, trailer ausente o con payload y cola no nula;
- layout de cabeceras (64/56) y offsets;
- imagen ELF sintética válida (parseo, `validate`, `validate_image`,
  iteración de segmentos);
- rechazo de magia, truncado, máquina, tipo, `phentsize`, segmento fuera de
  fichero y entrada no mapeada;
- carga con `SegmentSink` simulado: dos `PT_LOAD` (`ET_EXEC` y `ET_DYN`),
  copia de `p_filesz`, `.bss` puesto a cero y `e_entry` devuelto; rechazo de
  offset fuera del fichero, desbordamiento de offset y de rango de memoria
  (sin escrituras previas) y de máquina distinta de `EM_X86_64`;
- UTF-8, anchos, truncado, espacios, números y escape;
- geometría inválida, wrapping, `wrap_pending`, `\n`, scroll con anillo,
  scrollback acotado, SGR y secuencias desconocidas, tabulador y `\r`.

## 9. Próximos pasos

1. Integrar `CpioArchive` en el cargador de initramfs de `kernel` (`rdinit`).
2. Reconstruir hardlinks por `(dev, ino)` y añadir helpers para nodos de
   dispositivo usando `devmajor`/`devminor`/`rdev*`.
3. Añadir `CUP`/`ED`/`EL` para un emulador más completo.
4. Soportar colores de 256 y truecolor.
5. Modelar celdas con atributos por celda (hoy los atributos son globales).
6. Validar `PT_INTERP`, `PT_TLS` y las diferencias de `ET_DYN`.
7. Integrar `load_segments` con el mapeo de páginas de `kernel` y con el shell.
8. Añadir al parser PE la lectura de la tabla de strings COFF si algún día
   hace falta un nombre de sección lógico mayor de ocho bytes; hoy el contrato
   KBI fija `.kavrion`.
