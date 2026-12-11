# kernel-libs — estructura

Este documento describe el contenido del crate, la responsabilidad de cada
módulo y los límites para añadir código nuevo. `kernel-libs` es una librería
pura: si algo necesita hardware, privilegios o estado global, no va aquí.

## 1. Árbol

```text
kernel-libs/
├── Cargo.toml             # Crate no_std, edition 2024, doble licencia GPL/comercial
├── README.md              # Propósito, API, estado y pruebas
├── LICENSE                # Doble licencia GPL-3.0-or-later/comercial
├── NOTICE                 # Copyright y atribución
├── rust-toolchain.toml    # Toolchain 1.100.0 y targets del workspace
├── .gitignore             # Ignora target/
├── docs/
│   ├── README.md          # Índice y punto de entrada
│   ├── tecnica.md         # Diseño y cobertura de cpio/ELF/text/term
│   └── estructura.md      # Este documento
└── src/
    ├── lib.rs             # Atributos del crate y declaración de módulos
    ├── cpio.rs            # Parser/constructor cpio newc y sus tests
    ├── elf.rs             # Parser, validación y carga ELF64 y sus tests
    ├── term.rs            # Modelo de terminal, SGR y sus tests
    └── text.rs            # Helpers UTF-8, números y escape, y sus tests
```

## 2. Responsabilidad de cada archivo

| Archivo | Responsabilidad |
|---|---|
| `src/lib.rs` | Declara `#![cfg_attr(not(test), no_std)]`, `#![forbid(unsafe_code)]`, `extern crate alloc` y los cuatro módulos públicos. No contiene lógica de dominio. |
| `src/cpio.rs` | Formato `newc` (`070701`): cabecera de 110 bytes, nombres NUL/UTF-8, alineación a 4, trailer `TRAILER!!!`. Expone `CpioArchive`, `CpioEntry`, `CpioBuilder`, `CpioError` y constantes `S_IF*`. Parsing con préstamos del slice; construcción en `Vec<u8>`. |
| `src/elf.rs` | ELF64 little-endian x86_64: `Elf64Header`, `ProgramHeader`, `ProgramHeaders`, `SegmentSink`, `ElfError`. Valida cabecera, tabla de segmentos, `PT_LOAD`, alineación y entrada, y carga segmentos copiando `p_filesz` y zerando `.bss`. |
| `src/term.rs` | `Terminal`: rejilla `rows x cols`, cursor, wrapping diferido, scroll, scrollback acotado y parser SGR básico. Expone `Sgr`, `AnsiColor`, `TermError`, `TAB_STOP` y `MAX_CELLS`. |
| `src/text.rs` | Helpers puros: `utf8_len`, `truncate_at`, `char_width`, `display_width`, `split_whitespace`, `parse_u64`, `escape`/`escape_into`. |
| `README.md` | Documento de uso: interfaces públicas, capa, dependencias, estado y limitaciones. |
| `docs/tecnica.md` | Contrato detallado de cada parser, validaciones, errores y cobertura. |
| `Cargo.toml` | Metadatos del crate; no declara dependencias. |

## 3. Dónde añadir código nuevo

### Una librería o módulo nuevo

1. Crea `src/<dominio>.rs` con la API pública, los errores tipados y los tests
   en `#[cfg(test)] mod tests` al final del archivo.
2. Declara el módulo en `src/lib.rs`; no añadas lógica al `lib.rs`.
3. Documenta la API con `///` en inglés (código) y actualiza `README.md` y
   `docs/tecnica.md` en español.
4. Si el módulo supera 600 líneas, divídelo en `src/<dominio>/mod.rs` más
   submódulos por responsabilidad (`parse.rs`, `build.rs`, `validate.rs`,
   `tests.rs`); `mod.rs` solo declara, re-exporta y dispatcha.
5. Si el código es complejo, independiente de la capa y potencialmente
   reutilizable, valora madurarlo antes en `libs/<nombre>/` según el estándar
   del workspace; cuando se promocione, muévelo aquí como módulo o crate.

### Un formato o variante nueva

- Añade la variante al parser con validación estricta, un error específico y
  tests de caso válido, truncado, padding, límites y overflow.
- No cambies el comportamiento por defecto de una API pública sin actualizar
  `tecnica.md` y el README.
- Mantén los parsers sin pánicos: usa `checked_add`, `get` y `Result`.

### Un helper de texto o terminal

- `text.rs` solo debe contener funciones puras sin asignación innecesaria.
- `term.rs` debe mantener el modelo acotado (`MAX_CELLS`) y no introducir
  estado global.
- Los cambios de wrapping, scroll o SGR necesitan tests de rejilla completa,
  no solo del carácter aislado.

### Deuda de modularización conocida

`src/cpio.rs` (825 líneas) y `src/elf.rs` (827 líneas) superan hoy el límite
duro de 800 líneas por archivo. Antes de añadir más código a cualquiera de los
dos, divídelos por responsabilidad:

- `src/cpio/` con `mod.rs`, `parse.rs`, `build.rs`, `error.rs` y `tests.rs`;
- `src/elf/` con `mod.rs`, `header.rs`, `program.rs`, `load.rs` y `tests.rs`.

No muevas estos archivos solo por estética si no vas a tocarlos; la división se
hace al añadir responsabilidades, según el estándar del workspace.

## 4. Dónde van los tests

- Tests de host del crate: en `#[cfg(test)] mod tests` de cada módulo; se
  ejecutan con `cargo test -p kernel-libs --offline`.
- Cobertura actual: 46 tests (14 cpio, 16 ELF, 9 terminal, 7 texto).
- Tests de integración con el kernel (cargador de initramfs, `execve`, mapeo de
  páginas): en el crate que integra y en `kernel-tests`, no aquí.
- No hay carpeta `tests/` ni tests de guest en este repo. Si añades un test de
  integración que necesite kernel o hardware, no pertenece a `kernel-libs`.

## 5. Qué no debe entrar

- Código que dependa de `kernel`, `kernel-core`, `kernel-abi` o del hardware.
- `unsafe`, FFI, ensamblador o acceso directo a registros.
- Crates externos de cualquier tipo; el crate debe compilar aislado.
- `std` fuera de `#[cfg(test)]`; la librería es `no_std` con `alloc`.
- Syscalls, asignación de páginas, drivers, temporizadores o estado global.
- Parsers que panicen, `unwrap`/`expect`/`todo!`/`unimplemented!` en código no
  test, o APIs públicas que solo funcionen en host.
- Lógica de presentación concreta (framebuffer, teclado, DRM): `term` modela la
  pantalla, no la dibuja.

## 6. Artefactos generados e ignorados

| Ruta | Origen | Estado |
|---|---|---|
| `target/` | `cargo build`/`cargo test` | Ignorado por `.gitignore`. |

El crate no genera imágenes, binarios ni fixtures. Si un cambio necesita un
artefacto de prueba, debe vivir en el repo que lo consume (`kernel-tests`), no
en `kernel-libs`.
