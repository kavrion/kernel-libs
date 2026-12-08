# kernel-libs — documentación

`kernel-libs` agrupa lógica pura y reutilizable del kernel: parser y
constructor de initramfs cpio `newc`, parser/validador/cargador ELF64, helpers
de texto UTF-8 y un modelo de terminal con scrollback y SGR básico. No toca
hardware, no hace syscalls y no depende de ningún crate.

## Estado

- `#![no_std]` fuera de tests, con `alloc` para las estructuras dinámicas.
- `#![forbid(unsafe_code)]`; ningún `unsafe` en el crate.
- Sin dependencias externas; compila para host y para `x86_64-unknown-none`.
- 46 tests de host: 14 de cpio, 16 de ELF, 9 de terminal y 7 de texto.
- Implementado y probado en host; la integración con el cargador de `kernel`
  sigue siendo el siguiente paso.

Limitaciones conocidas: cpio solo soporta `newc` `070701` (no CRC `070702`),
nombres UTF-8 y tamaños de 32 bits; ELF cubre `ET_EXEC`/`ET_DYN` x86_64 con
`PT_LOAD`; terminal usa un `char` por celda, sin `CUP`/`ED`/`EL` ni colores de
256.

## Índice

| Documento | Qué contiene |
|---|---|
| [`../README.md`](../README.md) | Propósito, interfaces principales, estado, limitaciones y cómo probar. |
| [`tecnica.md`](tecnica.md) | Diseño de cpio/ELF/text/term, validaciones, errores y cobertura de tests. |
| [`estructura.md`](estructura.md) | Árbol, responsabilidad de cada archivo, dónde añadir módulos/tests y qué no debe entrar. |

## Por dónde empezar

1. Lee el README del repo para la visión de conjunto y las interfaces públicas.
2. Usa `tecnica.md` si vas a tocar el formato cpio, la validación/carga ELF, el
   modelo de terminal o los helpers de texto.
3. Consulta `estructura.md` antes de añadir un módulo o mover código.
4. Comprueba los cambios en host:

   ```bash
   cargo test -p kernel-libs --offline
   cargo clippy -p kernel-libs --all-targets --offline -- -D warnings
   ```

## Convenciones

- Documentación en español; código, identificadores y comentarios técnicos en
  inglés.
- Sin `unsafe`, sin `unwrap`/`expect` fuera de tests y sin pánicos en parsers:
  los errores se devuelven como `CpioError` o `ElfError`.
- Los tests viven en `#[cfg(test)] mod tests` dentro de cada módulo; los e2e de
  integración pertenecen a `kernel-tests`.
- Un módulo que supere el límite blando de 600 líneas se divide en una carpeta
  de dominio con `mod.rs` y submódulos por responsabilidad.
