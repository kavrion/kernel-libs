# 4. Módulo `cpio`

## 4.1 Formato soportado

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

## 4.2 Parseo y validación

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

## 4.3 API de consulta

`CpioEntry<'a>` expone `name: &'a str`, `ino`, `mode`, `uid`, `gid`, `nlink`,
`mtime` y `data: &'a [u8]`, además de `is_file`, `is_dir` e `is_symlink`
(comparan `mode & S_IFMT`).

`CpioArchive` ofrece:

- `entries()`: iterador `core::slice::Iter` en orden de archivo;
- `find(name)`: primera entrada con ese nombre (los duplicados se conservan);
- `len()` / `is_empty()`: número de entradas, sin contar el trailer;
- `IntoIterator for &CpioArchive`, para recorrerlo con `for entry in &archive`.

## 4.4 Constructor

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

## 4.5 Errores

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

Volver al índice: [`tecnica.md`](../tecnica.md).
