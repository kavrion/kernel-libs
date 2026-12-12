# Texto y terminal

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

Volver al índice: [`tecnica.md`](../tecnica.md).
