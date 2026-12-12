# Build y testing

Detalle canónico: [§8 Pruebas](tecnica/05-errores-tests-estado.md#8-pruebas).

## Cómo probar

```sh
cargo test -p kernel-libs --offline
cargo clippy -p kernel-libs --all-targets --offline -- -D warnings
```
