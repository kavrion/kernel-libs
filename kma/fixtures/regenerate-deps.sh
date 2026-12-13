#!/usr/bin/env bash
# Regenerate the KMA-M2 dependency fixture (`demo-deps.kmod`) from `demo.c`.
#
# The fixture carries a `kma-base >= 1.0.0` metadata dependency. It is used by
# host tests that feed `.kma.meta` into `KmaRegistry`; the one-shot loader
# still rejects modules with dependencies. Run this script when `demo.c` or
# `make_meta.py` changes and commit the regenerated binary.
#
# Requirements: cc, objcopy, python3 and cargo (for `cargo xtask kma-sign`).
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$script_dir"

CC="${CC:-cc}"
OBJCOPY="${OBJCOPY:-objcopy}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

"$CC" -c -O2 \
  -fno-pic -fno-pie -mcmodel=kernel \
  -fno-stack-protector -fno-asynchronous-unwind-tables \
  -fcf-protection=none -fno-common \
  -o "$tmp/deps.o" demo.c

python3 make_meta.py "$tmp/deps.o" "$tmp/meta.bin" "$tmp/signature.bin" \
  kma-demo-deps 0.1.0 "KMA-M2 dependency demo module" \
  --depends "kma-base:>=1.0.0"

"$OBJCOPY" \
  --remove-section .comment \
  --remove-section .note.GNU-stack \
  --remove-section .note.gnu.property \
  --remove-section .eh_frame \
  --remove-section .eh_frame_hdr \
  --add-section .kma.meta="$tmp/meta.bin" \
  --add-section .kma.signature="$tmp/signature.bin" \
  --set-section-flags .kma.meta=alloc,readonly \
  --set-section-alignment .text=16 \
  --set-section-alignment .rodata=8 \
  --set-section-alignment .data=8 \
  --set-section-alignment .bss=8 \
  "$tmp/deps.o" demo-deps.kmod

echo "regenerate-deps: wrote $script_dir/demo-deps.kmod"

workspace_root="$(cd -- "$script_dir/../../.." && pwd)"
if [[ -f "$workspace_root/scripts/env.sh" ]]; then
  # shellcheck disable=SC1091
  source "$workspace_root/scripts/env.sh"
fi
if command -v cargo >/dev/null 2>&1; then
  (cd "$workspace_root" && cargo xtask kma-sign "$script_dir/demo-deps.kmod")
else
  echo "regenerate-deps: cargo not found; signature left as the dummy envelope" >&2
fi
