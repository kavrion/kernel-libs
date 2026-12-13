/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
 * Copyright (C) 2026 Kavrion - X - Xscriptor
 *
 * KMA-M2 imports demo module source. It is compiled to an ELF64 ET_REL
 * object with `regenerate-imports.sh`; do not link it into a normal
 * executable.
 *
 * The module imports the two default kernel exports:
 *   - `kma_add(unsigned long, unsigned long) -> unsigned long`;
 *   - `kma_kernel_magic` (u64 data object).
 *
 * Both are reached through function/data pointers stored in `.data`, so the
 * object only needs `R_X86_64_64` relocations against the imports. Direct
 * PC-relative calls would require the kernel export to be within +/-2 GiB of
 * the fixed module window, which is not true for this memory layout.
 */

typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long usize;

struct kma_context {
    u16 abi_major;
    u16 abi_minor;
    u32 flags;
};

struct kma_module {
    int (*init)(const struct kma_context *ctx);
    void (*exit)(void);
    const char *name;
    usize name_len;
    u16 abi_major;
    u16 abi_minor;
    u32 flags;
};

extern unsigned long kma_add(unsigned long a, unsigned long b);
extern unsigned long kma_kernel_magic;

/* Volatile pointers keep GCC from folding the imports into PC-relative
 * relocations; the initializers stay as `R_X86_64_64` in `.data`. */
static unsigned long (*volatile kma_add_fn)(unsigned long, unsigned long) = kma_add;
static unsigned long *volatile kma_magic_ptr = &kma_kernel_magic;
static const char kma_imports_name[] = "kma-demo-imports";
static volatile unsigned long kma_result;

static int imports_init(const struct kma_context *ctx)
{
    (void)ctx;
    kma_result = *kma_magic_ptr ^ kma_add_fn(2, 3);
    return 0x4b4d41;
}

static void imports_exit(void)
{
}

__attribute__((section(".data"), used, visibility("default")))
struct kma_module kma_module = {
    imports_init,
    imports_exit,
    kma_imports_name,
    sizeof(kma_imports_name) - 1,
    1,
    0,
    0,
};
