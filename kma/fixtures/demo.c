/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
 * Copyright (C) 2026 Kavrion - X - Xscriptor
 *
 * KMA-M0 demo module source. It is compiled to an ELF64 ET_REL object with
 * `regenerate.sh`; do not link it into a normal executable.
 *
 * Contract (see kernel-meta/docs/24-abi-modulos-kavrion.md and
 * kernel-core/src/kma.rs):
 *   - ABI 1.0, no imports, no TLS, no PIC.
 *   - Exactly one global `kma_module` object with the `struct kma_module`
 *     layout below.
 *   - `init` ignores its context and returns 0x4b4d41 ("KMA"); `exit` is a
 *     no-op.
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

static const char kma_demo_name[] = "kma-demo";

static int demo_init(const struct kma_context *ctx)
{
    (void)ctx;
    return 0x4b4d41;
}

static void demo_exit(void)
{
}

__attribute__((section(".data"), used, visibility("default")))
struct kma_module kma_module = {
    demo_init,
    demo_exit,
    kma_demo_name,
    sizeof(kma_demo_name) - 1,
    1,
    0,
    0,
};
