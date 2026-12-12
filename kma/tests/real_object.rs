// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use kma::{Elf, Limits, RelocKind, SymbolKind};

#[test]
fn parses_real_et_rel_object_when_a_compiler_is_available() {
    let directory = std::env::temp_dir().join(format!("kma-real-object-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();

    let Some(object) = compile_probe(&directory) else {
        eprintln!("skipping real object test: no working cc or rustc");
        let _ = std::fs::remove_dir_all(&directory);
        return;
    };

    let bytes = std::fs::read(&object).unwrap();
    let elf = Elf::parse(&bytes, &Limits::default()).unwrap();
    assert_eq!(elf.header().machine, 62);
    assert_eq!(elf.header().elf_type, 1);

    let symbols = elf.symbol_table().unwrap();
    assert!(
        symbols
            .symbols()
            .iter()
            .any(|symbol| symbol.name == "kma_probe" && symbol.kind == SymbolKind::Function),
        "kma_probe symbol not found"
    );

    let relocations = elf.relocations().unwrap();
    assert!(relocations.iter().all(|relocation| matches!(
        relocation.kind,
        RelocKind::Abs64
            | RelocKind::Pc32
            | RelocKind::Plt32
            | RelocKind::Abs32
            | RelocKind::Abs32S
    )));

    let _ = std::fs::remove_dir_all(&directory);
}

fn compile_probe(directory: &Path) -> Option<PathBuf> {
    let c_source = directory.join("probe.c");
    let c_object = directory.join("probe-c.o");
    std::fs::write(&c_source, "int kma_probe(int x) { return x + 1; }\n").ok()?;
    if let Some(object) = run_compiler("cc", &["-c", "-O2", "-o"], &c_source, &c_object) {
        return Some(object);
    }

    let rust_source = directory.join("probe.rs");
    let rust_object = directory.join("probe-rust.o");
    std::fs::write(
        &rust_source,
        "#[unsafe(no_mangle)]\npub extern \"C\" fn kma_probe(x: i32) -> i32 { x + 1 }\n",
    )
    .ok()?;
    run_compiler(
        "rustc",
        &[
            "--edition",
            "2024",
            "--crate-type",
            "lib",
            "--emit=obj",
            "-O",
            "-o",
        ],
        &rust_source,
        &rust_object,
    )
}

fn run_compiler(program: &str, prefix: &[&str], source: &Path, object: &Path) -> Option<PathBuf> {
    let status = Command::new(program)
        .args(prefix)
        .arg(object)
        .arg(source)
        .status()
        .ok()?;
    if status.success() {
        Some(object.to_path_buf())
    } else {
        None
    }
}
