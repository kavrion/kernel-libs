// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

mod reloc;
mod resolve;
mod table;

pub use reloc::{RelocKind, Relocation};
pub use resolve::{ExportKind, Import, ResolveReport, SectionPlacement};
pub use table::{Symbol, SymbolBinding, SymbolKind, SymbolSection, SymbolTable, SymbolVisibility};

pub(crate) use resolve::{check_imports, resolve_relocations};
