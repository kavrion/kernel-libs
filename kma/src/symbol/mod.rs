// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

mod reloc;
mod resolve;
mod table;

pub use reloc::{RelocKind, Relocation};
pub use resolve::{ExportKind, Import, KmaExport, ResolveReport, SectionPlacement};
pub use table::{Symbol, SymbolBinding, SymbolKind, SymbolSection, SymbolTable, SymbolVisibility};

pub(crate) use resolve::{
    bind_imports, check_imports, check_imports_against, check_imports_versioned,
    resolve_relocations,
};
