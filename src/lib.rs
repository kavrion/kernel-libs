//! kernel-libs: pure, host-testable libraries used by kernel userland.
//!
//! The crate has no dependencies, no `unsafe` and no kernel coupling. It can
//! run in `no_std` kernels and in host tests alike.
//!
//! - [`cpio`]: newc cpio parser and builder for initramfs images.
//! - [`elf`]: minimal ELF64 parser and validator for the `execve` path.
//! - [`pe`]: minimal PE/COFF reader for the loaded UEFI image and the KBI.
//! - [`text`]: UTF-8 aware text helpers.
//! - [`term`]: terminal screen model with scrollback and basic SGR parsing.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cpio;
pub mod elf;
pub mod pe;
pub mod term;
pub mod text;
