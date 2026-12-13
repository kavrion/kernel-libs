// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

//! Cryptographic primitives used by KMA signature verification.
//!
//! This module is a self-contained `no_std` implementation written for the
//! KMA-M1 verifier. It does not depend on external crates and does not use
//! `unsafe` or heap allocation.
//!
//! - [`sha512`] implements SHA-512 as specified by FIPS 180-4.
//! - [`ed25519`] implements strict Ed25519 signature verification as specified
//!   by RFC 8032, section 5.1.7.
//!
//! # Validation policy
//!
//! Ed25519 verification is intentionally stricter than a permissive decoder:
//!
//! - `S` must be canonical: `S < L`, where `L` is the order of the prime-order
//!   subgroup.
//! - Public key `A` and signature point `R` must decode to canonical curve
//!   points: the encoded `y` must be `< p` and the recovered `x` must satisfy
//!   the curve equation. Non-canonical encodings and points not on the curve
//!   are rejected.
//! - `A` and `R` must not have small order (order dividing the cofactor 8).
//! - The cofactorless equation `[S]B = R + [k]A`, with
//!   `k = SHA-512(R || A || M) mod L`, must hold.
//!
//! The implementation does not perform a full prime-order subgroup membership
//! test on `A` or `R`; small-order rejection plus the cofactorless equation is
//! the policy used by widely deployed strict verifiers. Keys produced by the
//! RFC 8032 key generation procedure always lie in the prime-order subgroup.
//!
//! Verification operates on public inputs, so scalar reduction and point
//! decoding may take input-dependent branches. Scalar multiplication uses a
//! fixed 4-bit window and always executes the same sequence of group
//! operations for a given scalar length.

pub mod ed25519;
pub mod sha512;

pub use ed25519::{Ed25519Error, is_valid_public_key, verify, verify_strict};
pub use sha512::{Sha512, sha512};
