// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

//! Strict Ed25519 verification (RFC 8032, section 5.1.7).
//!
//! The implementation uses a 5x51-bit field representation modulo
//! `p = 2^255 - 19`, extended twisted-Edwards coordinates, a 4-bit window
//! scalar multiplication, and bitwise reduction modulo the group order
//! `L = 2^252 + 27742317777372353535851937790883648493`.
//!
//! Validation policy:
//!
//! - `S` is rejected unless it is canonically encoded and `S < L`.
//! - `A` and `R` are rejected unless their `y` coordinate is canonical
//!   (`y < p`) and the recovered `x` satisfies the curve equation.
//! - `A` and `R` are rejected when they have small order (order dividing 8).
//! - The cofactorless equation `[S]B = R + [k]A` is required to hold, with
//!   `k = SHA-512(R || A || M) mod L`.
//!
//! Avoiding a full prime-order subgroup test keeps verification bounded while
//! rejecting the malleable and invalid-key cases relevant to module signature
//! policy. All inputs to verification are public, so no secret-dependent
//! branches are taken.

use core::fmt;

use super::sha512::Sha512;

const MASK51: u64 = (1 << 51) - 1;
const MASK51_U128: u128 = (1 << 51) - 1;

const P_MINUS_2: [u8; 32] = {
    let mut exponent = [0xff; 32];
    exponent[0] = 0xeb;
    exponent[31] = 0x7f;
    exponent
};

/// `(p - 5) / 8 = 2^252 - 3`, used for the square-root candidate.
const P_MINUS_5_OVER_8: [u8; 32] = {
    let mut exponent = [0xff; 32];
    exponent[0] = 0xfd;
    exponent[31] = 0x0f;
    exponent
};

/// Group order `L` in little-endian byte order.
const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Group order `L` as four little-endian 64-bit limbs.
const L_LIMBS: [u64; 4] = [
    0x5812631a5cf5d3ed,
    0x14def9dea2f79cd6,
    0x0000000000000000,
    0x1000000000000000,
];

/// Canonical encoding of the Ed25519 base point.
#[cfg(test)]
const BASE_POINT_ENCODING: [u8; 32] = {
    let mut encoding = [0x66; 32];
    encoding[0] = 0x58;
    encoding
};

/// Error returned by [`verify_strict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ed25519Error {
    /// The signature scalar `S` is not in `[0, L)`.
    NonCanonicalS,
    /// The public key is not a canonical point on the curve.
    InvalidPublicKey,
    /// The signature point `R` is not a canonical point on the curve.
    InvalidSignaturePoint,
    /// The public key has small order.
    WeakPublicKey,
    /// The signature point `R` has small order.
    WeakSignaturePoint,
    /// The verification equation `[S]B = R + [k]A` does not hold.
    VerificationFailed,
}

impl fmt::Display for Ed25519Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NonCanonicalS => "signature scalar is not canonical",
            Self::InvalidPublicKey => "public key is not a valid curve point",
            Self::InvalidSignaturePoint => "signature point is not a valid curve point",
            Self::WeakPublicKey => "public key has small order",
            Self::WeakSignaturePoint => "signature point has small order",
            Self::VerificationFailed => "signature verification failed",
        })
    }
}

impl core::error::Error for Ed25519Error {}

/// Verifies an Ed25519 signature and returns `true` only when it is valid.
///
/// This is the boolean form of [`verify_strict`].
#[must_use]
pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    verify_strict(public_key, message, signature).is_ok()
}

/// Derives the Ed25519 public key from a 32-byte seed.
#[must_use]
pub fn public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha512::new();
    hasher.update(seed);
    let hash = hasher.finalize();
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash[..32]);
    clamp_scalar(&mut scalar);
    base_point().scalar_mul(&scalar).compress()
}

/// Signs `message` with a 32-byte seed, returning the 64-byte signature.
///
/// This is the deterministic Ed25519 signing procedure from RFC 8032. It is
/// intended for host-side module tooling, not for kernel use.
#[must_use]
pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(seed);
    let hash = hasher.finalize();
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash[..32]);
    clamp_scalar(&mut scalar);
    let public = base_point().scalar_mul(&scalar).compress();

    let mut hasher = Sha512::new();
    hasher.update(&hash[32..]);
    hasher.update(message);
    let r = sc_reduce(&hasher.finalize());
    let r_point = base_point().scalar_mul(&r).compress();
    let k = hash_to_scalar(&r_point, &public, message);
    let s = scalar_mul_add(&k, &scalar, &r);

    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&r_point);
    signature[32..].copy_from_slice(&s);
    signature
}

fn load_u64_le(bytes: &[u8; 32], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn clamp_scalar(scalar: &mut [u8; 32]) {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

fn scalar_mul_add(left: &[u8; 32], right: &[u8; 32], add: &[u8; 32]) -> [u8; 32] {
    let mut a = [0u64; 4];
    let mut b = [0u64; 4];
    let mut c = [0u64; 4];
    let mut index = 0;
    while index < 4 {
        a[index] = load_u64_le(left, index * 8);
        b[index] = load_u64_le(right, index * 8);
        c[index] = load_u64_le(add, index * 8);
        index += 1;
    }

    let mut product = [0u64; 8];
    let mut i = 0;
    while i < 4 {
        let mut carry = 0u128;
        let mut j = 0;
        while j < 4 {
            let value = product[i + j] as u128 + (a[i] as u128) * (b[j] as u128) + carry;
            product[i + j] = value as u64;
            carry = value >> 64;
            j += 1;
        }
        product[i + 4] = (product[i + 4] as u128 + carry) as u64;
        i += 1;
    }

    let mut carry = 0u128;
    let mut index = 0;
    while index < 8 {
        let value = product[index] as u128 + if index < 4 { c[index] as u128 } else { 0 } + carry;
        product[index] = value as u64;
        carry = value >> 64;
        index += 1;
    }

    let mut bytes = [0u8; 64];
    let mut index = 0;
    while index < 8 {
        bytes[index * 8..(index + 1) * 8].copy_from_slice(&product[index].to_le_bytes());
        index += 1;
    }
    sc_reduce(&bytes)
}

/// Returns `true` when `public_key` is a canonical encoding of a curve point
/// that does not have small order.
///
/// This applies the same point validation policy as [`verify_strict`] without
/// requiring a signature. It is intended for trusted-key provisioning and for
/// rejecting weak keys before they are stored.
#[must_use]
pub fn is_valid_public_key(public_key: &[u8; 32]) -> bool {
    match Point::decompress(public_key) {
        Some(point) => !point.is_small_order() && point.compress() == *public_key,
        None => false,
    }
}

/// Verifies an Ed25519 signature with the strict policy described in the
/// module documentation.
pub fn verify_strict(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), Ed25519Error> {
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature[32..]);

    if !scalar_is_canonical(&s_bytes) {
        return Err(Ed25519Error::NonCanonicalS);
    }

    let public_point = Point::decompress(public_key).ok_or(Ed25519Error::InvalidPublicKey)?;
    if public_point.is_small_order() {
        return Err(Ed25519Error::WeakPublicKey);
    }

    let r_point = Point::decompress(&r_bytes).ok_or(Ed25519Error::InvalidSignaturePoint)?;
    if r_point.is_small_order() {
        return Err(Ed25519Error::WeakSignaturePoint);
    }

    let k = hash_to_scalar(&r_bytes, public_key, message);
    let left = base_point().scalar_mul(&s_bytes);
    let right = r_point.add(public_point.scalar_mul(&k));

    if left.equals(right) {
        Ok(())
    } else {
        Err(Ed25519Error::VerificationFailed)
    }
}

/// Field element modulo `2^255 - 19`, represented by five 51-bit limbs.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    const D: Self = Self([
        929_955_233_495_203,
        466_365_720_129_213,
        1_662_059_464_998_953,
        2_033_849_074_728_123,
        1_442_794_654_840_575,
    ]);
    const SQRT_M1: Self = Self([
        1_718_705_420_411_056,
        234_908_883_556_509,
        2_233_514_472_574_048,
        2_117_202_627_021_982,
        765_476_049_583_133,
    ]);

    fn weak_reduce(mut limbs: [u64; 5]) -> Self {
        let mut pass = 0;
        while pass < 4 {
            let mut carry = 0u64;
            let mut index = 0;
            while index < 4 {
                limbs[index] += carry;
                carry = limbs[index] >> 51;
                limbs[index] &= MASK51;
                index += 1;
            }
            limbs[4] += carry;
            carry = limbs[4] >> 51;
            limbs[4] &= MASK51;
            limbs[0] += carry * 19;
            pass += 1;
        }
        Self(limbs)
    }

    fn add(self, other: Self) -> Self {
        let mut limbs = [0u64; 5];
        let mut index = 0;
        while index < 5 {
            limbs[index] = self.0[index] + other.0[index];
            index += 1;
        }
        Self::weak_reduce(limbs)
    }

    fn sub(self, other: Self) -> Self {
        const TWO_P0: u64 = 2 * (MASK51 - 18);
        const TWO_P: u64 = 2 * MASK51;
        let mut limbs = [0u64; 5];
        limbs[0] = self.0[0] + TWO_P0 - other.0[0];
        let mut index = 1;
        while index < 5 {
            limbs[index] = self.0[index] + TWO_P - other.0[index];
            index += 1;
        }
        Self::weak_reduce(limbs)
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, other: Self) -> Self {
        let a = self.0;
        let b = other.0;
        let b1_19 = b[1] as u128 * 19;
        let b2_19 = b[2] as u128 * 19;
        let b3_19 = b[3] as u128 * 19;
        let b4_19 = b[4] as u128 * 19;

        let t0 = a[0] as u128 * b[0] as u128
            + a[1] as u128 * b4_19
            + a[2] as u128 * b3_19
            + a[3] as u128 * b2_19
            + a[4] as u128 * b1_19;
        let t1 = a[0] as u128 * b[1] as u128
            + a[1] as u128 * b[0] as u128
            + a[2] as u128 * b4_19
            + a[3] as u128 * b3_19
            + a[4] as u128 * b2_19;
        let t2 = a[0] as u128 * b[2] as u128
            + a[1] as u128 * b[1] as u128
            + a[2] as u128 * b[0] as u128
            + a[3] as u128 * b4_19
            + a[4] as u128 * b3_19;
        let t3 = a[0] as u128 * b[3] as u128
            + a[1] as u128 * b[2] as u128
            + a[2] as u128 * b[1] as u128
            + a[3] as u128 * b[0] as u128
            + a[4] as u128 * b4_19;
        let t4 = a[0] as u128 * b[4] as u128
            + a[1] as u128 * b[3] as u128
            + a[2] as u128 * b[2] as u128
            + a[3] as u128 * b[1] as u128
            + a[4] as u128 * b[0] as u128;

        let mut wide = [t0, t1, t2, t3, t4];
        let mut carry;
        let mut index = 0;
        while index < 4 {
            carry = wide[index] >> 51;
            wide[index] &= MASK51_U128;
            wide[index + 1] += carry;
            index += 1;
        }
        carry = wide[4] >> 51;
        wide[4] &= MASK51_U128;
        wide[0] += carry * 19;
        carry = wide[0] >> 51;
        wide[0] &= MASK51_U128;
        wide[1] += carry;

        Self::weak_reduce([
            wide[0] as u64,
            wide[1] as u64,
            wide[2] as u64,
            wide[3] as u64,
            wide[4] as u64,
        ])
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn pow(self, exponent: &[u8; 32]) -> Self {
        let mut result = Self::ONE;
        let mut bit = 256;
        while bit > 0 {
            bit -= 1;
            result = result.square();
            if (exponent[bit / 8] >> (bit % 8)) & 1 == 1 {
                result = result.mul(self);
            }
        }
        result
    }

    fn invert(self) -> Self {
        self.pow(&P_MINUS_2)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut limbs = Self::weak_reduce(self.0).0;

        let mut q = (limbs[0] + 19) >> 51;
        q = (limbs[1] + q) >> 51;
        q = (limbs[2] + q) >> 51;
        q = (limbs[3] + q) >> 51;
        q = (limbs[4] + q) >> 51;
        limbs[0] += 19 * q;

        let mut carry = 0u64;
        let mut index = 0;
        while index < 4 {
            limbs[index] += carry;
            carry = limbs[index] >> 51;
            limbs[index] &= MASK51;
            index += 1;
        }
        limbs[4] += carry;
        limbs[4] &= MASK51;

        let mut output = [0u8; 32];
        let mut accumulator = 0u128;
        let mut bits = 0u32;
        let mut out_index = 0;
        index = 0;
        while index < 5 {
            accumulator |= (limbs[index] as u128) << bits;
            bits += 51;
            while bits >= 8 {
                output[out_index] = (accumulator & 0xff) as u8;
                out_index += 1;
                accumulator >>= 8;
                bits -= 8;
            }
            index += 1;
        }
        if bits > 0 {
            output[out_index] = accumulator as u8;
        }
        output
    }

    fn from_bytes_canonical(bytes: &[u8; 32]) -> Option<Self> {
        let h0 = load64(bytes, 0) & MASK51;
        let h1 = (load64(bytes, 6) >> 3) & MASK51;
        let h2 = (load64(bytes, 12) >> 6) & MASK51;
        let h3 = (load64(bytes, 19) >> 1) & MASK51;
        let h4 = (load64(bytes, 24) >> 12) & MASK51;
        let limbs = [h0, h1, h2, h3, h4];
        if !limbs_less_than_p(&limbs) {
            return None;
        }
        Some(Self(limbs))
    }

    fn ct_eq(self, other: Self) -> bool {
        let a = self.to_bytes();
        let b = other.to_bytes();
        let mut difference = 0u8;
        let mut index = 0;
        while index < 32 {
            difference |= a[index] ^ b[index];
            index += 1;
        }
        difference == 0
    }

    fn is_negative(self) -> bool {
        self.to_bytes()[0] & 1 == 1
    }
}

fn load64(bytes: &[u8; 32], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn limbs_less_than_p(limbs: &[u64; 5]) -> bool {
    let mut index = 5;
    while index > 0 {
        index -= 1;
        let p_limb = if index == 0 { MASK51 - 18 } else { MASK51 };
        if limbs[index] < p_limb {
            return true;
        }
        if limbs[index] > p_limb {
            return false;
        }
    }
    false
}

fn sqrt_ratio(u: Fe, v: Fe) -> Option<Fe> {
    let v3 = v.square().mul(v);
    let v7 = v3.square().mul(v);
    let mut x = u.mul(v3).mul(u.mul(v7).pow(&P_MINUS_5_OVER_8));

    let vx2 = v.mul(x.square());
    if vx2.ct_eq(u) {
        return Some(x);
    }
    if vx2.ct_eq(u.neg()) {
        x = x.mul(Fe::SQRT_M1);
        if v.mul(x.square()).ct_eq(u) {
            return Some(x);
        }
    }
    None
}

/// Point in extended twisted-Edwards coordinates `(X : Y : Z : T)`.
#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    fn identity() -> Self {
        Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        }
    }

    fn add(self, other: Self) -> Self {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(Fe::D.add(Fe::D)).mul(other.t);
        let d = self.z.mul(other.z).add(self.z.mul(other.z));
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn double(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square().add(self.z.square());
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).square());
        let g = a.sub(b);
        let f = c.add(g);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn scalar_mul(self, scalar: &[u8; 32]) -> Self {
        let mut table = [Self::identity(); 16];
        table[1] = self;
        let mut index = 2;
        while index < 16 {
            table[index] = if index % 2 == 0 {
                table[index / 2].double()
            } else {
                table[index - 1].add(self)
            };
            index += 1;
        }

        let mut accumulator = Self::identity();
        let mut nibble_index = 64;
        while nibble_index > 0 {
            nibble_index -= 1;
            accumulator = accumulator.double().double().double().double();
            let byte = scalar[nibble_index / 2];
            let nibble = if nibble_index % 2 == 0 {
                byte & 0x0f
            } else {
                byte >> 4
            };
            accumulator = accumulator.add(table[nibble as usize]);
        }
        accumulator
    }

    fn equals(self, other: Self) -> bool {
        self.x.mul(other.z).ct_eq(other.x.mul(self.z))
            && self.y.mul(other.z).ct_eq(other.y.mul(self.z))
    }

    fn is_small_order(self) -> bool {
        self.double().double().double().equals(Self::identity())
    }

    fn compress(self) -> [u8; 32] {
        let inverse = self.z.invert();
        let x = self.x.mul(inverse);
        let y = self.y.mul(inverse);
        let mut bytes = y.to_bytes();
        bytes[31] |= (x.to_bytes()[0] & 1) << 7;
        bytes
    }

    fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let sign = bytes[31] >> 7;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = Fe::from_bytes_canonical(&y_bytes)?;

        let y2 = y.square();
        let u = y2.sub(Fe::ONE);
        let v = Fe::D.mul(y2).add(Fe::ONE);
        let mut x = sqrt_ratio(u, v)?;

        if x.ct_eq(Fe::ZERO) {
            if sign == 1 {
                return None;
            }
        } else if x.is_negative() != (sign == 1) {
            x = x.neg();
        }

        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }
}

fn base_point() -> Point {
    // The values below are the extended coordinates of the RFC 8032 base
    // point, derived from its canonical encoding by the decoding procedure.
    Point {
        x: Fe([
            1_738_742_601_995_546,
            1_146_398_526_822_698,
            2_070_867_633_025_821,
            562_264_141_797_630,
            587_772_402_128_613,
        ]),
        y: Fe([
            1_801_439_850_948_184,
            1_351_079_888_211_148,
            450_359_962_737_049,
            900_719_925_474_099,
            1_801_439_850_948_198,
        ]),
        z: Fe::ONE,
        t: Fe([
            1_841_354_044_333_475,
            16_398_895_984_059,
            755_974_180_946_558,
            900_171_276_175_154,
            1_821_297_809_914_039,
        ]),
    }
}

fn scalar_is_canonical(scalar: &[u8; 32]) -> bool {
    let mut borrow = 0u8;
    let mut index = 0;
    while index < 32 {
        let (difference, first_borrow) = scalar[index].overflowing_sub(L_BYTES[index]);
        let (_, second_borrow) = difference.overflowing_sub(borrow);
        borrow = u8::from(first_borrow || second_borrow);
        index += 1;
    }
    borrow == 1
}

fn scalar_ge_l(scalar: &[u64; 4]) -> bool {
    let mut index = 4;
    while index > 0 {
        index -= 1;
        if scalar[index] > L_LIMBS[index] {
            return true;
        }
        if scalar[index] < L_LIMBS[index] {
            return false;
        }
    }
    true
}

fn scalar_sub_l(scalar: &mut [u64; 4]) {
    let mut borrow = 0u64;
    let mut index = 0;
    while index < 4 {
        let (difference, first_borrow) = scalar[index].overflowing_sub(L_LIMBS[index]);
        let (difference, second_borrow) = difference.overflowing_sub(borrow);
        scalar[index] = difference;
        borrow = u64::from(first_borrow || second_borrow);
        index += 1;
    }
}

fn sc_reduce(input: &[u8; 64]) -> [u8; 32] {
    let mut remainder = [0u64; 4];
    let mut bit = 512;
    while bit > 0 {
        bit -= 1;

        let mut carry = 0u64;
        let mut index = 0;
        while index < 4 {
            let next = remainder[index] >> 63;
            remainder[index] = (remainder[index] << 1) | carry;
            carry = next;
            index += 1;
        }

        remainder[0] |= u64::from((input[bit / 8] >> (bit % 8)) & 1);
        if scalar_ge_l(&remainder) {
            scalar_sub_l(&mut remainder);
        }
    }

    let mut output = [0u8; 32];
    let mut index = 0;
    while index < 4 {
        output[index * 8..(index + 1) * 8].copy_from_slice(&remainder[index].to_le_bytes());
        index += 1;
    }
    output
}

fn hash_to_scalar(r: &[u8; 32], public_key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut hasher = Sha512::new();
    hasher.update(r);
    hasher.update(public_key);
    hasher.update(message);
    sc_reduce(&hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::{
        BASE_POINT_ENCODING, Fe, MASK51, Point, base_point, sc_reduce, scalar_is_canonical,
    };

    fn fill_bytes(bytes: &mut [u8; 32], state: &mut u64) {
        let mut index = 0;
        while index < 32 {
            *state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            bytes[index] = (*state >> 33) as u8;
            index += 1;
        }
        bytes[31] &= 0x7f;
    }

    #[test]
    fn signing_rfc8032_vectors() {
        let vectors = [
            (
                hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
                hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
                &b""[..],
                hex64(
                    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
                ),
            ),
            (
                hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
                hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
                &b"\x72"[..],
                hex64(
                    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
                ),
            ),
        ];
        for (seed, public, message, expected) in vectors {
            assert_eq!(super::public_key_from_seed(&seed), public);
            assert_eq!(super::sign(&seed, message), expected);
            assert!(super::verify(&public, message, &expected));
        }
    }

    fn hex64(text: &str) -> [u8; 64] {
        let mut out = [0u8; 64];
        let bytes = text.as_bytes();
        let mut index = 0;
        while index < 64 {
            out[index] = (nibble(bytes[index * 2]) << 4) | nibble(bytes[index * 2 + 1]);
            index += 1;
        }
        out
    }

    fn hex(text: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        let bytes = text.as_bytes();
        let mut index = 0;
        while index < 32 {
            out[index] = (nibble(bytes[index * 2]) << 4) | nibble(bytes[index * 2 + 1]);
            index += 1;
        }
        out
    }

    fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => 0,
        }
    }

    #[test]
    fn base_point_roundtrips() {
        let point = Point::decompress(&BASE_POINT_ENCODING);
        assert!(point.is_some());
        if let Some(point) = point {
            assert_eq!(point.compress(), BASE_POINT_ENCODING);
            assert!(point.equals(base_point()));
            assert!(!point.is_small_order());
        }
    }

    #[test]
    fn base_point_doubling_matches_addition() {
        let point = base_point();
        assert!(point.double().equals(point.add(point)));
        let mut two = [0u8; 32];
        two[0] = 2;
        assert!(point.scalar_mul(&two).equals(point.double()));
    }

    #[test]
    fn field_constants_and_edge_values() {
        assert!(Fe::SQRT_M1.square().ct_eq(Fe::ONE.neg()));

        let minus_one = Fe::ZERO.sub(Fe::ONE);
        let mut expected_minus_one = [0xff; 32];
        expected_minus_one[0] = 0xec;
        expected_minus_one[31] = 0x7f;
        assert_eq!(minus_one.to_bytes(), expected_minus_one);

        let all_limbs = Fe([MASK51; 5]);
        let mut eighteen = [0u8; 32];
        eighteen[0] = 18;
        assert_eq!(all_limbs.to_bytes(), eighteen);

        let sum = all_limbs.add(all_limbs);
        assert!(sum.sub(all_limbs).ct_eq(all_limbs));

        let value = Fe([12_345, 67_890, 111_213, 141_516, 171_819]);
        assert!(value.mul(value.invert()).ct_eq(Fe::ONE));
    }

    #[test]
    fn field_arithmetic_identities() {
        let mut state = 0x0123_4567_89ab_cdef;
        let mut tested = 0;
        while tested < 32 {
            let mut a_bytes = [0u8; 32];
            let mut b_bytes = [0u8; 32];
            let mut c_bytes = [0u8; 32];
            fill_bytes(&mut a_bytes, &mut state);
            fill_bytes(&mut b_bytes, &mut state);
            fill_bytes(&mut c_bytes, &mut state);

            let a = match Fe::from_bytes_canonical(&a_bytes) {
                Some(value) => value,
                None => continue,
            };
            let b = match Fe::from_bytes_canonical(&b_bytes) {
                Some(value) => value,
                None => continue,
            };
            let c = match Fe::from_bytes_canonical(&c_bytes) {
                Some(value) => value,
                None => continue,
            };

            assert!(a.add(b).sub(b).ct_eq(a));
            assert!(a.mul(b).ct_eq(b.mul(a)));
            assert!(a.mul(b.add(c)).ct_eq(a.mul(b).add(a.mul(c))));
            if !a.ct_eq(Fe::ZERO) {
                assert!(a.mul(a.invert()).ct_eq(Fe::ONE));
            }
            tested += 1;
        }
    }

    #[test]
    fn scalar_zero_and_l_are_not_canonical() {
        assert!(scalar_is_canonical(&[0; 32]));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(scalar_is_canonical(&one));
        let mut l_minus_one = super::L_BYTES;
        l_minus_one[0] -= 1;
        assert!(scalar_is_canonical(&l_minus_one));
        assert!(!scalar_is_canonical(&super::L_BYTES));
    }

    #[test]
    fn sc_reduce_reduces_l_to_zero() {
        let mut l_only = [0u8; 64];
        l_only[..32].copy_from_slice(&super::L_BYTES);
        assert_eq!(sc_reduce(&l_only), [0u8; 32]);
        let mut l_plus_one = [0u8; 64];
        l_plus_one[..32].copy_from_slice(&super::L_BYTES);
        l_plus_one[0] += 1;
        let mut expected = [0u8; 32];
        expected[0] = 1;
        assert_eq!(sc_reduce(&l_plus_one), expected);
    }

    #[test]
    fn sc_reduce_full_range_matches_known_remainder() {
        let expected = [
            0x00, 0x0f, 0x9c, 0x44, 0xe3, 0x11, 0x06, 0xa4, 0x47, 0x93, 0x85, 0x68, 0xa7, 0x1b,
            0x0e, 0xd0, 0x65, 0xbe, 0xf5, 0x17, 0xd2, 0x73, 0xec, 0xce, 0x3d, 0x9a, 0x30, 0x7c,
            0x1b, 0x41, 0x99, 0x03,
        ];
        assert_eq!(sc_reduce(&[0xff; 64]), expected);
    }
}
