// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use crate::KmaError;

/// Length of the Ed25519 signature bytes.
pub const KMA_SIGNATURE_BYTES: usize = 64;
/// Length of the key identifier.
pub const KMA_KEY_ID_LEN: usize = 16;
/// Total size of the `.kma.signature` payload.
pub const KMA_SIGNATURE_LEN: usize = KMA_SIGNATURE_BYTES + KMA_KEY_ID_LEN;

/// Signature envelope extracted from `.kma.signature`.
///
/// This type only validates presence, size and field split. It does not
/// perform Ed25519 verification; that belongs to KMA-M1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature<'a> {
    /// Raw Ed25519 signature (64 bytes).
    pub signature: &'a [u8; KMA_SIGNATURE_BYTES],
    /// Key identifier used by policy to select a public key.
    pub key_id: [u8; KMA_KEY_ID_LEN],
}

pub(crate) fn parse_signature(data: &[u8]) -> Result<Signature<'_>, KmaError> {
    if data.len() != KMA_SIGNATURE_LEN {
        return Err(KmaError::BadSignatureSize { actual: data.len() });
    }
    let signature: &[u8; KMA_SIGNATURE_BYTES] = data
        .get(..KMA_SIGNATURE_BYTES)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(KmaError::Truncated)?;
    let key_id: &[u8; KMA_KEY_ID_LEN] = data
        .get(KMA_SIGNATURE_BYTES..KMA_SIGNATURE_LEN)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(KmaError::Truncated)?;
    Ok(Signature {
        signature,
        key_id: *key_id,
    })
}

#[cfg(test)]
mod tests {
    use super::{KMA_KEY_ID_LEN, KMA_SIGNATURE_BYTES, KMA_SIGNATURE_LEN};

    #[test]
    fn signature_envelope_is_80_bytes() {
        assert_eq!(KMA_SIGNATURE_BYTES, 64);
        assert_eq!(KMA_KEY_ID_LEN, 16);
        assert_eq!(KMA_SIGNATURE_LEN, 80);
    }
}
