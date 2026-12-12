// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use kma::crypto::ed25519::{Ed25519Error, is_valid_public_key, verify, verify_strict};
use kma::crypto::sha512::{Sha512, sha512};

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

fn hex_bytes(text: &str) -> Vec<u8> {
    let mut digits = Vec::new();
    for byte in text.bytes() {
        if !byte.is_ascii_whitespace() {
            digits.push(byte);
        }
    }
    assert_eq!(digits.len() & 1, 0);
    let mut output = Vec::with_capacity(digits.len() / 2);
    let mut index = 0;
    while index < digits.len() {
        output.push((nibble(digits[index]) << 4) | nibble(digits[index + 1]));
        index += 2;
    }
    output
}

fn hex32(text: &str) -> [u8; 32] {
    let bytes = hex_bytes(text);
    assert_eq!(bytes.len(), 32);
    let mut output = [0u8; 32];
    output.copy_from_slice(&bytes);
    output
}

fn hex64(text: &str) -> [u8; 64] {
    let bytes = hex_bytes(text);
    assert_eq!(bytes.len(), 64);
    let mut output = [0u8; 64];
    output.copy_from_slice(&bytes);
    output
}

const L_BYTES: &str = "\
    ed d3 f5 5c 1a 63 12 58 d6 9c f7 a2 de f9 de 14 \
    00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 10";

const TEST1_PUBLIC: &str = "\
    d75a980182b10ab7d54bfed3c964073a \
    0ee172f3daa62325af021a68f707511a";
const TEST1_SIGNATURE: &str = "\
    e5564300c360ac729086e2cc806e828a \
    84877f1eb8e5d974d873e06522490155 \
    5fb8821590a33bacc61e39701cf9b46b \
    d25bf5f0595bbe24655141438e7a100b";

const TEST2_PUBLIC: &str = "\
    3d4017c3e843895a92b70aa74d1b7ebc \
    9c982ccf2ec4968cc0cd55f12af4660c";
const TEST2_MESSAGE: &str = "72";
const TEST2_SIGNATURE: &str = "\
    92a009a9f0d4cab8720e820b5f642540 \
    a2b27b5416503f8fb3762223ebdb69da \
    085ac1e43e15996e458f3613d0f11d8c \
    387b2eaeb4302aeeb00d291612bb0c00";

const TEST3_PUBLIC: &str = "\
    fc51cd8e6218a1a38da47ed00230f058 \
    0816ed13ba3303ac5deb911548908025";
const TEST3_MESSAGE: &str = "af82";
const TEST3_SIGNATURE: &str = "\
    6291d657deec24024827e69c3abe01a3 \
    0ce548a284743a445e3680d7db5ac3ac \
    18ff9b538d16f290ae67f760984dc659 \
    4a7c15e9716ed28dc027beceea1ec40a";

const SHA_ABC_PUBLIC: &str = "\
    ec172b93ad5e563bf4932c70e1245034 \
    c35467ef2efd4d64ebf819683467e2bf";
const SHA_ABC_SIGNATURE: &str = "\
    dc2a4459e7369633a52b1bf277839a00 \
    201009a3efbf3ecb69bea2186c26b589 \
    09351fc9ac90b3ecfdfbc7c66431e030 \
    3dca179c138ac17ad9bef1177331a704";
const SHA_ABC_MESSAGE: &str = "\
    ddaf35a193617abacc417349ae204131 \
    12e6fa4e89a97ea20a9eeee64b55d39a \
    2192992a274fc1a836ba3c23a3feebbd \
    454d4423643ce80e2a9ac94fa54ca49f";

#[test]
fn sha512_empty() {
    assert_eq!(
        sha512(b""),
        hex64(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        )
    );
}

#[test]
fn sha512_abc() {
    assert_eq!(
        sha512(b"abc"),
        hex64(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
}

#[test]
fn sha512_quick_brown_fox() {
    assert_eq!(
        sha512(b"The quick brown fox jumps over the lazy dog"),
        hex64(
            "07e547d9586f6a73f73fbac0435ed76951218fb7d0c8d788a309d785436bbb64\
             2e93a252a954f23912547d1e8a3b5ed6e1bfd7097821233fa0538f3db854fee6"
        )
    );
}

#[test]
fn sha512_official_two_block_message() {
    let message = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
                    hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    assert_eq!(
        sha512(message),
        hex64(
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        )
    );
}

#[test]
fn sha512_padding_boundaries() {
    let cases: [(usize, &str); 5] = [
        (
            111,
            "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef8681819692176\
             0b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
        ),
        (
            112,
            "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32\
             bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca",
        ),
        (
            127,
            "828613968b501dc00a97e08c73b118aa8876c26b8aac93df128502ab360f91ba\
             b50a51e088769a5c1eff4782ace147dce3642554199876374291f5d921629502",
        ),
        (
            128,
            "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a24\
             3667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321",
        ),
        (
            129,
            "4f681e0bd53cda4b5a2041cc8a06f2eabde44fb16c951fbd5b87702f07aeab61\
             1565b19c47fde30587177ebb852e3971bbd8d3fd30da18d71037dfbd98420429",
        ),
    ];
    for (length, expected) in cases {
        let input = vec![b'a'; length];
        assert_eq!(sha512(&input), hex64(expected), "length {length}");
    }
}

#[test]
fn sha512_streaming_matches_one_shot() {
    let input: Vec<u8> = (0..300u32).map(|value| (value % 251) as u8).collect();
    let expected = sha512(&input);

    let mut hasher = Sha512::new();
    for chunk in input.chunks(17) {
        hasher.update(chunk);
    }
    assert_eq!(hasher.finalize(), expected);

    for split in [0, 1, 63, 64, 127, 128, 129, 255, 300] {
        let mut hasher = Sha512::new();
        hasher.update(&input[..split]);
        hasher.update(&input[split..]);
        assert_eq!(hasher.finalize(), expected, "split {split}");
    }
}

#[test]
fn sha512_million_a() {
    let input = vec![b'a'; 1_000_000];
    assert_eq!(
        sha512(&input),
        hex64(
            "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb\
             de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
        )
    );
}

#[test]
fn rfc8032_test1_empty_message() {
    let public_key = hex32(TEST1_PUBLIC);
    let signature = hex64(TEST1_SIGNATURE);
    assert!(verify(&public_key, b"", &signature));
    assert_eq!(verify_strict(&public_key, b"", &signature), Ok(()));
}

#[test]
fn rfc8032_test2_one_byte_message() {
    let public_key = hex32(TEST2_PUBLIC);
    let message = hex_bytes(TEST2_MESSAGE);
    let signature = hex64(TEST2_SIGNATURE);
    assert!(verify(&public_key, &message, &signature));
    assert_eq!(verify_strict(&public_key, &message, &signature), Ok(()));
}

#[test]
fn rfc8032_test3_two_byte_message() {
    let public_key = hex32(TEST3_PUBLIC);
    let message = hex_bytes(TEST3_MESSAGE);
    let signature = hex64(TEST3_SIGNATURE);
    assert!(verify(&public_key, &message, &signature));
    assert_eq!(verify_strict(&public_key, &message, &signature), Ok(()));
}

#[test]
fn rfc8032_sha_abc_message() {
    let public_key = hex32(SHA_ABC_PUBLIC);
    let message = sha512(b"abc");
    assert_eq!(message, hex64(SHA_ABC_MESSAGE));
    let signature = hex64(SHA_ABC_SIGNATURE);
    assert!(verify(&public_key, &message, &signature));
    assert_eq!(verify_strict(&public_key, &message, &signature), Ok(()));
}

#[test]
fn rejects_altered_signature() {
    let public_key = hex32(TEST1_PUBLIC);
    let mut signature = hex64(TEST1_SIGNATURE);
    signature[63] ^= 1;
    assert!(!verify(&public_key, b"", &signature));
    assert_eq!(
        verify_strict(&public_key, b"", &signature),
        Err(Ed25519Error::VerificationFailed)
    );
}

#[test]
fn rejects_altered_message() {
    let public_key = hex32(TEST2_PUBLIC);
    let signature = hex64(TEST2_SIGNATURE);
    assert!(!verify(&public_key, b"s", &signature));
    assert!(verify_strict(&public_key, b"s", &signature).is_err());
}

#[test]
fn rejects_altered_public_key() {
    let mut public_key = hex32(TEST2_PUBLIC);
    public_key[0] ^= 1;
    let message = hex_bytes(TEST2_MESSAGE);
    let signature = hex64(TEST2_SIGNATURE);
    assert!(!verify(&public_key, &message, &signature));
    assert!(verify_strict(&public_key, &message, &signature).is_err());
}

#[test]
fn rejects_non_canonical_s() {
    let public_key = hex32(TEST1_PUBLIC);
    let mut signature = hex64(TEST1_SIGNATURE);
    signature[32..].copy_from_slice(&hex32(L_BYTES));
    assert!(!verify(&public_key, b"", &signature));
    assert_eq!(
        verify_strict(&public_key, b"", &signature),
        Err(Ed25519Error::NonCanonicalS)
    );

    signature[32..].copy_from_slice(&[0xff; 32]);
    assert_eq!(
        verify_strict(&public_key, b"", &signature),
        Err(Ed25519Error::NonCanonicalS)
    );
}

#[test]
fn rejects_invalid_r_point() {
    let public_key = hex32(TEST1_PUBLIC);

    let mut signature = hex64(TEST1_SIGNATURE);
    signature[..32].copy_from_slice(&[0xff; 32]);
    assert_eq!(
        verify_strict(&public_key, b"", &signature),
        Err(Ed25519Error::InvalidSignaturePoint)
    );

    let mut signature = hex64(TEST1_SIGNATURE);
    signature[..32].fill(0);
    signature[0] = 2;
    assert_eq!(
        verify_strict(&public_key, b"", &signature),
        Err(Ed25519Error::InvalidSignaturePoint)
    );
}

#[test]
fn rejects_all_zero_signature() {
    let public_key = hex32(TEST1_PUBLIC);
    let signature = [0u8; 64];
    assert!(!verify(&public_key, b"", &signature));
    assert_eq!(
        verify_strict(&public_key, b"", &signature),
        Err(Ed25519Error::WeakSignaturePoint)
    );
}

#[test]
fn rejects_small_order_public_key() {
    let mut public_key = [0u8; 32];
    public_key[0] = 1;
    let signature = hex64(TEST1_SIGNATURE);
    assert!(!verify(&public_key, b"", &signature));
    assert_eq!(
        verify_strict(&public_key, b"", &signature),
        Err(Ed25519Error::WeakPublicKey)
    );
}

#[test]
fn rejects_small_order_r() {
    let public_key = hex32(TEST1_PUBLIC);
    let mut signature = hex64(TEST1_SIGNATURE);
    signature[..32].fill(0);
    signature[0] = 1;
    assert!(!verify(&public_key, b"", &signature));
    assert_eq!(
        verify_strict(&public_key, b"", &signature),
        Err(Ed25519Error::WeakSignaturePoint)
    );
}

#[test]
fn validates_canonical_public_keys() {
    assert!(is_valid_public_key(&hex32(TEST1_PUBLIC)));
    assert!(is_valid_public_key(&hex32(TEST2_PUBLIC)));
    assert!(is_valid_public_key(&hex32(TEST3_PUBLIC)));
    assert!(is_valid_public_key(&hex32(SHA_ABC_PUBLIC)));

    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(!is_valid_public_key(&identity));
    assert!(!is_valid_public_key(&[0u8; 32]));
    assert!(!is_valid_public_key(&[0xff; 32]));
}

#[test]
fn rejects_non_canonical_public_key() {
    let public_key = [0xff; 32];
    let signature = hex64(TEST1_SIGNATURE);
    assert_eq!(
        verify_strict(&public_key, b"", &signature),
        Err(Ed25519Error::InvalidPublicKey)
    );
}
