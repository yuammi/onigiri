use cfm_domain::error::{AppError, ErrorCode};
use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::secret::{internal_err, RedactedSecret, KEY_LEN, NONCE_LEN, TAG_LEN};

pub const AEAD_FORMAT_VERSION: u8 = 0x01;
pub const AEAD_HEADER_LEN: usize = 1 + NONCE_LEN;
pub const AEAD_TAG_LEN: usize = TAG_LEN;
pub const AEAD_MIN_CIPHERTEXT_LEN: usize = AEAD_HEADER_LEN + AEAD_TAG_LEN;

fn build_effective_aad(aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + aad.len());
    out.push(AEAD_FORMAT_VERSION);
    out.extend_from_slice(aad);
    out
}

/// Encrypts `plaintext` with `XChaCha20-Poly1305` and empty caller AAD.
/// Wire layout: `version(1B = 0x01) || nonce(24B) || ciphertext || tag(16B)`.
pub fn encrypt_aead(dek: &[u8; KEY_LEN], plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
    encrypt_aead_with_aad(dek, plaintext, b"")
}

/// Decrypts a blob produced by [`encrypt_aead`] into a `Zeroizing<Vec<u8>>`.
pub fn decrypt_aead(dek: &[u8; KEY_LEN], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, AppError> {
    decrypt_aead_with_aad(dek, blob, b"")
}

/// Encrypts `plaintext` with `XChaCha20-Poly1305` binding both format version `0x01`
/// and caller-supplied `aad` into Poly1305 authentication.
pub fn encrypt_aead_with_aad(
    dek: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AppError> {
    let nonce = XNonce::try_generate().map_err(|_| internal_err("csprng_failed"))?;
    let cipher = XChaCha20Poly1305::new(dek.into());
    let effective_aad = build_effective_aad(aad);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &effective_aad,
            },
        )
        .map_err(|_| internal_err("aead_encrypt_failed"))?;

    let mut out = Vec::with_capacity(AEAD_HEADER_LEN + ciphertext.len());
    out.push(AEAD_FORMAT_VERSION);
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a blob produced by [`encrypt_aead_with_aad`], authenticating both
/// format version `0x01` and caller-supplied `aad`.
pub fn decrypt_aead_with_aad(
    dek: &[u8; KEY_LEN],
    blob: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    if blob.len() < AEAD_MIN_CIPHERTEXT_LEN || blob[0] != AEAD_FORMAT_VERSION {
        return Err(AppError::new(ErrorCode::DecryptionFailed));
    }

    let nonce = XNonce::try_from(&blob[1..AEAD_HEADER_LEN])
        .map_err(|_| AppError::new(ErrorCode::DecryptionFailed))?;
    let cipher = XChaCha20Poly1305::new(dek.into());
    let effective_aad = build_effective_aad(aad);

    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &blob[AEAD_HEADER_LEN..],
                aad: &effective_aad,
            },
        )
        .map_err(|_| AppError::new(ErrorCode::DecryptionFailed))?;

    Ok(Zeroizing::new(plaintext))
}

/// Encrypts a UTF-8 string using [`encrypt_aead`].
pub fn encrypt_string(dek: &[u8; KEY_LEN], plaintext: &str) -> Result<Vec<u8>, AppError> {
    encrypt_aead(dek, plaintext.as_bytes())
}

/// Decrypts an AEAD blob into a [`RedactedSecret`] without leaving unzeroized UTF-8 copies.
pub fn decrypt_string(dek: &[u8; KEY_LEN], blob: &[u8]) -> Result<RedactedSecret, AppError> {
    let mut pt = decrypt_aead(dek, blob)?;
    let raw = std::mem::take(&mut *pt);
    match String::from_utf8(raw) {
        Ok(s) => Ok(RedactedSecret::new(s)),
        Err(err) => {
            let _wiped = Zeroizing::new(err.into_bytes());
            Err(AppError::new(ErrorCode::DecryptionFailed))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::generate_random_key;

    #[test]
    fn round_trip_empty_binary_and_unicode_strings() {
        let key = generate_random_key().unwrap();

        let empty_ct = encrypt_aead(&key, b"").unwrap();
        assert_eq!(empty_ct.len(), AEAD_MIN_CIPHERTEXT_LEN);
        assert_eq!(empty_ct[0], AEAD_FORMAT_VERSION);
        let empty_pt = decrypt_aead(&key, &empty_ct).unwrap();
        assert!(empty_pt.is_empty());

        let binary = vec![0u8, 1, 2, 255, 128, 42, 99];
        let bin_ct = encrypt_aead(&key, &binary).unwrap();
        let bin_pt = decrypt_aead(&key, &bin_ct).unwrap();
        assert_eq!(&*bin_pt, &binary);

        let unicode = "P@ssw0rd-中文-🦊-🔑";
        let str_ct = encrypt_string(&key, unicode).unwrap();
        let str_pt = decrypt_string(&key, &str_ct).unwrap();
        assert_eq!(str_pt.expose_secret(), unicode);
    }

    #[test]
    fn encrypting_identical_plaintext_uses_unique_nonces() {
        let key = generate_random_key().unwrap();
        let c1 = encrypt_aead(&key, b"same-secret").unwrap();
        let c2 = encrypt_aead(&key, b"same-secret").unwrap();
        assert_ne!(c1, c2);
        assert_ne!(&c1[1..AEAD_HEADER_LEN], &c2[1..AEAD_HEADER_LEN]);
    }

    #[test]
    fn tamper_and_key_mismatch_are_rejected() {
        let key = generate_random_key().unwrap();
        let wrong_key = generate_random_key().unwrap();
        let blob = encrypt_aead_with_aad(&key, b"proxy-password", b"ctx-a").unwrap();

        // Wrong key
        assert_eq!(
            decrypt_aead_with_aad(&wrong_key, &blob, b"ctx-a")
                .unwrap_err()
                .code,
            ErrorCode::DecryptionFailed
        );

        // Wrong AAD
        assert_eq!(
            decrypt_aead_with_aad(&key, &blob, b"ctx-b")
                .unwrap_err()
                .code,
            ErrorCode::DecryptionFailed
        );

        // Truncated below minimum 41 bytes
        assert_eq!(
            decrypt_aead_with_aad(&key, &blob[..AEAD_MIN_CIPHERTEXT_LEN - 1], b"ctx-a")
                .unwrap_err()
                .code,
            ErrorCode::DecryptionFailed
        );

        // Flipped version byte
        let mut bad_ver = blob.clone();
        bad_ver[0] ^= 0x01;
        assert_eq!(
            decrypt_aead_with_aad(&key, &bad_ver, b"ctx-a")
                .unwrap_err()
                .code,
            ErrorCode::DecryptionFailed
        );

        // Flipped nonce bit
        let mut bad_nonce = blob.clone();
        bad_nonce[5] ^= 0x80;
        assert_eq!(
            decrypt_aead_with_aad(&key, &bad_nonce, b"ctx-a")
                .unwrap_err()
                .code,
            ErrorCode::DecryptionFailed
        );

        // Flipped ciphertext bit
        let mut bad_ct = blob.clone();
        bad_ct[AEAD_HEADER_LEN] ^= 0x01;
        assert_eq!(
            decrypt_aead_with_aad(&key, &bad_ct, b"ctx-a")
                .unwrap_err()
                .code,
            ErrorCode::DecryptionFailed
        );

        // Flipped authentication tag bit
        let mut bad_tag = blob.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert_eq!(
            decrypt_aead_with_aad(&key, &bad_tag, b"ctx-a")
                .unwrap_err()
                .code,
            ErrorCode::DecryptionFailed
        );
    }

    #[test]
    fn decrypt_string_rejects_invalid_utf8() {
        let key = generate_random_key().unwrap();
        let blob = encrypt_aead(&key, &[0xff, 0xfe, 0xfd]).unwrap();
        let err = decrypt_string(&key, &blob).unwrap_err();
        assert_eq!(err.code, ErrorCode::DecryptionFailed);
    }
}
