//! Cryptographic primitives, dual-mode Vault key management, RFC 6238 TOTP,
//! secret redaction types, and `.onp` archive encryption for Onigiri.

pub mod aead;
pub mod archive;
pub mod secret;
pub mod totp;
pub mod vault;

pub use aead::{
    decrypt_aead, decrypt_aead_with_aad, decrypt_string, encrypt_aead, encrypt_aead_with_aad,
    encrypt_string, AEAD_FORMAT_VERSION, AEAD_HEADER_LEN, AEAD_MIN_CIPHERTEXT_LEN, AEAD_TAG_LEN,
};
pub use archive::{
    CfmpCipher, CfmpHeaderInfo, CFMP_DEFAULT_STREAM_CHUNK_SIZE, CFMP_ENCRYPTED_HEADER_LEN,
    CFMP_MAGIC, CFMP_MAGIC_V2, CFMP_MAX_STREAM_CHUNK_SIZE, CFMP_MIN_ENCRYPTED_LEN,
    CFMP_MIN_STREAM_CHUNK_SIZE, CFMP_MODE_ENCRYPTED, CFMP_MODE_PLAINTEXT, CFMP_PLAIN_HEADER_LEN,
    CFMP_STREAM_NONCE_LEN, CFMP_V2_ENCRYPTED_HEADER_LEN, CFMP_V2_MIN_ENCRYPTED_LEN,
};
pub use cfm_domain::models::{ParsedOtpAuth, TotpAlgorithm, TotpCode, VaultKeyStorage};
pub use secret::{
    generate_random_key, generate_random_salt, RedactedBytes, RedactedSecret, SecretKey, KEY_LEN,
    NONCE_LEN, REDACTED_PLACEHOLDER, SALT_LEN, TAG_LEN,
};
pub use totp::{
    decode_base32_secret, generate_totp_at, generate_totp_now, generate_totp_raw,
    normalize_base32_secret, parse_otpauth_uri, ParsedOtpAuthSecret,
};
pub use vault::{
    Argon2KdfParams, DekStorage, FileDekStorage, InMemoryDekStorage, OsKeyringDekStorage,
    VaultArgon2Meta, VaultManager, VaultMeta, DEFAULT_ARGON2_M_KIB, DEFAULT_ARGON2_P_COST,
    DEFAULT_ARGON2_T_COST, MIN_MASTER_PASSWORD_LEN, VAULT_KEY_FILENAME, VAULT_META_FILENAME,
    VAULT_META_SCHEMA_VERSION,
};
