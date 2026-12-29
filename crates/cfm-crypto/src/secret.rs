use std::fmt;

use cfm_domain::error::{AppError, ErrorCode};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const SALT_LEN: usize = 16;
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// 256-bit symmetric key wrapped in `Zeroizing` so stack/heap memory is wiped on drop.
pub type SecretKey = Zeroizing<[u8; KEY_LEN]>;

/// UTF-8 secret wrapper that zeroes memory on drop, uses constant-time equality,
/// redacts both `Debug` and `Display`, and deliberately does NOT implement `Serialize`.
#[derive(Clone)]
pub struct RedactedSecret {
    inner: Zeroizing<String>,
}

impl RedactedSecret {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: Zeroizing::new(value.into()),
        }
    }

    pub fn expose_secret(&self) -> &str {
        self.inner.as_str()
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl From<String> for RedactedSecret {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for RedactedSecret {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl PartialEq for RedactedSecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.inner.as_bytes().ct_eq(other.inner.as_bytes()))
    }
}

impl Eq for RedactedSecret {}

impl ZeroizeOnDrop for RedactedSecret {}

/// Binary secret wrapper that zeroes memory on drop, uses constant-time equality,
/// redacts both `Debug` and `Display` without leaking byte length, and omits `Serialize`.
#[derive(Clone)]
pub struct RedactedBytes {
    inner: Zeroizing<Vec<u8>>,
}

impl RedactedBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            inner: Zeroizing::new(bytes),
        }
    }

    pub fn from_slice(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }

    pub fn expose_bytes(&self) -> &[u8] {
        self.inner.as_slice()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl From<Vec<u8>> for RedactedBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl fmt::Debug for RedactedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl fmt::Display for RedactedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl PartialEq for RedactedBytes {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.inner.as_slice().ct_eq(other.inner.as_slice()))
    }
}

impl Eq for RedactedBytes {}

impl ZeroizeOnDrop for RedactedBytes {}

pub(crate) fn internal_err(detail: &str) -> AppError {
    AppError::new(ErrorCode::InternalError).with_param("detail", detail)
}

/// Generates a cryptographically secure random 256-bit key.
pub fn generate_random_key() -> Result<SecretKey, AppError> {
    let mut raw = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(&mut *raw).map_err(|_| internal_err("csprng_failed"))?;
    Ok(raw)
}

/// Generates a cryptographically secure random 128-bit salt.
pub fn generate_random_salt() -> Result<[u8; SALT_LEN], AppError> {
    let mut raw = [0u8; SALT_LEN];
    getrandom::fill(&mut raw).map_err(|_| internal_err("csprng_failed"))?;
    Ok(raw)
}

pub(crate) fn generate_random_hex8() -> Result<String, AppError> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|_| internal_err("csprng_failed"))?;
    Ok(data_encoding::HEXLOWER.encode(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_secret_hides_value_in_debug_and_display() {
        let secret = RedactedSecret::new("my-top-secret-password-999");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert!(!format!("{secret:?}").contains("my-top-secret"));
        assert!(!format!("{secret}").contains("my-top-secret"));
        assert_eq!(secret.expose_secret(), "my-top-secret-password-999");
        assert_eq!(secret.len(), 26);
        assert!(!secret.is_empty());
    }

    #[test]
    fn redacted_bytes_hides_value_and_length() {
        let bytes = RedactedBytes::from_slice(b"\xde\xad\xbe\xefsecret");
        assert_eq!(format!("{bytes:?}"), "[REDACTED]");
        assert_eq!(format!("{bytes}"), "[REDACTED]");
        assert_eq!(bytes.expose_bytes(), b"\xde\xad\xbe\xefsecret");
        assert_eq!(bytes.len(), 10);
        assert!(!bytes.is_empty());
    }

    #[test]
    fn constant_time_equality_works_for_equal_and_unequal_secrets() {
        assert_eq!(RedactedSecret::from("alpha"), RedactedSecret::from("alpha"));
        assert_ne!(RedactedSecret::from("alpha"), RedactedSecret::from("alphb"));
        assert_ne!(
            RedactedSecret::from("alpha"),
            RedactedSecret::from("alpha-long")
        );

        assert_eq!(
            RedactedBytes::from_slice(b"1234"),
            RedactedBytes::from_slice(b"1234")
        );
        assert_ne!(
            RedactedBytes::from_slice(b"1234"),
            RedactedBytes::from_slice(b"1235")
        );
        assert_ne!(
            RedactedBytes::from_slice(b"1234"),
            RedactedBytes::from_slice(b"12345")
        );
    }

    #[test]
    fn csprng_helpers_generate_distinct_non_zero_material() {
        let k1 = generate_random_key().unwrap();
        let k2 = generate_random_key().unwrap();
        assert_ne!(*k1, [0u8; KEY_LEN]);
        assert_ne!(*k2, [0u8; KEY_LEN]);
        assert_ne!(*k1, *k2);

        let s1 = generate_random_salt().unwrap();
        let s2 = generate_random_salt().unwrap();
        assert_ne!(s1, [0u8; SALT_LEN]);
        assert_ne!(s2, [0u8; SALT_LEN]);
        assert_ne!(s1, s2);
    }
}
