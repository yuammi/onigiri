use std::time::{SystemTime, UNIX_EPOCH};

use cfm_domain::error::{AppError, ErrorCode};
use cfm_domain::models::{ParsedOtpAuth, TotpAlgorithm, TotpCode};
use data_encoding::BASE32_NOPAD;
use hmac::{EagerHash, Hmac, KeyInit as MacKeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;
use zeroize::Zeroizing;

use crate::secret::{internal_err, RedactedSecret};

/// Internal parsed `otpauth://totp/...` result keeping the Base32 secret inside
/// `RedactedSecret` so `Debug` and `Display` always print `"[REDACTED]"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOtpAuthSecret {
    pub label: Option<String>,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
    pub secret: RedactedSecret,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u32,
}

impl ParsedOtpAuthSecret {
    /// Converts into the serializable IPC DTO (`cfm_domain::models::ParsedOtpAuth`).
    pub fn into_domain_dto(self) -> ParsedOtpAuth {
        ParsedOtpAuth {
            label: self.label,
            issuer: self.issuer,
            account_name: self.account_name,
            secret_base32: self.secret.expose_secret().to_string(),
            algorithm: self.algorithm,
            digits: self.digits,
            period: self.period,
        }
    }
}

/// Normalizes a user-supplied Base32 TOTP secret (stripping ASCII whitespace, hyphens,
/// and trailing `=` padding, uppercasing) and validates that it decodes to non-empty bytes.
pub fn normalize_base32_secret(input: &str) -> Result<RedactedSecret, AppError> {
    let mut cleaned = Zeroizing::new(String::with_capacity(input.len()));
    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        cleaned.push(ch.to_ascii_uppercase());
    }
    let trimmed = cleaned.trim_end_matches('=');
    if trimmed.is_empty() {
        return Err(AppError::new(ErrorCode::InvalidTotpSecret));
    }

    let decoded = Zeroizing::new(
        BASE32_NOPAD
            .decode(trimmed.as_bytes())
            .map_err(|_| AppError::new(ErrorCode::InvalidTotpSecret))?,
    );
    if decoded.is_empty() {
        return Err(AppError::new(ErrorCode::InvalidTotpSecret));
    }

    Ok(RedactedSecret::new(trimmed.to_string()))
}

/// Decodes a Base32 TOTP secret (accepting lowercase, spaces, hyphens, and trailing `=`)
/// into zeroizing raw key bytes.
pub fn decode_base32_secret(input: &str) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let normalized = normalize_base32_secret(input)?;
    let decoded = BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|_| AppError::new(ErrorCode::InvalidTotpSecret))?;
    if decoded.is_empty() {
        return Err(AppError::new(ErrorCode::InvalidTotpSecret));
    }
    Ok(Zeroizing::new(decoded))
}

fn hotp_digest<D: EagerHash>(key: &[u8], counter: u64, digits: u8) -> Result<String, AppError> {
    let mut mac = <Hmac<D> as MacKeyInit>::new_from_slice(key)
        .map_err(|_| internal_err("hmac_init_failed"))?;
    mac.update(&counter.to_be_bytes());
    let result = mac.finalize().into_bytes();

    let offset = usize::from(result[result.len() - 1] & 0x0f);
    let binary = (u32::from(result[offset] & 0x7f) << 24)
        | (u32::from(result[offset + 1]) << 16)
        | (u32::from(result[offset + 2]) << 8)
        | u32::from(result[offset + 3]);

    let modulo = 10u32.pow(u32::from(digits));
    let otp = binary % modulo;
    Ok(format!("{otp:0width$}", width = usize::from(digits)))
}

/// Generates an RFC 6238 TOTP code directly from raw secret key bytes.
pub fn generate_totp_raw(
    key: &[u8],
    algorithm: TotpAlgorithm,
    digits: u8,
    period: u32,
    unix_timestamp_secs: u64,
) -> Result<TotpCode, AppError> {
    if key.is_empty() || !matches!(digits, 6 | 8) || period == 0 {
        return Err(AppError::new(ErrorCode::InvalidTotpSecret));
    }

    let period_u64 = u64::from(period);
    let counter = unix_timestamp_secs / period_u64;
    let remaining_seconds = period - ((unix_timestamp_secs % period_u64) as u32);

    let code = match algorithm {
        TotpAlgorithm::Sha1 => hotp_digest::<Sha1>(key, counter, digits)?,
        TotpAlgorithm::Sha256 => hotp_digest::<Sha256>(key, counter, digits)?,
        TotpAlgorithm::Sha512 => hotp_digest::<Sha512>(key, counter, digits)?,
    };

    Ok(TotpCode {
        code,
        remaining_seconds,
        period,
    })
}

/// Generates an RFC 6238 TOTP code from a Base32-encoded secret at a specific Unix timestamp.
pub fn generate_totp_at(
    secret_base32: &str,
    algorithm: TotpAlgorithm,
    digits: u8,
    period: u32,
    unix_timestamp_secs: u64,
) -> Result<TotpCode, AppError> {
    let key = decode_base32_secret(secret_base32)?;
    generate_totp_raw(&key, algorithm, digits, period, unix_timestamp_secs)
}

/// Generates an RFC 6238 TOTP code from a Base32-encoded secret at the current UTC clock.
pub fn generate_totp_now(
    secret_base32: &str,
    algorithm: TotpAlgorithm,
    digits: u8,
    period: u32,
) -> Result<TotpCode, AppError> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AppError::new(ErrorCode::InternalError).with_param("detail", "system_clock"))?
        .as_secs();
    generate_totp_at(secret_base32, algorithm, digits, period, now_secs)
}

/// RFC 3986 percent-decoder for URL path segments.
/// Deliberately preserves literal `'+'` characters (unlike `application/x-www-form-urlencoded`)
/// so email labels such as `Google:alex+ads@gmail.com` stay intact.
fn percent_decode_path(input: &str) -> Result<String, AppError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(AppError::new(ErrorCode::InvalidTotpSecret));
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| AppError::new(ErrorCode::InvalidTotpSecret))?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| AppError::new(ErrorCode::InvalidTotpSecret))?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| AppError::new(ErrorCode::InvalidTotpSecret))
}

/// Parses an `otpauth://totp/...` URI into a [`ParsedOtpAuthSecret`].
pub fn parse_otpauth_uri(uri: &str) -> Result<ParsedOtpAuthSecret, AppError> {
    let parsed = Url::parse(uri.trim()).map_err(|_| AppError::new(ErrorCode::InvalidTotpSecret))?;
    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(AppError::new(ErrorCode::InvalidTotpSecret));
    }
    match parsed.host_str() {
        Some(host) if host.eq_ignore_ascii_case("totp") => {}
        _ => return Err(AppError::new(ErrorCode::InvalidTotpSecret)),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.port().is_some() {
        return Err(AppError::new(ErrorCode::InvalidTotpSecret));
    }

    let raw_label = parsed.path().trim_start_matches('/');
    let decoded_label = if raw_label.is_empty() {
        None
    } else {
        let s = percent_decode_path(raw_label)?;
        if s.trim().is_empty() {
            None
        } else {
            Some(s)
        }
    };

    let (mut issuer, account_name) = match decoded_label.as_deref() {
        Some(lbl) => {
            if let Some((iss, acct)) = lbl.split_once(':') {
                let iss = iss.trim();
                let acct = acct.trim();
                (
                    (!iss.is_empty()).then(|| iss.to_string()),
                    (!acct.is_empty()).then(|| acct.to_string()),
                )
            } else {
                let acct = lbl.trim();
                (None, (!acct.is_empty()).then(|| acct.to_string()))
            }
        }
        None => (None, None),
    };

    let mut secret: Option<RedactedSecret> = None;
    let mut algorithm: Option<TotpAlgorithm> = None;
    let mut digits: Option<u8> = None;
    let mut period: Option<u32> = None;

    for (key, value) in parsed.query_pairs() {
        match key.to_ascii_lowercase().as_str() {
            "secret" => {
                if secret.is_some() {
                    return Err(AppError::new(ErrorCode::InvalidTotpSecret));
                }
                secret = Some(normalize_base32_secret(&value)?);
            }
            "issuer" => {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    issuer = Some(trimmed.to_string());
                }
            }
            "algorithm" => {
                if algorithm.is_some() {
                    return Err(AppError::new(ErrorCode::InvalidTotpSecret));
                }
                algorithm = Some(value.parse::<TotpAlgorithm>()?);
            }
            "digits" => {
                if digits.is_some() {
                    return Err(AppError::new(ErrorCode::InvalidTotpSecret));
                }
                let parsed_digits: u8 = value
                    .trim()
                    .parse()
                    .map_err(|_| AppError::new(ErrorCode::InvalidTotpSecret))?;
                if !matches!(parsed_digits, 6 | 8) {
                    return Err(AppError::new(ErrorCode::InvalidTotpSecret));
                }
                digits = Some(parsed_digits);
            }
            "period" => {
                if period.is_some() {
                    return Err(AppError::new(ErrorCode::InvalidTotpSecret));
                }
                let parsed_period: u32 = value
                    .trim()
                    .parse()
                    .map_err(|_| AppError::new(ErrorCode::InvalidTotpSecret))?;
                if parsed_period == 0 {
                    return Err(AppError::new(ErrorCode::InvalidTotpSecret));
                }
                period = Some(parsed_period);
            }
            _ => {}
        }
    }

    let secret = secret.ok_or_else(|| AppError::new(ErrorCode::InvalidTotpSecret))?;

    Ok(ParsedOtpAuthSecret {
        label: decoded_label,
        issuer,
        account_name,
        secret,
        algorithm: algorithm.unwrap_or(TotpAlgorithm::Sha1),
        digits: digits.unwrap_or(6),
        period: period.unwrap_or(30),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED_SHA1: &[u8] = b"12345678901234567890";
    const SEED_SHA256: &[u8] = b"12345678901234567890123456789012";
    const SEED_SHA512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    const B32_SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const B32_SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
    const B32_SHA512: &str =
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

    #[test]
    fn rfc_6238_appendix_b_all_18_test_vectors() {
        let vectors: &[(u64, u32, &str, &str, &str)] = &[
            (59, 1, "94287082", "46119246", "90693936"),
            (1_111_111_109, 1, "07081804", "68084774", "25091201"),
            (1_111_111_111, 29, "14050471", "67062674", "99943326"),
            (1_234_567_890, 30, "89005924", "91819424", "93441116"),
            (2_000_000_000, 10, "69279037", "90698825", "38618901"),
            (20_000_000_000, 10, "65353130", "77737706", "47863826"),
        ];

        for &(ts, expected_rem, exp_sha1, exp_sha256, exp_sha512) in vectors {
            // Raw seed tests
            let r1 = generate_totp_raw(SEED_SHA1, TotpAlgorithm::Sha1, 8, 30, ts).unwrap();
            assert_eq!(r1.code, exp_sha1);
            assert_eq!(r1.remaining_seconds, expected_rem);
            assert_eq!(r1.period, 30);

            let r256 = generate_totp_raw(SEED_SHA256, TotpAlgorithm::Sha256, 8, 30, ts).unwrap();
            assert_eq!(r256.code, exp_sha256);
            assert_eq!(r256.remaining_seconds, expected_rem);

            let r512 = generate_totp_raw(SEED_SHA512, TotpAlgorithm::Sha512, 8, 30, ts).unwrap();
            assert_eq!(r512.code, exp_sha512);
            assert_eq!(r512.remaining_seconds, expected_rem);

            // Base32 tests
            let b1 = generate_totp_at(B32_SHA1, TotpAlgorithm::Sha1, 8, 30, ts).unwrap();
            assert_eq!(b1.code, exp_sha1);
            let b256 = generate_totp_at(B32_SHA256, TotpAlgorithm::Sha256, 8, 30, ts).unwrap();
            assert_eq!(b256.code, exp_sha256);
            let b512 = generate_totp_at(B32_SHA512, TotpAlgorithm::Sha512, 8, 30, ts).unwrap();
            assert_eq!(b512.code, exp_sha512);
        }
    }

    #[test]
    fn forgiving_base32_normalization_and_validation() {
        let norm = normalize_base32_secret("  jbsw-y3dp ehpk 3pxp==== \n").unwrap();
        assert_eq!(norm.expose_secret(), "JBSWY3DPEHPK3PXP");

        // Verify invalid inputs rejected
        for bad in ["", "   ", "====", "JBSW=Y3DP", "0189INVALID", "JBSW!@#"] {
            assert_eq!(
                decode_base32_secret(bad).unwrap_err().code,
                ErrorCode::InvalidTotpSecret
            );
        }

        // Invalid digits / period
        for bad_digits in [0, 5, 7, 9] {
            assert_eq!(
                generate_totp_at("JBSWY3DPEHPK3PXP", TotpAlgorithm::Sha1, bad_digits, 30, 59)
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidTotpSecret
            );
        }
        assert_eq!(
            generate_totp_at("JBSWY3DPEHPK3PXP", TotpAlgorithm::Sha1, 6, 0, 59)
                .unwrap_err()
                .code,
            ErrorCode::InvalidTotpSecret
        );
    }

    #[test]
    fn remaining_seconds_boundaries() {
        assert_eq!(
            generate_totp_at("JBSWY3DPEHPK3PXP", TotpAlgorithm::Sha1, 6, 30, 0)
                .unwrap()
                .remaining_seconds,
            30
        );
        assert_eq!(
            generate_totp_at("JBSWY3DPEHPK3PXP", TotpAlgorithm::Sha1, 6, 30, 29)
                .unwrap()
                .remaining_seconds,
            1
        );
        assert_eq!(
            generate_totp_at("JBSWY3DPEHPK3PXP", TotpAlgorithm::Sha1, 6, 30, 30)
                .unwrap()
                .remaining_seconds,
            30
        );
    }

    #[test]
    fn parse_otpauth_uri_handles_standard_plus_emails_and_rejects_invalid() {
        let uri = "otpauth://totp/Google:alex+ads@gmail.com?secret=jbsw-y3dp+ehpk&issuer=GoogleWorkspace&algorithm=SHA256&digits=8&period=60";
        let uri_clean = "otpauth://totp/Google:alex+ads@gmail.com?secret=jbsw-y3dp%20ehpk%203pxp&issuer=GoogleWorkspace&algorithm=SHA256&digits=8&period=60";
        assert!(parse_otpauth_uri(uri).is_err());

        let parsed = parse_otpauth_uri(uri_clean).unwrap();
        assert_eq!(parsed.label.as_deref(), Some("Google:alex+ads@gmail.com"));
        assert_eq!(parsed.issuer.as_deref(), Some("GoogleWorkspace"));
        assert_eq!(parsed.account_name.as_deref(), Some("alex+ads@gmail.com"));
        assert_eq!(parsed.secret.expose_secret(), "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 60);

        // Debug redacts secret
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
        assert!(dbg.contains("[REDACTED]"));

        // Convert to IPC DTO
        let dto = parsed.into_domain_dto();
        assert_eq!(dto.secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(dto.issuer.as_deref(), Some("GoogleWorkspace"));

        // Percent-encoded plus & at-sign
        let encoded_uri = "otpauth://totp/Google%3Aalex%2Bads%40gmail.com?secret=JBSWY3DPEHPK3PXP";
        let p2 = parse_otpauth_uri(encoded_uri).unwrap();
        assert_eq!(p2.issuer.as_deref(), Some("Google"));
        assert_eq!(p2.account_name.as_deref(), Some("alex+ads@gmail.com"));
        assert_eq!(p2.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(p2.digits, 6);
        assert_eq!(p2.period, 30);

        // Invalid URIs rejected
        for bad in [
            "otpauth://hotp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP&counter=1",
            "https://totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/Google:a@b.com?issuer=Google",
            "otpauth://totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
            "otpauth://totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP&digits=7",
            "otpauth://totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP&period=0",
            // Authority userinfo & port rejected
            "otpauth://attacker@totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP",
            "otpauth://attacker:pass@totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp:8080/Google:a@b.com?secret=JBSWY3DPEHPK3PXP",
            "otpauth://attacker:pass@totp:8080/Google:a@b.com?secret=JBSWY3DPEHPK3PXP",
            // Duplicate security-critical query parameters rejected
            "otpauth://totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP&secret=AAAAAAAAAAAAAAAA",
            "otpauth://totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP&SECRET=AAAAAAAAAAAAAAAA",
            "otpauth://totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&algorithm=SHA256",
            "otpauth://totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP&digits=6&digits=8",
            "otpauth://totp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP&period=30&period=60",
        ] {
            assert_eq!(
                parse_otpauth_uri(bad).unwrap_err().code,
                ErrorCode::InvalidTotpSecret,
                "expected InvalidTotpSecret for {bad}"
            );
        }
    }
}
