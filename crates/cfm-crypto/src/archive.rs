use std::io::{Cursor, Read, Write};

use aead_stream::{DecryptorBE32, EncryptorBE32};
use cfm_domain::error::{AppError, ErrorCode};
use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::secret::{
    generate_random_salt, internal_err, RedactedSecret, NONCE_LEN, SALT_LEN, TAG_LEN,
};
use crate::vault::Argon2KdfParams;

/// Legacy v1 single-shot archive magic (`ONIP\x01`). Fully supported for reading/decrypting.
pub const CFMP_MAGIC: &[u8; 5] = b"ONIP\x01";
/// Streaming v2 archive magic (`ONIP\x02`, backed by `aead-stream` `EncryptorBE32`/`DecryptorBE32`).
pub const CFMP_MAGIC_V2: &[u8; 5] = b"ONIP\x02";

pub const CFMP_MODE_PLAINTEXT: u8 = 0x00;
pub const CFMP_MODE_ENCRYPTED: u8 = 0x01;
pub const CFMP_PLAIN_HEADER_LEN: usize = 6;
/// `ONIP\x01\x01` header: magic(5) + mode(1) + salt(16) + m(4) + t(4) + p(4) + nonce(24) = 58 bytes.
pub const CFMP_ENCRYPTED_HEADER_LEN: usize = 5 + 1 + SALT_LEN + 4 + 4 + 4 + NONCE_LEN;
pub const CFMP_MIN_ENCRYPTED_LEN: usize = CFMP_ENCRYPTED_HEADER_LEN + TAG_LEN; // 74 bytes

/// STREAM BE32 base nonce length for `XChaCha20Poly1305` (24-byte XNonce minus 5-byte STREAM counter+flag).
pub const CFMP_STREAM_NONCE_LEN: usize = NONCE_LEN - 5; // 19 bytes
/// `ONIP\x02\x01` header: magic(5) + mode(1) + salt(16) + m(4) + t(4) + p(4) + chunk_size(4) + stream_nonce(19) = 57 bytes.
pub const CFMP_V2_ENCRYPTED_HEADER_LEN: usize =
    5 + 1 + SALT_LEN + 4 + 4 + 4 + 4 + CFMP_STREAM_NONCE_LEN;
pub const CFMP_V2_MIN_ENCRYPTED_LEN: usize = CFMP_V2_ENCRYPTED_HEADER_LEN + TAG_LEN; // 73 bytes

pub const CFMP_DEFAULT_STREAM_CHUNK_SIZE: u32 = 64 * 1024;
pub const CFMP_MIN_STREAM_CHUNK_SIZE: u32 = 4 * 1024;
pub const CFMP_MAX_STREAM_CHUNK_SIZE: u32 = 4 * 1024 * 1024;

const PLAINTEXT_COPY_BUF_LEN: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CfmpHeaderInfo {
    pub version: u8,
    pub is_encrypted: bool,
    pub kdf_params: Option<Argon2KdfParams>,
    pub chunk_size: Option<u32>,
}

/// Binary envelope framer and authenticated cipher for `.onp` full-profile archives.
///
/// Writes streaming `ONIP\x02` (`EncryptorBE32<XChaCha20Poly1305>`) and transparently opens
/// both legacy `ONIP\x01` and streaming `ONIP\x02` archives.
pub struct CfmpCipher;

fn invalid_format(reason: &str) -> AppError {
    AppError::new(ErrorCode::ArchiveInvalidFormat).with_param("reason", reason)
}

fn validate_chunk_size(chunk_size: u32) -> bool {
    (CFMP_MIN_STREAM_CHUNK_SIZE..=CFMP_MAX_STREAM_CHUNK_SIZE).contains(&chunk_size)
}

fn parse_kdf_params(slice: &[u8]) -> Result<Argon2KdfParams, AppError> {
    if slice.len() < 12 {
        return Err(invalid_format("truncated_header"));
    }
    let m_kib = u32::from_le_bytes(
        slice[0..4]
            .try_into()
            .map_err(|_| invalid_format("truncated_header"))?,
    );
    let t_cost = u32::from_le_bytes(
        slice[4..8]
            .try_into()
            .map_err(|_| invalid_format("truncated_header"))?,
    );
    let p_cost = u32::from_le_bytes(
        slice[8..12]
            .try_into()
            .map_err(|_| invalid_format("truncated_header"))?,
    );
    let params = Argon2KdfParams {
        m_kib,
        t_cost,
        p_cost,
    };
    if !params.validate() {
        return Err(invalid_format("invalid_kdf_params"));
    }
    Ok(params)
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, AppError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "read_archive_stream")
                    .with_param("path", "archive"));
            }
        }
    }
    Ok(filled)
}

fn write_all_stream<W: Write>(writer: &mut W, bytes: &[u8]) -> Result<(), AppError> {
    writer.write_all(bytes).map_err(|_| {
        AppError::new(ErrorCode::IoError)
            .with_param("operation", "write_archive_stream")
            .with_param("path", "archive")
    })
}

fn generate_stream_nonce() -> Result<[u8; CFMP_STREAM_NONCE_LEN], AppError> {
    let mut nonce = [0u8; CFMP_STREAM_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| internal_err("csprng_failed"))?;
    Ok(nonce)
}

impl CfmpCipher {
    /// Parses and validates a `.onp` archive header (`ONIP\x01` or `ONIP\x02`) without decrypting.
    pub fn inspect_header(blob: &[u8]) -> Result<CfmpHeaderInfo, AppError> {
        if blob.len() < CFMP_PLAIN_HEADER_LEN {
            return Err(invalid_format("truncated_header"));
        }
        let version = match &blob[0..5] {
            b"ONIP\x01" => 1u8,
            b"ONIP\x02" => 2u8,
            _ => return Err(invalid_format("invalid_magic")),
        };

        match (version, blob[5]) {
            (v, CFMP_MODE_PLAINTEXT) => Ok(CfmpHeaderInfo {
                version: v,
                is_encrypted: false,
                kdf_params: None,
                chunk_size: None,
            }),
            (1, CFMP_MODE_ENCRYPTED) => {
                if blob.len() < CFMP_MIN_ENCRYPTED_LEN {
                    return Err(invalid_format("truncated_encrypted_payload"));
                }
                let params = parse_kdf_params(&blob[22..34])?;
                Ok(CfmpHeaderInfo {
                    version: 1,
                    is_encrypted: true,
                    kdf_params: Some(params),
                    chunk_size: None,
                })
            }
            (2, CFMP_MODE_ENCRYPTED) => {
                if blob.len() < CFMP_V2_MIN_ENCRYPTED_LEN {
                    return Err(invalid_format("truncated_encrypted_payload"));
                }
                let params = parse_kdf_params(&blob[22..34])?;
                let chunk_size = u32::from_le_bytes(
                    blob[34..38]
                        .try_into()
                        .map_err(|_| invalid_format("truncated_header"))?,
                );
                if !validate_chunk_size(chunk_size) {
                    return Err(invalid_format("invalid_chunk_size"));
                }
                Ok(CfmpHeaderInfo {
                    version: 2,
                    is_encrypted: true,
                    kdf_params: Some(params),
                    chunk_size: Some(chunk_size),
                })
            }
            _ => Err(invalid_format("unsupported_mode")),
        }
    }

    /// Reads and validates only the `.onp` header from a stream (`ONIP\x01` or `ONIP\x02`).
    pub fn inspect_header_reader<R: Read>(reader: &mut R) -> Result<CfmpHeaderInfo, AppError> {
        let mut prefix = [0u8; CFMP_PLAIN_HEADER_LEN];
        if read_exact_or_eof(reader, &mut prefix)? < CFMP_PLAIN_HEADER_LEN {
            return Err(invalid_format("truncated_header"));
        }
        let version = match &prefix[0..5] {
            b"ONIP\x01" => 1u8,
            b"ONIP\x02" => 2u8,
            _ => return Err(invalid_format("invalid_magic")),
        };
        match (version, prefix[5]) {
            (v, CFMP_MODE_PLAINTEXT) => Ok(CfmpHeaderInfo {
                version: v,
                is_encrypted: false,
                kdf_params: None,
                chunk_size: None,
            }),
            (1, CFMP_MODE_ENCRYPTED) => {
                let mut rest = [0u8; CFMP_ENCRYPTED_HEADER_LEN - CFMP_PLAIN_HEADER_LEN];
                if read_exact_or_eof(reader, &mut rest)? < rest.len() {
                    return Err(invalid_format("truncated_encrypted_payload"));
                }
                let params = parse_kdf_params(&rest[16..28])?;
                Ok(CfmpHeaderInfo {
                    version: 1,
                    is_encrypted: true,
                    kdf_params: Some(params),
                    chunk_size: None,
                })
            }
            (2, CFMP_MODE_ENCRYPTED) => {
                let mut rest = [0u8; CFMP_V2_ENCRYPTED_HEADER_LEN - CFMP_PLAIN_HEADER_LEN];
                if read_exact_or_eof(reader, &mut rest)? < rest.len() {
                    return Err(invalid_format("truncated_encrypted_payload"));
                }
                let params = parse_kdf_params(&rest[16..28])?;
                let chunk_size = u32::from_le_bytes(
                    rest[28..32]
                        .try_into()
                        .map_err(|_| invalid_format("truncated_header"))?,
                );
                if !validate_chunk_size(chunk_size) {
                    return Err(invalid_format("invalid_chunk_size"));
                }
                Ok(CfmpHeaderInfo {
                    version: 2,
                    is_encrypted: true,
                    kdf_params: Some(params),
                    chunk_size: Some(chunk_size),
                })
            }
            _ => Err(invalid_format("unsupported_mode")),
        }
    }

    /// Frames a legacy v1 plaintext `.onp` archive (`ONIP\x01\x00 || payload`).
    pub fn seal_plaintext(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(CFMP_PLAIN_HEADER_LEN + payload.len());
        out.extend_from_slice(CFMP_MAGIC);
        out.push(CFMP_MODE_PLAINTEXT);
        out.extend_from_slice(payload);
        out
    }

    /// Encrypts a legacy v1 `.onp` archive with production Argon2id `(65536, 3, 4)` + XChaCha20-Poly1305.
    pub fn seal_encrypted(payload: &[u8], password: &RedactedSecret) -> Result<Vec<u8>, AppError> {
        Self::seal_encrypted_with_params(payload, password, Argon2KdfParams::default())
    }

    /// Encrypts a legacy v1 `.onp` archive with explicit Argon2id parameters, binding the full
    /// 58-byte header as AEAD AAD to defeat header tampering or parameter downgrades.
    pub fn seal_encrypted_with_params(
        payload: &[u8],
        password: &RedactedSecret,
        params: Argon2KdfParams,
    ) -> Result<Vec<u8>, AppError> {
        if password.is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "archive_password")
                .with_param("reason", "empty"));
        }
        if !params.validate() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "kdf_params")
                .with_param("reason", "out_of_bounds"));
        }

        let salt = generate_random_salt()?;
        let nonce = XNonce::try_generate().map_err(|_| internal_err("csprng_failed"))?;
        let key = params.derive_key(password.as_bytes(), &salt)?;

        let mut header = Vec::with_capacity(CFMP_ENCRYPTED_HEADER_LEN);
        header.extend_from_slice(CFMP_MAGIC);
        header.push(CFMP_MODE_ENCRYPTED);
        header.extend_from_slice(&salt);
        header.extend_from_slice(&params.m_kib.to_le_bytes());
        header.extend_from_slice(&params.t_cost.to_le_bytes());
        header.extend_from_slice(&params.p_cost.to_le_bytes());
        header.extend_from_slice(nonce.as_slice());
        debug_assert_eq!(header.len(), CFMP_ENCRYPTED_HEADER_LEN);

        let cipher = XChaCha20Poly1305::new((&*key).into());
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: payload,
                    aad: &header,
                },
            )
            .map_err(|_| internal_err("archive_encrypt_failed"))?;

        let mut out = Vec::with_capacity(header.len() + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Streams a plaintext v2 `.onp` archive (`ONIP\x02\x00 || payload`) with constant `O(64 KiB)` RAM.
    pub fn seal_stream_plaintext<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
    ) -> Result<u64, AppError> {
        let mut header = [0u8; CFMP_PLAIN_HEADER_LEN];
        header[0..5].copy_from_slice(CFMP_MAGIC_V2);
        header[5] = CFMP_MODE_PLAINTEXT;
        write_all_stream(writer, &header)?;

        let mut total_written = header.len() as u64;
        let mut buf = Zeroizing::new(vec![0u8; PLAINTEXT_COPY_BUF_LEN]);
        loop {
            let n = read_exact_or_eof(reader, &mut buf)?;
            if n == 0 {
                break;
            }
            write_all_stream(writer, &buf[..n])?;
            total_written = total_written.saturating_add(n as u64);
        }
        Ok(total_written)
    }

    /// Streams an encrypted v2 `.onp` archive (`ONIP\x02\x01`) using production Argon2id `(65536, 3, 4)`
    /// and `aead-stream` `EncryptorBE32<XChaCha20Poly1305>` with 64 KiB chunks.
    pub fn seal_stream_encrypted<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        password: &RedactedSecret,
    ) -> Result<u64, AppError> {
        Self::seal_stream_encrypted_with_params(
            reader,
            writer,
            password,
            Argon2KdfParams::default(),
            CFMP_DEFAULT_STREAM_CHUNK_SIZE,
        )
    }

    /// Streams an encrypted v2 `.onp` archive (`ONIP\x02\x01`) with explicit Argon2id parameters
    /// and chunk size, binding the entire 57-byte header as AAD on every STREAM chunk.
    pub fn seal_stream_encrypted_with_params<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        password: &RedactedSecret,
        params: Argon2KdfParams,
        chunk_size: u32,
    ) -> Result<u64, AppError> {
        if password.is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "archive_password")
                .with_param("reason", "empty"));
        }
        if !params.validate() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "kdf_params")
                .with_param("reason", "out_of_bounds"));
        }
        if !validate_chunk_size(chunk_size) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "chunk_size")
                .with_param("reason", "out_of_bounds"));
        }

        let salt = generate_random_salt()?;
        let stream_nonce = generate_stream_nonce()?;
        let key = params.derive_key(password.as_bytes(), &salt)?;

        let mut header = [0u8; CFMP_V2_ENCRYPTED_HEADER_LEN];
        header[0..5].copy_from_slice(CFMP_MAGIC_V2);
        header[5] = CFMP_MODE_ENCRYPTED;
        header[6..22].copy_from_slice(&salt);
        header[22..26].copy_from_slice(&params.m_kib.to_le_bytes());
        header[26..30].copy_from_slice(&params.t_cost.to_le_bytes());
        header[30..34].copy_from_slice(&params.p_cost.to_le_bytes());
        header[34..38].copy_from_slice(&chunk_size.to_le_bytes());
        header[38..CFMP_V2_ENCRYPTED_HEADER_LEN].copy_from_slice(&stream_nonce);
        write_all_stream(writer, &header)?;

        let mut encryptor =
            EncryptorBE32::<XChaCha20Poly1305>::new((&*key).into(), (&stream_nonce).into());

        let chunk_len = chunk_size as usize;
        let mut total_written = header.len() as u64;
        // Single reusable buffer with +1 byte lookahead so exact multiples of `chunk_size`
        // still terminate cleanly via `encrypt_last_in_place` with zero trailing empty blocks.
        let mut buf = Zeroizing::new(Vec::with_capacity(chunk_len + TAG_LEN + 1));

        loop {
            let have = buf.len();
            let target = chunk_len + 1;
            buf.resize(target, 0);
            let n = read_exact_or_eof(reader, &mut buf[have..target])?;
            let total_in_buf = have + n;
            buf.truncate(total_in_buf);

            if total_in_buf <= chunk_len {
                // Reached EOF: authenticate & close STREAM with `last_block = true`.
                encryptor
                    .encrypt_last_in_place(&header, &mut *buf)
                    .map_err(|_| internal_err("archive_encrypt_failed"))?;
                write_all_stream(writer, &buf)?;
                total_written = total_written.saturating_add(buf.len() as u64);
                break;
            }

            // More plaintext follows: hold the 1 lookahead byte and emit a non-final chunk.
            let lookahead = buf.pop().expect("buf has chunk_len + 1 bytes");
            encryptor
                .encrypt_next_in_place(&header, &mut *buf)
                .map_err(|_| internal_err("archive_encrypt_failed"))?;
            write_all_stream(writer, &buf)?;
            total_written = total_written.saturating_add(buf.len() as u64);
            buf.clear();
            buf.push(lookahead);
        }

        Ok(total_written)
    }

    /// Opens an in-memory `.onp` archive blob (`ONIP\x01` or `ONIP\x02`), returning the inner
    /// payload wrapped in `Zeroizing<Vec<u8>>`.
    pub fn open(
        blob: &[u8],
        password: Option<&RedactedSecret>,
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        let _ = Self::inspect_header(blob)?;
        let mut cursor = Cursor::new(blob);
        let mut out = Zeroizing::new(Vec::new());
        Self::open_stream(&mut cursor, &mut *out, password, blob.len() as u64)?;
        Ok(out)
    }

    /// Streams and authenticates a `.onp` archive (`ONIP\x01` or `ONIP\x02`) into `writer` with
    /// constant `O(chunk_size)` RAM for v2 streams and full backwards compatibility for v1.
    ///
    /// Returns `(header_info, plaintext_bytes_written)`. Callers writing to a temporary file MUST
    /// delete the file on error so partially decrypted bytes never survive a mid-stream failure.
    pub fn open_stream<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        password: Option<&RedactedSecret>,
        max_archive_bytes: u64,
    ) -> Result<(CfmpHeaderInfo, u64), AppError> {
        let mut prefix = [0u8; CFMP_PLAIN_HEADER_LEN];
        if read_exact_or_eof(reader, &mut prefix)? < CFMP_PLAIN_HEADER_LEN {
            return Err(invalid_format("truncated_header"));
        }
        let version = match &prefix[0..5] {
            b"ONIP\x01" => 1u8,
            b"ONIP\x02" => 2u8,
            _ => return Err(invalid_format("invalid_magic")),
        };

        match (version, prefix[5]) {
            (v, CFMP_MODE_PLAINTEXT) => {
                if password.is_some() {
                    return Err(AppError::new(ErrorCode::ArchiveDecryptionFailed));
                }
                let info = CfmpHeaderInfo {
                    version: v,
                    is_encrypted: false,
                    kdf_params: None,
                    chunk_size: None,
                };
                let mut total_in = CFMP_PLAIN_HEADER_LEN as u64;
                if total_in > max_archive_bytes {
                    return Err(invalid_format("archive_too_large"));
                }
                let mut plain_written = 0u64;
                let mut buf = Zeroizing::new(vec![0u8; PLAINTEXT_COPY_BUF_LEN]);
                loop {
                    let n = read_exact_or_eof(reader, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    total_in = total_in.saturating_add(n as u64);
                    if total_in > max_archive_bytes {
                        return Err(invalid_format("archive_too_large"));
                    }
                    write_all_stream(writer, &buf[..n])?;
                    plain_written = plain_written.saturating_add(n as u64);
                }
                Ok((info, plain_written))
            }
            (1, CFMP_MODE_ENCRYPTED) => {
                // Legacy ONIP\x01 single-shot encrypted envelope (100% backwards-compatible)
                let mut header = [0u8; CFMP_ENCRYPTED_HEADER_LEN];
                header[0..CFMP_PLAIN_HEADER_LEN].copy_from_slice(&prefix);
                let rem = read_exact_or_eof(reader, &mut header[CFMP_PLAIN_HEADER_LEN..])?;
                if rem < CFMP_ENCRYPTED_HEADER_LEN - CFMP_PLAIN_HEADER_LEN {
                    return Err(invalid_format("truncated_encrypted_payload"));
                }

                let params = parse_kdf_params(&header[22..34])?;
                let info = CfmpHeaderInfo {
                    version: 1,
                    is_encrypted: true,
                    kdf_params: Some(params),
                    chunk_size: None,
                };

                let salt: [u8; SALT_LEN] = header[6..22]
                    .try_into()
                    .map_err(|_| invalid_format("truncated_header"))?;
                let nonce = XNonce::try_from(&header[34..CFMP_ENCRYPTED_HEADER_LEN])
                    .map_err(|_| invalid_format("truncated_header"))?;

                if CFMP_ENCRYPTED_HEADER_LEN as u64 > max_archive_bytes {
                    return Err(invalid_format("archive_too_large"));
                }
                let max_ct = max_archive_bytes - (CFMP_ENCRYPTED_HEADER_LEN as u64);
                let mut ciphertext = Vec::new();
                reader
                    .take(max_ct.saturating_add(1))
                    .read_to_end(&mut ciphertext)
                    .map_err(|_| {
                        AppError::new(ErrorCode::IoError)
                            .with_param("operation", "read_archive_stream")
                            .with_param("path", "archive")
                    })?;
                if ciphertext.len() as u64 > max_ct {
                    return Err(invalid_format("archive_too_large"));
                }
                if ciphertext.len() < TAG_LEN {
                    return Err(invalid_format("truncated_encrypted_payload"));
                }

                let password =
                    password.ok_or_else(|| AppError::new(ErrorCode::ArchivePasswordRequired))?;
                let key = params.derive_key(password.as_bytes(), &salt)?;
                let cipher = XChaCha20Poly1305::new((&*key).into());
                let plaintext = Zeroizing::new(
                    cipher
                        .decrypt(
                            &nonce,
                            Payload {
                                msg: &ciphertext,
                                aad: &header,
                            },
                        )
                        .map_err(|_| AppError::new(ErrorCode::ArchiveDecryptionFailed))?,
                );
                write_all_stream(writer, &plaintext)?;
                Ok((info, plaintext.len() as u64))
            }
            (2, CFMP_MODE_ENCRYPTED) => {
                // Streaming ONIP\x02 encrypted envelope via `aead-stream` `DecryptorBE32`
                let mut header = [0u8; CFMP_V2_ENCRYPTED_HEADER_LEN];
                header[0..CFMP_PLAIN_HEADER_LEN].copy_from_slice(&prefix);
                let rem = read_exact_or_eof(reader, &mut header[CFMP_PLAIN_HEADER_LEN..])?;
                if rem < CFMP_V2_ENCRYPTED_HEADER_LEN - CFMP_PLAIN_HEADER_LEN {
                    return Err(invalid_format("truncated_encrypted_payload"));
                }

                let params = parse_kdf_params(&header[22..34])?;
                let chunk_size = u32::from_le_bytes(
                    header[34..38]
                        .try_into()
                        .map_err(|_| invalid_format("truncated_header"))?,
                );
                if !validate_chunk_size(chunk_size) {
                    return Err(invalid_format("invalid_chunk_size"));
                }

                let info = CfmpHeaderInfo {
                    version: 2,
                    is_encrypted: true,
                    kdf_params: Some(params),
                    chunk_size: Some(chunk_size),
                };

                let salt: [u8; SALT_LEN] = header[6..22]
                    .try_into()
                    .map_err(|_| invalid_format("truncated_header"))?;
                let stream_nonce: [u8; CFMP_STREAM_NONCE_LEN] = header
                    [38..CFMP_V2_ENCRYPTED_HEADER_LEN]
                    .try_into()
                    .map_err(|_| invalid_format("truncated_header"))?;

                let password =
                    password.ok_or_else(|| AppError::new(ErrorCode::ArchivePasswordRequired))?;
                let key = params.derive_key(password.as_bytes(), &salt)?;
                let mut decryptor =
                    DecryptorBE32::<XChaCha20Poly1305>::new((&*key).into(), (&stream_nonce).into());

                let ct_chunk_len = (chunk_size as usize) + TAG_LEN;
                let mut total_in = CFMP_V2_ENCRYPTED_HEADER_LEN as u64;
                if total_in > max_archive_bytes {
                    return Err(invalid_format("archive_too_large"));
                }
                let mut plain_written = 0u64;
                let mut chunk_index = 0u64;
                let mut buf = Zeroizing::new(Vec::with_capacity(ct_chunk_len + 1));

                loop {
                    let have = buf.len();
                    let target = ct_chunk_len + 1;
                    buf.resize(target, 0);
                    let n = read_exact_or_eof(reader, &mut buf[have..target])?;
                    total_in = total_in.saturating_add(n as u64);
                    if total_in > max_archive_bytes {
                        return Err(invalid_format("archive_too_large"));
                    }
                    let total_in_buf = have + n;
                    buf.truncate(total_in_buf);

                    if total_in_buf <= ct_chunk_len {
                        if total_in_buf < TAG_LEN {
                            return Err(if chunk_index == 0 {
                                invalid_format("truncated_encrypted_payload")
                            } else {
                                AppError::new(ErrorCode::ArchiveDecryptionFailed)
                            });
                        }
                        decryptor
                            .decrypt_last_in_place(&header, &mut *buf)
                            .map_err(|_| AppError::new(ErrorCode::ArchiveDecryptionFailed))?;
                        write_all_stream(writer, &buf)?;
                        plain_written = plain_written.saturating_add(buf.len() as u64);
                        break;
                    }

                    let lookahead = buf.pop().expect("buf has ct_chunk_len + 1 bytes");
                    decryptor
                        .decrypt_next_in_place(&header, &mut *buf)
                        .map_err(|_| AppError::new(ErrorCode::ArchiveDecryptionFailed))?;
                    write_all_stream(writer, &buf)?;
                    plain_written = plain_written.saturating_add(buf.len() as u64);
                    chunk_index = chunk_index.saturating_add(1);
                    buf.clear();
                    buf.push(lookahead);
                }

                Ok((info, plain_written))
            }
            _ => Err(invalid_format("unsupported_mode")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{DEFAULT_ARGON2_M_KIB, DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST};

    fn fast_params() -> Argon2KdfParams {
        Argon2KdfParams {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn plaintext_seal_inspect_and_open_round_trip() {
        let payload = b"PK\x03\x04fake-zip-archive-bytes";
        let sealed = CfmpCipher::seal_plaintext(payload);
        assert_eq!(&sealed[0..6], b"ONIP\x01\x00");

        let info = CfmpCipher::inspect_header(&sealed).unwrap();
        assert_eq!(info.version, 1);
        assert!(!info.is_encrypted);
        assert_eq!(info.kdf_params, None);

        let opened = CfmpCipher::open(&sealed, None).unwrap();
        assert_eq!(opened.as_slice(), payload);

        // Passing a password to a plaintext archive must fail authentication (anti-downgrade)
        let pw = RedactedSecret::from("Expected-Archive-Pass!");
        assert_eq!(
            CfmpCipher::open(&sealed, Some(&pw)).unwrap_err().code,
            ErrorCode::ArchiveDecryptionFailed
        );
    }

    #[test]
    fn encrypted_seal_inspect_and_open_round_trip_and_aad_tamper_checks() {
        let payload = b"PK\x03\x04sensitive-google-cookies-zip";
        let pw = RedactedSecret::from("Archive-Pass-2026!");
        let sealed = CfmpCipher::seal_encrypted_with_params(payload, &pw, fast_params()).unwrap();
        assert_eq!(
            sealed.len(),
            CFMP_ENCRYPTED_HEADER_LEN + payload.len() + TAG_LEN
        );

        let info = CfmpCipher::inspect_header(&sealed).unwrap();
        assert_eq!(info.version, 1);
        assert!(info.is_encrypted);
        assert_eq!(info.kdf_params, Some(fast_params()));

        // Missing password
        assert_eq!(
            CfmpCipher::open(&sealed, None).unwrap_err().code,
            ErrorCode::ArchivePasswordRequired
        );

        // Wrong password
        assert_eq!(
            CfmpCipher::open(&sealed, Some(&RedactedSecret::from("Wrong-Pass")))
                .unwrap_err()
                .code,
            ErrorCode::ArchiveDecryptionFailed
        );

        // Valid open
        let opened = CfmpCipher::open(&sealed, Some(&pw)).unwrap();
        assert_eq!(opened.as_slice(), payload);

        // Tamper salt (byte 10), m_kib (byte 23), nonce (byte 40), ciphertext (byte 60), tag (last)
        for &idx in &[10usize, 23, 40, 60, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[idx] ^= 0x01;
            let err = CfmpCipher::open(&tampered, Some(&pw)).unwrap_err();
            assert!(
                matches!(
                    err.code,
                    ErrorCode::ArchiveDecryptionFailed | ErrorCode::ArchiveInvalidFormat
                ),
                "tampered byte {idx} must fail decryption or validation"
            );
        }

        // Explicitly tamper valid m_kib from 1024 -> 2048 so inspect_header passes but AAD fails
        let mut tampered_kdf = sealed.clone();
        tampered_kdf[22..26].copy_from_slice(&2048u32.to_le_bytes());
        assert_eq!(
            CfmpCipher::open(&tampered_kdf, Some(&pw)).unwrap_err().code,
            ErrorCode::ArchiveDecryptionFailed
        );

        // Flipping mode byte (0x01 -> 0x00) on encrypted archive opened with Some(&pw) must fail
        let mut mode_downgraded = sealed.clone();
        mode_downgraded[5] = CFMP_MODE_PLAINTEXT;
        assert_eq!(
            CfmpCipher::open(&mode_downgraded, Some(&pw))
                .unwrap_err()
                .code,
            ErrorCode::ArchiveDecryptionFailed
        );
    }

    #[test]
    fn encrypted_production_defaults_round_trip() {
        let pw = RedactedSecret::from("Prod-Archive-Pass-99!");
        let sealed = CfmpCipher::seal_encrypted(b"prod-zip-data", &pw).unwrap();
        let info = CfmpCipher::inspect_header(&sealed).unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(
            info.kdf_params,
            Some(Argon2KdfParams {
                m_kib: DEFAULT_ARGON2_M_KIB,
                t_cost: DEFAULT_ARGON2_T_COST,
                p_cost: DEFAULT_ARGON2_P_COST,
            })
        );
        let opened = CfmpCipher::open(&sealed, Some(&pw)).unwrap();
        assert_eq!(opened.as_slice(), b"prod-zip-data");
    }

    #[test]
    fn v2_streaming_encrypted_round_trip_boundaries_and_tamper_defenses() {
        let pw = RedactedSecret::from("Stream-V2-Pass-2026!");
        let chunk_size = CFMP_MIN_STREAM_CHUNK_SIZE; // 4096 bytes for fast multi-chunk boundary coverage

        // Test 0 bytes, 1 byte, exact 1 chunk, exact 2 chunks, and multi-chunk + remainder
        for &len in &[
            0usize,
            1,
            chunk_size as usize - 1,
            chunk_size as usize,
            chunk_size as usize + 1,
            (chunk_size as usize) * 2,
            (chunk_size as usize) * 3 + 17,
        ] {
            let payload: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
                .collect();
            let mut sealed = Vec::new();
            let written = CfmpCipher::seal_stream_encrypted_with_params(
                &mut Cursor::new(&payload),
                &mut sealed,
                &pw,
                fast_params(),
                chunk_size,
            )
            .expect("seal v2 stream");
            assert_eq!(written as usize, sealed.len());
            assert_eq!(&sealed[0..6], b"ONIP\x02\x01");

            let info = CfmpCipher::inspect_header(&sealed).expect("inspect v2");
            assert_eq!(info.version, 2);
            assert!(info.is_encrypted);
            assert_eq!(info.chunk_size, Some(chunk_size));

            let mut out = Vec::new();
            let (open_info, plain_len) = CfmpCipher::open_stream(
                &mut Cursor::new(&sealed),
                &mut out,
                Some(&pw),
                sealed.len() as u64,
            )
            .expect("open v2 stream");
            assert_eq!(open_info, info);
            assert_eq!(plain_len as usize, len);
            assert_eq!(out, payload);
        }

        // Security attacks on a 3-chunk v2 encrypted archive:
        let multi: Vec<u8> = (0..(chunk_size as usize * 3 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let mut sealed = Vec::new();
        CfmpCipher::seal_stream_encrypted_with_params(
            &mut Cursor::new(&multi),
            &mut sealed,
            &pw,
            fast_params(),
            chunk_size,
        )
        .unwrap();
        let ct_chunk_len = chunk_size as usize + TAG_LEN;

        // 1. Truncation at exact chunk boundary (drops final chunk -> last_block flag mismatch!)
        let truncated_exact = &sealed[..CFMP_V2_ENCRYPTED_HEADER_LEN + ct_chunk_len];
        assert_eq!(
            CfmpCipher::open(truncated_exact, Some(&pw))
                .unwrap_err()
                .code,
            ErrorCode::ArchiveDecryptionFailed
        );

        // 2. Truncation mid-chunk
        let truncated_mid = &sealed[..sealed.len() - 5];
        assert_eq!(
            CfmpCipher::open(truncated_mid, Some(&pw)).unwrap_err().code,
            ErrorCode::ArchiveDecryptionFailed
        );

        // 3. Reordering chunk 0 and chunk 1 (STREAM counter mismatch!)
        let mut reordered = sealed.clone();
        let c0_start = CFMP_V2_ENCRYPTED_HEADER_LEN;
        let c1_start = c0_start + ct_chunk_len;
        let c0 = reordered[c0_start..c1_start].to_vec();
        let c1 = reordered[c1_start..c1_start + ct_chunk_len].to_vec();
        reordered[c0_start..c1_start].copy_from_slice(&c1);
        reordered[c1_start..c1_start + ct_chunk_len].copy_from_slice(&c0);
        assert_eq!(
            CfmpCipher::open(&reordered, Some(&pw)).unwrap_err().code,
            ErrorCode::ArchiveDecryptionFailed
        );

        // 4. Duplicating chunk 0 (inserted before chunk 1)
        let mut duplicated = Vec::with_capacity(sealed.len() + ct_chunk_len);
        duplicated.extend_from_slice(&sealed[..c1_start]);
        duplicated.extend_from_slice(&c0);
        duplicated.extend_from_slice(&sealed[c1_start..]);
        assert_eq!(
            CfmpCipher::open(&duplicated, Some(&pw)).unwrap_err().code,
            ErrorCode::ArchiveDecryptionFailed
        );

        // 5. Header AAD tampering (chunk_size 4096 -> 8192, KDF m_kib 1024 -> 2048, mode downgrade)
        let mut bad_chunk_hdr = sealed.clone();
        bad_chunk_hdr[34..38].copy_from_slice(&8192u32.to_le_bytes());
        assert_eq!(
            CfmpCipher::open(&bad_chunk_hdr, Some(&pw))
                .unwrap_err()
                .code,
            ErrorCode::ArchiveDecryptionFailed
        );

        let mut bad_kdf = sealed.clone();
        bad_kdf[22..26].copy_from_slice(&2048u32.to_le_bytes());
        assert_eq!(
            CfmpCipher::open(&bad_kdf, Some(&pw)).unwrap_err().code,
            ErrorCode::ArchiveDecryptionFailed
        );

        let mut mode_downgrade = sealed.clone();
        mode_downgrade[5] = CFMP_MODE_PLAINTEXT;
        assert_eq!(
            CfmpCipher::open(&mode_downgrade, Some(&pw))
                .unwrap_err()
                .code,
            ErrorCode::ArchiveDecryptionFailed
        );

        // 6. Malicious DoS chunk_size (u32::MAX or 0) rejected before Argon2id / allocation
        for bad_cs in [0u32, 1024, CFMP_MAX_STREAM_CHUNK_SIZE + 1, u32::MAX] {
            let mut dos = sealed.clone();
            dos[34..38].copy_from_slice(&bad_cs.to_le_bytes());
            assert_eq!(
                CfmpCipher::open(&dos, Some(&pw)).unwrap_err().code,
                ErrorCode::ArchiveInvalidFormat
            );
        }

        // 7. Missing password -> ArchivePasswordRequired
        assert_eq!(
            CfmpCipher::open(&sealed, None).unwrap_err().code,
            ErrorCode::ArchivePasswordRequired
        );
    }

    #[test]
    fn v2_streaming_plaintext_round_trip_and_anti_downgrade() {
        let payload = vec![0x5Au8; 150_000];
        let mut sealed = Vec::new();
        let written =
            CfmpCipher::seal_stream_plaintext(&mut Cursor::new(&payload), &mut sealed).unwrap();
        assert_eq!(written as usize, CFMP_PLAIN_HEADER_LEN + payload.len());
        assert_eq!(&sealed[0..6], b"ONIP\x02\x00");

        let info = CfmpCipher::inspect_header_reader(&mut Cursor::new(&sealed)).unwrap();
        assert_eq!(info.version, 2);
        assert!(!info.is_encrypted);

        let mut out = Vec::new();
        let (_, plain_len) =
            CfmpCipher::open_stream(&mut Cursor::new(&sealed), &mut out, None, written).unwrap();
        assert_eq!(plain_len as usize, payload.len());
        assert_eq!(out, payload);

        let pw = RedactedSecret::from("Expected-Password!");
        assert_eq!(
            CfmpCipher::open(&sealed, Some(&pw)).unwrap_err().code,
            ErrorCode::ArchiveDecryptionFailed
        );
    }

    #[test]
    fn invalid_headers_and_dos_kdf_params_rejected_without_allocating() {
        // Truncated header
        assert_eq!(
            CfmpCipher::inspect_header(b"ONIP\x01").unwrap_err().code,
            ErrorCode::ArchiveInvalidFormat
        );
        assert_eq!(
            CfmpCipher::inspect_header(b"ONIP\x02").unwrap_err().code,
            ErrorCode::ArchiveInvalidFormat
        );
        // Bad magic (including legacy pre-release CFMP\x01 header — strictly rejected)
        assert_eq!(
            CfmpCipher::inspect_header(b"NOPE\x01\x00abc")
                .unwrap_err()
                .code,
            ErrorCode::ArchiveInvalidFormat
        );
        assert_eq!(
            CfmpCipher::inspect_header(b"CFMP\x01\x00abc")
                .unwrap_err()
                .code,
            ErrorCode::ArchiveInvalidFormat
        );
        // Unknown mode
        assert_eq!(
            CfmpCipher::inspect_header(b"ONIP\x01\x02abc")
                .unwrap_err()
                .code,
            ErrorCode::ArchiveInvalidFormat
        );
        assert_eq!(
            CfmpCipher::inspect_header(b"ONIP\x02\x02abc")
                .unwrap_err()
                .code,
            ErrorCode::ArchiveInvalidFormat
        );
        // Truncated encrypted payload (< 74 bytes v1, < 73 bytes v2)
        let mut short_enc = vec![0u8; CFMP_MIN_ENCRYPTED_LEN - 1];
        short_enc[0..5].copy_from_slice(CFMP_MAGIC);
        short_enc[5] = CFMP_MODE_ENCRYPTED;
        assert_eq!(
            CfmpCipher::inspect_header(&short_enc).unwrap_err().code,
            ErrorCode::ArchiveInvalidFormat
        );

        let mut short_enc_v2 = vec![0u8; CFMP_V2_MIN_ENCRYPTED_LEN - 1];
        short_enc_v2[0..5].copy_from_slice(CFMP_MAGIC_V2);
        short_enc_v2[5] = CFMP_MODE_ENCRYPTED;
        assert_eq!(
            CfmpCipher::inspect_header(&short_enc_v2).unwrap_err().code,
            ErrorCode::ArchiveInvalidFormat
        );

        // Malicious DoS KDF params: u32::MAX m_kib, t=999, p=0, m < 8*p (both v1 and v2)
        for (m, t, p) in [
            (u32::MAX, 3u32, 4u32),
            (65_536, 999, 4),
            (65_536, 3, 0),
            (64, 1, 16), // 64 < 8 * 16
        ] {
            let mut blob = vec![0u8; CFMP_MIN_ENCRYPTED_LEN];
            blob[0..5].copy_from_slice(CFMP_MAGIC);
            blob[5] = CFMP_MODE_ENCRYPTED;
            blob[22..26].copy_from_slice(&m.to_le_bytes());
            blob[26..30].copy_from_slice(&t.to_le_bytes());
            blob[30..34].copy_from_slice(&p.to_le_bytes());
            assert_eq!(
                CfmpCipher::open(&blob, Some(&RedactedSecret::from("pw")))
                    .unwrap_err()
                    .code,
                ErrorCode::ArchiveInvalidFormat
            );

            let mut blob_v2 = vec![0u8; CFMP_V2_MIN_ENCRYPTED_LEN];
            blob_v2[0..5].copy_from_slice(CFMP_MAGIC_V2);
            blob_v2[5] = CFMP_MODE_ENCRYPTED;
            blob_v2[22..26].copy_from_slice(&m.to_le_bytes());
            blob_v2[26..30].copy_from_slice(&t.to_le_bytes());
            blob_v2[30..34].copy_from_slice(&p.to_le_bytes());
            blob_v2[34..38].copy_from_slice(&CFMP_DEFAULT_STREAM_CHUNK_SIZE.to_le_bytes());
            assert_eq!(
                CfmpCipher::open(&blob_v2, Some(&RedactedSecret::from("pw")))
                    .unwrap_err()
                    .code,
                ErrorCode::ArchiveInvalidFormat
            );
        }
    }
}
