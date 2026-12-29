"""RFC 6238 TOTP reference engine, official test vectors, forgiving Base32 & otpauth corpus,
properties_v159.json loader, and authoritative 55 ErrorCode contract catalog.

Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import time
from pathlib import Path
from typing import Any

FIXTURES_DIR = Path(__file__).resolve().parent
PROPERTIES_V159_PATH = FIXTURES_DIR / "properties_v159.json"


# ---------------------------------------------------------------------------
# Authoritative 55 ErrorCode variants -> required parameter keys
# Source: spec_miner_survey_1/handoff.md §4.3 & PROJECT.md §Interface Contracts #2
# ---------------------------------------------------------------------------
ALL_55_ERROR_CODES: dict[str, tuple[str, ...]] = {
    "INTERNAL_ERROR": ("detail",),
    "VALIDATION_FAILED": ("field", "reason"),
    "DUPLICATE_NAME": ("entity", "name"),
    "IO_ERROR": ("operation", "path"),
    "NETWORK_ERROR": ("endpoint", "reason"),
    "DATA_ROOT_UNWRITABLE": ("path",),
    "DATABASE_ERROR": ("operation",),
    "DATABASE_MIGRATION_FAILED": ("version",),
    "BACKUP_FAILED": ("reason",),
    "VAULT_LOCKED": (),
    "INVALID_MASTER_PASSWORD": (),
    "WEAK_MASTER_PASSWORD": ("min_length",),
    "KEYSTORE_UNAVAILABLE": ("platform",),
    "VAULT_CORRUPTED": ("reason",),
    "DECRYPTION_FAILED": (),
    "INVALID_TOTP_SECRET": (),
    "PROFILE_NOT_FOUND": ("profile_id",),
    "PROFILE_ALREADY_RUNNING": ("profile_id", "pid"),
    "PROFILE_NOT_RUNNING": ("profile_id",),
    "PROFILE_IN_TRASH": ("profile_id",),
    "PROFILE_MUST_BE_IDLE_FOR_COOKIES": ("profile_id",),
    "GROUP_NOT_FOUND": ("group_id",),
    "TAG_NOT_FOUND": ("tag_id",),
    "ACCOUNT_NOT_FOUND": ("account_id",),
    "PROXY_NOT_FOUND": ("proxy_id",),
    "INVALID_PROXY_FORMAT": ("line",),
    "PROXY_UNREACHABLE": ("host", "port"),
    "PROXY_AUTH_FAILED": ("host", "port"),
    "PROXY_REQUIRED_IN_STRICT_MODE": ("profile_id",),
    "PROXY_BRIDGE_BIND_FAILED": ("reason",),
    "GEO_IP_LOOKUP_FAILED": ("reason",),
    "TIMEZONE_MISMATCH": ("proxy_tz", "profile_tz"),
    "LOCALE_REGION_MISMATCH": ("proxy_country", "profile_region"),
    "PRESET_NOT_FOUND": ("preset_id",),
    "INVALID_FINGERPRINT_OVERRIDE": ("key", "expected_type"),
    "CONFIG_SERIALIZATION_FAILED": ("reason",),
    "KERNEL_NOT_INSTALLED": (),
    "KERNEL_NOT_FOUND": ("version",),
    "KERNEL_BINARY_MISSING": ("path",),
    "KERNEL_IN_USE": ("version", "count"),
    "KERNEL_RELEASE_FETCH_FAILED": ("source",),
    "KERNEL_CHECKSUM_MISMATCH": ("expected", "actual"),
    "INVALID_KERNEL_ARCHIVE": ("reason",),
    "DOWNLOAD_CANCELLED": ("version",),
    "PROCESS_SPAWN_FAILED": ("reason",),
    "PROCESS_CRASHED": ("profile_id", "exit_code"),
    "INVALID_COOKIE_FORMAT": ("format", "detail"),
    "COOKIE_DATABASE_ERROR": ("reason",),
    "EXTENSION_NOT_FOUND": ("extension_id",),
    "INVALID_ADDON_MANIFEST": ("reason",),
    "ZIP_SLIP_DETECTED": ("entry",),
    "ARCHIVE_INVALID_FORMAT": ("reason",),
    "ARCHIVE_PASSWORD_REQUIRED": (),
    "ARCHIVE_DECRYPTION_FAILED": (),
    "CAPABILITY_NOT_AVAILABLE": ("capability",),
}

assert len(ALL_55_ERROR_CODES) == 55, f"Expected 55 ErrorCodes, got {len(ALL_55_ERROR_CODES)}"


# ---------------------------------------------------------------------------
# Official RFC 6238 Appendix B Seeds & Test Vectors (8-digit, period=30s)
# ---------------------------------------------------------------------------
RFC6238_SEED_SHA1_BYTES = b"12345678901234567890"
RFC6238_SEED_SHA256_BYTES = b"12345678901234567890123456789012"
RFC6238_SEED_SHA512_BYTES = (
    b"1234567890123456789012345678901234567890123456789012345678901234"
)

RFC6238_SEED_SHA1_B32 = base64.b32encode(RFC6238_SEED_SHA1_BYTES).decode("ascii").rstrip("=")
RFC6238_SEED_SHA256_B32 = base64.b32encode(RFC6238_SEED_SHA256_BYTES).decode("ascii").rstrip("=")
RFC6238_SEED_SHA512_B32 = base64.b32encode(RFC6238_SEED_SHA512_BYTES).decode("ascii").rstrip("=")

# (timestamp, algorithm, expected_8_digit_code)
RFC6238_OFFICIAL_VECTORS: list[tuple[int, str, str]] = [
    (59, "SHA1", "94287082"),
    (59, "SHA256", "46119246"),
    (59, "SHA512", "90693936"),
    (1111111109, "SHA1", "07081804"),
    (1111111109, "SHA256", "68084774"),
    (1111111109, "SHA512", "25091201"),
    (1111111111, "SHA1", "14050471"),
    (1111111111, "SHA256", "67062674"),
    (1111111111, "SHA512", "99943326"),
    (1234567890, "SHA1", "89005924"),
    (1234567890, "SHA256", "91819424"),
    (1234567890, "SHA512", "93441116"),
    (2000000000, "SHA1", "69279037"),
    (2000000000, "SHA256", "90698825"),
    (2000000000, "SHA512", "38618901"),
    (20000000000, "SHA1", "65353130"),
    (20000000000, "SHA256", "77737706"),
    (20000000000, "SHA512", "47863826"),
]

# Standard test secrets & otpauth URIs
CANONICAL_B32_SECRET = "JBSWY3DPEHPK3PXP"
FORGIVING_B32_VARIANTS: list[str] = [
    "jbsw y3dp-ehpk 3pxp",
    "  JBSW-Y3DP-EHPK-3PXP  ",
    "jbswy3dpehpk3pxp====",
    "JBSW Y3DP EHPK 3PXP",
]

VALID_OTPAUTH_URIS: list[dict[str, Any]] = [
    {
        "uri": f"otpauth://totp/Google:alex@gmail.com?secret={CANONICAL_B32_SECRET}&issuer=Google&algorithm=SHA1&digits=6&period=30",
        "secret": CANONICAL_B32_SECRET,
        "issuer": "Google",
        "account_name": "alex@gmail.com",
        "algorithm": "SHA1",
        "digits": 6,
        "period": 30,
    },
    {
        "uri": f"otpauth://totp/Ads:ops%40corp.test?secret={RFC6238_SEED_SHA256_B32}&issuer=Ads&algorithm=SHA256&digits=8&period=60",
        "secret": RFC6238_SEED_SHA256_B32,
        "issuer": "Ads",
        "account_name": "ops@corp.test",
        "algorithm": "SHA256",
        "digits": 8,
        "period": 60,
    },
    {
        "uri": f"otpauth://totp/Workspace:admin@brand.io?secret={RFC6238_SEED_SHA512_B32}&issuer=Workspace&algorithm=SHA512&digits=6&period=30",
        "secret": RFC6238_SEED_SHA512_B32,
        "issuer": "Workspace",
        "account_name": "admin@brand.io",
        "algorithm": "SHA512",
        "digits": 6,
        "period": 30,
    },
]

INVALID_TOTP_SECRETS_AND_URIS: list[str] = [
    "NOT!BASE32!0189",
    "https://example.com/totp?secret=JBSWY3DPEHPK3PXP",
    "otpauth://hotp/Google:a@b.com?secret=JBSWY3DPEHPK3PXP&counter=1",
    "otpauth://totp/Google:a@b.com?issuer=Google",
    "otpauth://totp/Google:a@b.com?secret=0189!INVALID",
]


def normalize_base32(secret: str) -> str:
    """Normalize whitespace, hyphens, lowercase, and padding."""
    cleaned = "".join(ch for ch in secret.strip() if ch not in {" ", "-", "\t", "\r", "\n"}).upper()
    return cleaned.rstrip("=")


def decode_base32_forgiving(secret: str) -> bytes:
    cleaned = normalize_base32(secret)
    if not cleaned:
        raise ValueError("Empty Base32 secret")
    pad = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ("=" * pad), casefold=True)


def compute_totp(
    secret: bytes | str,
    timestamp: int,
    *,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "SHA1",
) -> str:
    """Pure-stdlib RFC 6238 TOTP reference computation."""
    key = secret if isinstance(secret, bytes) else decode_base32_forgiving(secret)
    algo = algorithm.upper()
    digest_mod = {
        "SHA1": hashlib.sha1,
        "SHA256": hashlib.sha256,
        "SHA512": hashlib.sha512,
    }.get(algo)
    if digest_mod is None:
        raise ValueError(f"Unsupported TOTP algorithm: {algorithm}")
    counter = int(timestamp) // int(period)
    msg = struct.pack(">Q", counter)
    mac = hmac.new(key, msg, digest_mod).digest()
    offset = mac[-1] & 0x0F
    binary = (
        ((mac[offset] & 0x7F) << 24)
        | ((mac[offset + 1] & 0xFF) << 16)
        | ((mac[offset + 2] & 0xFF) << 8)
        | (mac[offset + 3] & 0xFF)
    )
    code = binary % (10**digits)
    return f"{code:0{digits}d}"


def verify_live_totp_code(
    observed_code: str,
    secret_b32: str,
    remaining_seconds: int,
    *,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "SHA1",
    now: int | None = None,
) -> bool:
    """Anti-flaky RFC 6238 check against current epoch `now`.

    Allows +/-1 time-step tolerance ONLY when within 2s of step rollover
    (or clock skew between Python and child process).
    """
    t = int(time.time()) if now is None else int(now)
    expected_now = compute_totp(secret_b32, t, period=period, digits=digits, algorithm=algorithm)
    if observed_code == expected_now:
        return True
    # Near boundary rollover (or minor process dispatch delay across step boundary)
    if remaining_seconds <= 2 or remaining_seconds >= period - 2:
        prev_code = compute_totp(secret_b32, t - period, period=period, digits=digits, algorithm=algorithm)
        next_code = compute_totp(secret_b32, t + period, period=period, digits=digits, algorithm=algorithm)
        return observed_code in (prev_code, next_code)
    return False


def load_properties_v159() -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Load the verbatim upstream v159 properties.json snapshot.

    Returns `(all_entries, live_entries, removed_entries)`.
    """
    raw = json.loads(PROPERTIES_V159_PATH.read_text(encoding="utf-8"))
    live = [entry for entry in raw if "removed" not in entry]
    removed = [entry for entry in raw if "removed" in entry]
    return raw, live, removed
