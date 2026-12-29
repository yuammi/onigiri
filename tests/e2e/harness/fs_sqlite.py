"""Filesystem, SQLite WAL, Secret-Scan, Firefox moz_cookies (v17/v15/v10),
ONIP v1/v2 Archive, and .xpi WebExtension inspection & builder helpers.

100% Python 3.12 stdlib only.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sqlite3
import stat
import struct
import time
import urllib.parse
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Literal

EXPECTED_MANAGER_TABLES = frozenset(
    {
        "groups",
        "tags",
        "proxies",
        "profiles",
        "profile_fingerprints",
        "profile_accounts",
        "profile_tags",
        "extensions",
        "profile_extensions",
        "profile_leases",
        "kernels",
        "app_settings",
    }
)

# Minimal valid 1x1 transparent PNG (67 bytes) for .xpi icon fixtures.
MINIMAL_PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
)


# ---------------------------------------------------------------------------
# 1. Manager SQLite WAL Inspector
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ManagerDbSnapshot:
    db_path: Path
    journal_mode: str
    integrity_check: str
    foreign_key_violations: list[tuple[Any, ...]]
    tables: set[str]
    has_schema_migrations: bool
    applied_migrations: list[int]
    columns_by_table: dict[str, list[str]]
    foreign_keys_by_table: dict[str, list[dict[str, Any]]]
    indexes: set[str]


def inspect_manager_db(db_path: Path) -> ManagerDbSnapshot:
    """Open `<DATA_ROOT>/db/manager.db` strictly read-only and inspect schema/PRAGMAs."""
    if not db_path.is_file():
        raise AssertionError(f"Manager SQLite DB not found at {db_path}")
    uri = f"file:{urllib.parse.quote(str(db_path.resolve()))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        cur = conn.cursor()
        journal_mode = str(cur.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        integrity = str(cur.execute("PRAGMA integrity_check").fetchone()[0]).lower()
        fk_violations = list(cur.execute("PRAGMA foreign_key_check").fetchall())

        all_tables = {
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        indexes = {
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        has_migrations = "_schema_migrations" in all_tables
        applied_migrations: list[int] = []
        if has_migrations:
            applied_migrations = [
                int(r[0]) for r in cur.execute("SELECT version FROM _schema_migrations ORDER BY version").fetchall()
            ]

        cols_by_table: dict[str, list[str]] = {}
        fks_by_table: dict[str, list[dict[str, Any]]] = {}
        for tbl in sorted(all_tables):
            cols_by_table[tbl] = [r[1] for r in cur.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
            fks_by_table[tbl] = [
                {
                    "id": r[0],
                    "seq": r[1],
                    "table": r[2],
                    "from": r[3],
                    "to": r[4],
                    "on_update": r[5],
                    "on_delete": r[6],
                }
                for r in cur.execute(f'PRAGMA foreign_key_list("{tbl}")').fetchall()
            ]

        return ManagerDbSnapshot(
            db_path=db_path,
            journal_mode=journal_mode,
            integrity_check=integrity,
            foreign_key_violations=fk_violations,
            tables=all_tables,
            has_schema_migrations=has_migrations,
            applied_migrations=applied_migrations,
            columns_by_table=cols_by_table,
            foreign_keys_by_table=fks_by_table,
            indexes=indexes,
        )
    finally:
        conn.close()


def query_manager_db(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Execute a read-only SELECT against manager.db."""
    uri = f"file:{urllib.parse.quote(str(db_path.resolve()))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        return list(conn.execute(sql, params).fetchall())
    finally:
        conn.close()


def assert_relative_posix_path(path_value: str, *, context: str = "", forbidden_prefixes: Iterable[str] = ()) -> None:
    if not path_value:
        return
    if path_value.startswith("/"):
        raise AssertionError(f"Path must be relative ({context}): got leading '/' in {path_value!r}")
    if "\\" in path_value:
        raise AssertionError(f"Path must use '/' separators ({context}): got '\\' in {path_value!r}")
    if re.match(r"^[A-Za-z]:", path_value):
        raise AssertionError(f"Path must not contain Windows drive prefix ({context}): {path_value!r}")
    for pref in forbidden_prefixes:
        if pref and pref in path_value:
            raise AssertionError(
                f"Path must not contain absolute prefix {pref!r} ({context}): {path_value!r}"
            )


def assert_all_db_paths_relative(db_path: Path, *, forbidden_prefixes: Iterable[str] = ()) -> None:
    """Verify every `*_rel_path` in `kernels`, `extensions`, and `app_settings` is relative POSIX."""
    uri = f"file:{urllib.parse.quote(str(db_path.resolve()))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        for dir_rel, ubo_rel in conn.execute("SELECT dir_rel_path, ubo_rel_path FROM kernels").fetchall():
            if dir_rel is not None:
                assert_relative_posix_path(dir_rel, context="kernels.dir_rel_path", forbidden_prefixes=forbidden_prefixes)
            if ubo_rel is not None:
                assert_relative_posix_path(ubo_rel, context="kernels.ubo_rel_path", forbidden_prefixes=forbidden_prefixes)

        for dir_rel, icon_rel in conn.execute("SELECT dir_rel_path, icon_rel_path FROM extensions").fetchall():
            if dir_rel is not None:
                assert_relative_posix_path(
                    dir_rel, context="extensions.dir_rel_path", forbidden_prefixes=forbidden_prefixes
                )
            if icon_rel is not None:
                assert_relative_posix_path(
                    icon_rel, context="extensions.icon_rel_path", forbidden_prefixes=forbidden_prefixes
                )

        for key, val_json in conn.execute("SELECT key, value_json FROM app_settings").fetchall():
            if "rel_path" in key or "mmdb" in key:
                try:
                    val = json.loads(val_json)
                except Exception:
                    val = val_json
                if isinstance(val, str) and val:
                    assert_relative_posix_path(
                        val, context=f"app_settings.{key}", forbidden_prefixes=forbidden_prefixes
                    )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 2. Raw Byte-Level Secret Scanner & POSIX 0600 Check
# ---------------------------------------------------------------------------
def _expand_secret_needles(secret: str) -> list[tuple[str, bytes]]:
    raw = secret.encode("utf-8")
    needles: list[tuple[str, bytes]] = [("utf8", raw)]
    lower_b = secret.lower().encode("utf-8")
    if lower_b != raw:
        needles.append(("utf8_lower", lower_b))
    upper_b = secret.upper().encode("utf-8")
    if upper_b != raw and upper_b != lower_b:
        needles.append(("utf8_upper", upper_b))
    b64 = base64.b64encode(raw)
    if len(b64) >= 6:
        needles.append(("base64", b64))
    url_enc = urllib.parse.quote(secret, safe="").encode("ascii")
    if url_enc != raw:
        needles.append(("url_encoded", url_enc))
    return needles


def assert_no_plaintext_secrets(
    targets: Iterable[Path],
    secrets: Iterable[str],
    *,
    ignore_extensions: tuple[str, ...] = (),
    require_non_empty: bool = True,
) -> None:
    """Scan all target files/directories at raw byte level for zero plaintext/encoded secret leaks.

    When `require_non_empty=True` (default), every target must yield at least one readable file
    and >0 total bytes so missing/empty `db/` or `logs/` directories can NEVER false-pass.
    """
    secret_list = [s for s in secrets if s]
    if not secret_list:
        if require_non_empty:
            raise AssertionError("assert_no_plaintext_secrets called with no non-empty secrets to scan for")
        return
    needle_map = [(s, _expand_secret_needles(s)) for s in secret_list]

    target_list = [Path(t) for t in targets]
    if require_non_empty and not target_list:
        raise AssertionError("assert_no_plaintext_secrets called with empty targets list")

    for target in target_list:
        target_files: list[Path] = []
        if target.is_file():
            target_files.append(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*")):
                if child.is_file():
                    if ignore_extensions and child.suffix in ignore_extensions:
                        continue
                    target_files.append(child)

        if require_non_empty and not target_files:
            raise AssertionError(
                f"assert_no_plaintext_secrets scanned 0 files in target {str(target)!r} "
                "(refusing vacuous pass; pass require_non_empty=False only when empty targets are explicitly expected)."
            )

        target_bytes = 0
        for fpath in target_files:
            try:
                blob = fpath.read_bytes()
            except FileNotFoundError:
                # Transient SQLite -wal/-shm sidecar removed concurrently
                continue
            except OSError:
                continue
            target_bytes += len(blob)
            for secret, variants in needle_map:
                for enc_name, needle in variants:
                    idx = blob.find(needle)
                    if idx != -1:
                        raise AssertionError(
                            f"SECRET LEAK DETECTED in {fpath} at byte offset {idx} "
                            f"(encoding={enc_name}, needle_len={len(needle)}, secret_preview={secret[:4]}***)"
                        )

        if require_non_empty and target_bytes == 0:
            raise AssertionError(
                f"assert_no_plaintext_secrets scanned {len(target_files)} file(s) (0 bytes) "
                f"in target {str(target)!r} (refusing vacuous pass)."
            )


def assert_no_plaintext_secrets_in_text(
    text: str,
    secrets: Iterable[str],
    *,
    context: str = "stderr",
) -> None:
    """Assert `text` (e.g. `cfm-cli` stderr) contains zero raw, case-folded, base64, or URL-encoded secret leaks."""
    secret_list = [s for s in secrets if s]
    if not secret_list:
        raise AssertionError("assert_no_plaintext_secrets_in_text called with empty secret list")
    blob = text.encode("utf-8", errors="replace")
    for secret in secret_list:
        for enc_name, needle in _expand_secret_needles(secret):
            idx = blob.find(needle)
            if idx != -1:
                raise AssertionError(
                    f"SECRET LEAK DETECTED in {context} at byte offset {idx} "
                    f"(encoding={enc_name}, needle_len={len(needle)}, secret_preview={secret[:4]}***)"
                )


def assert_posix_mode_0600(path: Path) -> None:
    """Assert file exists and has strict POSIX 0o600 permissions on Unix."""
    if not path.is_file():
        raise AssertionError(f"Expected file at {path} for 0600 check, but it does not exist")
    if os.name != "nt":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode != 0o600:
            raise AssertionError(f"Expected POSIX mode 0o600 on {path}, got {oct(mode)}")


_ARGON2_M_KEYS = frozenset(
    {
        "m",
        "m_kib",
        "m_cost",
        "m_cost_kib",
        "memory",
        "memory_kib",
        "memory_cost",
        "mem_kib",
        "mem_cost",
        "argon2_m",
        "argon2_m_kib",
        "argon2_m_cost",
        "argon2_memory_kib",
    }
)
_ARGON2_T_KEYS = frozenset(
    {
        "t",
        "t_cost",
        "time",
        "time_cost",
        "iterations",
        "argon2_t",
        "argon2_t_cost",
        "argon2_time_cost",
        "argon2_iterations",
    }
)
_ARGON2_P_KEYS = frozenset(
    {
        "p",
        "p_cost",
        "p_lanes",
        "lanes",
        "parallelism",
        "threads",
        "argon2_p",
        "argon2_p_cost",
        "argon2_p_lanes",
        "argon2_parallelism",
    }
)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def assert_vault_argon2id_params(
    meta_path: Path,
    m_kib: int = 65536,
    t: int = 3,
    p: int = 4,
) -> dict[str, Any]:
    """Parse `vault.meta.json` and assert exact structured numeric Argon2id params `(m_kib, t, p)`.

    Supports flat top-level fields or nested `kdf`/`argon2`/`params` objects. Rejects booleans,
    missing parameters, wrong numeric values, and non-Argon2id KDF algorithms — never uses
    fragile substring matching on raw JSON text.
    """
    if not meta_path.is_file():
        raise AssertionError(f"vault.meta.json not found at {meta_path}")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise AssertionError(f"Failed to parse vault.meta.json at {meta_path}: {exc}") from exc
    if not isinstance(meta, dict):
        raise AssertionError(f"Expected JSON object in {meta_path}, got {type(meta).__name__}")

    # Search nested dicts first (e.g. `kdf`, `argon2`, `kdf.params`), then top-level dict.
    candidates: list[dict[str, Any]] = []

    def _walk(obj: dict[str, Any]) -> None:
        for v in obj.values():
            if isinstance(v, dict):
                _walk(v)
                candidates.append(v)

    _walk(meta)
    candidates.append(meta)

    def _extract_triplet(d: dict[str, Any]) -> tuple[int | None, int | None, int | None]:
        mv = tv = pv = None
        for k, v in d.items():
            if not _is_strict_int(v):
                continue
            kl = str(k).lower()
            if mv is None and kl in _ARGON2_M_KEYS:
                mv = v
            elif tv is None and kl in _ARGON2_T_KEYS:
                tv = v
            elif pv is None and kl in _ARGON2_P_KEYS:
                pv = v
        return mv, tv, pv

    matched_dict: dict[str, Any] | None = None
    found_m = found_t = found_p = None
    for cand in candidates:
        mv, tv, pv = _extract_triplet(cand)
        if mv is not None and tv is not None and pv is not None:
            matched_dict = cand
            found_m, found_t, found_p = mv, tv, pv
            break

    if matched_dict is None:
        raise AssertionError(
            f"Missing structured numeric Argon2id parameters (m_kib={m_kib}, t={t}, p={p}) "
            f"in {meta_path}: {meta!r}"
        )

    for scope in (matched_dict, meta):
        for algo_key in ("algorithm", "kdf", "kdf_algorithm", "kdf_type", "cipher_kdf"):
            algo_val = scope.get(algo_key)
            if isinstance(algo_val, str) and algo_val.strip():
                if "argon2id" not in algo_val.lower():
                    raise AssertionError(
                        f"Expected Argon2id KDF algorithm in {meta_path}, got {algo_key}={algo_val!r}"
                    )

    if (found_m, found_t, found_p) != (m_kib, t, p):
        raise AssertionError(
            f"Argon2id parameter mismatch in {meta_path}: "
            f"expected (m_kib={m_kib}, t={t}, p={p}), got (m_kib={found_m}, t={found_t}, p={found_p}). "
            f"Metadata: {meta!r}"
        )
    return meta


# ---------------------------------------------------------------------------
# 3. Firefox `moz_cookies` (v17 / v15 / v10) Builder, Inspector & Fault Injector
# ---------------------------------------------------------------------------
_DDL_MOZ_COOKIES_V17 = """
PRAGMA user_version = 17;
PRAGMA journal_mode = WAL;
CREATE TABLE moz_cookies (
    id INTEGER PRIMARY KEY,
    originAttributes TEXT NOT NULL DEFAULT '',
    name TEXT,
    value TEXT,
    host TEXT,
    path TEXT,
    expiry INTEGER,
    lastAccessed INTEGER,
    creationTime INTEGER,
    isSecure INTEGER,
    isHttpOnly INTEGER,
    inBrowserElement INTEGER DEFAULT 0,
    sameSite INTEGER DEFAULT 0,
    schemeMap INTEGER DEFAULT 0,
    isPartitionedAttributeSet INTEGER DEFAULT 0,
    updateTime INTEGER,
    CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)
);
"""

_DDL_MOZ_COOKIES_V15 = """
PRAGMA user_version = 15;
PRAGMA journal_mode = WAL;
CREATE TABLE moz_cookies (
    id INTEGER PRIMARY KEY,
    originAttributes TEXT NOT NULL DEFAULT '',
    name TEXT,
    value TEXT,
    host TEXT,
    path TEXT,
    expiry INTEGER,
    lastAccessed INTEGER,
    creationTime INTEGER,
    isSecure INTEGER,
    isHttpOnly INTEGER,
    inBrowserElement INTEGER DEFAULT 0,
    sameSite INTEGER DEFAULT 0,
    schemeMap INTEGER DEFAULT 0,
    isPartitionedAttributeSet INTEGER DEFAULT 0,
    CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)
);
"""

_DDL_MOZ_COOKIES_V10 = """
PRAGMA user_version = 10;
PRAGMA journal_mode = WAL;
CREATE TABLE moz_cookies (
    id INTEGER PRIMARY KEY,
    baseDomain TEXT NOT NULL,
    originAttributes TEXT NOT NULL DEFAULT '',
    name TEXT,
    value TEXT,
    host TEXT,
    path TEXT,
    expiry INTEGER,
    lastAccessed INTEGER,
    creationTime INTEGER,
    isSecure INTEGER,
    isHttpOnly INTEGER,
    inBrowserElement INTEGER DEFAULT 0,
    sameSite INTEGER DEFAULT 0,
    rawSameSite INTEGER DEFAULT 0,
    CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)
);
"""


def build_firefox_cookies_db(
    db_path: Path,
    *,
    version: Literal[17, 15, 10] = 17,
    rows: Iterable[dict[str, Any]] = (),
) -> Path:
    """Create a real Firefox `cookies.sqlite` with exact Gecko v17, v15, or v10 schema."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    ddl = {17: _DDL_MOZ_COOKIES_V17, 15: _DDL_MOZ_COOKIES_V15, 10: _DDL_MOZ_COOKIES_V10}[version]
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(ddl)
        now_us = int(time.time() * 1_000_000)
        default_exp_sec = int(time.time()) + 86400 * 60
        for row in rows:
            host = row["host"]
            name = row["name"]
            value = row["value"]
            path = row.get("path", "/")
            oa = row.get("originAttributes", "")
            is_secure = int(row.get("isSecure", 1))
            is_httponly = int(row.get("isHttpOnly", 0))
            same_site = int(row.get("sameSite", 256 if version >= 15 else 0))
            exp_val = row.get("expiry")
            if exp_val is None:
                exp_val = (default_exp_sec * 1000) if version >= 16 else default_exp_sec

            if version == 17:
                conn.execute(
                    """INSERT INTO moz_cookies
                       (originAttributes, name, value, host, path, expiry, lastAccessed, creationTime,
                        isSecure, isHttpOnly, inBrowserElement, sameSite, schemeMap, isPartitionedAttributeSet, updateTime)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 0, ?)""",
                    (
                        oa,
                        name,
                        value,
                        host,
                        path,
                        int(exp_val),
                        int(row.get("lastAccessed", now_us)),
                        int(row.get("creationTime", now_us)),
                        is_secure,
                        is_httponly,
                        same_site,
                        int(row.get("schemeMap", 2 if is_secure else 1)),
                        int(row.get("updateTime", now_us)),
                    ),
                )
            elif version == 15:
                conn.execute(
                    """INSERT INTO moz_cookies
                       (originAttributes, name, value, host, path, expiry, lastAccessed, creationTime,
                        isSecure, isHttpOnly, inBrowserElement, sameSite, schemeMap, isPartitionedAttributeSet)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 0)""",
                    (
                        oa,
                        name,
                        value,
                        host,
                        path,
                        int(exp_val),
                        int(row.get("lastAccessed", now_us)),
                        int(row.get("creationTime", now_us)),
                        is_secure,
                        is_httponly,
                        same_site,
                        int(row.get("schemeMap", 2 if is_secure else 1)),
                    ),
                )
            else:
                base_dom = row.get("baseDomain") or host.lstrip(".")
                conn.execute(
                    """INSERT INTO moz_cookies
                       (baseDomain, originAttributes, name, value, host, path, expiry, lastAccessed, creationTime,
                        isSecure, isHttpOnly, inBrowserElement, sameSite, rawSameSite)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)""",
                    (
                        base_dom,
                        oa,
                        name,
                        value,
                        host,
                        path,
                        int(exp_val),
                        int(row.get("lastAccessed", now_us)),
                        int(row.get("creationTime", now_us)),
                        is_secure,
                        is_httponly,
                        same_site,
                        same_site,
                    ),
                )
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()
    return db_path


@dataclass(frozen=True)
class FirefoxCookiesSnapshot:
    db_path: Path
    user_version: int
    journal_mode: str
    columns: list[str]
    rows: list[dict[str, Any]]
    bak_exists: bool

    def by_name(self, name: str) -> dict[str, Any] | None:
        for r in self.rows:
            if r.get("name") == name:
                return r
        return None


def inspect_firefox_cookies_db(db_path: Path) -> FirefoxCookiesSnapshot:
    if not db_path.is_file():
        raise AssertionError(f"cookies.sqlite not found at {db_path}")
    uri = f"file:{urllib.parse.quote(str(db_path.resolve()))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        journal_mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        cols = [r[1] for r in conn.execute("PRAGMA table_info(moz_cookies)").fetchall()]
        rows = [dict(r) for r in conn.execute("SELECT * FROM moz_cookies ORDER BY id").fetchall()]
        bak_path = db_path.with_name(db_path.name + ".bak")
        return FirefoxCookiesSnapshot(
            db_path=db_path,
            user_version=user_version,
            journal_mode=journal_mode,
            columns=cols,
            rows=rows,
            bak_exists=bak_path.exists(),
        )
    finally:
        conn.close()


def inject_cookie_db_abort_trigger(db_path: Path, *, trigger_name: str = "e2e_fail_insert") -> None:
    """Attach a SQLite BEFORE INSERT trigger raising ABORT to deterministically test `.bak` rollback."""
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            f"""CREATE TRIGGER IF NOT EXISTS {trigger_name}
                BEFORE INSERT ON moz_cookies
                BEGIN
                    SELECT RAISE(ABORT, 'e2e_injected_cookie_write_failure');
                END;"""
        )
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 4. ONIP v1/v2 Binary Framing Parser, Tamperer & Malicious Builder
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CfmpParsed:
    path: Path
    magic: bytes
    mode: int  # 0x00 plaintext, 0x01 encrypted
    # Plaintext fields
    zip_entries: list[str]
    manifest: dict[str, Any] | None
    # Encrypted fields
    salt: bytes | None
    argon2_m_kib: int | None
    argon2_t: int | None
    argon2_p: int | None
    nonce: bytes | None
    ciphertext_len: int
    chunk_size: int | None = None


def parse_cfmp(cfmp_path: Path) -> CfmpParsed:
    """Parse and validate ONIP v1/v2 archive header (mode 0x00 plaintext or 0x01 encrypted)."""
    data = cfmp_path.read_bytes()
    if len(data) < 6:
        raise AssertionError(f"ONIP archive too short ({len(data)} bytes): {cfmp_path}")
    magic = data[:5]
    if magic not in (b"ONIP\x01", b"ONIP\x02"):
        raise AssertionError(f"Unknown ONIP archive version: {magic!r}")
    mode = data[5]
    if mode == 0x00:
        import io

        payload = data[6:]
        with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
            entries = zf.namelist()
            manifest = None
            if "manifest.json" in entries:
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        return CfmpParsed(
            path=cfmp_path,
            magic=magic,
            mode=mode,
            zip_entries=entries,
            manifest=manifest,
            salt=None,
            argon2_m_kib=None,
            argon2_t=None,
            argon2_p=None,
            nonce=None,
            ciphertext_len=len(payload),
        )
    if mode == 0x01:
        # v2 inserts a 4-byte chunk size and uses a 19-byte stream nonce.
        streaming = magic == b"ONIP\x02"
        header_len = 57 if streaming else 58
        min_len = header_len + 16
        if len(data) < min_len:
            raise AssertionError(f"Encrypted ONIP archive too short: {len(data)} < {min_len}")
        salt = data[6:22]
        m_kib, t_cost, p_lanes = struct.unpack("<III", data[22:34])
        chunk_size = struct.unpack("<I", data[34:38])[0] if streaming else None
        if streaming and not 4096 <= chunk_size <= 4 * 1024 * 1024:
            raise AssertionError(f"Invalid ONIP chunk size: {chunk_size}")
        nonce = data[38:57] if streaming else data[34:58]
        ct = data[header_len:]
        return CfmpParsed(
            path=cfmp_path,
            magic=magic,
            mode=mode,
            zip_entries=[],
            manifest=None,
            salt=salt,
            argon2_m_kib=m_kib,
            argon2_t=t_cost,
            argon2_p=p_lanes,
            nonce=nonce,
            ciphertext_len=len(ct),
            chunk_size=chunk_size,
        )
    raise AssertionError(f"Unknown ONIP archive mode byte: 0x{mode:02x}")


def tamper_cfmp_byte(src: Path, dest: Path, *, offset: int = -1) -> Path:
    """Copy an `.onp` file flipping 1 bit at `offset` (default: last byte of AEAD tag)."""
    buf = bytearray(src.read_bytes())
    buf[offset] ^= 0x01
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(bytes(buf))
    return dest


def build_malicious_cfmp(
    dest: Path,
    *,
    raw_bytes: bytes | None = None,
    zip_slip_entry: str | None = None,
    include_manifest: bool = True,
) -> Path:
    """Create a malformed or zip-slip `.onp` archive for Tier 2/4 security tests."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if raw_bytes is not None:
        dest.write_bytes(raw_bytes)
        return dest

    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if include_manifest:
            zf.writestr(
                "manifest.json",
                json.dumps(
                    {
                        "schema_version": 1,
                        "profile": {"name": "Evil ONP"},
                        "fingerprint": {"preset_id": "lin_default", "target_os": "linux", "hardware": {}},
                    }
                ),
            )
        if zip_slip_entry:
            zf.writestr(zip_slip_entry, b"ONP_ZIP_SLIP_PAYLOAD\n")
        else:
            zf.writestr("browser_data/sentinel.txt", b"ok\n")
    dest.write_bytes(b"ONIP\x01\x00" + buf.getvalue())
    return dest


# ---------------------------------------------------------------------------
# 5. Firefox `.xpi` WebExtension Builder
# ---------------------------------------------------------------------------
def build_xpi(
    dest_xpi: Path,
    *,
    manifest: dict[str, Any] | None = None,
    raw_manifest_bytes: bytes | None = None,
    omit_manifest: bool = False,
    locales: dict[str, dict[str, dict[str, str]]] | None = None,
    include_icon: bool = True,
    icon_rel_path: str = "icons/icon-128.png",
    extra_entries: dict[str, bytes] | None = None,
) -> Path:
    """Create a valid, localized, missing-ID, malformed, or zip-slip `.xpi` archive."""
    dest_xpi.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest_xpi, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if not omit_manifest:
            if raw_manifest_bytes is not None:
                zf.writestr("manifest.json", raw_manifest_bytes)
            else:
                mf = (
                    dict(manifest)
                    if manifest is not None
                    else {
                        "manifest_version": 3,
                        "name": "Camoufox Helper MV3",
                        "version": "1.2.3",
                        "browser_specific_settings": {"gecko": {"id": "helper-mv3@camoufox.test"}},
                    }
                )
                if include_icon and "icons" not in mf:
                    mf["icons"] = {"128": icon_rel_path}
                zf.writestr("manifest.json", json.dumps(mf, indent=2).encode("utf-8"))

        if include_icon:
            zf.writestr(icon_rel_path, MINIMAL_PNG_1X1)

        if locales:
            for loc_code, messages in locales.items():
                zf.writestr(
                    f"_locales/{loc_code}/messages.json",
                    json.dumps(messages, ensure_ascii=False, indent=2).encode("utf-8"),
                )

        if extra_entries:
            for entry_name, content in extra_entries.items():
                zf.writestr(entry_name, content)
    return dest_xpi
