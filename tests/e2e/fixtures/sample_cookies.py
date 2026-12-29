"""Sample cookie payloads across Cookie-Editor JSON, EditThisCookie JSON,
Playwright JSON, Netscape cookies.txt, session cookies, and malformed inputs.
"""

from __future__ import annotations

import json
import time

FUTURE_EXPIRY_SEC = int(time.time()) + 86400 * 90  # +90 days (safely < 400d clamp)
FAR_FUTURE_EXPIRY_SEC = 4102444800  # Year 2099 (tests 400-day clamp)


def cookie_editor_json_payload() -> str:
    """Cookie-Editor / EditThisCookie mixed JSON schema."""
    return json.dumps(
        [
            {
                "name": "SID",
                "value": "g.a000-google-sid-value",
                "domain": ".google.com",
                "path": "/",
                "expirationDate": FUTURE_EXPIRY_SEC,
                "hostOnly": False,
                "httpOnly": True,
                "secure": True,
                "sameSite": "no_restriction",
            },
            {
                "name": "ACCOUNT_CHOOSER",
                "value": "AFx_host_only_val",
                "domain": "accounts.google.com",
                "path": "/",
                "expirationDate": FUTURE_EXPIRY_SEC,
                "hostOnly": True,
                "httpOnly": True,
                "secure": True,
                "sameSite": "lax",
            },
            {
                "name": "PREF_STRICT",
                "value": "strict_val_1",
                "domain": ".youtube.com",
                "path": "/watch",
                "expirationDate": FUTURE_EXPIRY_SEC,
                "hostOnly": False,
                "httpOnly": False,
                "secure": True,
                "sameSite": "strict",
            },
            {
                "name": "UNSET_SS",
                "value": "unset_samesite_val",
                "domain": "mail.google.com",
                "path": "/",
                "expirationDate": FUTURE_EXPIRY_SEC,
                "hostOnly": True,
                "httpOnly": False,
                "secure": True,
                "sameSite": "unspecified",
            },
        ]
    )


def playwright_json_payload() -> str:
    """Playwright storageState cookie JSON schema (uses `expires` + PascalCase `sameSite`)."""
    return json.dumps(
        [
            {
                "name": "PW_SESSION_ID",
                "value": "pw_val_98765",
                "domain": ".ads.google.com",
                "path": "/",
                "expires": FUTURE_EXPIRY_SEC,
                "httpOnly": True,
                "secure": True,
                "sameSite": "None",
            },
            {
                "name": "PW_LAX",
                "value": "pw_lax_val",
                "domain": "analytics.google.com",
                "path": "/app",
                "expires": FUTURE_EXPIRY_SEC,
                "httpOnly": False,
                "secure": False,
                "sameSite": "Lax",
            },
        ]
    )


def netscape_cookies_payload() -> str:
    """Standard Netscape cookies.txt with comments, #HttpOnly_, domain & host-only entries."""
    return "\n".join(
        [
            "# Netscape HTTP Cookie File",
            "# https://curl.se/docs/http-cookies.html",
            "",
            f"#HttpOnly_.google.com\tTRUE\t/\tTRUE\t{FUTURE_EXPIRY_SEC}\tNETSCAPE_SID\tns_sid_value_1",
            f"accounts.google.com\tFALSE\t/o\tTRUE\t{FUTURE_EXPIRY_SEC}\tNETSCAPE_HOST\tns_host_only_2",
            f".example.org\tTRUE\t/\tFALSE\t{FUTURE_EXPIRY_SEC}\tPLAIN_COOKIE\tplain_val_3",
            "",
        ]
    )


def session_cookies_json_payload() -> str:
    """Session cookies with expiry=0 or omitted expirationDate."""
    return json.dumps(
        [
            {
                "name": "SESS_ZERO",
                "value": "sess_val_zero",
                "domain": ".session.example.com",
                "path": "/",
                "expirationDate": 0,
                "hostOnly": False,
                "httpOnly": True,
                "secure": True,
                "sameSite": "lax",
            },
            {
                "name": "SESS_NULL",
                "value": "sess_val_null",
                "domain": "app.session.example.com",
                "path": "/",
                "expirationDate": None,
                "hostOnly": True,
                "httpOnly": False,
                "secure": False,
            },
        ]
    )


def session_cookies_netscape_payload() -> str:
    return "\n".join(
        [
            "# Netscape HTTP Cookie File",
            ".session-ns.example.com\tTRUE\t/\tTRUE\t0\tNS_SESS\tns_sess_val",
        ]
    )


def host_normalization_and_container_json_payload() -> str:
    """Covers hostOnly, subdomain, IPv4, localhost, and container originAttributes."""
    return json.dumps(
        [
            {
                "name": "SUB_COOKIE",
                "value": "sub1",
                "domain": "sub.example.com",
                "path": "/",
                "expirationDate": FUTURE_EXPIRY_SEC,
                "hostOnly": False,
                "httpOnly": False,
                "secure": True,
            },
            {
                "name": "HOST_ONLY",
                "value": "ho1",
                "domain": "exact.example.com",
                "path": "/",
                "expirationDate": FUTURE_EXPIRY_SEC,
                "hostOnly": True,
                "httpOnly": False,
                "secure": True,
            },
            {
                "name": "IPV4_COOKIE",
                "value": "ip1",
                "domain": "127.0.0.1",
                "path": "/",
                "expirationDate": FUTURE_EXPIRY_SEC,
                "hostOnly": True,
                "httpOnly": False,
                "secure": False,
            },
            {
                "name": "LOCALHOST_COOKIE",
                "value": "lh1",
                "domain": "localhost",
                "path": "/",
                "expirationDate": FUTURE_EXPIRY_SEC,
                "hostOnly": True,
                "httpOnly": False,
                "secure": False,
            },
            {
                "name": "CONTAINER_COOKIE",
                "value": "ct1",
                "domain": ".container.example.com",
                "path": "/",
                "expirationDate": FUTURE_EXPIRY_SEC,
                "hostOnly": False,
                "httpOnly": True,
                "secure": True,
                "originAttributes": "^userContextId=1",
            },
        ]
    )


def far_future_cookie_json_payload() -> str:
    return json.dumps(
        [
            {
                "name": "YEAR_2099",
                "value": "far_future_val",
                "domain": ".clamp.example.com",
                "path": "/",
                "expirationDate": FAR_FUTURE_EXPIRY_SEC,
                "hostOnly": False,
                "httpOnly": True,
                "secure": True,
                "sameSite": "lax",
            }
        ]
    )


MALFORMED_JSON_COOKIES: list[str] = [
    "{broken json",
    '[{"name": "only_name_no_domain"}]',
    '[{"domain": "", "name": "empty_dom", "value": "v"}]',
    '{"not": "an array"}',
]

MALFORMED_NETSCAPE_COOKIES: list[str] = [
    "only_three\tcolumns\there",
    ".google.com\tTRUE\t/\tTRUE\tNOT_A_NUMBER\tSID\tval",
]

INVALID_HOST_COOKIES_JSON = json.dumps(
    [
        {"name": "BAD1", "value": "v1", "domain": ".", "path": "/", "expirationDate": FUTURE_EXPIRY_SEC},
        {"name": "BAD2", "value": "v2", "domain": ".localhost", "path": "/", "expirationDate": FUTURE_EXPIRY_SEC},
        {"name": "BAD3", "value": "v3", "domain": ".127.0.0.1", "path": "/", "expirationDate": FUTURE_EXPIRY_SEC},
    ]
)
