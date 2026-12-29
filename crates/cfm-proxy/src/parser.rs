//! Tolerant multi-format proxy parser, deduplication, and atomic Vault-encrypted batch import (`F020`).

use std::collections::HashSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use cfm_crypto::{RedactedSecret, VaultManager, REDACTED_PLACEHOLDER};
use cfm_domain::models::{ProxyHealthStatus, ProxyNode, ProxyProtocol, SecretBlobUpdate};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use specta::Type;
use uuid::Uuid;

/// Parsed proxy specification from a single input line.
///
/// Deliberately does NOT implement `Serialize` and redacts `password` in `Debug`
/// so credentials can never leak into logs or IPC error payloads.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedProxyLine {
    pub line_number: u32,
    pub protocol: ProxyProtocol,
    /// Canonical lowercase host; IPv6 addresses are stored UNBRACKETED (e.g. `"::1"`).
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<RedactedSecret>,
    /// Default display name without credentials (`"{protocol}://{uri_host}:{port}"`).
    pub default_name: String,
}

impl fmt::Debug for ParsedProxyLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedProxyLine")
            .field("line_number", &self.line_number)
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field(
                "password",
                &self.password.as_ref().map(|_| REDACTED_PLACEHOLDER),
            )
            .field("default_name", &self.default_name)
            .finish()
    }
}

/// Structured per-line error emitted during tolerant proxy batch parsing.
///
/// NEVER includes the raw input line or credential values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProxyBatchLineError {
    pub line_number: u32,
    pub error: AppError,
}

/// Output of tolerant multi-line parsing prior to database deduplication & encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProxyBatch {
    pub entries: Vec<ParsedProxyLine>,
    pub errors: Vec<ProxyBatchLineError>,
}

/// IPC-ready result of [`batch_import_proxies`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct BatchImportProxyResult {
    pub imported: Vec<ProxyNode>,
    pub duplicates: u32,
    pub errors: Vec<ProxyBatchLineError>,
}

/// Formats a normalized proxy host for URI authority or `CONNECT` / `Host` headers,
/// wrapping raw IPv6 literals in `[...]`.
pub fn format_host_for_uri(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]")
    } else {
        trimmed.to_string()
    }
}

/// Validates and normalizes a proxy host (IPv4, IPv6, or RFC hostname).
///
/// IPv6 addresses (whether passed bracketed `[::1]` or unbracketed `::1`) are stored
/// in canonical lowercase unbracketed form (`"::1"`).
pub fn normalize_proxy_host(raw: &str) -> AppResult<String> {
    let invalid = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "host")
            .with_param("reason", "invalid_host")
    };

    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(invalid());
    }
    if trimmed.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@')
    }) {
        return Err(invalid());
    }

    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(invalid)?;
        let v6 = inner.parse::<Ipv6Addr>().map_err(|_| invalid())?;
        return Ok(v6.to_string());
    }

    if trimmed.contains('[') || trimmed.contains(']') {
        return Err(invalid());
    }

    if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        return Ok(v4.to_string());
    }
    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        return Ok(v6.to_string());
    }

    // Hostname validation: no leading/trailing dot, no `..`, labels 1..=63 ASCII `[a-z0-9_-]`.
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('.') || lower.ends_with('.') || lower.contains("..") {
        return Err(invalid());
    }
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(invalid());
        }
    }

    // Per RFC 3696 §2 and WHATWG URL §3.5, a hostname whose final label is all ASCII digits
    // cannot be a valid DNS hostname (blocks malformed IPv4 like `999.999.999.999`, `256.0.0.1`, `12345`).
    if lower
        .rsplit('.')
        .next()
        .is_some_and(|last| !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(invalid());
    }

    Ok(lower)
}

fn line_error(line_number: u32, reason: &str) -> ProxyBatchLineError {
    ProxyBatchLineError {
        line_number,
        error: AppError::new(ErrorCode::InvalidProxyFormat)
            .with_param("line", line_number.to_string())
            .with_param("reason", reason),
    }
}

fn parse_port(raw: &str, line_number: u32) -> Result<u16, ProxyBatchLineError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(line_error(line_number, "invalid_port"));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| line_error(line_number, "invalid_port"))?;
    if port == 0 {
        return Err(line_error(line_number, "invalid_port"));
    }
    Ok(port)
}

fn percent_decode_utf8(raw: &str, line_number: u32) -> Result<String, ProxyBatchLineError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(line_error(line_number, "invalid_percent_encoding"));
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or_else(|| line_error(line_number, "invalid_percent_encoding"))?;
            let lo = hex_val(bytes[i + 2])
                .ok_or_else(|| line_error(line_number, "invalid_percent_encoding"))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| line_error(line_number, "invalid_percent_encoding"))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_credentials(
    protocol: ProxyProtocol,
    username: &str,
    password: Option<&str>,
    line_number: u32,
) -> Result<(), ProxyBatchLineError> {
    if username.is_empty() || username.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(line_error(line_number, "invalid_credentials"));
    }
    // RFC 7617 §2 forbids `:` inside HTTP Basic Auth userids (SOCKS5 RFC 1929 allows it).
    if matches!(protocol, ProxyProtocol::Http | ProxyProtocol::Https) && username.contains(':') {
        return Err(line_error(line_number, "invalid_credentials"));
    }
    if let Some(pw) = password {
        if pw.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
            return Err(line_error(line_number, "invalid_credentials"));
        }
        if protocol == ProxyProtocol::Socks5 && pw.len() > 255 {
            return Err(line_error(line_number, "credentials_too_long"));
        }
    }
    if protocol == ProxyProtocol::Socks5 && username.len() > 255 {
        return Err(line_error(line_number, "credentials_too_long"));
    }
    Ok(())
}

fn parse_uri_host_port(
    host_part: &str,
    line_number: u32,
) -> Result<(String, u16), ProxyBatchLineError> {
    if host_part.starts_with('[') {
        let close = host_part
            .find(']')
            .ok_or_else(|| line_error(line_number, "invalid_host"))?;
        let ipv6_raw = &host_part[1..close];
        let v6 = ipv6_raw
            .parse::<Ipv6Addr>()
            .map_err(|_| line_error(line_number, "invalid_host"))?;
        let rest = &host_part[close + 1..];
        let port_raw = rest
            .strip_prefix(':')
            .ok_or_else(|| line_error(line_number, "invalid_port"))?;
        let port = parse_port(port_raw, line_number)?;
        return Ok((v6.to_string(), port));
    }

    if host_part.contains('[') || host_part.contains(']') {
        return Err(line_error(line_number, "invalid_host"));
    }

    let (host_raw, port_raw) = host_part
        .split_once(':')
        .ok_or_else(|| line_error(line_number, "invalid_format"))?;
    if port_raw.contains(':') {
        return Err(line_error(line_number, "invalid_host"));
    }

    let host =
        normalize_proxy_host(host_raw).map_err(|_| line_error(line_number, "invalid_host"))?;
    let port = parse_port(port_raw, line_number)?;
    Ok((host, port))
}

fn parse_uri_authority(
    protocol: ProxyProtocol,
    rest: &str,
    line_number: u32,
) -> Result<ParsedProxyLine, ProxyBatchLineError> {
    // Strip at most one optional trailing '/' and reject ANY remaining '/', '\', '?', or '#'
    // BEFORE searching for '@' so path/query/fragment segments containing '@' (including
    // WHATWG URL backslash path delimiters) cannot hijack the authority
    // (e.g. `http://1.2.3.4:8080/p@evil.com:9090` or `http://1.2.3.4:8080\p@evil.com:9090`).
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains('/')
        || authority.contains('\\')
        || authority.contains('?')
        || authority.contains('#')
    {
        return Err(line_error(line_number, "unexpected_path"));
    }

    let last_at = authority.rfind('@');
    let host_part = match last_at {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };

    let (username, password) = if let Some(at_idx) = last_at {
        let userinfo = &authority[..at_idx];
        if userinfo.is_empty() {
            return Err(line_error(line_number, "invalid_credentials"));
        }
        let (u_raw, p_raw_opt) = match userinfo.split_once(':') {
            Some((u, p)) => (u, Some(p)),
            None => (userinfo, None),
        };
        let decoded_user = percent_decode_utf8(u_raw, line_number)?;
        let decoded_pass = match p_raw_opt {
            Some(p_raw) => {
                let p = percent_decode_utf8(p_raw, line_number)?;
                if p.is_empty() {
                    None
                } else {
                    Some(p)
                }
            }
            None => None,
        };
        validate_credentials(
            protocol,
            &decoded_user,
            decoded_pass.as_deref(),
            line_number,
        )?;
        (Some(decoded_user), decoded_pass.map(RedactedSecret::new))
    } else {
        (None, None)
    };

    let (host, port) = parse_uri_host_port(host_part, line_number)?;
    let default_name = format!(
        "{}://{}:{}",
        protocol.as_str(),
        format_host_for_uri(&host),
        port
    );

    Ok(ParsedProxyLine {
        line_number,
        protocol,
        host,
        port,
        username,
        password,
        default_name,
    })
}

fn parse_unbracketed_colon_form(
    trimmed: &str,
    protocol: ProxyProtocol,
    line_number: u32,
) -> Result<(String, u16, Option<String>, Option<RedactedSecret>), ProxyBatchLineError> {
    let parts: Vec<&str> = trimmed.splitn(4, ':').collect();
    match parts.as_slice() {
        [host_raw, port_raw] => {
            let host = normalize_proxy_host(host_raw)
                .map_err(|_| line_error(line_number, "invalid_host"))?;
            let port = parse_port(port_raw, line_number)?;
            Ok((host, port, None, None))
        }
        [host_raw, port_raw, user, pass] => {
            let host = normalize_proxy_host(host_raw)
                .map_err(|_| line_error(line_number, "invalid_host"))?;
            let port = parse_port(port_raw, line_number)?;
            if user.is_empty() || pass.is_empty() {
                return Err(line_error(line_number, "invalid_credentials"));
            }
            validate_credentials(protocol, user, Some(pass), line_number)?;
            Ok((
                host,
                port,
                Some((*user).to_string()),
                Some(RedactedSecret::new(*pass)),
            ))
        }
        _ => Err(line_error(line_number, "invalid_format")),
    }
}

fn has_colon_delimited_host_port_prefix(trimmed: &str) -> bool {
    let mut parts = trimmed.splitn(4, ':');
    let (Some(host_raw), Some(port_raw), Some(user_raw), Some(_pass_raw)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    normalize_proxy_host(host_raw).is_ok()
        && !port_raw.is_empty()
        && port_raw.bytes().all(|b| b.is_ascii_digit())
        && !user_raw.contains('@')
}

fn looks_like_malformed_host_port(raw: &str) -> bool {
    if raw.starts_with('[') {
        let Some(close) = raw.find(']') else {
            return false;
        };
        if raw[1..close].parse::<Ipv6Addr>().is_err() {
            return false;
        }
        // Any bracketed IPv6 literal (`[2001:db8::1]`, `[::1]:`, `[::1]:abc`, `[::1]:0`,
        // `[::1]:99999`) is unambiguously a host target unless it has a valid 1..=65535 port.
        let Some(port_raw) = raw[close + 1..].strip_prefix(':') else {
            return true;
        };
        if port_raw.is_empty() || !port_raw.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
        return port_raw.parse::<u16>().map_or(true, |p| p == 0);
    }

    let Some((host_raw, port_raw)) = raw.rsplit_once(':') else {
        return false;
    };
    if host_raw.contains(':') {
        return false;
    }
    let is_unambiguous_host = host_raw.parse::<Ipv4Addr>().is_ok()
        || host_raw.eq_ignore_ascii_case("localhost")
        || (host_raw.contains('.') && normalize_proxy_host(host_raw).is_ok());
    if !is_unambiguous_host {
        return false;
    }
    if port_raw.is_empty() {
        return true;
    }
    if !port_raw.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    port_raw.parse::<u16>().map_or(true, |p| p == 0)
}

/// Parses the common regional proxy-pool export format `host:port@user:pass` (including
/// `[ipv6]:port@user:pass`) ONLY when standard RFC authority (`user[:pass]@host:port`) and
/// `host:port:user:pass` do not match.
///
/// Requires an unambiguous host (IPv4, IPv6, `localhost`, or dotted DNS hostname) and rejects
/// `/`, `\`, `?`, `#` so path-hijack inputs are never accepted.
fn try_parse_host_port_at_credentials(
    raw: &str,
    protocol: ProxyProtocol,
    line_number: u32,
) -> Option<ParsedProxyLine> {
    if raw.contains('/') || raw.contains('\\') || raw.contains('?') || raw.contains('#') {
        return None;
    }
    let (host_part, creds_part) = raw.split_once('@')?;
    if looks_like_malformed_host_port(creds_part) {
        return None;
    }
    if let Some((_, tail)) = raw.rsplit_once('@') {
        if looks_like_malformed_host_port(tail) {
            return None;
        }
    }
    let (host, port) = parse_uri_host_port(host_part, line_number).ok()?;
    let is_unambiguous_host = host.parse::<Ipv4Addr>().is_ok()
        || host.parse::<Ipv6Addr>().is_ok()
        || host.contains('.')
        || host == "localhost";
    if !is_unambiguous_host {
        return None;
    }
    let (user, pass) = creds_part.split_once(':')?;
    if user.is_empty() || pass.is_empty() {
        return None;
    }
    validate_credentials(protocol, user, Some(pass), line_number).ok()?;
    let default_name = format!(
        "{}://{}:{}",
        protocol.as_str(),
        format_host_for_uri(&host),
        port
    );
    Some(ParsedProxyLine {
        line_number,
        protocol,
        host,
        port,
        username: Some(user.to_string()),
        password: Some(RedactedSecret::new(pass)),
        default_name,
    })
}

/// Parses scheme-prefixed colon-form proxy exports (`protocol://host:port:user:pass` and
/// `protocol://[ipv6]:port:user:pass`) ONLY when standard RFC authority and
/// `host:port@user:pass` do not match.
///
/// Rejects `/`, `\`, `?`, `#` upfront so path/query/fragment/backslash authority-hijack
/// inputs are never accepted.
fn try_parse_scheme_colon_credentials(
    rest: &str,
    protocol: ProxyProtocol,
    line_number: u32,
) -> Option<ParsedProxyLine> {
    if rest.contains('/') || rest.contains('\\') || rest.contains('?') || rest.contains('#') {
        return None;
    }
    if let Some((_, after_at)) = rest.rsplit_once('@') {
        if parse_uri_host_port(after_at, line_number).is_ok()
            || looks_like_malformed_host_port(after_at)
        {
            return None;
        }
    }

    let (host, port, username, password) = if rest.starts_with('[') {
        let close = rest.find(']')?;
        let v6 = rest[1..close].parse::<Ipv6Addr>().ok()?;
        let after_bracket = rest[close + 1..].strip_prefix(':')?;
        let parts: Vec<&str> = after_bracket.splitn(3, ':').collect();
        match parts.as_slice() {
            [port_raw, user, pass] => {
                if user.is_empty() || pass.is_empty() {
                    return None;
                }
                let port = parse_port(port_raw, line_number).ok()?;
                validate_credentials(protocol, user, Some(pass), line_number).ok()?;
                (
                    v6.to_string(),
                    port,
                    Some((*user).to_string()),
                    Some(RedactedSecret::new(*pass)),
                )
            }
            _ => return None,
        }
    } else {
        if !has_colon_delimited_host_port_prefix(rest) {
            return None;
        }
        let (host, port, username, password) =
            parse_unbracketed_colon_form(rest, protocol, line_number).ok()?;
        username.as_ref()?;
        (host, port, username, password)
    };

    let default_name = format!(
        "{}://{}:{}",
        protocol.as_str(),
        format_host_for_uri(&host),
        port
    );
    Some(ParsedProxyLine {
        line_number,
        protocol,
        host,
        port,
        username,
        password,
        default_name,
    })
}

/// Parses a single proxy specification line.
///
/// Supported formats:
/// - `protocol://[user[:pass]@]host:port[/]` (`http`, `https`, `socks5`, `socks5h`, `socks` alias for `socks5`, case-insensitive; percent-decoded credentials)
/// - `protocol://host:port@user:pass` (regional proxy-pool fallback when right-hand side is not a valid `host:port`)
/// - `protocol://host:port:user:pass` (supports `[::1]:1080:user:pass` and colons inside `pass`, literal credentials)
/// - `user[:pass]@host:port[/]` (defaults to `http`, split on `rfind('@')`, supports `[::1]:8080`, percent-decoded credentials honoring RFC 7617 §2)
/// - `host:port@user:pass` (defaults to `http`, supports `[::1]:8080@user:pass`, literal credentials)
/// - `host:port:user:pass` (defaults to `http`, supports `[::1]:8080:user:pass` and colons inside `pass`, literal credentials)
/// - `host:port` (defaults to `http`, supports `[::1]:8080`)
///
/// Blank lines and lines starting with `#` return `Ok(None)`.
pub fn parse_proxy_line(
    raw_line: &str,
    line_number: u32,
) -> Result<Option<ParsedProxyLine>, ProxyBatchLineError> {
    let stripped_bom = raw_line.strip_prefix('\u{FEFF}').unwrap_or(raw_line);
    let trimmed = stripped_bom.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }

    if let Some((scheme_raw, rest)) = trimmed.split_once("://") {
        let protocol = if scheme_raw.eq_ignore_ascii_case("socks") {
            ProxyProtocol::Socks5
        } else {
            scheme_raw
                .parse::<ProxyProtocol>()
                .map_err(|_| line_error(line_number, "unsupported_scheme"))?
        };
        return match parse_uri_authority(protocol, rest, line_number) {
            Ok(entry) => Ok(Some(entry)),
            Err(err) => {
                if let Some(entry) = try_parse_host_port_at_credentials(rest, protocol, line_number)
                    .or_else(|| try_parse_scheme_colon_credentials(rest, protocol, line_number))
                {
                    Ok(Some(entry))
                } else {
                    Err(err)
                }
            }
        };
    }

    // Non-URI form defaults to HTTP.
    let protocol = ProxyProtocol::Http;

    if !trimmed.starts_with('[') && !has_colon_delimited_host_port_prefix(trimmed) {
        if let Some(at_idx) = trimmed.rfind('@') {
            match parse_uri_authority(protocol, trimmed, line_number) {
                Ok(entry) => return Ok(Some(entry)),
                Err(err) => {
                    // Preserve colon-form `host:port:user:pass` when `@` lives inside literal
                    // credentials (so the suffix after the last `@` is not a valid `host:port`).
                    let after_at = &trimmed[at_idx + 1..];
                    let after_at_clean = after_at.strip_suffix('/').unwrap_or(after_at);
                    if parse_uri_host_port(after_at_clean, line_number).is_err() {
                        if let Ok((host, port, username, password)) =
                            parse_unbracketed_colon_form(trimmed, protocol, line_number)
                        {
                            let default_name = format!(
                                "{}://{}:{}",
                                protocol.as_str(),
                                format_host_for_uri(&host),
                                port
                            );
                            return Ok(Some(ParsedProxyLine {
                                line_number,
                                protocol,
                                host,
                                port,
                                username,
                                password,
                                default_name,
                            }));
                        }
                        if let Some(entry) =
                            try_parse_host_port_at_credentials(trimmed, protocol, line_number)
                        {
                            return Ok(Some(entry));
                        }
                    }
                    return Err(err);
                }
            }
        }
    }

    let (host, port, username, password) = if trimmed.starts_with('[') {
        if let Some(entry) = try_parse_host_port_at_credentials(trimmed, protocol, line_number) {
            return Ok(Some(entry));
        }
        let close = trimmed
            .find(']')
            .ok_or_else(|| line_error(line_number, "invalid_host"))?;
        let ipv6_raw = &trimmed[1..close];
        let v6 = ipv6_raw
            .parse::<Ipv6Addr>()
            .map_err(|_| line_error(line_number, "invalid_host"))?;
        let after_bracket = &trimmed[close + 1..];
        let rest = after_bracket
            .strip_prefix(':')
            .ok_or_else(|| line_error(line_number, "invalid_format"))?;
        let parts: Vec<&str> = rest.splitn(3, ':').collect();
        match parts.as_slice() {
            [port_raw] => (
                v6.to_string(),
                parse_port(port_raw, line_number)?,
                None,
                None,
            ),
            [port_raw, user, pass] => {
                if user.is_empty() || pass.is_empty() {
                    return Err(line_error(line_number, "invalid_credentials"));
                }
                validate_credentials(protocol, user, Some(pass), line_number)?;
                (
                    v6.to_string(),
                    parse_port(port_raw, line_number)?,
                    Some((*user).to_string()),
                    Some(RedactedSecret::new(*pass)),
                )
            }
            _ => return Err(line_error(line_number, "invalid_format")),
        }
    } else {
        parse_unbracketed_colon_form(trimmed, protocol, line_number)?
    };

    let default_name = format!(
        "{}://{}:{}",
        protocol.as_str(),
        format_host_for_uri(&host),
        port
    );

    Ok(Some(ParsedProxyLine {
        line_number,
        protocol,
        host,
        port,
        username,
        password,
        default_name,
    }))
}

/// Tolerantly parses a multi-line proxy list, collecting valid entries and per-line errors
/// without aborting valid lines.
pub fn parse_proxy_batch(raw_text: &str) -> ParsedProxyBatch {
    let mut entries = Vec::new();
    let mut errors = Vec::new();

    for (idx, line) in raw_text.lines().enumerate() {
        let line_number = (idx + 1) as u32;
        match parse_proxy_line(line, line_number) {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) => {}
            Err(err) => errors.push(err),
        }
    }

    ParsedProxyBatch { entries, errors }
}

type ProxyDedupKey = (ProxyProtocol, String, u16, Option<String>);

fn dedup_key(
    protocol: ProxyProtocol,
    host: &str,
    port: u16,
    username: Option<&str>,
) -> ProxyDedupKey {
    let normalized =
        normalize_proxy_host(host).unwrap_or_else(|_| host.trim().to_ascii_lowercase());
    (protocol, normalized, port, username.map(str::to_string))
}

/// Tolerantly parses, deduplicates (against active DB rows AND within-batch duplicates),
/// atomically AEAD-encrypts all passwords via [`VaultManager`], and inserts new proxy nodes.
///
/// Atomicity guarantee: all passwords for new entries are encrypted BEFORE any database write,
/// so a locked Vault (`ErrorCode::VaultLocked`) leaves zero partial rows in SQLite.
pub fn batch_import_proxies(
    repo: &dyn StorageRepo,
    vault: &VaultManager,
    raw_text: &str,
) -> AppResult<BatchImportProxyResult> {
    let parsed = parse_proxy_batch(raw_text);

    // Seed dedup table with existing active (non-deleted) DB proxies.
    let existing = repo.list_proxies()?;
    let mut seen: HashSet<ProxyDedupKey> = existing
        .iter()
        .map(|p| dedup_key(p.protocol, &p.host, p.port, p.username.as_deref()))
        .collect();

    let mut duplicates: u32 = 0;
    let mut candidates = Vec::new();

    for entry in parsed.entries {
        let key = dedup_key(
            entry.protocol,
            &entry.host,
            entry.port,
            entry.username.as_deref(),
        );
        if !seen.insert(key) {
            duplicates = duplicates.saturating_add(1);
            continue;
        }
        candidates.push(entry);
    }

    // Atomic pre-encryption pass BEFORE any DB mutations.
    let now_ms = Utc::now().timestamp_millis();
    let mut prepared: Vec<(ProxyNode, SecretBlobUpdate)> = Vec::with_capacity(candidates.len());

    for entry in candidates {
        let (has_password, blob_update) = match entry.password.as_ref() {
            Some(secret) => {
                let ct = vault.encrypt_string(secret.expose_secret())?;
                (true, SecretBlobUpdate::Set(ct))
            }
            None => (false, SecretBlobUpdate::Clear),
        };

        let node = ProxyNode {
            id: Uuid::new_v4(),
            name: entry.default_name,
            protocol: entry.protocol,
            host: entry.host,
            port: entry.port,
            username: entry.username,
            has_password,
            last_exit_ip: None,
            last_country: None,
            last_city: None,
            last_timezone: None,
            last_latitude: None,
            last_longitude: None,
            last_latency_ms: None,
            health_status: ProxyHealthStatus::Unchecked,
            last_checked_at: None,
            revision: 1,
            created_at: now_ms,
            updated_at: now_ms,
            deleted_at: None,
        };
        prepared.push((node, blob_update));
    }

    let mut imported = Vec::with_capacity(prepared.len());
    for (node, blob_update) in prepared {
        repo.upsert_proxy(&node, blob_update)?;
        imported.push(node);
    }

    Ok(BatchImportProxyResult {
        imported,
        duplicates,
        errors: parsed.errors,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use cfm_crypto::{Argon2KdfParams, InMemoryDekStorage};
    use cfm_domain::models::{RuntimeMode, VaultKeyStorage};
    use cfm_storage::{Database, SqliteStorageRepo};
    use tempfile::TempDir;

    use super::*;

    fn make_repo_and_vault() -> (TempDir, Arc<SqliteStorageRepo>, VaultManager) {
        let tmp = TempDir::new().unwrap();
        let db = Arc::new(Database::open_in_memory().unwrap());
        let repo = Arc::new(SqliteStorageRepo::in_memory(db));
        let vault = VaultManager::open_with_config(
            tmp.path().to_path_buf(),
            RuntimeMode::Installed,
            Box::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring)),
            None,
            Argon2KdfParams {
                m_kib: 1024,
                t_cost: 1,
                p_cost: 1,
            },
            1_000,
        )
        .unwrap();
        (tmp, repo, vault)
    }

    #[test]
    fn parses_all_supported_formats_ipv6_percent_encoding_and_colon_passwords() {
        let input = "\u{FEFF}\
# Comment line\r\n\
   \r\n\
http://alice%40corp:p%3As%2Fs%251@1.2.3.4:8080\r\n\
HTTPS://USER:p@ss:123@PROXY.EXAMPLE.COM:8443/\r\n\
socks5://%E4%B8%AD:sec%20ret@198.51.100.1:1080\r\n\
socks5h://u:p@[0:0::1]:1080\r\n\
198.51.100.3:8080:bob:p:a%20s:s\r\n\
198.51.100.4:8080\r\n\
[::1]:8080\r\n\
[2001:db8::1]:9090:carol:x:y:z\r\n";

        let batch = parse_proxy_batch(input);
        assert!(
            batch.errors.is_empty(),
            "unexpected errors: {:?}",
            batch.errors
        );
        assert_eq!(batch.entries.len(), 8);

        assert_eq!(batch.entries[0].protocol, ProxyProtocol::Http);
        assert_eq!(batch.entries[0].username.as_deref(), Some("alice@corp"));
        assert_eq!(
            batch.entries[0].password.as_ref().unwrap().expose_secret(),
            "p:s/s%1"
        );
        assert_eq!(batch.entries[0].default_name, "http://1.2.3.4:8080");

        assert_eq!(batch.entries[1].protocol, ProxyProtocol::Https);
        assert_eq!(batch.entries[1].host, "proxy.example.com");
        assert_eq!(batch.entries[1].username.as_deref(), Some("USER"));
        assert_eq!(
            batch.entries[1].password.as_ref().unwrap().expose_secret(),
            "p@ss:123"
        );

        assert_eq!(batch.entries[2].protocol, ProxyProtocol::Socks5);
        assert_eq!(batch.entries[2].username.as_deref(), Some("中"));
        assert_eq!(
            batch.entries[2].password.as_ref().unwrap().expose_secret(),
            "sec ret"
        );

        assert_eq!(batch.entries[3].protocol, ProxyProtocol::Socks5);
        assert_eq!(batch.entries[3].host, "::1");
        assert_eq!(batch.entries[3].default_name, "socks5://[::1]:1080");

        // Colon form MUST NOT percent-decode and MUST preserve colons in password.
        assert_eq!(batch.entries[4].protocol, ProxyProtocol::Http);
        assert_eq!(batch.entries[4].username.as_deref(), Some("bob"));
        assert_eq!(
            batch.entries[4].password.as_ref().unwrap().expose_secret(),
            "p:a%20s:s"
        );

        assert_eq!(batch.entries[5].host, "198.51.100.4");
        assert_eq!(batch.entries[5].port, 8080);
        assert!(batch.entries[5].username.is_none());

        assert_eq!(batch.entries[6].host, "::1");
        assert_eq!(batch.entries[6].port, 8080);

        assert_eq!(batch.entries[7].host, "2001:db8::1");
        assert_eq!(batch.entries[7].port, 9090);
        assert_eq!(batch.entries[7].username.as_deref(), Some("carol"));
        assert_eq!(
            batch.entries[7].password.as_ref().unwrap().expose_secret(),
            "x:y:z"
        );

        // Debug representation MUST redact passwords.
        let dbg = format!("{batch:?}");
        assert!(!dbg.contains("p:s/s%1"));
        assert!(!dbg.contains("p@ss:123"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_invalid_lines_tolerantly_without_leaking_passwords() {
        let sentinel = "SUPER_SECRET_NEVER_LEAK_777";
        let input = format!(
            "\
1.2.3.4:0\n\
1.2.3.4:65536\n\
ftp://u:{sentinel}@1.2.3.4:8080\n\
http://u:{sentinel}%ZZ@1.2.3.4:8080\n\
http://u:{sentinel}@1.2.3.4:8080/evil\n\
1.2.3.4:8080:onlyuser\n\
socks5://u:{long_pw}@1.2.3.4:1080\n\
http://gooduser:{sentinel}@198.51.100.9:8080\n",
            long_pw = "a".repeat(256)
        );

        let (_tmp, repo, vault) = make_repo_and_vault();
        let res = batch_import_proxies(repo.as_ref(), &vault, &input).unwrap();
        assert_eq!(res.imported.len(), 1);
        assert_eq!(res.errors.len(), 7);
        assert_eq!(res.errors[0].line_number, 1);
        assert_eq!(res.errors[0].error.code, ErrorCode::InvalidProxyFormat);
        assert_eq!(res.errors[6].line_number, 7);

        let dbg = format!("{res:?}");
        let json = serde_json::to_string(&res).unwrap();
        assert!(!dbg.contains(sentinel));
        assert!(!json.contains(sentinel));
    }

    #[test]
    fn deduplicates_against_db_and_within_batch_respecting_username_and_normalization() {
        let (_tmp, repo, vault) = make_repo_and_vault();

        let first = "\
http://PROXY.EXAMPLE.COM:8080\n\
socks5://alice:pw1@[0:0::1]:1080\n";
        let r1 = batch_import_proxies(repo.as_ref(), &vault, first).unwrap();
        assert_eq!(r1.imported.len(), 2);
        assert_eq!(r1.duplicates, 0);

        // Second batch contains DB dupes (case/scheme/IPv6 variants), intra-batch dupes,
        // and a distinct username on the same endpoint (NOT a duplicate).
        let second = "\
proxy.example.com:8080\n\
socks5h://alice:pw_different@[::1]:1080\n\
socks5://bob:pw2@[::1]:1080\n\
socks5://bob:pw2@[::1]:1080\n";
        let r2 = batch_import_proxies(repo.as_ref(), &vault, second).unwrap();
        assert_eq!(r2.imported.len(), 1);
        assert_eq!(r2.imported[0].username.as_deref(), Some("bob"));
        assert_eq!(r2.duplicates, 3);
        assert!(r2.errors.is_empty());

        // Verify password was stored as AEAD ciphertext (never plaintext).
        let enc = repo
            .get_proxy_password_enc(r2.imported[0].id)
            .unwrap()
            .expect("ciphertext stored");
        assert!(!enc.windows(3).any(|w| w == b"pw2"));
        assert_eq!(vault.decrypt_string(&enc).unwrap().expose_secret(), "pw2");
    }

    #[test]
    fn vault_locked_is_atomic_with_zero_partial_db_writes() {
        let (_tmp, repo, vault) = make_repo_and_vault();
        let master_pw = RedactedSecret::new("StrongMaster#2026");
        vault.enable_master_password(&master_pw).unwrap();
        vault.lock().unwrap();

        let batch = "\
198.51.100.10:8080\n\
http://alice:SecretPass@198.51.100.11:8080\n";
        let err = batch_import_proxies(repo.as_ref(), &vault, batch)
            .expect_err("locked vault must fail atomically");
        assert_eq!(err.code, ErrorCode::VaultLocked);
        assert!(repo.list_proxies().unwrap().is_empty());

        // Unlock vault -> succeeds cleanly!
        vault.unlock(&master_pw, 2_000).unwrap();
        let res = batch_import_proxies(repo.as_ref(), &vault, batch).unwrap();
        assert_eq!(res.imported.len(), 2);
    }

    #[test]
    fn rejects_uri_authority_hijacking_invalid_numeric_hosts_and_http_colon_usernames() {
        // 1. URI authority hijacking via path/query/fragment containing '@'
        for hijack in [
            "http://1.2.3.4:8080/p@evil.com:9090",
            "http://u:p@1.2.3.4:8080?x=a@evil.com:9090",
            "http://u:p@1.2.3.4:8080#a@evil.com:9090",
            "http://1.2.3.4:8080//",
        ] {
            let err = parse_proxy_line(hijack, 1).expect_err("must reject authority hijack");
            assert_eq!(err.error.code, ErrorCode::InvalidProxyFormat);
            assert_eq!(
                err.error.params.get("reason").map(String::as_str),
                Some("unexpected_path"),
                "wrong reason for {hijack}"
            );
        }

        // 2. Malformed all-numeric IPv4 / numeric-final-label hostnames
        for bad_num in [
            "999.999.999.999:8080",
            "256.0.0.1:8080",
            "01.2.3.4:8080",
            "12345:8080",
            "http://999.999.999.999:8080",
        ] {
            let err = parse_proxy_line(bad_num, 2).expect_err("must reject invalid numeric host");
            assert_eq!(err.error.code, ErrorCode::InvalidProxyFormat);
            assert_eq!(
                err.error.params.get("reason").map(String::as_str),
                Some("invalid_host"),
                "wrong reason for {bad_num}"
            );
        }

        // 3. RFC 7617 §2: ':' in decoded username rejected for HTTP/HTTPS, allowed for SOCKS5
        for http_colon in [
            "http://ali%3Ace:pass@1.2.3.4:8080",
            "https://ali%3Ace:pass@1.2.3.4:8443",
        ] {
            let err =
                parse_proxy_line(http_colon, 3).expect_err("HTTP/HTTPS username ':' must fail");
            assert_eq!(err.error.code, ErrorCode::InvalidProxyFormat);
            assert_eq!(
                err.error.params.get("reason").map(String::as_str),
                Some("invalid_credentials")
            );
        }

        let socks_colon = parse_proxy_line("socks5://ali%3Ace:pass@1.2.3.4:1080", 4)
            .expect("SOCKS5 allows ':' in decoded username")
            .expect("valid entry");
        assert_eq!(socks_colon.protocol, ProxyProtocol::Socks5);
        assert_eq!(socks_colon.username.as_deref(), Some("ali:ce"));
        assert_eq!(
            socks_colon.password.as_ref().unwrap().expose_secret(),
            "pass"
        );
    }

    #[test]
    fn rejects_whatwg_backslash_authority_hijacking_while_preserving_encoded_and_colon_backslashes()
    {
        for hijack in [
            r"http://1.2.3.4:8080\p@evil.com:9090",
            r"https://u:SECRET_BACKSLASH_PW@1.2.3.4:8080\x@evil.com:9090",
            r"socks5://1.2.3.4:1080\p@evil.com:9090",
        ] {
            let err = parse_proxy_line(hijack, 1).expect_err("must reject WHATWG backslash hijack");
            assert_eq!(err.error.code, ErrorCode::InvalidProxyFormat);
            assert_eq!(
                err.error.params.get("reason").map(String::as_str),
                Some("unexpected_path"),
                "wrong reason for {hijack}"
            );
            let dbg = format!("{err:?}");
            let json = serde_json::to_string(&err).unwrap();
            assert!(!dbg.contains("SECRET_BACKSLASH_PW"));
            assert!(!json.contains("SECRET_BACKSLASH_PW"));
            assert!(!json.contains("evil.com"));
        }

        // Percent-encoded backslash (%5C) in URI password MUST remain accepted.
        let uri_encoded = parse_proxy_line("http://user:p%5Css@1.2.3.4:8080", 2)
            .expect("percent-encoded backslash password must succeed")
            .expect("valid entry");
        assert_eq!(uri_encoded.protocol, ProxyProtocol::Http);
        assert_eq!(uri_encoded.host, "1.2.3.4");
        assert_eq!(uri_encoded.port, 8080);
        assert_eq!(uri_encoded.username.as_deref(), Some("user"));
        assert_eq!(
            uri_encoded.password.as_ref().unwrap().expose_secret(),
            r"p\ss"
        );

        // Literal backslash in non-URI colon-form password MUST remain accepted verbatim.
        let colon_form = parse_proxy_line(r"1.2.3.4:8080:user:p\ss", 3)
            .expect("colon-form literal backslash password must succeed")
            .expect("valid entry");
        assert_eq!(colon_form.protocol, ProxyProtocol::Http);
        assert_eq!(colon_form.host, "1.2.3.4");
        assert_eq!(colon_form.port, 8080);
        assert_eq!(colon_form.username.as_deref(), Some("user"));
        assert_eq!(
            colon_form.password.as_ref().unwrap().expose_secret(),
            r"p\ss"
        );
    }

    #[test]
    fn parses_schemeless_userinfo_at_host_port_and_socks_alias() {
        // Basic user:pass@host:port defaults to http
        let basic = parse_proxy_line("customer-bob-cc-US:s3cr3t@gate.example.com:7000", 1)
            .expect("valid schemeless user:pass@host:port")
            .expect("entry");
        assert_eq!(basic.protocol, ProxyProtocol::Http);
        assert_eq!(basic.host, "gate.example.com");
        assert_eq!(basic.port, 7000);
        assert_eq!(basic.username.as_deref(), Some("customer-bob-cc-US"));
        assert_eq!(basic.password.as_ref().unwrap().expose_secret(), "s3cr3t");
        assert_eq!(basic.default_name, "http://gate.example.com:7000");

        // User-only without password & trailing slash
        let user_only = parse_proxy_line("alice@198.51.100.20:8080/", 2)
            .expect("valid schemeless user@host:port")
            .expect("entry");
        assert_eq!(user_only.protocol, ProxyProtocol::Http);
        assert_eq!(user_only.host, "198.51.100.20");
        assert_eq!(user_only.port, 8080);
        assert_eq!(user_only.username.as_deref(), Some("alice"));
        assert!(user_only.password.is_none());

        // rfind('@') preserves '@' and ':' in password, and supports bracketed [ipv6]:port
        let ipv6_at = parse_proxy_line("alice:p@ss:123@[2001:db8::1]:9090", 3)
            .expect("valid schemeless ipv6 with @ and : in password")
            .expect("entry");
        assert_eq!(ipv6_at.protocol, ProxyProtocol::Http);
        assert_eq!(ipv6_at.host, "2001:db8::1");
        assert_eq!(ipv6_at.port, 9090);
        assert_eq!(ipv6_at.username.as_deref(), Some("alice"));
        assert_eq!(
            ipv6_at.password.as_ref().unwrap().expose_secret(),
            "p@ss:123"
        );
        assert_eq!(ipv6_at.default_name, "http://[2001:db8::1]:9090");

        // Colon-form lines containing '@' inside literal user/password still parse intact
        let colon_user_at = parse_proxy_line("198.51.100.3:8080:alice@corp:secret", 4)
            .expect("colon form with @ in user")
            .expect("entry");
        assert_eq!(colon_user_at.host, "198.51.100.3");
        assert_eq!(colon_user_at.port, 8080);
        assert_eq!(colon_user_at.username.as_deref(), Some("alice@corp"));
        assert_eq!(
            colon_user_at.password.as_ref().unwrap().expose_secret(),
            "secret"
        );

        let colon_pw_at = parse_proxy_line(r"198.51.100.3:8080:bob:p\s@ss", 5)
            .expect("colon form with @ and backslash in password")
            .expect("entry");
        assert_eq!(colon_pw_at.host, "198.51.100.3");
        assert_eq!(colon_pw_at.port, 8080);
        assert_eq!(colon_pw_at.username.as_deref(), Some("bob"));
        assert_eq!(
            colon_pw_at.password.as_ref().unwrap().expose_secret(),
            r"p\s@ss"
        );

        // Colon-form lines whose literal password contains BOTH '@' and trailing ':digits'
        // (incl. backslash or raw '%ZZ') must remain colon-form, not hijack authority.
        for (raw, expected_pass) in [
            ("198.51.100.4:8080:user:p@ss:1234", "p@ss:1234"),
            (r"198.51.100.4:8080:user:p\s@ss:1234", r"p\s@ss:1234"),
            ("198.51.100.4:8080:user:p%ZZ@ss:1234", "p%ZZ@ss:1234"),
        ] {
            let parsed = parse_proxy_line(raw, 5)
                .expect("colon form with @ and :digits in password")
                .expect("entry");
            assert_eq!(parsed.protocol, ProxyProtocol::Http);
            assert_eq!(parsed.host, "198.51.100.4");
            assert_eq!(parsed.port, 8080);
            assert_eq!(parsed.username.as_deref(), Some("user"));
            assert_eq!(
                parsed.password.as_ref().unwrap().expose_secret(),
                expected_pass
            );
        }

        // Invalid numeric port in colon-form prefix with '@...:digits' in password must fail with invalid_port
        let bad_colon_port = parse_proxy_line("198.51.100.4:99999:user:p@ss:1234", 5)
            .expect_err("out-of-range colon-form port must fail");
        assert_eq!(bad_colon_port.error.code, ErrorCode::InvalidProxyFormat);
        assert_eq!(
            bad_colon_port
                .error
                .params
                .get("reason")
                .map(String::as_str),
            Some("invalid_port")
        );

        // Scheme-less authority whose colon-containing password starts with digits still parses as authority
        let num_pw_auth = parse_proxy_line("user:1234:pass@198.51.100.4:8080", 5)
            .expect("valid schemeless authority with numeric password segment")
            .expect("entry");
        assert_eq!(num_pw_auth.protocol, ProxyProtocol::Http);
        assert_eq!(num_pw_auth.host, "198.51.100.4");
        assert_eq!(num_pw_auth.port, 8080);
        assert_eq!(num_pw_auth.username.as_deref(), Some("user"));
        assert_eq!(
            num_pw_auth.password.as_ref().unwrap().expose_secret(),
            "1234:pass"
        );

        // RFC 7617 §2: ':' inside decoded HTTP Basic username must be rejected (even with numeric segment)
        for bad_user in [
            "ali%3Ace:pass@1.2.3.4:8080",
            "ali%3Ace:1234:pass@1.2.3.4:8080",
            "@1.2.3.4:8080",
            ":pass@1.2.3.4:8080",
        ] {
            let err = parse_proxy_line(bad_user, 6).expect_err("must reject invalid credentials");
            assert_eq!(err.error.code, ErrorCode::InvalidProxyFormat);
            assert_eq!(
                err.error.params.get("reason").map(String::as_str),
                Some("invalid_credentials"),
                "wrong reason for {bad_user}"
            );
        }

        // Authority hijacking via '/' or '\' before '@' remains rejected on scheme-less lines
        for hijack in [
            "1.2.3.4:8080/p@evil.com:9090",
            r"1.2.3.4:8080\p@evil.com:9090",
            "user:pass@1.2.3.4:8080/evil",
        ] {
            let err = parse_proxy_line(hijack, 7).expect_err("must reject path hijack");
            assert_eq!(err.error.code, ErrorCode::InvalidProxyFormat);
            assert_eq!(
                err.error.params.get("reason").map(String::as_str),
                Some("unexpected_path"),
                "wrong reason for {hijack}"
            );
        }

        // `socks://` alias normalizes to Socks5 (case-insensitive) and allows ':' in SOCKS5 username
        let socks_alias = parse_proxy_line("SOCKS://ali%3Ace:pw@[::1]:1080/", 8)
            .expect("valid socks:// alias")
            .expect("entry");
        assert_eq!(socks_alias.protocol, ProxyProtocol::Socks5);
        assert_eq!(socks_alias.host, "::1");
        assert_eq!(socks_alias.port, 1080);
        assert_eq!(socks_alias.username.as_deref(), Some("ali:ce"));
        assert_eq!(socks_alias.password.as_ref().unwrap().expose_secret(), "pw");
        assert_eq!(socks_alias.default_name, "socks5://[::1]:1080");
    }

    #[test]
    fn parses_regional_host_port_at_user_pass_formats_safely() {
        // Common CN/RU/VN/BR residential proxy export formats
        let ipv4 = parse_proxy_line("198.51.100.4:8080@alice:secret123", 1)
            .expect("valid IPv4 host:port@user:pass")
            .expect("entry");
        assert_eq!(ipv4.protocol, ProxyProtocol::Http);
        assert_eq!(ipv4.host, "198.51.100.4");
        assert_eq!(ipv4.port, 8080);
        assert_eq!(ipv4.username.as_deref(), Some("alice"));
        assert_eq!(ipv4.password.as_ref().unwrap().expose_secret(), "secret123");

        let with_scheme_and_at_pw =
            parse_proxy_line("socks5://geo.proxy-pool.example:1080@u1:p@ssword", 2)
                .expect("valid socks5://host:port@user:pass with @ in pass")
                .expect("entry");
        assert_eq!(with_scheme_and_at_pw.protocol, ProxyProtocol::Socks5);
        assert_eq!(with_scheme_and_at_pw.host, "geo.proxy-pool.example");
        assert_eq!(with_scheme_and_at_pw.port, 1080);
        assert_eq!(with_scheme_and_at_pw.username.as_deref(), Some("u1"));
        assert_eq!(
            with_scheme_and_at_pw
                .password
                .as_ref()
                .unwrap()
                .expose_secret(),
            "p@ssword"
        );

        let with_scheme_and_colon_pw =
            parse_proxy_line("socks5://geo.proxy-pool.example:1080@u1:secret:999", 2)
                .expect("valid socks5://host:port@user:pass with : in pass")
                .expect("entry");
        assert_eq!(with_scheme_and_colon_pw.protocol, ProxyProtocol::Socks5);
        assert_eq!(with_scheme_and_colon_pw.host, "geo.proxy-pool.example");
        assert_eq!(with_scheme_and_colon_pw.port, 1080);
        assert_eq!(with_scheme_and_colon_pw.username.as_deref(), Some("u1"));
        assert_eq!(
            with_scheme_and_colon_pw
                .password
                .as_ref()
                .unwrap()
                .expose_secret(),
            "secret:999"
        );

        let ipv6 = parse_proxy_line("[2001:db8::1]:1080@bob:pw", 3)
            .expect("valid IPv6 [host]:port@user:pass")
            .expect("entry");
        assert_eq!(ipv6.host, "2001:db8::1");
        assert_eq!(ipv6.port, 1080);
        assert_eq!(ipv6.username.as_deref(), Some("bob"));
        assert_eq!(ipv6.password.as_ref().unwrap().expose_secret(), "pw");

        // Standard RFC user:pass@host:port ALWAYS takes precedence
        let standard = parse_proxy_line("198.51.100.4:8080@203.0.113.9:9090", 4)
            .expect("RFC authority must win when right side is valid host:port")
            .expect("entry");
        assert_eq!(standard.host, "203.0.113.9");
        assert_eq!(standard.port, 9090);
        assert_eq!(standard.username.as_deref(), Some("198.51.100.4"));

        // Malformed port on right side (IPv4, bracketed IPv6, dotted FQDN, localhost) must NOT
        // be misparsed as user:pass (Audit #14 regression).
        for bad in [
            "http://u.ser:1234@198.51.100.4:99999",
            "http://u.ser:1234@[2001:db8::1]:99999",
            "socks5://u.ser:1234@[2001:db8::1]:0",
            "http://u.ser:1234@[2001:db8::1]:abc",
            "http://u.ser:1234@[2001:db8::1]:",
            "http://u.ser:1234@[2001:db8::1]",
            "http://u.ser:1234@proxy.example.com:99999",
            "http://u.ser:1234@localhost:0",
            "http://u.ser:1234@extra@proxy.example.com:99999",
            "http://u.ser:1234@foo:bar@198.51.100.4:",
        ] {
            let bad_port = parse_proxy_line(bad, 5)
                .expect_err("malformed right-side host:port must remain rejected");
            assert_eq!(bad_port.error.code, ErrorCode::InvalidProxyFormat);
        }

        // Valid numeric password on non-dotted username remains accepted in host:port@user:pass
        let num_pw = parse_proxy_line("198.51.100.4:8080@alice:123456", 6)
            .expect("valid host:port@alice:123456")
            .expect("entry");
        assert_eq!(num_pw.host, "198.51.100.4");
        assert_eq!(num_pw.port, 8080);
        assert_eq!(num_pw.username.as_deref(), Some("alice"));
        assert_eq!(num_pw.password.as_ref().unwrap().expose_secret(), "123456");
    }

    #[test]
    fn parses_scheme_prefixed_host_port_user_pass_while_preserving_hijack_guards() {
        let socks = parse_proxy_line("socks5://198.51.100.20:1080:myuser:mypass", 1)
            .expect("socks5://host:port:user:pass must parse cleanly")
            .expect("entry");
        assert_eq!(socks.protocol, ProxyProtocol::Socks5);
        assert_eq!(socks.host, "198.51.100.20");
        assert_eq!(socks.port, 1080);
        assert_eq!(socks.username.as_deref(), Some("myuser"));
        assert_eq!(socks.password.as_ref().unwrap().expose_secret(), "mypass");

        let http_colon_pw = parse_proxy_line("http://198.51.100.20:8080:alice:p:a:s:s", 2)
            .expect("http://host:port:user:pass with colons in password must parse")
            .expect("entry");
        assert_eq!(http_colon_pw.protocol, ProxyProtocol::Http);
        assert_eq!(http_colon_pw.host, "198.51.100.20");
        assert_eq!(http_colon_pw.port, 8080);
        assert_eq!(http_colon_pw.username.as_deref(), Some("alice"));
        assert_eq!(
            http_colon_pw.password.as_ref().unwrap().expose_secret(),
            "p:a:s:s"
        );

        let https_fqdn = parse_proxy_line("https://proxy.example.com:8443:bob:s3cr3t", 3)
            .expect("https://host:port:user:pass must parse")
            .expect("entry");
        assert_eq!(https_fqdn.protocol, ProxyProtocol::Https);
        assert_eq!(https_fqdn.host, "proxy.example.com");
        assert_eq!(https_fqdn.port, 8443);
        assert_eq!(https_fqdn.username.as_deref(), Some("bob"));
        assert_eq!(
            https_fqdn.password.as_ref().unwrap().expose_secret(),
            "s3cr3t"
        );

        let socks_ipv6 = parse_proxy_line("socks5://[2001:db8::1]:1080:carol:x:y:z", 4)
            .expect("socks5://[ipv6]:port:user:pass must parse")
            .expect("entry");
        assert_eq!(socks_ipv6.protocol, ProxyProtocol::Socks5);
        assert_eq!(socks_ipv6.host, "2001:db8::1");
        assert_eq!(socks_ipv6.port, 1080);
        assert_eq!(socks_ipv6.username.as_deref(), Some("carol"));
        assert_eq!(
            socks_ipv6.password.as_ref().unwrap().expose_secret(),
            "x:y:z"
        );

        // Authority-hijack paths/backslashes, invalid ports, and missing password MUST stay rejected.
        for bad in [
            "http://1.2.3.4:8080:user:pass/evil",
            r"socks5://1.2.3.4:1080:user:pass\evil",
            "socks5://198.51.100.20:99999:myuser:mypass",
            "http://198.51.100.20:8080:onlyuser",
        ] {
            let err = parse_proxy_line(bad, 5).expect_err("invalid or hijack form must fail");
            assert_eq!(err.error.code, ErrorCode::InvalidProxyFormat);
        }
    }
}
