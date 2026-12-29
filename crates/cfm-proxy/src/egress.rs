//! Rust Network-Layer Egress Domain Firewall & Anti-SSRF Enforcement (`crates/cfm-proxy`).
//!
//! Enforced inside [`ProxyBridgeServer`](crate::ProxyBridgeServer) BEFORE dialing any upstream
//! proxy or direct socket, covering HTTP `CONNECT`, plain HTTP, and SOCKS5 (`ATYP=0x01/0x03/0x04`)
//! identically across both Camoufox (Firefox) and Chromium engines.
//!
//! Security invariants:
//! - Deny overrides allow (`blocked_domains` evaluated before `allowed_domains`).
//! - Trailing FQDN dot (`evil.com.`), ASCII case, and IPv6 brackets are normalized strictly.
//! - Subdomain wildcards (`*.shopify.com`) enforce a literal `.` boundary so `evilshopify.com`
//!   and `shopify.com.evil.com` NEVER match.
//! - Raw IP literals cannot bypass a domain-only allowlist.
//! - IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`), loopback, RFC 1918, CGNAT,
//!   cloud metadata link-local IPs, `localhost`/`*.localhost`, and non-canonical IPv4 formats
//!   (decimal/octal/hex/short-form) are blocked under `block_private_ips` (including post-DNS
//!   resolution in [`DirectEgressTransport`] to neutralize DNS-rebinding SSRF).
//! - **Upstream proxy remote-DNS caveat**: when routed through an upstream proxy (`socks5h` /
//!   HTTP `CONNECT`), domain names are resolved remotely by the upstream proxy to prevent local
//!   DNS leaks; preventing a public hostname from resolving remotely to a private IP behind the
//!   proxy depends on the upstream proxy's own egress controls.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use cfm_domain::models::ResolvedProxyUpstream;
use cfm_domain::traits::{AsyncReadWriteUnpin, ProxyTransport};
use cfm_domain::{AppError, AppResult, ErrorCode};
use tokio::net::TcpStream;

use crate::transport::{PARAM_REASON, PARAM_SCOPE, REASON_IO, REASON_TCP_CONNECT, SCOPE_TARGET};

pub(crate) const REASON_DNS_REBIND_PRIVATE_IP: &str = "dns_rebind_private_ip_blocked";

/// Returns a canonical static egress-denial reason if `reason` came from [`DirectEgressTransport`]
/// or [`EgressPolicy`] enforcement (so [`ProxyBridgeServer`](crate::ProxyBridgeServer) can emit
/// `403 Forbidden` / SOCKS5 `0x02` and invoke `on_egress_blocked`).
pub(crate) fn canonical_egress_denial_reason(reason: &str) -> Option<&'static str> {
    match reason {
        "dns_rebind_private_ip_blocked" => Some(REASON_DNS_REBIND_PRIVATE_IP),
        "invalid_host" => Some("invalid_host"),
        "domain_blocked" => Some("domain_blocked"),
        "raw_ip_not_allowlisted" => Some("raw_ip_not_allowlisted"),
        "domain_not_allowlisted" => Some("domain_not_allowlisted"),
        "private_ip_blocked" => Some("private_ip_blocked"),
        "localhost_blocked" => Some("localhost_blocked"),
        "non_canonical_ip_blocked" => Some("non_canonical_ip_blocked"),
        _ => None,
    }
}

/// Event emitted when the Rust Egress Firewall drops a blocked connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressBlockedEvent {
    pub host: String,
    pub port: u16,
    pub protocol: &'static str,
    pub reason: &'static str,
}

/// Callback invoked synchronously (must be fast/non-blocking) on every blocked egress attempt.
pub type EgressBlockedCallback = Arc<dyn Fn(EgressBlockedEvent) + Send + Sync>;

/// Verdict returned by [`EgressPolicy::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressDecision {
    Allow,
    Deny(&'static str),
}

impl EgressDecision {
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Network-layer domain & IP egress firewall policy attached to a [`ProxyBridgeServer`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    /// When non-empty, ONLY hosts matching at least one pattern here are permitted.
    pub allowed_domains: Vec<String>,
    /// Hosts matching any pattern here are unconditionally blocked (deny overrides allow).
    pub blocked_domains: Vec<String>,
    /// Blocks loopback, RFC 1918 private, link-local IMDS (`169.254.169.254`), ULA, CGNAT,
    /// multicast, and IPv4-mapped IPv6 private addresses unless explicitly listed as an exact
    /// IP literal in `allowed_domains`.
    pub block_private_ips: bool,
}

impl EgressPolicy {
    /// Builds a validated [`EgressPolicy`] from raw user/agent-key domain patterns.
    pub fn from_patterns(
        allowed_domains: &[String],
        blocked_domains: &[String],
        block_private_ips: bool,
    ) -> AppResult<Self> {
        let mut allowed = Vec::with_capacity(allowed_domains.len());
        for raw in allowed_domains {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = validate_domain_pattern(trimmed)?;
            if !allowed.contains(&norm) {
                allowed.push(norm);
            }
        }
        let mut blocked = Vec::with_capacity(blocked_domains.len());
        for raw in blocked_domains {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = validate_domain_pattern(trimmed)?;
            if !blocked.contains(&norm) {
                blocked.push(norm);
            }
        }
        Ok(Self {
            allowed_domains: allowed,
            blocked_domains: blocked,
            block_private_ips,
        })
    }

    /// Returns `true` when this policy enforces at least one egress restriction.
    pub fn is_active(&self) -> bool {
        !self.allowed_domains.is_empty()
            || !self.blocked_domains.is_empty()
            || self.block_private_ips
    }

    /// Returns `true` when explicit domain allowlist or blocklist rules are configured.
    ///
    /// Direct (no-proxy) profiles only attach [`DirectEgressTransport`] when domain rules are
    /// present so unrestricted direct agent sessions preserve `localhost`/LAN dev servers,
    /// HTTP/3 (QUIC), and OS system proxies (e.g. Clash/Mihomo/v2rayN/corporate proxies).
    /// Proxied profiles ALWAYS enforce the full [`EgressPolicy`] (including `block_private_ips`)
    /// inside their already-running `ProxyBridgeServer`.
    pub fn has_domain_rules(&self) -> bool {
        !self.allowed_domains.is_empty() || !self.blocked_domains.is_empty()
    }

    /// Evaluates whether `raw_host` is allowed to be contacted.
    pub fn evaluate(&self, raw_host: &str) -> EgressDecision {
        if !self.is_active() {
            return EgressDecision::Allow;
        }
        let Some(host) = normalize_target_host(raw_host) else {
            return EgressDecision::Deny("invalid_host");
        };

        // 1. Deny always overrides allow.
        if self
            .blocked_domains
            .iter()
            .any(|rule| pattern_matches_host(rule, &host))
        {
            return EgressDecision::Deny("domain_blocked");
        }

        let target_ip = host.parse::<IpAddr>().ok();

        // 1.5. Always reject non-canonical IPv4 hostnames (decimal, hex, octal, short-form,
        //      or all-numeric TLD) that upstream resolvers/proxies might parse as loopback/IMDS.
        if target_ip.is_none() && is_non_canonical_ipv4(&host) {
            return EgressDecision::Deny("non_canonical_ip_blocked");
        }

        // 2. Allowlist check (when configured).
        if !self.allowed_domains.is_empty() {
            let matched = self
                .allowed_domains
                .iter()
                .any(|rule| pattern_matches_host(rule, &host));
            if !matched {
                return if target_ip.is_some() {
                    EgressDecision::Deny("raw_ip_not_allowlisted")
                } else {
                    EgressDecision::Deny("domain_not_allowlisted")
                };
            }
            // Explicit IP literal match in `allowed_domains` intentionally permits that exact IP.
            return EgressDecision::Allow;
        }

        // 3. Private / SSRF IP & localhost/IMDS hostname block (when allowlist is open).
        if self.block_private_ips {
            if let Some(ip) = target_ip {
                if is_private_or_special_ip(ip) {
                    return EgressDecision::Deny("private_ip_blocked");
                }
            } else if is_localhost_or_imds_hostname(&host) {
                return EgressDecision::Deny("localhost_blocked");
            }
        }

        EgressDecision::Allow
    }

    /// Returns `true` when `ip` is explicitly allowlisted as an exact IP literal rule.
    pub fn is_ip_explicitly_allowlisted(&self, ip: IpAddr) -> bool {
        self.allowed_domains
            .iter()
            .any(|rule| rule.parse::<IpAddr>().ok() == Some(ip))
    }
}

/// Validates and normalizes a domain/IP firewall pattern.
///
/// Supported formats:
/// - Exact domain: `github.com`
/// - Wildcard subdomain (strictly subdomains): `*.shopify.com`
/// - Apex + subdomains: `.shopify.com`
/// - Exact IPv4 / IPv6 literal: `127.0.0.1`, `::1`, `[::1]`
pub fn validate_domain_pattern(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(invalid_domain_err("empty_or_too_long"));
    }
    if trimmed.bytes().any(|b| {
        b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b',' | b';')
    }) {
        return Err(invalid_domain_err("invalid_characters"));
    }

    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    let lower = lower.strip_suffix('.').unwrap_or(&lower);
    if lower.is_empty() || lower == "*" || lower == "*." {
        return Err(invalid_domain_err("wildcard_too_broad"));
    }

    let (prefix, domain_body) = if let Some(rest) = lower.strip_prefix("*.") {
        ("*.", rest)
    } else if let Some(rest) = lower.strip_prefix('.') {
        (".", rest)
    } else {
        ("", lower)
    };

    if domain_body.is_empty() || domain_body.contains('*') || domain_body.contains(':') {
        return Err(invalid_domain_err("invalid_domain_syntax"));
    }
    if !is_valid_dns_name(domain_body) || is_non_canonical_ipv4(domain_body) {
        return Err(invalid_domain_err("invalid_domain_syntax"));
    }

    Ok(format!("{prefix}{domain_body}"))
}

fn invalid_domain_err(reason: &str) -> AppError {
    AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", "allowed_domains")
        .with_param("reason", reason)
}

fn is_valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.starts_with('.') || name.ends_with('.') {
        return false;
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

fn is_localhost_or_imds_hostname(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "localhost.localdomain"
        || host.ends_with(".localhost.localdomain")
        || host == "ip6-localhost"
        || host.ends_with(".ip6-localhost")
        || host == "ip6-loopback"
        || host == "metadata"
        || host == "metadata.goog"
        || host == "metadata.google.internal"
        || host == "instance-data"
        || host == "instance-data.ec2.internal"
}

fn is_inet_aton_numeric_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = label.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Detects non-canonical IPv4 representations (`inet_aton` decimal/octal/hex/short-form such as
/// `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.000.000.001`, `127.1`, `127.0.1`, `0x7f.1`,
/// `169.254.43518`) and all-numeric / `0x<hex>` TLDs forbidden in public DNS (RFC 3696 §2).
///
/// Callers must check canonical `IpAddr::from_str` before invoking this helper.
fn is_non_canonical_ipv4(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() {
        return false;
    }
    if labels.len() <= 4 && labels.iter().all(|l| is_inet_aton_numeric_label(l)) {
        return true;
    }
    labels
        .last()
        .is_some_and(|tld| is_inet_aton_numeric_label(tld))
}

/// Normalizes a runtime connection host from HTTP `CONNECT`, plain HTTP, or SOCKS5.
pub(crate) fn normalize_target_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return None;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if unbracketed.contains(':') {
        return None;
    }
    let lower = unbracketed.to_ascii_lowercase();
    let stripped = lower.strip_suffix('.').unwrap_or(&lower);
    if stripped.is_empty() || stripped.contains("..") {
        return None;
    }
    if !is_valid_dns_name(stripped) {
        return None;
    }
    Some(stripped.to_string())
}

fn pattern_matches_host(rule: &str, host: &str) -> bool {
    // Exact IP literal rule
    if let Ok(rule_ip) = rule.parse::<IpAddr>() {
        return host.parse::<IpAddr>().ok() == Some(rule_ip);
    }
    // Domain rules NEVER match raw IP literals
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    if let Some(suffix) = rule.strip_prefix("*.") {
        // Strict subdomain match: requires `<non-empty>.<suffix>`
        host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else if let Some(suffix) = rule.strip_prefix('.') {
        // Apex + subdomain match
        host == suffix
            || (host.len() > suffix.len() + 1
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
    } else {
        host == rule
    }
}

/// Returns `true` if `ip` belongs to loopback, private RFC 1918, CGNAT, cloud metadata
/// link-local (`169.254.0.0/16`), ULA, multicast, unspecified, documentation, or IPv4-mapped
/// IPv6 equivalents.
pub fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_special_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_special_v4(mapped);
            }
            is_private_or_special_v6(v6)
        }
    }
}

fn is_private_or_special_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 198 && (o[1] & 0xFE) == 18) // 198.18.0.0/15 benchmark
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_private_or_special_v6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    let v4_from_pair =
        |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);

    // Deprecated IPv4-compatible IPv6 (::/96, RFC 4291) — reserved / embeds IPv4
    let is_ipv4_compat = seg[..6] == [0, 0, 0, 0, 0, 0];
    // SIIT IPv4-translated (::ffff:0:0/96, RFC 2765)
    let is_siit_private = seg[..6] == [0, 0, 0, 0, 0xffff, 0]
        && is_private_or_special_v4(v4_from_pair(seg[6], seg[7]));
    // NAT64 well-known prefix (64:ff9b::/96, RFC 6052) — block only private/special embedded IPv4
    let is_nat64_private = seg[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
        && is_private_or_special_v4(v4_from_pair(seg[6], seg[7]));
    // NAT64 local-use prefix (64:ff9b:1::/48, RFC 8215)
    let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
    // 6to4 (2002::/16, RFC 3056) embedding private/special IPv4
    let is_6to4_private =
        seg[0] == 0x2002 && is_private_or_special_v4(v4_from_pair(seg[1], seg[2]));
    // Teredo (2001:0000::/32, RFC 4380) embedding private/special server or inverted client IPv4
    let is_teredo_private = seg[0] == 0x2001
        && seg[1] == 0x0000
        && (is_private_or_special_v4(v4_from_pair(seg[2], seg[3]))
            || is_private_or_special_v4(v4_from_pair(!seg[6], !seg[7])));

    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || is_ipv4_compat
        || is_siit_private
        || is_nat64_private
        || is_nat64_local
        || is_6to4_private
        || is_teredo_private
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // 100::/64 Discard (RFC 6666)
        || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0) // 2001:2::/48 Benchmarking (RFC 5180)
        || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 Site-Local
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 Documentation
}

/// Direct-mode TCP transport strictly guarded by [`EgressPolicy`] AND post-DNS anti-SSRF
/// resolved-IP verification.
///
/// SECURITY BOUNDARY:
/// - NEVER used when an upstream proxy is configured (proxied profiles strictly use
///   `HttpProxyTransport` / `Socks5ProxyTransport` with zero direct fallback).
/// - ONLY instantiated by [`ProxyBridgeServer::start_direct_egress_firewall`](crate::ProxyBridgeServer::start_direct_egress_firewall)
///   for direct (no-proxy) profiles that carry an active [`EgressPolicy`].
pub(crate) struct DirectEgressTransport {
    policy: EgressPolicy,
    connect_timeout: Duration,
}

impl DirectEgressTransport {
    pub(crate) fn new(policy: EgressPolicy, connect_timeout: Duration) -> Self {
        Self {
            policy,
            connect_timeout,
        }
    }
}

#[async_trait]
impl ProxyTransport for DirectEgressTransport {
    fn scheme(&self) -> &'static str {
        "direct-egress-firewall"
    }

    async fn connect_tcp(
        &self,
        _upstream: &ResolvedProxyUpstream,
        target_host: &str,
        target_port: u16,
    ) -> Result<Box<dyn AsyncReadWriteUnpin>, AppError> {
        // 1. Defense-in-depth policy evaluation + normalized host (strips IPv6 brackets/whitespace)
        let Some(norm_host) = normalize_target_host(target_host) else {
            return Err(AppError::new(ErrorCode::ProxyUnreachable)
                .with_param(PARAM_SCOPE, SCOPE_TARGET)
                .with_param(PARAM_REASON, "invalid_host")
                .with_param("http_status", "403"));
        };
        if let EgressDecision::Deny(reason) = self.policy.evaluate(&norm_host) {
            return Err(AppError::new(ErrorCode::ProxyUnreachable)
                .with_param(PARAM_SCOPE, SCOPE_TARGET)
                .with_param(PARAM_REASON, reason)
                .with_param("http_status", "403"));
        }

        // 2. Resolve DNS and verify EVERY candidate IP before opening a TCP socket
        //    (neutralizes DNS-rebinding SSRF targeting 127.0.0.1 / 169.254.169.254 / RFC 1918).
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            self.connect_timeout,
            tokio::net::lookup_host((norm_host.as_str(), target_port)),
        )
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::ProxyUnreachable)
                .with_param(PARAM_SCOPE, SCOPE_TARGET)
                .with_param(PARAM_REASON, "target_timeout")
        })?
        .map_err(|_| {
            AppError::new(ErrorCode::ProxyUnreachable)
                .with_param(PARAM_SCOPE, SCOPE_TARGET)
                .with_param(PARAM_REASON, REASON_IO)
        })?
        .collect();

        if addrs.is_empty() {
            return Err(AppError::new(ErrorCode::ProxyUnreachable)
                .with_param(PARAM_SCOPE, SCOPE_TARGET)
                .with_param(PARAM_REASON, REASON_TCP_CONNECT));
        }

        if self.policy.block_private_ips {
            for addr in &addrs {
                if is_private_or_special_ip(addr.ip())
                    && !self.policy.is_ip_explicitly_allowlisted(addr.ip())
                {
                    return Err(AppError::new(ErrorCode::ProxyUnreachable)
                        .with_param(PARAM_SCOPE, SCOPE_TARGET)
                        .with_param(PARAM_REASON, REASON_DNS_REBIND_PRIVATE_IP)
                        .with_param("http_status", "403"));
                }
            }
        }

        // 3. Connect strictly to the verified resolved SocketAddr(s) (no second DNS lookup!).
        let mut last_err = None;
        for addr in addrs {
            match tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(Box::new(stream));
                }
                Ok(Err(err)) => last_err = Some(err.kind().to_string()),
                Err(_) => last_err = Some("timeout".to_string()),
            }
        }

        Err(AppError::new(ErrorCode::ProxyUnreachable)
            .with_param(PARAM_SCOPE, SCOPE_TARGET)
            .with_param(PARAM_REASON, REASON_TCP_CONNECT)
            .with_param(
                "detail",
                last_err.unwrap_or_else(|| "connect_failed".into()),
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_policy_enforces_wildcard_boundaries_trailing_dot_and_raw_ip_defenses() {
        let policy = EgressPolicy::from_patterns(
            &[
                "github.com".into(),
                "*.shopify.com".into(),
                ".stripe.com".into(),
            ],
            &["evil.shopify.com".into()],
            true,
        )
        .expect("valid policy");

        // Exact & trailing-dot normalization
        assert_eq!(policy.evaluate("github.com"), EgressDecision::Allow);
        assert_eq!(policy.evaluate("GITHUB.COM."), EgressDecision::Allow);
        assert_eq!(
            policy.evaluate("api.github.com"),
            EgressDecision::Deny("domain_not_allowlisted")
        );

        // Wildcard subdomain strict boundary
        assert_eq!(policy.evaluate("admin.shopify.com"), EgressDecision::Allow);
        assert_eq!(policy.evaluate("a.b.shopify.com."), EgressDecision::Allow);
        assert_eq!(
            policy.evaluate("shopify.com"),
            EgressDecision::Deny("domain_not_allowlisted")
        );
        assert_eq!(
            policy.evaluate("evilshopify.com"),
            EgressDecision::Deny("domain_not_allowlisted")
        );
        assert_eq!(
            policy.evaluate("shopify.com.attacker.xyz"),
            EgressDecision::Deny("domain_not_allowlisted")
        );

        // Deny overrides allow
        assert_eq!(
            policy.evaluate("evil.shopify.com"),
            EgressDecision::Deny("domain_blocked")
        );
        assert_eq!(
            policy.evaluate("EVIL.SHOPIFY.COM."),
            EgressDecision::Deny("domain_blocked")
        );

        // Dot-prefix matches apex + subdomains
        assert_eq!(policy.evaluate("stripe.com"), EgressDecision::Allow);
        assert_eq!(
            policy.evaluate("checkout.stripe.com"),
            EgressDecision::Allow
        );
        assert_eq!(
            policy.evaluate("notstripe.com"),
            EgressDecision::Deny("domain_not_allowlisted")
        );

        // Raw IP literals cannot bypass domain-only allowlists
        assert_eq!(
            policy.evaluate("1.1.1.1"),
            EgressDecision::Deny("raw_ip_not_allowlisted")
        );
        assert_eq!(
            policy.evaluate("169.254.169.254"),
            EgressDecision::Deny("raw_ip_not_allowlisted")
        );
        assert_eq!(
            policy.evaluate("[::ffff:127.0.0.1]"),
            EgressDecision::Deny("raw_ip_not_allowlisted")
        );
    }

    #[test]
    fn private_ip_classifier_blocks_loopback_rfc1918_imds_cgnat_and_ipv4_mapped_ipv6() {
        for raw in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let ip: IpAddr = raw.parse().expect("valid ip");
            assert!(
                is_private_or_special_ip(ip),
                "{raw} must be classified private/special"
            );
        }

        for raw in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = raw.parse().expect("valid ip");
            assert!(!is_private_or_special_ip(ip), "{raw} must be public");
        }
    }

    #[test]
    fn validate_domain_pattern_rejects_broad_wildcards_and_url_injection() {
        assert!(validate_domain_pattern("*").is_err());
        assert!(validate_domain_pattern("*.").is_err());
        assert!(validate_domain_pattern("https://github.com").is_err());
        assert!(validate_domain_pattern("github.com/path").is_err());
        assert!(validate_domain_pattern("a*b.com").is_err());
        assert!(validate_domain_pattern("foo..bar.com").is_err());
        assert_eq!(
            validate_domain_pattern("  *.GitHub.COM. ").unwrap(),
            "*.github.com"
        );
        assert_eq!(validate_domain_pattern("[::1]").unwrap(), "::1");
    }

    #[test]
    fn has_domain_rules_distinguishes_private_ip_only_from_domain_allowlist() {
        let private_only = EgressPolicy::from_patterns(&[], &[], true).unwrap();
        assert!(private_only.is_active());
        assert!(!private_only.has_domain_rules());

        let allowlisted =
            EgressPolicy::from_patterns(&["*.shopify.com".to_string()], &[], true).unwrap();
        assert!(allowlisted.is_active());
        assert!(allowlisted.has_domain_rules());

        let blocklisted =
            EgressPolicy::from_patterns(&[], &["evil.example".to_string()], false).unwrap();
        assert!(blocklisted.is_active());
        assert!(blocklisted.has_domain_rules());
    }

    #[test]
    fn open_allowlist_anti_ssrf_blocks_localhost_imds_and_non_canonical_ipv4() {
        let policy = EgressPolicy::from_patterns(&[], &[], true).unwrap();

        for local in [
            "localhost",
            "LOCALHOST.",
            "api.localhost",
            "a.b.localhost.",
            "localhost.localdomain",
            "sub.localhost.localdomain",
            "ip6-localhost",
            "sub.ip6-localhost",
            "ip6-loopback",
            "metadata",
            "metadata.goog",
            "metadata.google.internal",
            "instance-data",
            "instance-data.ec2.internal",
        ] {
            assert_eq!(
                policy.evaluate(local),
                EgressDecision::Deny("localhost_blocked"),
                "{local} must be blocked under block_private_ips"
            );
        }

        for embedded_v6 in [
            "::127.0.0.1",
            "[::169.254.169.254]",
            "::ffff:0:127.0.0.1",
            "64:ff9b::127.0.0.1",
            "[64:ff9b::169.254.169.254]",
            "64:ff9b:1::127.0.0.1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "100::1",
            "2001:2::1",
        ] {
            assert_eq!(
                policy.evaluate(embedded_v6),
                EgressDecision::Deny("private_ip_blocked"),
                "{embedded_v6} must be blocked under block_private_ips"
            );
        }
        // Legitimate public NAT64 IPv4-embedded address stays allowed
        assert_eq!(policy.evaluate("64:ff9b::8.8.8.8"), EgressDecision::Allow);

        for tricky_ip in [
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "127.000.000.001",
            "127.1",
            "127.0.1",
            "0x7f.1",
            "0x7f.0.0.1",
            "017700000001",
            "169.254.43518",
            "0xa9fea9fe",
            "0",
            "foo.12345",
        ] {
            assert_eq!(
                policy.evaluate(tricky_ip),
                EgressDecision::Deny("non_canonical_ip_blocked"),
                "{tricky_ip} must be rejected as non-canonical IPv4"
            );
            assert!(
                validate_domain_pattern(tricky_ip).is_err(),
                "{tricky_ip} must not be accepted as a domain pattern"
            );
        }

        // Legitimate public hostnames remain allowed
        for public in [
            "github.com",
            "123.example.com",
            "0x-protocol.org",
            "xn--bcher-kva.example",
        ] {
            assert_eq!(
                policy.evaluate(public),
                EgressDecision::Allow,
                "{public} must remain allowed"
            );
        }

        // Explicit localhost allowlist still permits exact localhost when opted in
        let explicit_local =
            EgressPolicy::from_patterns(&["localhost".to_string()], &[], true).unwrap();
        assert_eq!(explicit_local.evaluate("localhost"), EgressDecision::Allow);
    }
}
