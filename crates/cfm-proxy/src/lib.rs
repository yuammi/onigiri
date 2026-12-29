//! Proxy batch import parser, dual-layer GeoIP resolver, healthcheck engine,
//! anti-correlation occupancy queries, upstream HTTP/HTTPS/SOCKS5 transports, and local
//! loopback Proxy Bridge with hard Kill-Switch (`F020–F023`).

pub mod bridge;
pub mod checker;
pub mod egress;
pub mod geoip;
pub mod parser;
pub mod transport;

#[cfg(test)]
pub(crate) mod test_support;

pub use bridge::{ProxyBridgeConfig, ProxyBridgeServer};
pub use checker::{
    is_proxy_reused, resolve_proxy_upstream, ProgressCallback, ProxyCheckConfig, ProxyHealthChecker,
};
pub use egress::{
    is_private_or_special_ip, validate_domain_pattern, EgressBlockedCallback, EgressBlockedEvent,
    EgressDecision, EgressPolicy,
};
pub use geoip::{
    GeoIpInfo, GeoIpResolver, GeoIpSource, GeoIpStatus, LocalGeoIp, DEFAULT_GEOIP_ENDPOINTS,
    ENV_GEOIP_ENDPOINTS,
};
pub use parser::{
    batch_import_proxies, format_host_for_uri, normalize_proxy_host, parse_proxy_batch,
    parse_proxy_line, BatchImportProxyResult, ParsedProxyBatch, ParsedProxyLine,
    ProxyBatchLineError,
};
pub use transport::{
    transport_for_protocol, HttpProxyTransport, PrefixedStream, Socks5ProxyTransport,
};
