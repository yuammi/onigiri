//! Single and bounded-concurrency batch proxy healthchecks routed strictly through
//! the target proxy, dual-layer GeoIP enrichment, DB health persistence, and proxy
//! anti-correlation occupancy queries (`F021`, `F022`).

use std::error::Error as StdError;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cfm_crypto::VaultManager;
use cfm_domain::events::ProxyCheckProgress;
use cfm_domain::models::{
    ProxyHealthReport, ProxyHealthStatus, ProxyNode, ProxyProtocol, ProxyUsage,
    ResolvedProxyUpstream,
};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use chrono::Utc;
use reqwest::StatusCode;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::geoip::{merge_geoip, parse_remote_geoip_body, GeoIpInfo, GeoIpResolver};
use crate::parser::format_host_for_uri;

/// Upper bound on remote GeoIP JSON / IP-echo response body reads (256 KiB).
const MAX_GEOIP_RESPONSE_BYTES: usize = 256 * 1024;

/// Callback invoked whenever a proxy healthcheck completes (single or batch).
pub type ProgressCallback = Arc<dyn Fn(ProxyCheckProgress) + Send + Sync>;

/// Tunable parameters for [`ProxyHealthChecker`].
#[derive(Debug, Clone)]
pub struct ProxyCheckConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub warn_latency_ms: u32,
    pub max_concurrency: usize,
    /// Empty in production (strict OS root store); populated ONLY in unit/integration tests.
    pub extra_root_certs: Vec<reqwest::Certificate>,
}

impl Default for ProxyCheckConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(15),
            warn_latency_ms: 1_500,
            max_concurrency: 8,
            extra_root_certs: Vec::new(),
        }
    }
}

/// Resolves an active (non-soft-deleted) proxy from SQLite and decrypts its optional password
/// strictly in memory via [`VaultManager`].
///
/// Never logs or exposes plaintext passwords in `AppError`.
pub fn resolve_proxy_upstream(
    repo: &dyn StorageRepo,
    vault: &VaultManager,
    proxy_id: Uuid,
) -> AppResult<ResolvedProxyUpstream> {
    let not_found =
        || AppError::new(ErrorCode::ProxyNotFound).with_param("proxy_id", proxy_id.to_string());

    let node = repo
        .get_proxy(proxy_id)?
        .filter(|p| p.deleted_at.is_none())
        .ok_or_else(not_found)?;

    let password = match repo.get_proxy_password_enc(proxy_id)? {
        Some(blob) if !blob.is_empty() => {
            let secret = vault.decrypt_string(&blob)?;
            Some(secret.expose_secret().to_string())
        }
        _ => None,
    };

    Ok(ResolvedProxyUpstream {
        protocol: node.protocol,
        host: node.host,
        port: node.port,
        username: node.username,
        password,
    })
}

/// Advisory anti-correlation reuse check (`F022`): returns `true` when `usage` includes
/// any active profile other than `excluding_profile` (non-blocking warning).
pub fn is_proxy_reused(usage: &ProxyUsage, excluding_profile: Option<Uuid>) -> bool {
    usage
        .profile_ids
        .iter()
        .any(|id| Some(*id) != excluding_profile)
}

/// Executes proxy-routed healthchecks, persists GeoIP/latency metrics to `StorageRepo`,
/// emits [`ProxyCheckProgress`] events, and serves proxy occupancy queries.
pub struct ProxyHealthChecker {
    repo: Arc<dyn StorageRepo>,
    vault: Arc<VaultManager>,
    geoip: Arc<GeoIpResolver>,
    config: ProxyCheckConfig,
}

impl ProxyHealthChecker {
    pub fn new(
        repo: Arc<dyn StorageRepo>,
        vault: Arc<VaultManager>,
        geoip: Arc<GeoIpResolver>,
        config: ProxyCheckConfig,
    ) -> Self {
        Self {
            repo,
            vault,
            geoip,
            config,
        }
    }

    pub fn config(&self) -> &ProxyCheckConfig {
        &self.config
    }

    /// Checks a single proxy strictly through its upstream tunnel, updates SQLite health columns
    /// (never clobbering credentials), and emits a 1/1 progress event.
    pub async fn check_proxy(
        &self,
        proxy_id: Uuid,
        on_progress: Option<ProgressCallback>,
    ) -> AppResult<ProxyHealthReport> {
        // Fail fast on missing/soft-deleted proxy or locked Vault WITHOUT modifying DB!
        let upstream = resolve_proxy_upstream(self.repo.as_ref(), self.vault.as_ref(), proxy_id)?;
        let batch_id = Uuid::new_v4();

        match probe_upstream_with_geoip(&upstream, &self.geoip, &self.config).await {
            Ok((geo, latency_ms)) => {
                let report = build_success_report(proxy_id, &geo, latency_ms, &self.config);
                self.repo.update_proxy_health(&report)?;
                emit_progress(&on_progress, batch_id, 1, 1, &report);
                Ok(report)
            }
            Err(err) => {
                let failure_report = if err.code == ErrorCode::GeoIpLookupFailed {
                    let existing = self.repo.get_proxy(proxy_id)?;
                    build_geoip_warn_report(proxy_id, existing.as_ref())
                } else {
                    build_error_report(proxy_id)
                };
                tracing::warn!(
                    target: "cfm_proxy::checker",
                    proxy_id = %proxy_id,
                    err_code = err.code.as_str(),
                    persisted_health_status = failure_report.health_status.as_str(),
                    "proxy healthcheck failed; persisting health status"
                );
                self.repo.update_proxy_health(&failure_report)?;
                emit_progress(&on_progress, batch_id, 1, 1, &failure_report);
                Err(err)
            }
        }
    }

    /// Checks all active proxies with bounded concurrency (`config.max_concurrency`),
    /// sharing a single `batch_id` across all [`ProxyCheckProgress`] callbacks.
    ///
    /// Fail-fast atomicity: if any active proxy stores an encrypted password while the Vault is
    /// locked, returns `Err(ErrorCode::VaultLocked)` upfront without modifying any DB health rows.
    pub async fn check_all_proxies(
        &self,
        on_progress: Option<ProgressCallback>,
    ) -> AppResult<Vec<ProxyHealthReport>> {
        let proxies = self.repo.list_proxies()?;
        if proxies.is_empty() {
            return Ok(Vec::new());
        }

        if proxies.iter().any(|p| p.has_password) && !self.vault.is_unlocked() {
            return Err(AppError::new(ErrorCode::VaultLocked));
        }

        // Pre-resolve all upstreams upfront so VaultLocked / DecryptionFailed cannot corrupt rows.
        let count = proxies.len();
        let mut work_items = Vec::with_capacity(count);
        for (idx, node) in proxies.into_iter().enumerate() {
            let upstream =
                resolve_proxy_upstream(self.repo.as_ref(), self.vault.as_ref(), node.id)?;
            work_items.push((idx, node, upstream));
        }

        let total = work_items.len() as u32;
        let batch_id = Uuid::new_v4();
        let completed = Arc::new(AtomicU32::new(0));
        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrency.max(1)));
        let mut join_set = JoinSet::new();

        for (idx, existing_node, upstream) in work_items {
            let permit = semaphore.clone().acquire_owned().await.map_err(|_| {
                AppError::new(ErrorCode::InternalError).with_param("detail", "semaphore_closed")
            })?;
            let repo = Arc::clone(&self.repo);
            let geoip = Arc::clone(&self.geoip);
            let config = self.config.clone();
            let completed_c = Arc::clone(&completed);
            let progress_c = on_progress.clone();

            join_set.spawn(async move {
                let _permit = permit;
                let proxy_id = existing_node.id;
                let report = match probe_upstream_with_geoip(&upstream, &geoip, &config).await {
                    Ok((geo, latency_ms)) => {
                        build_success_report(proxy_id, &geo, latency_ms, &config)
                    }
                    Err(err) => {
                        let failure_report = if err.code == ErrorCode::GeoIpLookupFailed {
                            build_geoip_warn_report(proxy_id, Some(&existing_node))
                        } else {
                            build_error_report(proxy_id)
                        };
                        tracing::warn!(
                            target: "cfm_proxy::checker",
                            proxy_id = %proxy_id,
                            err_code = err.code.as_str(),
                            persisted_health_status = failure_report.health_status.as_str(),
                            "batch proxy healthcheck failed; persisting health status"
                        );
                        failure_report
                    }
                };

                let db_res = repo.update_proxy_health(&report);
                let done = completed_c.fetch_add(1, Ordering::SeqCst) + 1;
                emit_progress(&progress_c, batch_id, done, total, &report);
                (idx, report, db_res)
            });
        }

        let mut ordered: Vec<Option<ProxyHealthReport>> = vec![None; count];
        while let Some(joined) = join_set.join_next().await {
            let (idx, report, db_res) = joined.map_err(|_| {
                AppError::new(ErrorCode::InternalError).with_param("detail", "proxy_check_panicked")
            })?;
            db_res?;
            ordered[idx] = Some(report);
        }

        Ok(ordered.into_iter().flatten().collect())
    }

    /// Returns anti-correlation occupancy details for a single proxy (`F022`).
    pub fn get_proxy_usage(&self, proxy_id: Uuid) -> AppResult<ProxyUsage> {
        self.repo.get_proxy_usage(proxy_id)
    }

    /// Returns anti-correlation occupancy details across all active proxies (`F022`).
    pub fn list_all_proxy_usages(&self) -> AppResult<Vec<ProxyUsage>> {
        self.repo.list_all_proxy_usages()
    }
}

/// Builds a `reqwest::Client` pinned strictly to `upstream` using native OS TLS (`native-tls`)
/// and remote DNS (`socks5h://` for SOCKS5).
///
/// CRITICAL: Uses `Proxy::all(...)?.no_proxy(None)` and NEVER calls `ClientBuilder::no_proxy()`
/// after `.proxy(...)`, ensuring local loopback test endpoints ALSO route strictly via the proxy.
pub(crate) fn build_proxied_client(
    upstream: &ResolvedProxyUpstream,
    config: &ProxyCheckConfig,
) -> AppResult<reqwest::Client> {
    let host = upstream.host.trim();
    if host.is_empty() || upstream.port == 0 {
        return Err(AppError::new(ErrorCode::ProxyUnreachable)
            .with_param("host", host)
            .with_param("port", upstream.port.to_string()));
    }

    let scheme = match upstream.protocol {
        ProxyProtocol::Http => "http",
        ProxyProtocol::Https => "https",
        // CRITICAL: socks5h forces 100% remote DNS resolution on the upstream proxy!
        ProxyProtocol::Socks5 => "socks5h",
    };

    let proxy_url = format!("{scheme}://{}:{}", format_host_for_uri(host), upstream.port);
    let mut proxy = reqwest::Proxy::all(&proxy_url)
        .map_err(|_| {
            AppError::new(ErrorCode::ProxyUnreachable)
                .with_param("host", host)
                .with_param("port", upstream.port.to_string())
        })?
        .no_proxy(None);

    if upstream.username.is_some() || upstream.password.is_some() {
        let escaped_user =
            escape_percent_for_reqwest_basic_auth(upstream.username.as_deref().unwrap_or(""));
        let escaped_pass =
            escape_percent_for_reqwest_basic_auth(upstream.password.as_deref().unwrap_or(""));
        proxy = proxy.basic_auth(&escaped_user, &escaped_pass);
    }

    let mut builder = reqwest::Client::builder()
        .tls_backend_native()
        .proxy(proxy)
        .connect_timeout(config.connect_timeout)
        .timeout(config.request_timeout)
        .redirect(reqwest::redirect::Policy::limited(3));

    if !config.extra_root_certs.is_empty() {
        builder = builder.tls_certs_merge(config.extra_root_certs.clone());
    }

    builder.build().map_err(|_| {
        AppError::new(ErrorCode::InternalError).with_param("detail", "proxy_client_init_failed")
    })
}

async fn probe_upstream_with_geoip(
    upstream: &ResolvedProxyUpstream,
    geoip: &GeoIpResolver,
    config: &ProxyCheckConfig,
) -> AppResult<(GeoIpInfo, u32)> {
    let client = build_proxied_client(upstream, config)?;
    let endpoints = geoip.effective_endpoints();
    if endpoints.is_empty() {
        return Err(AppError::new(ErrorCode::GeoIpLookupFailed)
            .with_param("reason", "no_endpoints_configured"));
    }

    let host = upstream.host.trim();
    let port_str = upstream.port.to_string();
    let mut saw_endpoint_http_response = false;
    let mut proxy_liveness_verified = false;
    let total_endpoints = endpoints.len();
    let probe_started = Instant::now();
    let mut attempts = 0usize;
    let mut short_circuited = false;

    for (idx, endpoint) in endpoints.iter().enumerate() {
        attempts += 1;
        let started = Instant::now();
        match client.get(endpoint).send().await {
            Ok(resp) => {
                let status = resp.status();
                let elapsed_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                    tracing::debug!(
                        target: "cfm_proxy::checker",
                        proxy_host = host,
                        proxy_port = upstream.port,
                        attempt = idx + 1,
                        total_endpoints,
                        elapsed_ms,
                        http_status = status.as_u16(),
                        "proxy healthcheck received 407 proxy auth required"
                    );
                    return Err(AppError::new(ErrorCode::ProxyAuthFailed)
                        .with_param("host", host)
                        .with_param("port", &port_str));
                }

                if status.is_success() {
                    if let Some(body) =
                        read_bounded_response_text(resp, MAX_GEOIP_RESPONSE_BYTES).await
                    {
                        if let Some(remote) = parse_remote_geoip_body(&body) {
                            let latency_ms =
                                started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                            let local = match geoip.lookup_local(remote.exit_ip) {
                                Ok(loc) => loc,
                                Err(_) => {
                                    tracing::warn!(
                                        "local GeoIP lookup returned error; continuing with Layer 2 remote fallback"
                                    );
                                    None
                                }
                            };
                            let info = merge_geoip(local, remote);
                            tracing::debug!(
                                target: "cfm_proxy::checker",
                                proxy_host = host,
                                proxy_port = upstream.port,
                                attempt = idx + 1,
                                total_endpoints,
                                latency_ms,
                                "proxy healthcheck succeeded"
                            );
                            return Ok((info, latency_ms));
                        }
                    }
                    saw_endpoint_http_response = true;
                } else if !matches!(
                    status,
                    StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
                ) {
                    saw_endpoint_http_response = true;
                }
                tracing::debug!(
                    target: "cfm_proxy::checker",
                    proxy_host = host,
                    proxy_port = upstream.port,
                    attempt = idx + 1,
                    total_endpoints,
                    elapsed_ms,
                    http_status = status.as_u16(),
                    saw_endpoint_http_response,
                    "proxy healthcheck endpoint returned non-usable HTTP response"
                );
            }
            Err(err) => {
                let elapsed_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                if is_proxy_auth_reqwest_error(&err) {
                    tracing::debug!(
                        target: "cfm_proxy::checker",
                        proxy_host = host,
                        proxy_port = upstream.port,
                        attempt = idx + 1,
                        total_endpoints,
                        elapsed_ms,
                        "proxy healthcheck failed with proxy auth error"
                    );
                    return Err(AppError::new(ErrorCode::ProxyAuthFailed)
                        .with_param("host", host)
                        .with_param("port", &port_str));
                }
                let io_kind = deepest_io_error_kind(&err);
                // Short-circuit ONLY when the proxy's own TCP port (or SOCKS5 Phase-A greeting)
                // is dead/unreachable. Never short-circuit multi-endpoint GeoIP failover purely
                // because GeoIP endpoint #1 timed out through a healthy proxy.
                let mut should_short_circuit = false;
                if !saw_endpoint_http_response
                    && idx + 1 < total_endpoints
                    && !proxy_liveness_verified
                    && (err.is_connect() || err.is_timeout())
                {
                    let direct_tcp_refused = upstream.protocol != ProxyProtocol::Socks5
                        && err.is_connect()
                        && matches!(
                            io_kind,
                            Some(
                                std::io::ErrorKind::ConnectionRefused
                                    | std::io::ErrorKind::NetworkUnreachable
                                    | std::io::ErrorKind::HostUnreachable
                                    | std::io::ErrorKind::AddrNotAvailable
                            )
                        );
                    if direct_tcp_refused
                        || probe_proxy_port_unreachable(upstream, config.connect_timeout).await
                    {
                        should_short_circuit = true;
                    } else {
                        proxy_liveness_verified = true;
                    }
                }
                tracing::debug!(
                    target: "cfm_proxy::checker",
                    proxy_host = host,
                    proxy_port = upstream.port,
                    attempt = idx + 1,
                    total_endpoints,
                    elapsed_ms,
                    is_connect = err.is_connect(),
                    is_timeout = err.is_timeout(),
                    io_kind = ?io_kind,
                    proxy_liveness_verified,
                    short_circuited = should_short_circuit,
                    "proxy healthcheck probe attempt failed"
                );
                if should_short_circuit {
                    short_circuited = true;
                    break;
                }
            }
        }
    }

    let total_elapsed_ms = probe_started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    let final_code = if saw_endpoint_http_response {
        ErrorCode::GeoIpLookupFailed
    } else {
        ErrorCode::ProxyUnreachable
    };
    tracing::warn!(
        target: "cfm_proxy::checker",
        proxy_host = host,
        proxy_port = upstream.port,
        attempts,
        total_endpoints,
        total_elapsed_ms,
        saw_endpoint_http_response,
        short_circuited,
        result_code = final_code.as_str(),
        "proxy healthcheck exhausted endpoints"
    );

    if saw_endpoint_http_response {
        Err(AppError::new(ErrorCode::GeoIpLookupFailed)
            .with_param("reason", "all_endpoints_failed"))
    } else {
        Err(AppError::new(ErrorCode::ProxyUnreachable)
            .with_param("host", host)
            .with_param("port", port_str))
    }
}

/// Directly probes whether the proxy's own TCP port (and SOCKS5 Phase-A greeting for SOCKS5)
/// is unreachable/stalled, without involving any remote GeoIP target hostname.
async fn probe_proxy_port_unreachable(upstream: &ResolvedProxyUpstream, timeout: Duration) -> bool {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let raw_host = upstream.host.trim();
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    let connect_res = tokio::time::timeout(
        timeout,
        tokio::net::TcpStream::connect((host, upstream.port)),
    )
    .await;
    let Ok(Ok(mut stream)) = connect_res else {
        return true;
    };

    if upstream.protocol == ProxyProtocol::Socks5 {
        let method = if upstream.username.is_some() || upstream.password.is_some() {
            0x02u8
        } else {
            0x00u8
        };
        let phase_a = tokio::time::timeout(timeout, async {
            stream.write_all(&[0x05, 0x01, method]).await?;
            stream.flush().await?;
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await?;
            Ok::<[u8; 2], std::io::Error>(reply)
        })
        .await;
        return match phase_a {
            Ok(Ok(reply)) => reply[0] != 0x05,
            _ => true,
        };
    }

    false
}

fn deepest_io_error_kind(err: &reqwest::Error) -> Option<std::io::ErrorKind> {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    let mut found = None;
    while let Some(source) = cur {
        if let Some(io_err) = source.downcast_ref::<std::io::Error>() {
            found = Some(io_err.kind());
        }
        cur = source.source();
    }
    found
}

fn escape_percent_for_reqwest_basic_auth(raw: &str) -> Zeroizing<String> {
    Zeroizing::new(raw.replace('%', "%25"))
}

async fn read_bounded_response_text(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Option<String> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return None;
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }

    String::from_utf8(buf).ok()
}

fn is_proxy_auth_reqwest_error(err: &reqwest::Error) -> bool {
    if err.status() == Some(StatusCode::PROXY_AUTHENTICATION_REQUIRED) {
        return true;
    }

    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(source) = cur {
        let lower = source.to_string().to_ascii_lowercase();
        if lower.contains("proxy authorization required")
            || lower.contains("407 proxy authentication required")
            || lower.contains("credentials not accepted")
            || lower.contains("does not support user/pass authentication")
        {
            return true;
        }
        cur = source.source();
    }
    false
}

fn build_success_report(
    proxy_id: Uuid,
    geo: &GeoIpInfo,
    latency_ms: u32,
    config: &ProxyCheckConfig,
) -> ProxyHealthReport {
    let status =
        if latency_ms > config.warn_latency_ms || geo.country.is_none() || geo.timezone.is_none() {
            ProxyHealthStatus::Warn
        } else {
            ProxyHealthStatus::Ok
        };

    ProxyHealthReport {
        proxy_id,
        exit_ip: Some(geo.exit_ip.clone()),
        country: geo.country.clone(),
        city: geo.city.clone(),
        timezone: geo.timezone.clone(),
        latitude: geo.latitude,
        longitude: geo.longitude,
        latency_ms: Some(latency_ms),
        health_status: status,
        checked_at: Utc::now().timestamp_millis(),
    }
}

fn build_geoip_warn_report(proxy_id: Uuid, existing: Option<&ProxyNode>) -> ProxyHealthReport {
    ProxyHealthReport {
        proxy_id,
        exit_ip: existing.and_then(|n| n.last_exit_ip.clone()),
        country: existing.and_then(|n| n.last_country.clone()),
        city: existing.and_then(|n| n.last_city.clone()),
        timezone: existing.and_then(|n| n.last_timezone.clone()),
        latitude: existing.and_then(|n| n.last_latitude),
        longitude: existing.and_then(|n| n.last_longitude),
        latency_ms: None,
        health_status: ProxyHealthStatus::Warn,
        checked_at: Utc::now().timestamp_millis(),
    }
}

fn build_error_report(proxy_id: Uuid) -> ProxyHealthReport {
    ProxyHealthReport {
        proxy_id,
        exit_ip: None,
        country: None,
        city: None,
        timezone: None,
        latitude: None,
        longitude: None,
        latency_ms: None,
        health_status: ProxyHealthStatus::Error,
        checked_at: Utc::now().timestamp_millis(),
    }
}

fn emit_progress(
    cb: &Option<ProgressCallback>,
    batch_id: Uuid,
    completed: u32,
    total: u32,
    report: &ProxyHealthReport,
) {
    if let Some(callback) = cb {
        callback(ProxyCheckProgress {
            batch_id,
            completed,
            total,
            proxy_id: report.proxy_id,
            health_status: report.health_status,
            latency_ms: report.latency_ms,
            exit_ip: report.exit_ip.clone(),
            country: report.country.clone(),
            city: report.city.clone(),
            timezone: report.timezone.clone(),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex as StdMutex;

    use cfm_crypto::{Argon2KdfParams, InMemoryDekStorage, RedactedSecret};
    use cfm_domain::models::{
        Profile, ProfileFingerprint, ProxyNode, RuntimeMode, SecretBlobUpdate, TargetOs,
        VaultKeyStorage,
    };
    use cfm_storage::{DataRootPaths, Database, SqliteStorageRepo};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::test_support::{
        test_reqwest_ca_cert, MockHttpProxyConfig, MockHttpProxyServer, MockSocks5Config,
        MockSocks5Server,
    };

    async fn spawn_geo_http_server(
        status: u16,
        body: String,
        delay: Duration,
    ) -> (
        String,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let hits_c = Arc::clone(&hits);
        let in_flight_c = Arc::clone(&in_flight);
        let peak_c = Arc::clone(&peak);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let body = body.clone();
                let hits = Arc::clone(&hits_c);
                let in_flight = Arc::clone(&in_flight_c);
                let peak = Arc::clone(&peak_c);
                tokio::spawn(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        (format!("http://{addr}/geo"), hits, peak, handle)
    }

    fn setup_env(
        endpoints: Vec<String>,
        config: ProxyCheckConfig,
    ) -> (
        TempDir,
        Arc<SqliteStorageRepo>,
        Arc<VaultManager>,
        ProxyHealthChecker,
    ) {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let vault = Arc::new(
            VaultManager::open_with_config(
                paths.root().to_path_buf(),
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
            .unwrap(),
        );
        let geoip = Arc::new(GeoIpResolver::with_endpoints(paths, endpoints));
        let checker = ProxyHealthChecker::new(repo.clone(), vault.clone(), geoip, config);
        (tmp, repo, vault, checker)
    }

    fn insert_proxy(
        repo: &SqliteStorageRepo,
        vault: &VaultManager,
        protocol: ProxyProtocol,
        host: &str,
        port: u16,
        user: Option<&str>,
        pass: Option<&str>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let blob = match pass {
            Some(p) => SecretBlobUpdate::Set(vault.encrypt_string(p).unwrap()),
            None => SecretBlobUpdate::Clear,
        };
        let node = ProxyNode {
            id,
            name: format!("{}:{}", host, port),
            protocol,
            host: host.to_string(),
            port,
            username: user.map(str::to_string),
            has_password: pass.is_some(),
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
            created_at: 1_000,
            updated_at: 1_000,
            deleted_at: None,
        };
        repo.upsert_proxy(&node, blob).unwrap();
        id
    }

    #[tokio::test]
    async fn check_proxy_http_https_and_socks5_success_and_preserves_password() {
        let geo_json = r#"{"ip":"203.0.113.42","country_code":"US","city":"New York","timezone":{"id":"America/New_York"},"latitude":40.7128,"longitude":-74.006}"#.to_string();
        let (geo_url, geo_hits, _peak, geo_handle) =
            spawn_geo_http_server(200, geo_json, Duration::ZERO).await;

        let http_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            expected_auth: Some(("alice".to_string(), "http_pw_123".to_string())),
            ..Default::default()
        })
        .await;
        let https_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            tls: true,
            expected_auth: Some(("bob".to_string(), "https_pw_456".to_string())),
            ..Default::default()
        })
        .await;
        let socks_proxy = MockSocks5Server::spawn(MockSocks5Config {
            expected_auth: Some(("carol".to_string(), "socks_pw_789".to_string())),
            ..Default::default()
        })
        .await;

        let cfg = ProxyCheckConfig {
            extra_root_certs: vec![test_reqwest_ca_cert()],
            ..ProxyCheckConfig::default()
        };
        let (_tmp, repo, vault, checker) = setup_env(vec![geo_url], cfg);

        let id_http = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Http,
            "127.0.0.1",
            http_proxy.addr.port(),
            Some("alice"),
            Some("http_pw_123"),
        );
        let id_https = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Https,
            "127.0.0.1",
            https_proxy.addr.port(),
            Some("bob"),
            Some("https_pw_456"),
        );
        let id_socks = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Socks5,
            "127.0.0.1",
            socks_proxy.addr.port(),
            Some("carol"),
            Some("socks_pw_789"),
        );

        for (id, expected_pw) in [
            (id_http, "http_pw_123"),
            (id_https, "https_pw_456"),
            (id_socks, "socks_pw_789"),
        ] {
            let report = checker.check_proxy(id, None).await.expect("check succeeds");
            assert_eq!(report.health_status, ProxyHealthStatus::Ok);
            assert_eq!(report.exit_ip.as_deref(), Some("203.0.113.42"));
            assert_eq!(report.country.as_deref(), Some("US"));
            assert_eq!(report.timezone.as_deref(), Some("America/New_York"));
            assert!(report.latency_ms.is_some());

            // Verify DB row updated AND password ciphertext preserved verbatim.
            let stored = repo.get_proxy(id).unwrap().unwrap();
            assert_eq!(stored.health_status, ProxyHealthStatus::Ok);
            assert!(stored.has_password);
            let enc = repo.get_proxy_password_enc(id).unwrap().unwrap();
            assert_eq!(
                vault.decrypt_string(&enc).unwrap().expose_secret(),
                expected_pw
            );
        }

        assert_eq!(geo_hits.load(Ordering::SeqCst), 3);

        http_proxy.shutdown().await;
        https_proxy.shutdown().await;
        socks_proxy.shutdown().await;
        geo_handle.abort();
    }

    #[tokio::test]
    async fn distinguishes_proxy_auth_failed_unreachable_geoip_failed_and_zero_direct_fallback() {
        let (geo_ok_url, geo_ok_hits, _, h_ok) = spawn_geo_http_server(
            200,
            r#"{"ip":"198.51.100.7","country":"DE","timezone":"Europe/Berlin"}"#.to_string(),
            Duration::ZERO,
        )
        .await;
        let (geo_500_url, _hits_500, _, h_500) =
            spawn_geo_http_server(500, "boom".to_string(), Duration::ZERO).await;

        let proxy_407 = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            force_407: true,
            ..Default::default()
        })
        .await;
        let proxy_socks_auth = MockSocks5Server::spawn(MockSocks5Config {
            expected_auth: Some(("right".to_string(), "pass".to_string())),
            ..Default::default()
        })
        .await;
        let proxy_good = MockHttpProxyServer::spawn(MockHttpProxyConfig::default()).await;

        // Grab a guaranteed closed port.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let (_tmp, repo, vault, checker) = setup_env(
            vec![geo_ok_url.clone()],
            ProxyCheckConfig {
                connect_timeout: Duration::from_secs(2),
                request_timeout: Duration::from_secs(3),
                ..ProxyCheckConfig::default()
            },
        );

        let id_407 = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Http,
            "127.0.0.1",
            proxy_407.addr.port(),
            Some("u"),
            Some("SECRET_407_NEVER_LEAK"),
        );
        let err_407 = checker
            .check_proxy(id_407, None)
            .await
            .expect_err("407 must fail");
        assert_eq!(err_407.code, ErrorCode::ProxyAuthFailed);
        assert!(!serde_json::to_string(&err_407)
            .unwrap()
            .contains("SECRET_407_NEVER_LEAK"));
        assert_eq!(
            repo.get_proxy(id_407).unwrap().unwrap().health_status,
            ProxyHealthStatus::Error
        );

        let id_socks_bad = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Socks5,
            "127.0.0.1",
            proxy_socks_auth.addr.port(),
            Some("wrong"),
            Some("badpass"),
        );
        let err_socks = checker
            .check_proxy(id_socks_bad, None)
            .await
            .expect_err("socks auth fail");
        assert_eq!(err_socks.code, ErrorCode::ProxyAuthFailed);

        let id_closed = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Http,
            "127.0.0.1",
            closed_port,
            None,
            None,
        );
        let err_closed = checker
            .check_proxy(id_closed, None)
            .await
            .expect_err("closed proxy unreachable");
        assert_eq!(err_closed.code, ErrorCode::ProxyUnreachable);

        // Zero direct fallback: failed proxy checks NEVER touched the local GeoIP endpoint!
        assert_eq!(geo_ok_hits.load(Ordering::SeqCst), 0);

        // Multi-endpoint failover: endpoint 1 returns 500 -> falls over to endpoint 2 and succeeds!
        let (_tmp2, repo2, vault2, checker2) = setup_env(
            vec![geo_500_url.clone(), geo_ok_url],
            ProxyCheckConfig::default(),
        );
        let id_good = insert_proxy(
            &repo2,
            &vault2,
            ProxyProtocol::Http,
            "127.0.0.1",
            proxy_good.addr.port(),
            None,
            None,
        );
        let ok_rep = checker2
            .check_proxy(id_good, None)
            .await
            .expect("failover succeeds");
        assert_eq!(ok_rep.country.as_deref(), Some("DE"));

        // All endpoints returning 500 through working proxy -> GeoIpLookupFailed!
        let (_tmp3, repo3, vault3, checker3) =
            setup_env(vec![geo_500_url], ProxyCheckConfig::default());
        let id_geo_fail = insert_proxy(
            &repo3,
            &vault3,
            ProxyProtocol::Http,
            "127.0.0.1",
            proxy_good.addr.port(),
            None,
            None,
        );
        let err_geo = checker3
            .check_proxy(id_geo_fail, None)
            .await
            .expect_err("all 500 -> GeoIpLookupFailed");
        assert_eq!(err_geo.code, ErrorCode::GeoIpLookupFailed);

        proxy_407.shutdown().await;
        proxy_socks_auth.shutdown().await;
        proxy_good.shutdown().await;
        h_ok.abort();
        h_500.abort();
    }

    #[tokio::test]
    async fn bounded_concurrency_batch_check_progress_and_occupancy() {
        let (geo_url, _hits, peak_in_flight, geo_handle) = spawn_geo_http_server(
            200,
            r#"{"ip":"203.0.113.88","country":"JP","city":"Tokyo","timezone":"Asia/Tokyo"}"#
                .to_string(),
            Duration::from_millis(40),
        )
        .await;

        let proxy_ok = MockHttpProxyServer::spawn(MockHttpProxyConfig::default()).await;
        let proxy_407 = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            force_407: true,
            ..Default::default()
        })
        .await;

        let cfg = ProxyCheckConfig {
            max_concurrency: 3,
            ..ProxyCheckConfig::default()
        };
        let (_tmp, repo, vault, checker) = setup_env(vec![geo_url], cfg);

        let mut ids = Vec::new();
        for i in 0..9 {
            let port = if i % 3 == 0 {
                proxy_407.addr.port()
            } else {
                proxy_ok.addr.port()
            };
            ids.push(insert_proxy(
                &repo,
                &vault,
                ProxyProtocol::Http,
                "127.0.0.1",
                port,
                None,
                None,
            ));
        }

        let events = Arc::new(StdMutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let cb: ProgressCallback = Arc::new(move |ev| {
            events_cb.lock().unwrap().push(ev);
        });

        let reports = checker.check_all_proxies(Some(cb)).await.unwrap();
        assert_eq!(reports.len(), 9);
        assert!(
            peak_in_flight.load(Ordering::SeqCst) <= 3,
            "concurrency cap violated: peak={}",
            peak_in_flight.load(Ordering::SeqCst)
        );

        let evs = events.lock().unwrap().clone();
        assert_eq!(evs.len(), 9);
        let first_batch = evs[0].batch_id;
        assert!(evs
            .iter()
            .all(|e| e.batch_id == first_batch && e.total == 9));
        let mut completed_nums: Vec<u32> = evs.iter().map(|e| e.completed).collect();
        completed_nums.sort();
        assert_eq!(completed_nums, (1..=9).collect::<Vec<_>>());

        // Occupancy (F022)
        let target_proxy = ids[1];
        let u0 = checker.get_proxy_usage(target_proxy).unwrap();
        assert_eq!(u0.count, 0);
        assert!(!is_proxy_reused(&u0, None));

        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        for (pid, name) in [(p1, "Shop A"), (p2, "Shop B")] {
            repo.upsert_profile(
                &Profile {
                    id: pid,
                    name: name.to_string(),
                    group_id: None,
                    proxy_id: Some(target_proxy),
                    kernel_version: None,
                    startup_urls: vec![],
                    notes: String::new(),
                    status_badge: None,
                    color: None,
                    avatar_icon: None,
                    browser_theme_color: None,
                    clear_on_exit: Default::default(),
                    engine_kind: cfm_domain::models::EngineKind::default(),
                    cdp_enabled: false,
                    ubo_enabled: true,
                    launch_count: 0,
                    last_used_at: None,
                    revision: 1,
                    created_at: 1_000,
                    updated_at: 1_000,
                    deleted_at: None,
                },
                &ProfileFingerprint {
                    profile_id: pid,
                    engine_type: "camoufox".to_string(),
                    preset_id: "win11-rtx4060".to_string(),
                    target_os: TargetOs::Windows,
                    hardware: cfm_domain::models::PinnedHardware {
                        preset_id: "win11-rtx4060".to_string(),
                        target_os: TargetOs::Windows,
                        os_version: "11".to_string(),
                        display_label: "Win11 RTX 4060".to_string(),
                        gpu_summary: "NVIDIA RTX 4060".to_string(),
                        memory_gb: 16,
                        properties: serde_json::Map::new(),
                    },
                    network_policy: cfm_domain::models::NetworkPolicy::default(),
                    custom_overrides: serde_json::json!({}),
                    pinned_at: 1_000,
                    revision: 1,
                    updated_at: 1_000,
                },
            )
            .unwrap();
        }
        let u2 = checker.get_proxy_usage(target_proxy).unwrap();
        assert_eq!(u2.count, 2);
        assert!(is_proxy_reused(&u2, Some(p1)));

        // Locked vault fails fast on check_all_proxies without modifying DB.
        let pw_proxy = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Http,
            "127.0.0.1",
            proxy_ok.addr.port(),
            Some("u"),
            Some("p"),
        );
        vault
            .enable_master_password(&RedactedSecret::new("MasterPass#2026"))
            .unwrap();
        vault.lock().unwrap();
        let lock_err = checker
            .check_all_proxies(None)
            .await
            .expect_err("locked vault must fail fast");
        assert_eq!(lock_err.code, ErrorCode::VaultLocked);
        assert_eq!(
            repo.get_proxy(pw_proxy).unwrap().unwrap().health_status,
            ProxyHealthStatus::Unchecked
        );

        proxy_ok.shutdown().await;
        proxy_407.shutdown().await;
        geo_handle.abort();
    }

    #[tokio::test]
    async fn check_proxy_warn_status_and_soft_deleted_returns_not_found() {
        // Plain-text IP echo with no local MMDB -> valid exit_ip, missing country/timezone -> Warn!
        let (plain_url, _, _, plain_handle) =
            spawn_geo_http_server(200, "203.0.113.99\n".to_string(), Duration::ZERO).await;
        let proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig::default()).await;

        let (_tmp, repo, vault, checker) = setup_env(vec![plain_url], ProxyCheckConfig::default());
        let id = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Http,
            "127.0.0.1",
            proxy.addr.port(),
            None,
            None,
        );

        let report = checker.check_proxy(id, None).await.expect("check succeeds");
        assert_eq!(report.health_status, ProxyHealthStatus::Warn);
        assert_eq!(report.exit_ip.as_deref(), Some("203.0.113.99"));
        assert!(report.country.is_none());

        // Soft-deleted proxy MUST be rejected as ProxyNotFound!
        let soft_deleted = ProxyNode {
            deleted_at: Some(9_999),
            ..repo.get_proxy(id).unwrap().unwrap()
        };
        repo.upsert_proxy(&soft_deleted, SecretBlobUpdate::Keep)
            .unwrap();
        let err = checker
            .check_proxy(id, None)
            .await
            .expect_err("soft-deleted proxy must return ProxyNotFound");
        assert_eq!(err.code, ErrorCode::ProxyNotFound);

        proxy.shutdown().await;
        plain_handle.abort();
    }

    #[tokio::test]
    async fn check_proxy_preserves_percent_encoded_and_special_passwords_across_http_https_socks5()
    {
        let geo_json = r#"{"ip":"203.0.113.77","country_code":"CH","city":"Zurich","timezone":"Europe/Zurich"}"#.to_string();
        let (geo_url, geo_hits, _, geo_handle) =
            spawn_geo_http_server(200, geo_json, Duration::ZERO).await;

        let special_pass = "p:a%20s%251%FF@中";
        let http_user = "alice%20%25%FF@corp";
        let socks_user = "carol:id%20%25%FF@中";

        let http_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            expected_auth: Some((http_user.to_string(), special_pass.to_string())),
            ..Default::default()
        })
        .await;
        let https_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            tls: true,
            expected_auth: Some((http_user.to_string(), special_pass.to_string())),
            ..Default::default()
        })
        .await;
        let socks_proxy = MockSocks5Server::spawn(MockSocks5Config {
            expected_auth: Some((socks_user.to_string(), special_pass.to_string())),
            ..Default::default()
        })
        .await;

        let cfg = ProxyCheckConfig {
            extra_root_certs: vec![test_reqwest_ca_cert()],
            ..ProxyCheckConfig::default()
        };
        let (_tmp, repo, vault, checker) = setup_env(vec![geo_url], cfg);

        let id_http = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Http,
            "127.0.0.1",
            http_proxy.addr.port(),
            Some(http_user),
            Some(special_pass),
        );
        let id_https = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Https,
            "127.0.0.1",
            https_proxy.addr.port(),
            Some(http_user),
            Some(special_pass),
        );
        let id_socks = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Socks5,
            "127.0.0.1",
            socks_proxy.addr.port(),
            Some(socks_user),
            Some(special_pass),
        );

        for id in [id_http, id_https, id_socks] {
            let report = checker
                .check_proxy(id, None)
                .await
                .expect("proxy check with %XX / special chars / UTF-8 credentials must succeed");
            assert_eq!(report.health_status, ProxyHealthStatus::Ok);
            assert_eq!(report.exit_ip.as_deref(), Some("203.0.113.77"));
            assert_eq!(report.country.as_deref(), Some("CH"));
        }
        assert_eq!(geo_hits.load(Ordering::SeqCst), 3);

        http_proxy.shutdown().await;
        https_proxy.shutdown().await;
        socks_proxy.shutdown().await;
        geo_handle.abort();
    }

    #[tokio::test]
    async fn non_city_local_mmdb_gracefully_falls_back_to_layer2_remote_geoip() {
        use std::net::{IpAddr, Ipv4Addr};

        use crate::test_support::build_test_non_city_mmdb_bytes;

        let exit_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55));
        let geo_json = r#"{"ip":"198.51.100.55","country_code":"DE","city":"Berlin","timezone":"Europe/Berlin"}"#.to_string();
        let (geo_url, _, _, geo_handle) =
            spawn_geo_http_server(200, geo_json, Duration::ZERO).await;
        let proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig::default()).await;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();

        // Write an incompatible non-City MMDB covering the exact exit IP to `<DATA_ROOT>/geoip/geoip.mmdb`.
        std::fs::write(
            paths.geoip_mmdb_path(),
            build_test_non_city_mmdb_bytes(exit_ip, 32),
        )
        .unwrap();

        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let vault = Arc::new(
            VaultManager::open_with_config(
                paths.root().to_path_buf(),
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
            .unwrap(),
        );
        let geoip = Arc::new(GeoIpResolver::with_endpoints(paths, vec![geo_url]));
        let checker = ProxyHealthChecker::new(
            repo.clone(),
            vault.clone(),
            geoip,
            ProxyCheckConfig::default(),
        );

        let id = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Http,
            "127.0.0.1",
            proxy.addr.port(),
            None,
            None,
        );

        let report = checker
            .check_proxy(id, None)
            .await
            .expect("incompatible local MMDB must degrade gracefully to Layer 2 remote GeoIP");
        assert_eq!(report.health_status, ProxyHealthStatus::Ok);
        assert_eq!(report.exit_ip.as_deref(), Some("198.51.100.55"));
        assert_eq!(report.country.as_deref(), Some("DE"));
        assert_eq!(report.city.as_deref(), Some("Berlin"));
        assert_eq!(report.timezone.as_deref(), Some("Europe/Berlin"));

        proxy.shutdown().await;
        geo_handle.abort();
    }

    #[tokio::test]
    async fn https_connect_407_socks5_no_creds_0xff_and_ipapi_fail_and_oversized_failover() {
        // 1. HTTPS target through HTTP 407 proxy -> ProxyAuthFailed on real CONNECT path!
        let proxy_407 = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            force_407: true,
            ..Default::default()
        })
        .await;
        let (_tmp1, repo1, vault1, checker1) = setup_env(
            vec!["https://127.0.0.1:443/geo".to_string()],
            ProxyCheckConfig {
                connect_timeout: Duration::from_secs(3),
                request_timeout: Duration::from_secs(3),
                ..ProxyCheckConfig::default()
            },
        );
        let id_https_407 = insert_proxy(
            &repo1,
            &vault1,
            ProxyProtocol::Http,
            "127.0.0.1",
            proxy_407.addr.port(),
            Some("user"),
            Some("SECRET_HTTPS_407_PW"),
        );
        let err_https_407 = checker1
            .check_proxy(id_https_407, None)
            .await
            .expect_err("HTTPS CONNECT 407 must map to ProxyAuthFailed");
        assert_eq!(err_https_407.code, ErrorCode::ProxyAuthFailed);
        assert!(!serde_json::to_string(&err_https_407)
            .unwrap()
            .contains("SECRET_HTTPS_407_PW"));
        proxy_407.shutdown().await;

        // 2. SOCKS5 proxy requiring auth when client provides NO credentials (0x05 0xFF) -> ProxyAuthFailed!
        let socks_req_auth = MockSocks5Server::spawn(MockSocks5Config {
            expected_auth: Some(("required_u".to_string(), "required_p".to_string())),
            ..Default::default()
        })
        .await;
        let id_socks_nocreds = insert_proxy(
            &repo1,
            &vault1,
            ProxyProtocol::Socks5,
            "127.0.0.1",
            socks_req_auth.addr.port(),
            None,
            None,
        );
        let err_socks_0xff = checker1
            .check_proxy(id_socks_nocreds, None)
            .await
            .expect_err("SOCKS5 0xFF must map to ProxyAuthFailed");
        assert_eq!(err_socks_0xff.code, ErrorCode::ProxyAuthFailed);
        socks_req_auth.shutdown().await;

        // 3. Failover past BOTH `ip-api.com` `{"status":"fail",...}` AND an oversized (>256 KiB) body!
        let (geo_fail_url, _, _, h_fail) = spawn_geo_http_server(
            200,
            r#"{"status":"fail","message":"private range","query":"127.0.0.1"}"#.to_string(),
            Duration::ZERO,
        )
        .await;
        let oversized_body = format!(
            "{{\"ip\":\"198.51.100.1\",\"pad\":\"{}\"}}",
            "X".repeat(MAX_GEOIP_RESPONSE_BYTES + 1024)
        );
        let (geo_huge_url, _, _, h_huge) =
            spawn_geo_http_server(200, oversized_body, Duration::ZERO).await;
        let (geo_ok_url, _, _, h_ok) = spawn_geo_http_server(
            200,
            r#"{"ip":"198.51.100.99","country":"FR","city":"Paris","timezone":"Europe/Paris"}"#
                .to_string(),
            Duration::ZERO,
        )
        .await;

        let proxy_good = MockHttpProxyServer::spawn(MockHttpProxyConfig::default()).await;
        let (_tmp2, repo2, vault2, checker2) = setup_env(
            vec![geo_fail_url, geo_huge_url, geo_ok_url],
            ProxyCheckConfig::default(),
        );
        let id_ok = insert_proxy(
            &repo2,
            &vault2,
            ProxyProtocol::Http,
            "127.0.0.1",
            proxy_good.addr.port(),
            None,
            None,
        );
        let rep = checker2
            .check_proxy(id_ok, None)
            .await
            .expect("failover past ip-api fail & oversized body must succeed");
        assert_eq!(rep.health_status, ProxyHealthStatus::Ok);
        assert_eq!(rep.country.as_deref(), Some("FR"));
        assert_eq!(rep.city.as_deref(), Some("Paris"));

        proxy_good.shutdown().await;
        h_fail.abort();
        h_huge.abort();
        h_ok.abort();
    }

    #[tokio::test]
    async fn geoip_429_on_working_proxy_persists_warn_and_preserves_cached_geoip() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_test_writer()
            .try_init();

        let geo_ok_json = r#"{"ip":"203.0.113.42","country_code":"US","city":"New York","timezone":{"id":"America/New_York"},"latitude":40.7128,"longitude":-74.006}"#.to_string();
        let (geo_ok_url, _, _, h_ok) =
            spawn_geo_http_server(200, geo_ok_json, Duration::ZERO).await;
        let (geo_429_url, _, _, h_429) = spawn_geo_http_server(
            429,
            r#"{"error":"rate_limited"}"#.to_string(),
            Duration::ZERO,
        )
        .await;

        let proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig::default()).await;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let vault = Arc::new(
            VaultManager::open_with_config(
                paths.root().to_path_buf(),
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
            .unwrap(),
        );

        let id = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Http,
            "127.0.0.1",
            proxy.addr.port(),
            None,
            None,
        );

        // Step 1: Initial healthy check caches US / America/New_York GeoIP.
        let checker_ok = ProxyHealthChecker::new(
            repo.clone(),
            vault.clone(),
            Arc::new(GeoIpResolver::with_endpoints(
                paths.clone(),
                vec![geo_ok_url],
            )),
            ProxyCheckConfig::default(),
        );
        let ok_rep = checker_ok
            .check_proxy(id, None)
            .await
            .expect("initial check must succeed");
        assert_eq!(ok_rep.health_status, ProxyHealthStatus::Ok);
        assert_eq!(ok_rep.country.as_deref(), Some("US"));
        assert_eq!(ok_rep.timezone.as_deref(), Some("America/New_York"));

        // Step 2: All GeoIP endpoints return HTTP 429 through the working proxy.
        // Proxy tunnel is alive -> must persist Warn (NOT Error) and preserve cached GeoIP.
        let checker_429 = ProxyHealthChecker::new(
            repo.clone(),
            vault.clone(),
            Arc::new(GeoIpResolver::with_endpoints(paths, vec![geo_429_url])),
            ProxyCheckConfig::default(),
        );
        let err = checker_429
            .check_proxy(id, None)
            .await
            .expect_err("all 429 must return GeoIpLookupFailed");
        assert_eq!(err.code, ErrorCode::GeoIpLookupFailed);

        let stored = repo.get_proxy(id).unwrap().unwrap();
        assert_eq!(
            stored.health_status,
            ProxyHealthStatus::Warn,
            "working proxy rate-limited by GeoIP 429 must not be poisoned to Error"
        );
        assert_eq!(stored.last_exit_ip.as_deref(), Some("203.0.113.42"));
        assert_eq!(stored.last_country.as_deref(), Some("US"));
        assert_eq!(stored.last_city.as_deref(), Some("New York"));
        assert_eq!(stored.last_timezone.as_deref(), Some("America/New_York"));

        // Step 3: Batch check under HTTP 429 must also persist Warn and preserve cached GeoIP.
        let batch_reports = checker_429
            .check_all_proxies(None)
            .await
            .expect("batch check completes");
        assert_eq!(batch_reports.len(), 1);
        assert_eq!(batch_reports[0].health_status, ProxyHealthStatus::Warn);
        let stored_after_batch = repo.get_proxy(id).unwrap().unwrap();
        assert_eq!(stored_after_batch.health_status, ProxyHealthStatus::Warn);
        assert_eq!(
            stored_after_batch.last_exit_ip.as_deref(),
            Some("203.0.113.42")
        );
        assert_eq!(stored_after_batch.last_country.as_deref(), Some("US"));
        assert_eq!(
            stored_after_batch.last_timezone.as_deref(),
            Some("America/New_York")
        );

        proxy.shutdown().await;
        h_ok.abort();
        h_429.abort();
    }

    #[tokio::test]
    async fn dead_proxy_port_short_circuits_while_working_proxy_fails_over_on_timeout_and_502() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_test_writer()
            .try_init();

        // 1. Dead/refused HTTP proxy port short-circuits after attempt #1 without looping 3 timeouts.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let (_tmp_closed, repo_closed, vault_closed, checker_closed) = setup_env(
            vec![
                "http://127.0.0.1:9/geo1".to_string(),
                "http://127.0.0.1:9/geo2".to_string(),
                "http://127.0.0.1:9/geo3".to_string(),
            ],
            ProxyCheckConfig {
                connect_timeout: Duration::from_millis(250),
                request_timeout: Duration::from_millis(250),
                ..ProxyCheckConfig::default()
            },
        );
        let id_closed = insert_proxy(
            &repo_closed,
            &vault_closed,
            ProxyProtocol::Http,
            "127.0.0.1",
            closed_port,
            None,
            None,
        );
        let closed_err = checker_closed
            .check_proxy(id_closed, None)
            .await
            .expect_err("closed proxy must return ProxyUnreachable");
        assert_eq!(closed_err.code, ErrorCode::ProxyUnreachable);

        // 2. Blackholed SOCKS5 proxy (accepts TCP, stalls on Phase-A greeting) short-circuits
        //    without looping across all 3 GeoIP endpoints.
        let blackhole_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blackhole_port = blackhole_listener.local_addr().unwrap().port();
        let blackhole_accepts = Arc::new(AtomicUsize::new(0));
        let accepts_c = Arc::clone(&blackhole_accepts);
        let blackhole_handle = tokio::spawn(async move {
            loop {
                let Ok((_stream, _)) = blackhole_listener.accept().await else {
                    break;
                };
                accepts_c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _held = _stream;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });

        let (_tmp, repo, vault, checker) = setup_env(
            vec![
                "http://127.0.0.1:9/geo1".to_string(),
                "http://127.0.0.1:9/geo2".to_string(),
                "http://127.0.0.1:9/geo3".to_string(),
                "http://127.0.0.1:9/geo4".to_string(),
            ],
            ProxyCheckConfig {
                connect_timeout: Duration::from_millis(180),
                request_timeout: Duration::from_millis(180),
                ..ProxyCheckConfig::default()
            },
        );
        let id_blackhole = insert_proxy(
            &repo,
            &vault,
            ProxyProtocol::Socks5,
            "127.0.0.1",
            blackhole_port,
            None,
            None,
        );

        let err = checker
            .check_proxy(id_blackhole, None)
            .await
            .expect_err("blackholed SOCKS5 proxy must return ProxyUnreachable");
        assert_eq!(err.code, ErrorCode::ProxyUnreachable);
        assert!(
            blackhole_accepts.load(Ordering::SeqCst) <= 2,
            "blackholed SOCKS5 proxy must short-circuit after attempt #1 + Phase-A probe (got {})",
            blackhole_accepts.load(Ordering::SeqCst)
        );

        // 3. Audit #9 regression guard: healthy proxy whose GeoIP endpoint #1 TIMES OUT MUST
        //    still fail over to endpoint #2 instead of falsely reporting PROXY_UNREACHABLE.
        let (geo_slow_url, _, _, h_slow) = spawn_geo_http_server(
            200,
            r#"{"ip":"198.51.100.1","country_code":"US"}"#.to_string(),
            Duration::from_secs(3),
        )
        .await;
        let (geo_502_url, _, _, h_502) =
            spawn_geo_http_server(502, "bad gateway".to_string(), Duration::ZERO).await;
        let (geo_ok_url, _, _, h_ok) = spawn_geo_http_server(
            200,
            r#"{"ip":"198.51.100.77","country_code":"US","city":"New York","timezone":{"id":"America/New_York"}}"#
                .to_string(),
            Duration::ZERO,
        )
        .await;
        let proxy_good = MockHttpProxyServer::spawn(MockHttpProxyConfig::default()).await;
        let (_tmp2, repo2, vault2, checker2) = setup_env(
            vec![geo_slow_url, geo_502_url, geo_ok_url],
            ProxyCheckConfig {
                connect_timeout: Duration::from_millis(300),
                request_timeout: Duration::from_millis(300),
                ..ProxyCheckConfig::default()
            },
        );
        let id_good = insert_proxy(
            &repo2,
            &vault2,
            ProxyProtocol::Http,
            "127.0.0.1",
            proxy_good.addr.port(),
            None,
            None,
        );
        let ok_rep = checker2
            .check_proxy(id_good, None)
            .await
            .expect("working proxy must fail over past timed-out endpoint #1 and 502 endpoint #2");
        assert_eq!(ok_rep.health_status, ProxyHealthStatus::Ok);
        assert_eq!(ok_rep.country.as_deref(), Some("US"));

        blackhole_handle.abort();
        proxy_good.shutdown().await;
        h_slow.abort();
        h_502.abort();
        h_ok.abort();
    }
}
