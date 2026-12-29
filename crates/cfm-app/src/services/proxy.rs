//! [`ProxyService`] implementing all 7 proxy library, tolerant batch import, healthcheck,
//! and anti-correlation occupancy IPC commands (`F020–F022`).

use std::sync::Arc;

use cfm_domain::models::{
    ProxyHealthReport, ProxyHealthStatus, ProxyNode, ProxyProtocol, ProxyUsage, SecretBlobUpdate,
};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_proxy::{batch_import_proxies, normalize_proxy_host, BatchImportProxyResult};
use chrono::Utc;
use uuid::Uuid;

use crate::dto::UpsertProxyRequest;
use crate::state::AppContext;

#[derive(Clone)]
pub struct ProxyService {
    ctx: Arc<AppContext>,
}

impl ProxyService {
    pub fn new(ctx: Arc<AppContext>) -> Self {
        Self { ctx }
    }

    pub fn list_proxies(&self) -> AppResult<Vec<ProxyNode>> {
        self.ctx.repo().list_proxies()
    }

    pub fn upsert_proxy(&self, req: UpsertProxyRequest) -> AppResult<ProxyNode> {
        let _ = self.ctx.check_vault_idle_timeout();

        if req.port == 0 {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "port")
                .with_param("reason", "invalid_port"));
        }

        let host = normalize_proxy_host(&req.host)?;

        let existing = match req.id {
            Some(id) => {
                let node = self
                    .ctx
                    .repo()
                    .get_proxy(id)?
                    .filter(|p| p.deleted_at.is_none())
                    .ok_or_else(|| {
                        AppError::new(ErrorCode::ProxyNotFound)
                            .with_param("proxy_id", id.to_string())
                    })?;
                Some(node)
            }
            None => None,
        };

        let username = match req.username {
            Some(Some(u)) => {
                let trimmed = u.trim().to_string();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            }
            Some(None) => None,
            None => existing.as_ref().and_then(|e| e.username.clone()),
        };

        // RFC 7617 §2: HTTP/HTTPS Basic Auth username cannot contain ':'
        if matches!(req.protocol, ProxyProtocol::Http | ProxyProtocol::Https) {
            if let Some(ref u) = username {
                if u.contains(':') {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "username")
                        .with_param("reason", "colon_not_allowed_in_http_basic_auth"));
                }
            }
        }

        // RFC 1929: SOCKS5 username & password max 255 bytes each
        if req.protocol == ProxyProtocol::Socks5 {
            if let Some(ref u) = username {
                if u.len() > 255 {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "username")
                        .with_param("reason", "socks5_username_too_long"));
                }
            }
            if let Some(ref pw) = req.password {
                if pw.len() > 255 {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "password")
                        .with_param("reason", "socks5_password_too_long"));
                }
            }
        }

        let (password_enc, has_password) = if req.clear_password {
            (SecretBlobUpdate::Clear, false)
        } else if let Some(pw) = req.password.as_deref().filter(|s| !s.is_empty()) {
            let encrypted = self.ctx.vault().encrypt_string(pw)?;
            (SecretBlobUpdate::Set(encrypted), true)
        } else {
            (
                SecretBlobUpdate::Keep,
                existing.as_ref().is_some_and(|e| e.has_password),
            )
        };

        let now = Utc::now().timestamp_millis();
        let endpoint_changed = existing.as_ref().is_none_or(|e| {
            e.protocol != req.protocol
                || e.host != host
                || e.port != req.port
                || e.username != username
                || !matches!(password_enc, SecretBlobUpdate::Keep)
        });

        let name = req
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| existing.as_ref().map(|e| e.name.clone()))
            .unwrap_or_else(|| format!("{host}:{}", req.port));

        let id = existing.as_ref().map_or_else(Uuid::new_v4, |e| e.id);
        let node = ProxyNode {
            id,
            name,
            protocol: req.protocol,
            host,
            port: req.port,
            username,
            has_password,
            last_exit_ip: if endpoint_changed {
                None
            } else {
                existing.as_ref().and_then(|e| e.last_exit_ip.clone())
            },
            last_country: if endpoint_changed {
                None
            } else {
                existing.as_ref().and_then(|e| e.last_country.clone())
            },
            last_city: if endpoint_changed {
                None
            } else {
                existing.as_ref().and_then(|e| e.last_city.clone())
            },
            last_timezone: if endpoint_changed {
                None
            } else {
                existing.as_ref().and_then(|e| e.last_timezone.clone())
            },
            last_latitude: if endpoint_changed {
                None
            } else {
                existing.as_ref().and_then(|e| e.last_latitude)
            },
            last_longitude: if endpoint_changed {
                None
            } else {
                existing.as_ref().and_then(|e| e.last_longitude)
            },
            last_latency_ms: if endpoint_changed {
                None
            } else {
                existing.as_ref().and_then(|e| e.last_latency_ms)
            },
            health_status: if endpoint_changed {
                ProxyHealthStatus::Unchecked
            } else {
                existing
                    .as_ref()
                    .map_or(ProxyHealthStatus::Unchecked, |e| e.health_status)
            },
            last_checked_at: if endpoint_changed {
                None
            } else {
                existing.as_ref().and_then(|e| e.last_checked_at)
            },
            revision: existing.as_ref().map_or(1, |e| e.revision),
            created_at: existing.as_ref().map_or(now, |e| e.created_at),
            updated_at: now,
            deleted_at: None,
        };

        self.ctx.repo().upsert_proxy(&node, password_enc)?;
        self.ctx.touch_vault_activity();

        self.ctx.repo().get_proxy(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ProxyNotFound).with_param("proxy_id", id.to_string())
        })
    }

    pub fn delete_proxy(&self, id: Uuid) -> AppResult<()> {
        self.ctx.repo().delete_proxy(id)
    }

    pub fn batch_import_proxies(&self, raw_text: String) -> AppResult<BatchImportProxyResult> {
        let _ = self.ctx.check_vault_idle_timeout();
        let res = batch_import_proxies(
            self.ctx.repo().as_ref(),
            self.ctx.vault().as_ref(),
            &raw_text,
        )?;
        self.ctx.touch_vault_activity();
        Ok(res)
    }

    pub async fn check_proxy(&self, id: Uuid) -> AppResult<ProxyHealthReport> {
        let _ = self.ctx.check_vault_idle_timeout();
        let report = self
            .ctx
            .proxy_checker()
            .check_proxy(id, Some(self.ctx.events().proxy_progress_callback()))
            .await?;
        self.ctx.touch_vault_activity();
        Ok(report)
    }

    pub async fn check_all_proxies(&self) -> AppResult<Vec<ProxyHealthReport>> {
        let _ = self.ctx.check_vault_idle_timeout();
        let reports = self
            .ctx
            .proxy_checker()
            .check_all_proxies(Some(self.ctx.events().proxy_progress_callback()))
            .await?;
        self.ctx.touch_vault_activity();
        Ok(reports)
    }

    pub fn get_proxy_usage(&self, id: Uuid) -> AppResult<ProxyUsage> {
        self.ctx.proxy_checker().get_proxy_usage(id)
    }
}

#[cfg(test)]
mod tests {
    use cfm_crypto::{Argon2KdfParams, InMemoryDekStorage, VaultManager};
    use cfm_domain::models::VaultKeyStorage;
    use tempfile::TempDir;

    use super::*;
    use crate::state::AppInitOptions;

    fn open_test_ctx(tmp: &TempDir) -> Arc<AppContext> {
        let opts = AppInitOptions {
            cli_data_dir: Some(tmp.path().join("data")),
            exe_dir_override: None,
            enable_file_logging: false,
            log_to_stderr: false,
        };
        AppContext::open_with_vault(opts, |paths, mode, _brand| {
            VaultManager::open_with_config(
                paths.root().to_path_buf(),
                mode,
                Box::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring)),
                None,
                Argon2KdfParams {
                    m_kib: 1024,
                    t_cost: 1,
                    p_cost: 1,
                },
                Utc::now().timestamp_millis(),
            )
        })
        .expect("open test AppContext")
    }

    fn seed_healthy_geo(ctx: &AppContext, proxy_id: Uuid, checked_at: i64) {
        ctx.repo()
            .update_proxy_health(&ProxyHealthReport {
                proxy_id,
                exit_ip: Some("198.51.100.42".into()),
                country: Some("US".into()),
                city: Some("New York".into()),
                timezone: Some("America/New_York".into()),
                latitude: Some(40.7128),
                longitude: Some(-74.0060),
                latency_ms: Some(85),
                health_status: ProxyHealthStatus::Ok,
                checked_at,
            })
            .expect("seed healthy geo");
    }

    #[test]
    fn upsert_proxy_clears_stale_geoip_on_credential_change_but_keeps_on_rename() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let svc = ctx.proxy_service();

        let created = svc
            .upsert_proxy(UpsertProxyRequest {
                id: None,
                name: Some("Residential US".into()),
                protocol: ProxyProtocol::Http,
                host: "gate.example.com".into(),
                port: 7000,
                username: Some(Some("customer-alice-cc-US".into())),
                password: Some("pw_initial".into()),
                clear_password: false,
            })
            .expect("create proxy");
        seed_healthy_geo(&ctx, created.id, 1_000);

        // Metadata-only rename with unchanged credentials preserves GeoIP & Ok health.
        let renamed = svc
            .upsert_proxy(UpsertProxyRequest {
                id: Some(created.id),
                name: Some("Residential US Renamed".into()),
                protocol: ProxyProtocol::Http,
                host: "gate.example.com".into(),
                port: 7000,
                username: None,
                password: None,
                clear_password: false,
            })
            .expect("rename proxy");
        assert_eq!(renamed.health_status, ProxyHealthStatus::Ok);
        assert_eq!(renamed.last_exit_ip.as_deref(), Some("198.51.100.42"));
        assert_eq!(renamed.last_country.as_deref(), Some("US"));
        assert_eq!(renamed.last_city.as_deref(), Some("New York"));
        assert_eq!(renamed.last_timezone.as_deref(), Some("America/New_York"));
        assert_eq!(renamed.last_latency_ms, Some(85));
        assert_eq!(renamed.last_checked_at, Some(1_000));

        // Changing residential username (e.g. -cc-US -> -cc-JP) on the same host:port clears GeoIP & resets health.
        let user_changed = svc
            .upsert_proxy(UpsertProxyRequest {
                id: Some(created.id),
                name: None,
                protocol: ProxyProtocol::Http,
                host: "gate.example.com".into(),
                port: 7000,
                username: Some(Some("customer-alice-cc-JP".into())),
                password: None,
                clear_password: false,
            })
            .expect("change username");
        assert_eq!(user_changed.health_status, ProxyHealthStatus::Unchecked);
        assert_eq!(user_changed.last_exit_ip, None);
        assert_eq!(user_changed.last_country, None);
        assert_eq!(user_changed.last_city, None);
        assert_eq!(user_changed.last_timezone, None);
        assert_eq!(user_changed.last_latitude, None);
        assert_eq!(user_changed.last_longitude, None);
        assert_eq!(user_changed.last_latency_ms, None);
        assert_eq!(user_changed.last_checked_at, None);

        // Re-seed healthy GeoIP, then rotate password -> must also clear stale GeoIP & reset health.
        seed_healthy_geo(&ctx, created.id, 2_000);
        let pw_changed = svc
            .upsert_proxy(UpsertProxyRequest {
                id: Some(created.id),
                name: None,
                protocol: ProxyProtocol::Http,
                host: "gate.example.com".into(),
                port: 7000,
                username: None,
                password: Some("pw_rotated".into()),
                clear_password: false,
            })
            .expect("rotate password");
        assert_eq!(pw_changed.health_status, ProxyHealthStatus::Unchecked);
        assert_eq!(pw_changed.last_exit_ip, None);
        assert_eq!(pw_changed.last_country, None);
        assert_eq!(pw_changed.last_timezone, None);
        assert_eq!(pw_changed.last_latency_ms, None);
        assert_eq!(pw_changed.last_checked_at, None);

        // Re-seed healthy GeoIP, then explicitly clear password -> must also clear stale GeoIP & reset health.
        seed_healthy_geo(&ctx, created.id, 3_000);
        let pw_cleared = svc
            .upsert_proxy(UpsertProxyRequest {
                id: Some(created.id),
                name: None,
                protocol: ProxyProtocol::Http,
                host: "gate.example.com".into(),
                port: 7000,
                username: None,
                password: None,
                clear_password: true,
            })
            .expect("clear password");
        assert!(!pw_cleared.has_password);
        assert_eq!(pw_cleared.health_status, ProxyHealthStatus::Unchecked);
        assert_eq!(pw_cleared.last_exit_ip, None);
        assert_eq!(pw_cleared.last_country, None);
        assert_eq!(pw_cleared.last_timezone, None);
        assert_eq!(pw_cleared.last_latency_ms, None);
        assert_eq!(pw_cleared.last_checked_at, None);
    }
}
