//! [`AgentService`] implementing scoped Agent Key lifecycle, constant-time SHA-256
//! bearer authentication, local SQLite Security Audit Logging (with partitioned retention so
//! unauthenticated auth failures cannot evict authenticated rows), Human-in-the-Loop (HITL)
//! takeover coordination, and one-click Emergency Kill-All Agent termination.

use std::sync::Arc;

use cfm_domain::events::{AppEvent, HumanTakeoverUpdated};
use cfm_domain::models::{
    AgentKeyRecord, AuditActorType, AuditDecision, AuditLogFilter, HumanTakeoverRequest,
    HumanTakeoverStatus, NewSecurityAuditLog, SecurityAuditLogEntry, ALL_AGENT_SCOPES,
};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_proxy::{validate_domain_pattern, EgressPolicy};
use cfm_storage::SqliteStorageRepo;
use chrono::Utc;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use crate::dto::{
    CreateAgentKeyRequest, CreatedAgentKeyResponse, KillAllAgentsResult, LocalApiStatusResponse,
    RequestHumanTakeoverInput,
};
use crate::state::AppContext;

/// Maximum retained authenticated/human/system rows in `security_audit_logs`.
const MAX_RETAINED_AUDIT_LOGS: usize = 5_000;
/// Independent cap for unauthenticated `api.auth_failed` rows so floods cannot evict auth logs.
const MAX_RETAINED_UNAUTH_AUDIT_LOGS: usize = 500;

/// Prefix prepended to all generated local AI Agent Bearer keys (`oni_ak_<64-hex>`).
pub const AGENT_KEY_TOKEN_PREFIX: &str = "oni_ak_";

#[derive(Clone)]
pub struct AgentService {
    ctx: Arc<AppContext>,
}

impl AgentService {
    pub fn new(ctx: Arc<AppContext>) -> Self {
        Self { ctx }
    }

    /// Creates a new scoped local AI Agent key, persisting ONLY its SHA-256 hash in SQLite
    /// and returning the plaintext Bearer token ONCE.
    pub fn create_agent_key(
        &self,
        req: CreateAgentKeyRequest,
    ) -> AppResult<CreatedAgentKeyResponse> {
        let name = req.name.trim().to_string();
        if name.is_empty() || name.len() > 80 {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "name")
                .with_param("reason", "invalid_length"));
        }

        if req.scopes.is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "scopes")
                .with_param("reason", "empty"));
        }
        let mut normalized_scopes = Vec::with_capacity(req.scopes.len());
        for raw_scope in &req.scopes {
            let trimmed = raw_scope.trim();
            if !ALL_AGENT_SCOPES.contains(&trimmed) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "scopes")
                    .with_param("reason", "unknown_scope"));
            }
            if !normalized_scopes.iter().any(|s| s == trimmed) {
                normalized_scopes.push(trimmed.to_string());
            }
        }

        let mut normalized_domains = Vec::with_capacity(req.allowed_domains.len());
        for raw_dom in &req.allowed_domains {
            let trimmed = raw_dom.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = validate_domain_pattern(trimmed)?;
            if !normalized_domains.contains(&norm) {
                normalized_domains.push(norm);
            }
        }

        let mut unique_profiles = Vec::with_capacity(req.allowed_profile_ids.len());
        for pid in req.allowed_profile_ids {
            if !unique_profiles.contains(&pid) {
                unique_profiles.push(pid);
            }
        }

        let rate_limit_rpm = req.rate_limit_rpm.unwrap_or(120);
        if !(1..=10_000).contains(&rate_limit_rpm) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "rate_limit_rpm")
                .with_param("reason", "out_of_range"));
        }

        let now = Utc::now().timestamp_millis();
        if let Some(exp) = req.expires_at {
            if exp <= now {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "expires_at")
                    .with_param("reason", "must_be_in_future"));
            }
        }

        // Generate 256-bit cryptographically random key material via CSPRNG (auto-zeroized on drop)
        let random_32 = cfm_crypto::generate_random_key()?;
        let plaintext_token = format!(
            "{AGENT_KEY_TOKEN_PREFIX}{}",
            encode_hex_lower(random_32.as_slice())
        );
        let key_prefix = plaintext_token.chars().take(15).collect::<String>();
        let key_hash_sha256 = sha256_hex(plaintext_token.as_bytes());

        let record = AgentKeyRecord {
            id: Uuid::new_v4(),
            name,
            key_prefix,
            scopes: normalized_scopes,
            allowed_profile_ids: unique_profiles,
            allowed_domains: normalized_domains,
            rate_limit_rpm,
            expires_at: req.expires_at,
            revoked_at: None,
            last_used_at: None,
            created_at: now,
            updated_at: now,
        };

        self.ctx
            .repo()
            .insert_agent_key(&record, &key_hash_sha256)?;
        self.record_audit_log(NewSecurityAuditLog {
            created_at: now,
            actor_type: AuditActorType::Human,
            agent_key_id: Some(record.id),
            agent_name: Some(record.name.clone()),
            profile_id: None,
            action: "agent_key.created".to_string(),
            decision: AuditDecision::Allow,
            target: Some(record.key_prefix.clone()),
            reason: Some(format!(
                "scopes={},domains={}",
                record.scopes.len(),
                record.allowed_domains.len()
            )),
        });

        Ok(CreatedAgentKeyResponse {
            key: record,
            plaintext_token,
        })
    }

    pub fn list_agent_keys(&self) -> AppResult<Vec<AgentKeyRecord>> {
        self.ctx.repo().list_agent_keys()
    }

    pub fn revoke_agent_key(&self, id: Uuid) -> AppResult<()> {
        let now = Utc::now().timestamp_millis();
        self.ctx.repo().revoke_agent_key(id, now)?;
        self.record_audit_log(NewSecurityAuditLog {
            created_at: now,
            actor_type: AuditActorType::Human,
            agent_key_id: Some(id),
            agent_name: None,
            profile_id: None,
            action: "agent_key.revoked".to_string(),
            decision: AuditDecision::Warn,
            target: None,
            reason: Some("manual_revoke".to_string()),
        });
        Ok(())
    }

    /// Authenticates a Bearer token in constant time against all non-revoked SQLite key hashes.
    ///
    /// Evaluates ALL active hashes without early-return short-circuiting to prevent timing oracles.
    pub fn authenticate_bearer_token(&self, token: &str) -> AppResult<Option<AgentKeyRecord>> {
        let trimmed = token.trim();
        if trimmed.len() < 24 || trimmed.len() > 256 {
            return Ok(None);
        }
        let candidate_hash = sha256_hex(trimmed.as_bytes());
        let candidate_bytes = candidate_hash.as_bytes();
        let active = self.ctx.repo().list_active_agent_key_auths()?;
        let now = Utc::now().timestamp_millis();

        let mut matched: Option<AgentKeyRecord> = None;
        for item in active {
            let stored_bytes = item.key_hash_sha256.as_bytes();
            if stored_bytes.len() == candidate_bytes.len()
                && bool::from(stored_bytes.ct_eq(candidate_bytes))
                && item.record.is_active_at(now)
            {
                matched = Some(item.record);
            }
        }

        if let Some(ref rec) = matched {
            let _ = self.ctx.repo().touch_agent_key_last_used(rec.id, now);
        }
        Ok(matched)
    }

    /// Builds an [`EgressPolicy`] for an authenticated agent key (blocks private/IMDS IPs by
    /// default whenever an agent launches a browser, plus enforces `allowed_domains` if configured).
    pub fn egress_policy_for_agent_key(key: &AgentKeyRecord) -> AppResult<EgressPolicy> {
        EgressPolicy::from_patterns(&key.allowed_domains, &[], true)
    }

    /// Shared synchronous SQLite append + partitioned pruning helper.
    pub(crate) fn persist_audit_log_to_repo(repo: &SqliteStorageRepo, entry: &NewSecurityAuditLog) {
        if let Ok(row_id) = repo.append_security_audit_log(entry) {
            let is_unauth = entry.agent_key_id.is_none() && entry.action == "api.auth_failed";
            if row_id % 100 == 0 || (is_unauth && row_id % 25 == 0) {
                let _ = repo.prune_old_security_audit_logs_partitioned(
                    MAX_RETAINED_AUDIT_LOGS,
                    MAX_RETAINED_UNAUTH_AUDIT_LOGS,
                );
            }
        }
    }

    /// Appends a security audit log entry best-effort synchronously and periodically bounds
    /// authenticated and unauthenticated partitions independently.
    pub fn record_audit_log(&self, entry: NewSecurityAuditLog) {
        Self::persist_audit_log_to_repo(self.ctx.repo(), &entry);
    }

    /// Offloads a security audit log write to Tokio's blocking pool and awaits persistence so
    /// async reactor threads never stall on `synchronous = FULL` SQLite writes while immediate
    /// follow-up reads observe deterministic ordering.
    pub async fn record_audit_log_async(&self, entry: NewSecurityAuditLog) {
        let repo = Arc::clone(self.ctx.repo());
        let _ = tokio::task::spawn_blocking(move || {
            Self::persist_audit_log_to_repo(&repo, &entry);
        })
        .await;
    }

    /// Enqueues a security audit log entry onto the bounded non-blocking background drain worker
    /// (for synchronous callbacks inside async hot paths such as `ProxyBridgeServer`).
    pub fn enqueue_audit_log(&self, entry: NewSecurityAuditLog) {
        self.ctx.enqueue_security_audit_log(entry);
    }

    pub fn list_security_audit_logs(
        &self,
        filter: Option<AuditLogFilter>,
    ) -> AppResult<Vec<SecurityAuditLogEntry>> {
        self.ctx
            .repo()
            .list_security_audit_logs(&filter.unwrap_or_default())
    }

    /// Lists security audit logs strictly scoped to an authenticated agent key and its pinned
    /// `allowed_profile_ids` (enforced in SQL prior to `LIMIT`).
    pub fn list_security_audit_logs_for_agent(
        &self,
        filter: AuditLogFilter,
        allowed_profile_ids: &[Uuid],
    ) -> AppResult<Vec<SecurityAuditLogEntry>> {
        self.ctx
            .repo()
            .list_security_audit_logs_for_agent(&filter, allowed_profile_ids)
    }

    // ========================================================================
    // Human-in-the-Loop (HITL) Takeover Queue
    // ========================================================================

    pub fn request_human_takeover(
        &self,
        input: RequestHumanTakeoverInput,
        agent_key: Option<&AgentKeyRecord>,
    ) -> AppResult<HumanTakeoverRequest> {
        let profile = self
            .ctx
            .repo()
            .get_profile(input.profile_id)?
            .filter(|p| p.deleted_at.is_none())
            .ok_or_else(|| {
                AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", input.profile_id.to_string())
            })?;
        let reason = input.reason.trim().to_string();
        if reason.is_empty() || reason.len() > 120 {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "reason")
                .with_param("reason", "invalid_length"));
        }
        let note = input
            .note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(500).collect::<String>());

        let now = Utc::now().timestamp_millis();
        let req = HumanTakeoverRequest {
            id: Uuid::new_v4(),
            profile_id: profile.id,
            profile_name: profile.name,
            agent_key_id: agent_key.map(|k| k.id),
            agent_name: agent_key.map(|k| k.name.clone()),
            reason: reason.clone(),
            note,
            status: HumanTakeoverStatus::Pending,
            created_at: now,
            resolved_at: None,
        };
        if !self.ctx.try_insert_human_takeover(req.clone()) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "takeovers")
                .with_param("reason", "pending_queue_full"));
        }
        self.ctx
            .events()
            .emit(AppEvent::HumanTakeoverUpdated(HumanTakeoverUpdated {
                pending_count: self.ctx.pending_human_takeover_count(),
                takeover_id: Some(req.id),
                profile_id: Some(req.profile_id),
                profile_name: Some(req.profile_name.clone()),
                status: Some(req.status),
                reason: Some(reason.clone()),
                timestamp: now,
            }));
        self.record_audit_log(NewSecurityAuditLog {
            created_at: now,
            actor_type: if agent_key.is_some() {
                AuditActorType::Agent
            } else {
                AuditActorType::System
            },
            agent_key_id: agent_key.map(|k| k.id),
            agent_name: agent_key.map(|k| k.name.clone()),
            profile_id: Some(req.profile_id),
            action: "human_takeover.requested".to_string(),
            decision: AuditDecision::Warn,
            target: Some(req.profile_name.clone()),
            reason: Some(reason),
        });
        Ok(req)
    }

    pub fn list_human_takeovers(&self, only_pending: bool) -> Vec<HumanTakeoverRequest> {
        self.ctx.list_human_takeovers(only_pending)
    }

    pub fn get_human_takeover(&self, id: Uuid) -> Option<HumanTakeoverRequest> {
        self.ctx.get_human_takeover(id)
    }

    pub async fn resolve_human_takeover(
        &self,
        id: Uuid,
        approve: bool,
        stop_profile_on_reject: bool,
    ) -> AppResult<HumanTakeoverRequest> {
        let now = Utc::now().timestamp_millis();
        let new_status = if approve {
            HumanTakeoverStatus::Resumed
        } else {
            HumanTakeoverStatus::Rejected
        };
        let resolved = self
            .ctx
            .resolve_human_takeover(id, new_status, now)
            .ok_or_else(|| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "takeover_id")
                    .with_param("reason", "not_found")
            })?;

        if !approve && stop_profile_on_reject {
            let _ = self
                .ctx
                .profile_service()
                .stop_profile(resolved.profile_id)
                .await;
        }

        self.ctx
            .events()
            .emit(AppEvent::HumanTakeoverUpdated(HumanTakeoverUpdated {
                pending_count: self.ctx.pending_human_takeover_count(),
                takeover_id: Some(resolved.id),
                profile_id: Some(resolved.profile_id),
                profile_name: Some(resolved.profile_name.clone()),
                status: Some(resolved.status),
                reason: Some(resolved.reason.clone()),
                timestamp: now,
            }));

        self.record_audit_log_async(NewSecurityAuditLog {
            created_at: now,
            actor_type: AuditActorType::Human,
            agent_key_id: resolved.agent_key_id,
            agent_name: resolved.agent_name.clone(),
            profile_id: Some(resolved.profile_id),
            action: if approve {
                "human_takeover.resumed".to_string()
            } else {
                "human_takeover.rejected".to_string()
            },
            decision: if approve {
                AuditDecision::Allow
            } else {
                AuditDecision::Deny
            },
            target: Some(resolved.profile_name.clone()),
            reason: Some(resolved.reason.clone()),
        })
        .await;
        Ok(resolved)
    }

    // ========================================================================
    // Emergency Kill-All Agents & Local API Status
    // ========================================================================

    pub fn mark_profile_agent_launched(&self, profile_id: Uuid) {
        self.ctx.mark_profile_agent_launched(profile_id);
    }

    pub fn mark_profile_agent_launched_by(&self, profile_id: Uuid, agent_key_id: Uuid) {
        self.ctx
            .mark_profile_agent_launched_by(profile_id, agent_key_id);
    }

    pub fn is_profile_agent_launched(&self, profile_id: Uuid) -> bool {
        self.ctx.is_profile_agent_launched(profile_id)
    }

    pub fn is_profile_agent_launched_by(&self, profile_id: Uuid, agent_key_id: Uuid) -> bool {
        self.ctx
            .is_profile_agent_launched_by(profile_id, agent_key_id)
    }

    pub fn clear_profile_agent_launched(&self, profile_id: Uuid) {
        self.ctx.clear_profile_agent_launched(profile_id);
    }

    /// Emergency stop: rejects all pending HITL takeovers, optionally revokes all active agent
    /// keys, and stops every agent-launched running browser (tearing down their Egress Firewalls).
    pub async fn kill_all_agents(&self, revoke_keys: bool) -> AppResult<KillAllAgentsResult> {
        let now = Utc::now().timestamp_millis();
        let rejected_takeovers = self.ctx.reject_all_pending_takeovers(now);
        let revoked_keys = if revoke_keys {
            let repo = Arc::clone(self.ctx.repo());
            tokio::task::spawn_blocking(move || repo.revoke_all_agent_keys(now))
                .await
                .map_err(|_| {
                    AppError::new(ErrorCode::InternalError)
                        .with_param("detail", "revoke_keys_task_failed")
                })??
        } else {
            0
        };

        let agent_pids = self.ctx.take_agent_launched_profiles();
        let mut stopped_profiles = 0u32;
        for pid in agent_pids {
            if self.ctx.profile_service().stop_profile(pid).await.is_ok() {
                stopped_profiles += 1;
            }
        }

        if rejected_takeovers > 0 {
            self.ctx
                .events()
                .emit(AppEvent::HumanTakeoverUpdated(HumanTakeoverUpdated {
                    pending_count: self.ctx.pending_human_takeover_count(),
                    takeover_id: None,
                    profile_id: None,
                    profile_name: None,
                    status: Some(HumanTakeoverStatus::Rejected),
                    reason: Some("kill_all_agents".to_string()),
                    timestamp: now,
                }));
        }

        self.record_audit_log_async(NewSecurityAuditLog {
            created_at: now,
            actor_type: AuditActorType::Human,
            agent_key_id: None,
            agent_name: None,
            profile_id: None,
            action: "agent.kill_all".to_string(),
            decision: AuditDecision::Warn,
            target: None,
            reason: Some(format!(
                "stopped_profiles={stopped_profiles},rejected_takeovers={rejected_takeovers},revoked_keys={revoked_keys}"
            )),
        })
        .await;

        Ok(KillAllAgentsResult {
            stopped_profiles,
            rejected_takeovers,
            revoked_keys,
        })
    }

    pub fn get_local_api_status(&self) -> AppResult<LocalApiStatusResponse> {
        let settings = self.ctx.settings_service().get_settings()?;
        let bound_port = self.ctx.local_api_bound_port();
        let keys = self.ctx.repo().list_agent_keys()?;
        let now = Utc::now().timestamp_millis();
        let active_key_count = keys.iter().filter(|k| k.is_active_at(now)).count() as u32;
        let pending_takeover_count = self.ctx.pending_human_takeover_count();
        let active_agent_profile_count = self.ctx.active_agent_profile_count() as u32;
        Ok(LocalApiStatusResponse {
            enabled: settings.local_api_enabled,
            configured_port: settings.local_api_port,
            running: bound_port.is_some(),
            bound_port,
            base_url: bound_port.map(|p| format!("http://127.0.0.1:{p}")),
            active_key_count,
            pending_takeover_count,
            active_agent_profile_count,
            mcp_binary_path: resolve_bundled_mcp_binary_path(),
        })
    }
}

fn resolve_bundled_mcp_binary_path() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let file_name = if cfg!(windows) {
        "onigiri-mcp.exe"
    } else {
        "onigiri-mcp"
    };
    let candidate = dir.join(file_name);
    if candidate.is_file() {
        return Some(candidate.to_string_lossy().into_owned());
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex_lower(&digest)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
