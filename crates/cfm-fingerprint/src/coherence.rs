//! Preflight coherence validation (`F026`, `F031`): strict proxy guard, proxy reachability
//! and auth checks, IANA timezone & ISO-2 locale region conflict detection, and hard vs
//! force-ignorable blocker classification.

use cfm_domain::models::{
    PreflightDiagnostic, PreflightReport, PreflightSeverity, ProfileFingerprint, ProxyHealthReport,
    ProxyHealthStatus, ProxyNode,
};
use cfm_domain::{AppError, ErrorCode};
use serde::{Deserialize, Serialize};
use specta::Type;
use uuid::Uuid;

use crate::assembler::{
    normalize_iso2, parse_language_override, ProxyAlignedNetwork, ProxyGeoInput,
    ResolvedNetworkAlignment,
};
use crate::schema::PropertiesSchema;

/// Normalized proxy readiness state evaluated by [`CoherenceChecker`].
#[derive(Debug, Clone)]
pub enum PreflightProxyState<'a> {
    NoProxy,
    Healthy {
        host: &'a str,
        port: u16,
        geo: ProxyGeoInput,
    },
    Unreachable {
        host: &'a str,
        port: u16,
    },
    AuthFailed {
        host: &'a str,
        port: u16,
    },
    Unchecked {
        host: &'a str,
        port: u16,
        cached_geo: Option<ProxyGeoInput>,
    },
}

impl<'a> PreflightProxyState<'a> {
    /// Maps a live `ProxyHealthChecker::check_proxy` result into a [`PreflightProxyState`].
    pub fn from_check_result(
        host: &'a str,
        port: u16,
        result: Result<&'a ProxyHealthReport, &'a AppError>,
    ) -> Self {
        match result {
            Ok(report) => match report.health_status {
                ProxyHealthStatus::Error => Self::Unreachable { host, port },
                ProxyHealthStatus::Unchecked => Self::Unchecked {
                    host,
                    port,
                    cached_geo: Some(ProxyGeoInput::from(report)),
                },
                ProxyHealthStatus::Ok | ProxyHealthStatus::Warn => Self::Healthy {
                    host,
                    port,
                    geo: ProxyGeoInput::from(report),
                },
            },
            Err(err) if err.code == ErrorCode::ProxyAuthFailed => Self::AuthFailed { host, port },
            Err(_) => Self::Unreachable { host, port },
        }
    }

    /// Maps a persisted [`ProxyNode`] without performing network I/O (for static preflight preview).
    pub fn from_proxy_node(node: &'a ProxyNode) -> Self {
        let has_cached_geo = node.last_exit_ip.is_some()
            || node.last_country.is_some()
            || node.last_timezone.is_some()
            || (node.last_latitude.is_some() && node.last_longitude.is_some());
        let cached_geo = has_cached_geo.then(|| ProxyGeoInput::from(node));

        match node.health_status {
            ProxyHealthStatus::Ok | ProxyHealthStatus::Warn => Self::Healthy {
                host: &node.host,
                port: node.port,
                geo: cached_geo.unwrap_or_default(),
            },
            ProxyHealthStatus::Error => Self::Unreachable {
                host: &node.host,
                port: node.port,
            },
            ProxyHealthStatus::Unchecked => Self::Unchecked {
                host: &node.host,
                port: node.port,
                cached_geo,
            },
        }
    }

    fn geo_ref(&self) -> Option<&ProxyGeoInput> {
        match self {
            Self::Healthy { geo, .. } => Some(geo),
            Self::Unchecked { cached_geo, .. } => cached_geo.as_ref(),
            Self::NoProxy | Self::Unreachable { .. } | Self::AuthFailed { .. } => None,
        }
    }
}

/// Complete inputs to [`CoherenceChecker::validate_preflight`].
#[derive(Debug, Clone)]
pub struct PreflightInput<'a> {
    pub profile_id: Uuid,
    pub fingerprint: &'a ProfileFingerprint,
    pub global_strict_proxy: bool,
    pub proxy_state: PreflightProxyState<'a>,
}

/// Single structured preflight diagnostic issue reusing `cfm_domain::models::PreflightSeverity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct PreflightIssue {
    pub severity: PreflightSeverity,
    pub error: AppError,
    pub force_ignorable: bool,
}

/// Outcome of preflight validation distinguishing hard blockers from force-ignorable warnings/blockers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct PreflightResult {
    /// `true` iff `blocking_errors` is empty.
    pub passed: bool,
    /// `true` iff every blocking error (if any) has `force_ignorable == true`.
    pub can_force_ignore: bool,
    pub blocking_errors: Vec<PreflightIssue>,
    pub warnings: Vec<PreflightIssue>,
    pub resolved_network: ResolvedNetworkAlignment,
}

impl PreflightResult {
    /// Returns `true` when at least one non-ignorable hard blocker is present.
    pub fn has_hard_blockers(&self) -> bool {
        self.blocking_errors.iter().any(|i| !i.force_ignorable)
    }

    /// Returns `true` when launch MUST be blocked given `force_ignore_warnings`.
    /// Hard blockers (`ProxyAuthFailed`, `InvalidFingerprintOverride`) are NEVER bypassed.
    pub fn should_block_launch(&self, force_ignore_warnings: bool) -> bool {
        if self.passed {
            return false;
        }
        if force_ignore_warnings {
            self.has_hard_blockers()
        } else {
            true
        }
    }

    /// Converts into `cfm_domain::models::PreflightReport` for IPC/CLI serialization.
    pub fn to_domain_report(&self, filtered_keys: Vec<String>) -> PreflightReport {
        let mut diagnostics = Vec::with_capacity(self.blocking_errors.len() + self.warnings.len());
        for issue in self.blocking_errors.iter().chain(self.warnings.iter()) {
            diagnostics.push(PreflightDiagnostic {
                severity: issue.severity,
                error: issue.error.clone(),
            });
        }
        PreflightReport {
            passed: self.passed,
            diagnostics,
            filtered_keys,
        }
    }
}

/// Evaluates proxy readiness, timezone/locale coherence, and override validity prior to launch.
pub struct CoherenceChecker;

impl CoherenceChecker {
    /// Validates proxy, strict-proxy policy, timezone, and locale coherence.
    pub fn validate_preflight(input: &PreflightInput<'_>) -> PreflightResult {
        let mut blocking_errors = Vec::new();
        let mut warnings = Vec::new();

        let policy = &input.fingerprint.network_policy;
        let effective_strict = policy.strict_proxy.unwrap_or(input.global_strict_proxy);

        match &input.proxy_state {
            PreflightProxyState::NoProxy => {
                if effective_strict {
                    blocking_errors.push(PreflightIssue {
                        severity: PreflightSeverity::Blocking,
                        error: AppError::new(ErrorCode::ProxyRequiredInStrictMode)
                            .with_param("profile_id", input.profile_id.to_string()),
                        force_ignorable: true,
                    });
                }
            }
            PreflightProxyState::Unreachable { host, port } => {
                blocking_errors.push(PreflightIssue {
                    severity: PreflightSeverity::Blocking,
                    error: AppError::new(ErrorCode::ProxyUnreachable)
                        .with_param("host", (*host).to_string())
                        .with_param("port", port.to_string()),
                    force_ignorable: true,
                });
            }
            PreflightProxyState::AuthFailed { host, port } => {
                blocking_errors.push(PreflightIssue {
                    severity: PreflightSeverity::Blocking,
                    error: AppError::new(ErrorCode::ProxyAuthFailed)
                        .with_param("host", (*host).to_string())
                        .with_param("port", port.to_string()),
                    force_ignorable: false,
                });
            }
            PreflightProxyState::Unchecked { .. } => {
                warnings.push(PreflightIssue {
                    severity: PreflightSeverity::Warning,
                    error: AppError::new(ErrorCode::GeoIpLookupFailed)
                        .with_param("reason", "proxy_unchecked"),
                    force_ignorable: true,
                });
            }
            PreflightProxyState::Healthy { .. } => {}
        }

        let proxy_geo = input.proxy_state.geo_ref();

        if let Some(geo) = proxy_geo {
            // Manual timezone conflict vs proxy exit timezone
            if let (Some(profile_tz), Some(proxy_tz)) = (
                policy
                    .timezone_override
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                geo.timezone
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) {
                if !timezones_equivalent(profile_tz, proxy_tz) {
                    blocking_errors.push(PreflightIssue {
                        severity: PreflightSeverity::Blocking,
                        error: AppError::new(ErrorCode::TimezoneMismatch)
                            .with_param("proxy_tz", proxy_tz.to_string())
                            .with_param("profile_tz", profile_tz.to_string()),
                        force_ignorable: true,
                    });
                }
            }

            // Manual locale region conflict vs proxy exit country (explicit region override
            // OR embedded region subtag inside `locale_language_override`, e.g. `"de-DE"` -> `"DE"`)
            let explicit_profile_reg = policy
                .locale_region_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| {
                    policy
                        .locale_language_override
                        .as_deref()
                        .and_then(parse_language_override)
                        .and_then(|p| p.region)
                });

            if let (Some(raw_profile_reg), Some(raw_proxy_country)) = (
                explicit_profile_reg.as_deref(),
                geo.country
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) {
                let norm_profile = normalize_iso2(raw_profile_reg);
                let norm_proxy = normalize_iso2(raw_proxy_country);
                let equivalent = match (norm_profile.as_deref(), norm_proxy.as_deref()) {
                    (Some(a), Some(b)) => a == b,
                    _ => raw_profile_reg.eq_ignore_ascii_case(raw_proxy_country),
                };
                if !equivalent {
                    blocking_errors.push(PreflightIssue {
                        severity: PreflightSeverity::Blocking,
                        error: AppError::new(ErrorCode::LocaleRegionMismatch)
                            .with_param(
                                "proxy_country",
                                norm_proxy.unwrap_or_else(|| raw_proxy_country.to_string()),
                            )
                            .with_param(
                                "profile_region",
                                norm_profile.unwrap_or_else(|| raw_profile_reg.to_string()),
                            ),
                        force_ignorable: true,
                    });
                }
            }
        }

        let resolved_network = ProxyAlignedNetwork::resolve(policy, proxy_geo);
        let passed = blocking_errors.is_empty();
        let can_force_ignore = !blocking_errors.iter().any(|i| !i.force_ignorable);

        PreflightResult {
            passed,
            can_force_ignore,
            blocking_errors,
            warnings,
            resolved_network,
        }
    }

    /// Runs [`Self::validate_preflight`], validates `fingerprint.custom_overrides` against
    /// `schema` (recording any [`ErrorCode::InvalidFingerprintOverride`] as a hard non-ignorable
    /// blocker), and inspects validated `custom_overrides` (`"timezone"`, `"locale:region"`) for
    /// conflicts against proxy exit geo.
    pub fn validate_preflight_with_schema(
        input: &PreflightInput<'_>,
        schema: &PropertiesSchema,
    ) -> PreflightResult {
        let mut result = Self::validate_preflight(input);
        match schema.validate_and_filter_overrides(&input.fingerprint.custom_overrides) {
            Err(err) => {
                result.blocking_errors.push(PreflightIssue {
                    severity: PreflightSeverity::Blocking,
                    error: err,
                    force_ignorable: false,
                });
                result.passed = false;
                result.can_force_ignore = false;
            }
            Ok((validated_overrides, _)) => {
                if let Some(geo) = input.proxy_state.geo_ref() {
                    if let (Some(override_tz), Some(proxy_tz)) = (
                        validated_overrides
                            .get("timezone")
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty()),
                        geo.timezone
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty()),
                    ) {
                        if !timezones_equivalent(override_tz, proxy_tz) {
                            let already_emitted = result.blocking_errors.iter().any(|issue| {
                                issue.error.code == ErrorCode::TimezoneMismatch
                                    && issue
                                        .error
                                        .params
                                        .get("proxy_tz")
                                        .is_some_and(|p| timezones_equivalent(p, proxy_tz))
                                    && issue
                                        .error
                                        .params
                                        .get("profile_tz")
                                        .is_some_and(|p| timezones_equivalent(p, override_tz))
                            });
                            if !already_emitted {
                                result.blocking_errors.push(PreflightIssue {
                                    severity: PreflightSeverity::Blocking,
                                    error: AppError::new(ErrorCode::TimezoneMismatch)
                                        .with_param("proxy_tz", proxy_tz.to_string())
                                        .with_param("profile_tz", override_tz.to_string()),
                                    force_ignorable: true,
                                });
                            }
                        }
                    }

                    if let (Some(override_reg), Some(raw_proxy_country)) = (
                        validated_overrides
                            .get("locale:region")
                            .and_then(serde_json::Value::as_str)
                            .and_then(normalize_iso2),
                        geo.country
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty()),
                    ) {
                        let norm_proxy = normalize_iso2(raw_proxy_country);
                        let equivalent = match norm_proxy.as_deref() {
                            Some(b) => override_reg == b,
                            None => override_reg.eq_ignore_ascii_case(raw_proxy_country),
                        };
                        if !equivalent {
                            let proxy_country_param =
                                norm_proxy.unwrap_or_else(|| raw_proxy_country.to_string());
                            let already_emitted = result.blocking_errors.iter().any(|issue| {
                                issue.error.code == ErrorCode::LocaleRegionMismatch
                                    && issue.error.params.get("proxy_country").map(String::as_str)
                                        == Some(proxy_country_param.as_str())
                                    && issue.error.params.get("profile_region").map(String::as_str)
                                        == Some(override_reg.as_str())
                            });
                            if !already_emitted {
                                result.blocking_errors.push(PreflightIssue {
                                    severity: PreflightSeverity::Blocking,
                                    error: AppError::new(ErrorCode::LocaleRegionMismatch)
                                        .with_param("proxy_country", proxy_country_param)
                                        .with_param("profile_region", override_reg),
                                    force_ignorable: true,
                                });
                            }
                        }
                    }
                }
                result.passed = result.blocking_errors.is_empty();
                result.can_force_ignore =
                    !result.blocking_errors.iter().any(|i| !i.force_ignorable);
            }
        }
        result
    }
}

/// Canonicalizes common IANA timezone aliases and compares case-insensitively.
fn canonicalize_iana_tz(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "utc" | "etc/utc" | "etc/uct" | "uct" | "gmt" | "etc/gmt" | "etc/gmt+0" | "etc/gmt-0"
        | "etc/gmt0" | "gmt0" | "gmt+0" | "gmt-0" | "etc/greenwich" | "greenwich" | "z" => {
            "etc/utc".to_string()
        }
        "europe/kiev" | "europe/kyiv" => "europe/kyiv".to_string(),
        "asia/calcutta" | "asia/kolkata" => "asia/kolkata".to_string(),
        "asia/saigon" | "asia/ho_chi_minh" => "asia/ho_chi_minh".to_string(),
        "asia/katmandu" | "asia/kathmandu" => "asia/kathmandu".to_string(),
        "asia/rangoon" | "asia/yangon" => "asia/yangon".to_string(),
        "america/buenos_aires" | "america/argentina/buenos_aires" => {
            "america/argentina/buenos_aires".to_string()
        }
        "america/godthab" | "america/nuuk" => "america/nuuk".to_string(),
        "us/eastern" | "america/new_york" | "est5edt" => "america/new_york".to_string(),
        "us/central" | "america/chicago" | "cst6cdt" => "america/chicago".to_string(),
        "us/mountain" | "america/denver" | "mst7mdt" => "america/denver".to_string(),
        "us/pacific" | "america/los_angeles" | "pst8pdt" => "america/los_angeles".to_string(),
        "us/alaska" | "america/anchorage" => "america/anchorage".to_string(),
        "us/hawaii" | "pacific/honolulu" => "pacific/honolulu".to_string(),
        "europe/istanbul" | "asia/istanbul" | "turkey" => "europe/istanbul".to_string(),
        "asia/shanghai" | "asia/chongqing" | "asia/chungking" | "prc" => {
            "asia/shanghai".to_string()
        }
        "asia/tokyo" | "japan" => "asia/tokyo".to_string(),
        "asia/seoul" | "rok" => "asia/seoul".to_string(),
        "asia/singapore" | "singapore" => "asia/singapore".to_string(),
        "asia/hong_kong" | "hongkong" => "asia/hong_kong".to_string(),
        "europe/london" | "gb" | "gb-eire" => "europe/london".to_string(),
        "australia/sydney" | "australia/act" | "australia/canberra" | "australia/nsw" => {
            "australia/sydney".to_string()
        }
        "canada/eastern" | "america/toronto" => "america/toronto".to_string(),
        "canada/pacific" | "america/vancouver" => "america/vancouver".to_string(),
        _ => lower,
    }
}

pub(crate) fn timezones_equivalent(a: &str, b: &str) -> bool {
    canonicalize_iana_tz(a) == canonicalize_iana_tz(b)
}

#[cfg(test)]
mod tests {
    use cfm_domain::models::NetworkPolicy;
    use serde_json::{json, Map, Value};

    use super::*;
    use crate::presets::PresetCatalog;

    fn sample_fp(network_policy: NetworkPolicy, custom_overrides: Value) -> ProfileFingerprint {
        let hw = PresetCatalog::global()
            .get_preset("win11-rtx3060-16g")
            .expect("preset");
        ProfileFingerprint {
            profile_id: Uuid::new_v4(),
            engine_type: "camoufox".to_string(),
            preset_id: hw.preset_id.clone(),
            target_os: hw.target_os,
            hardware: hw,
            network_policy,
            custom_overrides,
            pinned_at: 1_700_000_000,
            revision: 1,
            updated_at: 1_700_000_000,
        }
    }

    #[test]
    fn strict_proxy_missing_blocks_with_force_ignore_and_per_profile_override() {
        let fp = sample_fp(NetworkPolicy::default(), Value::Object(Map::new()));
        let res = CoherenceChecker::validate_preflight(&PreflightInput {
            profile_id: fp.profile_id,
            fingerprint: &fp,
            global_strict_proxy: true,
            proxy_state: PreflightProxyState::NoProxy,
        });
        assert!(!res.passed);
        assert!(res.can_force_ignore);
        assert!(res.should_block_launch(false));
        assert!(!res.should_block_launch(true));
        assert_eq!(res.blocking_errors.len(), 1);
        assert_eq!(
            res.blocking_errors[0].error.code,
            ErrorCode::ProxyRequiredInStrictMode
        );
        assert_eq!(
            res.blocking_errors[0]
                .error
                .params
                .get("profile_id")
                .map(String::as_str),
            Some(fp.profile_id.to_string().as_str())
        );

        // Per-profile strict_proxy = Some(false) overrides global strict_proxy = true
        let relaxed_fp = sample_fp(
            NetworkPolicy {
                strict_proxy: Some(false),
                ..NetworkPolicy::default()
            },
            Value::Object(Map::new()),
        );
        let relaxed_res = CoherenceChecker::validate_preflight(&PreflightInput {
            profile_id: relaxed_fp.profile_id,
            fingerprint: &relaxed_fp,
            global_strict_proxy: true,
            proxy_state: PreflightProxyState::NoProxy,
        });
        assert!(relaxed_res.passed);
        assert!(!relaxed_res.should_block_launch(false));
    }

    #[test]
    fn unreachable_is_force_ignorable_while_auth_failed_is_hard_blocker() {
        let fp = sample_fp(NetworkPolicy::default(), Value::Object(Map::new()));

        let unreachable = CoherenceChecker::validate_preflight(&PreflightInput {
            profile_id: fp.profile_id,
            fingerprint: &fp,
            global_strict_proxy: false,
            proxy_state: PreflightProxyState::Unreachable {
                host: "10.0.0.1",
                port: 1080,
            },
        });
        assert!(!unreachable.passed);
        assert!(unreachable.can_force_ignore);
        assert!(unreachable.should_block_launch(false));
        assert!(!unreachable.should_block_launch(true));
        assert_eq!(
            unreachable.blocking_errors[0].error.code,
            ErrorCode::ProxyUnreachable
        );

        let auth_failed = CoherenceChecker::validate_preflight(&PreflightInput {
            profile_id: fp.profile_id,
            fingerprint: &fp,
            global_strict_proxy: false,
            proxy_state: PreflightProxyState::AuthFailed {
                host: "10.0.0.1",
                port: 1080,
            },
        });
        assert!(!auth_failed.passed);
        assert!(!auth_failed.can_force_ignore);
        assert!(auth_failed.has_hard_blockers());
        assert!(auth_failed.should_block_launch(false));
        assert!(auth_failed.should_block_launch(true));
        assert_eq!(
            auth_failed.blocking_errors[0].error.code,
            ErrorCode::ProxyAuthFailed
        );
    }

    #[test]
    fn timezone_and_locale_region_mismatches_and_alias_equivalences() {
        let proxy_geo = ProxyGeoInput {
            exit_ip: Some("203.0.113.10".to_string()),
            country: Some("US".to_string()),
            city: Some("New York".to_string()),
            timezone: Some("America/New_York".to_string()),
            latitude: Some(40.7128),
            longitude: Some(-74.0060),
        };

        // Conflict on both timezone and locale region
        let mismatch_fp = sample_fp(
            NetworkPolicy {
                timezone_override: Some("Europe/Berlin".to_string()),
                locale_region_override: Some("de".to_string()),
                ..NetworkPolicy::default()
            },
            Value::Object(Map::new()),
        );
        let res = CoherenceChecker::validate_preflight(&PreflightInput {
            profile_id: mismatch_fp.profile_id,
            fingerprint: &mismatch_fp,
            global_strict_proxy: false,
            proxy_state: PreflightProxyState::Healthy {
                host: "proxy.example",
                port: 8080,
                geo: proxy_geo.clone(),
            },
        });
        assert!(!res.passed);
        assert!(res.can_force_ignore);
        assert_eq!(res.blocking_errors.len(), 2);
        assert_eq!(
            res.blocking_errors[0].error.code,
            ErrorCode::TimezoneMismatch
        );
        assert_eq!(
            res.blocking_errors[1].error.code,
            ErrorCode::LocaleRegionMismatch
        );

        // Aliases pass cleanly: US/Eastern == America/New_York, "us" == "US", "uk" == "GB", Kiev == Kyiv, UTC == Etc/UTC
        assert!(timezones_equivalent("UTC", "Etc/UTC"));
        assert!(timezones_equivalent("Europe/Kiev", "Europe/Kyiv"));
        assert!(timezones_equivalent("US/Eastern", "america/new_york"));

        let alias_fp = sample_fp(
            NetworkPolicy {
                timezone_override: Some("US/Eastern".to_string()),
                locale_region_override: Some("us".to_string()),
                ..NetworkPolicy::default()
            },
            Value::Object(Map::new()),
        );
        let ok_res = CoherenceChecker::validate_preflight(&PreflightInput {
            profile_id: alias_fp.profile_id,
            fingerprint: &alias_fp,
            global_strict_proxy: false,
            proxy_state: PreflightProxyState::Healthy {
                host: "proxy.example",
                port: 8080,
                geo: proxy_geo,
            },
        });
        assert!(ok_res.passed);

        let uk_fp = sample_fp(
            NetworkPolicy {
                locale_region_override: Some("uk".to_string()),
                ..NetworkPolicy::default()
            },
            Value::Object(Map::new()),
        );
        let uk_res = CoherenceChecker::validate_preflight(&PreflightInput {
            profile_id: uk_fp.profile_id,
            fingerprint: &uk_fp,
            global_strict_proxy: false,
            proxy_state: PreflightProxyState::Healthy {
                host: "uk.example",
                port: 8080,
                geo: ProxyGeoInput {
                    country: Some("GB".to_string()),
                    timezone: Some("Europe/London".to_string()),
                    ..ProxyGeoInput::default()
                },
            },
        });
        assert!(uk_res.passed);
    }

    #[test]
    fn validate_preflight_with_schema_marks_invalid_override_as_hard_blocker_and_converts_report() {
        let fp = sample_fp(
            NetworkPolicy::default(),
            json!({ "network:ipv4Only": "yes" }),
        );
        let res = CoherenceChecker::validate_preflight_with_schema(
            &PreflightInput {
                profile_id: fp.profile_id,
                fingerprint: &fp,
                global_strict_proxy: false,
                proxy_state: PreflightProxyState::NoProxy,
            },
            PropertiesSchema::embedded_v159(),
        );
        assert!(!res.passed);
        assert!(!res.can_force_ignore);
        assert!(res.has_hard_blockers());
        assert!(res.should_block_launch(true));
        assert_eq!(
            res.blocking_errors[0].error.code,
            ErrorCode::InvalidFingerprintOverride
        );

        let report = res.to_domain_report(vec!["canvas:seed".to_string()]);
        assert!(!report.passed);
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].severity, PreflightSeverity::Blocking);
        assert_eq!(report.filtered_keys, vec!["canvas:seed"]);
    }

    #[test]
    fn from_check_result_and_from_proxy_node_map_states_and_emit_zero_prose_errors() {
        use cfm_domain::models::ProxyProtocol;

        let auth_err = AppError::new(ErrorCode::ProxyAuthFailed)
            .with_param("host", "127.0.0.1")
            .with_param("port", "8080");
        assert!(matches!(
            PreflightProxyState::from_check_result("127.0.0.1", 8080, Err(&auth_err)),
            PreflightProxyState::AuthFailed { .. }
        ));

        let net_err = AppError::new(ErrorCode::ProxyUnreachable);
        assert!(matches!(
            PreflightProxyState::from_check_result("127.0.0.1", 8080, Err(&net_err)),
            PreflightProxyState::Unreachable { .. }
        ));

        let unchecked_node = ProxyNode {
            id: Uuid::new_v4(),
            name: "Unchecked".to_string(),
            protocol: ProxyProtocol::Socks5,
            host: "10.0.0.2".to_string(),
            port: 1080,
            username: None,
            has_password: false,
            last_exit_ip: None,
            last_country: Some("DE".to_string()),
            last_city: None,
            last_timezone: Some("Europe/Berlin".to_string()),
            last_latitude: None,
            last_longitude: None,
            last_latency_ms: None,
            health_status: ProxyHealthStatus::Unchecked,
            last_checked_at: None,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        };
        let state = PreflightProxyState::from_proxy_node(&unchecked_node);
        let fp = sample_fp(NetworkPolicy::default(), Value::Object(Map::new()));
        let res = CoherenceChecker::validate_preflight(&PreflightInput {
            profile_id: fp.profile_id,
            fingerprint: &fp,
            global_strict_proxy: false,
            proxy_state: state,
        });
        assert!(res.passed);
        assert_eq!(res.warnings.len(), 1);
        assert_eq!(res.warnings[0].severity, PreflightSeverity::Warning);
        assert_eq!(res.warnings[0].error.code, ErrorCode::GeoIpLookupFailed);
        assert_eq!(
            res.warnings[0]
                .error
                .params
                .get("reason")
                .map(String::as_str),
            Some("proxy_unchecked")
        );
        // AppError Display strictly emits machine code + param keys, zero prose
        assert_eq!(
            res.warnings[0].error.to_string(),
            "GEO_IP_LOOKUP_FAILED(reason)"
        );

        // Unchecked ProxyHealthReport maps to PreflightProxyState::Unchecked (NOT Healthy)
        let unchecked_report = ProxyHealthReport {
            proxy_id: Uuid::new_v4(),
            exit_ip: Some("203.0.113.1".to_string()),
            country: Some("US".to_string()),
            city: None,
            timezone: Some("America/New_York".to_string()),
            latitude: None,
            longitude: None,
            latency_ms: None,
            health_status: ProxyHealthStatus::Unchecked,
            checked_at: 1,
        };
        let mapped =
            PreflightProxyState::from_check_result("10.0.0.2", 1080, Ok(&unchecked_report));
        assert!(matches!(
            mapped,
            PreflightProxyState::Unchecked {
                cached_geo: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn language_override_embedded_region_and_custom_overrides_conflicts_are_flagged_and_deduped() {
        let us_geo = ProxyGeoInput {
            exit_ip: Some("203.0.113.99".to_string()),
            country: Some("US".to_string()),
            city: Some("New York".to_string()),
            timezone: Some("America/New_York".to_string()),
            latitude: Some(40.7128),
            longitude: Some(-74.0060),
        };

        // Embedded region subtag inside locale_language_override ("de-DE") conflicts with US proxy
        let fp_lang = sample_fp(
            NetworkPolicy {
                locale_language_override: Some("de-DE".to_string()),
                locale_region_override: None,
                ..NetworkPolicy::default()
            },
            Value::Object(Map::new()),
        );
        let res_lang = CoherenceChecker::validate_preflight(&PreflightInput {
            profile_id: fp_lang.profile_id,
            fingerprint: &fp_lang,
            global_strict_proxy: false,
            proxy_state: PreflightProxyState::Healthy {
                host: "us.example",
                port: 8080,
                geo: us_geo.clone(),
            },
        });
        assert!(!res_lang.passed);
        assert!(res_lang.can_force_ignore);
        assert_eq!(res_lang.blocking_errors.len(), 1);
        assert_eq!(
            res_lang.blocking_errors[0].error.code,
            ErrorCode::LocaleRegionMismatch
        );
        assert_eq!(
            res_lang.blocking_errors[0]
                .error
                .params
                .get("proxy_country")
                .map(String::as_str),
            Some("US")
        );
        assert_eq!(
            res_lang.blocking_errors[0]
                .error
                .params
                .get("profile_region")
                .map(String::as_str),
            Some("DE")
        );

        // Language-only override ("de") without embedded region does NOT falsely mismatch
        let fp_lang_only = sample_fp(
            NetworkPolicy {
                locale_language_override: Some("de".to_string()),
                ..NetworkPolicy::default()
            },
            Value::Object(Map::new()),
        );
        let res_lang_only = CoherenceChecker::validate_preflight(&PreflightInput {
            profile_id: fp_lang_only.profile_id,
            fingerprint: &fp_lang_only,
            global_strict_proxy: false,
            proxy_state: PreflightProxyState::Healthy {
                host: "us.example",
                port: 8080,
                geo: us_geo.clone(),
            },
        });
        assert!(res_lang_only.passed);

        // custom_overrides timezone & locale:region conflicts flagged by validate_preflight_with_schema
        let fp_override_conflict = sample_fp(
            NetworkPolicy::default(),
            json!({
                "timezone": "Europe/Berlin",
                "locale:region": "de"
            }),
        );
        let res_override = CoherenceChecker::validate_preflight_with_schema(
            &PreflightInput {
                profile_id: fp_override_conflict.profile_id,
                fingerprint: &fp_override_conflict,
                global_strict_proxy: false,
                proxy_state: PreflightProxyState::Healthy {
                    host: "us.example",
                    port: 8080,
                    geo: us_geo.clone(),
                },
            },
            PropertiesSchema::embedded_v159(),
        );
        assert!(!res_override.passed);
        assert!(res_override.can_force_ignore);
        assert_eq!(res_override.blocking_errors.len(), 2);
        assert_eq!(
            res_override.blocking_errors[0].error.code,
            ErrorCode::TimezoneMismatch
        );
        assert_eq!(
            res_override.blocking_errors[1].error.code,
            ErrorCode::LocaleRegionMismatch
        );

        // Same mismatch present in BOTH NetworkPolicy and custom_overrides is NOT duplicated
        let fp_dup = sample_fp(
            NetworkPolicy {
                timezone_override: Some("Europe/Berlin".to_string()),
                locale_region_override: Some("DE".to_string()),
                ..NetworkPolicy::default()
            },
            json!({
                "timezone": "Europe/Berlin",
                "locale:region": "de"
            }),
        );
        let res_dup = CoherenceChecker::validate_preflight_with_schema(
            &PreflightInput {
                profile_id: fp_dup.profile_id,
                fingerprint: &fp_dup,
                global_strict_proxy: false,
                proxy_state: PreflightProxyState::Healthy {
                    host: "us.example",
                    port: 8080,
                    geo: us_geo,
                },
            },
            PropertiesSchema::embedded_v159(),
        );
        assert_eq!(res_dup.blocking_errors.len(), 2);
    }
}
